"""Verified runtime artifact loader for closed extraction code and model weights.

Public perimeter module (zero closed imports):
  - Parses and validates ``/opt/threadline/closed-pins.json`` (baked read-only into the
    attested public worker OCI image and bound into ``eat_nonce`` as ``TEEGEN_RUNTIME_MANIFEST``).
  - At worker boot (before any tenant keys exist), fetches content-addressed artifacts into
    ``/opt/tl-artifacts`` (OUTSIDE ``/tmp``, ``pool_root``, ``batch_root``, and ``PYTHONPATH``)
    over Private Google Access from ``storage.googleapis.com``:
      * ``closed-code/<sha256>.tar`` -> written verbatim to disk (mode ``0444``) after
        verifying exact raw byte size and SHA-256. **NEVER parsed, extracted, or imported
        outside ``tee_platform.perimeter.jail``.**
      * ``weights/<sha256>`` (direct per-file raw fetch, ``files-v1`` — **ZERO unjailed tar
        parser!**) -> up to 8 files downloaded in parallel to ``O_EXCL|O_NOFOLLOW`` ``.partial``
        files with ``Accept-Encoding: identity`` and explicit refusal of any ``Content-Encoding``
        header, hashed and size-checked, ``chmod 0444``, atomically renamed into place, verified
        for exact file+directory set, checked with ``model_files.check_model_folder``, and checked
        against ``directory_digest_sha256 == weights_hash``.
  - Inside ``gen_perimeter.box`` **only after ``enter_jail()``**, reads ``closed-code.tar``
    into memory once (zero TOCTOU), verifies exact SHA-256 and size against read-only
    ``closed-pins.json``, and safely extracts pure ``.py`` regular files into a fresh ``mkdtemp``
    folder inside the job's ``tmp/``. Every file sits in a package, and no package may take the
    name of a standard-library module or of one of ``PUBLIC_RESERVED_TOP_PACKAGES``.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import hashlib
import hmac
import io
import json
import logging
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shutil
import stat
import sys
import tarfile
import threading
import time
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import quote

import httpx

from tee_platform.core.hardening import directory_digest_sha256

from .model_files import PUBLIC_FILES as QWEN4_PUBLIC_BASE_FILES, ModelFolderError, check_model_folder

log = logging.getLogger("gen_perimeter.artifact_loader")

CLOSED_PINS_SCHEMA = "threadline-closed-pins-v1"
CLOSED_CODE_FORMAT = "ustar-py-v1"
WEIGHTS_FILES_FORMAT = "files-v1"

DEFAULT_CLOSED_PINS_PATH = Path("/opt/threadline/closed-pins.json")
DEFAULT_ARTIFACTS_DIR = Path("/opt/tl-artifacts")
ARTIFACTS_DIR_ENV = "TL_ARTIFACTS_DIR"
ARTIFACTS_GCS_PREFIX_METADATA_PATH = "/instance/attributes/tl-artifacts-gcs-prefix"
ARTIFACTS_GCS_PREFIX_ENV = "TL_ARTIFACTS_GCS_PREFIX"
CLOSED_CODE_ARCHIVE_ENV = "TL_CLOSED_CODE_ARCHIVE"

METADATA_BASE_URL = "http://metadata.google.internal/computeMetadata/v1"
METADATA_HEADERS = {"Metadata-Flavor": "Google"}
GCS_API_BASE_URL = "https://storage.googleapis.com"

MAX_PINS_FILE_BYTES = 1024 * 1024
MAX_CLOSED_CODE_BYTES = 32 * 1024 * 1024
MAX_CLOSED_CODE_FILES = 4096
MAX_WEIGHTS_FILE_BYTES = 16 * 1024 * 1024 * 1024
MAX_WEIGHTS_FILES = 256
DEFAULT_BOOT_DEADLINE_SECONDS = 2400.0  # strictly under Confidential H100 3080s registration budget
_STREAM_CHUNK_BYTES = 1024 * 1024

# The names of the published code. The closed archive may not use one of them, or one of Python's own.
PUBLIC_RESERVED_TOP_PACKAGES: frozenset[str] = frozenset({
    "tee",
    "gen_perimeter",
    "tee_platform",
    "dial_pkg",
    "key_broker",
    "scheduler",
    "verify",
    "threadline_tee",
})

_TOP_PACKAGE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA256_PREF_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_ENTRYPOINT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*:[A-Za-z_][A-Za-z0-9_]*$")
_BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$")
_PREFIX_SEG_RE = re.compile(r"^[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}$")
_SAFE_WEIGHTS_SEG_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_STRICT_PY_RELPATH_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*/)*[A-Za-z_][A-Za-z0-9_]*\.py$")


class ArtifactLoaderError(RuntimeError):
    """Fixed-text artifact verification or loading failure."""


def _closed_top_package_allowed(name: str) -> bool:
    return bool(_TOP_PACKAGE_RE.fullmatch(name)) and name not in PUBLIC_RESERVED_TOP_PACKAGES and name not in sys.stdlib_module_names


@dataclass(frozen=True)
class ClosedCodePin:
    format: str
    sha256: str
    size: int
    entrypoint: str


@dataclass(frozen=True)
class WeightsFilePin:
    path: str
    sha256: str
    size: int


@dataclass(frozen=True)
class WeightsPin:
    format: str
    weights_hash: str
    files: tuple[WeightsFilePin, ...]


@dataclass(frozen=True)
class ClosedPins:
    schema: str
    model_family: str
    served_model_name: str
    unified_0lora: bool
    weights_hash: str
    closed_code: ClosedCodePin
    weights: WeightsPin
    raw_sha256_hex: str


@dataclass(frozen=True)
class VerifiedArtifacts:
    pins: ClosedPins
    pins_path: Path
    weights_dir: Path
    closed_code_archive: Path


def _read_regular_file_bytes(path: Path, *, max_bytes: int) -> bytes:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise ArtifactLoaderError(f"cannot open {path.name}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ArtifactLoaderError(f"{path.name} is not a regular file")
        if st.st_size > max_bytes:
            raise ArtifactLoaderError(f"{path.name} exceeds size limit")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ArtifactLoaderError(f"{path.name} exceeds size limit")
        return data
    finally:
        if fd >= 0:
            os.close(fd)


def is_closed_pins_manifest(path: Path) -> bool:
    """True when ``path`` is a regular JSON file carrying ``schema == threadline-closed-pins-v1``."""
    try:
        raw = _read_regular_file_bytes(path, max_bytes=MAX_PINS_FILE_BYTES)
        doc = json.loads(raw.decode("utf-8"))
    except (ArtifactLoaderError, UnicodeDecodeError, ValueError):
        return False
    return isinstance(doc, Mapping) and doc.get("schema") == CLOSED_PINS_SCHEMA


def _validate_weights_relpath(raw_path: str, *, is_qwen4: bool, unified_0lora: bool, expected_sha256: str) -> tuple[str, ...]:
    if not isinstance(raw_path, str) or not raw_path or "\x00" in raw_path or "\\" in raw_path:
        raise ArtifactLoaderError("closed-pins weights file path invalid")
    if raw_path.startswith("/") or raw_path.endswith("/") or len(raw_path.encode("utf-8")) > 255:
        raise ArtifactLoaderError("closed-pins weights file path invalid")
    parts = PurePosixPath(raw_path).parts
    if len(parts) < 2 or len(parts) > 8:
        raise ArtifactLoaderError("closed-pins weights file path depth invalid")
    for seg in parts:
        if seg in ("", ".", "..") or not _SAFE_WEIGHTS_SEG_RE.fullmatch(seg):
            raise ArtifactLoaderError("closed-pins weights file path contains disallowed segment")
    if parts[0] not in ("base", "adapters"):
        raise ArtifactLoaderError("closed-pins weights file must live under base/ or adapters/")
    if unified_0lora and parts[0] == "adapters":
        raise ArtifactLoaderError("unified_0lora closed-pins must not list adapter files")
    if is_qwen4 and parts[0] == "base":
        rel_in_base = "/".join(parts[1:])
        if not rel_in_base.endswith(".safetensors"):
            pinned_pub = QWEN4_PUBLIC_BASE_FILES.get(rel_in_base)
            if pinned_pub is None or not hmac.compare_digest(expected_sha256, pinned_pub):
                raise ArtifactLoaderError("closed-pins base/ file is not a safetensors shard or pinned Qwen4 public file")
    return parts


def _forbid_gcs_urls(node: Any) -> None:
    if isinstance(node, str):
        if "gs://" in node.lower():
            raise ArtifactLoaderError("closed-pins manifest must not contain GCS URLs")
    elif isinstance(node, Mapping):
        for k, v in node.items():
            _forbid_gcs_urls(k)
            _forbid_gcs_urls(v)
    elif isinstance(node, (list, tuple)):
        for item in node:
            _forbid_gcs_urls(item)


def load_closed_pins(path: Path, *, allow_empty_weights: bool = False) -> ClosedPins:
    """Parse and strictly validate a baked ``closed-pins.json`` manifest."""
    raw = _read_regular_file_bytes(path, max_bytes=MAX_PINS_FILE_BYTES)
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ArtifactLoaderError("closed-pins manifest is not valid JSON") from exc
    if not isinstance(doc, Mapping):
        raise ArtifactLoaderError("closed-pins manifest must be a JSON object")
    if doc.get("schema") != CLOSED_PINS_SCHEMA:
        raise ArtifactLoaderError("unsupported closed-pins schema")
    if "image_digest" in doc:
        raise ArtifactLoaderError("closed-pins manifest must not contain image_digest")
    _forbid_gcs_urls(doc)

    model_family = doc.get("model_family")
    served_model_name = doc.get("served_model_name")
    unified_0lora = doc.get("unified_0lora")
    weights_hash = doc.get("weights_hash")
    if not isinstance(model_family, str) or not model_family.strip():
        raise ArtifactLoaderError("closed-pins missing model_family")
    if not isinstance(served_model_name, str) or not served_model_name.strip():
        raise ArtifactLoaderError("closed-pins missing served_model_name")
    if type(unified_0lora) is not bool:
        raise ArtifactLoaderError("closed-pins unified_0lora must be bool")
    if not isinstance(weights_hash, str) or not _SHA256_PREF_RE.fullmatch(weights_hash):
        raise ArtifactLoaderError("closed-pins invalid weights_hash")

    eff_family = model_family.strip().lower()
    is_qwen4 = eff_family == "qwen4_multilora"

    cc_doc = doc.get("closed_code")
    if not isinstance(cc_doc, Mapping):
        raise ArtifactLoaderError("closed-pins missing closed_code section")
    cc_fmt = cc_doc.get("format")
    cc_sha = cc_doc.get("sha256")
    cc_size = cc_doc.get("size")
    cc_entry = cc_doc.get("entrypoint")
    if cc_fmt != CLOSED_CODE_FORMAT:
        raise ArtifactLoaderError("closed-pins unsupported closed_code.format")
    if not isinstance(cc_sha, str) or not _HEX64_RE.fullmatch(cc_sha):
        raise ArtifactLoaderError("closed-pins invalid closed_code.sha256")
    if type(cc_size) is not int or not (0 < cc_size <= MAX_CLOSED_CODE_BYTES):
        raise ArtifactLoaderError("closed-pins invalid closed_code.size")
    if not isinstance(cc_entry, str) or not _ENTRYPOINT_RE.fullmatch(cc_entry):
        raise ArtifactLoaderError("closed-pins invalid closed_code.entrypoint")
    if not _closed_top_package_allowed(cc_entry.split(":", 1)[0].split(".", 1)[0]):
        raise ArtifactLoaderError("closed-pins entrypoint top package not allowed")

    w_doc = doc.get("weights")
    if not isinstance(w_doc, Mapping):
        raise ArtifactLoaderError("closed-pins missing weights section")
    w_fmt = w_doc.get("format")
    w_hash = w_doc.get("weights_hash")
    w_files_raw = w_doc.get("files")
    if w_fmt != WEIGHTS_FILES_FORMAT:
        raise ArtifactLoaderError("closed-pins unsupported weights.format")
    if w_hash != weights_hash:
        raise ArtifactLoaderError("closed-pins weights.weights_hash mismatch")
    if not isinstance(w_files_raw, list) or len(w_files_raw) > MAX_WEIGHTS_FILES:
        raise ArtifactLoaderError("closed-pins invalid weights.files")
    if not allow_empty_weights and not w_files_raw:
        raise ArtifactLoaderError("closed-pins weights.files must not be empty")

    files: list[WeightsFilePin] = []
    seen_paths: set[str] = set()
    for entry in w_files_raw:
        if not isinstance(entry, Mapping):
            raise ArtifactLoaderError("closed-pins weights file entry must be object")
        fpath = entry.get("path")
        fsha = entry.get("sha256")
        fsize = entry.get("size")
        if not isinstance(fsha, str) or not _HEX64_RE.fullmatch(fsha):
            raise ArtifactLoaderError("closed-pins invalid weights file sha256")
        if type(fsize) is not int or not (0 < fsize <= MAX_WEIGHTS_FILE_BYTES):
            raise ArtifactLoaderError("closed-pins invalid weights file size")
        if not isinstance(fpath, str):
            raise ArtifactLoaderError("closed-pins invalid weights file path")
        parts = _validate_weights_relpath(
            fpath,
            is_qwen4=is_qwen4,
            unified_0lora=unified_0lora,
            expected_sha256=fsha,
        )
        norm_path = "/".join(parts)
        if norm_path != fpath or norm_path in seen_paths:
            raise ArtifactLoaderError("closed-pins non-canonical or duplicate weights file path")
        seen_paths.add(norm_path)
        files.append(WeightsFilePin(path=norm_path, sha256=fsha, size=fsize))

    return ClosedPins(
        schema=CLOSED_PINS_SCHEMA,
        model_family=eff_family,
        served_model_name=served_model_name.strip(),
        unified_0lora=unified_0lora,
        weights_hash=weights_hash,
        closed_code=ClosedCodePin(format=cc_fmt, sha256=cc_sha, size=cc_size, entrypoint=cc_entry),
        weights=WeightsPin(format=w_fmt, weights_hash=w_hash, files=tuple(files)),
        raw_sha256_hex=hashlib.sha256(raw).hexdigest(),
    )


def verify_raw_file_hash(path: Path, *, expected_sha256: str, expected_size: int) -> None:
    """Verify exact raw byte size and SHA-256 of a regular non-symlink file without parsing it."""
    if not _HEX64_RE.fullmatch(expected_sha256) or expected_size <= 0:
        raise ArtifactLoaderError("invalid expected hash or size")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise ArtifactLoaderError(f"artifact missing or unreadable: {path.name}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ArtifactLoaderError("artifact is not a regular file")
        if st.st_size != expected_size:
            raise ArtifactLoaderError("artifact size mismatch")
        hasher = hashlib.sha256()
        total = 0
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            while True:
                chunk = fh.read(_STREAM_CHUNK_BYTES)
                if not chunk:
                    break
                total += len(chunk)
                if total > expected_size:
                    raise ArtifactLoaderError("artifact size mismatch")
                hasher.update(chunk)
        if total != expected_size or not hmac.compare_digest(hasher.hexdigest(), expected_sha256):
            raise ArtifactLoaderError("artifact sha256 mismatch")
    finally:
        if fd >= 0:
            os.close(fd)


def _mkdir_confined(root: Path, rel_parts: Sequence[str], *, mode: int = 0o700) -> Path:
    cur = root
    for seg in rel_parts:
        cur = cur / seg
        if cur.is_symlink():
            raise ArtifactLoaderError("artifact path encountered symlink directory")
        if not cur.exists():
            cur.mkdir(mode=mode)
        elif not cur.is_dir():
            raise ArtifactLoaderError("artifact directory collides with file")
    return cur


def _write_confined_stream(
    root: Path,
    rel_parts: tuple[str, ...],
    src_stream: Any,
    *,
    expected_size: int,
    file_mode: int,
    dir_mode: int = 0o700,
) -> Path:
    parent = _mkdir_confined(root, rel_parts[:-1], mode=dir_mode)
    target = parent / rel_parts[-1]
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(str(target), flags, file_mode)
    except OSError as exc:
        raise ArtifactLoaderError("archive extraction cannot create target file") from exc
    written = 0
    try:
        with os.fdopen(fd, "wb") as out:
            fd = -1
            while True:
                buf = src_stream.read(_STREAM_CHUNK_BYTES)
                if not buf:
                    break
                written += len(buf)
                if written > expected_size:
                    raise ArtifactLoaderError("archive member exceeded declared size")
                out.write(buf)
        if written != expected_size:
            raise ArtifactLoaderError("archive member truncated")
    except BaseException:
        if fd >= 0:
            os.close(fd)
        try:
            target.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return target


def _check_strict_closed_code_member(member: tarfile.TarInfo) -> None:
    """Enforce strict uncompressed USTAR regular-file entry (no PAX headers, sparse, links, dirs, or devices)."""
    if member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE):
        raise ArtifactLoaderError("closed-code archive contains disallowed tar entry type")
    if getattr(member, "pax_headers", None):
        raise ArtifactLoaderError("closed-code archive contains disallowed PAX extension headers")
    if member.issparse():
        raise ArtifactLoaderError("closed-code archive contains disallowed sparse entry")


def verify_and_extract_closed_code_archive(
    archive_path: Path,
    dest_dir: Path,
    *,
    expected_sha256: str,
    expected_size: int,
) -> Path:
    """Read ``closed-code.tar`` into RAM once, verify exact SHA-256/size (zero TOCTOU), and extract ``.py`` files.

    Called ONLY inside ``gen_perimeter.box`` AFTER ``enter_jail()``. Uses uncompressed tar mode
    (``r:``) over the verified in-memory bytes, accepts ONLY regular type ``0`` files matching
    ``([A-Za-z_]\\w*/)*[A-Za-z_]\\w*\\.py`` inside a package whose name is neither the standard library's
    nor the published code's, and refuses PAX/sparse/symlinks/hardlinks/devices/duplicates.
    """
    if not _HEX64_RE.fullmatch(expected_sha256) or not (0 < expected_size <= MAX_CLOSED_CODE_BYTES):
        raise ArtifactLoaderError("invalid closed-code pin")
    if dest_dir.is_symlink():
        raise ArtifactLoaderError("closed-code destination must not be a symlink")

    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(str(archive_path), flags)
    except OSError as exc:
        raise ArtifactLoaderError("closed-code archive unreadable") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size != expected_size:
            raise ArtifactLoaderError("closed-code archive size or type invalid")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(expected_size + 1)
    finally:
        if fd >= 0:
            os.close(fd)

    if len(raw) != expected_size or not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), expected_sha256):
        raise ArtifactLoaderError("closed-code archive sha256 mismatch")

    if dest_dir.exists():
        shutil.rmtree(dest_dir)
    dest_dir.mkdir(parents=True, mode=0o700)
    try:
        file_count = 0
        extracted_bytes = 0
        seen: set[str] = set()
        try:
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tf:
                for member in tf:
                    _check_strict_closed_code_member(member)
                    name = member.name
                    if (
                        not name
                        or "\x00" in name
                        or "\\" in name
                        or len(name.encode("utf-8")) > 255
                        or not _STRICT_PY_RELPATH_RE.fullmatch(name)
                    ):
                        raise ArtifactLoaderError("closed-code archive member path disallowed")
                    parts = PurePosixPath(name).parts
                    if len(parts) < 2 or len(parts) > 16 or not _closed_top_package_allowed(parts[0]):
                        raise ArtifactLoaderError("closed-code archive member package disallowed")
                    if name in seen:
                        raise ArtifactLoaderError("closed-code archive contains duplicate entry")
                    seen.add(name)
                    file_count += 1
                    if file_count > MAX_CLOSED_CODE_FILES:
                        raise ArtifactLoaderError("closed-code archive file count exceeded")
                    if member.size < 0 or extracted_bytes + member.size > MAX_CLOSED_CODE_BYTES:
                        raise ArtifactLoaderError("closed-code archive extracted size exceeded")
                    extracted_bytes += member.size
                    src = tf.extractfile(member)
                    if src is None:
                        raise ArtifactLoaderError("closed-code archive member unreadable")
                    _write_confined_stream(
                        dest_dir,
                        parts,
                        src,
                        expected_size=member.size,
                        file_mode=0o600,
                        dir_mode=0o700,
                    )
        except tarfile.TarError as exc:
            raise ArtifactLoaderError("closed-code archive is corrupt") from exc
        if file_count == 0:
            raise ArtifactLoaderError("closed-code archive is empty")
    except BaseException:
        shutil.rmtree(dest_dir, ignore_errors=True)
        raise
    return dest_dir


def parse_artifacts_gcs_prefix(raw: str) -> tuple[str, str]:
    """Validate ``gs://<bucket>[/<prefix>]`` strictly and return ``(bucket, clean_prefix)``."""
    if not isinstance(raw, str):
        raise ArtifactLoaderError("invalid artifacts GCS prefix")
    cleaned = raw.strip().rstrip("/")
    if not cleaned.startswith("gs://"):
        raise ArtifactLoaderError("invalid artifacts GCS prefix")
    rest = cleaned[5:]
    bucket, sep, prefix = rest.partition("/")
    if not _BUCKET_RE.fullmatch(bucket) or ".." in bucket:
        raise ArtifactLoaderError("invalid artifacts GCS bucket")
    if not sep:
        return bucket, ""
    if not prefix or prefix.startswith("/") or "//" in prefix:
        raise ArtifactLoaderError("invalid artifacts GCS prefix path")
    segs = prefix.split("/")
    if len(segs) > 16 or any(not _PREFIX_SEG_RE.fullmatch(s) or s in (".", "..") for s in segs):
        raise ArtifactLoaderError("invalid artifacts GCS prefix path")
    return bucket, "/".join(segs)


def discover_artifacts_gcs_prefix(
    *,
    metadata_transport: httpx.BaseTransport | None = None,
    timeout: float = 5.0,
) -> str | None:
    """Read ``tl-artifacts-gcs-prefix`` from GCE metadata (fallback ``TL_ARTIFACTS_GCS_PREFIX``)."""
    kwargs: dict[str, Any] = {
        "base_url": METADATA_BASE_URL,
        "timeout": timeout,
        "trust_env": False,
        "follow_redirects": False,
    }
    if metadata_transport is not None:
        kwargs["transport"] = metadata_transport
    raw: str | None = None
    try:
        with httpx.Client(**kwargs) as client:
            resp = client.get(ARTIFACTS_GCS_PREFIX_METADATA_PATH, headers=METADATA_HEADERS)
            if resp.status_code == 200:
                val = resp.text.strip()
                if val:
                    raw = val
    except httpx.HTTPError:
        raw = None
    if raw is None:
        env_val = os.environ.get(ARTIFACTS_GCS_PREFIX_ENV, "").strip()
        raw = env_val or None
    if raw is None:
        return None
    bucket, prefix = parse_artifacts_gcs_prefix(raw)
    return f"gs://{bucket}/{prefix}" if prefix else f"gs://{bucket}"


def fetch_gce_access_token(
    *,
    metadata_transport: httpx.BaseTransport | None = None,
    timeout: float = 10.0,
) -> str:
    """Fetch a GCE metadata OAuth access token for read-only GCS artifact downloads."""
    kwargs: dict[str, Any] = {
        "base_url": METADATA_BASE_URL,
        "timeout": timeout,
        "trust_env": False,
        "follow_redirects": False,
    }
    if metadata_transport is not None:
        kwargs["transport"] = metadata_transport
    try:
        with httpx.Client(**kwargs) as client:
            resp = client.get("/instance/service-accounts/default/token", headers=METADATA_HEADERS)
            if resp.status_code != 200:
                raise ArtifactLoaderError("metadata OAuth token unavailable")
            doc = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise ArtifactLoaderError("metadata OAuth token fetch failed") from exc
    token = doc.get("access_token") if isinstance(doc, Mapping) else None
    if not isinstance(token, str) or not token.strip():
        raise ArtifactLoaderError("metadata OAuth token empty")
    return token.strip()


def _gcs_object_path(bucket: str, prefix: str, rel_obj: str) -> str:
    full_obj = f"{prefix}/{rel_obj}" if prefix else rel_obj
    return f"/storage/v1/b/{quote(bucket, safe='')}/o/{quote(full_obj, safe='')}?alt=media"


def _check_no_content_encoding(resp: httpx.Response) -> None:
    enc = (resp.headers.get("content-encoding") or "").strip().lower()
    if enc and enc != "identity":
        raise ArtifactLoaderError("unexpected Content-Encoding on artifact response")


def _download_raw_gcs_file(
    *,
    bucket: str,
    prefix: str,
    rel_obj: str,
    dest_path: Path,
    expected_sha256: str,
    expected_size: int,
    token_fn: Callable[[], str],
    gcs_transport: httpx.BaseTransport | None = None,
    timeout: float = 300.0,
    max_attempts: int = 3,
    sleep_fn: Callable[[float], None] = time.sleep,
    deadline_mono: float | None = None,
    clock_mono: Callable[[], float] = time.monotonic,
    cancel_event: threading.Event | None = None,
) -> Path:
    dest_path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    url_path = _gcs_object_path(bucket, prefix, rel_obj)
    last_err: Exception | None = None
    for attempt in range(max_attempts):
        if cancel_event is not None and cancel_event.is_set():
            raise ArtifactLoaderError("artifact download cancelled")
        if deadline_mono is not None and clock_mono() >= deadline_mono:
            raise ArtifactLoaderError("artifact boot download deadline exceeded")
        tmp_path = dest_path.parent / f".{dest_path.name}.{os.getpid()}.{attempt}.{secrets.token_hex(4)}.partial"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        try:
            token = token_fn()
            eff_timeout: float | httpx.Timeout = timeout
            if deadline_mono is not None:
                rem = deadline_mono - clock_mono()
                if rem <= 0:
                    raise ArtifactLoaderError("artifact boot download deadline exceeded")
                cap = min(float(timeout), rem)
                eff_timeout = httpx.Timeout(
                    connect=min(30.0, cap),
                    read=min(60.0, cap),
                    write=min(30.0, cap),
                    pool=min(30.0, cap),
                )
            else:
                eff_timeout = httpx.Timeout(
                    connect=min(30.0, float(timeout)),
                    read=min(60.0, float(timeout)),
                    write=min(30.0, float(timeout)),
                    pool=min(30.0, float(timeout)),
                )
            client_kwargs: dict[str, Any] = {
                "base_url": GCS_API_BASE_URL,
                "timeout": eff_timeout,
                "trust_env": False,
                "follow_redirects": False,
                "headers": {
                    "Authorization": f"Bearer {token}",
                    "Accept-Encoding": "identity",
                },
            }
            if gcs_transport is not None:
                client_kwargs["transport"] = gcs_transport
            with httpx.Client(**client_kwargs) as client:
                with client.stream("GET", url_path) as resp:
                    if resp.status_code != 200:
                        retryable = resp.status_code == 429 or resp.status_code >= 500
                        err = ArtifactLoaderError(f"artifact download failed status={resp.status_code}")
                        if retryable and attempt + 1 < max_attempts:
                            last_err = err
                            backoff = float(1 << attempt)
                            if deadline_mono is not None:
                                rem_sleep = deadline_mono - clock_mono()
                                if rem_sleep <= 0:
                                    raise ArtifactLoaderError("artifact boot download deadline exceeded")
                                backoff = min(backoff, rem_sleep)
                            sleep_fn(backoff)
                            if deadline_mono is not None and clock_mono() >= deadline_mono:
                                raise ArtifactLoaderError("artifact boot download deadline exceeded")
                            continue
                        raise err
                    _check_no_content_encoding(resp)
                    hasher = hashlib.sha256()
                    total = 0
                    fd = os.open(str(tmp_path), flags, 0o400)
                    try:
                        with os.fdopen(fd, "wb") as out:
                            fd = -1
                            for chunk in resp.iter_raw(chunk_size=_STREAM_CHUNK_BYTES):
                                if cancel_event is not None and cancel_event.is_set():
                                    raise ArtifactLoaderError("artifact download cancelled")
                                if deadline_mono is not None and clock_mono() >= deadline_mono:
                                    raise ArtifactLoaderError("artifact boot download deadline exceeded")
                                if not chunk:
                                    continue
                                total += len(chunk)
                                if total > expected_size:
                                    raise ArtifactLoaderError("downloaded artifact exceeded expected size")
                                hasher.update(chunk)
                                out.write(chunk)
                            out.flush()
                            os.fsync(out.fileno())
                    finally:
                        if fd >= 0:
                            os.close(fd)
                    if total != expected_size or not hmac.compare_digest(hasher.hexdigest(), expected_sha256):
                        raise ArtifactLoaderError("downloaded artifact sha256 or size mismatch")
            os.chmod(tmp_path, 0o444)
            os.replace(tmp_path, dest_path)
            return dest_path
        except ArtifactLoaderError:
            tmp_path.unlink(missing_ok=True)
            raise
        except httpx.HTTPError as exc:
            tmp_path.unlink(missing_ok=True)
            last_err = exc
            if attempt + 1 < max_attempts:
                backoff = float(1 << attempt)
                if deadline_mono is not None:
                    rem_sleep = deadline_mono - clock_mono()
                    if rem_sleep <= 0:
                        raise ArtifactLoaderError("artifact boot download deadline exceeded")
                    backoff = min(backoff, rem_sleep)
                sleep_fn(backoff)
                if deadline_mono is not None and clock_mono() >= deadline_mono:
                    raise ArtifactLoaderError("artifact boot download deadline exceeded")
                continue
            raise ArtifactLoaderError("artifact download transport error") from exc
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise
    raise ArtifactLoaderError(f"artifact download failed ({type(last_err).__name__})")


def _chmod_tree_writable(root: Path) -> None:
    if not root.exists() or root.is_symlink():
        return
    try:
        os.chmod(root, 0o700)
    except OSError:
        pass
    for dirpath, dirnames, filenames in os.walk(root):
        for d in dirnames:
            p = os.path.join(dirpath, d)
            if not os.path.islink(p):
                try:
                    os.chmod(p, 0o700)
                except OSError:
                    pass
        for f in filenames:
            p = os.path.join(dirpath, f)
            if not os.path.islink(p):
                try:
                    os.chmod(p, 0o600)
                except OSError:
                    pass


def _rmtree_force(root: Path) -> None:
    _chmod_tree_writable(root)
    shutil.rmtree(root, ignore_errors=True)


def _harden_weights_tree_permissions(weights_dir: Path) -> None:
    """Lock downloaded weights files to ``0444`` and subdirectories to ``0555``."""
    dirs: list[Path] = []
    for path in sorted(weights_dir.rglob("*")):
        if path.is_symlink():
            raise ArtifactLoaderError("weights directory contains symlink")
        if path.is_file():
            os.chmod(path, 0o444)
        elif path.is_dir():
            dirs.append(path)
    for d in sorted(dirs, key=lambda p: len(p.parts), reverse=True):
        os.chmod(d, 0o555)
    os.chmod(weights_dir, 0o555)


def snapshot_artifact_stats(
    weights_dir: Path,
    closed_code_archive: Path | None = None,
) -> tuple[tuple[str, int, int, int, int, int], ...]:
    """Capture ``(rel_path, st_dev, st_ino, st_size, st_mtime_ns, st_ctime_ns)`` for fast integrity re-checks."""
    rows: list[tuple[str, int, int, int, int, int]] = []
    if closed_code_archive is not None:
        st = os.lstat(closed_code_archive)
        if not stat.S_ISREG(st.st_mode):
            raise ArtifactLoaderError("closed_code_archive is not a regular file")
        rows.append(("__closed_code__", st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns))
    if weights_dir.is_symlink() or not weights_dir.is_dir():
        raise ArtifactLoaderError("weights directory missing")
    for path in sorted(weights_dir.rglob("*")):
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            raise ArtifactLoaderError("weights directory contains symlink")
        if stat.S_ISREG(st.st_mode):
            rel = path.relative_to(weights_dir).as_posix()
            rows.append((rel, st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns))
    return tuple(rows)


def _verify_weights_dir(weights_dir: Path, pins: ClosedPins, *, enforce_pinned_set: bool = False) -> None:
    if weights_dir.is_symlink() or not weights_dir.is_dir():
        raise ArtifactLoaderError("weights directory missing")

    found_files: set[str] = set()
    found_dirs: set[str] = set()
    for path in sorted(weights_dir.rglob("*")):
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ArtifactLoaderError("weights directory contains symlink or special file")
        rel = path.relative_to(weights_dir).as_posix()
        if path.is_dir():
            found_dirs.add(rel)
        else:
            found_files.add(rel)

    if pins.unified_0lora:
        bad_adapter_entries = [
            p for p in (*found_files, *found_dirs)
            if p.startswith("adapters/")
        ]
        if bad_adapter_entries:
            raise ArtifactLoaderError("unified_0lora weights must have empty adapters directory")

    if enforce_pinned_set or pins.weights.files:
        expected_files = {f.path for f in pins.weights.files}
        expected_dirs: set[str] = set()
        for f in pins.weights.files:
            p = PurePosixPath(f.path).parent
            while str(p) not in ("", "."):
                expected_dirs.add(p.as_posix())
                p = p.parent
        allowed_dirs = expected_dirs | ({"adapters"} if pins.unified_0lora else set())
        if found_files != expected_files:
            raise ArtifactLoaderError("weights directory file set does not match closed-pins.json")
        if not (found_dirs <= allowed_dirs):
            raise ArtifactLoaderError("weights directory contains unexpected subdirectory")

    if pins.model_family == "qwen4_multilora":
        base_dir = weights_dir / "base"
        if base_dir.is_symlink() or not base_dir.is_dir():
            raise ArtifactLoaderError("qwen4 weights base directory missing")
        try:
            check_model_folder(base_dir)
        except ModelFolderError as exc:
            raise ArtifactLoaderError(str(exc)) from exc

    actual_hash = directory_digest_sha256(weights_dir)
    if not hmac.compare_digest(actual_hash, pins.weights_hash):
        raise ArtifactLoaderError("weights directory digest mismatch")


def ensure_runtime_artifacts(
    *,
    pins_path: Path,
    runtime_dir: Path | None = None,
    weights_dir: Path | None = None,
    closed_code_archive: Path | None = None,
    artifacts_gcs_prefix: str | None = None,
    metadata_transport: httpx.BaseTransport | None = None,
    gcs_transport: httpx.BaseTransport | None = None,
    access_token_fn: Callable[[], str] | None = None,
    max_workers: int = 8,
    sleep_fn: Callable[[float], None] = time.sleep,
    boot_deadline_seconds: float = DEFAULT_BOOT_DEADLINE_SECONDS,
    clock_mono: Callable[[], float] = time.monotonic,
    allow_download: bool = True,
) -> VerifiedArtifacts:
    """Verify (and fetch from read-only GCS if absent) closed-code archive and per-file weights at boot.

    Closed-code archive is verified on raw bytes ONLY — NEVER extracted or imported outside ``jail.py``.
    Weights files are downloaded directly as content-addressed GCS objects ``weights/<sha256>``
    (zero unjailed tar parser!), verified for exact size & SHA-256, checked for exact file+dir set,
    checked with ``check_model_folder``, checked against ``weights_hash``, and locked ``0444``/``0555``.
    """
    pins = load_closed_pins(pins_path)
    art_dir = runtime_dir or Path(os.environ.get(ARTIFACTS_DIR_ENV, str(DEFAULT_ARTIFACTS_DIR)))
    art_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    deadline_mono = clock_mono() + max(1.0, float(boot_deadline_seconds))

    def _resolve_gcs() -> tuple[str, str]:
        if not allow_download:
            raise ArtifactLoaderError("verified runtime artifacts missing and download disabled in this phase")
        raw = artifacts_gcs_prefix or discover_artifacts_gcs_prefix(metadata_transport=metadata_transport)
        if not raw:
            raise ArtifactLoaderError("tl-artifacts-gcs-prefix unavailable for missing artifacts")
        return parse_artifacts_gcs_prefix(raw)

    token_fn = access_token_fn or (lambda: fetch_gce_access_token(metadata_transport=metadata_transport))

    # 1. Closed-code archive: raw SHA-256 + size check ONLY (never parsed outside jail).
    env_archive = os.environ.get(CLOSED_CODE_ARCHIVE_ENV, "").strip()
    cc_target = closed_code_archive or (Path(env_archive) if env_archive else art_dir / "closed-code.tar")
    if cc_target.is_file() and not cc_target.is_symlink():
        verify_raw_file_hash(
            cc_target,
            expected_sha256=pins.closed_code.sha256,
            expected_size=pins.closed_code.size,
        )
    else:
        bucket, prefix = _resolve_gcs()
        cc_target = _download_raw_gcs_file(
            bucket=bucket,
            prefix=prefix,
            rel_obj=f"closed-code/{pins.closed_code.sha256}.tar",
            dest_path=art_dir / "closed-code.tar",
            expected_sha256=pins.closed_code.sha256,
            expected_size=pins.closed_code.size,
            token_fn=token_fn,
            gcs_transport=gcs_transport,
            sleep_fn=sleep_fn,
            deadline_mono=deadline_mono,
            clock_mono=clock_mono,
        )

    # 2. Weights directory: use verified local dir if already populated, else fetch files-v1 directly.
    eff_weights = weights_dir if (weights_dir is not None and weights_dir.is_dir() and any(weights_dir.iterdir())) else None
    if eff_weights is not None:
        _verify_weights_dir(eff_weights, pins)
    else:
        cached_weights = art_dir / "weights"
        if cached_weights.is_dir() and any(cached_weights.iterdir()):
            _verify_weights_dir(cached_weights, pins)
            eff_weights = cached_weights
        else:
            if not pins.weights.files:
                raise ArtifactLoaderError("closed-pins.json has no pinned weights files")
            bucket, prefix = _resolve_gcs()
            staging = art_dir / f"weights.staging.{os.getpid()}.{secrets.token_hex(4)}"
            staging.mkdir(parents=True, mode=0o755)
            if pins.unified_0lora:
                (staging / "adapters").mkdir(mode=0o755, exist_ok=True)
            dir_lock = threading.Lock()
            cancel_event = threading.Event()

            def _fetch_one(wf: WeightsFilePin) -> Path:
                rel_parts = tuple(wf.path.split("/"))
                with dir_lock:
                    parent = _mkdir_confined(staging, rel_parts[:-1], mode=0o755)
                return _download_raw_gcs_file(
                    bucket=bucket,
                    prefix=prefix,
                    rel_obj=f"weights/{wf.sha256}",
                    dest_path=parent / rel_parts[-1],
                    expected_sha256=wf.sha256,
                    expected_size=wf.size,
                    token_fn=token_fn,
                    gcs_transport=gcs_transport,
                    timeout=900.0,
                    sleep_fn=sleep_fn,
                    deadline_mono=deadline_mono,
                    clock_mono=clock_mono,
                    cancel_event=cancel_event,
                )

            try:
                workers = max(1, min(max_workers, len(pins.weights.files)))
                pool = ThreadPoolExecutor(max_workers=workers)
                futs = [pool.submit(_fetch_one, wf) for wf in pins.weights.files]
                first_exc: BaseException | None = None
                try:
                    for fut in futs:
                        try:
                            fut.result()
                        except BaseException as exc:
                            cancel_event.set()
                            for pending in futs:
                                pending.cancel()
                            if first_exc is None:
                                first_exc = exc
                finally:
                    # Wait for all running download threads to wind down BEFORE removing staging
                    # so no retrying thread can recreate files under staging after cleanup.
                    pool.shutdown(wait=True, cancel_futures=True)
                if first_exc is not None:
                    raise first_exc
                _verify_weights_dir(staging, pins, enforce_pinned_set=True)
                _harden_weights_tree_permissions(staging)
                if cached_weights.exists():
                    _rmtree_force(cached_weights)
                os.replace(staging, cached_weights)
                eff_weights = cached_weights
            except BaseException:
                _rmtree_force(staging)
                raise

    return VerifiedArtifacts(
        pins=pins,
        pins_path=pins_path,
        weights_dir=eff_weights,
        closed_code_archive=cc_target,
    )
