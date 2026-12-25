"""The image's entry point (`main`) and what the worker shares: the job's paths, the scheduler's address and identity token, staging of the
decrypted uploads, and the upload of the sealed results.

The jobs run in ``batch_supervisor`` (keys, model server, sealing) and ``box`` (the extraction, in its jail). HTTP uses ``httpx`` with
``trust_env=False`` and ``follow_redirects=False``. Logs are fixed text: no message text, no personal data, no secrets.
"""
from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
from datetime import date
import hashlib
import json
import logging
import os
from pathlib import Path
import sys
import time
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import quote, urlparse

import httpx

from .recipe_env import ignore_recipe_env
from .vllm_launcher import DEFAULT_MODEL_PATH, DEFAULT_SERVED_MODEL_NAME, DEFAULT_UDS_PATH

log = logging.getLogger("gen_perimeter.runner")

METADATA_BASE_URL = "http://metadata.google.internal/computeMetadata/v1"
METADATA_HEADERS = {"Metadata-Flavor": "Google"}
MAX_DECOMPRESSED_BUNDLE_BYTES = 512 * 1024 * 1024
MAX_JOB_UPLOAD_BYTES = 512 * 1024 * 1024       # all staged uploads of one job: the closed extraction's own input limit (a test pins them equal)
RESULT_PART_CHUNK_BYTES = 12 * 1024 * 1024
INLINE_RESULT_THRESHOLD_BYTES = 4 * 1024 * 1024

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class RunnerError(RuntimeError):
    """Fixed-text runner failure; never leaks secrets, tokens, or message text."""


def upload_sealed_members_and_prepare_commit(
    *,
    job_id: str,
    attempt_id: str,
    member_paths: Mapping[str, Path],
    scheduler_call: Callable[..., httpx.Response],
    inline_threshold_bytes: int = INLINE_RESULT_THRESHOLD_BYTES,
    chunk_bytes: int = RESULT_PART_CHUNK_BYTES,
) -> tuple[dict[str, str], dict[str, dict[str, Any]] | None]:
    """Return ``(sealed_members, result_parts)`` for ``POST /result``.

    Small outputs stay inline in ``sealed_members`` so existing callers/tests keep working;
    large outputs stream each non-manifest ``.enc`` file in ``chunk_bytes`` parts via
    ``PUT /v1/teegen/jobs/{job_id}/worker/result-parts/{member}/{part_idx}`` so every HTTP
    body stays well below Cloud Run's 32 MiB HTTP/1.1 limit.
    """
    total_raw = sum(p.stat().st_size for p in member_paths.values())
    if total_raw <= inline_threshold_bytes:
        return (
            {name: base64.b64encode(path.read_bytes()).decode("ascii") for name, path in member_paths.items()},
            None,
        )

    inline_members: dict[str, str] = {}
    result_parts: dict[str, dict[str, Any]] = {}
    for name, path in member_paths.items():
        if name == "manifest.json":
            inline_members[name] = base64.b64encode(path.read_bytes()).decode("ascii")
            continue

        file_size = path.stat().st_size
        full_hasher = hashlib.sha256()
        part_idx = 0
        with path.open("rb") as fh:
            while True:
                chunk = fh.read(chunk_bytes)
                if not chunk and part_idx > 0:
                    break
                full_hasher.update(chunk)
                part_sha = hashlib.sha256(chunk).hexdigest()
                part_path = f"/v1/teegen/jobs/{job_id}/worker/result-parts/{name}/{part_idx}"
                headers = {
                    "X-Attempt-ID": attempt_id,
                    "X-Part-SHA256": part_sha,
                    "Content-Type": "application/octet-stream",
                }
                last_exc: Exception | None = None
                last_status = 0
                for attempt in range(3):
                    try:
                        resp = scheduler_call(
                            "PUT",
                            part_path,
                            timeout=120.0,
                            content=chunk,
                            headers=headers,
                        )
                        last_status = resp.status_code
                        if resp.status_code < 400:
                            last_exc = None
                            break
                        if 400 <= resp.status_code < 500:
                            raise RunnerError(
                                f"result part upload rejected member={name} part={part_idx} status={resp.status_code}"
                            )
                    except httpx.TransportError as exc:
                        last_exc = exc
                    if attempt < 2:
                        time.sleep(0.5 * (attempt + 1))
                else:
                    detail = type(last_exc).__name__ if last_exc is not None else f"status={last_status}"
                    raise RunnerError(f"result part upload failed member={name} part={part_idx} {detail}")
                part_idx += 1
                if file_size == 0 or not chunk:
                    break

        result_parts[name] = {
            "part_count": part_idx,
            "bytes": file_size,
            "sha256": full_hasher.hexdigest(),
        }

    return inline_members, result_parts


def commit_job_result_with_retry(
    *,
    job_id: str,
    commit_body: Mapping[str, Any],
    scheduler_call: Callable[..., httpx.Response],
    max_attempts: int = 3,
    retry_delay_s: float = 1.0,
) -> httpx.Response:
    """Commit ``POST /v1/teegen/jobs/{job_id}/result`` with transient retry & idempotent 409 handling."""
    path = f"/v1/teegen/jobs/{job_id}/result"
    last_exc: Exception | None = None
    last_status = 0
    for attempt in range(max_attempts):
        try:
            resp = scheduler_call("POST", path, timeout=120.0, json_body=commit_body)
            last_status = resp.status_code
            if resp.status_code == 200:
                return resp
            if attempt > 0 and resp.status_code == 409:
                low = (resp.text or "").lower()
                if "already committed" in low or "already exists" in low:
                    return resp
            if 400 <= resp.status_code < 500:
                raise RunnerError(f"result commit failed status={resp.status_code}")
        except httpx.TransportError as exc:
            last_exc = exc
        if attempt + 1 < max_attempts:
            time.sleep(retry_delay_s * (attempt + 1))
    detail = type(last_exc).__name__ if last_exc is not None else f"status={last_status}"
    raise RunnerError(f"result commit failed {detail}")


@dataclass(frozen=True)
class RunnerPaths:
    job_dir: Path = Path("/dev/shm/job")
    in_dir: Path = Path("/dev/shm/job/in")
    out_shm_dir: Path = Path("/dev/shm/job/out")
    out_tmp_dir: Path = Path("/tmp/job_out")
    sealer_context_path: Path = Path("/dev/shm/job/sealer_context.json")
    sealer_sign_key_path: Path = Path("/dev/shm/job/.sealer_sign.key")
    enc_dir: Path = Path("/tmp/job_enc")
    work_dir: Path = Path("/tmp/job_work")
    attempt_dir: Path = Path("/tmp/job_attempt")
    vllm_uds_path: str = DEFAULT_UDS_PATH
    runtime_manifest_path: Path = Path(
        os.environ.get(
            "TEEGEN_RUNTIME_MANIFEST",
            "/opt/threadline/closed-pins.json",
        )
    )
    weights_dir: Path = Path(os.environ.get("TEEGEN_MODEL_PATH", "/opt/tl-artifacts/weights"))
    served_model_name: str = os.environ.get("TEEGEN_MODEL_NAME", DEFAULT_SERVED_MODEL_NAME)
    model_family: str = os.environ.get("TEEGEN_MODEL_FAMILY", "gemma4").strip().lower()


def _validate_scheduler_url(url: str) -> str:
    cleaned = url.strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme == "https" and parsed.netloc:
        return cleaned
    if (
        parsed.scheme == "http"
        and parsed.hostname in _LOOPBACK_HOSTS
        and not parsed.username
        and not parsed.password
    ):
        return cleaned
    raise RunnerError("scheduler_url must use https (or loopback http for local tests)")


def _metadata_get(
    path: str,
    *,
    metadata_transport: httpx.BaseTransport | None = None,
    timeout: float = 5.0,
) -> str | None:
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
            resp = client.get(path, headers=METADATA_HEADERS)
            if resp.status_code != 200:
                return None
            val = resp.text.strip()
            return val or None
    except httpx.HTTPError:
        return None


def discover_worker_target(
    *,
    metadata_transport: httpx.BaseTransport | None = None,
) -> Any:
    """Discover shared-pool worker target from GCE metadata (``tl-worker-mode == 'shared_pool'``)."""
    from .batch_supervisor import discover_worker_target as _discover_worker_target

    return _discover_worker_target(metadata_transport=metadata_transport)


def fetch_scheduler_identity_token(
    scheduler_url: str,
    *,
    metadata_transport: httpx.BaseTransport | None = None,
) -> str:
    """Fetch a GCE metadata OIDC identity token for ``scheduler_url``."""
    audience = _validate_scheduler_url(scheduler_url)
    token = _metadata_get(
        f"/instance/service-accounts/default/identity?audience={quote(audience, safe='')}&format=full",
        metadata_transport=metadata_transport,
    )
    if token:
        return token
    # For test harnesses, which have no metadata server. A worker's launch policy allows no environment override.
    env_token = os.environ.get("TL_SCHEDULER_BEARER_TOKEN", "").strip()
    if env_token:
        return env_token
    raise RunnerError("scheduler OIDC identity token unavailable")


def _write_private_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    if path.is_symlink():
        raise RunnerError("refusing to write symlink path")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
    except BaseException:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise


def _secure_unlink(path: Path) -> None:
    try:
        if path.is_file() and not path.is_symlink():
            size = path.stat().st_size
            with path.open("r+b") as f:
                remaining = size
                zero_chunk = b"\x00" * min(65536, max(1, size))
                while remaining > 0:
                    step = min(remaining, len(zero_chunk))
                    f.write(zero_chunk[:step])
                    remaining -= step
                f.flush()
        os.unlink(path)
    except OSError:
        pass


def _resolve_runtime_manifest_path(paths: RunnerPaths) -> Path:
    if paths.runtime_manifest_path.is_file():
        return paths.runtime_manifest_path
    alt = Path("/opt/threadline/runtime-manifest.json")
    if alt.is_file():
        return alt
    raise RunnerError("runtime-manifest.json missing")


def _gunzip_bounded(raw: bytes, *, max_bytes: int = MAX_DECOMPRESSED_BUNDLE_BYTES) -> bytes:
    if not raw.startswith(b"\x1f\x8b"):
        return raw
    import zlib

    dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
    chunks: list[bytes] = []
    total = 0
    pos = 0
    step = 1 << 20
    while pos < len(raw):
        out = dec.decompress(raw[pos : pos + step], max_bytes - total + 1)
        total += len(out)
        if total > max_bytes:
            raise RunnerError("decompressed bundle exceeds byte limit")
        if out:
            chunks.append(out)
        pos += step
    tail = dec.flush(max_bytes - total + 1)
    total += len(tail)
    if total > max_bytes:
        raise RunnerError("decompressed bundle exceeds byte limit")
    if tail:
        chunks.append(tail)
    return b"".join(chunks)


def _expand_within_job_limit(raw: bytes, room: int) -> bytes:
    """One bundle's content, if it fits the `room` the job has left; no more than that is ever expanded."""
    try:
        payload = _gunzip_bounded(raw, max_bytes=min(MAX_DECOMPRESSED_BUNDLE_BYTES, room))
    except RunnerError:
        if room >= MAX_DECOMPRESSED_BUNDLE_BYTES:
            raise
        raise RunnerError("job uploads too large") from None
    if len(payload) > room:          # an uncompressed bundle comes back as it is
        raise RunnerError("job uploads too large")
    return payload


def _stage_uploads_from_in_dir(in_dir: Path, uploads_dir: Path) -> list[Path]:
    """Move decrypted `.bin` bundles from `/dev/shm/job/in` to `/tmp/job_work/uploads/upload-*.jsonl`.

    The extraction refuses a job whose uploads are together over its limit. That limit is applied here too, before the bundle that would cross it
    is written: a small upload can expand to many times its size, and other people's builds use the same disk. On an error nothing stays staged."""
    uploads_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(uploads_dir, 0o700)

    try:
        for idx, src in enumerate(sorted(in_dir.glob("*.bin")) if in_dir.is_dir() else ()):
            if src.is_symlink() or not src.is_file():
                raise RunnerError("invalid decrypted bundle entry")
            stem = src.stem
            out_name = f"{stem}.jsonl" if stem.startswith("upload-") else f"upload-{idx:04d}-{stem}.jsonl"
            dst = uploads_dir / out_name
            others = sum(f.lstat().st_size for f in uploads_dir.glob("upload-*.jsonl") if f != dst)
            _write_private_bytes(dst, _expand_within_job_limit(src.read_bytes(), max(0, MAX_JOB_UPLOAD_BYTES - others)))
            _secure_unlink(src)
    except BaseException:
        for f in uploads_dir.glob("upload-*.jsonl"):
            _secure_unlink(f)
        raise
    existing = sorted(uploads_dir.glob("upload-*.jsonl"))
    if not existing:
        raise RunnerError("no decrypted upload bundles found")
    return existing


def _stage_prior_state_if_present(in_dir: Path, work_dir: Path) -> Path | None:
    prior_file = in_dir / "prior-graph-state.json"
    if not prior_file.exists():
        existing_dir = work_dir / "prior_state"
        return existing_dir if existing_dir.is_dir() and any(existing_dir.iterdir()) else None
    if prior_file.is_symlink() or not prior_file.is_file():
        raise RunnerError("invalid prior-graph-state.json")
    prior_dir = work_dir / "prior_state"
    prior_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    _write_private_bytes(prior_dir / "graph-state.json", prior_file.read_bytes())
    _secure_unlink(prior_file)
    return prior_dir


def _read_owner_metadata(upload_files: Sequence[Path]) -> tuple[str, str, int | None]:
    for path in upload_files:
        with path.open("r", encoding="utf-8") as f:
            for line in f:
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    obj = json.loads(stripped)
                except ValueError:
                    continue
                if isinstance(obj, Mapping) and obj.get("stream") == "meta" and isinstance(obj.get("record"), Mapping):
                    rec = obj["record"]
                    owner = str(rec.get("owner_name") or "").strip() or "Owner"
                    zone = str(rec.get("time_zone") or "").strip() or "America/Chicago"
                    birth_year = rec.get("owner_birth_year")
                    if "owner_birth_year" in rec and (type(birth_year) is not int or not 1 <= birth_year <= date.today().year):
                        raise RunnerError("invalid owner birth year")
                    return owner, zone, birth_year
    return "Owner", "America/Chicago", None


# ---- Model family ---------------------------------------------------------


def _resolve_model_family(paths: RunnerPaths) -> str:
    env_family = os.environ.get("TEEGEN_MODEL_FAMILY", "").strip().lower()
    if env_family:
        return env_family
    try:
        rm_path = _resolve_runtime_manifest_path(paths)
        manifest = json.loads(rm_path.read_bytes().decode("utf-8"))
        manifest_family = str(manifest.get("model_family") or "").strip().lower()
        if manifest_family:
            return manifest_family
    except Exception:
        pass
    return paths.model_family


# ---- Entry point ----------------------------------------------------------


def main(argv: Sequence[str] | None = None) -> int:
    """The image's entry point. Whoever starts the machine chooses the mode, so every mode that is left runs its jobs in the jail
    (`gen_perimeter.box`): the pool worker and the batch. A solo job (dropped) ran the extraction without one and is refused."""
    argparse.ArgumentParser(description="TEE generation worker").parse_args(argv)
    ignore_recipe_env()   # One recipe; no variable of the environment changes a setting
    from .batch_supervisor import discover_batch_target, discover_worker_target, orchestrate_batch, orchestrate_pool_worker

    if discover_worker_target() is not None:
        return orchestrate_pool_worker()
    if discover_batch_target() is not None:
        return orchestrate_batch()
    log.error("no worker or batch target: solo jobs are not run")
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
