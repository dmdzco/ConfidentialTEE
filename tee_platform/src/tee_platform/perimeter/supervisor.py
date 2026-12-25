"""Shared confidential IPC and orchestration primitives for a GPU batch supervisor.

Provides the parts a worker supervisor is built from: runtime-manifest and weights
verification, batch and scheduler discovery, scheduler calls with a fresh identity
token, heartbeats, private-pipe IPC for secrets and signing seeds, job output
confinement, bounded subprocess runs, the attested key release and decryption of
a batch (phase 1), and sealing, committing and scrubbing its results (phase 3).

This module runs no unjailed production work: ``orchestrate_batch`` and ``main``
always fail closed, and ``run_batch_phase2`` / ``run_batch_supervisor`` fail closed
unless a test transport is injected. A production worker runs extraction and the
model server inside the jails of ``tee_platform.perimeter.jail`` and
``tee_platform.perimeter.server_jail``.
"""
from __future__ import annotations

import argparse
import base64
import gc
import hashlib
import json
import logging
import os
import re
import secrets
import select
import signal
import struct
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import quote, urlparse

import httpx

from ..core.contracts import (
    JobExecutionContext,
    ModelSpec,
    WorkloadPlugin,
    load_model_spec,
    load_workload_plugin,
)
from ..core.crypto import (
    AttestationDomainSpec,
    DEFAULT_DOMAIN_SPEC,
    ISOLATION_PROFILE_SHARED_TEE,
    ISOLATION_PROFILE_SINGLE_TENANT,
    SIG_DOMAIN_BATCH_RELEASE_V2,
    batch_leaf_doc,
    batch_leaf_hash,
    batch_merkle_root,
    broker_release_aad,
    canonical_json,
    compute_batch_commitment,
    compute_batch_worker_eat_nonces,
    ed25519_private_seed,
    generate_ed25519_keypair,
    generate_x25519_keypair,
    open_broker_job_release,
    open_input_bundle,
    resolve_domain_spec,
    seal_job_outputs,
    verify_broker_message,
)
from ..core.hardening import (
    LAUNCHER_SOCKET,
    directory_digest_sha256,
    harden_process,
    install_logging_policy,
    request_launcher_oidc_token,
    secure_scrub_tree,
    strip_proxy_env,
    strip_proxy_env_in_place,
    write_private_bytes,
    zeroize_bytearray,
)
from .stage_telemetry import (
    STAGE_TELEMETRY_FILENAME,
    read_sanitized_stage_telemetry,
    unlink_stale_sidecar,
)
from .vllm import (
    DEFAULT_VLLM_STARTUP_TIMEOUT_SECONDS,
    GlobalFairQueue,
    JobScopedVLLMProxy,
    proxy_auth_token_context,
    run_vllm_structured_smoke,
    scrape_vllm_prefix_cache_metrics,
)

log = logging.getLogger("tee_platform.supervisor")

METADATA_BASE_URL = "http://metadata.google.internal/computeMetadata/v1"
METADATA_HEADERS = {"Metadata-Flavor": "Google"}
SUPERVISOR_VLLM_UDS = "/dev/shm/tl-model-server/server.sock"      # alone in its folder: the model server's jail holds that folder
_FORBIDDEN_ENDPOINT_ENV_VARS = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "OPENAI_BASE_URL",
    "VLLM_BASE_URL",
)


def _assert_local_vllm_uds_only(uds_path: str) -> None:
    """Fail closed if proxy/external endpoint env vars or non-UDS targets appear before workload execution."""
    cleaned = uds_path.strip()
    if (
        not cleaned
        or "://" in cleaned
        or cleaned.lower().startswith(("http:", "https:", "tcp:"))
    ):
        raise BatchSupervisorError("model endpoint must be a local UDS socket path")
    for key in _FORBIDDEN_ENDPOINT_ENV_VARS:
        if os.environ.get(key, "").strip():
            raise BatchSupervisorError(f"forbidden external model/proxy env var set: {key}")

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class BatchSupervisorError(RuntimeError):
    """Fixed-text batch supervisor failure; never echoes PII or keys."""


_CHILD_STRIPPED_ENV_KEYS: tuple[str, ...] = (
    "TL_SCHEDULER_BEARER_TOKEN",
    "TEE_SCHEDULER_BEARER_TOKEN",
    "TL_SCHEDULER_OPERATOR_TOKEN",
    "TEE_SCHEDULER_OPERATOR_TOKEN",
    "TL_KEY_BROKER_RELAY_TOKEN",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "TL_VLLM_PROXY_TOKEN",
    "TEE_VLLM_PROXY_TOKEN",
)


def _sanitize_child_env(base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return a clean environment for isolated extraction children (no proxies or service tokens)."""
    env = strip_proxy_env(base_env)
    for key in _CHILD_STRIPPED_ENV_KEYS:
        env.pop(key, None)
    return env


def _resolve_confined_job_out_dir(
    batch_root: Path,
    job_id: str,
    candidate: str | Path | None = None,
    *,
    allow_work_root: bool = False,
) -> Path:
    """Resolve and strictly confine a job's output directory inside non-symlink ``batch_root/job_id/work[/out]``.

    Refuses symlinks, parent traversal (``..``), cross-tenant sibling paths, or any path outside
    the job's own ``work`` directory so a compromised child can never redirect sealing to another
    tenant's outputs.
    """
    _validate_safe_id(job_id, "job_id")
    job_dir = Path(batch_root) / job_id
    work_dir = job_dir / "work"
    canonical_out = work_dir / "out"
    if job_dir.is_symlink() or work_dir.is_symlink() or not work_dir.is_dir():
        raise BatchSupervisorError("job work directory invalid or symlink")
    work_real = work_dir.resolve(strict=True)

    if candidate is None:
        if canonical_out.is_symlink():
            raise BatchSupervisorError("job output directory must not be a symlink")
        if canonical_out.is_dir():
            out_real = canonical_out.resolve(strict=True)
            if out_real != work_real / "out":
                raise BatchSupervisorError("job output directory escapes work confinement")
            return out_real
        if allow_work_root:
            return work_real
        raise BatchSupervisorError("job output directory missing")

    cand_str = str(candidate).strip()
    if not cand_str:
        raise BatchSupervisorError("job output directory empty")
    cand_path = Path(cand_str)
    if ".." in cand_path.parts:
        raise BatchSupervisorError("job output directory escapes work confinement")
    if cand_path.is_symlink() or not cand_path.is_dir():
        raise BatchSupervisorError("job output directory invalid or symlink")
    cand_real = cand_path.resolve(strict=True)
    try:
        rel = cand_real.relative_to(work_real)
    except ValueError:
        raise BatchSupervisorError("job output directory escapes work confinement") from None
    cur = work_dir
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            raise BatchSupervisorError("job output directory contains symlink")
    if not allow_work_root:
        if canonical_out.is_symlink() or not canonical_out.is_dir():
            raise BatchSupervisorError("job output directory invalid or symlink")
        expected_out_real = canonical_out.resolve(strict=True)
        if cand_real != expected_out_real:
            raise BatchSupervisorError("job output directory escapes canonical out_dir")
    return cand_real


def _prepare_secret_pipe(secret_value: str) -> int:
    """Create a private pipe pre-loaded with a small secret (e.g. per-job proxy token) and return read fd."""
    raw = secret_value.encode("utf-8")
    if not raw or len(raw) > 512:
        raise BatchSupervisorError("invalid pipe secret length")
    r_fd, w_fd = os.pipe()
    try:
        view = memoryview(raw)
        written = 0
        while written < len(view):
            n = os.write(w_fd, view[written:])
            if n <= 0:
                raise OSError("short write to secret pipe")
            written += n
    except BaseException:
        try:
            os.close(r_fd)
        except OSError:
            pass
        raise
    finally:
        try:
            os.close(w_fd)
        except OSError:
            pass
    return r_fd


def _read_secret_fd(fd: int, *, max_bytes: int = 512) -> str:
    """Read a short secret from a private pipe fd, close fd, and zeroize the staging buffer."""
    buf = bytearray()
    try:
        while len(buf) <= max_bytes:
            chunk = os.read(fd, (max_bytes + 1) - len(buf))
            if not chunk:
                break
            buf.extend(chunk)
        if not buf or len(buf) > max_bytes:
            raise BatchSupervisorError("invalid secret pipe payload")
        return bytes(buf).decode("utf-8").strip()
    finally:
        zeroize_bytearray(buf)
        try:
            os.close(fd)
        except OSError:
            pass


class WorkerHeartbeat:
    """Background daemon heartbeat thread reporting worker liveness across all batch phases."""

    def __init__(
        self,
        *,
        scheduler_call: Callable[..., httpx.Response],
        batch_id: str,
        attempt_id: str = "",
        phase: str | None = None,
        interval_s: float = 60.0,
        path_template: str = "/v1/batches/{batch_id}/worker/heartbeat",
    ) -> None:
        self._scheduler_call = scheduler_call
        self._batch_id = batch_id
        self._attempt_id = attempt_id
        self._phase = phase
        self._interval = max(0.05, float(interval_s))
        self._path = path_template.format(batch_id=batch_id)
        self._state_lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def set_phase(self, phase: str | None) -> None:
        with self._state_lock:
            self._phase = phase

    def set_attempt_id(self, attempt_id: str) -> None:
        with self._state_lock:
            self._attempt_id = attempt_id

    def send_once(self) -> None:
        with self._state_lock:
            attempt_id = self._attempt_id
            phase = self._phase
        body: dict[str, Any] = {}
        if attempt_id:
            body["attempt_id"] = attempt_id
        if phase:
            body["phase"] = phase
        try:
            self._scheduler_call(
                "POST",
                self._path,
                timeout=15.0,
                json_body=body or None,
            )
        except Exception:
            pass

    def _run(self) -> None:
        while not self._stop.wait(self._interval):
            self.send_once()

    def __enter__(self) -> "WorkerHeartbeat":
        self._thread = threading.Thread(target=self._run, name="tee-worker-heartbeat", daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)


def _validate_safe_id(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _SAFE_ID_RE.fullmatch(value) or value in {".", ".."}:
        raise BatchSupervisorError(f"invalid {label}")
    return value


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
    raise BatchSupervisorError("scheduler_url must use https (or loopback http for local tests)")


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


def discover_batch_target(
    *,
    metadata_transport: httpx.BaseTransport | None = None,
) -> tuple[str, str] | None:
    """Return ``(batch_id, scheduler_url)`` from GCE metadata or ``TEE_BATCH_ID``/``TEE_SCHEDULER_URL``."""
    batch_id = _metadata_get(
        "/instance/attributes/tee-batch-id",
        metadata_transport=metadata_transport,
    ) or (os.environ.get("TEE_BATCH_ID", "").strip() or None)
    if not batch_id:
        return None
    scheduler_url = _metadata_get(
        "/instance/attributes/tee-scheduler-url",
        metadata_transport=metadata_transport,
    ) or (os.environ.get("TEE_SCHEDULER_URL", "").strip() or None)
    if not scheduler_url:
        raise BatchSupervisorError("missing tee-scheduler-url for batch mode")
    return _validate_safe_id(batch_id, "batch_id"), _validate_scheduler_url(scheduler_url)


def fetch_scheduler_identity_token(
    scheduler_url: str,
    *,
    metadata_transport: httpx.BaseTransport | None = None,
) -> str:
    """Fetch a fresh GCE metadata OIDC identity token for ``scheduler_url``."""
    audience = _validate_scheduler_url(scheduler_url)
    token = _metadata_get(
        f"/instance/service-accounts/default/identity?audience={quote(audience, safe='')}&format=full",
        metadata_transport=metadata_transport,
    )
    if token:
        return token
    env_token = os.environ.get("TEE_SCHEDULER_BEARER_TOKEN", "").strip()
    if env_token:
        return env_token
    raise BatchSupervisorError("scheduler OIDC identity token unavailable")


def _make_scheduler_client(
    scheduler_url: str,
    bearer_token: str,
    *,
    scheduler_transport: httpx.BaseTransport | None = None,
    timeout: float = 120.0,
) -> httpx.Client:
    kwargs: dict[str, Any] = {
        "base_url": _validate_scheduler_url(scheduler_url),
        "timeout": timeout,
        "trust_env": False,
        "follow_redirects": False,
        "headers": {"Authorization": f"Bearer {bearer_token}"},
    }
    if scheduler_transport is not None:
        kwargs["transport"] = scheduler_transport
    return httpx.Client(**kwargs)


def verify_runtime_and_weights(
    *,
    runtime_manifest_path: Path,
    weights_dir: Path,
    expected_runtime_manifest_sha256: str | None = None,
) -> tuple[dict[str, Any], bytes, str]:
    """Verify runtime manifest and baked weights SHA-256s before attestation."""
    if runtime_manifest_path.is_symlink() or not runtime_manifest_path.is_file():
        raise BatchSupervisorError("runtime manifest missing or invalid")
    raw = runtime_manifest_path.read_bytes()
    manifest_hash_bytes = hashlib.sha256(raw).digest()
    manifest_hash_hex = manifest_hash_bytes.hex()
    if expected_runtime_manifest_sha256 is not None and manifest_hash_hex != expected_runtime_manifest_sha256:
        raise BatchSupervisorError("runtime manifest SHA-256 mismatch")

    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BatchSupervisorError("runtime manifest is not valid JSON") from exc
    if not isinstance(manifest, dict):
        raise BatchSupervisorError("runtime manifest must be a JSON object")

    expected_weights_hash = manifest.get("weights_hash")
    if not isinstance(expected_weights_hash, str) or not expected_weights_hash.startswith("sha256:"):
        raise BatchSupervisorError("runtime manifest missing pinned weights_hash")

    try:
        actual_weights_hash = directory_digest_sha256(weights_dir)
    except ValueError as exc:
        raise BatchSupervisorError("baked weights directory verification failed") from exc
    if actual_weights_hash != expected_weights_hash:
        raise BatchSupervisorError("baked weights SHA-256 mismatch")

    return manifest, manifest_hash_bytes, "sha256:" + manifest_hash_hex


def _discover_image_digest(
    manifest_doc: Mapping[str, Any],
    *,
    launcher_socket: str = LAUNCHER_SOCKET,
    audience: str = DEFAULT_DOMAIN_SPEC.batch_worker_audience,
) -> str:
    for candidate in (
        manifest_doc.get("image_digest"),
        os.environ.get("TEE_IMAGE_DIGEST"),
    ):
        if isinstance(candidate, str) and _SHA256_DIGEST_RE.fullmatch(candidate):
            return candidate
    try:
        token = request_launcher_oidc_token(
            audience=audience,
            nonces=[hashlib.sha256(b"image-digest-probe").hexdigest()],
            socket_path=launcher_socket,
            timeout=10.0,
        )
        parts = token.decode("utf-8").split(".")
        if len(parts) == 3:
            pad = "=" * (-len(parts[1]) % 4)
            claims = json.loads(base64.urlsafe_b64decode(parts[1] + pad))
            digest = ((claims.get("submods") or {}).get("container") or {}).get("image_digest")
            if isinstance(digest, str) and _SHA256_DIGEST_RE.fullmatch(digest):
                return digest
    except Exception:
        pass
    raise BatchSupervisorError("container image_digest unavailable")


def resolve_model_spec(
    *,
    model_spec: ModelSpec | None = None,
    model_profile: str | None = None,
    model_config_path: Path | None = None,
    weights_dir: Path | None = None,
) -> ModelSpec:
    """Resolve a ``ModelSpec`` from explicit instance, ``TEE_MODEL_PROFILE``, or ``TEE_MODEL_CONFIG``.

    A spec with a ``_discover_loras`` method is shown ``weights_dir`` so it can pick up optional extra adapters.
    """
    if model_spec is not None:
        if weights_dir is not None and hasattr(model_spec, "_discover_loras"):
            model_spec._discover_loras(Path(weights_dir))
        return model_spec
    profile = (model_profile or os.environ.get("TEE_MODEL_PROFILE", "")).strip()
    cfg_raw = os.environ.get("TEE_MODEL_CONFIG", "").strip()
    cfg_path = model_config_path or (Path(cfg_raw) if cfg_raw else None)

    if not profile and cfg_path is None:
        raise BatchSupervisorError("TEE_MODEL_PROFILE or TEE_MODEL_CONFIG is required")
    model = load_model_spec(profile, config_path=cfg_path)
    if weights_dir is not None and hasattr(model, "_discover_loras"):
        model._discover_loras(Path(weights_dir))
    return model


def resolve_workload_plugin(
    *,
    workload_plugin: WorkloadPlugin | None = None,
    plugin_spec: str | None = None,
) -> WorkloadPlugin:
    """Resolve a ``WorkloadPlugin`` from explicit instance or ``TEE_WORKLOAD_PLUGIN``."""
    if workload_plugin is not None:
        return workload_plugin
    spec = (plugin_spec or os.environ.get("TEE_WORKLOAD_PLUGIN", "")).strip()
    if not spec:
        raise BatchSupervisorError("TEE_WORKLOAD_PLUGIN is required")
    return load_workload_plugin(spec)


def _request_batch_oidc_token(
    nonces: list[str],
    *,
    domain_spec: AttestationDomainSpec,
    socket_path: str = LAUNCHER_SOCKET,
) -> str:
    try:
        tok = request_launcher_oidc_token(
            audience=domain_spec.batch_worker_audience,
            nonces=nonces,
            socket_path=socket_path,
            timeout=15.0,
        )
        return tok.decode("utf-8")
    except Exception as exc:
        raise BatchSupervisorError("failed to acquire batch CS OIDC token") from exc


BATCH_STATE_FILENAME = "batch_state.json"
SEAL_KEY_FILENAME = ".sealer_sign.key"
BATCH_HEADER_SCHEMA_V2 = "tl.broker-release-batch/v2"
_ED25519_SEED_LEN = 32
IPC_FRAME_MAGIC = b"TEEIPC1\x00"
MAX_IPC_FRAME_BYTES = 1024 * 1024


def _write_ipc_frame(fd: int, payload: bytes | bytearray, *, timeout_s: float = 30.0) -> None:
    """Write a versioned length-prefixed bounded IPC frame to ``fd`` and close ``fd``."""
    if len(payload) > MAX_IPC_FRAME_BYTES:
        try:
            os.close(fd)
        except OSError:
            pass
        raise BatchSupervisorError("ipc frame exceeds maximum size")
    frame = bytearray(IPC_FRAME_MAGIC)
    frame.extend(struct.pack(">I", len(payload)))
    frame.extend(payload)
    deadline = time.monotonic() + max(0.1, timeout_s)
    written = 0
    try:
        view = memoryview(frame)
        while written < len(view):
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise BatchSupervisorError("ipc frame write timed out")
            _r, w, _x = select.select([], [fd], [], min(1.0, rem))
            if not w:
                continue
            n = os.write(fd, view[written:])
            if n <= 0:
                raise BatchSupervisorError("short write to ipc pipe")
            written += n
    finally:
        zeroize_bytearray(frame)
        try:
            os.close(fd)
        except OSError:
            pass


def _read_ipc_frame(
    fd: int, *, max_bytes: int = MAX_IPC_FRAME_BYTES, timeout_s: float = 30.0
) -> bytearray:
    """Read an exact versioned length-prefixed IPC frame to EOF from ``fd`` and close ``fd``."""
    deadline = time.monotonic() + max(0.1, timeout_s)
    raw = bytearray()
    header_len = len(IPC_FRAME_MAGIC) + 4
    expected_total: int | None = None
    try:
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise BatchSupervisorError("ipc frame read timed out")
            r, _w, _x = select.select([fd], [], [], min(1.0, rem))
            if not r:
                continue
            limit = (expected_total + 1 - len(raw)) if expected_total is not None else 65536
            chunk = os.read(fd, max(1, min(65536, limit)))
            if not chunk:
                break
            raw.extend(chunk)
            if expected_total is None and len(raw) >= header_len:
                if bytes(raw[: len(IPC_FRAME_MAGIC)]) != IPC_FRAME_MAGIC:
                    raise BatchSupervisorError("ipc frame magic mismatch")
                body_len = struct.unpack(">I", raw[len(IPC_FRAME_MAGIC) : header_len])[0]
                if body_len > max_bytes:
                    raise BatchSupervisorError("ipc frame length exceeds bound")
                expected_total = header_len + body_len
            if expected_total is not None and len(raw) > expected_total:
                raise BatchSupervisorError("ipc frame trailing bytes")
        if expected_total is None or len(raw) != expected_total:
            raise BatchSupervisorError("ipc frame truncated before EOF")
        return bytearray(raw[header_len:])
    finally:
        zeroize_bytearray(raw)
        try:
            os.close(fd)
        except OSError:
            pass


def _write_seed_fd(fd: int, data: bytes | bytearray) -> None:
    """Write ``data`` completely to private pipe ``fd`` and close ``fd``."""
    view = memoryview(data)
    written = 0
    try:
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write to seed pipe")
            written += n
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _read_seed_fd(fd: int, *, max_bytes: int = _ED25519_SEED_LEN) -> bytearray:
    """Read up to ``max_bytes + 1`` bytes from private pipe ``fd`` into a bytearray and close ``fd``."""
    buf = bytearray()
    try:
        while len(buf) <= max_bytes:
            chunk = os.read(fd, (max_bytes + 1) - len(buf))
            if not chunk:
                break
            buf.extend(chunk)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    return buf


def _make_scheduler_call(
    base_url: str,
    *,
    metadata_transport: httpx.BaseTransport | None,
    scheduler_transport: httpx.BaseTransport | None,
) -> Callable[..., httpx.Response]:
    def _scheduler_call(
        method: str,
        path: str,
        *,
        timeout: float = 120.0,
        json_body: Any = None,
    ) -> httpx.Response:
        # GCE metadata OIDC identity tokens expire after 60 minutes; fetch a fresh token
        # per scheduler interaction and retry once on 401 so multi-hour batches succeed.
        resp: httpx.Response | None = None
        for attempt in range(2):
            fresh_token = fetch_scheduler_identity_token(base_url, metadata_transport=metadata_transport)
            with _make_scheduler_client(
                base_url, fresh_token, scheduler_transport=scheduler_transport, timeout=timeout
            ) as sched:
                resp = sched.request(method, path, json=json_body)
            if resp.status_code != 401 or attempt == 1:
                return resp
        assert resp is not None
        return resp

    return _scheduler_call


def _enforce_tenancy(jobs: Sequence[Mapping[str, Any]], *, allow_multi_tenant: bool) -> int:
    """Count tenants; with ``allow_multi_tenant=False`` fail closed BEFORE any key release on a mix.

    Multi-tenant batches are allowed by default because the Key-Broker enforces attested
    per-grant ``cobatch`` consent; strict single-tenant callers pass ``allow_multi_tenant=False``.
    """
    tenants = {str(j.get("tenant_id")) for j in jobs}
    if len(tenants) > 1 and not allow_multi_tenant:
        raise BatchSupervisorError("batch must be single-tenant")
    return len(tenants)


def _write_batch_state(batch_root: Path, state: Mapping[str, Any]) -> None:
    write_private_bytes(
        batch_root / BATCH_STATE_FILENAME,
        json.dumps(state, sort_keys=True, separators=(",", ":")).encode("utf-8"),
    )


def _read_batch_state(batch_root: Path) -> dict[str, Any] | None:
    p = batch_root / BATCH_STATE_FILENAME
    if not p.is_file() or p.is_symlink():
        return None
    return json.loads(p.read_text(encoding="utf-8"))


def _runtime_paths(runtime_manifest_path: Path | None, weights_dir: Path | None) -> tuple[Path, Path]:
    rm_path = runtime_manifest_path or Path(
        os.environ.get("TEE_RUNTIME_MANIFEST", "/opt/tee-platform/runtime-manifest.json")
    )
    w_dir = weights_dir or Path(os.environ.get("TEE_WEIGHTS_DIR", "/opt/tee-platform/weights"))
    return rm_path, w_dir


# ---- Phase 1: key release + decrypt (all keys die here) -------------------


def run_batch_phase1(
    *,
    batch_id: str,
    scheduler_url: str,
    model_spec: ModelSpec | None = None,
    model_profile: str | None = None,
    model_config_path: Path | None = None,
    broker_ed25519_pub_b64: str | None = None,
    batch_root_dir: Path = Path("/tmp/tee-batch"),
    runtime_manifest_path: Path | None = None,
    weights_dir: Path | None = None,
    domain_spec: AttestationDomainSpec | str | None = None,
    metadata_transport: httpx.BaseTransport | None = None,
    scheduler_transport: httpx.BaseTransport | None = None,
    attest_fn: Callable[[list[str]], str] | None = None,
    fail_closed_hardening: bool = False,
    allow_multi_tenant: bool = True,
    seed_out_fd: int | None = None,
    seed_out_buf: bytearray | None = None,
) -> dict[str, Any]:
    """Phase 1: attest, verify Broker v2 batch release, decrypt inputs, emit Ed25519 seed in memory.

    On return ``worker_x25519_priv``, private key objects, DEKs, and the local seed buffer are
    wiped/dropped. ZERO ``.sealer_sign.key`` file is written to disk in Phase 1 — the 32-byte
    Ed25519 signing seed is passed solely to the parent orchestrator via ``seed_out_fd`` (private
    OS pipe) or ``seed_out_buf`` (in-process driver) so Phase 2 sees zero signing key material on
    disk or in RAM.
    """
    if fail_closed_hardening:
        harden_process(fail_closed=True)
    strip_proxy_env_in_place()
    install_logging_policy(("tee_platform.supervisor", "tee_platform.perimeter.supervisor"))
    os.umask(0o077)

    _validate_safe_id(batch_id, "batch_id")
    base_url = _validate_scheduler_url(scheduler_url)
    resolved_domain = resolve_domain_spec(domain_spec)
    resolved_model = resolve_model_spec(
        model_spec=model_spec, model_profile=model_profile, model_config_path=model_config_path
    )
    _scheduler_call = _make_scheduler_call(
        base_url, metadata_transport=metadata_transport, scheduler_transport=scheduler_transport
    )

    rm_path, w_dir = _runtime_paths(runtime_manifest_path, weights_dir)
    manifest_doc, rm_hash_bytes, _rm_digest = verify_runtime_and_weights(
        runtime_manifest_path=rm_path,
        weights_dir=w_dir,
    )
    rm_hash_hex = rm_hash_bytes.hex()
    weights_hash = str(manifest_doc["weights_hash"])
    if resolved_model.weights_hash is not None and resolved_model.weights_hash != weights_hash:
        raise BatchSupervisorError("ModelSpec.weights_hash disagrees with runtime manifest")
    image_digest = _discover_image_digest(manifest_doc, audience=resolved_domain.batch_worker_audience)

    batch_root = Path(batch_root_dir)
    if batch_root.exists():
        secure_scrub_tree(batch_root)
    batch_root.mkdir(parents=True, mode=0o700, exist_ok=True)

    worker_ed_seed_buf = bytearray()
    worker_x_priv = None
    worker_ed_priv = None
    key_buf = bytearray()
    seed_fd_closed = False
    try:
        # 1-3. Fetch batch descriptor, download encrypted bundles, attest, and release.
        # Retry once if the broker shrunk the unreleased reservation (409 batch_membership_changed).
        job_specs_by_id: dict[str, dict[str, Any]] = {}
        encrypted_bundles: dict[str, dict[str, bytes]] = {}
        attempt_id = ""
        pinned_broker_pub = b""
        broker_boot_id = ""
        batch_commitment = ""
        jobs: list[dict[str, Any]] = []
        worker_jwt_bytes = b""
        worker_jwt_sha = ""
        worker_ed_pub_b64 = ""
        release_doc: dict[str, Any] = {}

        for membership_attempt in range(2):
            b_resp = _scheduler_call("GET", f"/v1/batches/{batch_id}/worker/batch", timeout=120.0)
            if b_resp.status_code != 200:
                raise BatchSupervisorError(f"failed to fetch batch status={b_resp.status_code}")
            batch_doc = b_resp.json()

            attempt_id = _validate_safe_id(batch_doc["attempt_id"], "attempt_id")
            reservation_wrap = batch_doc["reservation"]
            res_body = reservation_wrap["reservation"]
            res_sig_b64 = reservation_wrap["signature_b64"]
            pinned_broker_pub_b64 = broker_ed25519_pub_b64 or str(res_body["broker_ed25519_pub_b64"])
            pinned_broker_pub = base64.b64decode(pinned_broker_pub_b64.encode("ascii"), validate=True)
            if str(res_body["broker_ed25519_pub_b64"]) != pinned_broker_pub_b64:
                raise BatchSupervisorError("broker Ed25519 pubkey mismatch")
            verify_broker_message(
                resolved_domain.sig_domain_batch_reserve, res_body, res_sig_b64, pinned_broker_pub
            )
            if str(res_body["batch_id"]) != batch_id or str(res_body["attempt_id"]) != attempt_id:
                raise BatchSupervisorError("batch reservation identity mismatch")
            broker_boot_id = _validate_safe_id(res_body["broker_boot_id"], "broker_boot_id")
            broker_nonce_32b = base64.b64decode(str(res_body["broker_nonce_b64"]).encode("ascii"), validate=True)
            batch_commitment = str(res_body["batch_commitment"])
            jobs = list(batch_doc["jobs"])
            if sorted(j["job_id"] for j in jobs) != sorted(res_body["job_ids"]):
                raise BatchSupervisorError("batch jobs differ from signed reservation")
            _enforce_tenancy(jobs, allow_multi_tenant=allow_multi_tenant)

            # 2. Download encrypted bundles per job & check SHA-256 against declared metadata.
            next_specs: dict[str, dict[str, Any]] = {}
            next_bundles: dict[str, dict[str, bytes]] = {}
            for j in jobs:
                jid = _validate_safe_id(j["job_id"], "job_id")
                next_specs[jid] = j
                if jid in encrypted_bundles:
                    next_bundles[jid] = encrypted_bundles[jid]
                    continue
                next_bundles[jid] = {}
                uploaded_meta = j.get("uploaded_bundles") or {}
                for bid in j["bundle_ids"]:
                    _validate_safe_id(bid, "bundle_id")
                    br = _scheduler_call("GET", f"/v1/jobs/{jid}/worker/bundles/{bid}", timeout=180.0)
                    if br.status_code != 200:
                        raise BatchSupervisorError(f"bundle download failed job={jid}")
                    raw_b = br.content
                    meta_entry = uploaded_meta.get(bid)
                    if isinstance(meta_entry, Mapping) and "sha256" in meta_entry:
                        if hashlib.sha256(raw_b).hexdigest() != str(meta_entry["sha256"]).lower():
                            raise BatchSupervisorError(f"bundle sha256 mismatch job={jid}")
                    next_bundles[jid][bid] = raw_b
            job_specs_by_id = next_specs
            encrypted_bundles = next_bundles

            # 3. Generate ephemeral worker keys, attest, and request batch key release.
            zeroize_bytearray(worker_ed_seed_buf)
            worker_x_priv, worker_x_pub = generate_x25519_keypair()
            worker_ed_priv, worker_ed_pub = generate_ed25519_keypair()
            worker_ed_seed_buf = bytearray(ed25519_private_seed(worker_ed_priv))
            worker_x_pub_b64 = base64.b64encode(worker_x_pub).decode("ascii")
            worker_ed_pub_b64 = base64.b64encode(worker_ed_pub).decode("ascii")

            nonces = compute_batch_worker_eat_nonces(
                broker_nonce_32b=broker_nonce_32b,
                broker_boot_id=broker_boot_id,
                worker_x25519_pub_32b=worker_x_pub,
                worker_ed25519_pub_32b=worker_ed_pub,
                batch_id=batch_id,
                attempt_id=attempt_id,
                batch_commitment_hex=batch_commitment,
                runtime_manifest_hash_hex=rm_hash_hex,
                domain_spec=resolved_domain,
            )
            oidc_jwt = (
                attest_fn(nonces)
                if attest_fn is not None
                else _request_batch_oidc_token(nonces, domain_spec=resolved_domain)
            )
            worker_jwt_bytes = oidc_jwt.encode("utf-8")
            worker_jwt_sha = hashlib.sha256(worker_jwt_bytes).hexdigest()

            rel_resp = _scheduler_call(
                "POST",
                f"/v1/batches/{batch_id}/worker/release",
                timeout=120.0,
                json_body={
                    "attempt_id": attempt_id,
                    "oidc_jwt": oidc_jwt,
                    "worker_x25519_pub_b64": worker_x_pub_b64,
                    "worker_ed25519_pub_b64": worker_ed_pub_b64,
                    "runtime_manifest_hash_hex": rm_hash_hex,
                    "image_digest": image_digest,
                    "weights_hash": weights_hash,
                },
            )
            if rel_resp.status_code == 200:
                release_doc = rel_resp.json()
                break
            if rel_resp.status_code == 409 and membership_attempt == 0:
                try:
                    detail = str((rel_resp.json() or {}).get("detail") or "")
                except Exception:
                    detail = ""
                if detail == "batch_membership_changed":
                    log.info("batch_membership_changed_retry batch_id=%s", batch_id)
                    continue
            raise BatchSupervisorError(f"batch key release failed status={rel_resp.status_code}")

        # 4. Verify Broker v2 batch header signature BEFORE opening any envelope.
        batch_header = release_doc["batch_header"]
        verify_broker_message(
            SIG_DOMAIN_BATCH_RELEASE_V2,
            batch_header,
            release_doc["batch_header_signature_b64"],
            pinned_broker_pub,
        )
        if (
            batch_header.get("schema") != BATCH_HEADER_SCHEMA_V2
            or str(batch_header["batch_id"]) != batch_id
            or str(batch_header["attempt_id"]) != attempt_id
            or str(batch_header["batch_commitment"]) != batch_commitment
            or str(batch_header["broker_boot_id"]) != broker_boot_id
            or str(batch_header["worker_jwt_sha256"]) != worker_jwt_sha
            or str(batch_header["worker_ed25519_pub_b64"]) != worker_ed_pub_b64
        ):
            raise BatchSupervisorError("batch release header verification failed")

        envelopes = list(release_doc["job_envelopes"])
        recomputed_commit = compute_batch_commitment(
            batch_id=batch_id,
            attempt_id=attempt_id,
            job_specs=envelopes,
        )
        if recomputed_commit != batch_commitment:
            raise BatchSupervisorError("released job envelopes mismatch batch_commitment")

        # v2 header: signed tenancy/isolation claims + Merkle root over released envelopes.
        n_tenants = len({str(e["tenant_id"]) for e in envelopes})
        if (
            int(batch_header.get("n_jobs", -1)) != len(envelopes)
            or int(batch_header.get("n_jobs", -1)) != len(jobs)
            or int(batch_header.get("n_tenants", -1)) != n_tenants
        ):
            raise BatchSupervisorError("batch release header tenancy mismatch")
        if n_tenants > 1 and not allow_multi_tenant:
            raise BatchSupervisorError("batch must be single-tenant")
        isolation_profile = ISOLATION_PROFILE_SINGLE_TENANT if n_tenants == 1 else ISOLATION_PROFILE_SHARED_TEE
        if str(batch_header.get("isolation_profile")) != isolation_profile:
            raise BatchSupervisorError("batch release isolation_profile mismatch")
        leaf_hashes = []
        for env in sorted(envelopes, key=lambda e: str(e["job_id"])):
            sealed_raw = base64.b64decode(env["sealed_key_release_b64"].encode("ascii"), validate=True)
            if hashlib.sha256(sealed_raw).hexdigest() != str(env["envelope_sha256"]):
                raise BatchSupervisorError("released envelope sha256 mismatch")
            leaf_hashes.append(
                batch_leaf_hash(
                    batch_leaf_doc(
                        job_id=str(env["job_id"]),
                        tenant_id=str(env["tenant_id"]),
                        grant_id=str(env["grant_id"]),
                        grant_digest=str(env["grant_digest"]),
                        released_envelope_sha256=str(env["envelope_sha256"]),
                    )
                )
            )
        if batch_merkle_root(leaf_hashes).hex() != str(batch_header.get("batch_merkle_root")):
            raise BatchSupervisorError("batch merkle root mismatch")

        # 5. Decrypt all jobs into isolated per-job dirs and zeroize DEKs.
        job_records: list[dict[str, Any]] = []
        for env in envelopes:
            jid = _validate_safe_id(env["job_id"], "job_id")
            spec = job_specs_by_id[jid]
            aad_expected = broker_release_aad(
                broker_boot_id=broker_boot_id,
                batch_id=batch_id,
                attempt_id=attempt_id,
                batch_commitment_hex=batch_commitment,
                job_id=jid,
                tenant_id=spec["tenant_id"],
                grant_id=spec["grant_id"],
                grant_digest_hex=env["grant_digest"],
                input_manifest_sha256=spec["input_manifest_sha256"],
                seq=int(spec["seq"]),
                prev_manifest_hash=spec["prev_manifest_hash"],
                worker_jwt_sha256=worker_jwt_sha,
                worker_ed25519_pub_b64=worker_ed_pub_b64,
            )
            if env["aad_json"].encode("utf-8") != aad_expected:
                raise BatchSupervisorError(f"job aad mismatch job={jid}")

            sealed = base64.b64decode(env["sealed_key_release_b64"].encode("ascii"), validate=True)
            kr = open_broker_job_release(
                sealed=sealed,
                worker_x25519_priv=worker_x_priv,
                worker_oidc_jwt_utf8=worker_jwt_bytes,
                broker_ed25519_pub_32b=pinned_broker_pub,
                aad=aad_expected,
                expected_seq=int(spec["seq"]),
                expected_prev_manifest_hash=spec["prev_manifest_hash"],
                domain_spec=resolved_domain,
            )

            job_dir = batch_root / jid
            in_dir = job_dir / "in"
            in_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
            compact_manifest: dict[str, str] = {}
            for bid in sorted(spec["bundle_ids"]):
                raw_ct = encrypted_bundles[jid][bid]
                compact_manifest[bid] = hashlib.sha256(raw_ct).hexdigest()
                key_buf = bytearray(kr.bundle_keys[bid])
                try:
                    pt = open_input_bundle(raw_ct, key_32b=bytes(key_buf), aad=b"")
                finally:
                    zeroize_bytearray(key_buf)
                write_private_bytes(in_dir / f"{bid}.bin", pt)

            if hashlib.sha256(canonical_json(compact_manifest)).hexdigest() != spec["input_manifest_sha256"]:
                raise BatchSupervisorError(f"input manifest hash mismatch job={jid}")

            sealer_ctx = {
                "job_id": jid,
                "tenant_id": spec["tenant_id"],
                "seq": int(spec["seq"]),
                "prev_manifest_hash": spec["prev_manifest_hash"],
                "image_digest": image_digest,
                "weights_hash": weights_hash,
                "runtime_manifest_sha256": rm_hash_hex,
                "input_manifest_sha256": spec["input_manifest_sha256"],
                "client_export_pubkey_b64": base64.b64encode(kr.client_export_pubkey).decode("ascii"),
                "eph_ed25519_pub_b64": worker_ed_pub_b64,
            }
            write_private_bytes(job_dir / "sealer_context.json", canonical_json(sealer_ctx))
            # NEVER write .sealer_sign.key to disk before Phase 2! The 32-byte seed is returned
            # only over the private parent pipe / in-memory buffer and handed to Phase 3 AFTER
            # all Phase 2 extraction subprocesses and vLLM have exited.
            encrypted_bundles.pop(jid, None)
            job_records.append({
                "job_id": jid,
                "tenant_id": spec["tenant_id"],
                "seq": int(spec["seq"]),
                "prev_manifest_hash": spec["prev_manifest_hash"],
            })

        state = {
            "batch_id": batch_id,
            "attempt_id": attempt_id,
            "n_jobs": len(job_records),
            "n_tenants": n_tenants,
            "isolation_profile": isolation_profile,
            "jobs": job_records,
        }
        _write_batch_state(batch_root, state)
        if seed_out_fd is not None:
            seed_fd_closed = True
            _write_seed_fd(seed_out_fd, worker_ed_seed_buf)
        if seed_out_buf is not None:
            seed_out_buf[:] = worker_ed_seed_buf
        return state
    finally:
        if seed_out_fd is not None and not seed_fd_closed:
            try:
                os.close(seed_out_fd)
            except OSError:
                pass
        zeroize_bytearray(worker_ed_seed_buf)
        zeroize_bytearray(key_buf)
        worker_x_priv = None
        worker_ed_priv = None
        del worker_x_priv, worker_ed_priv
        gc.collect()


# ---- Phase 2: vLLM + per-job extraction (NO key material in this process) -


def _run_job_core(
    *,
    batch_root: Path,
    item: Mapping[str, Any],
    model: ModelSpec,
    plugin: WorkloadPlugin,
    weights_dir: Path,
    proxy_uds: str,
    per_job_workers: int,
    proxy_auth_token: str | None = None,
) -> Path:
    jid = _validate_safe_id(item["job_id"], "job_id")
    jdir = batch_root / jid
    work_dir = jdir / "work"
    out_dir = work_dir / "out"
    work_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    out_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    _assert_local_vllm_uds_only(proxy_uds)
    ctx = JobExecutionContext(
        job_id=jid,
        tenant_id=item["tenant_id"],
        seq=int(item["seq"]),
        prev_manifest_hash=item["prev_manifest_hash"],
        workers=per_job_workers,
        in_dir=jdir / "in",
        work_dir=work_dir,
        out_dir=out_dir,
        vllm_uds_path=proxy_uds,
        model_spec=model,
        weights_dir=weights_dir,
    )
    with proxy_auth_token_context(proxy_auth_token):
        returned_out = plugin.run_job(ctx)
    return _resolve_confined_job_out_dir(
        batch_root,
        jid,
        candidate=returned_out if returned_out is not None else out_dir,
        allow_work_root=False,
    )


# Leave time within the eight-hour VM lifetime for startup, sealing and callbacks.
_EXTRACTION_BATCH_BUDGET_SECONDS = 6 * 60 * 60


def _job_timeout_for_batch(job_count: int, concurrency: int) -> float:
    waves = (job_count + concurrency - 1) // concurrency
    return _EXTRACTION_BATCH_BUDGET_SECONDS / max(1, waves)


class ExtractionTimeoutError(BatchSupervisorError):
    """A job exceeded its share of the extraction budget."""


def _run_bounded_job(
    cmd: Sequence[str],
    timeout: float,
    *,
    pass_fds: Sequence[int] = (),
    env: Mapping[str, str] | None = None,
) -> int:
    # Observe exit without reaping: the unreaped leader reserves its PID until
    # its entire process group has been killed, preventing PID reuse races.
    popen_kwargs: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "start_new_session": True,
        "close_fds": True,
        "umask": 0o077,
    }
    if pass_fds:
        popen_kwargs["pass_fds"] = tuple(pass_fds)
    if env is not None:
        popen_kwargs["env"] = dict(env)
    proc = subprocess.Popen(cmd, **popen_kwargs)
    deadline = time.monotonic() + timeout
    owns_child = True
    leader_exited = False
    try:
        if hasattr(os, "waitid"):
            while True:
                try:
                    exited = os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                except ChildProcessError:
                    # Someone else reaped it; its PID may have been recycled.
                    owns_child = False
                    raise BatchSupervisorError("extraction subprocess was unexpectedly reaped")
                if exited is not None:
                    leader_exited = True
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ExtractionTimeoutError("extraction subprocess timed out")
                time.sleep(min(0.05, remaining))
        else:
            # macOS Python before 3.13 lacks os.waitid. kqueue observes process
            # exit without reaping, preserving the same PID reservation.
            queue = select.kqueue()
            try:
                event = select.kevent(proc.pid, filter=select.KQ_FILTER_PROC,
                                      flags=select.KQ_EV_ADD | select.KQ_EV_ONESHOT,
                                      fflags=select.KQ_NOTE_EXIT)
                events = queue.control([event], 1, max(0.0, deadline - time.monotonic()))
                if not events:
                    raise ExtractionTimeoutError("extraction subprocess timed out")
                leader_exited = True
            finally:
                queue.close()
    finally:
        if owns_child:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except PermissionError:
                # Darwin reports EPERM for a group containing only a zombie.
                if not leader_exited:
                    raise
            finally:
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired as exc:
                    raise BatchSupervisorError("extraction subprocess could not be reaped") from exc
    return proc.returncode


DEFAULT_COMPLETE_CALLBACK_ATTEMPTS = 10
DEFAULT_COMPLETE_CALLBACK_MAX_BACKOFF_SECONDS = 30.0


def _notify_batch_complete(
    scheduler_call: Callable[..., httpx.Response],
    path: str,
    batch_id: str,
    *,
    json_body: Mapping[str, Any] | None = None,
    max_attempts: int = DEFAULT_COMPLETE_CALLBACK_ATTEMPTS,
    max_backoff_s: float = DEFAULT_COMPLETE_CALLBACK_MAX_BACKOFF_SECONDS,
    sleep_fn: Callable[[float], None] | None = None,
) -> None:
    attempts = max(1, int(max_attempts))
    cleaned_body: dict[str, Any] | None = None
    if json_body is not None:
        cleaned_body = dict(json_body)
        if "attempt_id" in cleaned_body and not cleaned_body["attempt_id"]:
            cleaned_body.pop("attempt_id", None)
    for attempt in range(attempts):
        try:
            kwargs: dict[str, Any] = {"timeout": 30.0}
            if cleaned_body is not None:
                kwargs["json_body"] = dict(cleaned_body)
            response = scheduler_call("POST", path, **kwargs)
            if 200 <= response.status_code < 300:
                return
            retry = response.status_code == 429 or 500 <= response.status_code < 600
            if not retry or attempt == attempts - 1:
                log.warning("batch_complete_callback_http_error batch_id=%s status=%s", batch_id, response.status_code)
                return
        except httpx.TransportError:
            if attempt == attempts - 1:
                log.warning("batch_complete_callback_failed batch_id=%s", batch_id)
                return
        except Exception:
            log.warning("batch_complete_callback_failed batch_id=%s", batch_id)
            return
        delay = min(float(max_backoff_s), float(1 << attempt))
        (sleep_fn or time.sleep)(delay)


def run_batch_phase2(
    *,
    model_spec: ModelSpec | None = None,
    workload_plugin: WorkloadPlugin | None = None,
    model_profile: str | None = None,
    model_config_path: Path | None = None,
    plugin_spec: str | None = None,
    batch_root_dir: Path = Path("/tmp/tee-batch"),
    supervisor_uds: str = SUPERVISOR_VLLM_UDS,
    weights_dir: Path | None = None,
    domain_spec: AttestationDomainSpec | str | None = None,
    vllm_http_transport: httpx.BaseTransport | None = None,
    vllm_startup_timeout_s: float = DEFAULT_VLLM_STARTUP_TIMEOUT_SECONDS,
    run_smoke_check: bool = True,
    fail_closed_hardening: bool = False,
) -> dict[str, dict[str, Any]]:
    """Phase 2 (in-memory transport test helper only): unjailed vLLM/extraction execution is removed.

    Production workers MUST run jailed extraction and a jailed model server via ``gen_perimeter.batch_supervisor``
    (``gen_perimeter.box`` + ``tee_platform.perimeter.jail`` + ``tee_platform.perimeter.server_jail``).
    Calling ``run_batch_phase2`` without an injected ``vllm_http_transport`` fails closed.
    """
    del supervisor_uds, vllm_startup_timeout_s
    if fail_closed_hardening:
        harden_process(fail_closed=True)
    strip_proxy_env_in_place()
    install_logging_policy(("tee_platform.supervisor", "tee_platform.perimeter.supervisor"))
    os.umask(0o077)

    if vllm_http_transport is None:
        raise BatchSupervisorError("unjailed_phase2_removed_use_jailed_runner")

    resolved_domain = resolve_domain_spec(domain_spec)
    resolved_model = resolve_model_spec(
        model_spec=model_spec, model_profile=model_profile, model_config_path=model_config_path
    )
    resolved_plugin = resolve_workload_plugin(workload_plugin=workload_plugin, plugin_spec=plugin_spec)
    _, w_dir = _runtime_paths(None, weights_dir)

    batch_root = Path(batch_root_dir)
    state = _read_batch_state(batch_root)
    if state is None:
        raise BatchSupervisorError("batch_state.json missing")
    job_contexts = list(state["jobs"])
    n_jobs = max(1, len(job_contexts))
    # Engine-wide /metrics counters only for a single job; with n_jobs > 1 they would leak other
    # tenants' cache activity into each tenant's telemetry (per-job proxy counters only).
    engine_metrics_ok = n_jobs == 1

    outcomes: dict[str, dict[str, Any]] = {}
    try:
        if run_smoke_check:
            run_vllm_structured_smoke(resolved_model, w_dir, http_transport=vllm_http_transport)

        max_concurrent_jobs = min(4, n_jobs)
        max_global_in_flight = 56
        # Cap per-job workers at half the global pool (28) when co-batching so 4 jobs never build
        # excessive client-timeout queue depth, while 2 remaining stragglers saturate all 56 slots.
        per_job_workers = min(48, max(24, max_global_in_flight // 2)) if n_jobs > 1 else 48
        proxy_max_in_flight = max_global_in_flight if n_jobs > 1 else per_job_workers
        global_fair_queue = GlobalFairQueue(max_global_in_flight=max_global_in_flight, min_floor=4) if n_jobs > 1 else None
        schema = resolved_plugin.artifact_schema

        def _input_size_bucket(item: Mapping[str, Any]) -> int:
            in_dir = batch_root / str(item["job_id"]) / "in"
            total = 0
            try:
                for p in in_dir.iterdir():
                    if p.is_file() and not p.is_symlink():
                        total += p.stat().st_size
            except OSError:
                pass
            return total // (1024 * 1024)

        ordered_jobs = sorted(job_contexts, key=lambda it: (-_input_size_bucket(it), str(it["job_id"])))

        def _extract_one_job(item: dict[str, Any]) -> dict[str, Any]:
            jid = _validate_safe_id(item["job_id"], "job_id")
            jdir = batch_root / jid
            proxy_token = secrets.token_hex(32)
            proxy = JobScopedVLLMProxy(
                job_id=jid,
                socket_path=jdir / "proxy.sock",
                upstream_uds=None,
                upstream_transport=vllm_http_transport,
                max_in_flight=proxy_max_in_flight,
                global_fair_queue=global_fair_queue,
                auth_token=proxy_token,
            )
            exec_seconds = 0.0
            metrics_before = (
                scrape_vllm_prefix_cache_metrics(None, upstream_transport=vllm_http_transport, include_all=True)
                if engine_metrics_ok
                else None
            )
            try:
                proxy.start()
                started = time.monotonic()
                unlink_stale_sidecar(jdir / "work" / STAGE_TELEMETRY_FILENAME)
                out_dir = _run_job_core(
                    batch_root=batch_root,
                    item=item,
                    model=resolved_model,
                    plugin=resolved_plugin,
                    weights_dir=w_dir,
                    proxy_uds=str(proxy.socket_path),
                    per_job_workers=per_job_workers,
                    proxy_auth_token=proxy_token,
                )
                exec_seconds = round(time.monotonic() - started, 3)
            finally:
                usage_stats = proxy.usage_snapshot()
                proxy.close()
            if int(usage_stats.get("proxy_429_errors") or 0) > 0:
                raise BatchSupervisorError("job_request_budget_exhausted")
            out_dir = _resolve_confined_job_out_dir(batch_root, jid, candidate=out_dir, allow_work_root=False)

            metrics_after = (
                scrape_vllm_prefix_cache_metrics(None, upstream_transport=vllm_http_transport, include_all=True)
                if engine_metrics_ok
                else None
            )
            delta_hit_rate: float | None = None
            if metrics_before is not None and metrics_after is not None:
                d_queries = metrics_after["queries"] - metrics_before["queries"]
                d_hits = metrics_after["hits"] - metrics_before["hits"]
                if d_queries > 0:
                    delta_hit_rate = round(max(0.0, d_hits) / d_queries, 4)

            if "telemetry.json" in schema.all_allowed_members():
                tel_schema_ver = (
                    schema.telemetry_schema_version
                    if schema.telemetry_schema_version != "tee-platform-telemetry-v1"
                    else resolved_domain.telemetry_schema_version
                )
                stage_tel = read_sanitized_stage_telemetry(
                    jdir / "work" / STAGE_TELEMETRY_FILENAME,
                    strip_latency_percentiles=(n_jobs > 1),
                )
                telemetry_doc: dict[str, Any] = {
                    "schema_version": tel_schema_ver,
                    "plugin": resolved_plugin.name,
                    "batch_size": n_jobs,
                    "per_job_workers": per_job_workers,
                    "execution_seconds": exec_seconds,
                    **usage_stats,
                    **stage_tel,
                }
                if engine_metrics_ok:
                    telemetry_doc["vllm_metrics_before"] = _public_metrics(metrics_before)
                    telemetry_doc["vllm_metrics_after"] = _public_metrics(metrics_after)
                    telemetry_doc["vllm_delta_prefix_cache_hit_rate"] = delta_hit_rate
                    telemetry_doc["vllm_prefix_cache_all_metrics"] = (metrics_after or {}).get("all")
                    telemetry_doc["vllm_apc_startup_diagnostics"] = None
                write_private_bytes(out_dir / "telemetry.json", canonical_json(telemetry_doc))
            return {"job_id": jid, "status": "extracted", "out_dir": str(out_dir)}

        with ThreadPoolExecutor(max_workers=max_concurrent_jobs) as pool:
            futs = {pool.submit(_extract_one_job, item): item["job_id"] for item in ordered_jobs}
            for fut in as_completed(futs):
                jid = futs[fut]
                try:
                    outcomes[jid] = fut.result()
                except Exception as exc:
                    log.error("batch_job_failed job_id=%s exc=%s", jid, type(exc).__name__)
                    outcomes[jid] = {"job_id": jid, "status": "failed", "error": type(exc).__name__}
        return outcomes
    finally:
        state["phase2_outcomes"] = outcomes
        _write_batch_state(batch_root, state)


def _public_metrics(m: Mapping[str, Any] | None) -> dict[str, float] | None:
    if m is None:
        return None
    return {k: m[k] for k in ("hits", "queries", "hit_rate")}


# ---- Phase 3: seal + commit + scrub ---------------------------------------


def run_batch_phase3(
    *,
    batch_id: str,
    scheduler_url: str,
    workload_plugin: WorkloadPlugin | None = None,
    plugin_spec: str | None = None,
    batch_root_dir: Path = Path("/tmp/tee-batch"),
    domain_spec: AttestationDomainSpec | str | None = None,
    metadata_transport: httpx.BaseTransport | None = None,
    scheduler_transport: httpx.BaseTransport | None = None,
    fail_closed_hardening: bool = False,
    sealer_sign_seed: bytes | bytearray | None = None,
    seed_in_fd: int | None = None,
) -> dict[str, Any]:
    """Phase 3: receive Ed25519 seed (pipe/memory), seal & commit each job, scrub, notify scheduler.

    Always runs the finalizer (zeroize seed + scrub + ``/worker/complete``) even if Phases 1/2 failed.
    """
    if fail_closed_hardening:
        harden_process(fail_closed=True)
    install_logging_policy(("tee_platform.supervisor", "tee_platform.perimeter.supervisor"))
    _validate_safe_id(batch_id, "batch_id")
    base_url = _validate_scheduler_url(scheduler_url)
    resolved_domain = resolve_domain_spec(domain_spec)
    _scheduler_call = _make_scheduler_call(
        base_url, metadata_transport=metadata_transport, scheduler_transport=scheduler_transport
    )
    batch_root = Path(batch_root_dir)
    state = _read_batch_state(batch_root) if batch_root.exists() else None
    job_outcomes: dict[str, dict[str, Any]] = {}
    attempt_id = ""
    seed_buf = bytearray()
    try:
        # Parse batch_state and validate job output metadata BEFORE reading signing seed.
        staged_jobs: list[tuple[Mapping[str, Any], Path | None]] = []
        schema = None
        if state is not None:
            resolved_plugin = resolve_workload_plugin(workload_plugin=workload_plugin, plugin_spec=plugin_spec)
            schema = resolved_plugin.artifact_schema
            attempt_id = str(state["attempt_id"])
            phase2 = state.get("phase2_outcomes") or {}
            for item in state["jobs"]:
                jid = item["job_id"]
                p2 = phase2.get(jid)
                if p2 is None or p2.get("status") != "extracted":
                    job_outcomes[jid] = {
                        "job_id": jid,
                        "status": "failed",
                        "error": (p2 or {}).get("error", "Phase2Missing"),
                    }
                    try:
                        secure_scrub_tree(batch_root / jid)
                    except Exception:
                        pass
                    continue
                staged_jobs.append((item, Path(p2["out_dir"]) if p2.get("out_dir") else None))

        if seed_in_fd is not None:
            seed_buf = _read_seed_fd(seed_in_fd, max_bytes=_ED25519_SEED_LEN)
        elif sealer_sign_seed is not None:
            seed_buf = bytearray(sealer_sign_seed)

        if staged_jobs:
            for item, raw_out_dir in staged_jobs:
                jid = item["job_id"]
                if len(seed_buf) != _ED25519_SEED_LEN:
                    raise BatchSupervisorError("sealer signing seed missing or invalid length")
                if schema is None:
                    raise BatchSupervisorError("extracted job missing artifact schema")
                jdir = batch_root / jid
                try:
                    out_dir = _resolve_confined_job_out_dir(
                        batch_root,
                        jid,
                        candidate=raw_out_dir,
                        allow_work_root=True,
                    )
                    bundle = seal_job_outputs(
                        out_dir=out_dir,
                        sealer_context=jdir / "sealer_context.json",
                        sealer_sign_key=bytes(seed_buf),
                        attempt_dir=jdir / "attempt",
                        schema=schema,
                        domain_spec=resolved_domain,
                    )
                    attempt_dir = jdir / "attempt"
                    sealed_members = {
                        member_name: base64.b64encode((attempt_dir / f"{member_name}.enc").read_bytes()).decode("ascii")
                        for member_name in bundle.member_ciphertexts_sha256
                    }
                    commit_body = {
                        "attempt_id": attempt_id,
                        "seq": int(item["seq"]),
                        "prev_manifest_hash": item["prev_manifest_hash"],
                        "wrapped_artifact_keys_b64": base64.b64encode(
                            (attempt_dir / "wrapped_keys.bin").read_bytes()
                        ).decode("ascii"),
                        "manifest_json_b64": base64.b64encode(bundle.manifest_bytes).decode("ascii"),
                        "manifest_signature_b64": bundle.manifest_sig_b64,
                        "sealed_members": sealed_members,
                    }
                    c_resp = _scheduler_call(
                        "POST", f"/v1/jobs/{jid}/result", timeout=120.0, json_body=commit_body
                    )
                    if c_resp.status_code != 200:
                        raise BatchSupervisorError(f"commit failed job={jid} status={c_resp.status_code}")
                    try:
                        secure_scrub_tree(jdir)
                    except Exception:
                        pass
                    job_outcomes[jid] = {
                        "job_id": jid,
                        "status": "completed",
                        "manifest_sha256": bundle.manifest_sha256,
                    }
                except Exception as exc:
                    log.error("batch_job_failed job_id=%s exc=%s", jid, type(exc).__name__)
                    job_outcomes[jid] = {"job_id": jid, "status": "failed", "error": type(exc).__name__}
                    try:
                        secure_scrub_tree(batch_root / jid)
                    except Exception:
                        pass
        return {"batch_id": batch_id, "attempt_id": attempt_id, "jobs": job_outcomes}
    finally:
        zeroize_bytearray(seed_buf)
        try:
            secure_scrub_tree(batch_root)
        except Exception:
            log.warning("batch_scrub_failed batch_id=%s", batch_id)
        _notify_batch_complete(_scheduler_call, f"/v1/batches/{batch_id}/worker/complete", batch_id)


# ---- In-process driver (tests / injected hooks) ---------------------------


def run_batch_supervisor(
    *,
    batch_id: str,
    scheduler_url: str,
    model_spec: ModelSpec | None = None,
    workload_plugin: WorkloadPlugin | None = None,
    model_profile: str | None = None,
    model_config_path: Path | None = None,
    plugin_spec: str | None = None,
    broker_ed25519_pub_b64: str | None = None,
    batch_root_dir: Path = Path("/tmp/tee-batch"),
    supervisor_uds: str = SUPERVISOR_VLLM_UDS,
    runtime_manifest_path: Path | None = None,
    weights_dir: Path | None = None,
    domain_spec: AttestationDomainSpec | str | None = None,
    metadata_transport: httpx.BaseTransport | None = None,
    scheduler_transport: httpx.BaseTransport | None = None,
    vllm_http_transport: httpx.BaseTransport | None = None,
    attest_fn: Callable[[list[str]], str] | None = None,
    vllm_startup_timeout_s: float = DEFAULT_VLLM_STARTUP_TIMEOUT_SECONDS,
    run_smoke_check: bool = True,
    fail_closed_hardening: bool = False,
    allow_multi_tenant: bool = True,
) -> dict[str, Any]:
    """Run Phases 1 -> 2 -> 3 sequentially in THIS process (injected test transport ONLY).

    Unjailed production execution is removed: calling ``run_batch_supervisor`` without an
    injected ``vllm_http_transport`` fails closed BEFORE Phase 1 so no broker grants are burned.
    """
    if vllm_http_transport is None:
        raise BatchSupervisorError("unjailed_phase2_removed_use_jailed_runner")
    common3 = dict(
        batch_id=batch_id,
        scheduler_url=scheduler_url,
        workload_plugin=workload_plugin,
        plugin_spec=plugin_spec,
        batch_root_dir=batch_root_dir,
        domain_spec=domain_spec,
        metadata_transport=metadata_transport,
        scheduler_transport=scheduler_transport,
        fail_closed_hardening=fail_closed_hardening,
    )
    seed_buf = bytearray()
    try:
        try:
            run_batch_phase1(
                batch_id=batch_id,
                scheduler_url=scheduler_url,
                model_spec=model_spec,
                model_profile=model_profile,
                model_config_path=model_config_path,
                broker_ed25519_pub_b64=broker_ed25519_pub_b64,
                batch_root_dir=batch_root_dir,
                runtime_manifest_path=runtime_manifest_path,
                weights_dir=weights_dir,
                domain_spec=domain_spec,
                metadata_transport=metadata_transport,
                scheduler_transport=scheduler_transport,
                attest_fn=attest_fn,
                fail_closed_hardening=fail_closed_hardening,
                allow_multi_tenant=allow_multi_tenant,
                seed_out_buf=seed_buf,
            )
            run_batch_phase2(
                model_spec=model_spec,
                workload_plugin=workload_plugin,
                model_profile=model_profile,
                model_config_path=model_config_path,
                plugin_spec=plugin_spec,
                batch_root_dir=batch_root_dir,
                supervisor_uds=supervisor_uds,
                weights_dir=weights_dir,
                domain_spec=domain_spec,
                vllm_http_transport=vllm_http_transport,
                vllm_startup_timeout_s=vllm_startup_timeout_s,
                run_smoke_check=run_smoke_check,
                fail_closed_hardening=fail_closed_hardening,
            )
        except BaseException:
            run_batch_phase3(**common3)
            raise
        return run_batch_phase3(**common3, sealer_sign_seed=seed_buf)
    finally:
        zeroize_bytearray(seed_buf)


# ---- Production orchestrator: three OS subprocesses -----------------------


def orchestrate_batch(
    *,
    metadata_transport: httpx.BaseTransport | None = None,
    fail_closed_hardening: bool = True,
    allow_multi_tenant: bool = True,
) -> int:
    """Removed unjailed generic orchestrator: fails closed before Phase 1 so no grants are burned.

    Production workers MUST run via ``gen_perimeter.batch_supervisor`` (jailed box + jailed vLLM).
    """
    del metadata_transport, fail_closed_hardening, allow_multi_tenant
    raise BatchSupervisorError("unjailed_phase2_removed_use_jailed_runner")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="TEE Batch Platform GPU CC Batch Supervisor")
    parser.add_argument("--batch-id", default=None)
    parser.add_argument("--scheduler-url", default=None)
    parser.add_argument("--phase", type=int, choices=(1, 2, 3), default=None)
    parser.add_argument("--single-tenant-only", action="store_true")
    parser.add_argument("--no-fail-closed-hardening", action="store_true")
    parser.add_argument("--seed-out-fd", type=int, default=None)
    parser.add_argument("--seed-in-fd", type=int, default=None)
    parser.parse_args(argv)
    raise BatchSupervisorError("unjailed_phase2_removed_use_jailed_runner")


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
