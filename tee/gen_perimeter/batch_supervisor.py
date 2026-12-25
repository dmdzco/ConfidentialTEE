"""Supervises the model server and the jobs of one confidential H100 worker: the disposable batch and the warm pool.

Proxy isolation, UDS enforcement, model-server readiness and metrics, process hardening and the crypto primitives come from
``tee_platform``. The ``/v1/teegen/...`` routes, the ``tl-*`` metadata names and the ``telemetry.json`` schema are this product's.

Key handling and model work are separated in time, in both modes:
  - Phase 1 (``--phase 1``) attests, verifies the broker's batch release header and Merkle root, decrypts the job inputs, hands the
    32-byte Ed25519 manifest-signing seed to the parent over a private pipe (``--seed-out-fd``, no key file on disk), wipes its
    decryption keys and exits.
  - Phase 2 (``--phase 2``) serves the jobs from one offline model server. Each job's extraction runs in its own jailed process
    (``gen_perimeter.box``) and reaches the model through its own salted proxy. These processes hold no decryption key, signing seed
    or scheduler token. A finished job is sealed early, by a short-lived process of its own, while slower jobs still run.
  - Phase 3 (``--phase 3``) receives the seed over a fresh private pipe (``--seed-in-fd``) after Phase 2 has exited, seals and
    commits the remaining jobs, scrubs the job and batch folders and reports the batch complete.

The disposable batch (``orchestrate_batch``) starts the model server before any key exists, freezes it while Phase 1 has keys in
memory and ends it before Phase 3. The warm pool (``PoolWorker``) keeps one model server and takes people one claim at a time:
every process that could see a key is stopped while Phase 1 runs for the newcomer.
"""
from __future__ import annotations

import argparse
import base64
import ctypes
from dataclasses import dataclass
import gc
import hashlib
import hmac
import io
import json
import logging
import math
import os
import secrets
import select
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from functools import partial
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

import httpx

from tee_platform.core.contracts import ROLLING_BROKER_MODE, ROLLING_MEMBERS, ROLLING_SLOTS
from tee_platform.core.crypto import (
    ISOLATION_PROFILE_SHARED_TEE,
    ISOLATION_PROFILE_SINGLE_TENANT,
    RELEASE_BATCH_SCHEMA_V2,
    SIG_DOMAIN_BATCH_RELEASE_V2,
    THREADLINE_COMPAT_DOMAIN,
    batch_leaf_doc,
    batch_leaf_hash,
    batch_merkle_root,
    broker_identity_sha256_hex,
    broker_release_aad,
    canonical_json,
    compute_batch_commitment,
    compute_batch_worker_eat_nonces as _platform_compute_batch_worker_eat_nonces,
    compute_broker_eat_nonces_v2,
    ed25519_private_seed,
    generate_ed25519_keypair,
    generate_x25519_keypair,
    open_broker_job_release as _platform_open_broker_job_release,
    open_input_bundle,
    sign_broker_message,
    validate_broker_identity_doc,
    verify_broker_message,
)
from tee_platform.core.hardening import (
    LAUNCHER_SOCKET,
    harden_process,
    install_logging_policy,
    request_launcher_oidc_token,
    secure_scrub_tree,
    secure_unlink,
    strip_proxy_env_in_place,
    write_private_bytes,
    zeroize_bytearray,
)
from tee_platform.perimeter.server_jail import ServerJailSpec
from tee_platform.perimeter.supervisor import (
    BATCH_STATE_FILENAME,
    DEFAULT_VLLM_STARTUP_TIMEOUT_SECONDS,
    IPC_FRAME_MAGIC,
    MAX_IPC_FRAME_BYTES,
    SEAL_KEY_FILENAME,
    SUPERVISOR_VLLM_UDS,
    BatchSupervisorError,
    ExtractionTimeoutError,
    _ED25519_SEED_LEN,
    _assert_local_vllm_uds_only,
    _discover_image_digest as _platform_discover_image_digest,
    _make_scheduler_client,
    _EXTRACTION_BATCH_BUDGET_SECONDS,
    _job_timeout_for_batch,
    _notify_batch_complete,
    _prepare_secret_pipe,
    _read_ipc_frame,
    _read_secret_fd,
    _resolve_confined_job_out_dir,
    _run_bounded_job,
    _sanitize_child_env,
    _metadata_get,
    _read_seed_fd,
    _request_batch_oidc_token as _platform_request_batch_oidc_token,
    _validate_safe_id,
    _validate_scheduler_url,
    _write_ipc_frame,
    _write_seed_fd,
    verify_runtime_and_weights as _platform_verify_runtime_and_weights,
)
from tee_platform.perimeter.stage_telemetry import (
    STAGE_TELEMETRY_FILENAME,
    StageTelemetryTracker,
    extract_pipeline_counters,
    extract_pipeline_substeps,
    read_sanitized_stage_telemetry,
    sanitize_stage_telemetry,
    unlink_stale_sidecar,
)
from tee_platform.perimeter.vllm import (
    GlobalFairQueue,
    JobScopedVLLMProxy,
    VLLMRuntimeError,
    scrape_vllm_engine_state as _scrape_vllm_engine_state,
    scrape_vllm_prefix_cache_metrics as _scrape_vllm_prefix_cache_metrics,
    spawn_vllm_process as _platform_spawn_vllm_process,
    wait_for_vllm_ready,
)

from .artifact_loader import (
    ARTIFACTS_DIR_ENV,
    ArtifactLoaderError,
    CLOSED_CODE_ARCHIVE_ENV,
    DEFAULT_ARTIFACTS_DIR,
    ensure_runtime_artifacts,
    is_closed_pins_manifest,
    snapshot_artifact_stats,
)
from .cache_probe import new_cache_salt as _new_cache_salt, probe_model as _probe_model, run_startup_cache_probe as _run_startup_cache_probe
from .box import SavedBuildUnusable, run_box
from .recipe_env import ignore_recipe_env
from .runner import (
    INLINE_RESULT_THRESHOLD_BYTES,
    RESULT_PART_CHUNK_BYTES,
    RunnerPaths,
    _read_owner_metadata,
    _resolve_model_family,
    _resolve_runtime_manifest_path,
    _stage_prior_state_if_present,
    _stage_uploads_from_in_dir,
    commit_job_result_with_retry,
    fetch_scheduler_identity_token,
    upload_sealed_members_and_prepare_commit,
)
from .sealer import seal_job_outputs
from .model_files import check_model_folder
from .page import page_html
from .serving import QWEN4_SERVING, run_structured_smoke
from .vllm_launcher import VLLMLaunchConfig, build_vllm_command, build_vllm_env

log = logging.getLogger("gen_perimeter.batch_supervisor")

BATCH_WORKER_AUDIENCE = THREADLINE_COMPAT_DOMAIN.batch_worker_audience
SIG_DOMAIN_BATCH_RESERVE = THREADLINE_COMPAT_DOMAIN.sig_domain_batch_reserve
SIG_DOMAIN_BATCH_RELEASE = THREADLINE_COMPAT_DOMAIN.sig_domain_batch_release
BATCH_HEADER_SCHEMA_V2 = RELEASE_BATCH_SCHEMA_V2
DEFAULT_BROKER_ROOTS_PATH = Path("/opt/threadline/roots-v1.json")
MIN_VLLM_RESTART_LEASE_REMAINING_SECONDS = 840.0   # A whole start-up budget (720 s) plus the smoke and cache proof (120 s); a test pins it
DEFAULT_HEARTBEAT_INTERVAL_SECONDS = 60.0
# Phase 1 verifies the weights, fetches /worker/batch, downloads up to 4 tenants'
# encrypted bundles, attests (TDX + GPU), calls /worker/release, and AEAD-decrypts inputs before
# writing the IPC frame. 900 s prevents premature parent timeout while EOF still returns immediately.
DEFAULT_PHASE1_IPC_TIMEOUT_SECONDS = 900.0
DEFAULT_PHASE1_EXIT_GRACE_SECONDS = 120.0
DEFAULT_PHASE3_FALLBACK_TIMEOUT_SECONDS = 180.0
DEFAULT_PHASE3_SEEDED_TIMEOUT_SECONDS = 1800.0


class WorkerIPCTimeoutError(BatchSupervisorError):
    """Raised when reading Phase 1's IPC pipe exceeds its configured timeout."""

# The closed list of redacted failure codes; the scheduler holds the same list.
FAILURE_CODES = frozenset({
    "worker_vllm_failed",
    "worker_decrypt_failed",
    "worker_extract_failed",
    "worker_timeout",
    "worker_seal_failed",
    "worker_upload_failed",
    "worker_vm_lost",
    "saved_build_unusable",
    "input_too_large",
    "policy_rotated",
    "broker_rebooted",
    "grant_expired",
    "quota_exceeded",
    "cancelled",
})

compute_batch_worker_eat_nonces = partial(
    _platform_compute_batch_worker_eat_nonces,
    domain_spec=THREADLINE_COMPAT_DOMAIN,
)
open_broker_job_release = partial(
    _platform_open_broker_job_release,
    domain_spec=THREADLINE_COMPAT_DOMAIN,
)


def _classify_phase1_failure(exc: BaseException) -> str:
    msg = str(exc).lower()
    if "too large" in msg or "max bytes" in msg or "exceeds" in msg and "size" in msg:
        return "input_too_large"
    return "worker_decrypt_failed"


def _classify_phase2_failure(exc: BaseException) -> str:
    if isinstance(exc, SavedBuildUnusable):
        return "saved_build_unusable"
    if isinstance(exc, ExtractionTimeoutError):
        return "worker_timeout"
    name = type(exc).__name__.lower()
    msg = str(exc).lower()
    if "timeout" in name or "timed out" in msg:
        return "worker_timeout"
    if "confinement" in name or "too large" in msg or "max bytes" in msg:
        return "input_too_large"
    return "worker_extract_failed"


def _classify_phase3_failure(exc: BaseException) -> str:
    if isinstance(exc, httpx.HTTPError):
        return "worker_upload_failed"
    msg = str(exc).lower()
    if "upload" in msg or "commit" in msg or "status=" in msg:
        return "worker_upload_failed"
    return "worker_seal_failed"


def _report_job_failure(
    scheduler_call: Callable[..., httpx.Response],
    *,
    job_id: str,
    attempt_id: str,
    failure_code: str,
) -> None:
    """Best-effort per-job failure callback so the scheduler updates the job immediately."""
    code = failure_code if failure_code in FAILURE_CODES else "worker_extract_failed"
    body: dict[str, Any] = {"failure_code": code}
    if attempt_id:
        body["attempt_id"] = attempt_id
    for attempt in range(2):
        try:
            resp = scheduler_call(
                "POST",
                f"/v1/teegen/jobs/{job_id}/worker/fail",
                timeout=20.0,
                json_body=body,
            )
            if 200 <= resp.status_code < 300 or resp.status_code in (404, 409):
                return
        except Exception:
            if attempt == 1:
                return


class _WorkerHeartbeat:
    """Background daemon heartbeat thread for all worker phases (boot/phase1/phase2/phase3)."""

    def __init__(
        self,
        *,
        scheduler_call: Callable[..., httpx.Response],
        batch_id: str,
        attempt_id: str = "",
        phase: str | None = None,
        interval_s: float = DEFAULT_HEARTBEAT_INTERVAL_SECONDS,
    ) -> None:
        self._scheduler_call = scheduler_call
        self._batch_id = batch_id
        self._attempt_id = attempt_id
        self._phase = phase
        self._interval = max(0.05, float(interval_s))
        self._state_lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def set_phase(self, phase: str | None) -> None:
        with self._state_lock:
            self._phase = phase

    def set_attempt_id(self, attempt_id: str) -> None:
        with self._state_lock:
            self._attempt_id = attempt_id

    def _run(self) -> None:
        while not self._stop.wait(self._interval):
            try:
                with self._state_lock:
                    att = self._attempt_id
                    phase = self._phase
                body: dict[str, Any] = {}
                if att:
                    body["attempt_id"] = att
                if phase:
                    body["phase"] = phase
                self._scheduler_call(
                    "POST",
                    f"/v1/teegen/batches/{self._batch_id}/worker/heartbeat",
                    timeout=15.0,
                    json_body=body or None,
                )
            except Exception:
                pass

    def __enter__(self) -> "_WorkerHeartbeat":
        self._thread = threading.Thread(target=self._run, name="tl-worker-heartbeat", daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)


def _encode_phase1_ipc_payload(
    *,
    seed_bytes: bytes | bytearray,
    attempt_id: str,
    release_state: str,
    sealer_contexts: Mapping[str, Mapping[str, Any]],
    phase1_failures: Mapping[str, str],
    early_completed: Mapping[str, Mapping[str, Any]] | None = None,
    early_failures: Mapping[str, str] | None = None,
) -> bytearray:
    doc: dict[str, Any] = {
        "schema": "tl.worker-ipc/v1",
        "seed_b64": base64.b64encode(bytes(seed_bytes)).decode("ascii"),
        "attempt_id": attempt_id,
        "release_state": release_state,
        "sealer_contexts": {k: dict(v) for k, v in sealer_contexts.items()},
        "phase1_failures": dict(phase1_failures),
    }
    if early_completed:
        doc["early_completed"] = {k: dict(v) for k, v in early_completed.items()}
    if early_failures:
        doc["early_failures"] = dict(early_failures)
    return bytearray(canonical_json(doc))


def _encode_single_job_seal_ipc_payload(
    *,
    seed_bytes: bytes | bytearray,
    attempt_id: str,
    item: Mapping[str, Any],
    sealer_context: Mapping[str, Any],
) -> bytearray:
    doc = {
        "schema": "tl.worker-seal-job-ipc/v1",
        "seed_b64": base64.b64encode(bytes(seed_bytes)).decode("ascii"),
        "attempt_id": attempt_id,
        "item": dict(item),
        "sealer_context": dict(sealer_context),
    }
    return bytearray(canonical_json(doc))


def _decode_single_job_seal_ipc_payload(raw: bytes | bytearray) -> tuple[bytearray, dict[str, Any]]:
    try:
        doc = json.loads(bytes(raw).decode("utf-8"))
    except Exception as exc:
        raise BatchSupervisorError("invalid seal-job IPC payload") from exc
    if not isinstance(doc, dict) or doc.get("schema") != "tl.worker-seal-job-ipc/v1":
        raise BatchSupervisorError("seal-job IPC schema mismatch")
    seed_b64 = doc.get("seed_b64")
    if not isinstance(seed_b64, str):
        raise BatchSupervisorError("seal-job IPC missing seed_b64")
    seed_raw = base64.b64decode(seed_b64.encode("ascii"), validate=True)
    if len(seed_raw) != _ED25519_SEED_LEN:
        raise BatchSupervisorError("seal-job IPC invalid seed length")
    return bytearray(seed_raw), doc


def _decode_phase1_ipc_payload(
    raw: bytes | bytearray, *, require_framed: bool = False
) -> tuple[bytearray, dict[str, Any]]:
    """Decode either a framed JSON IPC payload or a legacy raw 32-byte seed.

    When ``require_framed=True`` (the payload came from a ``TEEIPC1\\x00`` frame), the legacy
    raw 32-byte seed shortcut is strictly disabled so a 32-byte invalid JSON payload is rejected.
    """
    if not require_framed and len(raw) == _ED25519_SEED_LEN:
        return bytearray(raw), {}
    try:
        doc = json.loads(bytes(raw).decode("utf-8"))
    except Exception as exc:
        raise BatchSupervisorError("invalid worker IPC payload") from exc
    if not isinstance(doc, dict) or doc.get("schema") != "tl.worker-ipc/v1":
        raise BatchSupervisorError("worker IPC schema mismatch")
    seed_b64 = doc.get("seed_b64")
    if not isinstance(seed_b64, str):
        raise BatchSupervisorError("worker IPC missing seed_b64")
    seed_raw = base64.b64decode(seed_b64.encode("ascii"), validate=True)
    if len(seed_raw) != _ED25519_SEED_LEN:
        raise BatchSupervisorError("worker IPC invalid seed length")
    return bytearray(seed_raw), doc


def _read_seed_or_ipc_fd(fd: int, *, timeout_s: float = 30.0) -> tuple[bytearray, bool]:
    """Read either a ``TEEIPC1\\x00`` length-prefixed frame OR a legacy raw 32-byte seed from ``fd``."""
    import select as _select
    import struct as _struct

    deadline = time.monotonic() + max(0.1, timeout_s)
    raw = bytearray()
    header_len = len(IPC_FRAME_MAGIC) + 4
    framed: bool | None = None
    expected_total: int | None = None
    chunk = b""
    try:
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise WorkerIPCTimeoutError("worker ipc read timed out")
            r, _w, _x = _select.select([fd], [], [], min(1.0, rem))
            if not r:
                continue
            limit = 65536
            if expected_total is not None:
                limit = min(65536, max(1, expected_total + 1 - len(raw)))
            chunk = os.read(fd, limit)
            if not chunk:
                break
            raw.extend(chunk)
            chunk = b""
            if framed is None and len(raw) >= len(IPC_FRAME_MAGIC):
                framed = bytes(raw[: len(IPC_FRAME_MAGIC)]) == IPC_FRAME_MAGIC
            if framed is True and expected_total is None and len(raw) >= header_len:
                body_len = _struct.unpack(">I", raw[len(IPC_FRAME_MAGIC) : header_len])[0]
                if body_len > MAX_IPC_FRAME_BYTES:
                    raise BatchSupervisorError("worker ipc frame exceeds bound")
                expected_total = header_len + body_len
            if framed is True and expected_total is not None and len(raw) > expected_total:
                raise BatchSupervisorError("worker ipc frame trailing bytes")
            if framed is False and len(raw) > _ED25519_SEED_LEN:
                raise BatchSupervisorError("worker legacy seed exceeds 32 bytes")
        if not raw:
            return bytearray(), False
        if framed is True:
            if expected_total is None or len(raw) != expected_total:
                raise BatchSupervisorError("worker ipc frame truncated")
            return bytearray(raw[header_len:]), True
        return bytearray(raw), False
    finally:
        chunk = b""
        zeroize_bytearray(raw)
        try:
            os.close(fd)
        except OSError:
            pass


def _verify_broker_identity_from_batch_doc(
    batch_doc: Mapping[str, Any],
    *,
    broker_roots_path: Path | None = None,
    min_broker_release_version: int | None = None,
    jwks_fetcher: Callable[[], dict[str, Any]] | None = None,
    expected_client_nonce_b64: str,
    clock: Callable[[], float] = time.time,
) -> tuple[str, str]:
    """Verify broker identity against baked roots + runtime signed broker release.

    Returns ``(sign_pub_b64, boot_id)``. Raises ``BatchSupervisorError`` on any failure, an absent
    ``broker_attestation`` included: the scheduler that sends the batch is untrusted, so leaving the proof out
    must never make the worker accept a broker key the scheduler chose.
    """
    att = batch_doc.get("broker_attestation")
    roots_candidate = broker_roots_path
    if roots_candidate is None:
        env_roots = os.environ.get("TL_BROKER_ROOTS_PATH", "").strip()
        if env_roots:
            roots_candidate = Path(env_roots)
        elif DEFAULT_BROKER_ROOTS_PATH.is_file():
            roots_candidate = DEFAULT_BROKER_ROOTS_PATH

    if att is None:
        raise BatchSupervisorError("broker_attestation required but absent")
    if not isinstance(att, Mapping):
        raise BatchSupervisorError("broker_attestation malformed")
    if roots_candidate is None or not roots_candidate.is_file() or roots_candidate.is_symlink():
        raise BatchSupervisorError("broker trust roots file missing")

    import jwt as _pyjwt
    from tee.verify import release_sign as _release_sign
    from tee_platform.core.attestation import (
        CONFIDENTIAL_SPACE_ISSUER,
        _canonical_jwks_keys,
        _default_cs_jwks_fetcher,
        _parse_swversion,
    )

    try:
        roots_doc = json.loads(roots_candidate.read_text(encoding="utf-8"))
        signed_rel = att.get("signed_broker_release")
        rekor_bundle = att.get("rekor_bundle")
        identity_doc = att.get("identity_doc")
        oidc_jwt = att.get("oidc_jwt")
        client_nonce_b64 = att.get("client_nonce_b64")
        if (
            not isinstance(signed_rel, Mapping)
            or not isinstance(rekor_bundle, Mapping)
            or not isinstance(identity_doc, Mapping)
            or not isinstance(oidc_jwt, str)
            or not isinstance(client_nonce_b64, str)
        ):
            raise BatchSupervisorError("broker_attestation missing required fields")

        now_unix = int(clock())
        min_ver = (
            min_broker_release_version
            if min_broker_release_version is not None
            else int(os.environ.get("TL_MIN_BROKER_RELEASE_VERSION", "1"))
        )
        rel = _release_sign.verify_broker_release(
            roots_doc, dict(signed_rel), now=now_unix, stored_min_version=min_ver
        )
        rel_payload = base64.b64decode(signed_rel["canonical_payload_b64"], validate=True)
        rel_sha = hashlib.sha256(rel_payload).hexdigest()
        _release_sign.verify_mac_rekor_inclusion_bundle(
            roots_doc, dict(rekor_bundle), expected_sha256_hex=rel_sha
        )

        validated_ident = validate_broker_identity_doc(dict(identity_doc))
        if client_nonce_b64 != expected_client_nonce_b64:
            raise BatchSupervisorError("broker attestation client_nonce mismatch")
        client_nonce_32b = base64.b64decode(client_nonce_b64.encode("ascii"), validate=True)
        expected_nonces = compute_broker_eat_nonces_v2(
            client_nonce_32b=client_nonce_32b,
            identity_doc=validated_ident,
        )

        hdr = _pyjwt.get_unverified_header(oidc_jwt)
        if hdr.get("alg") != "RS256" or not isinstance(hdr.get("kid"), str) or not hdr.get("kid"):
            raise BatchSupervisorError("broker attestation JWT header invalid")
        jwks = (jwks_fetcher or _default_cs_jwks_fetcher)()
        key = _canonical_jwks_keys(jwks).get(hdr["kid"])
        if key is None:
            raise BatchSupervisorError("broker attestation kid unknown")
        claims = _pyjwt.decode(
            oidc_jwt,
            key=key,
            algorithms=["RS256"],
            audience=rel["audience"],
            issuer=CONFIDENTIAL_SPACE_ISSUER,
            options={
                "require": ["exp", "iat", "nbf", "iss", "aud"],
                "verify_exp": False,
                "verify_nbf": False,
                "verify_iat": False,
            },
        )
        for fld in ("iat", "exp", "nbf"):
            val = claims.get(fld)
            if type(val) is not int or val < 0:
                raise BatchSupervisorError(f"broker attestation invalid {fld}")
        if claims["exp"] <= now_unix or claims["nbf"] > now_unix + 60 or claims["iat"] > now_unix + 60:
            raise BatchSupervisorError("broker attestation timestamps out of bounds")
        if claims.get("swname") != "CONFIDENTIAL_SPACE" or claims.get("secboot") is not True:
            raise BatchSupervisorError("broker attestation swname/secboot invalid")
        if claims.get("hwmodel") != rel["hwmodel"]:
            raise BatchSupervisorError("broker attestation hwmodel invalid")
        if claims.get("dbgstat") != "disabled-since-boot":
            raise BatchSupervisorError("broker attestation dbgstat invalid")
        if _parse_swversion(claims.get("swversion")) < int(rel["min_swversion"]):
            raise BatchSupervisorError("broker attestation swversion below floor")
        if claims.get("eat_nonce") != expected_nonces:
            raise BatchSupervisorError("broker attestation eat_nonce mismatch")
        submods = claims.get("submods")
        if not isinstance(submods, dict):
            raise BatchSupervisorError("broker attestation submods missing")
        container = submods.get("container")
        if not isinstance(container, dict):
            raise BatchSupervisorError("broker attestation container missing")
        if container.get("image_digest") not in rel["allowed_image_digests"]:
            raise BatchSupervisorError("broker attestation image_digest unapproved")
        if "cmd_override" in container and container["cmd_override"] != []:
            raise BatchSupervisorError("broker attestation cmd_override non-empty")
        if "env_override" in container and container["env_override"] != {}:
            raise BatchSupervisorError("broker attestation env_override non-empty")
        gce = submods.get("gce")
        if not isinstance(gce, dict) or gce.get("project_id") != rel["project_id"]:
            raise BatchSupervisorError("broker attestation project_id mismatch")
        if claims.get("google_service_accounts") != [rel["service_account"]]:
            raise BatchSupervisorError("broker attestation service account mismatch")
        return str(validated_ident["sign_pub_b64"]), str(validated_ident["boot_id"])
    except BatchSupervisorError:
        raise
    except Exception as exc:
        raise BatchSupervisorError(f"broker identity verification failed ({type(exc).__name__})") from exc


def _terminate_vllm_proc(proc: subprocess.Popen[bytes] | None, *, force_kill: bool = False) -> None:
    """Reliably terminate and reap vLLM's complete process group.

    When ``force_kill=True`` (e.g. aborting while vLLM is ``SIGSTOP``'d during Phase 1),
    sends ``SIGKILL`` directly to the process group so stopped processes die immediately
    without resuming into user space or hanging on queued ``SIGTERM``.
    """
    if proc is None:
        return
    try:
        pgid = os.getpgid(proc.pid)
    except OSError:
        pgid = None
    if force_kill:
        if pgid is not None:
            try:
                os.killpg(pgid, signal.SIGKILL)
            except OSError:
                pass
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=10)
        except Exception:
            pass
        return
    # Wake if suspended via SIGSTOP before SIGTERM so signal is delivered immediately.
    if pgid is not None:
        try:
            os.killpg(pgid, signal.SIGCONT)
        except OSError:
            pass
        try:
            os.killpg(pgid, signal.SIGTERM)
        except OSError:
            pass
    else:
        try:
            os.kill(proc.pid, signal.SIGCONT)
        except OSError:
            pass
        try:
            proc.terminate()
        except OSError:
            pass
    try:
        proc.wait(timeout=10)
    except Exception:
        if pgid is not None:
            try:
                os.killpg(pgid, signal.SIGKILL)
            except OSError:
                pass
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=10)
        except Exception:
            pass


def _suspend_process_group(proc: subprocess.Popen[bytes] | None) -> None:
    """Suspend vLLM process group before Phase 1 key release (temporal barrier)."""
    if proc is None:
        return
    try:
        pgid = os.getpgid(proc.pid)
        os.killpg(pgid, signal.SIGSTOP)
    except OSError as exc:
        raise BatchSupervisorError(f"failed to suspend vLLM before Phase 1 ({type(exc).__name__})") from exc


def _resume_process_group(proc: subprocess.Popen[bytes] | None) -> None:
    """Resume vLLM process group AFTER Phase 1 has wiped keys and exited."""
    if proc is None:
        return
    try:
        pgid = os.getpgid(proc.pid)
        os.killpg(pgid, signal.SIGCONT)
    except OSError as exc:
        raise BatchSupervisorError(f"failed to resume vLLM for Phase 2 ({type(exc).__name__})") from exc


def _terminate_child_proc(proc: Any, *, grace_s: float = 5.0) -> int:
    """Terminate and confirm reaping of a child subprocess; fails closed if reaping cannot be confirmed."""
    if proc is None:
        return 1
    poll_fn = getattr(proc, "poll", None)
    if callable(poll_fn) and poll_fn() is not None:
        return int(proc.wait())
    terminate_fn = getattr(proc, "terminate", None)
    if callable(terminate_fn):
        try:
            terminate_fn()
        except OSError:
            pass
    try:
        rc = int(proc.wait(timeout=grace_s))
        if not callable(poll_fn) or poll_fn() is not None:
            return rc
    except subprocess.TimeoutExpired:
        pass

    kill_fn = getattr(proc, "kill", None)
    if callable(kill_fn):
        try:
            kill_fn()
        except OSError:
            pass
    try:
        rc = int(proc.wait(timeout=grace_s))
    except subprocess.TimeoutExpired as exc:
        raise BatchSupervisorError("phase1_child_unreaped") from exc
    if callable(poll_fn) and poll_fn() is None:
        raise BatchSupervisorError("phase1_child_unreaped")
    return rc


def _clear_dir_fail_closed(path: Path) -> None:
    """Remove all entries under ``path`` without ignoring errors and verify it is empty."""
    if path.is_symlink():
        raise BatchSupervisorError("model_server_scratch_is_symlink")
    if not path.exists():
        return
    if not path.is_dir():
        raise BatchSupervisorError("model_server_scratch_not_dir")
    for dirpath, dirnames, filenames in os.walk(path):
        for dname in dirnames:
            dp = os.path.join(dirpath, dname)
            if not os.path.islink(dp):
                os.chmod(dp, 0o700)
        for fname in filenames:
            fp = os.path.join(dirpath, fname)
            if not os.path.islink(fp):
                os.chmod(fp, 0o600)
    for child in list(path.iterdir()):
        if child.is_dir() and not child.is_symlink():
            shutil.rmtree(child, ignore_errors=False)
        else:
            child.unlink()
    if any(path.iterdir()):
        raise BatchSupervisorError("model_server_scratch_not_empty")


def _model_server_jail(weights_dir: Path, uds_path: str) -> ServerJailSpec:
    """What the model server may see (`tee_platform.perimeter.server_jail`): the weights, its socket's folder and a scratch folder of its own."""
    socket_folder = Path(uds_path).parent
    for folder in (socket_folder, MODEL_SERVER_SCRATCH):
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    return ServerJailSpec(read_only=(weights_dir,), socket_folder=socket_folder, scratch=MODEL_SERVER_SCRATCH)


# Why the model server did not start: the only words about it that leave the worker (its log, the scheduler's ``drain_reason``).
VLLM_STARTUP_FAILURE_REASONS = (
    "worker_artifacts_failed",
    "vllm_model_files_invalid",
    "vllm_config_invalid",
    "vllm_jail_failed",
    "vllm_cuda_init_failed",
    "vllm_oom",
    "vllm_ready_timeout",
    "vllm_exited_early",
    "vllm_smoke_failed",
    "vllm_start_failed",
)
_VLLM_LOG_TAIL_BYTES = 64 * 1024
# Fixed text to look for in the log of a server that exited, in lower case; the first that is there decides. A bare "libcuda" comes last:
# the stack of an out-of-memory error names that library too.
_VLLM_LOG_MARKERS: tuple[tuple[bytes, str], ...] = (
    (b"jailerror", "vllm_jail_failed"),
    (b"cuda_error_operating_system", "vllm_cuda_init_failed"),
    (b"error 304", "vllm_cuda_init_failed"),
    (b"cuinit", "vllm_cuda_init_failed"),
    (b"cudagetdevicecount", "vllm_cuda_init_failed"),
    (b"cuda initialization", "vllm_cuda_init_failed"),
    (b"outofmemoryerror", "vllm_oom"),
    (b"out of memory", "vllm_oom"),
    (b"cuda_error_out_of_memory", "vllm_oom"),
    (b"libcuda", "vllm_cuda_init_failed"),
)


class VLLMStartupError(BatchSupervisorError):
    """The model server did not start. ``reason`` is one of ``VLLM_STARTUP_FAILURE_REASONS``, and the message holds nothing else."""

    def __init__(self, reason: str) -> None:
        self.reason = reason if reason in VLLM_STARTUP_FAILURE_REASONS else "vllm_start_failed"
        super().__init__(f"vllm startup/smoke failed ({self.reason})")


def _reason_in_vllm_log(log_path: Path) -> str | None:
    """The fixed reason whose marker is in the last 64 KiB of the log, if any. Nothing that was read is returned, logged or raised."""
    import stat

    try:
        fd = os.open(log_path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)      # no link, and no wait on a pipe
        with os.fdopen(fd, "rb") as fh:
            info = os.fstat(fh.fileno())
            if not stat.S_ISREG(info.st_mode):
                return None
            fh.seek(max(0, info.st_size - _VLLM_LOG_TAIL_BYTES))
            tail = fh.read(_VLLM_LOG_TAIL_BYTES).lower()
    except OSError:
        return None
    return next((reason for marker, reason in _VLLM_LOG_MARKERS if marker in tail), None)


def _classify_vllm_startup_failure(exc: BaseException, log_path: Path) -> str:
    """One of ``VLLM_STARTUP_FAILURE_REASONS``. The log is read only when the server exited by itself: the cause is nowhere else."""
    from tee_platform.perimeter.jail import JailError
    from tee_platform.perimeter.vllm import VLLMConfigError

    from .model_files import ModelFolderError
    from .serving import SmokeError

    if isinstance(exc, VLLMStartupError):
        return exc.reason
    for kind, reason in (
        (ModelFolderError, "vllm_model_files_invalid"),
        (VLLMConfigError, "vllm_config_invalid"),
        (JailError, "vllm_jail_failed"),
        (SmokeError, "vllm_smoke_failed"),
    ):
        if isinstance(exc, kind):
            return reason
    if isinstance(exc, VLLMRuntimeError):         # its texts are fixed (`wait_for_vllm_ready`)
        if "timed out" in str(exc):
            return "vllm_ready_timeout"
        if "exited prematurely" in str(exc):
            return _reason_in_vllm_log(log_path) or "vllm_exited_early"
    return "vllm_start_failed"


def _adapter_dirs(weights_dir: Path) -> dict[str, Path]:
    """The adapters the pinned weights hold, by name. Merged weights hold none."""
    return {p.name: p for p in sorted((weights_dir / "adapters").glob("*")) if p.is_dir()}


def _start_and_smoke_vllm(
    *,
    paths: RunnerPaths,
    supervisor_uds: str,
    vllm_log_path: Path,
    vllm_startup_timeout_s: float = DEFAULT_VLLM_STARTUP_TIMEOUT_SECONDS,
    reservation_expires_at: float | None = None,
    clock: Callable[[], float] = time.time,
    max_attempts: int = 2,
    enable_prefix_caching: bool | None = None,
    disable_uvicorn_access_log: bool = False,
    api_key: str | None = None,
    max_log_bytes: int | None = None,
    cache_salt: str | None = None,
) -> tuple[subprocess.Popen[bytes], Any, dict[str, Any]]:
    """Start local offline UDS vLLM and run structured smoke across all loaded adapters.

    Prefix caching is the production recipe's value (on) unless a caller names one. After the smoke, before any key exists,
    the start-up cache proof runs with ``cache_salt`` (one random value per model-server start when none is given) and its
    ``{queries_delta, hits_delta, hit, ok}`` is returned in ``meta["prefix_cache_probe"]``; a miss never fails the start.

    Retries at most once on startup/smoke failure, and skips the restart when
    ``reservation_expires_at`` has < ``MIN_VLLM_RESTART_LEASE_REMAINING_SECONDS`` left.

    Raises ``VLLMStartupError`` with the last attempt's reason, or ``ModelFolderError`` before the first attempt.
    """
    if enable_prefix_caching is None:
        enable_prefix_caching = bool(QWEN4_SERVING["enable_prefix_caching"])
    probe_salt = cache_salt or _new_cache_salt()
    model_family = _resolve_model_family(paths)
    is_qwen4 = model_family == "qwen4_multilora"
    adapters = _adapter_dirs(paths.weights_dir) if is_qwen4 else {}
    is_unified_0lora = is_qwen4 and not adapters
    smoke_models = list(adapters) or [paths.served_model_name]
    vllm_exe = shutil.which("vllm") or "vllm"
    if is_qwen4:
        check_model_folder(paths.weights_dir / "base")       # it runs the tokenizer's code: only the public files by content, and weights
        cfg = VLLMLaunchConfig.for_qwen4_multilora(
            base_model_path=str(paths.weights_dir / "base"),
            adapters={name: str(path) for name, path in adapters.items()},
            uds_path=supervisor_uds,
            vllm_executable=vllm_exe,
            enable_prefix_caching=enable_prefix_caching,
            disable_uvicorn_access_log=disable_uvicorn_access_log,
            api_key=api_key,
        )
    else:
        cfg = VLLMLaunchConfig(
            model_path=str(paths.weights_dir),
            served_model_name=paths.served_model_name,
            uds_path=supervisor_uds,
            vllm_executable=vllm_exe,
            enable_prefix_caching=enable_prefix_caching,
            prefix_caching_hash_algo="sha256",
            max_num_seqs=64,
            disable_uvicorn_access_log=disable_uvicorn_access_log,
            api_key=api_key,
        )

    failure_reason = "vllm_start_failed"
    attempts = max(1, min(2, int(max_attempts)))
    for attempt in range(attempts):
        if attempt > 0 and reservation_expires_at is not None:
            remaining = float(reservation_expires_at) - float(clock())
            if remaining < MIN_VLLM_RESTART_LEASE_REMAINING_SECONDS:
                log.warning(
                    "vllm_restart_skipped_insufficient_lease remaining_s=%.1f",
                    remaining,
                )
                break
        vllm_log_f = None
        proc: subprocess.Popen[bytes] | None = None
        try:
            spawn_kwargs: dict[str, Any] = {"log_path": vllm_log_path, "server_jail": _model_server_jail(paths.weights_dir, supervisor_uds)}
            if max_log_bytes is not None:
                spawn_kwargs["max_log_bytes"] = max_log_bytes
            proc, vllm_log_f = _platform_spawn_vllm_process(
                cfg.to_launch_spec(),
                **spawn_kwargs,
            )
            ready_kwargs: dict[str, Any] = {
                "uds_path": supervisor_uds,
                "proc": proc,
                "timeout_s": vllm_startup_timeout_s,
            }
            if api_key is not None:
                ready_kwargs["api_key"] = api_key
            wait_for_vllm_ready(**ready_kwargs)
            for name in smoke_models:
                run_structured_smoke(model=name, uds_path=supervisor_uds, api_key=api_key, is_qwen4=is_qwen4)
            meta = {
                "model_family": model_family,
                "is_qwen4": is_qwen4,
                "adapters": tuple(adapters),
                "unified_0lora": is_unified_0lora,
                "prefix_cache_probe": _run_startup_cache_probe(
                    supervisor_uds=supervisor_uds,
                    transport=None,
                    api_key=api_key,
                    cache_salt=probe_salt,
                    model=_probe_model(adapters=tuple(adapters), served_model_name=paths.served_model_name),
                ),
            }
            return proc, vllm_log_f, meta
        except Exception as exc:
            _terminate_vllm_proc(proc)
            log_drain = getattr(vllm_log_f, "_thread", None)      # the pool's bounded log: closing it drops what is still in the pipe
            if log_drain is not None:
                log_drain.join(timeout=2.0)
            failure_reason = _classify_vllm_startup_failure(exc, vllm_log_path)
            log.error("vllm_startup_or_smoke_failed attempt=%d reason=%s exc=%s", attempt + 1, failure_reason, type(exc).__name__)
            if vllm_log_f is not None:
                try:
                    vllm_log_f.close()
                except Exception:
                    pass
            if os.path.lexists(supervisor_uds):
                try:
                    os.unlink(supervisor_uds)
                except OSError:
                    pass
    raise VLLMStartupError(failure_reason)


def discover_batch_target(
    *,
    metadata_transport: httpx.BaseTransport | None = None,
) -> tuple[str, str] | None:
    """Return ``(batch_id, scheduler_url)`` if booted in batch mode, else ``None``."""
    batch_id = _metadata_get(
        "/instance/attributes/tl-batch-id",
        metadata_transport=metadata_transport,
    ) or (os.environ.get("TL_BATCH_ID", "").strip() or None)
    if not batch_id:
        return None
    scheduler_url = _metadata_get(
        "/instance/attributes/tl-scheduler-url",
        metadata_transport=metadata_transport,
    ) or (os.environ.get("TL_SCHEDULER_URL", "").strip() or None)
    if not scheduler_url:
        raise BatchSupervisorError("missing tl-scheduler-url for batch mode")
    return _validate_safe_id(batch_id, "batch_id"), _validate_scheduler_url(scheduler_url)


class _JobScopedVLLMProxy(JobScopedVLLMProxy):
    """Per-job allowlisted HTTP-over-UDS proxy with Threadline ``tl-`` / ``tl-uds-`` prefixes."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        kwargs.setdefault("request_id_prefix", "tl")
        kwargs.setdefault("temp_sock_prefix", "tl-uds-")
        super().__init__(*args, **kwargs)


def _request_batch_oidc_token(nonces: list[str]) -> str:
    return _platform_request_batch_oidc_token(
        nonces,
        domain_spec=THREADLINE_COMPAT_DOMAIN,
        socket_path=LAUNCHER_SOCKET,
    )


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
        content: bytes | None = None,
        headers: dict[str, str] | None = None,
        params: dict[str, str] | None = None,
    ) -> httpx.Response:
        # GCE metadata OIDC identity tokens expire after 60 minutes; fetch a fresh token
        # per scheduler interaction and retry once on 401 so multi-hour batches never fail at commit.
        for attempt in range(2):
            fresh_token = fetch_scheduler_identity_token(
                base_url, metadata_transport=metadata_transport
            )
            with _make_scheduler_client(
                base_url, fresh_token, scheduler_transport=scheduler_transport, timeout=timeout
            ) as sched:
                resp = sched.request(
                    method, path, json=json_body, content=content, headers=headers, params=params
                )
            if resp.status_code != 401 or attempt == 1:
                return resp
        return resp

    return _scheduler_call


def _load_runtime(
    runtime_manifest_path: Path | None,
    weights_dir: Path | None,
    *,
    runtime_dir: Path | None = None,
    closed_code_archive: Path | None = None,
    artifacts_gcs_prefix: str | None = None,
    metadata_transport: httpx.BaseTransport | None = None,
    gcs_transport: httpx.BaseTransport | None = None,
    allow_download: bool = True,
) -> tuple[RunnerPaths, str, str, str]:
    paths = RunnerPaths(
        runtime_manifest_path=runtime_manifest_path or RunnerPaths().runtime_manifest_path,
        weights_dir=weights_dir or RunnerPaths().weights_dir,
    )
    manifest_path = _resolve_runtime_manifest_path(paths)
    if is_closed_pins_manifest(manifest_path):
        try:
            verified = ensure_runtime_artifacts(
                pins_path=manifest_path,
                runtime_dir=runtime_dir or Path(os.environ.get(ARTIFACTS_DIR_ENV, str(DEFAULT_ARTIFACTS_DIR))),
                weights_dir=weights_dir,
                closed_code_archive=closed_code_archive,
                artifacts_gcs_prefix=artifacts_gcs_prefix,
                metadata_transport=metadata_transport,
                gcs_transport=gcs_transport,
                allow_download=allow_download,
            )
        except ArtifactLoaderError as exc:
            raise BatchSupervisorError(str(exc)) from exc
        resolved_paths = RunnerPaths(
            runtime_manifest_path=verified.pins_path,
            weights_dir=verified.weights_dir,
            served_model_name=verified.pins.served_model_name,
            model_family=verified.pins.model_family,
        )
        manifest_doc = json.loads(verified.pins_path.read_text(encoding="utf-8"))
        return (
            resolved_paths,
            verified.pins.raw_sha256_hex,
            verified.pins.weights_hash,
            _platform_discover_image_digest(manifest_doc),
        )
    manifest_doc, _raw_manifest, rm_digest = _platform_verify_runtime_and_weights(
        runtime_manifest_path=manifest_path,
        weights_dir=paths.weights_dir,
    )
    return (
        paths,
        rm_digest.removeprefix("sha256:"),
        str(manifest_doc["weights_hash"]),
        _platform_discover_image_digest(manifest_doc),
    )


def _enforce_phase_a_tenancy(jobs: list[Mapping[str, Any]], *, allow_multi_tenant: bool) -> int:
    """Count tenants; with ``allow_multi_tenant=False`` fail closed (BEFORE any key release) on a mix.

    Multi-tenant batches are permitted by default ONLY because the Key-Broker enforces attested
    per-grant ``cobatch`` consent; strict single-tenant callers pass ``allow_multi_tenant=False``.
    """
    tenants = {str(j.get("tenant_id")) for j in jobs}
    if len(tenants) > 1 and not allow_multi_tenant:
        raise BatchSupervisorError("batch must be single-tenant")
    return len(tenants)


def _write_batch_state(batch_root: Path, state: Mapping[str, Any]) -> None:
    batch_root.mkdir(parents=True, mode=0o700, exist_ok=True)
    target = batch_root / BATCH_STATE_FILENAME
    payload = json.dumps(state, sort_keys=True, separators=(",", ":")).encode("utf-8")
    tmp_path = batch_root / f".{BATCH_STATE_FILENAME}.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(4)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(tmp_path), flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, target)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _read_batch_state(batch_root: Path) -> dict[str, Any] | None:
    p = batch_root / BATCH_STATE_FILENAME
    if not p.is_file() or p.is_symlink():
        return None
    loaded = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        raise ValueError("batch_state must be a JSON object")
    return loaded


# ---- Phase 1: key release + decrypt (keys die here) -----------------------


def _verify_preverified_runtime(
    *,
    runtime_manifest_path: Path | None,
    weights_dir: Path | None,
    closed_code_archive: Path | None,
    preverified_runtime: Mapping[str, Any],
) -> tuple[RunnerPaths, str, str, str]:
    """Fast-path check for Phase 1 when the parent already hash-verified closed-pins artifacts at boot."""
    paths = RunnerPaths(
        runtime_manifest_path=runtime_manifest_path or RunnerPaths().runtime_manifest_path,
        weights_dir=weights_dir or RunnerPaths().weights_dir,
    )
    exp_rm_sha = preverified_runtime.get("rm_sha256")
    exp_w_hash = preverified_runtime.get("weights_hash")
    raw_stats = preverified_runtime.get("stats")
    if (
        not isinstance(exp_rm_sha, str)
        or not isinstance(exp_w_hash, str)
        or not isinstance(raw_stats, list)
        or not raw_stats
    ):
        raise ArtifactLoaderError("invalid preverified runtime snapshot")
    expected_stats = tuple(tuple(row) for row in raw_stats)
    if paths.runtime_manifest_path.is_symlink() or not paths.runtime_manifest_path.is_file():
        raise ArtifactLoaderError("runtime manifest missing")
    rm_raw = paths.runtime_manifest_path.read_bytes()
    actual_rm_sha = hashlib.sha256(rm_raw).hexdigest()
    if not hmac.compare_digest(actual_rm_sha, exp_rm_sha):
        raise ArtifactLoaderError("runtime manifest changed since boot")
    actual_stats = snapshot_artifact_stats(paths.weights_dir, closed_code_archive)
    if actual_stats != expected_stats:
        raise ArtifactLoaderError("runtime artifacts changed since boot")
    manifest_doc = json.loads(rm_raw.decode("utf-8"))
    image_digest = _platform_discover_image_digest(manifest_doc)
    return paths, actual_rm_sha, exp_w_hash, image_digest


def run_batch_phase1(
    *,
    batch_id: str,
    scheduler_url: str,
    broker_ed25519_pub_b64: str | None = None,
    broker_roots_path: Path | None = None,
    min_broker_release_version: int | None = None,
    broker_jwks_fetcher: Callable[[], dict[str, Any]] | None = None,
    clock: Callable[[], float] = time.time,
    retry_sleep: Callable[[float], None] = time.sleep,
    batch_root_dir: Path = Path("/tmp/tl-batch"),
    runtime_manifest_path: Path | None = None,
    weights_dir: Path | None = None,
    closed_code_archive: Path | None = None,
    runtime_dir: Path | None = None,
    preverified_runtime: Mapping[str, Any] | None = None,
    metadata_transport: httpx.BaseTransport | None = None,
    scheduler_transport: httpx.BaseTransport | None = None,
    attest_fn: Callable[[list[str]], str] | None = None,
    fail_closed_hardening: bool = False,
    allow_multi_tenant: bool = True,
    seed_out_fd: int | None = None,
    seed_out_buf: bytearray | None = None,
    sealer_contexts_out: dict[str, dict[str, Any]] | None = None,
    framed_ipc_out: bool = False,
    release_meta_out: dict[str, Any] | None = None,
    heartbeat_interval_s: float = DEFAULT_HEARTBEAT_INTERVAL_SECONDS,
) -> dict[str, Any]:
    """Phase 1: attest, verify broker identity, release keys, decrypt inputs per-job, emit IPC/seed.

    On return ``worker_x25519_priv``, the Ed25519 private key objects, every DEK, and the
    local seed buffer are wiped/dropped. ZERO ``.sealer_sign.key`` file is written to disk in
    Phase 1, and when IPC/in-memory ``sealer_contexts_out`` is used ZERO ``sealer_context.json``
    is written to Phase-2-writable disk. Per-job decrypt failures isolate cleanly so
    honest siblings continue.
    """
    if fail_closed_hardening:
        harden_process(fail_closed=True)
    install_logging_policy(("gen_perimeter",))
    _validate_safe_id(batch_id, "batch_id")
    base_url = _validate_scheduler_url(scheduler_url)
    _scheduler_call = _make_scheduler_call(
        base_url, metadata_transport=metadata_transport, scheduler_transport=scheduler_transport
    )
    if preverified_runtime is not None:
        _paths, rm_hash_hex, weights_hash, image_digest = _verify_preverified_runtime(
            runtime_manifest_path=runtime_manifest_path,
            weights_dir=weights_dir,
            closed_code_archive=closed_code_archive,
            preverified_runtime=preverified_runtime,
        )
    else:
        _paths, rm_hash_hex, weights_hash, image_digest = _load_runtime(
            runtime_manifest_path,
            weights_dir,
            runtime_dir=runtime_dir,
            closed_code_archive=closed_code_archive,
            metadata_transport=metadata_transport,
            allow_download=False,
        )

    batch_root = Path(batch_root_dir)
    if batch_root.exists():
        secure_scrub_tree(batch_root)
    batch_root.mkdir(parents=True, mode=0o700, exist_ok=True)

    worker_ed_seed_buf = bytearray()
    worker_x_priv = None
    worker_ed_priv = None
    key_buf = bytearray()
    prior_key_buf = bytearray()
    seed_fd_closed = False
    release_state = "unreleased"
    attempt_id = ""
    phase1_failures: dict[str, str] = {}
    sealer_contexts: dict[str, dict[str, Any]] = {}
    hb_ctx = _WorkerHeartbeat(
        scheduler_call=_scheduler_call,
        batch_id=batch_id,
        phase="phase1",
        interval_s=heartbeat_interval_s,
    )
    hb_ctx.__enter__()
    try:
        def _download_with_retry(path: str) -> bytes:
            last_err: Exception | None = None
            for attempt in range(3):
                try:
                    br = _scheduler_call("GET", path, timeout=180.0)
                    if br.status_code == 200:
                        return br.content
                    retryable = br.status_code == 429 or 500 <= br.status_code < 600
                    last_err = BatchSupervisorError(f"bundle download failed status={br.status_code}")
                    if not retryable or attempt == 2:
                        raise last_err
                except BatchSupervisorError:
                    raise
                except Exception as exc:
                    last_err = exc
                    if attempt == 2:
                        raise BatchSupervisorError(f"bundle download failed ({type(exc).__name__})") from None
                retry_sleep(float(1 << attempt))
            raise BatchSupervisorError(f"bundle download failed ({type(last_err).__name__})")

        # 1-3. Fetch batch descriptor, verify broker identity + reservation, download bundles,
        # attest, and request batch key release. Retry ONCE cleanly if the broker shrunk the
        # unreleased reservation after a member expired or was operator-cancelled (409 batch_membership_changed).
        job_specs_by_id: dict[str, dict[str, Any]] = {}
        encrypted_bundles: dict[str, dict[str, bytes]] = {}
        encrypted_prior_states: dict[str, bytes] = {}
        download_errors: dict[str, Exception] = {}
        pinned_broker_pub = b""
        broker_boot_id = ""
        batch_commitment = ""
        jobs: list[dict[str, Any]] = []
        worker_jwt_bytes = b""
        worker_jwt_sha = ""
        worker_ed_pub_b64 = ""
        rel_resp: httpx.Response | None = None

        for membership_attempt in range(2):
            worker_broker_nonce_b64 = base64.b64encode(os.urandom(32)).decode("ascii")
            b_resp = _scheduler_call(
                "GET",
                f"/v1/teegen/batches/{batch_id}/worker/batch",
                timeout=120.0,
                params={"client_nonce_b64": worker_broker_nonce_b64},
            )
            if b_resp.status_code != 200:
                raise BatchSupervisorError(f"failed to fetch batch status={b_resp.status_code}")
            batch_doc = b_resp.json()

            attempt_id = _validate_safe_id(batch_doc["attempt_id"], "attempt_id")
            hb_ctx.set_attempt_id(attempt_id)
            reservation_wrap = batch_doc["reservation"]
            res_body = reservation_wrap["reservation"]
            res_sig_b64 = reservation_wrap["signature_b64"]

            verified_broker = _verify_broker_identity_from_batch_doc(
                batch_doc,
                broker_roots_path=broker_roots_path,
                min_broker_release_version=min_broker_release_version,
                jwks_fetcher=broker_jwks_fetcher,
                expected_client_nonce_b64=worker_broker_nonce_b64,
                clock=clock,
            )
            pinned_broker_pub_b64, v_boot_id = verified_broker
            if broker_ed25519_pub_b64 and broker_ed25519_pub_b64 != pinned_broker_pub_b64:
                raise BatchSupervisorError("broker Ed25519 pubkey mismatch against attested identity")
            if str(res_body["broker_boot_id"]) != v_boot_id:
                raise BatchSupervisorError("broker boot_id mismatch against attested identity")

            pinned_broker_pub = base64.b64decode(pinned_broker_pub_b64.encode("ascii"), validate=True)
            if str(res_body["broker_ed25519_pub_b64"]) != pinned_broker_pub_b64:
                raise BatchSupervisorError("broker Ed25519 pubkey mismatch")
            verify_broker_message(SIG_DOMAIN_BATCH_RESERVE, res_body, res_sig_b64, pinned_broker_pub)
            if str(res_body["batch_id"]) != batch_id or str(res_body["attempt_id"]) != attempt_id:
                raise BatchSupervisorError("batch reservation identity mismatch")
            broker_boot_id = _validate_safe_id(res_body["broker_boot_id"], "broker_boot_id")
            broker_nonce_32b = base64.b64decode(
                str(res_body["broker_nonce_b64"]).encode("ascii"), validate=True
            )
            batch_commitment = str(res_body["batch_commitment"])
            jobs = list(batch_doc["jobs"])
            if sorted(j["job_id"] for j in jobs) != sorted(res_body["job_ids"]):
                raise BatchSupervisorError("batch jobs differ from signed reservation")
            # Fail closed BEFORE requesting key release when strict single-tenant mode is enabled.
            _enforce_phase_a_tenancy(jobs, allow_multi_tenant=allow_multi_tenant)

            # 2. Download encrypted bundles per job with 3x transient retry & per-job fault isolation.
            next_specs: dict[str, dict[str, Any]] = {}
            next_bundles: dict[str, dict[str, bytes]] = {}
            next_prior: dict[str, bytes] = {}
            next_errors: dict[str, Exception] = {}
            for j in jobs:
                jid = _validate_safe_id(j["job_id"], "job_id")
                next_specs[jid] = j
                if jid in encrypted_bundles and jid not in download_errors and encrypted_bundles[jid]:
                    next_bundles[jid] = encrypted_bundles[jid]
                    if jid in encrypted_prior_states:
                        next_prior[jid] = encrypted_prior_states[jid]
                    continue
                next_bundles[jid] = {}
                uploaded_meta = j.get("uploaded_bundles") or {}
                try:
                    for bid in j["bundle_ids"]:
                        _validate_safe_id(bid, "bundle_id")
                        raw_b = _download_with_retry(f"/v1/teegen/jobs/{jid}/worker/bundles/{bid}")
                        meta_entry = uploaded_meta.get(bid)
                        if isinstance(meta_entry, Mapping) and "sha256" in meta_entry:
                            if hashlib.sha256(raw_b).hexdigest() != str(meta_entry["sha256"]).lower():
                                raise BatchSupervisorError(f"bundle sha256 mismatch job={jid}")
                        next_bundles[jid][bid] = raw_b
                    if int(j.get("seq") or 1) > 1:
                        if isinstance(j.get("prior_state_enc_b64"), str) and j["prior_state_enc_b64"]:
                            next_prior[jid] = base64.b64decode(
                                j["prior_state_enc_b64"].encode("ascii"), validate=True
                            )
                        elif isinstance(j.get("prior_state_bundle_id"), str) and j["prior_state_bundle_id"]:
                            p_bid = _validate_safe_id(j["prior_state_bundle_id"], "prior_state_bundle_id")
                            next_prior[jid] = _download_with_retry(
                                f"/v1/teegen/jobs/{jid}/worker/bundles/{p_bid}"
                            )
                except Exception as exc:
                    next_errors[jid] = exc
                    next_bundles[jid] = {}
            job_specs_by_id = next_specs
            encrypted_bundles = next_bundles
            encrypted_prior_states = next_prior
            download_errors = next_errors

            if len(download_errors) == len(jobs):
                # All jobs failed bundle download BEFORE release -> fail pre-release without burning grants!
                first_exc = next(iter(download_errors.values()))
                raise BatchSupervisorError(f"all batch bundle downloads failed ({type(first_exc).__name__})")

            # 3. Generate ephemeral worker X25519 + Ed25519 keys, attest, and request batch key release (3x retry).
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
            )
            oidc_jwt = (attest_fn or _request_batch_oidc_token)(nonces)
            worker_jwt_bytes = oidc_jwt.encode("utf-8")
            worker_jwt_sha = hashlib.sha256(worker_jwt_bytes).hexdigest()

            release_payload = {
                "attempt_id": attempt_id,
                "oidc_jwt": oidc_jwt,
                "worker_x25519_pub_b64": worker_x_pub_b64,
                "worker_ed25519_pub_b64": worker_ed_pub_b64,
                "runtime_manifest_hash_hex": rm_hash_hex,
                "image_digest": image_digest,
                "weights_hash": weights_hash,
            }
            rel_resp = None
            membership_changed = False
            for attempt in range(3):
                try:
                    rel_resp = _scheduler_call(
                        "POST",
                        f"/v1/teegen/batches/{batch_id}/worker/release",
                        timeout=120.0,
                        json_body=release_payload,
                    )
                    if rel_resp.status_code == 200:
                        release_state = "released"
                        break
                    if rel_resp.status_code == 409 and membership_attempt == 0:
                        try:
                            detail = str((rel_resp.json() or {}).get("detail") or "")
                        except Exception:
                            detail = ""
                        if detail == "batch_membership_changed":
                            release_state = "unreleased"
                            membership_changed = True
                            log.info("batch_membership_changed_retry batch_id=%s", batch_id)
                            break
                    retryable = rel_resp.status_code == 429 or 500 <= rel_resp.status_code < 600
                    if not retryable:
                        release_state = "unreleased"
                        raise BatchSupervisorError(f"batch key release failed status={rel_resp.status_code}")
                    release_state = "unknown"
                    if attempt == 2:
                        raise BatchSupervisorError(f"batch key release failed status={rel_resp.status_code}")
                except BatchSupervisorError:
                    raise
                except Exception as exc:
                    release_state = "unknown"
                    if attempt == 2:
                        raise BatchSupervisorError(f"batch key release transport error ({type(exc).__name__})") from None
                retry_sleep(float(2 << attempt))
            if membership_changed:
                continue
            break
        assert rel_resp is not None
        release_doc = rel_resp.json()

        # 4. Verify Broker v2 batch release signature & Merkle root BEFORE opening any envelope!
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

        # Cross-check commitment, tenancy/isolation claims, and RFC 6962 Merkle root.
        envelopes = list(release_doc["job_envelopes"])
        recomputed_commit = compute_batch_commitment(
            batch_id=batch_id,
            attempt_id=attempt_id,
            job_specs=envelopes,
        )
        if recomputed_commit != batch_commitment:
            raise BatchSupervisorError("released job envelopes mismatch batch_commitment")

        env_tenants = {str(e["tenant_id"]) for e in envelopes}
        n_tenants = len(env_tenants)
        if (
            int(batch_header.get("n_jobs", -1)) != len(envelopes)
            or int(batch_header.get("n_tenants", -1)) != n_tenants
            or int(batch_header.get("n_jobs", -1)) != len(jobs)
        ):
            raise BatchSupervisorError("batch release header tenancy mismatch")
        if n_tenants > 1 and not allow_multi_tenant:
            raise BatchSupervisorError("batch must be single-tenant")
        expected_profile = (
            ISOLATION_PROFILE_SINGLE_TENANT if n_tenants == 1 else ISOLATION_PROFILE_SHARED_TEE
        )
        if str(batch_header.get("isolation_profile")) != expected_profile:
            raise BatchSupervisorError("batch release isolation_profile mismatch")
        leaf_hashes = []
        for env in sorted(envelopes, key=lambda e: str(e["job_id"])):
            sealed_raw = base64.b64decode(
                env["sealed_key_release_b64"].encode("ascii"), validate=True
            )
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

        # 5. Per-job fault-isolated decrypt into isolated per-job dirs, verify input manifest hashes, zeroize DEKs.
        job_records: list[dict[str, Any]] = []
        keep_ctx_in_memory_only = framed_ipc_out or (sealer_contexts_out is not None)
        for env in envelopes:
            jid = _validate_safe_id(env["job_id"], "job_id")
            spec = job_specs_by_id[jid]
            job_dir = batch_root / jid
            try:
                if jid in download_errors:
                    raise download_errors[jid]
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

                sealed = base64.b64decode(
                    env["sealed_key_release_b64"].encode("ascii"), validate=True
                )
                kr = open_broker_job_release(
                    sealed=sealed,
                    worker_x25519_priv=worker_x_priv,
                    worker_oidc_jwt_utf8=worker_jwt_bytes,
                    broker_ed25519_pub_32b=pinned_broker_pub,
                    aad=aad_expected,
                    expected_seq=int(spec["seq"]),
                    expected_prev_manifest_hash=spec["prev_manifest_hash"],
                )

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

                if (
                    hashlib.sha256(canonical_json(compact_manifest)).hexdigest()
                    != spec["input_manifest_sha256"]
                ):
                    raise BatchSupervisorError(f"input manifest hash mismatch job={jid}")

                # Decrypt incremental prior-state bundle when prior_state_key is present.
                raw_prior_ct = encrypted_prior_states.pop(jid, None)
                if raw_prior_ct is not None:
                    if kr.prior_state_key is None:
                        raise BatchSupervisorError(f"prior_state_key missing job={jid}")
                    prior_key_buf = bytearray(kr.prior_state_key)
                    try:
                        prior_pt = open_input_bundle(raw_prior_ct, key_32b=bytes(prior_key_buf), aad=b"")
                    finally:
                        zeroize_bytearray(prior_key_buf)
                    write_private_bytes(in_dir / "prior-graph-state.json", prior_pt)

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
                sealer_contexts[jid] = sealer_ctx
                # Keep sealer_context strictly in memory whenever IPC/in-memory handoff is used;
                # only write sealer_context.json for legacy direct Phase1->Phase3 callers without IPC.
                if not keep_ctx_in_memory_only:
                    write_private_bytes(
                        job_dir / "sealer_context.json",
                        json.dumps(sealer_ctx, sort_keys=True).encode("utf-8"),
                    )
                encrypted_bundles.pop(jid, None)
                job_records.append({
                    "job_id": jid,
                    "tenant_id": spec["tenant_id"],
                    "seq": int(spec["seq"]),
                    "prev_manifest_hash": spec["prev_manifest_hash"],
                })
            except Exception as exc:
                failure_code = _classify_phase1_failure(exc)
                log.error("phase1_job_failed job_id=%s code=%s exc=%s", jid, failure_code, type(exc).__name__)
                phase1_failures[jid] = failure_code
                encrypted_bundles.pop(jid, None)
                encrypted_prior_states.pop(jid, None)
                try:
                    secure_scrub_tree(job_dir)
                except Exception:
                    pass
                _report_job_failure(
                    _scheduler_call,
                    job_id=jid,
                    attempt_id=attempt_id,
                    failure_code=failure_code,
                )

        state = {
            "batch_id": batch_id,
            "attempt_id": attempt_id,
            "release_state": release_state,
            "n_jobs": len(job_records),
            "n_tenants": n_tenants,
            "isolation_profile": expected_profile,
            "jobs": job_records,
            "phase1_failures": dict(phase1_failures),
        }
        _write_batch_state(batch_root, state)
        if sealer_contexts_out is not None:
            sealer_contexts_out.clear()
            sealer_contexts_out.update(sealer_contexts)
        if release_meta_out is not None:
            release_meta_out["attempt_id"] = attempt_id
            release_meta_out["release_state"] = release_state
            release_meta_out["phase1_failures"] = dict(phase1_failures)
        if seed_out_fd is not None:
            seed_fd_closed = True
            if framed_ipc_out:
                ipc_buf = _encode_phase1_ipc_payload(
                    seed_bytes=worker_ed_seed_buf,
                    attempt_id=attempt_id,
                    release_state=release_state,
                    sealer_contexts=sealer_contexts,
                    phase1_failures=phase1_failures,
                )
                try:
                    _write_ipc_frame(seed_out_fd, ipc_buf)
                finally:
                    zeroize_bytearray(ipc_buf)
            else:
                _write_seed_fd(seed_out_fd, worker_ed_seed_buf)
        if seed_out_buf is not None:
            seed_out_buf[:] = worker_ed_seed_buf
        return state
    finally:
        hb_ctx.__exit__(None, None, None)
        if release_meta_out is not None and "release_state" not in release_meta_out:
            release_meta_out["attempt_id"] = attempt_id
            release_meta_out["release_state"] = release_state
            release_meta_out["phase1_failures"] = dict(phase1_failures)
        if seed_out_fd is not None and not seed_fd_closed:
            try:
                os.close(seed_out_fd)
            except OSError:
                pass
        # Wipe every secret held by this phase before returning / exiting.
        zeroize_bytearray(worker_ed_seed_buf)
        zeroize_bytearray(key_buf)
        zeroize_bytearray(prior_key_buf)
        worker_x_priv = None
        worker_ed_priv = None
        del worker_x_priv, worker_ed_priv
        gc.collect()


# ---- Phase 2: vLLM + extraction (NO key material in this process) ---------


# Telemetry names for the injected extraction harness, which only tests use; a real job runs in the box. They are a small part of the
# extraction's telemetry schema, and a test in the closed repository holds the counters to it.
_PUBLIC_LLM_STAGES: frozenset[str] = frozenset({"notes", "health_smoke", "other"})
_PUBLIC_PIPELINE_STEPS: frozenset[str] = frozenset({"notes", "build", "sql", "pages", "checks"})
_PUBLIC_BUILD_STEP_PREFIX_MAP: tuple[tuple[str, str], ...] = (("1 ", "stage_1"),)
_PUBLIC_SUBSTEPS_BY_STEP: dict[str, frozenset[str]] = {
    "notes": frozenset({"notes"}),
    "build": frozenset({"stage_1"}),
    "sql": frozenset({"write_disk"}),
}
_PUBLIC_PIPELINE_COUNTERS: dict[str, dict[str, tuple[str, ...]]] = {
    "notes": {
        "month_summaries_capped": ("month_summaries_capped",),
        "month_summaries_condensed": ("month_summaries_condensed",),
    },
    "build": {
        "contacts_over_rows_budget": ("descriptions", "contacts_over_rows_budget"),
    },
}
_PUBLIC_TELEMETRY_SECTIONS: dict[str, frozenset[str]] = {
    "steps": _PUBLIC_PIPELINE_STEPS,
    **_PUBLIC_SUBSTEPS_BY_STEP,
}


@dataclass
class _InjectedOwnerConfig:
    """Public test-only stand-in for owner metadata passed to injected ``run_extraction_fn`` callables."""

    owner_name: str
    time_zone: str
    account_id: str
    workers: int
    owner_birth_year: int | None = None


class _InjectedTransport:
    """Public test-only HTTP UDS transport handed to injected ``run_extraction_fn`` callables."""

    def __init__(self, *, uds_path: str, proxy_auth_token: str | None) -> None:
        self._stage_telemetry = StageTelemetryTracker(allowed_stages=_PUBLIC_LLM_STAGES)
        self._transport = httpx.HTTPTransport(uds=uds_path)
        headers = {"Authorization": f"Bearer {proxy_auth_token}"} if proxy_auth_token else {}
        self._client = httpx.Client(
            transport=self._transport,
            base_url="http://localhost",
            headers=headers,
            timeout=30.0,
            trust_env=False,
            follow_redirects=False,
        )

    def stage_telemetry_snapshot(self) -> dict[str, Any]:
        return self._stage_telemetry.snapshot()

    def close(self) -> None:
        self._client.close()


class _InjectedProvider:
    """Public test-only provider wrapper handed to injected ``run_extraction_fn`` callables."""

    def __init__(self, transport: _InjectedTransport) -> None:
        self.transport = transport


def _run_injected_extraction(
    *,
    batch_root: Path,
    item: Mapping[str, Any],
    proxy_uds: str,
    per_job_workers: int,
    proxy_auth_token: str | None,
    extract_callable: Callable[..., Any] | None,
) -> Path:
    """Tests only (zero closed-code imports): run an injected ``run_extraction_fn`` against the per-job UDS proxy."""
    if extract_callable is None:
        raise BatchSupervisorError("run_extraction_fn is required for in-memory test transport execution")
    jid = _validate_safe_id(item["job_id"], "job_id")
    jdir = batch_root / jid
    in_dir = jdir / "in"
    work_dir = jdir / "work"
    uploads_dir = jdir / "uploads"
    out_dir = work_dir / "out"
    work_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    out_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    upload_files = _stage_uploads_from_in_dir(in_dir, uploads_dir)
    prior_state_dir = _stage_prior_state_if_present(in_dir, work_dir)
    owner_name, time_zone, owner_birth_year = _read_owner_metadata(upload_files)
    _assert_local_vllm_uds_only(proxy_uds)
    unlink_stale_sidecar(work_dir / STAGE_TELEMETRY_FILENAME)
    transport = _InjectedTransport(uds_path=proxy_uds, proxy_auth_token=proxy_auth_token)
    provider = _InjectedProvider(transport)
    try:
        extract_res = extract_callable(
            uploads_dir=uploads_dir,
            work_dir=work_dir,
            owner_config=_InjectedOwnerConfig(
                owner_name=owner_name,
                time_zone=time_zone,
                account_id=str(item["tenant_id"]),
                workers=per_job_workers,
                owner_birth_year=owner_birth_year,
            ),
            prior_state_dir=prior_state_dir,
            provider=provider,
            model_profile=None,
            seq=int(item["seq"]),
            prev_manifest_hash=item["prev_manifest_hash"],
        )
    finally:
        try:
            stage_doc = sanitize_stage_telemetry(
                {
                    "llm_by_stage": transport.stage_telemetry_snapshot(),
                    "pipeline_substeps": extract_pipeline_substeps(
                        work_dir / "run" / "manifest.json",
                        allowed_steps=_PUBLIC_PIPELINE_STEPS,
                        allowed_substeps_by_step=_PUBLIC_SUBSTEPS_BY_STEP,
                        build_step_prefix_map=_PUBLIC_BUILD_STEP_PREFIX_MAP,
                    ),
                    "pipeline_counters": extract_pipeline_counters(
                        work_dir / "run" / "manifest.json",
                        allowed_counters=_PUBLIC_PIPELINE_COUNTERS,
                    ),
                },
                allowed_stages=_PUBLIC_LLM_STAGES,
                allowed_sections=_PUBLIC_TELEMETRY_SECTIONS,
                allowed_counters=_PUBLIC_PIPELINE_COUNTERS,
            )
            if stage_doc:
                write_private_bytes(work_dir / STAGE_TELEMETRY_FILENAME, canonical_json(stage_doc))
        except Exception:
            pass
        finally:
            transport.close()
    candidate_out = Path(extract_res.out_dir) if (hasattr(extract_res, "out_dir") and extract_res.out_dir) else out_dir
    return _resolve_confined_job_out_dir(batch_root, jid, candidate=candidate_out, allow_work_root=False)


def _run_extraction_subprocess(
    *,
    batch_root: Path,
    item: Mapping[str, Any],
    paths: RunnerPaths,
    proxy_uds: str,
    per_job_workers: int,
    proxy_auth_token: str,
    closed_code_archive: Path | None = None,
    timeout_seconds: float = _EXTRACTION_BATCH_BUDGET_SECONDS,
) -> tuple[Path, str, str | None]:
    archive = closed_code_archive
    if archive is None:
        env_arch = os.environ.get(CLOSED_CODE_ARCHIVE_ENV, "").strip()
        if env_arch:
            archive = Path(env_arch)
    if archive is None:
        raise BatchSupervisorError("closed_code_archive missing for jailed extraction")
    return run_box(
        lambda cmd, fds: _run_bounded_job(cmd, timeout_seconds, pass_fds=fds, env=_sanitize_child_env()),
        batch_root=batch_root, job_id=item["job_id"], proxy_uds=proxy_uds, proxy_auth_token=proxy_auth_token,
        per_job_workers=per_job_workers, runtime_manifest=paths.runtime_manifest_path, weights_dir=paths.weights_dir,
        closed_code_archive=archive,
    )


def _draw_page_here(out_dir: Path) -> tuple[str, str | None]:
    """Tests only, beside an injected extraction: the page without its process and its jail."""
    try:
        write_private_bytes(out_dir / "graph.html", page_html(out_dir / "graph.db"))
        return "ok", None
    except Exception:  # noqa: BLE001
        return "failed", "render_failed"


def _public_metrics(m: Mapping[str, Any] | None) -> dict[str, float] | None:
    if m is None:
        return None
    return {k: m[k] for k in ("hits", "queries", "hit_rate")}


def _apc_startup_diagnostics(log_path: Path) -> dict[str, Any] | None:
    """Redacted, PII-free grep of vLLM startup log lines describing prefix-cache enablement."""
    try:
        raw = log_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    needles = ("prefix cach", "mamba", "hybrid", "apc")
    lines = [
        ln.strip()[:240]
        for ln in raw.splitlines()
        if any(n in ln.lower() for n in needles)
        and ("disabled" in ln.lower() or "enabled" in ln.lower())
    ]
    return {"lines": lines[:20]}


def _write_done_event(fd: int, payload: Mapping[str, Any]) -> None:
    """Write a single NDJSON event line to ``fd`` (best-effort; never raises on broken pipe)."""
    line = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    view = memoryview(line)
    written = 0
    try:
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                break
            written += n
    except OSError:
        pass


STARTUP_PROBE_FILENAME = "prefix_cache_probe.json"


def _write_startup_probe_file(batch_root: Path, probe: Mapping[str, Any] | None) -> None:
    """Leave the start-up cache proof for Phase 2 (a separate process): four numbers and flags, no tenant data."""
    if not probe:
        return
    try:
        batch_root.mkdir(parents=True, mode=0o700, exist_ok=True)
        write_private_bytes(batch_root / STARTUP_PROBE_FILENAME, canonical_json(dict(probe)))
    except Exception as exc:
        log.warning("startup_probe_file_write_failed exc=%s", type(exc).__name__)


STARTUP_SALT_FILENAME = "model_start_cache_salt"
MODEL_SERVER_SCRATCH = Path("/tmp/tl-model-server")      # compiled kernels and the like; kept between starts on one machine


def _write_startup_salt_file(batch_root: Path, salt: str) -> None:
    """Hand the model-start cache salt to Phase 2 (a separate process that reuses the running server).

    The salt is one random value per model-server start shared by every job's proxy, so it is not a secret between jobs;
    it is still written private (0600) and never logged. Failure is loud: without it Phase 2 would draw a different salt.
    """
    batch_root.mkdir(parents=True, mode=0o700, exist_ok=True)
    write_private_bytes(batch_root / STARTUP_SALT_FILENAME, salt.encode("ascii"))


def _read_startup_salt_file(batch_root: Path) -> str | None:
    try:
        raw = (batch_root / STARTUP_SALT_FILENAME).read_bytes().decode("ascii").strip()
    except (OSError, ValueError):
        return None
    return raw if len(raw) >= 32 and raw.isalnum() else None


def _read_startup_probe_file(batch_root: Path) -> dict[str, Any] | None:
    try:
        doc = json.loads((batch_root / STARTUP_PROBE_FILENAME).read_bytes())
    except (OSError, ValueError):
        return None
    if not isinstance(doc, dict):
        return None
    try:
        return {
            "queries_delta": float(doc["queries_delta"]),
            "hits_delta": float(doc["hits_delta"]),
            "hit": bool(doc["hit"]),
            "ok": bool(doc.get("ok", True)),
        }
    except (KeyError, TypeError, ValueError):
        return None


def run_batch_phase2(
    *,
    batch_root_dir: Path = Path("/tmp/tl-batch"),
    supervisor_uds: str = SUPERVISOR_VLLM_UDS,
    reuse_vllm_uds: str | None = None,
    runtime_manifest_path: Path | None = None,
    weights_dir: Path | None = None,
    closed_code_archive: Path | None = None,
    vllm_http_transport: httpx.BaseTransport | None = None,
    run_extraction_fn: Callable[..., Any] | None = None,
    vllm_startup_timeout_s: float = DEFAULT_VLLM_STARTUP_TIMEOUT_SECONDS,
    fail_closed_hardening: bool = False,
    batch_id: str | None = None,
    scheduler_url: str | None = None,
    metadata_transport: httpx.BaseTransport | None = None,
    scheduler_transport: httpx.BaseTransport | None = None,
    heartbeat_interval_s: float = DEFAULT_HEARTBEAT_INTERVAL_SECONDS,
    on_job_extracted: Callable[[Mapping[str, Any]], dict[str, Any]] | None = None,
    done_out_fd: int | None = None,
) -> dict[str, dict[str, Any]]:
    """Phase 2: run per-job extraction against shared vLLM. Holds no decryption keys and no signing seed.

    As each tenant's extraction finishes in ``as_completed(...)``, either invokes ``on_job_extracted``
    (parent-owned early seal/upload/commit + immediate scrub) or emits an NDJSON event on
    ``done_out_fd`` so ``orchestrate_batch`` spawns an isolated ``--seal-job`` subprocess immediately
    while slower co-tenants continue running on vLLM.
    """
    if fail_closed_hardening:
        harden_process(fail_closed=True)
    install_logging_policy(("gen_perimeter",))

    batch_root = Path(batch_root_dir)
    state = _read_batch_state(batch_root)
    if state is None:
        if done_out_fd is not None:
            try:
                os.close(done_out_fd)
            except OSError:
                pass
        raise BatchSupervisorError("batch_state.json missing")
    paths = RunnerPaths(
        runtime_manifest_path=runtime_manifest_path or RunnerPaths().runtime_manifest_path,
        weights_dir=weights_dir or RunnerPaths().weights_dir,
    )
    job_contexts = list(state["jobs"])
    item_by_id: dict[str, dict[str, Any]] = {str(j["job_id"]): dict(j) for j in job_contexts}
    n_jobs = max(1, len(job_contexts))
    # Engine-wide /metrics counters only exist for a single job: with n_jobs > 1 they would
    # leak other tenants' cache activity into this tenant's telemetry.
    engine_metrics_ok = n_jobs == 1
    os.umask(0o077)
    if n_jobs > 1 and run_extraction_fn is not None and vllm_http_transport is None:
        if done_out_fd is not None:
            try:
                os.close(done_out_fd)
            except OSError:
                pass
        raise BatchSupervisorError("multi_tenant_requires_subprocess_isolation")

    eff_batch_id = batch_id or str(state.get("batch_id") or "")
    eff_attempt_id = str(state.get("attempt_id") or "")
    # One cache salt for this batch's model-server start, given to every job's proxy: the extraction prompts are
    # cached once and shared by the people in the batch, and a job cannot choose its own value.
    batch_cache_salt = _new_cache_salt()
    startup_probe: dict[str, Any] | None = None
    _scheduler_call = (
        _make_scheduler_call(
            _validate_scheduler_url(scheduler_url),
            metadata_transport=metadata_transport,
            scheduler_transport=scheduler_transport,
        )
        if scheduler_url
        else None
    )

    vllm_proc: subprocess.Popen[bytes] | None = None
    vllm_log_f = None
    outcomes: dict[str, dict[str, Any]] = {}
    eff_uds = reuse_vllm_uds or supervisor_uds
    if not job_contexts:
        if done_out_fd is not None:
            try:
                os.close(done_out_fd)
            except OSError:
                pass
        state["phase2_outcomes"] = outcomes
        _write_batch_state(batch_root, state)
        return outcomes

    hb_ctx = (
        _WorkerHeartbeat(
            scheduler_call=_scheduler_call,
            batch_id=eff_batch_id,
            attempt_id=eff_attempt_id,
            phase="phase2",
            interval_s=heartbeat_interval_s,
        )
        if (_scheduler_call is not None and eff_batch_id)
        else None
    )
    try:
        if hb_ctx is not None:
            hb_ctx.__enter__()
        model_family = _resolve_model_family(paths)
        is_qwen4 = model_family == "qwen4_multilora"
        adapters = tuple(_adapter_dirs(paths.weights_dir)) if is_qwen4 else ()
        vllm_log_path = batch_root / "vllm_supervisor.log"
        if vllm_http_transport is not None:
            with httpx.Client(
                transport=vllm_http_transport,
                base_url="http://localhost",
                timeout=30.0,
                trust_env=False,
                follow_redirects=False,
            ) as probe:
                resp = probe.get("/v1/models")
                if resp.status_code != 200:
                    raise BatchSupervisorError(f"vllm mock probe failed status={resp.status_code}")
            startup_probe = _run_startup_cache_probe(
                supervisor_uds=None,
                transport=vllm_http_transport,
                api_key=None,
                cache_salt=batch_cache_salt,
                model=_probe_model(adapters=adapters, served_model_name=paths.served_model_name),
            )
        elif reuse_vllm_uds is None:
            vllm_proc, vllm_log_f, _vllm_meta = _start_and_smoke_vllm(
                paths=paths,
                supervisor_uds=eff_uds,
                vllm_log_path=vllm_log_path,
                vllm_startup_timeout_s=vllm_startup_timeout_s,
                cache_salt=batch_cache_salt,
            )
            startup_probe = _vllm_meta.get("prefix_cache_probe")
        else:
            # The pre-release start (orchestrate_batch) ran the proof before any key existed and left its result here,
            # with the one cache salt that start used: the jobs' proxies must carry that same salt.
            startup_probe = _read_startup_probe_file(batch_root)
            handed_salt = _read_startup_salt_file(batch_root)
            if handed_salt is not None:
                batch_cache_salt = handed_salt

        apc_diag = (
            _apc_startup_diagnostics(vllm_log_path)
            if (engine_metrics_ok and (vllm_proc is not None or reuse_vllm_uds is not None))
            else None
        )

        max_concurrent_jobs = min(4, n_jobs)
        # The same numbers as the pool (shared_batch_concurrency): the recipe's workers per job, the fair queue sharing the global cap.
        concurrency = shared_batch_concurrency(n_jobs)
        per_job_workers = concurrency["per_job_workers"]
        proxy_max_in_flight = concurrency["proxy_max_in_flight"]
        global_fair_queue = (
            GlobalFairQueue(max_global_in_flight=concurrency["max_global_in_flight"], min_floor=DEFAULT_POOL_MIN_FLOOR)
            if concurrency["fair_queue"]
            else None
        )
        extract_callable = run_extraction_fn

        def _input_size_bucket(item: Mapping[str, Any]) -> int:
            in_dir = batch_root / str(item["job_id"]) / "in"
            total = 0
            try:
                for p in in_dir.iterdir():
                    if p.is_file() and not p.is_symlink():
                        total += p.stat().st_size
            except OSError:
                pass
            return total // (1024 * 1024)  # coarse 1 MiB decrypted input-dir size bucket (ordering only)

        ordered_jobs = sorted(job_contexts, key=lambda it: (-_input_size_bucket(it), str(it["job_id"])))

        def _extract_one_job(item: dict[str, Any]) -> dict[str, Any]:
            jid = _validate_safe_id(item["job_id"], "job_id")
            jdir = batch_root / jid
            proxy_sock = jdir / "proxy.sock"
            proxy_token = secrets.token_hex(32)

            proxy = _JobScopedVLLMProxy(
                job_id=jid,
                socket_path=proxy_sock,
                upstream_uds=None if vllm_http_transport is not None else eff_uds,
                upstream_transport=vllm_http_transport,
                max_in_flight=proxy_max_in_flight,
                max_total_requests=500_000,
                global_fair_queue=global_fair_queue,
                auth_token=proxy_token,
                cache_salt=batch_cache_salt,
            )
            extract_seconds = 0.0
            metrics_before = (
                _scrape_vllm_prefix_cache_metrics(
                    None if vllm_http_transport is not None else eff_uds,
                    upstream_transport=vllm_http_transport,
                    include_all=True,
                )
                if engine_metrics_ok
                else None
            )
            try:
                proxy.start()
                extract_started = time.monotonic()
                core_kwargs = dict(
                    batch_root=batch_root,
                    item=item,
                    paths=paths,
                    proxy_uds=str(proxy.socket_path),
                    per_job_workers=per_job_workers,
                    proxy_auth_token=proxy_token,
                )
                if run_extraction_fn is None and vllm_http_transport is None:
                    # Production: every job's extraction + Dial render runs in its OWN jailed OS process
                    # (no shared heap/globals across tenants; no key material exists in Phase 2 at all).
                    out_dir, dial_render_status, dial_render_error = _run_extraction_subprocess(
                        **core_kwargs,
                        closed_code_archive=closed_code_archive,
                        timeout_seconds=_job_timeout_for_batch(n_jobs, max_concurrent_jobs),
                    )
                else:                                    # tests only: nothing sets these in a worker
                    out_dir = _run_injected_extraction(
                        batch_root=batch_root,
                        item=item,
                        proxy_uds=str(proxy.socket_path),
                        per_job_workers=per_job_workers,
                        proxy_auth_token=proxy_token,
                        extract_callable=extract_callable,
                    )
                    dial_render_status, dial_render_error = _draw_page_here(out_dir)
                extract_seconds = round(time.monotonic() - extract_started, 2)
            finally:
                usage_stats = proxy.usage_snapshot()
                proxy.close()
            if int(usage_stats.get("proxy_429_errors") or 0) > 0:
                raise BatchSupervisorError("job_request_budget_exhausted")
            out_dir = _resolve_confined_job_out_dir(batch_root, jid, candidate=out_dir, allow_work_root=False)
            metrics_after = (
                _scrape_vllm_prefix_cache_metrics(
                    None if vllm_http_transport is not None else eff_uds,
                    upstream_transport=vllm_http_transport,
                    include_all=True,
                )
                if engine_metrics_ok
                else None
            )
            # Machine-wide counters since the model server started (everyone on this machine), in every mode.
            machine_cache = (
                metrics_after
                if metrics_after is not None
                else _scrape_vllm_prefix_cache_metrics(
                    None if vllm_http_transport is not None else eff_uds,
                    upstream_transport=vllm_http_transport,
                )
            )
            delta_hit_rate: float | None = None
            if metrics_before is not None and metrics_after is not None:
                d_queries = metrics_after["queries"] - metrics_before["queries"]
                d_hits = metrics_after["hits"] - metrics_before["hits"]
                if d_queries > 0:
                    delta_hit_rate = round(max(0.0, d_hits) / d_queries, 4)

            stage_tel = read_sanitized_stage_telemetry(
                jdir / "work" / STAGE_TELEMETRY_FILENAME,
                strip_latency_percentiles=(n_jobs > 1),
            )
            telemetry_doc: dict[str, Any] = {
                "schema_version": THREADLINE_COMPAT_DOMAIN.telemetry_schema_version,
                "batch_size": n_jobs,
                "per_job_workers": per_job_workers,
                "extract_seconds": extract_seconds,
                "dial_render_status": dial_render_status,
                **({"dial_render_error": dial_render_error} if dial_render_error else {}),
                **usage_stats,
                **stage_tel,
            }
            if machine_cache is not None:
                telemetry_doc["vllm_prefix_cache"] = _public_metrics(machine_cache)
            if startup_probe is not None:
                telemetry_doc["prefix_cache_probe"] = startup_probe
            if engine_metrics_ok:
                telemetry_doc["vllm_metrics_before"] = _public_metrics(metrics_before)
                telemetry_doc["vllm_metrics_after"] = _public_metrics(metrics_after)
                telemetry_doc["vllm_delta_prefix_cache_hit_rate"] = delta_hit_rate
                telemetry_doc["vllm_prefix_cache_all_metrics"] = (metrics_after or {}).get("all")
                telemetry_doc["vllm_apc_startup_diagnostics"] = apc_diag
            write_private_bytes(
                out_dir / "telemetry.json",
                canonical_json(telemetry_doc),
            )
            return {
                "job_id": jid,
                "status": "extracted",
                "out_dir": str(out_dir),
                "dial_render_status": dial_render_status,
            }

        with ThreadPoolExecutor(max_workers=max_concurrent_jobs) as pool:
            futs = {pool.submit(_extract_one_job, item): item["job_id"] for item in ordered_jobs}
            for fut in as_completed(futs):
                jid = futs[fut]
                try:
                    extracted_res = fut.result()
                except Exception as exc:
                    failure_code = _classify_phase2_failure(exc)
                    log.error(
                        "batch_job_failed job_id=%s code=%s exc=%s",
                        jid,
                        failure_code,
                        type(exc).__name__,
                    )
                    outcomes[jid] = {
                        "job_id": jid,
                        "status": "failed",
                        "error": type(exc).__name__,
                        "failure_code": failure_code,
                    }
                    try:
                        secure_scrub_tree(batch_root / jid)
                    except Exception:
                        pass
                    if _scheduler_call is not None:
                        _report_job_failure(
                            _scheduler_call,
                            job_id=jid,
                            attempt_id=eff_attempt_id,
                            failure_code=failure_code,
                        )
                    continue

                if on_job_extracted is not None:
                    try:
                        early_res = on_job_extracted(item_by_id[jid])
                        outcomes[jid] = dict(early_res)
                    except Exception as exc:
                        fcode = _classify_phase3_failure(exc)
                        log.error(
                            "batch_job_early_seal_failed job_id=%s code=%s exc=%s",
                            jid,
                            fcode,
                            type(exc).__name__,
                        )
                        outcomes[jid] = {
                            "job_id": jid,
                            "status": "failed",
                            "error": type(exc).__name__,
                            "failure_code": fcode,
                        }
                        try:
                            secure_scrub_tree(batch_root / jid)
                        except Exception:
                            pass
                        if _scheduler_call is not None:
                            _report_job_failure(
                                _scheduler_call,
                                job_id=jid,
                                attempt_id=eff_attempt_id,
                                failure_code=fcode,
                            )
                    # Persist early-commit/failure outcomes immediately so Phase 3 skips already-committed
                    # jobs even if a later co-tenant or vLLM failure aborts Phase 2 unexpectedly.
                    state["phase2_outcomes"] = dict(outcomes)
                    _write_batch_state(batch_root, state)
                else:
                    outcomes[jid] = extracted_res
                    if done_out_fd is not None:
                        _write_done_event(done_out_fd, {"event": "extracted", "job_id": jid})
        return outcomes
    finally:
        if done_out_fd is not None:
            try:
                os.close(done_out_fd)
            except OSError:
                pass
        if hb_ctx is not None:
            hb_ctx.__exit__(None, None, None)
        if vllm_proc is not None:
            _terminate_vllm_proc(vllm_proc)
        if vllm_log_f is not None:
            try:
                vllm_log_f.close()
            except Exception:
                pass
        if reuse_vllm_uds is None and os.path.lexists(eff_uds):
            try:
                os.unlink(eff_uds)
            except OSError:
                pass
        state["phase2_outcomes"] = outcomes
        _write_batch_state(batch_root, state)


# ---- Phase 3: seal + commit + scrub ---------------------------------------


def run_batch_phase3(
    *,
    batch_id: str,
    scheduler_url: str,
    batch_root_dir: Path = Path("/tmp/tl-batch"),
    metadata_transport: httpx.BaseTransport | None = None,
    scheduler_transport: httpx.BaseTransport | None = None,
    fail_closed_hardening: bool = False,
    sealer_sign_seed: bytes | bytearray | None = None,
    sealer_contexts: Mapping[str, Mapping[str, Any]] | None = None,
    release_state: str | None = None,
    phase1_failures: Mapping[str, str] | None = None,
    seed_in_fd: int | None = None,
    heartbeat_interval_s: float = DEFAULT_HEARTBEAT_INTERVAL_SECONDS,
    default_failure_code: str | None = None,
    fallback_attempt_id: str | None = None,
    fallback_job_ids: Sequence[str] | None = None,
    complete_ack_path: Path | None = None,
) -> dict[str, Any]:
    """Phase 3: parse job outputs BEFORE reading seed/contexts, seal & commit in memory, scrub, notify scheduler.

    - Parses ``batch_state.json`` and validates extracted output dirs BEFORE reading the Ed25519 signing seed.
    - Preserves jobs already sealed/committed early during Phase 2 without re-sealing.
    - Seals strictly in memory with ZERO ``.sealer_sign.key`` file on disk.
    - Isolates per-job seal/upload failures so healthy siblings still commit.
    - Guards ``secure_scrub_tree`` so a scrub error NEVER skips ``/worker/complete``.
    """
    if fail_closed_hardening:
        harden_process(fail_closed=True)
    install_logging_policy(("gen_perimeter",))
    _validate_safe_id(batch_id, "batch_id")
    base_url = _validate_scheduler_url(scheduler_url)
    _scheduler_call = _make_scheduler_call(
        base_url, metadata_transport=metadata_transport, scheduler_transport=scheduler_transport
    )
    eff_default_failure_code = (
        default_failure_code
        if isinstance(default_failure_code, str) and default_failure_code in FAILURE_CODES
        else None
    )
    safe_fallback_attempt_id = ""
    if isinstance(fallback_attempt_id, str) and fallback_attempt_id:
        try:
            safe_fallback_attempt_id = _validate_safe_id(fallback_attempt_id, "attempt_id")
        except BatchSupervisorError:
            safe_fallback_attempt_id = ""
    safe_fallback_job_ids: list[str] = []
    for raw_jid in fallback_job_ids or ():
        if isinstance(raw_jid, str) and raw_jid:
            try:
                safe_fallback_job_ids.append(_validate_safe_id(raw_jid, "job_id"))
            except BatchSupervisorError:
                pass
    batch_root = Path(batch_root_dir)
    job_outcomes: dict[str, dict[str, Any]] = {}
    job_failures: dict[str, str] = dict(phase1_failures or {})
    attempt_id = safe_fallback_attempt_id
    eff_release_state = release_state or "unknown"
    seed_buf = bytearray()
    ipc_contexts: dict[str, dict[str, Any]] = {k: dict(v) for k, v in (sealer_contexts or {}).items()}
    early_completed: dict[str, dict[str, Any]] = {}
    early_failures: dict[str, str] = {}
    staged_for_seal: list[tuple[Mapping[str, Any], Path | None]] = []
    result_doc: dict[str, Any] = {
        "batch_id": batch_id,
        "attempt_id": attempt_id,
        "jobs": job_outcomes,
        "complete_acked": False,
    }
    hb_ctx = _WorkerHeartbeat(
        scheduler_call=_scheduler_call,
        batch_id=batch_id,
        attempt_id=safe_fallback_attempt_id,
        phase="phase3",
        interval_s=heartbeat_interval_s,
    )
    hb_ctx.__enter__()
    try:
        # 1. Parse state & pre-classify Phase 1/2 outcomes BEFORE reading signing seed!
        # Reading batch_state.json inside try/finally guarantees a corrupt/interrupted state file
        # falls back cleanly to unknown + validated fallback metadata instead of skipping /worker/complete.
        state: dict[str, Any] | None = None
        if batch_root.exists():
            try:
                loaded_state = _read_batch_state(batch_root)
                if loaded_state is not None:
                    raw_jobs = loaded_state.get("jobs") if isinstance(loaded_state, dict) else None
                    raw_p1_fail = loaded_state.get("phase1_failures") if isinstance(loaded_state, dict) else None
                    raw_p2_out = loaded_state.get("phase2_outcomes") if isinstance(loaded_state, dict) else None
                    if (
                        not isinstance(loaded_state, dict)
                        or not isinstance(raw_jobs, list)
                        or any(
                            not isinstance(item, Mapping)
                            or not isinstance(item.get("job_id"), str)
                            or not item.get("job_id")
                            for item in raw_jobs
                        )
                        or (raw_p1_fail is not None and not isinstance(raw_p1_fail, Mapping))
                        or (
                            raw_p2_out is not None
                            and (
                                not isinstance(raw_p2_out, Mapping)
                                or any(not isinstance(v, Mapping) for v in raw_p2_out.values())
                            )
                        )
                    ):
                        raise ValueError("invalid batch_state structure")
                    for item in raw_jobs:
                        _validate_safe_id(str(item["job_id"]), "job_id")
                    if loaded_state.get("attempt_id"):
                        _validate_safe_id(str(loaded_state["attempt_id"]), "attempt_id")
                    state = loaded_state
            except Exception as exc:
                log.warning("phase3_batch_state_unreadable batch_id=%s exc=%s", batch_id, type(exc).__name__)
                state = None
        if state is not None and not release_state and state.get("release_state"):
            eff_release_state = str(state["release_state"])
        if state is not None:
            state_attempt_id = str(state.get("attempt_id") or "")
            if state_attempt_id:
                attempt_id = state_attempt_id
                hb_ctx.set_attempt_id(attempt_id)
            for fj, fc in (state.get("phase1_failures") or {}).items():
                job_failures.setdefault(str(fj), str(fc))
                job_outcomes.setdefault(
                    str(fj),
                    {"job_id": str(fj), "status": "failed", "error": str(fc), "failure_code": str(fc)},
                )
            phase2 = state.get("phase2_outcomes") or {}
            for item in state["jobs"]:
                jid = item["job_id"]
                p2 = phase2.get(jid)
                if p2 is not None and p2.get("status") == "completed":
                    job_outcomes[jid] = {
                        "job_id": jid,
                        "status": "completed",
                        **(
                            {"manifest_sha256": p2["manifest_sha256"]}
                            if p2.get("manifest_sha256")
                            else {}
                        ),
                    }
                    continue
                if p2 is None or p2.get("status") != "extracted":
                    existing_p1_code = job_failures.get(jid)
                    fcode = str(
                        (p2 or {}).get("failure_code")
                        or existing_p1_code
                        or eff_default_failure_code
                        or "worker_extract_failed"
                    )
                    if fcode not in FAILURE_CODES:
                        fcode = "worker_extract_failed"
                    job_failures[jid] = fcode
                    job_outcomes[jid] = {
                        "job_id": jid,
                        "status": "failed",
                        "error": (p2 or {}).get("error") or existing_p1_code or "Phase2Missing",
                        "failure_code": fcode,
                    }
                    try:
                        secure_scrub_tree(batch_root / jid)
                    except Exception:
                        pass
                    continue
                raw_out_dir = p2.get("out_dir")
                staged_for_seal.append(
                    (item, Path(raw_out_dir) if isinstance(raw_out_dir, str) and raw_out_dir else None)
                )
        else:
            # Phase 1 exited or failed IPC before writing readable batch_state.json: never claim
            # unreleased. Prefer a fresh /worker/batch fetch for current job membership (so post-Step-0
            # shrinks are reflected), while NEVER overwriting an already-known attempt_id (preserving
            # the scheduler's stale_attempt fence against superseded workers).
            if eff_default_failure_code is not None:
                try:
                    b_resp = _scheduler_call(
                        "GET", f"/v1/teegen/batches/{batch_id}/worker/batch", timeout=15.0
                    )
                    if b_resp.status_code == 200:
                        bdoc = b_resp.json()
                        if not attempt_id and bdoc.get("attempt_id"):
                            try:
                                attempt_id = _validate_safe_id(str(bdoc["attempt_id"]), "attempt_id")
                            except BatchSupervisorError:
                                pass
                        fresh_jobs: list[str] = []
                        for j in bdoc.get("jobs") or []:
                            if isinstance(j, Mapping) and j.get("job_id"):
                                try:
                                    fresh_jobs.append(_validate_safe_id(str(j["job_id"]), "job_id"))
                                except BatchSupervisorError:
                                    pass
                        if fresh_jobs:
                            safe_fallback_job_ids = fresh_jobs
                except Exception as exc:
                    log.warning("phase3_membership_fetch_failed batch_id=%s exc=%s", batch_id, type(exc).__name__)
            if attempt_id:
                hb_ctx.set_attempt_id(attempt_id)
            fallback_fcode = eff_default_failure_code or "worker_decrypt_failed"
            for jid in safe_fallback_job_ids:
                job_failures.setdefault(jid, fallback_fcode)
                job_outcomes.setdefault(
                    jid,
                    {
                        "job_id": jid,
                        "status": "failed",
                        "error": fallback_fcode,
                        "failure_code": fallback_fcode,
                    },
                )

        # 2. ONLY AFTER all Phase 2 output metadata parsing finishes, read the seed / framed IPC.
        if seed_in_fd is not None:
            raw_ipc, _is_framed = _read_seed_or_ipc_fd(seed_in_fd)
            try:
                if raw_ipc:
                    seed_buf, ipc_doc = _decode_phase1_ipc_payload(raw_ipc, require_framed=_is_framed)
                    if ipc_doc:
                        if not attempt_id and ipc_doc.get("attempt_id"):
                            attempt_id = str(ipc_doc["attempt_id"])
                            hb_ctx.set_attempt_id(attempt_id)
                        if ipc_doc.get("release_state"):
                            eff_release_state = str(ipc_doc["release_state"])
                        if isinstance(ipc_doc.get("phase1_failures"), Mapping):
                            for fj, fc in ipc_doc["phase1_failures"].items():
                                job_failures.setdefault(str(fj), str(fc))
                        if isinstance(ipc_doc.get("sealer_contexts"), Mapping):
                            for cj, ctx in ipc_doc["sealer_contexts"].items():
                                if isinstance(ctx, Mapping):
                                    ipc_contexts.setdefault(str(cj), dict(ctx))
                        if isinstance(ipc_doc.get("early_completed"), Mapping):
                            for ej, edoc in ipc_doc["early_completed"].items():
                                if isinstance(edoc, Mapping):
                                    early_completed[str(ej)] = dict(edoc)
                        if isinstance(ipc_doc.get("early_failures"), Mapping):
                            for efj, efc in ipc_doc["early_failures"].items():
                                early_failures[str(efj)] = str(efc)
            finally:
                zeroize_bytearray(raw_ipc)
        elif sealer_sign_seed is not None:
            seed_buf = bytearray(sealer_sign_seed)

        for ej, edoc in early_completed.items():
            job_failures.pop(ej, None)
            job_outcomes[ej] = {
                "job_id": ej,
                "status": "completed",
                **({"manifest_sha256": edoc["manifest_sha256"]} if edoc.get("manifest_sha256") else {}),
            }
        for efj, efc in early_failures.items():
            if efj not in early_completed:
                fcode = efc if efc in FAILURE_CODES else "worker_seal_failed"
                job_failures[efj] = fcode
                job_outcomes[efj] = {
                    "job_id": efj,
                    "status": "failed",
                    "error": fcode,
                    "failure_code": fcode,
                }
        # Seeded path with missing/corrupt batch_state.json: fail any job present in IPC
        # sealer_contexts that did not already complete early so it is explicitly reported.
        if state is None:
            for cj in ipc_contexts:
                if cj in early_completed or cj in job_failures:
                    continue
                try:
                    safe_cj = _validate_safe_id(cj, "job_id")
                except BatchSupervisorError:
                    continue
                fcode = eff_default_failure_code or "worker_seal_failed"
                job_failures[safe_cj] = fcode
                job_outcomes.setdefault(
                    safe_cj,
                    {
                        "job_id": safe_cj,
                        "status": "failed",
                        "error": "Phase3StateMissing",
                        "failure_code": fcode,
                    },
                )

        # 3. Per-job fault-isolated sealing & commit for any remaining un-committed jobs.
        for item, raw_out_dir in staged_for_seal:
            jid = item["job_id"]
            if jid in early_completed or jid in early_failures:
                continue
            if len(seed_buf) != _ED25519_SEED_LEN:
                raise BatchSupervisorError("sealer signing seed missing or invalid length")
            try:
                out_dir = _resolve_confined_job_out_dir(
                    batch_root,
                    jid,
                    candidate=raw_out_dir,
                    allow_work_root=True,
                )
                job_outcomes[jid] = _seal_and_commit_job(
                    item=item,
                    out_dir=out_dir,
                    batch_root=batch_root,
                    attempt_id=attempt_id,
                    scheduler_call=_scheduler_call,
                    fail_closed_hardening=fail_closed_hardening,
                    sealer_sign_seed=seed_buf,
                    sealer_context=ipc_contexts.get(jid),
                    allow_work_root=True,
                )
            except Exception as exc:
                fcode = _classify_phase3_failure(exc)
                log.error("batch_job_failed job_id=%s code=%s exc=%s", jid, fcode, type(exc).__name__)
                job_failures[jid] = fcode
                job_outcomes[jid] = {
                    "job_id": jid,
                    "status": "failed",
                    "error": type(exc).__name__,
                    "failure_code": fcode,
                }
                try:
                    secure_scrub_tree(batch_root / jid)
                except Exception:
                    pass
                _report_job_failure(
                    _scheduler_call,
                    job_id=jid,
                    attempt_id=attempt_id,
                    failure_code=fcode,
                )
        return result_doc
    finally:
        try:
            hb_ctx.__exit__(None, None, None)
        except Exception as exc:
            log.warning("phase3_heartbeat_exit_failed batch_id=%s exc=%s", batch_id, type(exc).__name__)
        zeroize_bytearray(seed_buf)
        ipc_contexts.clear()
        try:
            secure_scrub_tree(batch_root)
        except Exception:
            log.warning("batch_scrub_failed batch_id=%s", batch_id)
        # Sweep any staged job that never completed (e.g. IPC read/decode or seed-length error)
        # so /worker/complete always carries an explicit failure code rather than silently omitting it.
        for item, _raw_out_dir in staged_for_seal:
            sjid = str(item.get("job_id") or "")
            if (
                sjid
                and sjid not in early_completed
                and job_outcomes.get(sjid, {}).get("status") != "completed"
            ):
                job_failures.setdefault(sjid, "worker_seal_failed")
                job_outcomes.setdefault(
                    sjid,
                    {
                        "job_id": sjid,
                        "status": "failed",
                        "error": "Phase3SealAborted",
                        "failure_code": "worker_seal_failed",
                    },
                )
        # Final clamp after any state/IPC release_state overrides: once Phase 1 was spawned and
        # failed/killed (default_failure_code set), never claim "unreleased".
        if eff_default_failure_code is not None and eff_release_state == "unreleased":
            eff_release_state = "unknown"
        complete_body: dict[str, Any] = {
            "release_state": eff_release_state,
            "job_failures": job_failures,
        }
        if attempt_id:
            complete_body["attempt_id"] = attempt_id
        complete_acked = False

        def _tracked_complete_call(method: str, path: str, **kwargs: Any) -> httpx.Response:
            nonlocal complete_acked
            resp = _scheduler_call(method, path, **kwargs)
            # Treat 2xx (completed), 404 (batch gone), and 409 stale_attempt (superseded worker)
            # as terminal acknowledgements so a superseded worker stops immediately and never
            # re-fetches a newer attempt_id; non-stale 409 (e.g. CAS conflict) and 5xx stay unacked.
            if 200 <= resp.status_code < 300 or resp.status_code == 404:
                complete_acked = True
            elif resp.status_code == 409:
                try:
                    detail = str((resp.json() or {}).get("detail") or "")
                except Exception:
                    detail = ""
                if detail == "stale_attempt":
                    complete_acked = True
            return resp

        _notify_batch_complete(
            _tracked_complete_call,
            f"/v1/teegen/batches/{batch_id}/worker/complete",
            batch_id,
            json_body=complete_body,
        )
        result_doc["attempt_id"] = attempt_id
        result_doc["complete_acked"] = complete_acked
        if complete_ack_path is not None and complete_acked:
            try:
                ack_target = Path(complete_ack_path)
                write_private_bytes(ack_target, b"1")
            except Exception as exc:
                log.warning("phase3_complete_ack_write_failed batch_id=%s exc=%s", batch_id, type(exc).__name__)


def _seal_and_commit_job(
    *,
    item: Mapping[str, Any],
    out_dir: Path,
    batch_root: Path,
    attempt_id: str,
    scheduler_call: Callable[..., httpx.Response],
    fail_closed_hardening: bool,
    sealer_sign_seed: bytes | bytearray,
    sealer_context: Mapping[str, Any] | None = None,
    allow_work_root: bool = False,
) -> dict[str, Any]:
    jid = _validate_safe_id(item["job_id"], "job_id")
    jdir = batch_root / jid
    confined_out = _resolve_confined_job_out_dir(
        batch_root,
        jid,
        candidate=out_dir,
        allow_work_root=allow_work_root,
    )
    ctx_path = jdir / "sealer_context.json"
    # Stage sealed artifacts in a fresh private 0o700 directory outside batch_root so concurrent
    # sibling extraction processes cannot observe or race attempt files during early per-job sealing.
    seal_tmp_root = Path(tempfile.mkdtemp(prefix="tl-seal-"))
    os.chmod(seal_tmp_root, 0o700)
    attempt_dir = seal_tmp_root / "attempt"
    try:
        # Pass Ed25519 seed and sealer_context strictly in memory (ZERO .sealer_sign.key on disk!).
        bundle = seal_job_outputs(
            out_dir=confined_out,
            sealer_context_path=ctx_path,
            sealer_context=sealer_context,
            sealer_sign_seed=sealer_sign_seed,
            attempt_dir=attempt_dir,
            fail_closed_hardening=fail_closed_hardening,
        )
        if hashlib.sha256(bundle.manifest_bytes).hexdigest() != bundle.manifest_sha256:
            raise BatchSupervisorError("sealed manifest hash mismatch")

        member_paths = {
            name: attempt_dir / f"{name}.enc"
            for name in bundle.member_ciphertexts_sha256
        }
        sealed_members, result_parts = upload_sealed_members_and_prepare_commit(
            job_id=jid,
            attempt_id=attempt_id,
            member_paths=member_paths,
            scheduler_call=scheduler_call,
            inline_threshold_bytes=INLINE_RESULT_THRESHOLD_BYTES,
            chunk_bytes=RESULT_PART_CHUNK_BYTES,
        )
        commit_body: dict[str, Any] = {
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
        if result_parts is not None:
            commit_body["result_parts"] = result_parts
        commit_job_result_with_retry(
            job_id=jid,
            commit_body=commit_body,
            scheduler_call=scheduler_call,
        )
    finally:
        try:
            secure_scrub_tree(seal_tmp_root)
        except Exception:
            pass
    try:
        secure_scrub_tree(jdir)
    except Exception:
        pass
    return {"job_id": jid, "status": "completed", "manifest_sha256": bundle.manifest_sha256}


def _seal_job_child_main(args: argparse.Namespace) -> int:
    """Short-lived isolated OS subprocess sealing & committing ONE finished tenant immediately."""
    harden_process(fail_closed=True, no_new_privs=True)
    strip_proxy_env_in_place()
    install_logging_policy(("gen_perimeter",))
    os.umask(0o077)
    jid = _validate_safe_id(args.seal_job, "job_id")
    base_url = _validate_scheduler_url(args.scheduler_url)
    batch_root = Path(args.batch_root)
    if args.seed_in_fd is None:
        raise BatchSupervisorError("seal-job requires --seed-in-fd")
    _scheduler_call = _make_scheduler_call(
        base_url, metadata_transport=None, scheduler_transport=None
    )
    seed_buf = bytearray()
    attempt_id = ""
    status_doc: dict[str, Any] = {"job_id": jid, "status": "failed", "failure_code": "worker_seal_failed"}
    rc = 1
    try:
        if getattr(args, "binary_seed_ipc", False):
            seed_buf, ipc_doc = _read_binary_seed_ipc_frame(args.seed_in_fd)
        else:
            raw_ipc = _read_ipc_frame(args.seed_in_fd)
            try:
                seed_buf, ipc_doc = _decode_single_job_seal_ipc_payload(raw_ipc)
            finally:
                zeroize_bytearray(raw_ipc)
        attempt_id = str(ipc_doc.get("attempt_id") or "")
        item = dict(ipc_doc["item"])
        sealer_ctx = dict(ipc_doc["sealer_context"])
        if str(item.get("job_id")) != jid or str(sealer_ctx.get("job_id")) != jid:
            raise BatchSupervisorError("seal-job IPC job_id mismatch")
        # Compute confined out_dir strictly from parent-known (batch_root, jid) — never trust child redirects!
        out_dir = _resolve_confined_job_out_dir(batch_root, jid, allow_work_root=False)
        res = _seal_and_commit_job(
            item=item,
            out_dir=out_dir,
            batch_root=batch_root,
            attempt_id=attempt_id,
            scheduler_call=_scheduler_call,
            fail_closed_hardening=True,
            sealer_sign_seed=seed_buf,
            sealer_context=sealer_ctx,
            allow_work_root=False,
        )
        status_doc = dict(res)
        rc = 0
    except Exception as exc:
        fcode = _classify_phase3_failure(exc)
        log.error("early_seal_job_failed job_id=%s code=%s exc=%s", jid, fcode, type(exc).__name__)
        status_doc = {
            "job_id": jid,
            "status": "failed",
            "error": type(exc).__name__,
            "failure_code": fcode,
        }
        try:
            secure_scrub_tree(batch_root / jid)
        except Exception:
            pass
        _report_job_failure(
            _scheduler_call,
            job_id=jid,
            attempt_id=attempt_id,
            failure_code=fcode,
        )
        rc = 1
    finally:
        zeroize_bytearray(seed_buf)
        _try_munlock_bytearray(seed_buf)
        if getattr(args, "status_out_fd", None) is not None:
            _write_done_event(args.status_out_fd, status_doc)
            try:
                os.close(args.status_out_fd)
            except OSError:
                pass
    return rc


# ---- In-process driver (tests / injected transports) ----------------------


def run_batch_supervisor(
    *,
    batch_id: str,
    scheduler_url: str,
    broker_ed25519_pub_b64: str | None = None,
    broker_roots_path: Path | None = None,
    min_broker_release_version: int | None = None,
    broker_jwks_fetcher: Callable[[], dict[str, Any]] | None = None,
    clock: Callable[[], float] = time.time,
    retry_sleep: Callable[[float], None] = time.sleep,
    batch_root_dir: Path = Path("/tmp/tl-batch"),
    supervisor_uds: str = SUPERVISOR_VLLM_UDS,
    runtime_manifest_path: Path | None = None,
    weights_dir: Path | None = None,
    metadata_transport: httpx.BaseTransport | None = None,
    scheduler_transport: httpx.BaseTransport | None = None,
    vllm_http_transport: httpx.BaseTransport | None = None,
    attest_fn: Callable[[list[str]], str] | None = None,
    run_extraction_fn: Callable[..., Any] | None = None,
    vllm_startup_timeout_s: float = DEFAULT_VLLM_STARTUP_TIMEOUT_SECONDS,
    heartbeat_interval_s: float = DEFAULT_HEARTBEAT_INTERVAL_SECONDS,
    fail_closed_hardening: bool = False,
    allow_multi_tenant: bool = True,
) -> dict[str, Any]:
    """Run Phases 1 -> 2 -> 3 sequentially in THIS process (injected transports / unit tests).

    As each tenant finishes extraction in Phase 2, seals, uploads, commits, and immediately scrubs
    that tenant's dir via parent-owned ``on_job_extracted`` while slower co-tenants continue running
. Production uses :func:`orchestrate_batch` with OS-process isolation.
    """
    seed_buf = bytearray()
    sealer_contexts: dict[str, dict[str, Any]] = {}
    release_meta: dict[str, Any] = {}
    base_url = _validate_scheduler_url(scheduler_url)
    _scheduler_call = _make_scheduler_call(
        base_url, metadata_transport=metadata_transport, scheduler_transport=scheduler_transport
    )
    try:
        try:
            run_batch_phase1(
                batch_id=batch_id,
                scheduler_url=scheduler_url,
                broker_ed25519_pub_b64=broker_ed25519_pub_b64,
                broker_roots_path=broker_roots_path,
                min_broker_release_version=min_broker_release_version,
                broker_jwks_fetcher=broker_jwks_fetcher,
                clock=clock,
                retry_sleep=retry_sleep,
                batch_root_dir=batch_root_dir,
                runtime_manifest_path=runtime_manifest_path,
                weights_dir=weights_dir,
                metadata_transport=metadata_transport,
                scheduler_transport=scheduler_transport,
                attest_fn=attest_fn,
                fail_closed_hardening=fail_closed_hardening,
                allow_multi_tenant=allow_multi_tenant,
                seed_out_buf=seed_buf,
                sealer_contexts_out=sealer_contexts,
                release_meta_out=release_meta,
                heartbeat_interval_s=heartbeat_interval_s,
            )
        except BaseException:
            run_batch_phase3(
                batch_id=batch_id,
                scheduler_url=scheduler_url,
                batch_root_dir=batch_root_dir,
                metadata_transport=metadata_transport,
                scheduler_transport=scheduler_transport,
                fail_closed_hardening=fail_closed_hardening,
                release_state=release_meta.get("release_state", "unreleased"),
                phase1_failures=release_meta.get("phase1_failures"),
                heartbeat_interval_s=heartbeat_interval_s,
            )
            raise

        def _early_seal_on_extracted(item: Mapping[str, Any]) -> dict[str, Any]:
            jid = str(item["job_id"])
            if len(seed_buf) != _ED25519_SEED_LEN:
                raise BatchSupervisorError("sealer signing seed missing or invalid length")
            out_dir = _resolve_confined_job_out_dir(
                Path(batch_root_dir), jid, allow_work_root=False
            )
            return _seal_and_commit_job(
                item=item,
                out_dir=out_dir,
                batch_root=Path(batch_root_dir),
                attempt_id=str(release_meta.get("attempt_id") or ""),
                scheduler_call=_scheduler_call,
                fail_closed_hardening=fail_closed_hardening,
                sealer_sign_seed=seed_buf,
                sealer_context=sealer_contexts.get(jid),
                allow_work_root=False,
            )

        try:
            run_batch_phase2(
                batch_root_dir=batch_root_dir,
                supervisor_uds=supervisor_uds,
                runtime_manifest_path=runtime_manifest_path,
                weights_dir=weights_dir,
                vllm_http_transport=vllm_http_transport,
                run_extraction_fn=run_extraction_fn,
                vllm_startup_timeout_s=vllm_startup_timeout_s,
                fail_closed_hardening=fail_closed_hardening,
                batch_id=batch_id,
                scheduler_url=scheduler_url,
                metadata_transport=metadata_transport,
                scheduler_transport=scheduler_transport,
                heartbeat_interval_s=heartbeat_interval_s,
                on_job_extracted=_early_seal_on_extracted,
            )
        except BaseException:
            run_batch_phase3(
                batch_id=batch_id,
                scheduler_url=scheduler_url,
                batch_root_dir=batch_root_dir,
                metadata_transport=metadata_transport,
                scheduler_transport=scheduler_transport,
                fail_closed_hardening=fail_closed_hardening,
                release_state=release_meta.get("release_state", "released"),
                phase1_failures=release_meta.get("phase1_failures"),
                heartbeat_interval_s=heartbeat_interval_s,
            )
            raise
        return run_batch_phase3(
            batch_id=batch_id,
            scheduler_url=scheduler_url,
            batch_root_dir=batch_root_dir,
            metadata_transport=metadata_transport,
            scheduler_transport=scheduler_transport,
            fail_closed_hardening=fail_closed_hardening,
            sealer_sign_seed=seed_buf,
            sealer_contexts=sealer_contexts,
            release_state=release_meta.get("release_state", "released"),
            phase1_failures=release_meta.get("phase1_failures"),
            heartbeat_interval_s=heartbeat_interval_s,
        )
    finally:
        zeroize_bytearray(seed_buf)
        sealer_contexts.clear()


# ---- Production orchestrator: strict temporal isolation ----------


def orchestrate_batch(
    *,
    metadata_transport: httpx.BaseTransport | None = None,
    scheduler_transport: httpx.BaseTransport | None = None,
    fail_closed_hardening: bool = True,
    allow_multi_tenant: bool = True,
    prewarm_vllm: bool | None = None,
    runtime_manifest_path: Path | None = None,
    weights_dir: Path | None = None,
    batch_root_dir: Path | None = None,
    supervisor_uds: str = SUPERVISOR_VLLM_UDS,
    vllm_startup_timeout_s: float = DEFAULT_VLLM_STARTUP_TIMEOUT_SECONDS,
    heartbeat_interval_s: float = DEFAULT_HEARTBEAT_INTERVAL_SECONDS,
    phase1_ipc_timeout_s: float = DEFAULT_PHASE1_IPC_TIMEOUT_SECONDS,
    phase1_exit_grace_s: float | None = None,
    phase3_fallback_timeout_s: float = DEFAULT_PHASE3_FALLBACK_TIMEOUT_SECONDS,
    phase3_seeded_timeout_s: float = DEFAULT_PHASE3_SEEDED_TIMEOUT_SECONDS,
    clock: Callable[[], float] = time.time,
) -> int:
    """Run the batch with strict OS-process temporal key isolation + early per-job sealing.

    When pre-release vLLM startup is enabled (default in production whenever model weights
    exist on disk):
      0. Fetch batch metadata (no keys), start & smoke-test vLLM while sending ``phase="boot"``
         heartbeats (max 1 restart if lease allows). On failure, report ``release_state="unreleased"``
         with ``worker_vllm_failed`` — 0 grants burned!
      1. Suspend vLLM process group (``SIGSTOP``) BEFORE spawning Phase 1. Phase 1 decrypts and
         returns bounded length-prefixed ``(seed, sealer_contexts)`` over private pipe, then EXITS.
      2. Resume vLLM (``SIGCONT``) and run Phase 2 (``--reuse-vllm-uds`` + per-job box
         + ``--done-out-fd``). Phase 2 receives ZERO signing seed or scheduler credentials; as each
         tenant completes extraction, parent immediately spawns a short-lived isolated ``--seal-job``
         subprocess receiving ONLY that tenant's context + signing seed over a private pipe, commits
         the sealed graph to the scheduler, and scrubs that tenant's directory while slower co-tenants
         keep extracting on vLLM!
      3. Terminate & reap vLLM's entire process group COMPLETELY BEFORE spawning Phase 3!
      4. Spawn Phase 3, pipe ``(seed, sealer_contexts, early_completed, early_failures)`` over a
         fresh private pipe, zeroize parent copy, finalize any remaining jobs, scrub, and send
         ``/worker/complete`` with exponential backoff.
    """
    target = discover_batch_target(metadata_transport=metadata_transport)
    if target is None:
        raise BatchSupervisorError("tl-batch-id metadata not present")
    batch_id, scheduler_url = target
    harden_process(fail_closed=fail_closed_hardening)
    install_logging_policy(("gen_perimeter",))
    batch_root = Path(batch_root_dir or os.environ.get("TL_BATCH_ROOT", "/tmp/tl-batch"))
    # Keep verified closed artifacts OUTSIDE /tmp, batch_root, and MODEL_SERVER_SCRATCH in production.
    default_batch_art = Path(os.environ.get(ARTIFACTS_DIR_ENV, str(DEFAULT_ARTIFACTS_DIR)))
    batch_runtime_dir = (
        default_batch_art
        if batch_root_dir is None
        else batch_root.parent / f".{batch_root.name}-artifacts-{os.getpid()}"
    )
    paths = RunnerPaths(
        runtime_manifest_path=runtime_manifest_path or RunnerPaths().runtime_manifest_path,
        weights_dir=weights_dir or RunnerPaths().weights_dir,
    )
    resolved_closed_archive: Path | None = None
    manifest_candidate = paths.runtime_manifest_path
    want_closed_pins = manifest_candidate.is_file() and not manifest_candidate.is_symlink() and is_closed_pins_manifest(manifest_candidate)
    do_prewarm = (
        prewarm_vllm
        if prewarm_vllm is not None
        else (
            os.environ.get("TL_PREWARM_VLLM_BEFORE_RELEASE", "1") == "1"
            and (paths.weights_dir.is_dir() or want_closed_pins)
        )
    )

    vllm_proc: subprocess.Popen[bytes] | None = None
    vllm_log_f = None
    ipc_buf = bytearray()
    early_seed_buf = bytearray()
    ipc_is_framed = False
    pre_attempt_id = ""
    pre_job_ids: list[str] = []
    parent_scheduler_call: Callable[..., httpx.Response] | None = None
    phase1_failure_code: str | None = None
    p3_ack_dir: Path | None = None
    recovered_membership_attempted = False
    rc = 0

    def _recover_batch_membership_once() -> None:
        """Recover fresh job membership (and missing attempt_id only) at most once for parent fallback."""
        nonlocal pre_attempt_id, pre_job_ids, recovered_membership_attempted, parent_scheduler_call
        if recovered_membership_attempted:
            return
        recovered_membership_attempted = True
        try:
            call_fn = parent_scheduler_call or _make_scheduler_call(
                scheduler_url,
                metadata_transport=metadata_transport,
                scheduler_transport=scheduler_transport,
            )
            parent_scheduler_call = call_fn
            b_resp = call_fn("GET", f"/v1/teegen/batches/{batch_id}/worker/batch", timeout=15.0)
            if b_resp.status_code == 200:
                bdoc = b_resp.json()
                # Never overwrite a known attempt_id (preserves stale_attempt fence).
                if not pre_attempt_id and bdoc.get("attempt_id"):
                    try:
                        pre_attempt_id = _validate_safe_id(str(bdoc["attempt_id"]), "attempt_id")
                    except BatchSupervisorError:
                        pass
                recovered_jobs: list[str] = []
                for j in bdoc.get("jobs") or []:
                    if isinstance(j, Mapping) and j.get("job_id"):
                        try:
                            recovered_jobs.append(_validate_safe_id(str(j["job_id"]), "job_id"))
                        except BatchSupervisorError:
                            pass
                if recovered_jobs:
                    pre_job_ids = recovered_jobs
        except Exception as exc:
            log.warning("parent_membership_recovery_failed batch_id=%s exc=%s", batch_id, type(exc).__name__)

    def _send_parent_fallback_complete(
        *,
        failure_code: str | None,
        release_state_override: str = "unknown",
        exclude_job_ids: set[str] | None = None,
        override_failures: Mapping[str, str] | None = None,
    ) -> None:
        """Best-effort parent /worker/complete when Phase 3 cannot run or failed before callback."""
        try:
            _recover_batch_membership_once()
            fallback_call = parent_scheduler_call or _make_scheduler_call(
                scheduler_url,
                metadata_transport=metadata_transport,
                scheduler_transport=scheduler_transport,
            )
            fcode = failure_code if failure_code in FAILURE_CODES else "worker_decrypt_failed"
            eff_att = ""
            if pre_attempt_id:
                try:
                    eff_att = _validate_safe_id(pre_attempt_id, "attempt_id")
                except BatchSupervisorError:
                    eff_att = ""
            excluded = exclude_job_ids or set()
            eff_jobs: list[str] = []
            for jid in pre_job_ids:
                try:
                    safe_jid = _validate_safe_id(jid, "job_id")
                    if safe_jid not in excluded:
                        eff_jobs.append(safe_jid)
                except BatchSupervisorError:
                    pass
            failures_map: dict[str, str] = {}
            for oj, oc in (override_failures or {}).items():
                try:
                    safe_oj = _validate_safe_id(str(oj), "job_id")
                    if safe_oj not in excluded:
                        failures_map[safe_oj] = oc if oc in FAILURE_CODES else fcode
                except BatchSupervisorError:
                    pass
            for jid in eff_jobs:
                failures_map.setdefault(jid, fcode)
            fallback_body: dict[str, Any] = {
                "release_state": release_state_override,
                "job_failures": failures_map,
            }
            if eff_att:
                fallback_body["attempt_id"] = eff_att
            _notify_batch_complete(
                fallback_call,
                f"/v1/teegen/batches/{batch_id}/worker/complete",
                batch_id,
                json_body=fallback_body,
            )
        except Exception as exc:
            log.error("parent_fallback_complete_failed batch_id=%s exc=%s", batch_id, type(exc).__name__)

    preverified_payload: bytes | None = None
    try:
        # Step 0a: If closed-pins.json is active, fetch & verify closed artifacts OUTSIDE batch_root
        # (so Phase 1's scrub of batch_root never deletes them!) BEFORE prewarm or Phase 1 key release.
        if want_closed_pins:
            _boot_call = _make_scheduler_call(
                scheduler_url,
                metadata_transport=metadata_transport,
                scheduler_transport=scheduler_transport,
            )
            parent_scheduler_call = _boot_call
            boot_fetch_hb = _WorkerHeartbeat(
                scheduler_call=_boot_call,
                batch_id=batch_id,
                attempt_id=pre_attempt_id,
                phase="boot",
                interval_s=heartbeat_interval_s,
            )
            try:
                with boot_fetch_hb:
                    verified = ensure_runtime_artifacts(
                        pins_path=manifest_candidate,
                        runtime_dir=batch_runtime_dir,
                        weights_dir=weights_dir,
                        metadata_transport=metadata_transport,
                    )
                    boot_stats = snapshot_artifact_stats(
                        verified.weights_dir, verified.closed_code_archive
                    )
            except (ArtifactLoaderError, OSError) as exc:
                log.error("boot_artifact_fetch_failed batch_id=%s exc=%s", batch_id, type(exc).__name__)
                _send_parent_fallback_complete(
                    failure_code="worker_vllm_failed",
                    release_state_override="unreleased",
                )
                return 1
            preverified_payload = json.dumps({
                "rm_sha256": verified.pins.raw_sha256_hex,
                "weights_hash": verified.pins.weights_hash,
                "stats": [list(r) for r in boot_stats],
            }).encode("utf-8")
            paths = RunnerPaths(
                runtime_manifest_path=verified.pins_path,
                weights_dir=verified.weights_dir,
                served_model_name=verified.pins.served_model_name,
                model_family=verified.pins.model_family,
            )
            runtime_manifest_path = verified.pins_path
            weights_dir = verified.weights_dir
            resolved_closed_archive = verified.closed_code_archive

        # Step 0: Pre-release vLLM startup & smoke test (0 keys / 0 grants burned).
        if do_prewarm:
            _scheduler_call = _make_scheduler_call(
                scheduler_url,
                metadata_transport=metadata_transport,
                scheduler_transport=scheduler_transport,
            )
            parent_scheduler_call = _scheduler_call
            reservation_expires_at: float | None = None
            try:
                b_resp = _scheduler_call("GET", f"/v1/teegen/batches/{batch_id}/worker/batch", timeout=60.0)
                if b_resp.status_code == 200:
                    bdoc = b_resp.json()
                    pre_attempt_id = str(bdoc.get("attempt_id") or "")
                    pre_job_ids = [str(j["job_id"]) for j in (bdoc.get("jobs") or []) if "job_id" in j]
                    raw_exp = bdoc.get("reservation_expires_at") or bdoc.get("lease_expires_at")
                    if isinstance(raw_exp, (int, float)) and not isinstance(raw_exp, bool):
                        reservation_expires_at = float(raw_exp)
            except Exception:
                pass
            # One cache salt per model-server start: drawn here, used by the start and its proof, and handed to Phase 2.
            start_cache_salt = _new_cache_salt()
            boot_hb = _WorkerHeartbeat(
                scheduler_call=_scheduler_call,
                batch_id=batch_id,
                attempt_id=pre_attempt_id,
                phase="boot",
                interval_s=heartbeat_interval_s,
            )
            try:
                with boot_hb:
                    vllm_proc, vllm_log_f, _meta = _start_and_smoke_vllm(
                        paths=paths,
                        supervisor_uds=supervisor_uds,
                        vllm_log_path=batch_root / "vllm_supervisor.log",
                        vllm_startup_timeout_s=vllm_startup_timeout_s,
                        reservation_expires_at=reservation_expires_at,
                        clock=clock,
                        cache_salt=start_cache_salt,
                    )
                    _write_startup_salt_file(batch_root, start_cache_salt)
                    _write_startup_probe_file(batch_root, _meta.get("prefix_cache_probe"))
            except Exception as exc:
                log.error("pre_release_vllm_failed batch_id=%s exc=%s", batch_id, type(exc).__name__)
                fail_body: dict[str, Any] = {
                    "release_state": "unreleased",
                    "job_failures": {jid: "worker_vllm_failed" for jid in pre_job_ids},
                }
                if pre_attempt_id:
                    fail_body["attempt_id"] = pre_attempt_id
                _notify_batch_complete(
                    _scheduler_call,
                    f"/v1/teegen/batches/{batch_id}/worker/complete",
                    batch_id,
                    json_body=fail_body,
                )
                return 1
            # Step 2: Suspend vLLM process group BEFORE Phase 1 acquires release keys!
            _suspend_process_group(vllm_proc)

        base_cmd = [
            sys.executable,
            "-m",
            "gen_perimeter.batch_supervisor",
            "--batch-id",
            batch_id,
            "--scheduler-url",
            scheduler_url,
        ]
        if batch_root_dir is not None:
            base_cmd.extend(["--batch-root", str(batch_root)])
        if runtime_manifest_path is not None:
            base_cmd.extend(["--runtime-manifest", str(runtime_manifest_path)])
        if weights_dir is not None:
            base_cmd.extend(["--weights-dir", str(weights_dir)])
        if resolved_closed_archive is not None:
            base_cmd.extend(["--closed-code-archive", str(resolved_closed_archive)])
        if batch_runtime_dir.exists():
            base_cmd.extend(["--runtime-dir", str(batch_runtime_dir)])

        r1_fd, w1_fd = os.pipe()
        p1_cmd = [*base_cmd, "--phase", "1", "--seed-out-fd", str(w1_fd)]
        if do_prewarm or os.environ.get("TL_FRAMED_IPC", "1") == "1":
            p1_cmd.append("--framed-ipc")
        if not allow_multi_tenant:
            p1_cmd.append("--single-tenant-only")
        pv_file = None
        p1_pass_fds: tuple[int, ...] = (w1_fd,)
        if preverified_payload is not None:
            pv_file = tempfile.TemporaryFile(dir=batch_runtime_dir if batch_runtime_dir.is_dir() else None)
            pv_file.write(preverified_payload)
            pv_file.flush()
            pv_file.seek(0)
            p1_cmd.extend(["--preverified-runtime-fd", str(pv_file.fileno())])
            p1_pass_fds = (w1_fd, pv_file.fileno())
        log.info("orchestrate_batch_phase phase=1")
        try:
            proc1 = subprocess.Popen(p1_cmd, pass_fds=p1_pass_fds, close_fds=True)
        except BaseException:
            if pv_file is not None:
                pv_file.close()
            os.close(r1_fd)
            os.close(w1_fd)
            raise
        if pv_file is not None:
            pv_file.close()
        os.close(w1_fd)
        phase1_ipc_failed = False
        eff_exit_grace = (
            max(0.05, float(phase1_exit_grace_s))
            if phase1_exit_grace_s is not None
            else min(DEFAULT_PHASE1_EXIT_GRACE_SECONDS, max(0.05, float(phase1_ipc_timeout_s)))
        )
        try:
            # Drain pipe concurrently to EOF BEFORE waiting for child exit!
            ipc_buf, ipc_is_framed = _read_seed_or_ipc_fd(r1_fd, timeout_s=phase1_ipc_timeout_s)
        except Exception as exc:
            phase1_ipc_failed = True
            zeroize_bytearray(ipc_buf)
            ipc_buf = bytearray()
            ipc_is_framed = False
            exc_name = type(exc).__name__
            phase1_failure_code = (
                "worker_timeout" if isinstance(exc, WorkerIPCTimeoutError) else "worker_decrypt_failed"
            )
            # Clear traceback promptly so no reader frame chunk survives across Phase 3.
            exc.__traceback__ = None
            log.error(
                "orchestrate_batch_phase1_ipc_failed code=%s exc=%s",
                phase1_failure_code,
                exc_name,
            )
        except BaseException:
            # KeyboardInterrupt / SystemExit: ensure Phase 1 is terminated and reaped before unwinding.
            zeroize_bytearray(ipc_buf)
            ipc_buf = bytearray()
            try:
                _terminate_child_proc(proc1)
            except Exception:
                pass
            raise

        # Confirm Phase 1 exit within a bounded deadline; on IPC failure or stalled cleanup,
        # terminate and confirm reaping. If reaping cannot be confirmed, abort immediately
        # via whole-worker containment: force-kill vLLM, notify scheduler (which deletes the VM),
        # and exit 1 so Confidential Space (tee-restart-policy=Never) powers off the VM and zeros TDX RAM.
        try:
            if phase1_ipc_failed:
                _terminate_child_proc(proc1)
                rc = 1
            else:
                try:
                    rc = int(proc1.wait(timeout=eff_exit_grace))
                except subprocess.TimeoutExpired:
                    phase1_ipc_failed = True
                    phase1_failure_code = "worker_timeout"
                    zeroize_bytearray(ipc_buf)
                    ipc_buf = bytearray()
                    ipc_is_framed = False
                    log.error("orchestrate_batch_phase1_exit_timeout grace_s=%.2f", eff_exit_grace)
                    _terminate_child_proc(proc1)
                    rc = 1
        except BatchSupervisorError:
            log.error("orchestrate_batch_phase1_unreaped_abort batch_id=%s", batch_id)
            zeroize_bytearray(ipc_buf)
            ipc_buf = bytearray()
            ipc_is_framed = False
            _terminate_vllm_proc(vllm_proc, force_kill=True)
            vllm_proc = None
            _send_parent_fallback_complete(failure_code=phase1_failure_code or "worker_timeout")
            return 1

        # Validate both exit status AND inner IPC payload BEFORE resuming vLLM or forwarding secrets.
        early_ipc_doc: dict[str, Any] = {}
        early_sealer_contexts: dict[str, dict[str, Any]] = {}
        early_completed: dict[str, dict[str, Any]] = {}
        early_failures: dict[str, str] = {}
        has_valid_secret = False
        if phase1_ipc_failed or rc != 0:
            zeroize_bytearray(ipc_buf)
            ipc_buf = bytearray()
            ipc_is_framed = False
        elif ipc_is_framed:
            if len(ipc_buf) > 0:
                try:
                    early_seed_buf, early_ipc_doc = _decode_phase1_ipc_payload(ipc_buf, require_framed=True)
                    early_sealer_contexts = {
                        str(k): dict(v)
                        for k, v in (early_ipc_doc.get("sealer_contexts") or {}).items()
                        if isinstance(v, Mapping)
                    }
                    has_valid_secret = len(early_seed_buf) == _ED25519_SEED_LEN
                except Exception as exc:
                    exc_name = type(exc).__name__
                    exc.__traceback__ = None
                    log.error("orchestrate_batch_phase1_ipc_decode_failed exc=%s", exc_name)
                    zeroize_bytearray(early_seed_buf)
                    early_seed_buf = bytearray()
                    zeroize_bytearray(ipc_buf)
                    ipc_buf = bytearray()
                    ipc_is_framed = False
                    early_ipc_doc = {}
                    early_sealer_contexts = {}
                    phase1_failure_code = "worker_decrypt_failed"
                    rc = 1
        else:
            has_valid_secret = len(ipc_buf) == _ED25519_SEED_LEN

        if rc != 0:
            log.error("orchestrate_batch_phase_failed phase=1 rc=%d", rc)
            if phase1_failure_code is None:
                phase1_failure_code = "worker_decrypt_failed"
            zeroize_bytearray(early_seed_buf)
            early_seed_buf = bytearray()
            zeroize_bytearray(ipc_buf)
            ipc_buf = bytearray()
            ipc_is_framed = False
            has_valid_secret = False
            _terminate_vllm_proc(vllm_proc, force_kill=True)
            vllm_proc = None
        elif not has_valid_secret:
            log.error("orchestrate_batch_phase_failed phase=1 invalid_seed_len=%d", len(ipc_buf))
            if phase1_failure_code is None:
                phase1_failure_code = "worker_decrypt_failed"
            rc = 1
            zeroize_bytearray(early_seed_buf)
            early_seed_buf = bytearray()
            zeroize_bytearray(ipc_buf)
            ipc_buf = bytearray()
            ipc_is_framed = False
            _terminate_vllm_proc(vllm_proc, force_kill=True)
            vllm_proc = None
        else:
            # Step 4: Resume vLLM ONLY AFTER Phase 1 wiped all keys and exited!
            resume_ok = True
            if vllm_proc is not None:
                try:
                    _resume_process_group(vllm_proc)
                except Exception as exc:
                    exc_name = type(exc).__name__
                    exc.__traceback__ = None
                    log.error("orchestrate_batch_vllm_resume_failed exc=%s", exc_name)
                    resume_ok = False
                    rc = 1
                    phase1_failure_code = "worker_vllm_failed"
                    _terminate_vllm_proc(vllm_proc, force_kill=True)
                    vllm_proc = None
                    zeroize_bytearray(early_seed_buf)
                    early_seed_buf = bytearray()
                    zeroize_bytearray(ipc_buf)
                    ipc_buf = bytearray()
                    ipc_is_framed = False
                    has_valid_secret = False
            if resume_ok:
                early_lock = threading.Lock()
                early_seen: set[str] = set()

                def _spawn_early_seal_job(jid: str) -> None:
                    ctx = early_sealer_contexts.get(jid)
                    if ctx is None or len(early_seed_buf) != _ED25519_SEED_LEN:
                        return
                    item_doc = {
                        "job_id": jid,
                        "tenant_id": ctx.get("tenant_id"),
                        "seq": int(ctx.get("seq") or 1),
                        "prev_manifest_hash": ctx.get("prev_manifest_hash"),
                    }
                    seal_payload = _encode_single_job_seal_ipc_payload(
                        seed_bytes=early_seed_buf,
                        attempt_id=str(early_ipc_doc.get("attempt_id") or ""),
                        item=item_doc,
                        sealer_context=ctx,
                    )
                    r_seal_fd, w_seal_fd = os.pipe()
                    r_stat_fd, w_stat_fd = os.pipe()
                    seal_cmd = [
                        *base_cmd,
                        "--seal-job",
                        jid,
                        "--seed-in-fd",
                        str(r_seal_fd),
                        "--status-out-fd",
                        str(w_stat_fd),
                    ]
                    if batch_root_dir is None:
                        seal_cmd.extend(["--batch-root", str(batch_root)])
                    try:
                        proc_seal = subprocess.Popen(
                            seal_cmd,
                            pass_fds=(r_seal_fd, w_stat_fd),
                            close_fds=True,
                        )
                    except BaseException:
                        zeroize_bytearray(seal_payload)
                        for fd_to_close in (r_seal_fd, w_seal_fd, r_stat_fd, w_stat_fd):
                            try:
                                os.close(fd_to_close)
                            except OSError:
                                pass
                        raise
                    os.close(r_seal_fd)
                    os.close(w_stat_fd)

                    def _feed_seal_ipc() -> None:
                        try:
                            _write_ipc_frame(w_seal_fd, seal_payload)
                        except (BrokenPipeError, BatchSupervisorError):
                            pass
                        finally:
                            zeroize_bytearray(seal_payload)

                    writer_thread = threading.Thread(target=_feed_seal_ipc, name=f"tl-seal-ipc-{jid}", daemon=True)
                    writer_thread.start()
                    try:
                        stat_chunks: list[bytes] = []
                        try:
                            while True:
                                chunk = os.read(r_stat_fd, 4096)
                                if not chunk:
                                    break
                                stat_chunks.append(chunk)
                        finally:
                            try:
                                os.close(r_stat_fd)
                            except OSError:
                                pass
                            writer_thread.join(timeout=35.0)
                        seal_rc = proc_seal.wait()
                        parsed_stat: dict[str, Any] = {}
                        raw_stat = b"".join(stat_chunks).decode("utf-8", errors="replace").strip()
                        if raw_stat:
                            try:
                                loaded = json.loads(raw_stat.splitlines()[-1])
                                if isinstance(loaded, dict):
                                    parsed_stat = loaded
                            except Exception:
                                parsed_stat = {}
                        with early_lock:
                            if seal_rc == 0 and parsed_stat.get("status") == "completed":
                                early_completed[jid] = parsed_stat
                            else:
                                fcode = str(parsed_stat.get("failure_code") or "worker_seal_failed")
                                early_failures[jid] = fcode if fcode in FAILURE_CODES else "worker_seal_failed"
                    except Exception as exc:
                        log.error("orchestrate_early_seal_error job_id=%s exc=%s", jid, type(exc).__name__)
                        with early_lock:
                            early_failures[jid] = "worker_seal_failed"

                r2_ev_fd, w2_ev_fd = os.pipe()
                p2_cmd = [*base_cmd, "--phase", "2", "--done-out-fd", str(w2_ev_fd)]
                if vllm_proc is not None:
                    p2_cmd.extend(["--reuse-vllm-uds", supervisor_uds])
                log.info("orchestrate_batch_phase phase=2")
                try:
                    try:
                        proc2 = subprocess.Popen(p2_cmd, pass_fds=(w2_ev_fd,), close_fds=True)
                    except BaseException:
                        os.close(r2_ev_fd)
                        os.close(w2_ev_fd)
                        raise
                    os.close(w2_ev_fd)
                    seal_futs = []
                    with ThreadPoolExecutor(max_workers=2) as seal_pool:
                        try:
                            with os.fdopen(r2_ev_fd, "r", encoding="utf-8", errors="replace") as ev_stream:
                                for line in ev_stream:
                                    line = line.strip()
                                    if not line:
                                        continue
                                    try:
                                        ev = json.loads(line)
                                    except Exception:
                                        continue
                                    if (
                                        isinstance(ev, Mapping)
                                        and ev.get("event") == "extracted"
                                        and isinstance(ev.get("job_id"), str)
                                    ):
                                        ev_jid = ev["job_id"]
                                        if ev_jid in early_sealer_contexts and ev_jid not in early_seen:
                                            early_seen.add(ev_jid)
                                            seal_futs.append(seal_pool.submit(_spawn_early_seal_job, ev_jid))
                        finally:
                            for sf in seal_futs:
                                try:
                                    sf.result()
                                except Exception:
                                    pass
                            rc = proc2.wait()
                    if rc != 0:
                        log.error("orchestrate_batch_phase_failed phase=2 rc=%d", rc)
                finally:
                    # Step 5: COMPLETELY terminate & reap vLLM BEFORE Phase 3 starts!
                    _terminate_vllm_proc(vllm_proc)
                    vllm_proc = None
                    if vllm_log_f is not None:
                        try:
                            vllm_log_f.close()
                        except Exception:
                            pass
                        vllm_log_f = None
                    if do_prewarm and os.path.lexists(supervisor_uds):
                        try:
                            os.unlink(supervisor_uds)
                        except OSError:
                            pass
                    if ipc_is_framed and (early_completed or early_failures) and len(early_seed_buf) == _ED25519_SEED_LEN:
                        updated_ipc = _encode_phase1_ipc_payload(
                            seed_bytes=early_seed_buf,
                            attempt_id=str(early_ipc_doc.get("attempt_id") or ""),
                            release_state=str(early_ipc_doc.get("release_state") or "released"),
                            sealer_contexts=early_sealer_contexts,
                            phase1_failures=early_ipc_doc.get("phase1_failures") or {},
                            early_completed=early_completed,
                            early_failures=early_failures,
                        )
                        zeroize_bytearray(ipc_buf)
                        ipc_buf = updated_ipc
                    zeroize_bytearray(early_seed_buf)

        # Phase 3 ALWAYS runs AFTER vLLM + Phase 2 have completely exited and been reaped.
        p3_ack_path: Path | None = None
        try:
            p3_ack_dir = Path(tempfile.mkdtemp(prefix="tl-p3ack-"))
            p3_ack_path = p3_ack_dir / "complete.ack"
        except Exception as exc:
            log.warning("orchestrate_batch_phase3_ack_dir_failed exc=%s", type(exc).__name__)
            p3_ack_dir = None
            p3_ack_path = None
        acked = lambda: p3_ack_path is not None and p3_ack_path.is_file()

        if has_valid_secret:
            if not pre_attempt_id and early_ipc_doc.get("attempt_id"):
                try:
                    pre_attempt_id = _validate_safe_id(str(early_ipc_doc["attempt_id"]), "attempt_id")
                except BatchSupervisorError:
                    pass
            seeded_overrides: dict[str, str] = {
                **{str(k): str(v) for k, v in (early_ipc_doc.get("phase1_failures") or {}).items()},
                **early_failures,
            }
            seeded_exclude = set(early_completed.keys())
            seeded_p3_timeout = max(0.1, float(phase3_seeded_timeout_s))
            log.info("orchestrate_batch_phase phase=3")
            try:
                r3_fd, w3_fd = os.pipe()
            except Exception as pipe_exc:
                zeroize_bytearray(ipc_buf)
                log.error("orchestrate_batch_seeded_phase3_pipe_failed exc=%s", type(pipe_exc).__name__)
                _send_parent_fallback_complete(
                    failure_code="worker_seal_failed",
                    release_state_override="released",
                    exclude_job_ids=seeded_exclude,
                    override_failures=seeded_overrides,
                )
                raise
            p3_cmd = [*base_cmd, "--phase", "3", "--seed-in-fd", str(r3_fd)]
            if p3_ack_path is not None:
                p3_cmd.extend(["--complete-ack-path", str(p3_ack_path)])
            try:
                proc3 = subprocess.Popen(p3_cmd, pass_fds=(r3_fd,), close_fds=True)
            except BaseException as p3_exc:
                os.close(r3_fd)
                os.close(w3_fd)
                zeroize_bytearray(ipc_buf)
                if isinstance(p3_exc, Exception):
                    log.error("orchestrate_batch_seeded_phase3_launch_failed exc=%s", type(p3_exc).__name__)
                    _send_parent_fallback_complete(
                        failure_code="worker_seal_failed",
                        release_state_override="released",
                        exclude_job_ids=seeded_exclude,
                        override_failures=seeded_overrides,
                    )
                raise
            os.close(r3_fd)
            try:
                if ipc_is_framed:
                    _write_ipc_frame(w3_fd, ipc_buf)
                else:
                    _write_seed_fd(w3_fd, ipc_buf)
            except (BrokenPipeError, BatchSupervisorError):
                pass
            except Exception as wr_exc:
                log.error("orchestrate_batch_seeded_phase3_ipc_write_failed exc=%s", type(wr_exc).__name__)
            finally:
                zeroize_bytearray(ipc_buf)
            try:
                rc3 = int(proc3.wait(timeout=seeded_p3_timeout))
            except subprocess.TimeoutExpired:
                log.error("orchestrate_batch_seeded_phase3_timeout timeout_s=%.1f", seeded_p3_timeout)
                try:
                    _terminate_child_proc(proc3)
                except BatchSupervisorError:
                    pass
                rc3 = 1
                if not acked():
                    _send_parent_fallback_complete(
                        failure_code="worker_timeout",
                        release_state_override="released",
                        exclude_job_ids=seeded_exclude,
                        override_failures=seeded_overrides,
                    )
            else:
                if not acked():
                    log.error("orchestrate_batch_seeded_phase3_unacknowledged_exit rc3=%d", rc3)
                    _send_parent_fallback_complete(
                        failure_code="worker_seal_failed",
                        release_state_override="released",
                        exclude_job_ids=seeded_exclude,
                        override_failures=seeded_overrides,
                    )
        else:
            log.info("orchestrate_batch_phase phase=3")
            p3_fallback_cmd = [*base_cmd, "--phase", "3"]
            if p3_ack_path is not None:
                p3_fallback_cmd.extend(["--complete-ack-path", str(p3_ack_path)])
            if phase1_failure_code is not None and phase1_failure_code in FAILURE_CODES:
                p3_fallback_cmd.extend(["--phase1-failure-code", phase1_failure_code])
            if pre_attempt_id:
                try:
                    safe_pre_attempt_id = _validate_safe_id(pre_attempt_id, "attempt_id")
                    p3_fallback_cmd.extend(["--fallback-attempt-id", safe_pre_attempt_id])
                except BatchSupervisorError:
                    pass
            for jid in pre_job_ids:
                try:
                    safe_jid = _validate_safe_id(jid, "job_id")
                    p3_fallback_cmd.extend(["--fallback-job-id", safe_jid])
                except BatchSupervisorError:
                    pass
            try:
                eff_p3_timeout = max(0.1, float(phase3_fallback_timeout_s))
                rc3 = subprocess.call(p3_fallback_cmd, close_fds=True, timeout=eff_p3_timeout)
            except subprocess.TimeoutExpired:
                log.error("orchestrate_batch_phase3_timeout timeout_s=%.1f", phase3_fallback_timeout_s)
                if not acked():
                    _send_parent_fallback_complete(failure_code=phase1_failure_code)
                rc3 = 1
            except Exception as p3_exc:
                log.error("orchestrate_batch_phase3_launch_failed exc=%s", type(p3_exc).__name__)
                if not acked():
                    _send_parent_fallback_complete(failure_code=phase1_failure_code)
                raise
            else:
                # If Phase 3 exited WITHOUT acknowledging /worker/complete (e.g., crashed
                # during startup/hardening before its finally block, or exhausted 503 retries
                # regardless of rc3), notify from parent once. Legitimate Phase 3 runs write
                # complete.ack before exiting -> zero duplicates.
                if not acked():
                    log.error("orchestrate_batch_phase3_unacknowledged_exit rc3=%d", rc3)
                    _send_parent_fallback_complete(failure_code=phase1_failure_code)
        return rc if rc != 0 else rc3
    finally:
        zeroize_bytearray(early_seed_buf)
        zeroize_bytearray(ipc_buf)
        if vllm_proc is not None:
            _terminate_vllm_proc(vllm_proc, force_kill=True)
        if vllm_log_f is not None:
            try:
                vllm_log_f.close()
            except Exception:
                pass
        if p3_ack_dir is not None and p3_ack_dir.exists():
            try:
                secure_scrub_tree(p3_ack_dir)
            except Exception:  # noqa: BLE001
                pass
        if batch_root.exists():
            try:
                secure_scrub_tree(batch_root)
            except Exception:  # noqa: BLE001
                pass
        if batch_root_dir is not None and batch_runtime_dir.exists():
            try:
                from .artifact_loader import _rmtree_force

                _rmtree_force(batch_runtime_dir)
            except Exception:  # noqa: BLE001
                pass


# ---- Reusable H100 warm pool worker ----------------------------------------

SIG_DOMAIN_WORKER_POOL_STATE = b"threadline/worker-pool-state/v1\x00"
SIG_DOMAIN_BROKER_POOL_ADDENDUM = b"threadline/broker-pool-addendum/v1\x00"
SIG_DOMAIN_WORKER_SLOT_DONE = b"threadline/worker-slot-done/v1\x00"
POOL_ADDENDUM_SCHEMA_V1 = "tl.broker-pool-addendum/v1"
VM_MODE_DISPOSABLE = "disposable"
VM_MODE_SHARED_POOL = "shared_pool"

BINARY_IPC_MAGIC = b"TLBIN1\x00\x00"
PHASE1_TRACER_DETECTED_EXIT_CODE = 86
PHASE1_STALE_EPOCH_EXIT_CODE = 87
PHASE1_MODE_MISMATCH_EXIT_CODE = 88
PHASE1_UNKNOWN_STATE_EXIT_CODE = 89
PHASE1_RELEASE_SEQ_EXIT_CODE = 90
# Drain reason of a worker that can no longer know the broker's release sequence for this VM.
POOL_RELEASE_SEQ_UNKNOWN = "release_seq_unknown"

DEFAULT_POOL_ROOT_DIR = Path("/tmp/tl-worker")
DEFAULT_POOL_VLLM_LOG_MAX_BYTES = 4 * 1024 * 1024
DEFAULT_POOL_CAPACITY_SLOTS = 4
# Concurrency follows the model serving configuration: every mode starts the full worker count per person (96), so a person alone on a warm VM
# runs at full throughput; fairness between people is the fair queue's floor (`max_global // active people`, at least DEFAULT_POOL_MIN_FLOOR),
# not a smaller thread count. The cap on requests the fair queue admits is the server's sequences minus a reserve: the health probe, the start-up
# smoke and the cache proof go straight to the engine and must never wait behind a full one (a probe that outlasts its 30 s counts toward
# draining the VM and killing every build). With the reserve, 4 people's requests outnumber the server's slots, and a queued request still waits
# far less than its allowance (tests/test_pool_concurrency.py).
# These are mirrors of the recipe, as the launcher's are (the worker modules import without the extraction wheel, so they cannot read the recipe at
# import): tests/test_pool_concurrency.py fails when one drifts from `recipe.WORKERS` or `recipe.SERVING["max_num_seqs"]`.
POOL_ENGINE_RESERVE_SEQUENCES = 16
DEFAULT_POOL_MAX_GLOBAL_IN_FLIGHT = 112      # recipe.SERVING["max_num_seqs"] (128) - POOL_ENGINE_RESERVE_SEQUENCES
DEFAULT_POOL_MIN_FLOOR = 4
DEFAULT_POOL_PER_JOB_WORKERS = 96            # recipe.WORKERS


def shared_batch_concurrency(n_jobs: int) -> dict[str, Any]:
    """Workers per job, the global cap and the job proxy's width of a disposable batch of `n_jobs` jobs: the same numbers as the pool. One job
    has no fair queue (its proxy is as wide as its workers); two or more share the fair queue's `DEFAULT_POOL_MAX_GLOBAL_IN_FLIGHT`."""
    shared = n_jobs > 1
    return {
        "per_job_workers": DEFAULT_POOL_PER_JOB_WORKERS,
        "max_global_in_flight": DEFAULT_POOL_MAX_GLOBAL_IN_FLIGHT,
        "proxy_max_in_flight": DEFAULT_POOL_MAX_GLOBAL_IN_FLIGHT if shared else DEFAULT_POOL_PER_JOB_WORKERS,
        "fair_queue": shared,
    }

# A person joining a warm VM waits for every in-flight model request to finish (the fair queue admits nothing new meanwhile). Heavy requests
# routinely outlast 30 s, so the window is as long as the longest normal request it allows for, POOL_LONGEST_NORMAL_REQUEST_SECONDS: such a
# request that was in flight when the join began finishes inside it. A request that outlasts the window fails the attempt, which resumes the
# queue at once and tries again after the backoff. The queued requests' own client timer is the transport timeout (900 s) and keeps running
# through the pause (only the fair queue's wait clock is paused), so the pause is bounded against it by a test (test_pool_worker_resilience.py):
# quiesce + engine-idle confirmation + a probe that holds the probe lock + the key window, plus POOL_LONGEST_NORMAL_REQUEST_SECONDS, stays
# within 75 % of it.
DEFAULT_POOL_QUIESCE_TIMEOUT_SECONDS = 300.0
POOL_LONGEST_NORMAL_REQUEST_SECONDS = 300.0
# Every pause (a failed quiesce, a failed idle check, a key window) stops admissions while the queued requests' 900 s client timers run. The
# longest pause is quiesce + idle check (10 s + one 5 s /metrics read) + the probe lock + the key window (360 s). The gap between two pauses is
# longer than the longest normal request (330 s against 300 s), so a request that was queued through pause 1 is in the model server before
# pause 2 begins, where a pause waits for it instead of holding it: a request sees at most ONE pause. Its life is then at most that pause (360 s),
# a queue wait behind the wave ahead of it (an allowance of a quarter of the client's budget, 225 s) and its own run (300 s): 885 s of 900 s.
# A request at the back of a second wave of requests that all run the full 300 s waits 300 s, not 225 s, and would take 960 s: not covered,
# (test_pool_join_safety.py computes all of it from these constants). The quiesce backoff (after a failed attempt) and
# the minimum swap interval (stamped by every pause, failed or not, so a rejected claim cannot be followed at once by another pause) are the gap.
DEFAULT_POOL_QUIESCE_BACKOFF_SECONDS: tuple[float, ...] = (330.0, 330.0, 330.0)
DEFAULT_POOL_MIN_SWAP_INTERVAL_SECONDS = 330.0
_JOIN_GAP_POLL_SECONDS = 1.0
# Rolling mode: the burst absorbs a first protected join; further joins are limited per resident.
_ROLLING_PAUSE_ACCRUAL = 0.02
_ROLLING_GAP_TICK_SECONDS = 1.0
# The broker's reservation lease is 1,800 s from the reservation. With gaps of 330 s three full attempts do not fit it, so a join stops
# retrying when the next attempt (its backoff, the pre-arm of up to 15 s, and a whole pause) could not end inside this budget, counted from
# the start of the claim; the 150 s left over cover the time between the reservation and the claim reaching the worker.
POOL_PREARM_READY_TIMEOUT_SECONDS = 15.0
DEFAULT_POOL_JOIN_BUDGET_SECONDS = 1650.0
DEFAULT_POOL_STOP_WATCHDOG_SECONDS = 15.0
DEFAULT_POOL_RETRY_BACKOFF_SECONDS: tuple[float, ...] = (10.0, 30.0, 60.0)
DEFAULT_POOL_RELEASE_MAX_ATTEMPTS = 3
DEFAULT_POOL_OIDC_TIMEOUT_SECONDS = 5.0
DEFAULT_POOL_RELEASE_CONNECT_TIMEOUT_SECONDS = 3.0
DEFAULT_POOL_RELEASE_READ_TIMEOUT_SECONDS = 7.0
DEFAULT_POOL_SEAL_MARGIN_SECONDS = 300.0
# The isolated --seal-job subprocess reports its status when it has sealed, uploaded and committed; the bound is Phase 3's seeded one.
DEFAULT_POOL_SEAL_STATUS_TIMEOUT_SECONDS = DEFAULT_PHASE3_SEEDED_TIMEOUT_SECONDS
DEFAULT_POOL_HEALTH_PROBE_INTERVAL_SECONDS = 15.0
# `GET /metrics` of a model server that is saturated with long requests can take many seconds. A probe waits 30 s, and a server that is alive but not answering is drained only after it has failed continuously for
# DEFAULT_POOL_HEALTH_FAILURE_SPAN_SECONDS (five minutes), because draining SIGKILLs every running build. A process that has exited is
# not waited for: it drains on the first probe (`vllm_process_exited`).
DEFAULT_POOL_HEALTH_PROBE_TIMEOUT_SECONDS = 30.0
DEFAULT_POOL_HEALTH_FAILURE_SPAN_SECONDS = 300.0
DEFAULT_POOL_ENGINE_IDLE_TIMEOUT_SECONDS = 10.0
# One `/metrics` read of the engine-idle check (`_query_engine_state`'s default). A read that starts just inside the idle timeout can take this
# long, so the idle check's true worst is the idle timeout plus this (15 s), which is what the join budget and the pause arithmetic count.
DEFAULT_POOL_ENGINE_IDLE_METRICS_TIMEOUT_SECONDS = 5.0
DEFAULT_POOL_ENGINE_IDLE_SAMPLE_DELAY_SECONDS = 0.05
DEFAULT_POOL_GENERATION_CAP = 4
DEFAULT_POOL_CLAIM_POLL_SECONDS = 2.0
# Claim replies in a row an idle worker may fail to read before it drains (about a minute of polls). The scheduler hands a pending claim out
# again on every poll, so a passing fault costs nothing; a lasting one must not keep the claimed person, or an idle H100, waiting for ever.
DEFAULT_POOL_MAX_MALFORMED_CLAIMS = 30
# Claims in a row that ended on an error before phase 1 had its GO: at this many the VM cannot take people, and it drains. The scheduler fails
# a person at the third failed claim, so whoever met the fault first still has one claim left, on another VM.
DEFAULT_POOL_MAX_BROKEN_CLAIMS = 2


class PoolStaleEpochError(BatchSupervisorError):
    """Broker epoch changed or unknown to broker (409 stale_epoch); pool VM must drain and die."""


class PoolPoisonError(BatchSupervisorError):
    """Security invariant violated (a traced process, a missed key window, a stale broker epoch); immediate poison-drain.

    A non-zero ``prefix_cache_queries`` is NOT one: prompt caching is on in every worker mode and a query count is normal
    operation."""


class PoolModeMismatchError(BatchSupervisorError):
    """Reservation or addendum mode/policy mismatch against immutable shared_pool mode."""


@dataclass(frozen=True)
class PoolWorkerTarget:
    """Boot-time discovery descriptor for a reusable shared-pool H100 worker."""

    worker_mode: str
    worker_id: str
    scheduler_url: str
    max_run_seconds: int | None = None


def discover_worker_target(
    *,
    metadata_transport: httpx.BaseTransport | None = None,
) -> PoolWorkerTarget | None:
    """Discover shared-pool worker metadata (`tl-worker-mode == 'shared_pool'`), else ``None``."""
    raw_mode = _metadata_get(
        "/instance/attributes/tl-worker-mode",
        metadata_transport=metadata_transport,
    ) or (os.environ.get("TL_WORKER_MODE", "").strip() or None)
    if not raw_mode or raw_mode == VM_MODE_DISPOSABLE:
        return None
    if raw_mode != VM_MODE_SHARED_POOL:
        raise BatchSupervisorError("unsupported tl-worker-mode")
    worker_id = _metadata_get(
        "/instance/attributes/tl-worker-id",
        metadata_transport=metadata_transport,
    ) or (os.environ.get("TL_WORKER_ID", "").strip() or None)
    if not worker_id:
        raise BatchSupervisorError("missing tl-worker-id for shared_pool mode")
    scheduler_url = _metadata_get(
        "/instance/attributes/tl-scheduler-url",
        metadata_transport=metadata_transport,
    ) or (os.environ.get("TL_SCHEDULER_URL", "").strip() or None)
    if not scheduler_url:
        raise BatchSupervisorError("missing tl-scheduler-url for shared_pool mode")
    raw_max_run = _metadata_get(
        "/instance/attributes/tl-max-run-seconds",
        metadata_transport=metadata_transport,
    ) or (os.environ.get("TL_MAX_RUN_SECONDS", "").strip() or None)
    max_run_seconds: int | None = None
    if raw_max_run is not None:
        try:
            max_run_seconds = int(raw_max_run)
        except ValueError as exc:
            raise BatchSupervisorError("invalid tl-max-run-seconds") from exc
        if max_run_seconds < 60:
            raise BatchSupervisorError("tl-max-run-seconds too small")
    return PoolWorkerTarget(
        worker_mode=VM_MODE_SHARED_POOL,
        worker_id=_validate_safe_id(worker_id, "worker_id"),
        scheduler_url=_validate_scheduler_url(scheduler_url),
        max_run_seconds=max_run_seconds,
    )


# ---- mlock + Binary Seed IPC (zero seed_b64 JSON copies) -----------

_LIBC_LOCK = threading.Lock()
_LIBC_REF: Any = None


def _get_libc() -> Any:
    global _LIBC_REF
    if _LIBC_REF is None:
        with _LIBC_LOCK:
            if _LIBC_REF is None:
                try:
                    _LIBC_REF = ctypes.CDLL(None, use_errno=True)
                except OSError:
                    _LIBC_REF = False
    return None if _LIBC_REF is False else _LIBC_REF


def _try_mlock_bytearray(buf: bytearray) -> bool:
    """Best-effort ``mlock(2)`` on a mutable ``bytearray`` buffer."""
    if not isinstance(buf, bytearray) or len(buf) == 0:
        return False
    libc = _get_libc()
    if libc is None or not hasattr(libc, "mlock"):
        return False
    try:
        arr = (ctypes.c_char * len(buf)).from_buffer(buf)
        fn = libc.mlock
        fn.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        fn.restype = ctypes.c_int
        return int(fn(ctypes.addressof(arr), len(buf))) == 0
    except Exception:
        return False


def _try_munlock_bytearray(buf: bytearray) -> None:
    """Best-effort ``munlock(2)`` matching ``_try_mlock_bytearray``."""
    if not isinstance(buf, bytearray) or len(buf) == 0:
        return
    libc = _get_libc()
    if libc is None or not hasattr(libc, "munlock"):
        return
    try:
        arr = (ctypes.c_char * len(buf)).from_buffer(buf)
        fn = libc.munlock
        fn.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        fn.restype = ctypes.c_int
        fn(ctypes.addressof(arr), len(buf))
    except Exception:
        pass


def _allocate_locked_seed_buf(length: int = _ED25519_SEED_LEN) -> bytearray:
    buf = bytearray(length)
    _try_mlock_bytearray(buf)
    return buf


def _zeroize_and_munlock(buf: bytearray) -> None:
    zeroize_bytearray(buf)
    _try_munlock_bytearray(buf)


def _write_exact_fd(fd: int, view: memoryview, *, deadline: float) -> None:
    written = 0
    while written < len(view):
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise BatchSupervisorError("binary ipc write timed out")
        _r, w, _x = select.select([], [fd], [], min(1.0, rem))
        if not w:
            continue
        n = os.write(fd, view[written:])
        if n <= 0:
            raise BatchSupervisorError("binary ipc short write")
        written += n


def _write_binary_seed_ipc_frame(
    fd: int,
    seed_buf: bytes | bytearray,
    meta_doc: Mapping[str, Any],
    *,
    timeout_s: float = 10.0,
) -> None:
    """Write ``BINARY_IPC_MAGIC + u32(seed_len) + u32(meta_len) + raw_seed + meta_json`` and close ``fd``.

    Never base64-encodes the signing seed into JSON so no immutable Python string copy exists.
    """
    try:
        if "seed_b64" in meta_doc:
            raise BatchSupervisorError("binary ipc meta_doc must not contain seed_b64")
        seed_len = len(seed_buf)
        if seed_len not in (0, _ED25519_SEED_LEN):
            raise BatchSupervisorError("binary ipc invalid seed length")
        meta_bytes = canonical_json(dict(meta_doc))
        if len(meta_bytes) > MAX_IPC_FRAME_BYTES:
            raise BatchSupervisorError("binary ipc meta exceeds bound")
        header = BINARY_IPC_MAGIC + struct.pack(">II", seed_len, len(meta_bytes))
        deadline = time.monotonic() + max(0.1, float(timeout_s))
        _write_exact_fd(fd, memoryview(header), deadline=deadline)
        if seed_len > 0:
            _write_exact_fd(fd, memoryview(seed_buf), deadline=deadline)
        if meta_bytes:
            _write_exact_fd(fd, memoryview(meta_bytes), deadline=deadline)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _read_into_exact_fd(fd: int, target: bytearray, *, deadline: float) -> None:
    """Read exact ``len(target)`` bytes directly into ``target`` via ``FileIO.readinto`` (zero bytes copy)."""
    if len(target) == 0:
        return
    view = memoryview(target)
    raw_io = io.FileIO(fd, mode="rb", closefd=False)
    read_total = 0
    try:
        while read_total < len(target):
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise WorkerIPCTimeoutError("binary ipc read timed out")
            r, _w, _x = select.select([fd], [], [], min(1.0, rem))
            if not r:
                continue
            n = raw_io.readinto(view[read_total:])
            if not n:
                raise BatchSupervisorError("binary ipc truncated before EOF")
            read_total += n
    finally:
        view.release()
        raw_io.close()


def _read_binary_seed_ipc_frame(
    fd: int,
    *,
    timeout_s: float = 15.0,
) -> tuple[bytearray, dict[str, Any]]:
    """Read a ``TLBIN1\\x00\\x00`` binary seed frame into an mlock-attempted ``bytearray`` via ``readinto``."""
    deadline = time.monotonic() + max(0.1, float(timeout_s))
    header_buf = bytearray(len(BINARY_IPC_MAGIC) + 8)
    seed_buf = bytearray()
    try:
        _read_into_exact_fd(fd, header_buf, deadline=deadline)
        if bytes(header_buf[: len(BINARY_IPC_MAGIC)]) != BINARY_IPC_MAGIC:
            raise BatchSupervisorError("binary ipc magic mismatch")
        seed_len, meta_len = struct.unpack(">II", header_buf[len(BINARY_IPC_MAGIC) :])
        if seed_len not in (0, _ED25519_SEED_LEN):
            raise BatchSupervisorError("binary ipc invalid seed length")
        if meta_len > MAX_IPC_FRAME_BYTES:
            raise BatchSupervisorError("binary ipc meta exceeds bound")
        seed_buf = _allocate_locked_seed_buf(seed_len)
        if seed_len > 0:
            _read_into_exact_fd(fd, seed_buf, deadline=deadline)
        meta_buf = bytearray(meta_len)
        if meta_len > 0:
            _read_into_exact_fd(fd, meta_buf, deadline=deadline)
        # Confirm EOF (zero trailing bytes)
        rem = max(0.05, deadline - time.monotonic())
        r, _w, _x = select.select([fd], [], [], min(0.5, rem))
        if r:
            extra = os.read(fd, 1)
            if extra:
                raise BatchSupervisorError("binary ipc trailing bytes")
        meta_doc = json.loads(bytes(meta_buf).decode("utf-8")) if meta_len > 0 else {}
        if not isinstance(meta_doc, dict) or "seed_b64" in meta_doc:
            raise BatchSupervisorError("binary ipc invalid metadata")
        return seed_buf, meta_doc
    except BaseException:
        _zeroize_and_munlock(seed_buf)
        raise
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


# ---- /proc State Verification, TracerPid Check & Orphan Sweep -


def _read_self_tracer_pid(
    *,
    proc_root: Path = Path("/proc"),
    platform: str | None = None,
) -> int:
    """Read ``TracerPid`` from ``/proc/self/status`` (fail-closed on Linux or custom ``proc_root``)."""
    plat = sys.platform if platform is None else platform
    status_path = Path(proc_root) / "self" / "status"
    custom_root = Path(proc_root) != Path("/proc")
    if not custom_root and not plat.startswith("linux") and not status_path.exists():
        return 0
    try:
        text = status_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise BatchSupervisorError("proc self status unreadable") from exc
    for line in text.splitlines():
        if line.startswith("TracerPid:"):
            parts = line.split(":", 1)[1].strip().split()
            if parts:
                try:
                    return int(parts[0])
                except ValueError as exc:
                    raise BatchSupervisorError("invalid TracerPid value") from exc
    raise BatchSupervisorError("TracerPid field missing from proc status")


def _parse_proc_status_fields(text: str) -> tuple[set[int], str | None, int | None]:
    uids: set[int] = set()
    state: str | None = None
    ppid: int | None = None
    for line in text.splitlines():
        if line.startswith("Uid:"):
            for tok in line.split(":", 1)[1].strip().split():
                try:
                    uids.add(int(tok))
                except ValueError:
                    pass
        elif line.startswith("State:"):
            val = line.split(":", 1)[1].strip()
            if val:
                state = val[0]
        elif line.startswith("PPid:"):
            parts = line.split(":", 1)[1].strip().split()
            if parts:
                try:
                    ppid = int(parts[0])
                except ValueError:
                    pass
    return uids, state, ppid


def _scan_same_uid_proc_states(
    *,
    exclude_pids: set[int],
    tracked_pids: set[int] | None = None,
    proc_root: Path = Path("/proc"),
    uid: int | None = None,
    platform: str | None = None,
) -> dict[int, str]:
    """Return ``{pid: state_char}`` for live same-UID processes outside ``exclude_pids``."""
    plat = sys.platform if platform is None else platform
    eff_uid = os.getuid() if uid is None else int(uid)
    root = Path(proc_root)
    custom_root = root != Path("/proc")
    if not custom_root and not plat.startswith("linux") and not root.is_dir():
        # macOS fallback: inspect tracked PIDs via `ps` when /proc is absent.
        if not tracked_pids:
            return {}
        target_pids = sorted(p for p in tracked_pids if p not in exclude_pids and p > 0)
        if not target_pids:
            return {}
        try:
            res = subprocess.run(
                ["ps", "-o", "pid=,state=", "-p", ",".join(str(p) for p in target_pids)],
                capture_output=True,
                text=True,
                timeout=2.0,
                check=False,
            )
            out: dict[int, str] = {}
            for line in res.stdout.splitlines():
                parts = line.strip().split()
                if len(parts) >= 2:
                    try:
                        pid = int(parts[0])
                    except ValueError:
                        continue
                    out[pid] = parts[1][0]
            return out
        except Exception:
            return {}

    if not root.is_dir():
        raise BatchSupervisorError("proc filesystem unavailable")

    states: dict[int, str] = {}
    for entry in root.iterdir():
        name = entry.name
        if not name.isdigit():
            continue
        pid = int(name)
        if pid in exclude_pids:
            continue
        status_file = entry / "status"
        try:
            text = status_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        uids, state, _ppid = _parse_proc_status_fields(text)
        if eff_uid not in uids:
            continue
        if state is None:
            states[pid] = "?"
        elif state != "Z":
            states[pid] = state
    return states


def _verify_all_tainted_stopped(
    *,
    exclude_pids: set[int],
    tracked_pids: set[int] | None = None,
    proc_root: Path = Path("/proc"),
    uid: int | None = None,
    platform: str | None = None,
    wait_timeout_s: float = 2.0,
) -> bool:
    """Confirm every live same-UID PID outside ``exclude_pids`` is in stopped state ``T``."""
    deadline = time.monotonic() + max(0.0, float(wait_timeout_s))
    while True:
        states = _scan_same_uid_proc_states(
            exclude_pids=exclude_pids,
            tracked_pids=tracked_pids,
            proc_root=proc_root,
            uid=uid,
            platform=platform,
        )
        runnable = {pid: st for pid, st in states.items() if st != "T"}
        if not runnable:
            return True
        if time.monotonic() >= deadline:
            log.error("stop_world_unstopped_pids count=%d", len(runnable))
            return False
        time.sleep(0.02)


def _sweep_and_kill_same_uid_pids(
    *,
    exclude_pids: set[int],
    proc_root: Path = Path("/proc"),
    uid: int | None = None,
    platform: str | None = None,
    kill_fn: Callable[[int, int], None] = os.kill,
    wait_timeout_s: float = 3.0,
) -> list[int]:
    """``SIGKILL`` every live same-UID PID outside ``exclude_pids`` (generation rollover)."""
    safe_exclude = set(exclude_pids) | {os.getpid(), os.getppid(), 1}
    states = _scan_same_uid_proc_states(
        exclude_pids=safe_exclude,
        proc_root=proc_root,
        uid=uid,
        platform=platform,
    )
    killed: list[int] = []
    for pid in sorted(states):
        try:
            kill_fn(pid, signal.SIGKILL)
            killed.append(pid)
        except OSError:
            pass
    if killed and (Path(proc_root) != Path("/proc") or (platform or sys.platform).startswith("linux")):
        deadline = time.monotonic() + max(0.0, float(wait_timeout_s))
        while time.monotonic() < deadline:
            remaining = _scan_same_uid_proc_states(
                exclude_pids=safe_exclude,
                proc_root=proc_root,
                uid=uid,
                platform=platform,
            )
            if not remaining:
                break
            time.sleep(0.05)
    return killed


def _sweep_job_orphans(
    *,
    job_pgid: int,
    exclude_pids: set[int],
    proc_root: Path = Path("/proc"),
    uid: int | None = None,
    platform: str | None = None,
    kill_fn: Callable[[int, int], None] = os.kill,
) -> list[int]:
    """Sweep any surviving orphan same-UID processes from a finished extraction job."""
    killed: list[int] = []
    try:
        os.killpg(job_pgid, signal.SIGKILL)
    except OSError:
        pass
    plat = sys.platform if platform is None else platform
    root = Path(proc_root)
    if root == Path("/proc") and not plat.startswith("linux"):
        return killed
    if not root.is_dir():
        return killed
    eff_uid = os.getuid() if uid is None else int(uid)
    safe_exclude = set(exclude_pids) | {os.getpid(), os.getppid(), 1}
    for entry in root.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid in safe_exclude:
            continue
        try:
            text = (entry / "status").read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        uids, state, ppid = _parse_proc_status_fields(text)
        if eff_uid not in uids or state == "Z":
            continue
        same_group = False
        if ppid == job_pgid:
            same_group = True
        else:
            try:
                if os.getpgid(pid) == job_pgid:
                    same_group = True
            except OSError:
                pass
        if same_group:
            try:
                kill_fn(pid, signal.SIGKILL)
                killed.append(pid)
            except OSError:
                pass
    return killed


# ---- Cached Runtime Verification & Tracked Extraction Subprocess ----------


@dataclass(frozen=True)
class _CachedRuntimeDigest:
    paths: RunnerPaths
    rm_hash_hex: str
    weights_hash: str
    image_digest: str
    manifest_path: Path
    closed_code_archive: Path | None = None
    artifact_stats: tuple[tuple[str, int, int, int, int, int], ...] | None = None


def _load_runtime_once(
    runtime_manifest_path: Path | None,
    weights_dir: Path | None,
    *,
    runtime_dir: Path | None = None,
    closed_code_archive: Path | None = None,
    artifacts_gcs_prefix: str | None = None,
    metadata_transport: httpx.BaseTransport | None = None,
    gcs_transport: httpx.BaseTransport | None = None,
) -> _CachedRuntimeDigest:
    """Verify (and fetch from read-only GCS if needed) runtime artifacts ONCE at pool worker boot."""
    paths = RunnerPaths(
        runtime_manifest_path=runtime_manifest_path or RunnerPaths().runtime_manifest_path,
        weights_dir=weights_dir or RunnerPaths().weights_dir,
    )
    manifest_path = _resolve_runtime_manifest_path(paths)
    if is_closed_pins_manifest(manifest_path):
        try:
            verified = ensure_runtime_artifacts(
                pins_path=manifest_path,
                runtime_dir=runtime_dir or Path(os.environ.get(ARTIFACTS_DIR_ENV, str(DEFAULT_ARTIFACTS_DIR))),
                weights_dir=weights_dir,
                closed_code_archive=closed_code_archive,
                artifacts_gcs_prefix=artifacts_gcs_prefix,
                metadata_transport=metadata_transport,
                gcs_transport=gcs_transport,
            )
            stats = snapshot_artifact_stats(verified.weights_dir, verified.closed_code_archive)
        except ArtifactLoaderError as exc:
            raise BatchSupervisorError(str(exc)) from exc
        resolved_paths = RunnerPaths(
            runtime_manifest_path=verified.pins_path,
            weights_dir=verified.weights_dir,
            served_model_name=verified.pins.served_model_name,
            model_family=verified.pins.model_family,
        )
        manifest_doc = json.loads(verified.pins_path.read_text(encoding="utf-8"))
        return _CachedRuntimeDigest(
            paths=resolved_paths,
            rm_hash_hex=verified.pins.raw_sha256_hex,
            weights_hash=verified.pins.weights_hash,
            image_digest=_platform_discover_image_digest(manifest_doc),
            manifest_path=verified.pins_path,
            closed_code_archive=verified.closed_code_archive,
            artifact_stats=stats,
        )
    paths, rm_hash_hex, weights_hash, image_digest = _load_runtime(
        runtime_manifest_path,
        weights_dir,
    )
    return _CachedRuntimeDigest(
        paths=paths,
        rm_hash_hex=rm_hash_hex,
        weights_hash=weights_hash,
        image_digest=image_digest,
        manifest_path=manifest_path,
        closed_code_archive=closed_code_archive,
        artifact_stats=snapshot_artifact_stats(paths.weights_dir, closed_code_archive),
    )


def _fast_verify_cached_runtime(cached: _CachedRuntimeDigest) -> None:
    """Fast per-claim integrity check against cached boot-time manifest digest and file stats."""
    mp = cached.manifest_path
    if mp.is_symlink() or not mp.is_file():
        raise BatchSupervisorError("runtime manifest missing or invalid")
    if hashlib.sha256(mp.read_bytes()).hexdigest() != cached.rm_hash_hex:
        raise BatchSupervisorError("runtime manifest digest changed since boot")
    if cached.paths.weights_dir.is_symlink() or not cached.paths.weights_dir.is_dir():
        raise BatchSupervisorError("weights_dir missing or invalid")
    if cached.closed_code_archive is not None and (
        cached.closed_code_archive.is_symlink() or not cached.closed_code_archive.is_file()
    ):
        raise BatchSupervisorError("closed_code_archive missing or invalid")
    if cached.artifact_stats is not None:
        try:
            current_stats = snapshot_artifact_stats(cached.paths.weights_dir, cached.closed_code_archive)
        except ArtifactLoaderError as exc:
            raise BatchSupervisorError(str(exc)) from exc
        if current_stats != cached.artifact_stats:
            raise BatchSupervisorError("verified runtime artifacts changed since boot")


def _run_tracked_bounded_job(
    cmd: Sequence[str],
    timeout: float,
    *,
    pass_fds: Sequence[int] = (),
    env: Mapping[str, str] | None = None,
    on_spawn: Callable[[int], None] | None = None,
    on_exit: Callable[[int], None] | None = None,
) -> tuple[int, int]:
    """Run an isolated session subprocess with PID tracking for stop-the-world SIGSTOP/SIGCONT."""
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
    pid = proc.pid
    if on_spawn is not None:
        on_spawn(pid)
    deadline = time.monotonic() + max(0.05, float(timeout))
    owns_child = True
    leader_exited = False
    try:
        if hasattr(os, "waitid"):
            while True:
                try:
                    exited = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                except ChildProcessError:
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
            queue = select.kqueue()
            try:
                event = select.kevent(
                    pid,
                    filter=select.KQ_FILTER_PROC,
                    flags=select.KQ_EV_ADD | select.KQ_EV_ONESHOT,
                    fflags=select.KQ_NOTE_EXIT,
                )
                events = queue.control([event], 1, max(0.0, deadline - time.monotonic()))
                if not events:
                    raise ExtractionTimeoutError("extraction subprocess timed out")
                leader_exited = True
            finally:
                queue.close()
    finally:
        if owns_child:
            try:
                os.killpg(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except PermissionError:
                if not leader_exited:
                    raise
            finally:
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired as exc:
                    raise BatchSupervisorError("extraction subprocess could not be reaped") from exc
        if on_exit is not None:
            on_exit(pid)
    return int(proc.returncode), pid


# ---- Pool pre-work and pre-armed Phase 1 release ---------------------------


def _pool_prework_fetch_and_download(
    *,
    batch_id: str,
    expected_attempt_id: str,
    scheduler_call: Callable[..., httpx.Response],
    jobs_root: Path,
    cached_runtime: _CachedRuntimeDigest,
    pinned_broker_epoch: str,
    gen_tenant_ids: set[str],
    rolling_pool: bool = False,
    generation_cap: int,
    broker_ed25519_pub_b64: str | None = None,
    broker_roots_path: Path | None = None,
    min_broker_release_version: int | None = None,
    broker_jwks_fetcher: Callable[[], dict[str, Any]] | None = None,
    clock: Callable[[], float] = time.time,
    retry_sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Key-free pre-work executed OUTSIDE the stop-the-world window.

    Fetches ``/worker/batch``, verifies broker identity + signed reservation +
    ``reservation.vm_mode == 'shared_pool'`` + ``broker_epoch`` + generation cap,
    and downloads encrypted bundles into ``jobs_root/<jid>/enc/`` while vLLM and
    sibling box processes run uninterrupted at 100%.
    """
    _fast_verify_cached_runtime(cached_runtime)
    worker_broker_nonce_b64 = base64.b64encode(os.urandom(32)).decode("ascii")
    b_resp = scheduler_call(
        "GET",
        f"/v1/teegen/batches/{batch_id}/worker/batch",
        timeout=60.0,
        params={"client_nonce_b64": worker_broker_nonce_b64},
    )
    if b_resp.status_code != 200:
        raise BatchSupervisorError(f"failed to fetch pool batch status={b_resp.status_code}")
    batch_doc = b_resp.json()

    attempt_id = _validate_safe_id(batch_doc["attempt_id"], "attempt_id")
    if expected_attempt_id and attempt_id != expected_attempt_id:
        raise BatchSupervisorError("pool batch attempt_id mismatch")

    doc_epoch = batch_doc.get("broker_epoch")
    if isinstance(doc_epoch, str) and doc_epoch and pinned_broker_epoch and doc_epoch != pinned_broker_epoch:
        raise PoolStaleEpochError("broker_epoch mismatch on worker/batch")

    reservation_wrap = batch_doc["reservation"]
    res_epoch = reservation_wrap.get("broker_epoch")
    if isinstance(res_epoch, str) and res_epoch and pinned_broker_epoch and res_epoch != pinned_broker_epoch:
        raise PoolStaleEpochError("broker_epoch mismatch on reservation")
    res_body = reservation_wrap["reservation"]
    res_sig_b64 = reservation_wrap["signature_b64"]

    verified_broker = _verify_broker_identity_from_batch_doc(
        batch_doc,
        broker_roots_path=broker_roots_path,
        min_broker_release_version=min_broker_release_version,
        jwks_fetcher=broker_jwks_fetcher,
        expected_client_nonce_b64=worker_broker_nonce_b64,
        clock=clock,
    )
    pinned_broker_pub_b64, v_boot_id = verified_broker
    if broker_ed25519_pub_b64 and broker_ed25519_pub_b64 != pinned_broker_pub_b64:
        raise BatchSupervisorError("broker Ed25519 pubkey mismatch against attested identity")
    if str(res_body["broker_boot_id"]) != v_boot_id:
        raise BatchSupervisorError("broker boot_id mismatch against attested identity")

    pinned_broker_pub = base64.b64decode(pinned_broker_pub_b64.encode("ascii"), validate=True)
    if str(res_body["broker_ed25519_pub_b64"]) != pinned_broker_pub_b64:
        raise BatchSupervisorError("broker Ed25519 pubkey mismatch")
    verify_broker_message(SIG_DOMAIN_BATCH_RESERVE, res_body, res_sig_b64, pinned_broker_pub)
    if str(res_body["batch_id"]) != batch_id or str(res_body["attempt_id"]) != attempt_id:
        raise BatchSupervisorError("batch reservation identity mismatch")

    # The broker signs its sharing policy with the reservation. A registration
    # reply alone cannot authorize rolling admission.
    if (res_body.get("cobatch_mode") == ROLLING_BROKER_MODE) != rolling_pool:
        raise PoolModeMismatchError("reservation sharing policy mismatch")

    # Strictly refuse any reservation not explicitly bound to shared_pool!
    res_vm_mode = res_body.get("vm_mode")
    doc_vm_mode = batch_doc.get("vm_mode", res_vm_mode)
    if res_vm_mode != VM_MODE_SHARED_POOL or doc_vm_mode != VM_MODE_SHARED_POOL:
        raise PoolModeMismatchError("reservation vm_mode is not shared_pool")

    broker_boot_id = _validate_safe_id(res_body["broker_boot_id"], "broker_boot_id")
    jobs = list(batch_doc["jobs"])
    if sorted(j["job_id"] for j in jobs) != sorted(res_body["job_ids"]):
        raise BatchSupervisorError("batch jobs differ from signed reservation")

    claim_tenants = {str(j["tenant_id"]) for j in jobs}
    if len(set(gen_tenant_ids) | claim_tenants) > generation_cap:
        raise PoolModeMismatchError("claim exceeds generation distinct-tenant cap")

    def _download_with_retry(path: str) -> bytes:
        last_err: Exception | None = None
        for attempt in range(3):
            try:
                br = scheduler_call("GET", path, timeout=180.0)
                if br.status_code == 200:
                    return br.content
                retryable = br.status_code == 429 or 500 <= br.status_code < 600
                last_err = BatchSupervisorError(f"bundle download failed status={br.status_code}")
                if not retryable or attempt == 2:
                    raise last_err
            except BatchSupervisorError:
                raise
            except Exception as exc:
                last_err = exc
                if attempt == 2:
                    raise BatchSupervisorError(f"bundle download failed ({type(exc).__name__})") from None
            retry_sleep(float(1 << attempt))
        raise BatchSupervisorError(f"bundle download failed ({type(last_err).__name__})")

    jobs_root.mkdir(parents=True, mode=0o700, exist_ok=True)
    download_errors: dict[str, str] = {}
    job_enc_manifests: dict[str, dict[str, Any]] = {}
    for j in jobs:
        jid = _validate_safe_id(j["job_id"], "job_id")
        enc_dir = jobs_root / jid / "enc"
        enc_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        uploaded_meta = j.get("uploaded_bundles") or {}
        bundle_files: dict[str, str] = {}
        prior_file: str | None = None
        try:
            for bid in sorted(j["bundle_ids"]):
                _validate_safe_id(bid, "bundle_id")
                raw_b = _download_with_retry(f"/v1/teegen/jobs/{jid}/worker/bundles/{bid}")
                meta_entry = uploaded_meta.get(bid)
                if isinstance(meta_entry, Mapping) and "sha256" in meta_entry:
                    if hashlib.sha256(raw_b).hexdigest() != str(meta_entry["sha256"]).lower():
                        raise BatchSupervisorError(f"bundle sha256 mismatch job={jid}")
                dst = enc_dir / f"{bid}.enc"
                write_private_bytes(dst, raw_b)
                bundle_files[bid] = str(dst)
            if int(j.get("seq") or 1) > 1:
                raw_prior: bytes | None = None
                if isinstance(j.get("prior_state_enc_b64"), str) and j["prior_state_enc_b64"]:
                    raw_prior = base64.b64decode(
                        j["prior_state_enc_b64"].encode("ascii"), validate=True
                    )
                elif isinstance(j.get("prior_state_bundle_id"), str) and j["prior_state_bundle_id"]:
                    p_bid = _validate_safe_id(j["prior_state_bundle_id"], "prior_state_bundle_id")
                    raw_prior = _download_with_retry(
                        f"/v1/teegen/jobs/{jid}/worker/bundles/{p_bid}"
                    )
                if raw_prior is not None:
                    p_dst = enc_dir / "prior-state.enc"
                    write_private_bytes(p_dst, raw_prior)
                    prior_file = str(p_dst)
            job_enc_manifests[jid] = {
                "bundles": bundle_files,
                "prior_state": prior_file,
            }
        except Exception as exc:
            download_errors[jid] = _classify_phase1_failure(exc)
            try:
                secure_scrub_tree(enc_dir)
            except Exception:
                pass

    if len(download_errors) == len(jobs):
        raise BatchSupervisorError("all pool claim bundle downloads failed")

    return {
        "batch_id": batch_id,
        "attempt_id": attempt_id,
        "pinned_broker_pub_b64": pinned_broker_pub_b64,
        "broker_boot_id": broker_boot_id,
        "broker_nonce_b64": str(res_body["broker_nonce_b64"]),
        "batch_commitment": str(res_body["batch_commitment"]),
        "vm_mode": VM_MODE_SHARED_POOL,
        "rm_hash_hex": cached_runtime.rm_hash_hex,
        "weights_hash": cached_runtime.weights_hash,
        "image_digest": cached_runtime.image_digest,
        "jobs": jobs,
        "job_enc_manifests": job_enc_manifests,
        "download_errors": download_errors,
        "rolling_pool": rolling_pool,
        "generation_cap": int(generation_cap),
        "jobs_root": str(jobs_root),
    }


def _verify_pool_release_and_addenda(
    *,
    release_doc: Mapping[str, Any],
    batch_id: str,
    attempt_id: str,
    batch_commitment: str,
    broker_boot_id: str,
    worker_jwt_sha: str,
    worker_ed_pub_b64: str,
    pinned_broker_pub: bytes,
    jobs: Sequence[Mapping[str, Any]],
    worker_pool_state: Mapping[str, Any],
    rolling_pool: bool = False,
    generation_cap: int,
) -> tuple[list[dict[str, Any]], set[str]]:
    """Verify Batch Header v2 + Merkle Root + Receipt v2 + Pool Addendum v1 + generation cap BEFORE decrypt!"""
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
        raise BatchSupervisorError("pool batch release header verification failed")

    envelopes = list(release_doc["job_envelopes"])
    recomputed_commit = compute_batch_commitment(
        batch_id=batch_id,
        attempt_id=attempt_id,
        job_specs=envelopes,
    )
    if recomputed_commit != batch_commitment:
        raise BatchSupervisorError("released job envelopes mismatch batch_commitment")

    env_tenants = {str(e["tenant_id"]) for e in envelopes}
    n_tenants = len(env_tenants)
    if (
        int(batch_header.get("n_jobs", -1)) != len(envelopes)
        or int(batch_header.get("n_tenants", -1)) != n_tenants
        or int(batch_header.get("n_jobs", -1)) != len(jobs)
    ):
        raise BatchSupervisorError("pool batch release header tenancy mismatch")
    if str(batch_header.get("isolation_profile")) != ISOLATION_PROFILE_SHARED_TEE:
        raise PoolModeMismatchError("shared_pool release must carry shared_tee isolation_profile")

    leaf_hashes = []
    for env in sorted(envelopes, key=lambda e: str(e["job_id"])):
        sealed_raw = base64.b64decode(
            env["sealed_key_release_b64"].encode("ascii"), validate=True
        )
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

    receipts_map = release_doc.get("release_receipts") or release_doc.get("receipts")
    addenda_map = release_doc.get("pool_addenda")
    if not isinstance(receipts_map, Mapping) or not isinstance(addenda_map, Mapping):
        raise PoolModeMismatchError("shared_pool release missing receipts or pool_addenda")

    prior_gen_tenants = {str(t) for t in (worker_pool_state.get("gen_tenant_ids") or [])}
    new_gen_tenants = prior_gen_tenants | env_tenants
    expected_gen = int(worker_pool_state["generation"])
    expected_rseq = int(worker_pool_state["release_seq"])
    expected_epoch = str(worker_pool_state.get("pinned_broker_epoch") or "")
    effective_cap = int(generation_cap)

    for env in envelopes:
        jid = _validate_safe_id(env["job_id"], "job_id")
        r_wrap = receipts_map.get(jid)
        a_wrap = addenda_map.get(jid)
        if not isinstance(r_wrap, Mapping) or not isinstance(a_wrap, Mapping):
            raise PoolModeMismatchError(f"missing receipt or pool_addendum for job={jid}")
        receipt_body = r_wrap.get("receipt")
        receipt_sig = r_wrap.get("signature_b64")
        if not isinstance(receipt_body, Mapping) or not isinstance(receipt_sig, str):
            raise PoolModeMismatchError(f"malformed receipt for job={jid}")
        verify_broker_message(
            SIG_DOMAIN_BATCH_RELEASE_V2,
            receipt_body,
            receipt_sig,
            pinned_broker_pub,
        )
        if (
            str(receipt_body.get("job_id")) != jid
            or str(receipt_body.get("batch_id")) != batch_id
            or str(receipt_body.get("attempt_id")) != attempt_id
            or str(receipt_body.get("isolation_profile")) != ISOLATION_PROFILE_SHARED_TEE
        ):
            raise PoolModeMismatchError(f"receipt metadata mismatch for job={jid}")
        expected_rec_sha = hashlib.sha256(canonical_json(dict(receipt_body))).hexdigest()

        addendum = a_wrap.get("addendum")
        addendum_sig = a_wrap.get("sig_b64") or a_wrap.get("signature_b64")
        if not isinstance(addendum, Mapping) or not isinstance(addendum_sig, str):
            raise PoolModeMismatchError(f"malformed pool_addendum for job={jid}")
        verify_broker_message(
            SIG_DOMAIN_BROKER_POOL_ADDENDUM,
            addendum,
            addendum_sig,
            pinned_broker_pub,
        )
        if (
            addendum.get("schema") != POOL_ADDENDUM_SCHEMA_V1
            or addendum.get("receipt_sha256") != expected_rec_sha
            or addendum.get("vm_mode") != VM_MODE_SHARED_POOL
            or addendum.get("generation") != expected_gen
            or addendum.get("release_seq") != expected_rseq
            or (expected_epoch and addendum.get("broker_epoch") != expected_epoch)
        ):
            raise PoolModeMismatchError(f"pool_addendum invariant mismatch for job={jid}")
        add_cap = addendum.get("generation_cap")
        add_gen_cnt = addendum.get("gen_tenant_count")
        if type(add_cap) is not int or add_cap < 1 or type(add_gen_cnt) is not int or add_gen_cnt < 1:
            raise PoolModeMismatchError(f"pool_addendum counts invalid for job={jid}")
        if rolling_pool:
            active = worker_pool_state.get("active_job_ids", ())
            concurrent = addendum.get("concurrent_tenants")
            if (
                add_cap != ROLLING_MEMBERS
                or len(active) + len(jobs) > ROLLING_SLOTS
                or type(concurrent) is not int
                or not len(env_tenants) <= concurrent <= len(active) + len(jobs)
            ):
                raise PoolModeMismatchError("pool_addendum rolling limits mismatch")
        effective_cap = min(effective_cap, add_cap)
        if add_gen_cnt != len(new_gen_tenants) or add_gen_cnt > effective_cap:
            raise PoolModeMismatchError("pool_addendum exceeds generation distinct-tenant cap")

    if len(new_gen_tenants) > effective_cap:
        raise PoolModeMismatchError("released tenants exceed generation distinct-tenant cap")

    return envelopes, env_tenants


def _request_pool_oidc_token(
    nonces: list[str],
    *,
    timeout_s: float = DEFAULT_POOL_OIDC_TIMEOUT_SECONDS,
    socket_path: str = LAUNCHER_SOCKET,
) -> str:
    try:
        tok = request_launcher_oidc_token(
            audience=THREADLINE_COMPAT_DOMAIN.batch_worker_audience,
            nonces=nonces,
            socket_path=socket_path,
            timeout=max(0.1, float(timeout_s)),
        )
        return tok.decode("utf-8")
    except Exception as exc:
        raise BatchSupervisorError("failed to acquire pool CS OIDC token") from exc


def run_pool_phase1_release(
    *,
    prework: Mapping[str, Any],
    scheduler_url: str,
    worker_pool_state: Mapping[str, Any],
    go_in_fd: int | None = None,
    ready_out_fd: int | None = None,
    ipc_out_fd: int | None = None,
    metadata_transport: httpx.BaseTransport | None = None,
    scheduler_transport: httpx.BaseTransport | None = None,
    attest_fn: Callable[[list[str]], str] | None = None,
    fail_closed_hardening: bool = True,
    proc_root: Path = Path("/proc"),
    launcher_socket: str = LAUNCHER_SOCKET,
    oidc_timeout_s: float = DEFAULT_POOL_OIDC_TIMEOUT_SECONDS,
    connect_timeout_s: float = DEFAULT_POOL_RELEASE_CONNECT_TIMEOUT_SECONDS,
    read_timeout_s: float = DEFAULT_POOL_RELEASE_READ_TIMEOUT_SECONDS,
    seed_out_buf: bytearray | None = None,
) -> tuple[int, dict[str, Any]]:
    """Pre-armed Phase 1 key-release & decrypt for one pool claim.

    1. Hardens process (`PR_SET_DUMPABLE=0`, `no_new_privs=True`), signals ready (`b"R"`), and blocks on GO pipe.
    2. After GO: asserts `TracerPid == 0` (exit 86 -> poison-drain), generates fresh X25519+Ed25519 keys,
       signs `worker_pool_state`, mints CS OIDC JWT (5s timeout), POSTs `/worker/release` (3s connect /
       7s read, ZERO in-window retry), checks `409 stale_epoch` (exit 87), verifies Receipt v2 +
       `pool_addenda` + generation cap BEFORE decrypting, unwraps DEKs, decrypts to `jobs/<jid>/in/`,
       zeroizes DEKs, writes binary seed IPC frame (NO `seed_b64`), wipes all secrets, and returns.
    """
    harden_process(fail_closed=fail_closed_hardening, no_new_privs=True)
    strip_proxy_env_in_place()
    install_logging_policy(("gen_perimeter",))
    os.umask(0o077)

    # Pre-arm handshake BEFORE entering stop-the-world window.
    if ready_out_fd is not None:
        try:
            os.write(ready_out_fd, b"R")
        finally:
            try:
                os.close(ready_out_fd)
            except OSError:
                pass

    if go_in_fd is not None:
        try:
            go_byte = os.read(go_in_fd, 1)
        finally:
            try:
                os.close(go_in_fd)
            except OSError:
                pass
        if go_byte != b"G":
            if ipc_out_fd is not None:
                try:
                    os.close(ipc_out_fd)
                except OSError:
                    pass
            return 1, {"release_state": "unreleased", "aborted_before_go": True}

    # Inside stop-the-world window: check TracerPid == 0 BEFORE generating any keys!
    tracer_pid = _read_self_tracer_pid(proc_root=proc_root)
    if tracer_pid != 0:
        log.error("phase1_tracer_detected tracer_pid=%d", tracer_pid)
        if ipc_out_fd is not None:
            try:
                os.close(ipc_out_fd)
            except OSError:
                pass
        return PHASE1_TRACER_DETECTED_EXIT_CODE, {"release_state": "unreleased", "tracer_detected": True}

    batch_id = _validate_safe_id(prework["batch_id"], "batch_id")
    attempt_id = _validate_safe_id(prework["attempt_id"], "attempt_id")
    base_url = _validate_scheduler_url(scheduler_url)
    jobs_root = Path(prework["jobs_root"])
    jobs = list(prework["jobs"])
    job_specs_by_id = {_validate_safe_id(j["job_id"], "job_id"): j for j in jobs}
    job_enc_manifests = dict(prework["job_enc_manifests"])
    download_errors = dict(prework.get("download_errors") or {})
    pinned_broker_pub_b64 = str(prework["pinned_broker_pub_b64"])
    pinned_broker_pub = base64.b64decode(pinned_broker_pub_b64.encode("ascii"), validate=True)
    broker_boot_id = _validate_safe_id(prework["broker_boot_id"], "broker_boot_id")
    broker_nonce_32b = base64.b64decode(str(prework["broker_nonce_b64"]).encode("ascii"), validate=True)
    batch_commitment = str(prework["batch_commitment"])
    rm_hash_hex = str(prework["rm_hash_hex"])
    weights_hash = str(prework["weights_hash"])
    image_digest = str(prework["image_digest"])
    generation_cap = int(prework.get("generation_cap") or DEFAULT_POOL_GENERATION_CAP)

    worker_ed_seed_buf = _allocate_locked_seed_buf(_ED25519_SEED_LEN)
    worker_x_priv: Any = None
    worker_ed_priv: Any = None
    key_buf = bytearray()
    prior_key_buf = bytearray()
    ipc_closed = False
    release_sent = False

    try:
        worker_x_priv, worker_x_pub = generate_x25519_keypair()
        worker_ed_priv, worker_ed_pub = generate_ed25519_keypair()
        worker_ed_seed_buf[:] = ed25519_private_seed(worker_ed_priv)
        worker_x_pub_b64 = base64.b64encode(worker_x_pub).decode("ascii")
        worker_ed_pub_b64 = base64.b64encode(worker_ed_pub).decode("ascii")

        pool_state_doc = {
            "boot_nonce": str(worker_pool_state["boot_nonce"]),
            "worker_mode": VM_MODE_SHARED_POOL,
            "release_seq": int(worker_pool_state["release_seq"]),
            "generation": int(worker_pool_state["generation"]),
            "gen_tenant_ids": sorted(str(t) for t in worker_pool_state.get("gen_tenant_ids") or []),
            "active_job_ids": sorted(str(j) for j in worker_pool_state.get("active_job_ids") or []),
            "pinned_broker_epoch": str(worker_pool_state.get("pinned_broker_epoch") or ""),
        }
        pool_state_sig_b64 = sign_broker_message(
            SIG_DOMAIN_WORKER_POOL_STATE,
            pool_state_doc,
            worker_ed_priv,
        )

        nonces = compute_batch_worker_eat_nonces(
            broker_nonce_32b=broker_nonce_32b,
            broker_boot_id=broker_boot_id,
            worker_x25519_pub_32b=worker_x_pub,
            worker_ed25519_pub_32b=worker_ed_pub,
            batch_id=batch_id,
            attempt_id=attempt_id,
            batch_commitment_hex=batch_commitment,
            runtime_manifest_hash_hex=rm_hash_hex,
        )
        oidc_jwt = (
            attest_fn(nonces)
            if attest_fn is not None
            else _request_pool_oidc_token(
                nonces,
                timeout_s=oidc_timeout_s,
                socket_path=launcher_socket,
            )
        )
        worker_jwt_bytes = oidc_jwt.encode("utf-8")
        worker_jwt_sha = hashlib.sha256(worker_jwt_bytes).hexdigest()

        release_payload = {
            "attempt_id": attempt_id,
            "oidc_jwt": oidc_jwt,
            "worker_x25519_pub_b64": worker_x_pub_b64,
            "worker_ed25519_pub_b64": worker_ed_pub_b64,
            "runtime_manifest_hash_hex": rm_hash_hex,
            "image_digest": image_digest,
            "weights_hash": weights_hash,
            "worker_pool_state": pool_state_doc,
            "worker_pool_state_sig_b64": pool_state_sig_b64,
        }

        # Strict in-window HTTP timeout: 3s connect / 7s read, ZERO in-window retry!
        sched_token = fetch_scheduler_identity_token(
            base_url,
            metadata_transport=metadata_transport,
        )
        rel_timeout = httpx.Timeout(
            connect=max(0.1, float(connect_timeout_s)),
            read=max(0.1, float(read_timeout_s)),
            write=max(0.1, float(connect_timeout_s)),
            pool=max(0.1, float(connect_timeout_s)),
        )
        release_sent = True
        try:
            with _make_scheduler_client(
                base_url,
                sched_token,
                scheduler_transport=scheduler_transport,
                timeout=rel_timeout,
            ) as sched:
                rel_resp = sched.post(
                    f"/v1/teegen/batches/{batch_id}/worker/release",
                    json=release_payload,
                )
        except (httpx.ConnectError, httpx.ConnectTimeout):
            return 1, {"release_state": "unreleased", "retryable": True}      # no connection, so the request was never sent
        except httpx.HTTPError:
            return PHASE1_UNKNOWN_STATE_EXIT_CODE, {"release_state": "unknown", "retryable": True}

        if rel_resp.status_code == 409:
            try:
                detail = str((rel_resp.json() or {}).get("detail") or "").lower()
            except Exception:
                detail = ""
            if "stale_epoch" in detail or "broker_epoch" in detail:
                return PHASE1_STALE_EPOCH_EXIT_CODE, {"release_state": "unreleased", "stale_epoch": True}
            if "release_seq_not_monotonic" in detail:
                return PHASE1_RELEASE_SEQ_EXIT_CODE, {"release_state": "unreleased", "release_seq_refused": True}
            if "batch not eligible for release" in detail:
                # The scheduler's own words, not the broker's. It also says this when the batch ended while the broker was releasing it.
                return PHASE1_UNKNOWN_STATE_EXIT_CODE, {"release_state": "unknown", "status_code": 409, "detail": detail}
            return 1, {"release_state": "unreleased", "status_code": 409, "detail": detail}
        if rel_resp.status_code != 200:
            retryable = rel_resp.status_code == 429 or 500 <= rel_resp.status_code < 600
            return (PHASE1_UNKNOWN_STATE_EXIT_CODE if retryable else 1), {
                "release_state": "unknown" if retryable else "unreleased",
                "status_code": rel_resp.status_code,
                "retryable": retryable,
            }

        release_doc = rel_resp.json()
        try:
            envelopes, released_tenants = _verify_pool_release_and_addenda(
                release_doc=release_doc,
                batch_id=batch_id,
                attempt_id=attempt_id,
                batch_commitment=batch_commitment,
                broker_boot_id=broker_boot_id,
                worker_jwt_sha=worker_jwt_sha,
                worker_ed_pub_b64=worker_ed_pub_b64,
                pinned_broker_pub=pinned_broker_pub,
                jobs=jobs,
                worker_pool_state=pool_state_doc,
                rolling_pool=prework.get("rolling_pool") is True,
                generation_cap=generation_cap,
            )
        except PoolModeMismatchError:
            return PHASE1_MODE_MISMATCH_EXIT_CODE, {"release_state": "released", "mode_mismatch": True}

        # Decrypt per-job from enc/ -> in/, verify input manifest hashes, immediately zeroize DEKs.
        sealer_contexts: dict[str, dict[str, Any]] = {}
        phase1_failures: dict[str, str] = {}
        job_records: list[dict[str, Any]] = []
        for env in envelopes:
            jid = _validate_safe_id(env["job_id"], "job_id")
            spec = job_specs_by_id[jid]
            job_dir = jobs_root / jid
            in_dir = job_dir / "in"
            try:
                if jid in download_errors:
                    raise BatchSupervisorError(f"download failed {download_errors[jid]}")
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
                sealed = base64.b64decode(
                    env["sealed_key_release_b64"].encode("ascii"), validate=True
                )
                kr = open_broker_job_release(
                    sealed=sealed,
                    worker_x25519_priv=worker_x_priv,
                    worker_oidc_jwt_utf8=worker_jwt_bytes,
                    broker_ed25519_pub_32b=pinned_broker_pub,
                    aad=aad_expected,
                    expected_seq=int(spec["seq"]),
                    expected_prev_manifest_hash=spec["prev_manifest_hash"],
                )
                in_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
                enc_info = job_enc_manifests[jid]
                compact_manifest: dict[str, str] = {}
                for bid in sorted(spec["bundle_ids"]):
                    enc_path = Path(enc_info["bundles"][bid])
                    raw_ct = enc_path.read_bytes()
                    compact_manifest[bid] = hashlib.sha256(raw_ct).hexdigest()
                    key_buf = bytearray(kr.bundle_keys[bid])
                    try:
                        pt = open_input_bundle(raw_ct, key_32b=bytes(key_buf), aad=b"")
                    finally:
                        zeroize_bytearray(key_buf)
                    write_private_bytes(in_dir / f"{bid}.bin", pt)

                if (
                    hashlib.sha256(canonical_json(compact_manifest)).hexdigest()
                    != spec["input_manifest_sha256"]
                ):
                    raise BatchSupervisorError(f"input manifest hash mismatch job={jid}")

                prior_enc_str = enc_info.get("prior_state")
                if prior_enc_str:
                    if kr.prior_state_key is None:
                        raise BatchSupervisorError(f"prior_state_key missing job={jid}")
                    raw_prior_ct = Path(prior_enc_str).read_bytes()
                    prior_key_buf = bytearray(kr.prior_state_key)
                    try:
                        prior_pt = open_input_bundle(raw_prior_ct, key_32b=bytes(prior_key_buf), aad=b"")
                    finally:
                        zeroize_bytearray(prior_key_buf)
                    write_private_bytes(in_dir / "prior-graph-state.json", prior_pt)

                # enc/ stays: if this process is cut off before its result is out, the next attempt needs it. The parent removes it when the
                # build starts (`_start_released_slot`) or with the whole folder.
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
                sealer_contexts[jid] = sealer_ctx
                job_item = {
                    "job_id": jid,
                    "tenant_id": spec["tenant_id"],
                    "seq": int(spec["seq"]),
                    "prev_manifest_hash": spec["prev_manifest_hash"],
                }
                write_private_bytes(job_dir / "job_state.json", canonical_json(job_item))
                job_records.append(job_item)
            except Exception as exc:
                fcode = download_errors.get(jid) or _classify_phase1_failure(exc)
                phase1_failures[jid] = fcode
                try:
                    secure_scrub_tree(job_dir)
                except Exception:
                    pass

        addendum_broker_epoch = ""
        addenda_map = release_doc.get("pool_addenda")
        if isinstance(addenda_map, Mapping):
            for _aw in addenda_map.values():
                if isinstance(_aw, Mapping) and isinstance(_aw.get("addendum"), Mapping):
                    ep = _aw["addendum"].get("broker_epoch")
                    if isinstance(ep, str) and ep:
                        addendum_broker_epoch = ep
                        break

        meta_doc: dict[str, Any] = {
            "schema": "tl.pool-phase1-meta/v1",
            "batch_id": batch_id,
            "attempt_id": attempt_id,
            "release_state": "released",
            "jobs": job_records,
            "sealer_contexts": sealer_contexts,
            "phase1_failures": phase1_failures,
            "released_tenants": sorted(released_tenants),
            **({"broker_epoch": addendum_broker_epoch} if addendum_broker_epoch else {}),
        }
        if ipc_out_fd is not None:
            ipc_closed = True
            _write_binary_seed_ipc_frame(ipc_out_fd, worker_ed_seed_buf, meta_doc)
        if seed_out_buf is not None:
            seed_out_buf[:] = worker_ed_seed_buf
        return 0, meta_doc
    except Exception as exc:
        if not release_sent:
            raise
        # The broker may have released by now: exiting like an ordinary error would tell the parent that it had not.
        log.error("pool_phase1_error_after_release batch_id=%s exc=%s", batch_id, type(exc).__name__)
        return PHASE1_UNKNOWN_STATE_EXIT_CODE, {"release_state": "unknown"}
    finally:
        if ipc_out_fd is not None and not ipc_closed:
            try:
                os.close(ipc_out_fd)
            except OSError:
                pass
        _zeroize_and_munlock(worker_ed_seed_buf)
        zeroize_bytearray(key_buf)
        zeroize_bytearray(prior_key_buf)
        worker_x_priv = None
        worker_ed_priv = None
        del worker_x_priv, worker_ed_priv
        gc.collect()


# ---- Pool worker runtime engine --------------------------------------------


class _ActivePoolSlot:
    __slots__ = (
        "job_id",
        "batch_id",
        "attempt_id",
        "tenant_id",
        "item",
        "sealer_context",
        "seed_buf",
        "proxy",
        "extract_pid",
        "seal_pid",
        "first_pause_mono",
        "paused_s",
        "future",
    )

    def __init__(
        self,
        *,
        job_id: str,
        batch_id: str,
        attempt_id: str,
        tenant_id: str,
        item: dict[str, Any],
        sealer_context: dict[str, Any],
        seed_buf: bytearray,
        proxy: _JobScopedVLLMProxy,
    ) -> None:
        self.job_id = job_id
        self.batch_id = batch_id
        self.attempt_id = attempt_id
        self.tenant_id = tenant_id
        self.item = item
        self.sealer_context = sealer_context
        self.seed_buf = seed_buf
        self.proxy = proxy
        self.extract_pid: int | None = None
        self.seal_pid: int | None = None
        self.first_pause_mono: float | None = None
        self.paused_s = 0.0
        self.future: Future[Any] | None = None


class _PoolBatchTracker:
    __slots__ = ("batch_id", "attempt_id", "pending_jobs", "job_failures", "release_state", "completed_notified")

    def __init__(
        self,
        *,
        batch_id: str,
        attempt_id: str,
        pending_jobs: set[str],
        job_failures: Mapping[str, str],
        release_state: str = "released",
    ) -> None:
        self.batch_id = batch_id
        self.attempt_id = attempt_id
        self.pending_jobs = set(pending_jobs)
        self.job_failures = dict(job_failures)
        self.release_state = release_state
        self.completed_notified = False


class PoolWorker:
    """Reusable Confidential H100 warm-pool worker."""

    def __init__(
        self,
        *,
        worker_id: str,
        scheduler_url: str,
        pool_root_dir: Path = DEFAULT_POOL_ROOT_DIR,
        supervisor_uds: str = SUPERVISOR_VLLM_UDS,
        runtime_manifest_path: Path | None = None,
        weights_dir: Path | None = None,
        artifacts_dir: Path | None = None,
        closed_code_archive: Path | None = None,
        artifacts_gcs_prefix: str | None = None,
        gcs_transport: httpx.BaseTransport | None = None,
        rolling_pool: bool = False,
        capacity_slots: int = DEFAULT_POOL_CAPACITY_SLOTS,
        max_run_seconds: int | None = None,
        metadata_transport: httpx.BaseTransport | None = None,
        scheduler_transport: httpx.BaseTransport | None = None,
        vllm_http_transport: httpx.BaseTransport | None = None,
        broker_ed25519_pub_b64: str | None = None,
        broker_roots_path: Path | None = None,
        min_broker_release_version: int | None = None,
        broker_jwks_fetcher: Callable[[], dict[str, Any]] | None = None,
        attest_fn: Callable[[list[str]], str] | None = None,
        run_extraction_fn: Callable[..., Any] | None = None,
        vllm_starter: Callable[..., tuple[Any, Any, dict[str, Any]]] | None = None,
        vllm_terminator: Callable[[Any], None] | None = None,
        engine_state_fn: Callable[[], dict[str, Any]] | None = None,
        verify_stopped_fn: Callable[[set[int], set[int]], bool] | None = None,
        orphan_sweep_fn: Callable[[set[int]], list[int]] | None = None,
        phase1_runner: Callable[..., tuple[int, bytearray, dict[str, Any]]] | None = None,
        seal_runner: Callable[..., dict[str, Any]] | None = None,
        proc_root: Path = Path("/proc"),
        launcher_socket: str = LAUNCHER_SOCKET,
        fail_closed_hardening: bool = True,
        vllm_startup_timeout_s: float = DEFAULT_VLLM_STARTUP_TIMEOUT_SECONDS,
        vllm_log_max_bytes: int = DEFAULT_POOL_VLLM_LOG_MAX_BYTES,
        quiesce_timeout_s: float = DEFAULT_POOL_QUIESCE_TIMEOUT_SECONDS,
        quiesce_backoff_s: Sequence[float] = DEFAULT_POOL_QUIESCE_BACKOFF_SECONDS,
        min_swap_interval_s: float = DEFAULT_POOL_MIN_SWAP_INTERVAL_SECONDS,
        watchdog_timeout_s: float = DEFAULT_POOL_STOP_WATCHDOG_SECONDS,
        retry_backoff_s: Sequence[float] = DEFAULT_POOL_RETRY_BACKOFF_SECONDS,
        release_max_attempts: int = DEFAULT_POOL_RELEASE_MAX_ATTEMPTS,
        oidc_timeout_s: float = DEFAULT_POOL_OIDC_TIMEOUT_SECONDS,
        release_connect_timeout_s: float = DEFAULT_POOL_RELEASE_CONNECT_TIMEOUT_SECONDS,
        release_read_timeout_s: float = DEFAULT_POOL_RELEASE_READ_TIMEOUT_SECONDS,
        seal_margin_s: float = DEFAULT_POOL_SEAL_MARGIN_SECONDS,
        seal_status_timeout_s: float = DEFAULT_POOL_SEAL_STATUS_TIMEOUT_SECONDS,
        join_budget_s: float = DEFAULT_POOL_JOIN_BUDGET_SECONDS,
        heartbeat_interval_s: float = DEFAULT_HEARTBEAT_INTERVAL_SECONDS,
        health_probe_interval_s: float = DEFAULT_POOL_HEALTH_PROBE_INTERVAL_SECONDS,
        health_probe_timeout_s: float = DEFAULT_POOL_HEALTH_PROBE_TIMEOUT_SECONDS,
        health_failure_span_s: float = DEFAULT_POOL_HEALTH_FAILURE_SPAN_SECONDS,
        monotonic_fn: Callable[[], float] = time.monotonic,
        claim_poll_interval_s: float = DEFAULT_POOL_CLAIM_POLL_SECONDS,
        engine_idle_timeout_s: float = DEFAULT_POOL_ENGINE_IDLE_TIMEOUT_SECONDS,
        engine_idle_sample_delay_s: float = DEFAULT_POOL_ENGINE_IDLE_SAMPLE_DELAY_SECONDS,
        clock: Callable[[], float] = time.time,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.worker_mode = VM_MODE_SHARED_POOL  # immutable for VM lifetime
        self.worker_id = _validate_safe_id(worker_id, "worker_id")
        self.scheduler_url = _validate_scheduler_url(scheduler_url)
        self.boot_nonce = secrets.token_hex(32)  # 256-bit random per boot

        boot_priv, boot_pub = generate_ed25519_keypair()
        self._boot_ed_priv: Any = boot_priv
        self._boot_ed_seed_buf = _allocate_locked_seed_buf(_ED25519_SEED_LEN)
        self._boot_ed_seed_buf[:] = ed25519_private_seed(boot_priv)
        self.worker_boot_pub_b64 = base64.b64encode(boot_pub).decode("ascii")

        self.pool_root = Path(pool_root_dir)
        self.runtime_dir = self.pool_root / "runtime"
        self.artifacts_dir = (
            Path(artifacts_dir)
            if artifacts_dir is not None
            else (
                Path(os.environ.get(ARTIFACTS_DIR_ENV, str(DEFAULT_ARTIFACTS_DIR)))
                if self.pool_root == DEFAULT_POOL_ROOT_DIR
                else self.pool_root.parent / f".{self.pool_root.name}-artifacts"
            )
        )
        self.jobs_root = self.pool_root / "jobs"
        self.vllm_log_path = self.runtime_dir / "vllm_supervisor.log"
        self.supervisor_uds = supervisor_uds
        self.runtime_manifest_path = runtime_manifest_path
        self.weights_dir = weights_dir
        self.closed_code_archive = closed_code_archive
        self._artifacts_gcs_prefix = artifacts_gcs_prefix
        self._gcs_transport = gcs_transport
        if type(rolling_pool) is not bool or (
            rolling_pool and (type(capacity_slots) is not int or capacity_slots != ROLLING_SLOTS)
        ):
            raise ValueError("rolling pool requires exactly four slots")
        self.rolling_pool = rolling_pool
        self.capacity_slots = max(1, int(capacity_slots))
        self.max_run_seconds = max_run_seconds

        self._metadata_transport = metadata_transport
        self._scheduler_transport = scheduler_transport
        self._vllm_http_transport = vllm_http_transport
        self._scheduler_call = _make_scheduler_call(
            self.scheduler_url,
            metadata_transport=metadata_transport,
            scheduler_transport=scheduler_transport,
        )
        self._broker_ed25519_pub_b64 = broker_ed25519_pub_b64
        self._broker_roots_path = broker_roots_path
        self._min_broker_release_version = min_broker_release_version
        self._broker_jwks_fetcher = broker_jwks_fetcher
        self._attest_fn = attest_fn
        self._run_extraction_fn = run_extraction_fn
        self._vllm_starter = vllm_starter
        self._vllm_terminator = vllm_terminator
        self._engine_state_fn = engine_state_fn
        self._verify_stopped_fn = verify_stopped_fn
        self._orphan_sweep_fn = orphan_sweep_fn
        self._phase1_runner = phase1_runner
        self._seal_runner = seal_runner
        self._proc_root = Path(proc_root)
        self._launcher_socket = str(launcher_socket)
        self._fail_closed_hardening = fail_closed_hardening

        self._vllm_startup_timeout_s = float(vllm_startup_timeout_s)
        self._vllm_log_max_bytes = int(vllm_log_max_bytes)
        self._quiesce_timeout_s = float(quiesce_timeout_s)
        self._quiesce_backoff_s = tuple(float(x) for x in quiesce_backoff_s) or (30.0,)
        self._min_swap_interval_s = float(min_swap_interval_s)
        self._watchdog_timeout_s = float(watchdog_timeout_s)
        self._retry_backoff_s = tuple(float(x) for x in retry_backoff_s) or (10.0,)
        self._release_max_attempts = max(1, int(release_max_attempts))
        self._oidc_timeout_s = float(oidc_timeout_s)
        self._release_connect_timeout_s = float(release_connect_timeout_s)
        self._release_read_timeout_s = float(release_read_timeout_s)
        self._seal_margin_s = float(seal_margin_s)
        self._seal_status_timeout_s = float(seal_status_timeout_s)
        self._join_budget_s = float(join_budget_s)
        self._heartbeat_interval_s = float(heartbeat_interval_s)
        self._health_probe_interval_s = float(health_probe_interval_s)
        self._health_probe_timeout_s = float(health_probe_timeout_s)
        self._health_failure_span_s = float(health_failure_span_s)
        self._monotonic = monotonic_fn
        self._claim_poll_interval_s = float(claim_poll_interval_s)
        self._engine_idle_timeout_s = float(engine_idle_timeout_s)
        self._engine_idle_sample_delay_s = float(engine_idle_sample_delay_s)
        self._clock = clock
        self._sleep = sleep_fn

        # The fair queue exists from start-up, even when one job is active.
        self.fair_queue = GlobalFairQueue(
            max_global_in_flight=DEFAULT_POOL_MAX_GLOBAL_IN_FLIGHT,
            min_floor=DEFAULT_POOL_MIN_FLOOR,
        )
        self._state_lock = threading.Lock()
        self._slot_done_event = threading.Event()
        self._stop_threads = threading.Event()

        self.generation: int = 0
        self.release_seq: int = 0
        self.gen_tenant_ids: set[str] = set()
        self.generation_cap: int = DEFAULT_POOL_GENERATION_CAP
        self.pinned_broker_epoch: str = ""
        self.vm_deadline_unix: int = int(clock()) + (max_run_seconds or 8 * 3600)
        self.drain_headroom_seconds: int = 2400  # overwritten by the scheduler's register reply (shipped default 21600)
        self.idle_timeout_seconds: int = 600  # overwritten by the scheduler's register reply (shipped default 900)
        self.vllm_healthy: bool = True
        self.poisoned: bool = False
        self.should_drain: bool = False
        self.drain_reason: str | None = None
        self.rollover_requested: bool = False
        self.ack_claim_id: str | None = None
        self._phase: str = "boot"
        self._last_non_idle_swap_mono: float | None = None
        self._last_join_succeeded = False
        self._broken_claims = 0      # claims in a row that ended on an error before phase 1 had its GO

        self._cached_runtime: _CachedRuntimeDigest | None = None
        self._vllm_proc: Any = None
        self._vllm_log_handle: Any = None
        self._vllm_meta: dict[str, Any] = {}
        self._vllm_api_key: str = secrets.token_hex(32)
        # One cache salt per model-server start (the first generation and every warm rollover draw a new one), given to every
        # job's proxy on this generation.
        self._cache_salt: str = _new_cache_salt()
        self._vllm_generation_count: int = 0

        self._active_slots: dict[str, _ActivePoolSlot] = {}
        self._batch_trackers: dict[str, _PoolBatchTracker] = {}
        self._health_gate = threading.Event()
        self._health_gate.set()
        self._health_probe_lock = threading.Lock()
        self._health_probe_ticks_during_stop = 0
        self._health_probe_runs = 0
        self._consecutive_health_failures = 0
        # Monotonic time the current run of failed probes began. Owned by `_health_probe_lock`: written (set, reset) only by a holder of it, and
        # read once into a local by the probe. The probe's own early returns, taken when the lock is not its to take, only clear it.
        self._health_failing_since: float | None = None
        self._health_probe_errors = 0     # unexpected exceptions the probe loop survived (the type is logged, never the message)
        self._executor: ThreadPoolExecutor | None = None
        self._hb_thread: threading.Thread | None = None
        self._health_thread: threading.Thread | None = None

    def _compute_job_hard_timeout(self) -> float:
        """Job limit: the VM's deadline minus the seal margin.

        The scheduler fences admission by ``drain_headroom_seconds`` (a VM takes a new job only if it has more than that
        much life left) and by the admission window, so nothing but the VM deadline needs to bound a running job, and a build
        that was admitted is never cut by a number that only exists to stop admissions. The seal margin keeps sealing and the
        commit inside the VM's life. ``drain_headroom_seconds`` is stored here (the register reply overwrites the in-class
        default) but nothing in the worker reads it for a limit any more.
        """
        with self._state_lock:
            deadline_unix = float(self.vm_deadline_unix)
        return max(1.0, (deadline_unix - float(self._clock())) - self._seal_margin_s)

    def _query_engine_state(self, *, timeout_seconds: float = DEFAULT_POOL_ENGINE_IDLE_METRICS_TIMEOUT_SECONDS) -> dict[str, Any]:
        """One ``/metrics`` read. The engine-idle check keeps the short default (the engine is idle by then); the health probe passes
        its longer one, because a saturated server answers slowly."""
        if self._engine_state_fn is not None:
            return dict(self._engine_state_fn())
        return _scrape_vllm_engine_state(
            None if self._vllm_http_transport is not None else self.supervisor_uds,
            upstream_transport=self._vllm_http_transport,
            api_key=self._vllm_api_key,
            timeout_seconds=timeout_seconds,
        )

    def _trigger_poison_drain(self, reason: str) -> None:
        log.error("pool_worker_poison_drain worker_id=%s reason=%s", self.worker_id, reason)
        with self._state_lock:
            self.poisoned = True
            self.vllm_healthy = False
            self.should_drain = True
            if not self.drain_reason:
                self.drain_reason = reason
        self._slot_done_event.set()

    def _trigger_drain(self, reason: str) -> None:
        with self._state_lock:
            self.should_drain = True
            if not self.drain_reason:
                self.drain_reason = reason
        self._slot_done_event.set()

    def _start_vllm_generation(self) -> None:
        """Start the model server for a new generation (first start and every warm rollover), before any key exists.

        Prefix caching is the recipe's value (on); a new cache salt is drawn for the generation; the start-up cache proof runs
        with it and its result is kept in ``_vllm_meta["prefix_cache_probe"]`` (a miss never fails the start)."""
        assert self._cached_runtime is not None
        _fast_verify_cached_runtime(self._cached_runtime)
        self._vllm_api_key = secrets.token_hex(32)
        self._cache_salt = _new_cache_salt()
        self.runtime_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        if self._vllm_starter is not None:

            proc, log_handle, meta = self._vllm_starter(
                paths=self._cached_runtime.paths,
                supervisor_uds=self.supervisor_uds,
                vllm_log_path=self.vllm_log_path,
                api_key=self._vllm_api_key,
                enable_prefix_caching=bool(QWEN4_SERVING["enable_prefix_caching"]),
                disable_uvicorn_access_log=True,
                max_log_bytes=self._vllm_log_max_bytes,
                cache_salt=self._cache_salt,
            )
            self._vllm_proc = proc
            self._vllm_log_handle = log_handle
            self._vllm_meta = dict(meta)
            if "prefix_cache_probe" not in self._vllm_meta:
                self._vllm_meta["prefix_cache_probe"] = _run_startup_cache_probe(
                    supervisor_uds=self.supervisor_uds,
                    transport=self._vllm_http_transport,
                    api_key=self._vllm_api_key,
                    cache_salt=self._cache_salt,
                    model=_probe_model(
                        adapters=tuple(self._vllm_meta.get("adapters") or ()),
                        served_model_name=self._cached_runtime.paths.served_model_name,
                    ),
                )
            self._vllm_generation_count += 1
            return
        if self._vllm_http_transport is not None:
            with httpx.Client(
                transport=self._vllm_http_transport,
                base_url="http://localhost",
                timeout=30.0,
                trust_env=False,
                follow_redirects=False,
                headers={"Authorization": f"Bearer {self._vllm_api_key}"},
            ) as probe:
                resp = probe.get("/v1/models")
                if resp.status_code != 200:
                    raise BatchSupervisorError(f"pool vllm mock probe failed status={resp.status_code}")
            mf = _resolve_model_family(self._cached_runtime.paths)
            is_q4 = mf == "qwen4_multilora"
            adapters = tuple(_adapter_dirs(self._cached_runtime.paths.weights_dir)) if is_q4 else ()
            self._vllm_meta = {"model_family": mf, "is_qwen4": is_q4, "adapters": adapters, "unified_0lora": is_q4 and not adapters}
            self._vllm_meta["prefix_cache_probe"] = _run_startup_cache_probe(
                supervisor_uds=None,
                transport=self._vllm_http_transport,
                api_key=self._vllm_api_key,
                cache_salt=self._cache_salt,
                model=_probe_model(adapters=adapters, served_model_name=self._cached_runtime.paths.served_model_name),
            )
            self._vllm_generation_count += 1
            return
        proc, log_handle, meta = _start_and_smoke_vllm(
            paths=self._cached_runtime.paths,
            supervisor_uds=self.supervisor_uds,
            vllm_log_path=self.vllm_log_path,
            vllm_startup_timeout_s=self._vllm_startup_timeout_s,
            disable_uvicorn_access_log=True,
            api_key=self._vllm_api_key,
            max_log_bytes=self._vllm_log_max_bytes,
            clock=self._clock,
            cache_salt=self._cache_salt,
        )
        self._vllm_proc = proc
        self._vllm_log_handle = log_handle
        self._vllm_meta = dict(meta)
        self._vllm_generation_count += 1

    def _stop_vllm_generation(self, *, force_kill: bool = False) -> None:
        proc = self._vllm_proc
        self._vllm_proc = None
        if proc is not None:
            if self._vllm_terminator is not None:
                self._vllm_terminator(proc)
            else:
                _terminate_vllm_proc(proc, force_kill=force_kill)
        log_h = self._vllm_log_handle
        self._vllm_log_handle = None
        if log_h is not None:
            try:
                log_h.close()
            except Exception:
                pass
        if self._vllm_http_transport is None and os.path.lexists(self.supervisor_uds):
            try:
                os.unlink(self.supervisor_uds)
            except OSError:
                pass

    def _register_with_scheduler(self) -> dict[str, Any]:
        body = {
            "worker_boot_pub_b64": self.worker_boot_pub_b64,
            "boot_nonce": self.boot_nonce,
            "capacity_slots": self.capacity_slots,
        }
        resp = self._scheduler_call(
            "POST",
            f"/v1/teegen/workers/{self.worker_id}/register",
            timeout=30.0,
            json_body=body,
        )
        if resp.status_code != 200:
            raise BatchSupervisorError(f"worker register failed status={resp.status_code}")
        doc = resp.json()
        if self.rolling_pool and (
            type(doc.get("capacity_slots")) is not int
            or doc["capacity_slots"] != ROLLING_SLOTS
            or type(doc.get("generation_max_tenants")) is not int
            or doc["generation_max_tenants"] != ROLLING_MEMBERS
        ):
            raise BatchSupervisorError("rolling pool registration mismatch")
        with self._state_lock:
            if isinstance(doc.get("vm_deadline_unix"), int):
                self.vm_deadline_unix = int(doc["vm_deadline_unix"])
            if isinstance(doc.get("broker_epoch"), str) and doc["broker_epoch"]:
                self.pinned_broker_epoch = str(doc["broker_epoch"])
            if isinstance(doc.get("capacity_slots"), int) and doc["capacity_slots"] >= 1:
                self.capacity_slots = int(doc["capacity_slots"])
            if isinstance(doc.get("drain_headroom_seconds"), int) and doc["drain_headroom_seconds"] >= 1:
                self.drain_headroom_seconds = int(doc["drain_headroom_seconds"])
            if isinstance(doc.get("idle_timeout_seconds"), int) and doc["idle_timeout_seconds"] >= 1:
                self.idle_timeout_seconds = int(doc["idle_timeout_seconds"])
            if isinstance(doc.get("generation_max_tenants"), int) and doc["generation_max_tenants"] >= 1:
                self.generation_cap = int(doc["generation_max_tenants"])
        return doc

    def _send_slot_done(
        self,
        *,
        job_id: str,
        batch_id: str,
        attempt_id: str,
        outcome: str,
        generation: int | None = None,
    ) -> dict[str, Any] | None:
        """Send scheduler-side signed ``POST /workers/{id}/slot-done``. None if the scheduler never answered."""
        # Claim-loop failures are synchronous. A departing slot supplies its generation
        # before freeing the last slot, since rollover can race this entire retry loop.
        if generation is None:
            with self._state_lock:
                generation = self.generation
        signed_doc = {
            "worker_id": self.worker_id,
            "job_id": job_id,
            "batch_id": batch_id,
            "attempt_id": attempt_id,
            "outcome": outcome,
        }
        sig_b64 = sign_broker_message(
            SIG_DOMAIN_WORKER_SLOT_DONE,
            signed_doc,
            self._boot_ed_priv,
        )
        body = {
            "job_id": job_id,
            "batch_id": batch_id,
            "attempt_id": attempt_id,
            "outcome": outcome,
            "sig_b64": sig_b64,
        }
        for attempt in range(3):
            try:
                resp = self._scheduler_call(
                    "POST",
                    f"/v1/teegen/workers/{self.worker_id}/slot-done",
                    timeout=30.0,
                    json_body=body,
                )
                if resp.status_code == 200:
                    doc = resp.json()
                    with self._state_lock:
                        if generation == self.generation and doc.get("rollover_requested"):
                            self.rollover_requested = True
                        if doc.get("should_drain"):
                            self.should_drain = True
                            if doc.get("drain_reason") and not self.drain_reason:
                                self.drain_reason = str(doc["drain_reason"])
                    return doc
                if 400 <= resp.status_code < 500 and resp.status_code != 429:
                    return {}          # refused: an answer too
            except Exception:
                pass
            if attempt < 2:
                self._sleep(float(1 << attempt))
        return None

    def _maybe_notify_pool_batch_complete(self, batch_id: str) -> None:
        notify_payload: tuple[str, dict[str, Any]] | None = None
        with self._state_lock:
            tracker = self._batch_trackers.get(batch_id)
            if tracker is None or tracker.completed_notified or tracker.pending_jobs:
                return
            tracker.completed_notified = True
            body: dict[str, Any] = {
                "release_state": tracker.release_state,
                "job_failures": dict(tracker.job_failures),
            }
            if tracker.attempt_id:
                body["attempt_id"] = tracker.attempt_id
            notify_payload = (batch_id, body)
            self._batch_trackers.pop(batch_id, None)
        if notify_payload is not None:
            bid, cbody = notify_payload
            _notify_batch_complete(
                self._scheduler_call,
                f"/v1/teegen/batches/{bid}/worker/complete",
                bid,
                json_body=cbody,
                max_attempts=3,
                max_backoff_s=5.0,
                sleep_fn=self._sleep,
            )

    def _heartbeat_once(self) -> None:
        with self._state_lock:
            active_ids = sorted(self._active_slots.keys())
            gen = self.generation
            healthy = self.vllm_healthy
            phase = self._phase
        try:
            resp = self._scheduler_call(
                "POST",
                f"/v1/teegen/workers/{self.worker_id}/heartbeat",
                timeout=15.0,
                json_body={
                    "active_job_ids": active_ids,
                    "generation": gen,
                    "vllm_healthy": healthy,
                    "phase": phase,
                },
            )
            if resp.status_code == 200:
                doc = resp.json()
                float(doc.get("vm_deadline_unix") or 0)      # as in _read_claim_reply
                with self._state_lock:
                    if doc.get("should_drain"):
                        self.should_drain = True
                        if doc.get("drain_reason") and not self.drain_reason:
                            self.drain_reason = str(doc["drain_reason"])
                    # A heartbeat from the previous generation can arrive after startup.
                    if gen == self.generation and doc.get("rollover_requested"):
                        self.rollover_requested = True
                    if isinstance(doc.get("vm_deadline_unix"), int):
                        self.vm_deadline_unix = int(doc["vm_deadline_unix"])
        except Exception:
            pass

    def _heartbeat_loop(self) -> None:
        while not self._stop_threads.wait(max(0.05, self._heartbeat_interval_s)):
            self._heartbeat_once()

    def _health_probe_once(self) -> bool:
        """Single gated vLLM health probe. A prefix-cache query count is normal operation and never poisons.

        Returns ``True`` if probe ran, ``False`` if gated/skipped during stop-the-world or rollover.
        """
        if not self._health_gate.is_set():
            self._health_probe_ticks_during_stop += 1
            self._health_failing_since = None      # a stop-the-world gap is not failure time: only probes observed back to back count
            return False
        acquired = self._health_probe_lock.acquire(blocking=False)
        if not acquired:
            self._health_probe_ticks_during_stop += 1
            self._health_failing_since = None
            return False
        try:
            if not self._health_gate.is_set():
                self._health_probe_ticks_during_stop += 1
                self._health_failing_since = None
                return False
            self._health_probe_runs += 1
            proc = self._vllm_proc
            if proc is not None and callable(getattr(proc, "poll", None)):
                if proc.poll() is not None:
                    self._trigger_poison_drain("vllm_process_exited")
                    return True
            probe_started = self._monotonic()
            st = self._query_engine_state(timeout_seconds=self._health_probe_timeout_s)
            if not st.get("ok"):
                # The process is alive (a dead one drained above) but did not answer. Under heavy load that is normal for a while:
                # drain only when the failures have run continuously for the whole span.
                self._consecutive_health_failures += 1
                since = self._health_failing_since       # read once: a local cannot become None between the check and the subtraction
                if since is None:
                    since = probe_started
                    self._health_failing_since = since
                if self._monotonic() - since >= self._health_failure_span_s:
                    self._trigger_poison_drain("vllm_health_probe_failed")
            else:
                self._consecutive_health_failures = 0
                self._health_failing_since = None
            return True
        finally:
            self._health_probe_lock.release()

    def _health_probe_loop(self) -> None:
        """Probe every interval for the life of the VM. The thread must not die: an unexpected exception in one tick is counted and logged (its
        type only: never its message, which could carry a path or a value) and the next tick runs. A poison or drain decision is made inside
        `_health_probe_once` and sets its flags before anything can raise afterwards; one that itself raised is made again on the next tick,
        because the cause (an exited process, a span of failures) is still there."""
        while not self._stop_threads.wait(max(0.05, self._health_probe_interval_s)):
            try:
                self._health_probe_once()
            except Exception as exc:
                self._health_probe_errors += 1
                log.error("pool_health_probe_error worker_id=%s exc=%s errors=%d", self.worker_id, type(exc).__name__, self._health_probe_errors)

    def _end_health_failure_span(self) -> None:
        """Forget any run of failed probes: a join observed a healthy server, or stopped the world, so only probes seen back to back count.
        The caller holds ``_health_probe_lock`` (the span is the probe's, and a probe holds the lock for the whole of its read)."""
        self._consecutive_health_failures = 0
        self._health_failing_since = None

    def _end_health_failure_span_if_probe_idle(self) -> None:
        """End the span from a thread that does not hold the probe lock, without waiting for it: when a probe is running it holds the lock
        and owns the span, so the reset is left to the key window, which takes the lock and ends the span there. Waiting here would add the
        probe's wait to the pause twice (once here, once at the key window)."""
        if self._health_probe_lock.acquire(blocking=False):
            try:
                self._end_health_failure_span()
            finally:
                self._health_probe_lock.release()

    def _confirm_engine_idle_twice(self) -> bool:
        """Require ``num_requests_running == 0 and num_requests_waiting == 0`` on 2 consecutive samples.

        Two consecutive answers are two observations of a healthy server, so they end the health probe's failure span (when no probe is
        running; otherwise the key window ends it). Waits on the worker's injected clock. A read is started only before the deadline, so the
        check ends within the idle timeout plus one ``/metrics`` read (``DEFAULT_POOL_ENGINE_IDLE_METRICS_TIMEOUT_SECONDS``)."""
        deadline = self._monotonic() + max(0.05, self._engine_idle_timeout_s)
        consecutive = 0
        first = True
        while True:
            if not first and self._monotonic() >= deadline:
                return False
            first = False
            st = self._query_engine_state()
            if (
                st.get("ok") is True
                and int(st.get("num_requests_running", -1)) == 0
                and int(st.get("num_requests_waiting", -1)) == 0
            ):
                consecutive += 1
                if consecutive >= 2:
                    self._end_health_failure_span_if_probe_idle()
                    return True
                self._sleep(self._engine_idle_sample_delay_s)
                continue
            consecutive = 0
            if self._monotonic() >= deadline:
                return False
            self._sleep(min(0.1, max(0.01, self._engine_idle_sample_delay_s)))

    def _collect_tainted_pgids_and_pids(self) -> tuple[list[int], set[int]]:
        """Collect all tenant-influenced process groups (vLLM, active boxes, active --seal-job)."""
        pgids: list[int] = []
        pids: set[int] = set()
        seen_pgids: set[int] = set()

        def _add_pid(pid: int | None) -> None:
            if pid is None or pid <= 0:
                return
            pids.add(pid)
            try:
                pg = os.getpgid(pid)
            except OSError:
                return
            if pg not in seen_pgids and pg != os.getpgrp():
                seen_pgids.add(pg)
                pgids.append(pg)

        vproc = self._vllm_proc
        if vproc is not None and isinstance(getattr(vproc, "pid", None), int):
            _add_pid(vproc.pid)
        with self._state_lock:
            for slot in self._active_slots.values():
                _add_pid(slot.extract_pid)
                _add_pid(slot.seal_pid)
        return pgids, pids

    def _spawn_prearmed_phase1_subprocess(
        self,
        *,
        prework_path: Path,
        pool_state_path: Path,
    ) -> tuple[subprocess.Popen[bytes], int, int, int]:
        """Spawn pre-armed ``--phase1-pool-release`` child and wait for its ready byte BEFORE quiesce.

        Raises with the child reaped and every pipe closed."""
        fds: list[int] = []
        try:
            for _ in range(3):
                fds.extend(os.pipe())
        except OSError:
            for fd in fds:
                os.close(fd)
            raise
        go_r, go_w, ready_r, ready_w, ipc_r, ipc_w = fds
        cmd = [
            sys.executable,
            "-m",
            "gen_perimeter.batch_supervisor",
            "--phase1-pool-release",
            "--scheduler-url",
            self.scheduler_url,
            "--prework-path",
            str(prework_path),
            "--pool-state-path",
            str(pool_state_path),
            "--go-in-fd",
            str(go_r),
            "--ready-out-fd",
            str(ready_w),
            "--ipc-out-fd",
            str(ipc_w),
            "--oidc-timeout",
            str(self._oidc_timeout_s),
            "--connect-timeout",
            str(self._release_connect_timeout_s),
            "--read-timeout",
            str(self._release_read_timeout_s),
        ]
        if self._proc_root != Path("/proc"):
            cmd.extend(["--proc-root", str(self._proc_root)])
        if self._launcher_socket != LAUNCHER_SOCKET:
            cmd.extend(["--launcher-socket", self._launcher_socket])
        if not self._fail_closed_hardening:
            cmd.append("--no-fail-closed-hardening")
        try:
            proc = subprocess.Popen(
                cmd,
                pass_fds=(go_r, ready_w, ipc_w),
                stdin=subprocess.DEVNULL,
                start_new_session=True,
                close_fds=True,
                umask=0o077,
            )
        except BaseException:
            for fd in fds:
                try:
                    os.close(fd)
                except OSError:
                    pass
            raise
        for fd in (go_r, ready_w, ipc_w):
            try:
                os.close(fd)
            except OSError:
                pass
        # Wait for ready byte outside the stop window (all imports + PR_SET_DUMPABLE=0 complete).
        try:
            r, _w, _x = select.select([ready_r], [], [], POOL_PREARM_READY_TIMEOUT_SECONDS)
            if not r:
                raise BatchSupervisorError("phase1 prearm timed out")
            ready_b = os.read(ready_r, 1)
            if ready_b != b"R":
                raise BatchSupervisorError("phase1 prearm failed before ready")
        except BaseException:
            for fd in (go_w, ipc_r):
                try:
                    os.close(fd)
                except OSError:
                    pass
            _terminate_vllm_proc(proc, force_kill=True)
            raise
        finally:
            try:
                os.close(ready_r)
            except OSError:
                pass
        return proc, go_w, ipc_r, proc.pid

    def _record_pause_locked(self, started: float) -> None:
        now = self._monotonic()
        self._last_non_idle_swap_mono = now
        if self.rolling_pool:
            for slot in self._active_slots.values():
                if slot.first_pause_mono is None:
                    slot.first_pause_mono = started
                slot.paused_s += max(0.0, now - started)

    def _wait_for_join_gap(self, last_swap: float) -> None:
        now = self._monotonic()
        deadline = last_swap + self._min_swap_interval_s
        if now >= deadline:
            return
        if self.rolling_pool and self._last_join_succeeded:
            with self._state_lock:
                eligible = all(
                    slot.first_pause_mono is None or slot.paused_s <
                    DEFAULT_POOL_STOP_WATCHDOG_SECONDS + _ROLLING_PAUSE_ACCRUAL * (now - slot.first_pause_mono)
                    for slot in self._active_slots.values()
                )
            if eligible and self.fair_queue.wait_for_resumed_requests(deadline - now):
                tick = _ROLLING_GAP_TICK_SECONDS
                ticks = max(1, math.ceil((self._monotonic() - last_swap) / tick))
                deadline = min(deadline, last_swap + ticks * tick)
        remaining = deadline - self._monotonic()
        while remaining > 0:
            with self._state_lock:
                if not self._active_slots:
                    return  # nobody left to protect from another pause
            if self.poisoned:
                return
            step = min(remaining, _JOIN_GAP_POLL_SECONDS)
            self._sleep(step)
            remaining -= step

    def _scrub_departure(self, job_id: str) -> bool:
        """Require positive directory removal before signing a slot release."""
        path = self.jobs_root / _validate_safe_id(job_id, "job_id")
        try:
            secure_scrub_tree(path)
            try:
                path.lstat()
            except FileNotFoundError:
                return True
        except Exception:
            pass
        self._trigger_poison_drain("slot_scrub_failed")
        return False

    def _run_claim_swap(self, claim_doc: Mapping[str, Any], *, refuse: bool = False) -> bool:
        """Execute the stop-the-world rolling claim swap.

        ``refuse``: a draining worker hands the claim back unreleased instead."""
        assert self._cached_runtime is not None
        claim_id = _validate_safe_id(claim_doc["claim_id"], "claim_id")
        batch_id = _validate_safe_id(claim_doc["batch_id"], "batch_id")
        attempt_id = _validate_safe_id(claim_doc["attempt_id"], "attempt_id")
        claim_job_ids = [_validate_safe_id(j, "job_id") for j in (claim_doc.get("job_ids") or [])]
        join_started = self._monotonic()           # the broker's reservation lease runs from before this; the join budget leaves room for that

        def _reject_claim_unreleased(fcode: str, *, release_state: str = "unreleased") -> bool:
            if release_state != "unreleased":
                # The broker may have counted a release this worker never took in, and nobody it can trust can tell it. With the wrong
                # sequence the broker refuses everybody who joins later, so this VM takes nobody new.
                self._trigger_drain(POOL_RELEASE_SEQ_UNKNOWN)
            heard = True
            for jid in claim_job_ids:
                if not self._scrub_departure(jid):
                    return False
                reply = self._send_slot_done(
                    job_id=jid,
                    batch_id=batch_id,
                    attempt_id=attempt_id,
                    outcome="unreleased" if release_state == "unreleased" else "failed",
                )
                heard = heard and reply is not None
            _notify_batch_complete(
                self._scheduler_call,
                f"/v1/teegen/batches/{batch_id}/worker/complete",
                batch_id,
                json_body={
                    "attempt_id": attempt_id,
                    "release_state": release_state,
                    "job_failures": {jid: fcode for jid in claim_job_ids},
                },
                max_attempts=3,
                max_backoff_s=5.0,
                sleep_fn=self._sleep,
            )
            # The scheduler takes an acknowledged claim that is not running for a lost build and fails the person. If it never heard that
            # nothing was released, leave the claim unacknowledged: it hands the claim out again.
            if heard or release_state != "unreleased":
                with self._state_lock:
                    self.ack_claim_id = claim_id
            return False

        with self._state_lock:
            current_slots = set(self._active_slots)
        if current_slots.intersection(claim_job_ids) or (
            self.rolling_pool and (
                not claim_job_ids
                or len(set(claim_job_ids)) != len(claim_job_ids)
                or len(current_slots) + len(claim_job_ids) > ROLLING_SLOTS
            )
        ):
            self._trigger_poison_drain("invalid_pool_claim_membership")
            return False
        # Verify claim vm_mode == shared_pool pre-window!
        if claim_doc.get("vm_mode") != VM_MODE_SHARED_POOL:
            log.error("pool_claim_mode_mismatch claim_id=%s", claim_id)
            return _reject_claim_unreleased("worker_decrypt_failed")
        if refuse:
            log.warning("pool_claim_refused_draining claim_id=%s", claim_id)
            return _reject_claim_unreleased("worker_vm_lost")

        # Step 1: Key-free pre-work OUTSIDE stop window (siblings run at 100%).
        with self._state_lock:
            snap_epoch = self.pinned_broker_epoch
            snap_gen_tenants = set(self.gen_tenant_ids)
            snap_gen_cap = self.generation_cap
        try:
            prework = _pool_prework_fetch_and_download(
                batch_id=batch_id,
                expected_attempt_id=attempt_id,
                scheduler_call=self._scheduler_call,
                jobs_root=self.jobs_root,
                cached_runtime=self._cached_runtime,
                pinned_broker_epoch=snap_epoch,
                gen_tenant_ids=snap_gen_tenants,
                rolling_pool=self.rolling_pool,
                generation_cap=snap_gen_cap,
                broker_ed25519_pub_b64=self._broker_ed25519_pub_b64,
                broker_roots_path=self._broker_roots_path,
                min_broker_release_version=self._min_broker_release_version,
                broker_jwks_fetcher=self._broker_jwks_fetcher,
                clock=self._clock,
                retry_sleep=self._sleep,
            )
        except PoolStaleEpochError:
            self._trigger_drain("stale_epoch")
            return _reject_claim_unreleased("broker_rebooted")
        except PoolModeMismatchError:
            return _reject_claim_unreleased("worker_decrypt_failed")
        except Exception as exc:
            log.error("pool_prework_failed batch_id=%s exc=%s", batch_id, type(exc).__name__)
            return _reject_claim_unreleased(_classify_phase1_failure(exc))

        # Phase 1 decrypts the jobs the broker signed, and everything below wipes and reports the jobs the claim names. The claim comes from the
        # scheduler, which is not trusted, so it must name every signed job. One that names more is honest: the broker drops an expired member.
        unnamed = [str(j["job_id"]) for j in prework["jobs"] if str(j["job_id"]) not in claim_job_ids]
        if unnamed:
            log.error("pool_claim_jobs_mismatch batch_id=%s unnamed=%d", batch_id, len(unnamed))
            claim_job_ids += [jid for jid in unnamed if jid not in current_slots]      # never wipe the folder of a running build
            return _reject_claim_unreleased("worker_decrypt_failed")

        prework_path = self.jobs_root / f".prework-{batch_id}-{secrets.token_hex(4)}.json"
        pool_state_path = self.jobs_root / f".poolstate-{batch_id}-{secrets.token_hex(4)}.json"
        last_release_state = "unreleased"
        quiesce_failures = 0
        broken = False      # the last attempt ended on an error before phase 1 had its GO

        def _budget_covers_another_attempt(delay_s: float) -> bool:
            """True if waiting ``delay_s`` and then making one more attempt at its longest still ends inside the join budget."""
            attempt_s = (POOL_PREARM_READY_TIMEOUT_SECONDS + self._quiesce_timeout_s + self._engine_idle_timeout_s
                         + DEFAULT_POOL_ENGINE_IDLE_METRICS_TIMEOUT_SECONDS      # the idle check's last read starts just inside its timeout
                         + self._health_probe_timeout_s + self._watchdog_timeout_s)
            return (self._monotonic() - join_started) + delay_s + attempt_s <= self._join_budget_s

        def _back_off_after(release_attempt: int) -> bool:
            """Wait out the retry backoff (10/30/60s) after a failed attempt; False when there is no further attempt to make."""
            if release_attempt + 1 >= self._release_max_attempts:
                return False
            backoff = self._retry_backoff_s[min(release_attempt, len(self._retry_backoff_s) - 1)]
            log.warning(
                "pool_release_retry_backoff batch_id=%s attempt=%d backoff_s=%.1f",
                batch_id,
                release_attempt + 1,
                backoff,
            )
            # the next attempt also waits out the minimum swap interval, so the wait it has to fit is the longer of the two
            if not _budget_covers_another_attempt(max(backoff, self._min_swap_interval_s)):
                log.warning("pool_join_budget_spent batch_id=%s attempt=%d", batch_id, release_attempt + 1)
                return False
            self._sleep(backoff)
            return True

        try:
            for release_attempt in range(self._release_max_attempts):
                if self.poisoned or not self.vllm_healthy:
                    return _reject_claim_unreleased("worker_vllm_failed", release_state=last_release_state)

                # Respect minimum interval between non-idle swaps.
                with self._state_lock:
                    has_active = len(self._active_slots) > 0
                    last_swap = self._last_non_idle_swap_mono
                if has_active and last_swap is not None and self._min_swap_interval_s > 0:
                    self._wait_for_join_gap(last_swap)
                self._last_join_succeeded = False
                broken = False
                if self.poisoned or not self.vllm_healthy:
                    return _reject_claim_unreleased("worker_vllm_failed", release_state=last_release_state)

                p1_proc: subprocess.Popen[bytes] | None = None
                go_w: int | None = None
                ipc_r: int | None = None
                p1_pid = -1

                def _kill_prearmed() -> None:
                    nonlocal p1_proc, go_w, ipc_r
                    if go_w is not None:
                        try:
                            os.close(go_w)
                        except OSError:
                            pass
                        go_w = None
                    if ipc_r is not None:
                        try:
                            os.close(ipc_r)
                        except OSError:
                            pass
                        ipc_r = None
                    if p1_proc is not None:
                        _terminate_vllm_proc(p1_proc, force_kill=True)
                        p1_proc = None

                pause_started: float | None = None
                try:
                    with self._state_lock:
                        pool_state_doc = {
                            "boot_nonce": self.boot_nonce,
                            "worker_mode": VM_MODE_SHARED_POOL,
                            "release_seq": self.release_seq,
                            "generation": self.generation,
                            "gen_tenant_ids": sorted(self.gen_tenant_ids),
                            "active_job_ids": sorted(self._active_slots.keys()),
                            "pinned_broker_epoch": self.pinned_broker_epoch,
                        }
                        self._phase = "swapping"
                    write_private_bytes(prework_path, canonical_json(prework))
                    write_private_bytes(pool_state_path, canonical_json(pool_state_doc))

                    # Step 2: Pre-arm Phase 1 subprocess BEFORE quiesce (if using real subprocess).
                    if self._phase1_runner is None:
                        p1_proc, go_w, ipc_r, p1_pid = self._spawn_prearmed_phase1_subprocess(
                            prework_path=prework_path,
                            pool_state_path=pool_state_path,
                        )

                    # Step 3: Quiesce FairQueue & Engine-Idle Gate.
                    pause_started = self._monotonic()
                    if not self.fair_queue.quiesce(timeout_seconds=self._quiesce_timeout_s):
                        _kill_prearmed()
                        with self._state_lock:
                            self._phase = "ready"
                            if has_active:
                                self._record_pause_locked(pause_started)     # a failed quiesce is a pause too
                        delay = self._quiesce_backoff_s[min(quiesce_failures, len(self._quiesce_backoff_s) - 1)]
                        quiesce_failures += 1
                        log.warning(
                            "pool_quiesce_timeout batch_id=%s attempt=%d backoff_s=%.1f",
                            batch_id,
                            release_attempt + 1,
                            delay,
                        )
                        if release_attempt + 1 < self._release_max_attempts:
                            if not _budget_covers_another_attempt(delay):
                                log.warning("pool_join_budget_spent batch_id=%s attempt=%d", batch_id, release_attempt + 1)
                                break
                            self._sleep(delay)
                        continue

                    # Close all active proxies' upstream keep-alive pools at quiesce.
                    with self._state_lock:
                        active_proxies = [s.proxy for s in self._active_slots.values()]
                    for px in active_proxies:
                        try:
                            px.close_upstream_pool()
                        except Exception:
                            pass

                    # Confirm vLLM engine idle on 2 consecutive samples (running == waiting == 0; the cache counters are not read).
                    if not self._confirm_engine_idle_twice():
                        _kill_prearmed()
                        self.fair_queue.resume()
                        with self._state_lock:
                            self._phase = "ready"
                            if has_active:
                                self._record_pause_locked(pause_started)     # a failed idle check is a pause too
                        if self.poisoned:
                            return _reject_claim_unreleased("worker_vllm_failed", release_state=last_release_state)
                        delay = self._quiesce_backoff_s[min(quiesce_failures, len(self._quiesce_backoff_s) - 1)]
                        quiesce_failures += 1
                        log.warning(
                            "pool_engine_not_idle batch_id=%s attempt=%d backoff_s=%.1f",
                            batch_id,
                            release_attempt + 1,
                            delay,
                        )
                        if release_attempt + 1 < self._release_max_attempts:
                            if not _budget_covers_another_attempt(delay):
                                log.warning("pool_join_budget_spent batch_id=%s attempt=%d", batch_id, release_attempt + 1)
                                break
                            self._sleep(delay)
                        continue
                except Exception as exc:
                    # Phase 1 has not had its GO, so no key can have been released: a failed attempt like any other.
                    log.error("pool_join_setup_error batch_id=%s attempt=%d exc=%s", batch_id, release_attempt + 1, type(exc).__name__)
                    _kill_prearmed()
                    self.fair_queue.resume()
                    with self._state_lock:
                        self._phase = "ready"
                        if has_active and pause_started is not None:
                            self._record_pause_locked(pause_started)
                    broken = True
                    if _back_off_after(release_attempt):
                        continue
                    break

                # Step 4-6: Stop-the-World + 15s Dead-Man Timer + GO -> Release -> Resume.
                stop_lock = threading.Lock()
                stopped_pgids: list[int] = []
                resumed = False
                watchdog_fired = threading.Event()
                resume_uncertain = threading.Event()
                phase1_ok = False
                go_sent = False
                phase1_rc = PHASE1_UNKNOWN_STATE_EXIT_CODE     # until phase 1 says otherwise; it counts only once GO is sent
                phase1_meta: dict[str, Any] = {}
                claim_seed_buf = bytearray()

                def _abort_or_resume_world(*, kill_phase1: bool, reason: str) -> None:
                    nonlocal resumed, p1_proc, go_w, ipc_r
                    with stop_lock:
                        if kill_phase1:
                            if go_w is not None:
                                try:
                                    os.close(go_w)
                                except OSError:
                                    pass
                                go_w = None
                            if p1_proc is not None:
                                # SIGKILLing p1_proc closes its write end of ipc pipe immediately,
                                # unblocking any main-thread _read_binary_seed_ipc_frame cleanly!
                                _terminate_vllm_proc(p1_proc, force_kill=True)
                                p1_proc = None
                            for jid in claim_job_ids:
                                try:
                                    secure_scrub_tree(self.jobs_root / jid / "in")
                                except Exception:
                                    pass
                        if not resumed:
                            resumed = True
                            for pg in stopped_pgids:
                                try:
                                    os.killpg(pg, signal.SIGCONT)
                                except OSError:
                                    resume_uncertain.set()
                            self.fair_queue.resume()
                            self._health_gate.set()
                            log.info("pool_stop_world_resumed batch_id=%s reason=%s", batch_id, reason)

                def _on_watchdog() -> None:
                    watchdog_fired.set()
                    log.error("pool_stop_world_deadman_fired batch_id=%s", batch_id)
                    _abort_or_resume_world(kill_phase1=True, reason="deadman_timer")

                # Gate health prober BEFORE SIGSTOP (waits for any active probe to finish!).
                self._health_gate.clear()
                self._health_probe_lock.acquire()
                # A probe that was still running when the lock was asked for may have missed after the idle confirmation. No span of failed
                # probes crosses the stop-the-world window: the first probe after it starts its own.
                self._end_health_failure_span()
                timer = threading.Timer(self._watchdog_timeout_s, _on_watchdog)
                timer.daemon = True
                try:
                    t_window_start = time.monotonic()
                    timer.start()
                    pgids_to_stop, tracked_pids = self._collect_tainted_pgids_and_pids()
                    for pg in pgids_to_stop:
                        try:
                            os.killpg(pg, signal.SIGSTOP)
                            stopped_pgids.append(pg)
                        except OSError as exc:
                            raise BatchSupervisorError(f"failed to SIGSTOP pgid ({type(exc).__name__})") from exc

                    # Verify every same-UID PID outside {parent, phase1} is in state T!
                    exclude_pids = {os.getpid()}
                    if p1_pid > 0:
                        exclude_pids.add(p1_pid)
                    if self._verify_stopped_fn is not None:
                        all_stopped = bool(self._verify_stopped_fn(exclude_pids, tracked_pids))
                    else:
                        all_stopped = _verify_all_tainted_stopped(
                            exclude_pids=exclude_pids,
                            tracked_pids=tracked_pids,
                            proc_root=self._proc_root,
                        )
                    if not all_stopped:
                        raise BatchSupervisorError("stop_world_proc_T_verification_failed")

                    if watchdog_fired.is_set():
                        raise BatchSupervisorError("stop_world_watchdog_fired")

                    if self._phase1_runner is not None:
                        go_sent = True
                        phase1_rc, claim_seed_buf, phase1_meta = self._phase1_runner(
                            prework=prework,
                            worker_pool_state=pool_state_doc,
                            watchdog_fired=watchdog_fired,
                        )
                        phase1_ok = phase1_rc == 0 and not watchdog_fired.is_set()
                    else:
                        with stop_lock:
                            go_fd_to_send = go_w
                            go_w = None
                        if go_fd_to_send is None or ipc_r is None:
                            raise BatchSupervisorError("stop_world_watchdog_fired")
                        # Send GO byte to pre-armed Phase 1!
                        try:
                            if watchdog_fired.is_set():
                                raise BatchSupervisorError("stop_world_watchdog_fired")
                            os.write(go_fd_to_send, b"G")
                            go_sent = True
                        finally:
                            os.close(go_fd_to_send)
                        ipc_fd_to_read, ipc_r = ipc_r, None     # the frame reader closes it

                        rem_window = max(0.1, self._watchdog_timeout_s - (time.monotonic() - t_window_start))
                        try:
                            claim_seed_buf, phase1_meta = _read_binary_seed_ipc_frame(
                                ipc_fd_to_read, timeout_s=rem_window
                            )
                        except Exception:
                            claim_seed_buf = bytearray()
                            phase1_meta = {}
                        rem_wait = max(0.1, self._watchdog_timeout_s - (time.monotonic() - t_window_start))
                        with stop_lock:
                            proc_to_wait = p1_proc
                        if proc_to_wait is not None:
                            try:
                                phase1_rc = int(proc_to_wait.wait(timeout=rem_wait))
                            except subprocess.TimeoutExpired:
                                _terminate_vllm_proc(proc_to_wait, force_kill=True)
                            with stop_lock:
                                if p1_proc is proc_to_wait:
                                    p1_proc = None
                        phase1_ok = (
                            phase1_rc == 0
                            and not watchdog_fired.is_set()
                            and len(claim_seed_buf) == _ED25519_SEED_LEN
                            and isinstance(phase1_meta, dict)
                            and phase1_meta.get("release_state") == "released"
                        )
                except Exception as exc:
                    log.error("pool_stop_world_error batch_id=%s exc=%s", batch_id, type(exc).__name__)
                    phase1_ok = False
                finally:
                    timer.cancel()
                    _abort_or_resume_world(kill_phase1=(not phase1_ok), reason="window_exit")
                    with stop_lock:
                        if ipc_r is not None:
                            try:
                                os.close(ipc_r)
                            except OSError:
                                pass
                            ipc_r = None
                    self._health_probe_lock.release()
                    with self._state_lock:
                        self._phase = "ready"
                        if has_active:
                            self._record_pause_locked(pause_started)

                broken = not go_sent
                if go_sent:
                    self._broken_claims = 0

                if phase1_ok and not watchdog_fired.is_set():
                    last_release_state = "released"
                    try:
                        self._commit_released_claim_slots(
                            claim_id=claim_id,
                            batch_id=batch_id,
                            attempt_id=attempt_id,
                            claim_seed_buf=claim_seed_buf,
                            meta_doc=phase1_meta,
                        )
                    finally:
                        _zeroize_and_munlock(claim_seed_buf)
                    self._last_join_succeeded = not self.poisoned and not resume_uncertain.is_set()
                    return not self.poisoned

                # Failed attempt: zeroize any partial seed and scrub any partial in/!
                _zeroize_and_munlock(claim_seed_buf)
                for jid in claim_job_ids:
                    try:
                        secure_scrub_tree(self.jobs_root / jid / "in")
                    except Exception:
                        pass

                if phase1_rc == PHASE1_TRACER_DETECTED_EXIT_CODE or phase1_meta.get("tracer_detected"):
                    self._trigger_poison_drain("poison_tracer_detected")
                    return _reject_claim_unreleased("worker_decrypt_failed", release_state="unreleased")

                if phase1_rc == PHASE1_STALE_EPOCH_EXIT_CODE or phase1_meta.get("stale_epoch"):
                    self._trigger_drain("stale_epoch")
                    return _reject_claim_unreleased("broker_rebooted", release_state="unreleased")

                if phase1_rc == PHASE1_RELEASE_SEQ_EXIT_CODE or phase1_meta.get("release_seq_refused"):
                    # The broker counts more releases for this VM than the worker does: an earlier reply was lost. It compares the
                    # sequence only for a batch it has not released, so this person can still build, on another VM.
                    self._trigger_drain(POOL_RELEASE_SEQ_UNKNOWN)
                    return _reject_claim_unreleased("worker_decrypt_failed", release_state="unreleased")

                if phase1_rc == PHASE1_MODE_MISMATCH_EXIT_CODE or phase1_meta.get("mode_mismatch"):
                    return _reject_claim_unreleased("worker_decrypt_failed", release_state="released")

                # Exit code 1 is phase 1 saying that nothing was released. Any other end after its GO (a lost reply, a signal, a "released"
                # whose seed never reached this process) may have used up a release.
                if go_sent and (
                    watchdog_fired.is_set() or phase1_rc != 1 or phase1_meta.get("release_state") == "unknown"
                ):
                    last_release_state = "unknown"

                # World is ALREADY resumed: wait the retry backoff, then retry with fresh keys & attestation.
                if not _back_off_after(release_attempt):
                    break

            if broken:
                self._broken_claims += 1
                if self._broken_claims >= DEFAULT_POOL_MAX_BROKEN_CLAIMS:
                    self._trigger_drain("join_setup_failed")
            return _reject_claim_unreleased(
                "worker_timeout" if last_release_state == "unknown" else "worker_decrypt_failed",
                release_state=last_release_state,
            )
        except Exception as exc:
            log.error("pool_claim_swap_error batch_id=%s exc=%s", batch_id, type(exc).__name__)
            return _reject_claim_unreleased("worker_decrypt_failed", release_state=last_release_state)
        finally:
            secure_unlink(prework_path)
            secure_unlink(pool_state_path)

    def _commit_released_claim_slots(
        self,
        *,
        claim_id: str,
        batch_id: str,
        attempt_id: str,
        claim_seed_buf: bytearray,
        meta_doc: Mapping[str, Any],
    ) -> None:
        """Commit released jobs into active pool slots, start proxies, and launch extraction futures."""
        assert self._executor is not None
        jobs = list(meta_doc.get("jobs") or [])
        sealer_contexts = dict(meta_doc.get("sealer_contexts") or {})
        phase1_failures = dict(meta_doc.get("phase1_failures") or {})
        released_tenants = {str(t) for t in (meta_doc.get("released_tenants") or [])}

        with self._state_lock:
            self.release_seq += 1
            self.gen_tenant_ids |= released_tenants
            self.ack_claim_id = claim_id
            if not self.pinned_broker_epoch and isinstance(meta_doc.get("broker_epoch"), str) and meta_doc["broker_epoch"]:
                self.pinned_broker_epoch = str(meta_doc["broker_epoch"])
            tracker = _PoolBatchTracker(
                batch_id=batch_id,
                attempt_id=attempt_id,
                pending_jobs={str(j["job_id"]) for j in jobs},
                job_failures=phase1_failures,
                release_state="released",
            )
            self._batch_trackers[batch_id] = tracker

        def _fail_released_job(jid: str, fcode: str) -> bool:
            _report_job_failure(
                self._scheduler_call,
                job_id=jid,
                attempt_id=attempt_id,
                failure_code=fcode,
            )
            if not self._scrub_departure(jid):
                return False
            self._send_slot_done(
                job_id=jid,
                batch_id=batch_id,
                attempt_id=attempt_id,
                outcome="failed",
            )
            return True

        # Report any per-job Phase 1 decrypt failures immediately.
        for fj, fc in phase1_failures.items():
            if not _fail_released_job(str(fj), str(fc)):
                return

        for item in jobs:
            try:
                self._start_released_slot(
                    item=item,
                    batch_id=batch_id,
                    attempt_id=attempt_id,
                    sealer_context=dict(sealer_contexts[item["job_id"]]),
                    claim_seed_buf=claim_seed_buf,
                )
            except Exception as exc:
                # The key is out, so this build is over; the others go on. A worker that cannot start a build takes nobody new.
                jid = str(item["job_id"])
                fcode = _classify_phase2_failure(exc)
                log.error("pool_slot_start_failed job_id=%s code=%s exc=%s", jid, fcode, type(exc).__name__)
                self._trigger_drain("slot_start_failed")
                with self._state_lock:
                    tracker.pending_jobs.discard(jid)
                    tracker.job_failures[jid] = fcode
                if not _fail_released_job(jid, fcode):
                    return

        self._maybe_notify_pool_batch_complete(batch_id)      # says nothing while a build of this claim is running

    def _start_released_slot(
        self,
        *,
        item: Mapping[str, Any],
        batch_id: str,
        attempt_id: str,
        sealer_context: dict[str, Any],
        claim_seed_buf: bytearray,
    ) -> None:
        """Start one released job's proxy and extraction. Raises with its key wiped, its proxy closed and no slot taken."""
        assert self._executor is not None
        jid = _validate_safe_id(item["job_id"], "job_id")
        job_seed = _allocate_locked_seed_buf(_ED25519_SEED_LEN)
        job_seed[:] = claim_seed_buf
        proxy: _JobScopedVLLMProxy | None = None
        try:
            secure_scrub_tree(self.jobs_root / jid / "enc")       # decrypted into in/, and no attempt can need it again
            proxy_token = secrets.token_hex(32)
            proxy = _JobScopedVLLMProxy(
                job_id=jid,
                socket_path=self.jobs_root / jid / "proxy.sock",
                upstream_uds=None if self._vllm_http_transport is not None else self.supervisor_uds,
                upstream_transport=self._vllm_http_transport,
                max_in_flight=DEFAULT_POOL_MAX_GLOBAL_IN_FLIGHT,
                max_total_requests=500_000,
                global_fair_queue=self.fair_queue,
                auth_token=proxy_token,
                upstream_api_key=self._vllm_api_key,
                # Departed and future residents cannot share a prefix-cache namespace.
                cache_salt=_new_cache_salt() if self.rolling_pool else self._cache_salt,
            )
            proxy.start()
            slot = _ActivePoolSlot(
                job_id=jid,
                batch_id=batch_id,
                attempt_id=attempt_id,
                tenant_id=str(item["tenant_id"]),
                item=dict(item),
                sealer_context=sealer_context,
                seed_buf=job_seed,
                proxy=proxy,
            )
            with self._state_lock:
                self._active_slots[jid] = slot
            slot.future = self._executor.submit(self._execute_active_slot, slot, proxy_token)
        except BaseException:
            with self._state_lock:
                self._active_slots.pop(jid, None)
            _zeroize_and_munlock(job_seed)
            if proxy is not None:
                proxy.close()
            raise

    def _run_pool_extraction_for_slot(
        self,
        slot: _ActivePoolSlot,
        proxy_token: str,
        timeout_seconds: float,
    ) -> tuple[Path, str, str | None]:
        assert self._cached_runtime is not None
        jid = slot.job_id
        if self._run_extraction_fn is not None or self._vllm_http_transport is not None:      # tests only: nothing sets these in a worker
            out_dir = _run_injected_extraction(
                batch_root=self.jobs_root,
                item=slot.item,
                proxy_uds=str(slot.proxy.socket_path),
                per_job_workers=DEFAULT_POOL_PER_JOB_WORKERS,
                proxy_auth_token=proxy_token,
                extract_callable=self._run_extraction_fn,
            )
            return out_dir, *_draw_page_here(out_dir)

        child_env = _sanitize_child_env()
        child_env.pop("VLLM_API_KEY", None)  # NEVER leak VLLM_API_KEY to tenant child!

        def _on_spawn(pid: int) -> None:
            with self._state_lock:
                slot.extract_pid = pid

        def _on_exit(pid: int) -> None:
            with self._state_lock:
                slot.extract_pid = None
                keep_pids = {os.getpid(), os.getppid(), 1}
                if self._vllm_proc is not None and isinstance(getattr(self._vllm_proc, "pid", None), int):
                    keep_pids.add(self._vllm_proc.pid)
                for other in self._active_slots.values():
                    if other.extract_pid:
                        keep_pids.add(other.extract_pid)
                    if other.seal_pid:
                        keep_pids.add(other.seal_pid)
            _sweep_job_orphans(
                job_pgid=pid,
                exclude_pids=keep_pids,
                proc_root=self._proc_root,
            )

        def _run(cmd: list[str], fds: tuple[int, ...]) -> int:
            rc, _pid = _run_tracked_bounded_job(cmd, timeout_seconds, pass_fds=fds, env=child_env, on_spawn=_on_spawn, on_exit=_on_exit)
            return rc

        archive = self._cached_runtime.closed_code_archive
        if archive is None:
            env_arch = os.environ.get(CLOSED_CODE_ARCHIVE_ENV, "").strip()
            if env_arch:
                archive = Path(env_arch)
        if archive is None:
            raise BatchSupervisorError("closed_code_archive missing for jailed pool extraction")

        return run_box(
            _run,
            batch_root=self.jobs_root, job_id=jid, proxy_uds=str(slot.proxy.socket_path), proxy_auth_token=proxy_token,
            per_job_workers=DEFAULT_POOL_PER_JOB_WORKERS, runtime_manifest=self._cached_runtime.paths.runtime_manifest_path,
            weights_dir=self._cached_runtime.paths.weights_dir,
            closed_code_archive=archive,
        )

    def _run_pool_seal_for_slot(self, slot: _ActivePoolSlot, out_dir: Path) -> dict[str, Any]:
        # A poisoned VM (tracer, dead model server) must not start a seal, whichever path seals: the poison drain kills only the seal that exists
        # when it runs, so an extraction that finishes just after its snapshot has to be refused here. The test seams below are held to it too.
        with self._state_lock:
            if self.poisoned:
                raise BatchSupervisorError("worker_vllm_failed")
        if self._seal_runner is not None:
            return dict(
                self._seal_runner(
                    slot=slot,
                    out_dir=out_dir,
                    jobs_root=self.jobs_root,
                    scheduler_call=self._scheduler_call,
                )
            )
        if self._scheduler_transport is not None or self._metadata_transport is not None:
            return _seal_and_commit_job(
                item=slot.item,
                out_dir=out_dir,
                batch_root=self.jobs_root,
                attempt_id=slot.attempt_id,
                scheduler_call=self._scheduler_call,
                fail_closed_hardening=self._fail_closed_hardening,
                sealer_sign_seed=slot.seed_buf,
                sealer_context=slot.sealer_context,
                allow_work_root=False,
            )
        # Production: isolated --seal-job subprocess with binary seed pipe (ZERO seed_b64)! (The poisoned check above covers it; the
        # pid registration below checks again for a drain that snapshotted between the two.)
        r_seal_fd, w_seal_fd = os.pipe()
        r_stat_fd, w_stat_fd = os.pipe()
        seal_cmd = [
            sys.executable,
            "-m",
            "gen_perimeter.batch_supervisor",
            "--scheduler-url",
            self.scheduler_url,
            "--batch-root",
            str(self.jobs_root),
            "--seal-job",
            slot.job_id,
            "--binary-seed-ipc",
            "--seed-in-fd",
            str(r_seal_fd),
            "--status-out-fd",
            str(w_stat_fd),
        ]
        try:
            proc_seal = subprocess.Popen(
                seal_cmd,
                pass_fds=(r_seal_fd, w_stat_fd),
                stdin=subprocess.DEVNULL,
                start_new_session=True,
                close_fds=True,
                umask=0o077,
            )
        except BaseException:
            for fd in (r_seal_fd, w_seal_fd, r_stat_fd, w_stat_fd):
                try:
                    os.close(fd)
                except OSError:
                    pass
            raise
        with self._state_lock:
            slot.seal_pid = proc_seal.pid
            poisoned_during_spawn = self.poisoned
        if poisoned_during_spawn:
            # The drain's snapshot may have been taken between the check above and this registration; it never saw this pid.
            try:
                os.killpg(proc_seal.pid, signal.SIGKILL)
            except OSError:
                pass
            for fd in (r_seal_fd, w_seal_fd, r_stat_fd, w_stat_fd):
                try:
                    os.close(fd)
                except OSError:
                    pass
            try:
                proc_seal.wait(timeout=30.0)
            except subprocess.TimeoutExpired:
                pass
            with self._state_lock:
                slot.seal_pid = None
            raise BatchSupervisorError("worker_vllm_failed")
        os.close(r_seal_fd)
        os.close(w_stat_fd)
        meta_doc = {
            "attempt_id": slot.attempt_id,
            "item": dict(slot.item),
            "sealer_context": dict(slot.sealer_context),
        }

        def _feed_binary() -> None:
            try:
                _write_binary_seed_ipc_frame(w_seal_fd, slot.seed_buf, meta_doc, timeout_s=30.0)
            except Exception:
                pass

        writer = threading.Thread(target=_feed_binary, name=f"tl-pool-seal-{slot.job_id}", daemon=True)
        writer.start()
        try:
            chunks: list[bytes] = []
            status_deadline = time.monotonic() + self._seal_status_timeout_s
            try:
                while True:
                    remaining = status_deadline - time.monotonic()
                    if remaining <= 0.0:
                        # A seal that never reports must not hold the slot (and the signing seed) forever.
                        try:
                            os.killpg(proc_seal.pid, signal.SIGKILL)
                        except OSError:
                            pass
                        try:
                            proc_seal.wait(timeout=30.0)
                        except subprocess.TimeoutExpired:
                            pass
                        raise BatchSupervisorError("worker_seal_failed")
                    ready, _w, _x = select.select([r_stat_fd], [], [], min(remaining, 1.0))
                    if not ready:
                        continue
                    chunk = os.read(r_stat_fd, 4096)
                    if not chunk:
                        break
                    chunks.append(chunk)
            finally:
                try:
                    os.close(r_stat_fd)
                except OSError:
                    pass
                writer.join(timeout=35.0)
            rc = proc_seal.wait(timeout=30.0)
        finally:
            with self._state_lock:
                slot.seal_pid = None
        raw_stat = b"".join(chunks).decode("utf-8", errors="replace").strip()
        parsed_stat: dict[str, Any] = {}
        if raw_stat:
            try:
                loaded = json.loads(raw_stat.splitlines()[-1])
                if isinstance(loaded, dict):
                    parsed_stat = loaded
            except Exception:
                pass
        if rc != 0 or parsed_stat.get("status") != "completed":
            raise BatchSupervisorError(str(parsed_stat.get("failure_code") or "worker_seal_failed"))
        return parsed_stat

    def _execute_active_slot(self, slot: _ActivePoolSlot, proxy_token: str) -> dict[str, Any]:
        """Run extraction, zero-PII shared-pool telemetry, sealing, scrub, and signed slot-done."""
        jid = slot.job_id
        jdir = self.jobs_root / jid
        outcome = "failed"
        failure_code: str | None = None
        result: dict[str, Any] = {"job_id": jid, "status": "failed"}
        closed: bool | None = None

        def retire_proxy() -> bool:
            try:
                ok = slot.proxy.close(require_idle=self.rolling_pool) is True
            except Exception:
                ok = False
            if not ok:
                self._trigger_poison_drain("slot_proxy_retirement_failed")
            return ok

        try:
            hard_timeout = self._compute_job_hard_timeout()
            extract_started = time.monotonic()
            try:
                out_dir, dial_render_status, dial_render_error = self._run_pool_extraction_for_slot(
                    slot, proxy_token, hard_timeout
                )
                extract_seconds = round(time.monotonic() - extract_started, 2)
            finally:
                usage_stats = slot.proxy.usage_snapshot()
                closed = retire_proxy()
                if not closed:
                    raise BatchSupervisorError("slot_proxy_retirement_failed")

            if int(usage_stats.get("proxy_429_errors") or 0) > 0:
                raise BatchSupervisorError("job_request_budget_exhausted")

            out_dir = _resolve_confined_job_out_dir(
                self.jobs_root, jid, candidate=out_dir, allow_work_root=False
            )
            # ALWAYS force engine_metrics_ok=False and strip_latency_percentiles=True in shared_pool mode
            # even when len(active_slots) == 1 (prevents cross-wave / solo-wave timing leakage). The machine-wide prefix-cache
            # counters ARE reported, in every mode: they are the model server's own, for everyone on this machine.
            stage_tel = read_sanitized_stage_telemetry(
                jdir / "work" / STAGE_TELEMETRY_FILENAME,
                strip_latency_percentiles=True,
            )
            telemetry_doc: dict[str, Any] = {
                "schema_version": THREADLINE_COMPAT_DOMAIN.telemetry_schema_version,
                "batch_size": 1,
                "per_job_workers": DEFAULT_POOL_PER_JOB_WORKERS,
                "extract_seconds": extract_seconds,
                "dial_render_status": dial_render_status,
                **({"dial_render_error": dial_render_error} if dial_render_error else {}),
                **usage_stats,
                **stage_tel,
            }
            machine_cache = _scrape_vllm_prefix_cache_metrics(
                None if self._vllm_http_transport is not None else self.supervisor_uds,
                upstream_transport=self._vllm_http_transport,
                api_key=self._vllm_api_key,
            )
            if machine_cache is not None:
                telemetry_doc["vllm_prefix_cache"] = _public_metrics(machine_cache)
            probe_doc = self._vllm_meta.get("prefix_cache_probe")
            if isinstance(probe_doc, Mapping):
                telemetry_doc["prefix_cache_probe"] = dict(probe_doc)
            write_private_bytes(out_dir / "telemetry.json", canonical_json(telemetry_doc))

            seal_res = self._run_pool_seal_for_slot(slot, out_dir)
            outcome = "completed"
            result = dict(seal_res)
        except Exception as exc:
            if self.poisoned or not self.vllm_healthy:
                failure_code = "worker_vllm_failed"
            else:
                failure_code = _classify_phase2_failure(exc)
                if "seal" in str(exc).lower() or "upload" in str(exc).lower():
                    failure_code = _classify_phase3_failure(exc)
            # NEVER attach vLLM log tails to per-job failure reports!
            log.error("pool_slot_failed job_id=%s code=%s exc=%s", jid, failure_code, type(exc).__name__)
            _report_job_failure(
                self._scheduler_call,
                job_id=jid,
                attempt_id=slot.attempt_id,
                failure_code=failure_code,
            )
            result = {"job_id": jid, "status": "failed", "failure_code": failure_code}
        finally:
            if closed is None:
                closed = retire_proxy()
            _zeroize_and_munlock(slot.seed_buf)
            scrubbed = self._scrub_departure(jid)
            if closed and scrubbed:
                self._finish_clean_slot(slot, outcome, failure_code)
        return result

    def _finish_clean_slot(self, slot: _ActivePoolSlot, outcome: str, failure_code: str | None) -> None:
        jid = slot.job_id
        with self._state_lock:
            slot_generation = self.generation
            self._active_slots.pop(jid, None)
            tracker = self._batch_trackers.get(slot.batch_id)
            if tracker is not None:
                tracker.pending_jobs.discard(jid)
                if failure_code is not None:
                    tracker.job_failures[jid] = failure_code
        self._send_slot_done(
            job_id=jid,
            batch_id=slot.batch_id,
            attempt_id=slot.attempt_id,
            outcome=outcome,
            generation=slot_generation,
        )
        self._maybe_notify_pool_batch_complete(slot.batch_id)
        self._slot_done_event.set()

    def _perform_warm_rollover(self) -> None:
        """Warm in-VM generation rollover when ``len(active_slots) == 0``."""
        with self._state_lock:
            if self._active_slots:
                return
            self._phase = "rollover"

        self._health_gate.clear()
        with self._health_probe_lock:
            try:
                # 1. Kill & reap vLLM process group.
                self._stop_vllm_generation(force_kill=False)

                # 2. Sweep & SIGKILL all non-parent same-UID PIDs.
                exclude_pids = {os.getpid(), os.getppid(), 1}
                if self._orphan_sweep_fn is not None:
                    self._orphan_sweep_fn(exclude_pids)
                else:
                    _sweep_and_kill_same_uid_pids(
                        exclude_pids=exclude_pids,
                        proc_root=self._proc_root,
                    )

                # 3. Scrub all UID-writable job paths, fail-closed wipe MODEL_SERVER_SCRATCH so a
                # compromised gen N vLLM cannot leave symlinks/files for gen N+1, and truncate log.
                if self.jobs_root.exists():
                    secure_scrub_tree(self.jobs_root)
                self.jobs_root.mkdir(parents=True, mode=0o700, exist_ok=True)
                _clear_dir_fail_closed(MODEL_SERVER_SCRATCH)
                self.runtime_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
                if self.vllm_log_path.is_file() and not self.vllm_log_path.is_symlink():
                    try:
                        with self.vllm_log_path.open("r+b") as fh:
                            fh.truncate(0)
                    except OSError:
                        pass

                # 4. Restart & smoke fresh vLLM with brand-new VLLM_API_KEY.
                self._start_vllm_generation()
                with self._state_lock:
                    self.generation += 1
                    self.gen_tenant_ids.clear()
                    self.rollover_requested = False
                    self._consecutive_health_failures = 0
                    self._health_failing_since = None
                    self._phase = "ready"
                log.info("pool_warm_rollover_complete worker_id=%s generation=%d", self.worker_id, self.generation)
            except Exception as exc:
                log.error("pool_warm_rollover_failed worker_id=%s exc=%s", self.worker_id, type(exc).__name__)
                self._trigger_poison_drain("rollover_vllm_failed")
            finally:
                if self.vllm_healthy and not self.poisoned:
                    self._health_gate.set()

    def _abort_active_slots_on_poison(self) -> None:
        with self._state_lock:
            slots = list(self._active_slots.values())
        for slot in slots:
            # The seal subprocess holds the job's signing seed; both children are session leaders, so the process group is the pid.
            with self._state_lock:
                doomed = [pid for pid in (slot.extract_pid, slot.seal_pid) if pid]
            for pid in doomed:
                try:
                    os.killpg(pid, signal.SIGKILL)
                except OSError:
                    pass
            try:
                slot.proxy.close()
            except Exception:
                pass
        for slot in slots:
            if slot.future is not None:
                try:
                    slot.future.result(timeout=30.0)
                except Exception:
                    pass

    def _finish_running_builds(self) -> bool:
        """Wait until no build is left, with the heartbeat and health threads still running: without heartbeats the scheduler takes the VM for
        lost, fails its builds and deletes it. The ordinary exits get here with no build; an error that ended the claim loop may not.
        False when the builds must be aborted instead: a poisoned worker, a dead model server, or the VM's own deadline has passed."""
        while True:
            with self._state_lock:
                if self.poisoned or not self.vllm_healthy:
                    return False
                if not self._active_slots:
                    return True
                self._phase = "draining"
                time_left = float(self.vm_deadline_unix) - float(self._clock())
            if time_left <= 0:
                return False
            self._slot_done_event.wait(timeout=min(time_left, max(0.05, self._claim_poll_interval_s)))
            self._slot_done_event.clear()

    def _call_shutdown(self, reason: str) -> None:
        with self._state_lock:
            remaining = sorted(self._active_slots.keys())
        body = {"reason": reason, "active_job_ids": remaining}
        for attempt in range(5):
            try:
                resp = self._scheduler_call(
                    "POST",
                    f"/v1/teegen/workers/{self.worker_id}/shutdown",
                    timeout=30.0,
                    json_body=body,
                )
                if 200 <= resp.status_code < 300 or resp.status_code == 404:
                    return
                if 400 <= resp.status_code < 500 and resp.status_code != 429:
                    return
            except Exception:
                pass
            if attempt < 4:
                self._sleep(min(5.0, float(1 << attempt)))

    @staticmethod
    def _read_claim_reply(resp: httpx.Response) -> dict[str, Any]:
        """The scheduler's claim reply, with the type of every field the worker uses checked. Raises on anything else."""
        doc = resp.json()
        if not isinstance(doc, dict):
            raise BatchSupervisorError("claim reply is not an object")
        for key, types in (
            ("action", (str,)), ("drain_reason", (str,)), ("vm_deadline_unix", (int,)), ("poll_after_seconds", (int, float)),
        ):
            if doc.get(key) is not None and type(doc[key]) not in types:
                raise BatchSupervisorError(f"claim reply {key} has the wrong type")
        float(doc.get("vm_deadline_unix") or 0)      # raises for an integer that no float can hold, which would end the claim loop
        if not 0 <= float(doc.get("poll_after_seconds") or 0) < math.inf:      # false for NaN too
            raise BatchSupervisorError("claim reply poll_after_seconds is not a duration")
        if doc.get("action") == "run_claim":
            for key in ("claim_id", "batch_id", "attempt_id"):
                _validate_safe_id(doc.get(key), key)
            job_ids = doc.get("job_ids")
            if not isinstance(job_ids, list) or not job_ids:
                raise BatchSupervisorError("claim reply names no jobs")
            if len({_validate_safe_id(jid, "job_id") for jid in job_ids}) != len(job_ids):
                raise BatchSupervisorError("claim reply names a job twice")
        return doc

    def run(self) -> int:
        """Main warm-pool lifecycle: harden -> verify weights -> boot vLLM -> register -> claim/swap/rollover -> shutdown."""
        harden_process(fail_closed=self._fail_closed_hardening, no_new_privs=True)
        strip_proxy_env_in_place()
        install_logging_policy(("gen_perimeter",))
        os.umask(0o077)

        self.pool_root.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.runtime_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.jobs_root.mkdir(parents=True, mode=0o700, exist_ok=True)
        self._executor = ThreadPoolExecutor(max_workers=max(4, self.capacity_slots + 2))
        registered = False
        startup_reason: str | None = None

        try:
            try:
                self._cached_runtime = _load_runtime_once(
                    self.runtime_manifest_path,
                    self.weights_dir,
                    runtime_dir=self.artifacts_dir,
                    closed_code_archive=self.closed_code_archive,
                    artifacts_gcs_prefix=self._artifacts_gcs_prefix,
                    metadata_transport=self._metadata_transport,
                    gcs_transport=self._gcs_transport,
                )
                if (
                    self._run_extraction_fn is None
                    and self._vllm_http_transport is None
                    and self._cached_runtime.closed_code_archive is None
                ):
                    raise BatchSupervisorError("closed_code_archive required before registering production pool worker")
            except Exception as exc:
                startup_reason = "worker_artifacts_failed"
                log.error(
                    "pool_artifacts_failed worker_id=%s reason=%s exc=%s",
                    self.worker_id,
                    startup_reason,
                    type(exc).__name__,
                )
                raise
            try:
                self._start_vllm_generation()
            except Exception as exc:
                startup_reason = _classify_vllm_startup_failure(exc, self.vllm_log_path)      # now: the log is scrubbed below
                log.error("pool_vllm_startup_failed worker_id=%s reason=%s exc=%s", self.worker_id, startup_reason, type(exc).__name__)
                raise
            self._register_with_scheduler()
            registered = True
            with self._state_lock:
                self._phase = "ready"

            self._hb_thread = threading.Thread(
                target=self._heartbeat_loop,
                name="tl-pool-heartbeat",
                daemon=True,
            )
            self._hb_thread.start()
            self._health_thread = threading.Thread(
                target=self._health_probe_loop,
                name="tl-pool-health",
                daemon=True,
            )
            self._health_thread.start()

            malformed_claims = 0
            drain_known = False      # the scheduler itself has told this worker to drain
            while True:
                with self._state_lock:
                    poisoned = self.poisoned or not self.vllm_healthy
                    draining = self.should_drain
                    want_rollover = self.rollover_requested
                    active_count = len(self._active_slots)
                    free_slots = max(0, self.capacity_slots - active_count)
                    deadline_remaining = float(self.vm_deadline_unix) - float(self._clock())
                    active_ids = sorted(self._active_slots.keys())
                    gen = self.generation
                    gen_tenants = sorted(self.gen_tenant_ids)
                    ack_id = self.ack_claim_id

                if poisoned:
                    break

                if draining:
                    with self._state_lock:
                        self._phase = "draining"
                    if active_count == 0:
                        break
                elif want_rollover:
                    if active_count == 0:
                        self._perform_warm_rollover()
                    else:
                        self._slot_done_event.wait(timeout=max(0.05, self._claim_poll_interval_s))
                        self._slot_done_event.clear()
                    continue
                elif deadline_remaining <= self._seal_margin_s:
                    self._trigger_drain("vm_deadline_approaching")
                    continue

                # A worker that drains on its own goes on asking, with no slot to offer, until the scheduler says drain too. That is how the
                # scheduler settles a claim whose end it never heard of: otherwise that person would wait until the running builds are done.
                nothing_to_ask = drain_known if draining else free_slots == 0
                if nothing_to_ask:
                    self._slot_done_event.wait(timeout=max(0.05, self._claim_poll_interval_s))
                    self._slot_done_event.clear()
                    continue

                try:
                    c_resp = self._scheduler_call(
                        "POST",
                        f"/v1/teegen/workers/{self.worker_id}/claim",
                        timeout=30.0,
                        json_body={
                            "active_job_ids": active_ids,
                            "free_slots": 0 if draining else free_slots,
                            "generation": gen,
                            "gen_tenant_ids": gen_tenants,
                            "vllm_healthy": True,
                            "want_rollover": False,
                            "ack_claim_id": ack_id,
                        },
                    )
                except Exception:
                    self._slot_done_event.wait(timeout=max(0.05, self._claim_poll_interval_s))
                    self._slot_done_event.clear()
                    continue

                if c_resp.status_code != 200:
                    if c_resp.status_code in (404, 409, 410):
                        self._trigger_drain(f"claim_rejected_{c_resp.status_code}")
                        drain_known = True
                        continue
                    self._slot_done_event.wait(timeout=max(0.05, self._claim_poll_interval_s))
                    self._slot_done_event.clear()
                    continue

                try:
                    claim_doc = self._read_claim_reply(c_resp)
                except Exception as exc:
                    # A failed poll: ask again. If the reply held a claim, the scheduler keeps it pending and hands it out again.
                    malformed_claims += 1
                    log.error("pool_claim_reply_malformed worker_id=%s count=%d exc=%s", self.worker_id, malformed_claims, type(exc).__name__)
                    # While builds are running the VM is not idle, and asking on costs nothing.
                    if malformed_claims >= DEFAULT_POOL_MAX_MALFORMED_CLAIMS and active_count == 0:
                        self._trigger_drain("claim_reply_malformed")
                        continue
                    self._slot_done_event.wait(timeout=max(0.05, self._claim_poll_interval_s))
                    self._slot_done_event.clear()
                    continue
                malformed_claims = 0
                if isinstance(claim_doc.get("vm_deadline_unix"), int):
                    with self._state_lock:
                        self.vm_deadline_unix = int(claim_doc["vm_deadline_unix"])
                action = str(claim_doc.get("action") or "wait")
                if action == "run_claim":
                    try:
                        self._run_claim_swap(claim_doc, refuse=draining)
                    except Exception as exc:
                        # The swap settles its own errors; one that got out leaves the claim in doubt, so take nobody new.
                        log.error("pool_claim_swap_escaped worker_id=%s exc=%s", self.worker_id, type(exc).__name__)
                        self._trigger_drain("claim_swap_error")
                        self._slot_done_event.clear()          # the scheduler hands the claim out again: do not spin if the error stays
                        self._slot_done_event.wait(timeout=max(0.05, self._claim_poll_interval_s))
                elif action == "rollover" and not draining:
                    with self._state_lock:
                        self.rollover_requested = True
                elif action == "drain":
                    self._trigger_drain(str(claim_doc.get("drain_reason") or "scheduler_drain"))
                    drain_known = True
                else:
                    poll_s = float(claim_doc.get("poll_after_seconds") or self._claim_poll_interval_s)
                    self._slot_done_event.wait(timeout=max(0.01, min(poll_s, 30.0)))
                    self._slot_done_event.clear()

            return 1 if (self.poisoned or not self.vllm_healthy) else 0
        except Exception as exc:
            log.error("pool_run_error worker_id=%s registered=%s exc=%s", self.worker_id, registered, type(exc).__name__)
            if registered:
                self._trigger_drain("claim_loop_error")
            raise
        finally:
            builds_finished = self._finish_running_builds()
            with self._state_lock:
                self._phase = "shutdown"
            self._stop_threads.set()
            self._health_gate.clear()
            if self._health_thread is not None:
                self._health_thread.join(timeout=2.0)
            if self._hb_thread is not None:
                self._hb_thread.join(timeout=2.0)
            if not builds_finished:
                self._abort_active_slots_on_poison()
            if self._executor is not None:
                self._executor.shutdown(wait=True, cancel_futures=False)
                self._executor = None
            self._stop_vllm_generation(force_kill=(self.poisoned or not self.vllm_healthy))
            with self._state_lock:
                for slot in list(self._active_slots.values()):
                    _zeroize_and_munlock(slot.seed_buf)
                self._active_slots.clear()
                final_reason = self.drain_reason or ("poison_shutdown" if self.poisoned else "clean_exit")
            _zeroize_and_munlock(self._boot_ed_seed_buf)
            self._boot_ed_priv = None
            try:
                if self.pool_root.exists():
                    secure_scrub_tree(self.pool_root)
            except Exception:
                pass
            if registered:
                self._call_shutdown(final_reason)
            elif startup_reason is not None:      # the scheduler deletes the VM now, not when its registration time is over
                self._call_shutdown(startup_reason)


def orchestrate_pool_worker(
    *,
    metadata_transport: httpx.BaseTransport | None = None,
    scheduler_transport: httpx.BaseTransport | None = None,
    vllm_http_transport: httpx.BaseTransport | None = None,
    pool_root_dir: Path | None = None,
    runtime_manifest_path: Path | None = None,
    weights_dir: Path | None = None,
    supervisor_uds: str = SUPERVISOR_VLLM_UDS,
    fail_closed_hardening: bool = True,
    **kwargs: Any,
) -> int:
    """Top-level entrypoint for ``tl-worker-mode == 'shared_pool'`` Confidential H100 workers."""
    target = discover_worker_target(metadata_transport=metadata_transport)
    if target is None:
        raise BatchSupervisorError("tl-worker-mode=shared_pool metadata not present")
    worker = PoolWorker(
        worker_id=target.worker_id,
        scheduler_url=target.scheduler_url,
        pool_root_dir=pool_root_dir or Path(os.environ.get("TL_POOL_ROOT", str(DEFAULT_POOL_ROOT_DIR))),
        supervisor_uds=supervisor_uds,
        runtime_manifest_path=runtime_manifest_path,
        weights_dir=weights_dir,
        max_run_seconds=target.max_run_seconds,
        metadata_transport=metadata_transport,
        scheduler_transport=scheduler_transport,
        vllm_http_transport=vllm_http_transport,
        fail_closed_hardening=fail_closed_hardening,
        **kwargs,
    )
    return worker.run()


def _phase_main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Batch supervisor phase subprocess")
    parser.add_argument("--phase", type=int, choices=(1, 2, 3))
    parser.add_argument("--phase1-pool-release", action="store_true")
    parser.add_argument("--prework-path", default=None)
    parser.add_argument("--pool-state-path", default=None)
    parser.add_argument("--go-in-fd", type=int, default=None)
    parser.add_argument("--ready-out-fd", type=int, default=None)
    parser.add_argument("--ipc-out-fd", type=int, default=None)
    parser.add_argument("--proc-root", default=None)
    parser.add_argument("--launcher-socket", default=None)
    parser.add_argument("--oidc-timeout", type=float, default=DEFAULT_POOL_OIDC_TIMEOUT_SECONDS)
    parser.add_argument("--connect-timeout", type=float, default=DEFAULT_POOL_RELEASE_CONNECT_TIMEOUT_SECONDS)
    parser.add_argument("--read-timeout", type=float, default=DEFAULT_POOL_RELEASE_READ_TIMEOUT_SECONDS)
    parser.add_argument("--no-fail-closed-hardening", action="store_true")
    parser.add_argument("--binary-seed-ipc", action="store_true")
    parser.add_argument("--batch-id")
    parser.add_argument("--scheduler-url")
    parser.add_argument("--single-tenant-only", action="store_true")
    parser.add_argument("--framed-ipc", action="store_true")
    parser.add_argument("--seed-out-fd", type=int, default=None)
    parser.add_argument("--seed-in-fd", type=int, default=None)
    parser.add_argument("--done-out-fd", type=int, default=None)
    parser.add_argument("--status-out-fd", type=int, default=None)
    parser.add_argument("--reuse-vllm-uds", default=None)
    parser.add_argument("--seal-job")
    parser.add_argument("--batch-root")
    parser.add_argument("--runtime-manifest")
    parser.add_argument("--weights-dir")
    parser.add_argument("--closed-code-archive", default=None)
    parser.add_argument("--runtime-dir", default=None)
    parser.add_argument("--preverified-runtime-fd", type=int, default=None)
    parser.add_argument("--phase1-failure-code", default=None)
    parser.add_argument("--fallback-attempt-id", default=None)
    parser.add_argument("--fallback-job-id", action="append", default=[])
    parser.add_argument("--complete-ack-path", default=None)
    args = parser.parse_args(argv)
    ignore_recipe_env()   # One recipe; no variable of the environment changes a setting (the children inherit the cleaned one)
    if args.phase1_pool_release:
        if not args.prework_path or not args.pool_state_path or not args.scheduler_url:
            parser.error("--phase1-pool-release requires --prework-path, --pool-state-path, and --scheduler-url")
        prework = json.loads(Path(args.prework_path).read_text(encoding="utf-8"))
        pool_state = json.loads(Path(args.pool_state_path).read_text(encoding="utf-8"))
        rc, _meta = run_pool_phase1_release(
            prework=prework,
            scheduler_url=args.scheduler_url,
            worker_pool_state=pool_state,
            go_in_fd=args.go_in_fd,
            ready_out_fd=args.ready_out_fd,
            ipc_out_fd=args.ipc_out_fd,
            fail_closed_hardening=not args.no_fail_closed_hardening,
            proc_root=Path(args.proc_root) if args.proc_root else Path("/proc"),
            launcher_socket=args.launcher_socket or LAUNCHER_SOCKET,
            oidc_timeout_s=args.oidc_timeout,
            connect_timeout_s=args.connect_timeout,
            read_timeout_s=args.read_timeout,
        )
        return rc
    if args.seal_job:
        if not args.scheduler_url or not args.batch_root:
            parser.error("--seal-job requires --scheduler-url and --batch-root")
        return _seal_job_child_main(args)
    if args.phase is None or not args.batch_id or not args.scheduler_url:
        parser.error("--phase, --batch-id and --scheduler-url are required")
    root = Path(args.batch_root or os.environ.get("TL_BATCH_ROOT", "/tmp/tl-batch"))
    rm_path = Path(args.runtime_manifest) if args.runtime_manifest else None
    w_dir = Path(args.weights_dir) if args.weights_dir else None
    cc_archive = Path(args.closed_code_archive) if args.closed_code_archive else None
    rt_dir = Path(args.runtime_dir) if args.runtime_dir else None
    if args.phase == 1:
        preverified: dict[str, Any] | None = None
        if args.preverified_runtime_fd is not None:
            with os.fdopen(args.preverified_runtime_fd, "rb") as pv_fh:
                preverified = json.loads(pv_fh.read().decode("utf-8"))
        run_batch_phase1(
            batch_id=args.batch_id,
            scheduler_url=args.scheduler_url,
            batch_root_dir=root,
            runtime_manifest_path=rm_path,
            weights_dir=w_dir,
            closed_code_archive=cc_archive,
            runtime_dir=rt_dir,
            preverified_runtime=preverified,
            fail_closed_hardening=True,
            allow_multi_tenant=not args.single_tenant_only,
            seed_out_fd=args.seed_out_fd,
            framed_ipc_out=args.framed_ipc,
        )
        return 0
    if args.phase == 2:
        run_batch_phase2(
            batch_root_dir=root,
            reuse_vllm_uds=args.reuse_vllm_uds,
            runtime_manifest_path=rm_path,
            weights_dir=w_dir,
            closed_code_archive=cc_archive,
            batch_id=args.batch_id,
            scheduler_url=args.scheduler_url,
            fail_closed_hardening=True,
            done_out_fd=args.done_out_fd,
        )
        return 0
    res = run_batch_phase3(
        batch_id=args.batch_id,
        scheduler_url=args.scheduler_url,
        batch_root_dir=root,
        fail_closed_hardening=True,
        seed_in_fd=args.seed_in_fd,
        default_failure_code=args.phase1_failure_code,
        fallback_attempt_id=args.fallback_attempt_id,
        fallback_job_ids=args.fallback_job_id,
        complete_ack_path=Path(args.complete_ack_path) if args.complete_ack_path else None,
    )
    failed = [j for j, doc in res["jobs"].items() if doc.get("status") != "completed"]
    return 0 if (not failed and res.get("complete_acked", False)) else 1


if __name__ == "__main__":
    raise SystemExit(_phase_main())
