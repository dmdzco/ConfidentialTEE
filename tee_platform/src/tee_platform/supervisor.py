"""Backward-compatibility re-export shim for ``tee_platform.perimeter.supervisor``."""
from __future__ import annotations

import sys

from .perimeter.supervisor import (
    BATCH_STATE_FILENAME,
    DEFAULT_VLLM_STARTUP_TIMEOUT_SECONDS,
    ISOLATION_PROFILE_SHARED_TEE,
    ISOLATION_PROFILE_SINGLE_TENANT,
    METADATA_BASE_URL,
    METADATA_HEADERS,
    SEAL_KEY_FILENAME,
    SUPERVISOR_VLLM_UDS,
    BatchSupervisorError,
    _FORBIDDEN_ENDPOINT_ENV_VARS,
    _LOOPBACK_HOSTS,
    _SAFE_ID_RE,
    _SHA256_DIGEST_RE,
    _assert_local_vllm_uds_only,
    _discover_image_digest,
    _make_scheduler_client,
    _metadata_get,
    _request_batch_oidc_token,
    _validate_safe_id,
    _validate_scheduler_url,
    discover_batch_target,
    fetch_scheduler_identity_token,
    log,
    main,
    orchestrate_batch,
    resolve_model_spec,
    resolve_workload_plugin,
    run_batch_phase1,
    run_batch_phase2,
    run_batch_phase3,
    run_batch_supervisor,
    verify_runtime_and_weights,
)

__all__ = [
    "BATCH_STATE_FILENAME",
    "BatchSupervisorError",
    "DEFAULT_VLLM_STARTUP_TIMEOUT_SECONDS",
    "ISOLATION_PROFILE_SHARED_TEE",
    "ISOLATION_PROFILE_SINGLE_TENANT",
    "METADATA_BASE_URL",
    "METADATA_HEADERS",
    "SEAL_KEY_FILENAME",
    "SUPERVISOR_VLLM_UDS",
    "discover_batch_target",
    "fetch_scheduler_identity_token",
    "main",
    "orchestrate_batch",
    "resolve_model_spec",
    "resolve_workload_plugin",
    "run_batch_phase1",
    "run_batch_phase2",
    "run_batch_phase3",
    "run_batch_supervisor",
    "verify_runtime_and_weights",
]

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
