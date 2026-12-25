"""Backward-compatibility re-export shim for ``tee_platform.perimeter.vllm``."""
from __future__ import annotations

from .perimeter.vllm import (
    MANDATORY_VLLM_ENV,
    JobScopedVLLMProxy,
    VLLMConfigError,
    VLLMRuntimeError,
    _LOOPBACK_HOSTS,
    _UnixThreadingHTTPServer,
    _make_vllm_client,
    build_vllm_command,
    build_vllm_env,
    launch_vllm,
    run_vllm_structured_smoke,
    scrape_vllm_prefix_cache_metrics,
    validate_vllm_launch_spec,
    wait_for_vllm_ready,
)

__all__ = [
    "JobScopedVLLMProxy",
    "MANDATORY_VLLM_ENV",
    "VLLMConfigError",
    "VLLMRuntimeError",
    "build_vllm_command",
    "build_vllm_env",
    "launch_vllm",
    "run_vllm_structured_smoke",
    "scrape_vllm_prefix_cache_metrics",
    "validate_vllm_launch_spec",
    "wait_for_vllm_ready",
]
