"""Backward-compatibility re-export shim for ``tee_platform.core.contracts``."""
from __future__ import annotations

from .core.contracts import (
    PROTOCOL_VERSION,
    ArtifactSchema,
    JobExecutionContext,
    ModelSpec,
    VLLMLaunchSpec,
    WorkloadPlugin,
    _load_object_from_ref,
    _load_via_entry_point,
    load_model_spec,
    load_workload_plugin,
)

__all__ = [
    "ArtifactSchema",
    "JobExecutionContext",
    "ModelSpec",
    "PROTOCOL_VERSION",
    "VLLMLaunchSpec",
    "WorkloadPlugin",
    "load_model_spec",
    "load_workload_plugin",
]
