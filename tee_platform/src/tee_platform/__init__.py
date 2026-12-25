"""Reusable TEE Batch Platform package."""
from __future__ import annotations

from typing import Any

from .core.contracts import (
    PROTOCOL_VERSION,
    ArtifactSchema,
    JobExecutionContext,
    ModelSpec,
    VLLMLaunchSpec,
    WorkloadPlugin,
    load_model_spec,
    load_workload_plugin,
)

_CLIENT_EXPORTS = frozenset(
    {
        "AttestedBrokerSession",
        "BrokerPins",
        "SubmittedJobHandle",
        "TEEBatchClient",
        "TEEClientError",
    }
)
_CRYPTO_EXPORTS = frozenset(
    {
        "DEFAULT_DOMAIN_SPEC",
        "THREADLINE_COMPAT_DOMAIN",
        "AttestationDomainSpec",
        "DecryptedOutputs",
        "DomainPreset",
        "KeyReleasePayload",
        "ParkGrantPayload",
        "SealedAttemptBundle",
        "resolve_domain_spec",
    }
)


def __getattr__(name: str) -> Any:
    if name in _CLIENT_EXPORTS:
        from .tools import client

        return getattr(client, name)
    if name in _CRYPTO_EXPORTS:
        from .core import crypto

        return getattr(crypto, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "ArtifactSchema",
    "AttestationDomainSpec",
    "AttestedBrokerSession",
    "BrokerPins",
    "DEFAULT_DOMAIN_SPEC",
    "DecryptedOutputs",
    "DomainPreset",
    "JobExecutionContext",
    "KeyReleasePayload",
    "ModelSpec",
    "PROTOCOL_VERSION",
    "ParkGrantPayload",
    "SealedAttemptBundle",
    "SubmittedJobHandle",
    "TEEBatchClient",
    "TEEClientError",
    "THREADLINE_COMPAT_DOMAIN",
    "VLLMLaunchSpec",
    "WorkloadPlugin",
    "load_model_spec",
    "load_workload_plugin",
    "resolve_domain_spec",
]
