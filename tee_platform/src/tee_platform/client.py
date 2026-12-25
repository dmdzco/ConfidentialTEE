"""Backward-compatibility re-export shim for ``tee_platform.tools.client``."""
from __future__ import annotations

from .tools.client import (
    AttestedBrokerSession,
    BrokerPins,
    SubmittedJobHandle,
    TEEBatchClient,
    TEEClientError,
)

__all__ = [
    "AttestedBrokerSession",
    "BrokerPins",
    "SubmittedJobHandle",
    "TEEBatchClient",
    "TEEClientError",
]
