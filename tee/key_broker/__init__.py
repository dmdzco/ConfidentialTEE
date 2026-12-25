"""CPU-TDX Key-Broker package for fire-and-forget multi-user batch key release."""
from .protocol import (
    BATCH_WORKER_AUDIENCE,
    BROKER_AUDIENCE_V2,
    COBATCH_MODE,
    KeyBrokerProtocolError,
    ParkGrantPayload,
    compute_batch_commitment,
    compute_batch_worker_eat_nonces,
    compute_broker_eat_nonces_v2,
    broker_identity_sha256_hex,
    sign_park_grant,
    verify_release_receipt_v2,
    open_broker_job_release,
    open_park_grant,
    park_grant_aad,
    seal_broker_job_release,
    seal_park_grant,
    sign_broker_message,
    verify_broker_message,
)

__all__ = [
    "BATCH_WORKER_AUDIENCE",
    "BROKER_AUDIENCE_V2",
    "COBATCH_MODE",
    "KeyBrokerProtocolError",
    "ParkGrantPayload",
    "compute_batch_commitment",
    "compute_batch_worker_eat_nonces",
    "compute_broker_eat_nonces_v2",
    "broker_identity_sha256_hex",
    "sign_park_grant",
    "verify_release_receipt_v2",
    "open_broker_job_release",
    "open_park_grant",
    "park_grant_aad",
    "seal_broker_job_release",
    "seal_park_grant",
    "sign_broker_message",
    "verify_broker_message",
]

try:
    from .state import (
        BatchConflictError,
        BrokerKeyStore,
        BrokerStateError,
        CapacityLimitError,
        GrantConflictError,
    )
    from .verifier import (
        BrokerAttestationError,
        BrokerPolicyStore,
        ConfidentialSpaceVerifier,
        VerifiedBatchWorkerEvidence,
        VerifiedReleasePolicy,
    )
    __all__.extend([
        "BatchConflictError",
        "BrokerAttestationError",
        "BrokerKeyStore",
        "BrokerPolicyStore",
        "BrokerStateError",
        "CapacityLimitError",
        "ConfidentialSpaceVerifier",
        "GrantConflictError",
        "VerifiedBatchWorkerEvidence",
        "VerifiedReleasePolicy",
    ])
except ModuleNotFoundError:
    # H100 worker containers ship only `protocol.py` (no Key-Broker server deps).
    pass
