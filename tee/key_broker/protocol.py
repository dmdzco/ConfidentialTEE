"""Cryptographic & attestation protocol for Threadline's CPU-TDX Key-Broker.

Builds on the worker protocol (``gen_perimeter/protocol.py``):
  - Uses separate Confidential Space audiences and domain separators so
    Broker evidence and Batch H100 evidence can never be confused with direct worker evidence.
  - Reuses RFC 9180 HPKE (DHKEM_X25519_HKDF_SHA256 / HKDF_SHA256 / CHACHA20_POLY1305)
    and Ed25519 primitives from ``gen_perimeter.protocol``.
  - Never holds reusable account root keys.
"""
from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass, replace
from typing import Any, Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pyhpke import KEMKey

from gen_perimeter.protocol import (
    _FORBIDDEN_ROOT_KEY_FIELDS,
    _HEX64_RE,
    _SHA256_DIGEST_RE,
    AEAD_KEY_LEN,
    AEAD_TAG_LEN,
    ED25519_KEY_LEN,
    ED25519_SIG_LEN,
    HPKE_ENC_LEN,
    HPKE_SUITE,
    X25519_KEY_LEN,
    KeyReleasePayload,
    PerimeterProtocolError,
    _as_kem_private_key,
    _decode_b64_exact,
    _require_bytes,
    _require_hex64,
    _require_hex64_or_null,
    _require_id,
    _require_seq,
    _strict_json_loads,
    _x25519_pub_from_raw,
    canonical_json,
    encode_key_release_plaintext,
    parse_key_release_plaintext,
)

BROKER_AUDIENCE_V2 = "https://byblio.ai/threadline/attestation/key-broker/v2"
BATCH_WORKER_AUDIENCE = "https://byblio.ai/threadline/attestation/tee-gen-batch/v1"

EAT_NONCE_CHALLENGE_DOMAIN_V2 = b"threadline-gcp-broker-challenge-v2\x00"
EAT_NONCE_IDENTITY_DOMAIN_V2 = b"threadline-gcp-broker-identity-v2\x00"

BATCH_EAT_NONCE_X25519_DOMAIN = b"threadline-gcp-batch-x25519-v1\x00"
BATCH_EAT_NONCE_BIND_DOMAIN = b"threadline-gcp-batch-bind-v1\x00"

BROKER_PARK_INFO_V2_PREFIX = b"threadline-broker-park-v2\x00"
BROKER_RELEASE_INFO_PREFIX = b"threadline-broker-release-v1|"

SIG_DOMAIN_PARK_ACK = b"threadline-broker-park-ack-v1\x00"
SIG_DOMAIN_BATCH_RESERVE = b"threadline-broker-batch-reserve-v1\x00"
SIG_DOMAIN_BATCH_RELEASE = b"threadline-broker-batch-release-v1\x00"
SIG_DOMAIN_BATCH_RELEASE_V2 = b"threadline/broker-release-receipt/v2\x00"
SIG_DOMAIN_PARK_GRANT_V2 = b"threadline/park-grant-v2\x00"
SIG_DOMAIN_CHALLENGE_EXPIRED = b"threadline/broker-challenge-expired/v1\x00"
SIG_DOMAIN_WORKER_POOL_STATE = b"threadline/worker-pool-state/v1\x00"
SIG_DOMAIN_POOL_ADDENDUM_V1 = b"threadline/broker-pool-addendum/v1\x00"

PARK_GRANT_SCHEMA = "tl.park-grant/v2"
PARK_AAD_VERSION = "tl.park-aad/v2"
BROKER_IDENTITY_SCHEMA = "tl.broker-identity/v2"
RELEASE_RECEIPT_SCHEMA_V2 = "tl.broker-release-receipt/v2"
RELEASE_BATCH_SCHEMA_V2 = "tl.broker-release-batch/v2"
CHALLENGE_EXPIRED_SCHEMA = "tl.broker-challenge-expired/v1"
POOL_ADDENDUM_SCHEMA_V1 = "tl.broker-pool-addendum/v1"

VM_MODE_DISPOSABLE = "disposable"
VM_MODE_SHARED_POOL = "shared_pool"
VM_MODES = (VM_MODE_DISPOSABLE, VM_MODE_SHARED_POOL)
MAX_SUPERSEDING_RELEASES = 3
MIN_BOOT_NONCE_LEN = 32
MAX_BOOT_NONCE_LEN = 128
MIN_SHARED_GRANT_TTL_SECONDS = 3600
MIN_SHARED_REMAINING_TTL_SECONDS = 2400
ISOLATION_PROFILE_SINGLE_TENANT = "single_tenant_3phase_v1"
BATCH_LEAF_PREFIX = b"tl-batch-leaf-v1\x00"
BATCH_NODE_PREFIX = b"tl-batch-node-v1\x00"

# Attested broker co-batching posture: constant, deliberately NOT env-enabled and
# never exposed as an unattested JSON field.  Multi-tenant batches additionally need
# per-grant tenant-signed consent (``cobatch.mode == "shared_tee_v1"``).
COBATCH_MODE_SINGLE_TENANT = "single_tenant"
COBATCH_MODE_SHARED_TEE = "opt_in_shared_tee_v1"
COBATCH_MODE = COBATCH_MODE_SHARED_TEE
# An explicit policy in both the tenant signature and the broker identity.
# The broker ships independently, so the two wire codecs are tested together.
ROLLING_GRANT_MODE = "shared_tee_rolling_4x16_v1"
ROLLING_BROKER_MODE = "opt_in_shared_tee_rolling_4x16_v1"
ROLLING_SLOTS = 4
ROLLING_MEMBERS = 16
BROKER_COBATCH_MODES = (COBATCH_MODE_SINGLE_TENANT, COBATCH_MODE_SHARED_TEE, ROLLING_BROKER_MODE)
GRANT_COBATCH_MODES = ("none", "shared_tee_v1", ROLLING_GRANT_MODE)
ISOLATION_PROFILE_SHARED_TEE = "shared_tee_3phase_subproc_v1"
MAX_BROKER_BATCH_JOBS = 16
DEFAULT_BROKER_BATCH_JOBS = 16

MIN_GRANT_TTL_SECONDS = 60
MAX_GRANT_TTL_SECONDS = 86_400

_PARK_GRANT_V2_FIELDS = frozenset({
    "schema",
    "allowed_worker_image_digests",
    "allowed_worker_weights_hashes",
    "approved_worker_policy_sha256",
    "broker_boot_id",
    "broker_identity_sha256",
    "bundle_keys",
    "challenge_id",
    "client_export_pubkey",
    "cobatch",
    "grant_id",
    "input_manifest_sha256",
    "job_id",
    "max_attempts",
    "prev_manifest_hash",
    "prior_state_key",
    "seq",
    "tenant_id",
    "tenant_pub_b64",
    "tenant_sig_b64",
    "ttl_seconds",
})
_PARK_AAD_FIELDS = frozenset({
    "aad_version",
    "approved_worker_policy_sha256",
    "broker_boot_id",
    "broker_identity_sha256",
    "challenge_id",
    "cobatch",
    "grant_id",
    "job_id",
    "tenant_id",
})
_IDENTITY_FIELDS = frozenset({
    "schema",
    "boot_id",
    "hpke_pub_b64",
    "sign_pub_b64",
    "active_policy_sha256",
    "active_policy_version",
    "cobatch_mode",
    "max_grant_ttl_seconds",
})


class KeyBrokerProtocolError(ValueError):
    """Fixed-text protocol failure for Key-Broker envelopes and transcripts."""


def _rewrap(fn):
    """Map gen_perimeter validation errors onto ``KeyBrokerProtocolError`` (HTTP 400, never 500)."""

    def inner(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except PerimeterProtocolError as exc:
            raise KeyBrokerProtocolError(str(exc)) from None

    inner.__name__ = fn.__name__
    return inner


_decode_b64_exact = _rewrap(_decode_b64_exact)
_require_bytes = _rewrap(_require_bytes)
_require_hex64 = _rewrap(_require_hex64)
_require_hex64_or_null = _rewrap(_require_hex64_or_null)
_require_id = _rewrap(_require_id)
_require_seq = _rewrap(_require_seq)
_strict_json_loads = _rewrap(_strict_json_loads)


def _require_sha256_digest(val: Any, name: str) -> str:
    if not isinstance(val, str) or not _SHA256_DIGEST_RE.fullmatch(val):
        raise KeyBrokerProtocolError(f"{name} must be sha256:<64hex>")
    return val


def _require_weights_hash(val: Any, name: str) -> str:
    if not isinstance(val, str) or not (
        _SHA256_DIGEST_RE.fullmatch(val) or _HEX64_RE.fullmatch(val)
    ):
        raise KeyBrokerProtocolError(f"{name} must be sha256:<64hex> or <64hex>")
    return val


def compute_batch_commitment(
    *,
    batch_id: str,
    attempt_id: str,
    job_specs: Sequence[Mapping[str, Any]],
) -> str:
    """Compute canonical SHA-256 commitment over immutable sorted batch membership."""
    _require_id(batch_id, "batch_id")
    _require_id(attempt_id, "attempt_id")
    if not job_specs:
        raise KeyBrokerProtocolError("batch must contain at least one job")

    normalized: list[dict[str, Any]] = []
    seen_jobs: set[str] = set()
    seen_grants: set[str] = set()
    for spec in job_specs:
        jid = _require_id(spec.get("job_id"), "job_id")
        gid = _require_id(spec.get("grant_id"), "grant_id")
        tid = _require_id(spec.get("tenant_id"), "tenant_id")
        g_digest = _require_hex64(spec.get("grant_digest"), "grant_digest")
        in_sha = _require_hex64(spec.get("input_manifest_sha256"), "input_manifest_sha256")
        seq = _require_seq(spec.get("seq"))
        prev_h = _require_hex64_or_null(spec.get("prev_manifest_hash"), "prev_manifest_hash")
        if jid in seen_jobs or gid in seen_grants:
            raise KeyBrokerProtocolError("duplicate job_id or grant_id in batch commitment")
        seen_jobs.add(jid)
        seen_grants.add(gid)
        normalized.append({
            "grant_digest": g_digest,
            "grant_id": gid,
            "input_manifest_sha256": in_sha,
            "job_id": jid,
            "prev_manifest_hash": prev_h,
            "seq": seq,
            "tenant_id": tid,
        })

    normalized.sort(key=lambda entry: entry["job_id"])
    raw = canonical_json({
        "attempt_id": attempt_id,
        "batch_id": batch_id,
        "jobs": normalized,
    })
    return hashlib.sha256(raw).hexdigest()


def compute_batch_worker_eat_nonces(
    *,
    broker_nonce_32b: bytes,
    broker_boot_id: str,
    worker_x25519_pub_32b: bytes,
    worker_ed25519_pub_32b: bytes,
    batch_id: str,
    attempt_id: str,
    batch_commitment_hex: str,
    runtime_manifest_hash_hex: str,
) -> list[str]:
    """Compute ordered ``eat_nonce`` list for Batch H100 CC OIDC attestation."""
    _require_bytes(broker_nonce_32b, 32, "broker_nonce_32b")
    _require_id(broker_boot_id, "broker_boot_id")
    _require_bytes(worker_x25519_pub_32b, X25519_KEY_LEN, "worker_x25519_pub_32b")
    _require_bytes(worker_ed25519_pub_32b, ED25519_KEY_LEN, "worker_ed25519_pub_32b")
    _require_id(batch_id, "batch_id")
    _require_id(attempt_id, "attempt_id")
    _require_hex64(batch_commitment_hex, "batch_commitment_hex")
    _require_hex64(runtime_manifest_hash_hex, "runtime_manifest_hash_hex")

    n1 = hashlib.sha256(
        BATCH_EAT_NONCE_X25519_DOMAIN + broker_nonce_32b + worker_x25519_pub_32b
    ).hexdigest()
    bind_doc = canonical_json({
        "attempt_id": attempt_id,
        "batch_commitment": batch_commitment_hex,
        "batch_id": batch_id,
        "broker_boot_id": broker_boot_id,
        "runtime_manifest_hash": runtime_manifest_hash_hex,
        "worker_ed25519_pub": base64.b64encode(worker_ed25519_pub_32b).decode("ascii"),
    })
    n2 = hashlib.sha256(BATCH_EAT_NONCE_BIND_DOMAIN + broker_nonce_32b + bind_doc).hexdigest()
    return [n1, n2]


def broker_identity_doc(
    *,
    boot_id: str,
    hpke_pub_32b: bytes,
    sign_pub_32b: bytes,
    active_policy_sha256: str,
    active_policy_version: int,
    max_grant_ttl_seconds: int = MAX_GRANT_TTL_SECONDS,
    cobatch_mode: str = COBATCH_MODE,
) -> dict[str, Any]:
    """Build the canonical ``tl.broker-identity/v2`` document (attested via eat_nonce[1])."""
    _require_hex64(boot_id, "boot_id")
    _require_bytes(hpke_pub_32b, X25519_KEY_LEN, "hpke_pub_32b")
    _require_bytes(sign_pub_32b, ED25519_KEY_LEN, "sign_pub_32b")
    _require_hex64(active_policy_sha256, "active_policy_sha256")
    if type(active_policy_version) is not int or active_policy_version < 1:
        raise KeyBrokerProtocolError("active_policy_version must be a positive integer")
    if type(max_grant_ttl_seconds) is not int or max_grant_ttl_seconds < 1:
        raise KeyBrokerProtocolError("max_grant_ttl_seconds must be a positive integer")
    if cobatch_mode not in BROKER_COBATCH_MODES:
        raise KeyBrokerProtocolError("broker cobatch_mode invalid")
    return {
        "schema": BROKER_IDENTITY_SCHEMA,
        "boot_id": boot_id,
        "hpke_pub_b64": base64.b64encode(hpke_pub_32b).decode("ascii"),
        "sign_pub_b64": base64.b64encode(sign_pub_32b).decode("ascii"),
        "active_policy_sha256": active_policy_sha256,
        "active_policy_version": active_policy_version,
        "cobatch_mode": cobatch_mode,
        "max_grant_ttl_seconds": max_grant_ttl_seconds,
    }


def validate_broker_identity_doc(doc: Any) -> dict[str, Any]:
    """Strictly validate an identity document received from a Broker."""
    if not isinstance(doc, dict) or set(doc.keys()) != _IDENTITY_FIELDS:
        raise KeyBrokerProtocolError("broker identity schema mismatch")
    if doc["schema"] != BROKER_IDENTITY_SCHEMA:
        raise KeyBrokerProtocolError("broker identity schema mismatch")
    broker_identity_doc(
        boot_id=doc["boot_id"] if isinstance(doc["boot_id"], str) else "",
        hpke_pub_32b=_decode_b64_exact(doc["hpke_pub_b64"], X25519_KEY_LEN, "hpke_pub_b64"),
        sign_pub_32b=_decode_b64_exact(doc["sign_pub_b64"], ED25519_KEY_LEN, "sign_pub_b64"),
        active_policy_sha256=doc["active_policy_sha256"]
        if isinstance(doc["active_policy_sha256"], str)
        else "",
        active_policy_version=doc["active_policy_version"],
        max_grant_ttl_seconds=doc["max_grant_ttl_seconds"],
        cobatch_mode=doc["cobatch_mode"] if isinstance(doc["cobatch_mode"], str) else "",
    )
    if doc["cobatch_mode"] not in BROKER_COBATCH_MODES:
        raise KeyBrokerProtocolError("broker cobatch_mode invalid")
    return doc


def broker_identity_sha256_hex(identity_doc: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_json(dict(identity_doc))).hexdigest()


def compute_broker_eat_nonces_v2(
    *,
    client_nonce_32b: bytes,
    identity_doc: Mapping[str, Any],
) -> list[str]:
    """``eat_nonce`` list for ``key-broker/v2``: [challenge, identity]."""
    _require_bytes(client_nonce_32b, 32, "client_nonce_32b")
    validate_broker_identity_doc(dict(identity_doc))
    n0 = hashlib.sha256(EAT_NONCE_CHALLENGE_DOMAIN_V2 + client_nonce_32b).hexdigest()
    n1 = hashlib.sha256(
        EAT_NONCE_IDENTITY_DOMAIN_V2 + canonical_json(dict(identity_doc))
    ).hexdigest()
    return [n0, n1]


def normalize_cobatch(raw: Any) -> dict[str, Any]:
    """Normalize signed consent. Rolling v1 fixes four slots and 16 lifetime members."""
    if raw is None:
        return {"mode": "none", "max_tenants": 1}
    if not isinstance(raw, dict) or set(raw.keys()) != {"mode", "max_tenants"}:
        raise KeyBrokerProtocolError("cobatch schema mismatch")
    if raw["mode"] not in GRANT_COBATCH_MODES:
        raise KeyBrokerProtocolError("cobatch mode invalid")
    mt = raw["max_tenants"]
    if type(mt) is not int or not (1 <= mt <= MAX_BROKER_BATCH_JOBS):
        raise KeyBrokerProtocolError("cobatch max_tenants out of bounds")
    if raw["mode"] == ROLLING_GRANT_MODE and mt != ROLLING_SLOTS:
        raise KeyBrokerProtocolError("rolling consent requires exactly four concurrent slots")
    if raw["mode"] == "none" and mt != 1:
        raise KeyBrokerProtocolError("cobatch none requires max_tenants == 1")
    return {"mode": raw["mode"], "max_tenants": mt}


def tenant_id_from_pub(tenant_pub_32b: bytes) -> str:
    _require_bytes(tenant_pub_32b, ED25519_KEY_LEN, "tenant_pub_32b")
    return hashlib.sha256(tenant_pub_32b).hexdigest()


def park_grant_info(*, broker_identity_sha256: str, approved_worker_policy_sha256: str) -> bytes:
    _require_hex64(broker_identity_sha256, "broker_identity_sha256")
    _require_hex64(approved_worker_policy_sha256, "approved_worker_policy_sha256")
    return (
        BROKER_PARK_INFO_V2_PREFIX
        + bytes.fromhex(broker_identity_sha256)
        + bytes.fromhex(approved_worker_policy_sha256)
    )


def park_grant_aad(
    *,
    grant_id: str,
    broker_boot_id: str,
    broker_identity_sha256: str,
    challenge_id: str,
    tenant_id: str,
    job_id: str,
    approved_worker_policy_sha256: str,
    cobatch: Mapping[str, Any] | None = None,
) -> bytes:
    """Canonical ``tl.park-aad/v2`` binding Mac -> Broker park grant."""
    _require_id(grant_id, "grant_id")
    _require_hex64(broker_boot_id, "broker_boot_id")
    _require_hex64(broker_identity_sha256, "broker_identity_sha256")
    _require_id(challenge_id, "challenge_id")
    _require_hex64(tenant_id, "tenant_id")
    _require_id(job_id, "job_id")
    _require_hex64(approved_worker_policy_sha256, "approved_worker_policy_sha256")
    return canonical_json({
        "aad_version": PARK_AAD_VERSION,
        "approved_worker_policy_sha256": approved_worker_policy_sha256,
        "broker_boot_id": broker_boot_id,
        "broker_identity_sha256": broker_identity_sha256,
        "challenge_id": challenge_id,
        "cobatch": normalize_cobatch(dict(cobatch) if cobatch is not None else None),
        "grant_id": grant_id,
        "job_id": job_id,
        "tenant_id": tenant_id,
    })


def parse_park_grant_aad(aad: bytes) -> dict[str, Any]:
    """Strictly parse AAD (needed pre-decryption to derive HPKE ``info``)."""
    doc = _strict_json_loads(aad)
    if not isinstance(doc, dict) or set(doc.keys()) != _PARK_AAD_FIELDS:
        raise KeyBrokerProtocolError("park AAD schema mismatch")
    if doc["aad_version"] != PARK_AAD_VERSION:
        raise KeyBrokerProtocolError("park AAD version mismatch")
    rebuilt = park_grant_aad(
        grant_id=doc["grant_id"],
        broker_boot_id=doc["broker_boot_id"],
        broker_identity_sha256=doc["broker_identity_sha256"],
        challenge_id=doc["challenge_id"],
        tenant_id=doc["tenant_id"],
        job_id=doc["job_id"],
        approved_worker_policy_sha256=doc["approved_worker_policy_sha256"],
        cobatch=doc["cobatch"],
    )
    if rebuilt != aad:
        raise KeyBrokerProtocolError("park AAD is not canonical")
    return doc


@dataclass(frozen=True)
class ParkGrantPayload:
    """Validated tenant-signed ``tl.park-grant/v2`` held only in Broker RAM."""

    grant_id: str
    tenant_id: str
    job_id: str
    seq: int
    prev_manifest_hash: str | None
    input_manifest_sha256: str
    bundle_keys: dict[str, bytes]
    prior_state_key: bytes | None
    client_export_pubkey: bytes
    broker_boot_id: str
    approved_worker_policy_sha256: str
    allowed_worker_image_digests: tuple[str, ...]
    allowed_worker_weights_hashes: tuple[str, ...]
    ttl_seconds: int = 3600
    max_attempts: int = 1
    tenant_pub: bytes = b""
    tenant_sig_b64: str = ""
    broker_identity_sha256: str = ""
    cobatch_mode: str = "none"
    cobatch_max_tenants: int = 1
    challenge_id: str = ""

    @property
    def cobatch(self) -> dict[str, Any]:
        return {"mode": self.cobatch_mode, "max_tenants": self.cobatch_max_tenants}

    def to_key_release_payload(self) -> KeyReleasePayload:
        return KeyReleasePayload(
            bundle_keys=dict(self.bundle_keys),
            prior_state_key=self.prior_state_key,
            client_export_pubkey=self.client_export_pubkey,
            seq=self.seq,
            prev_manifest_hash=self.prev_manifest_hash,
        )


def _unsigned_park_grant_doc(payload: ParkGrantPayload) -> dict[str, Any]:
    _require_id(payload.grant_id, "grant_id")
    _require_hex64(payload.tenant_id, "tenant_id")
    _require_id(payload.job_id, "job_id")
    _require_seq(payload.seq)
    _require_hex64_or_null(payload.prev_manifest_hash, "prev_manifest_hash")
    if payload.seq == 1 and payload.prev_manifest_hash is not None:
        raise KeyBrokerProtocolError("seq == 1 must have prev_manifest_hash == null")
    if payload.seq > 1 and payload.prev_manifest_hash is None:
        raise KeyBrokerProtocolError("seq > 1 requires prev_manifest_hash")
    _require_hex64(payload.input_manifest_sha256, "input_manifest_sha256")
    if not isinstance(payload.bundle_keys, Mapping) or not payload.bundle_keys:
        raise KeyBrokerProtocolError("bundle_keys must be non-empty")
    enc_bundles: dict[str, str] = {}
    for bid, raw_key in payload.bundle_keys.items():
        _require_id(bid, "bundle_id")
        _require_bytes(raw_key, AEAD_KEY_LEN, "bundle_key")
        enc_bundles[bid] = base64.b64encode(raw_key).decode("ascii")
    prior_b64: str | None = None
    if payload.prior_state_key is not None:
        _require_bytes(payload.prior_state_key, AEAD_KEY_LEN, "prior_state_key")
        prior_b64 = base64.b64encode(payload.prior_state_key).decode("ascii")
    _require_bytes(payload.client_export_pubkey, X25519_KEY_LEN, "client_export_pubkey")
    _require_hex64(payload.broker_boot_id, "broker_boot_id")
    _require_hex64(payload.broker_identity_sha256, "broker_identity_sha256")
    _require_id(payload.challenge_id, "challenge_id")
    _require_hex64(payload.approved_worker_policy_sha256, "approved_worker_policy_sha256")
    if not payload.allowed_worker_image_digests:
        raise KeyBrokerProtocolError("allowed_worker_image_digests must be non-empty")
    if not payload.allowed_worker_weights_hashes:
        raise KeyBrokerProtocolError("allowed_worker_weights_hashes must be non-empty")
    img_digests = [
        _require_sha256_digest(d, "allowed_worker_image_digest")
        for d in payload.allowed_worker_image_digests
    ]
    w_hashes = [
        _require_weights_hash(w, "allowed_worker_weights_hash")
        for w in payload.allowed_worker_weights_hashes
    ]
    if type(payload.ttl_seconds) is not int or not (
        MIN_GRANT_TTL_SECONDS <= payload.ttl_seconds <= MAX_GRANT_TTL_SECONDS
    ):
        raise KeyBrokerProtocolError("ttl_seconds out of bounds")
    if type(payload.max_attempts) is not int or payload.max_attempts != 1:
        raise KeyBrokerProtocolError("max_attempts must equal 1")
    if tenant_id_from_pub(payload.tenant_pub) != payload.tenant_id:
        raise KeyBrokerProtocolError("tenant_id does not equal SHA-256(tenant_pub)")
    return {
        "schema": PARK_GRANT_SCHEMA,
        "allowed_worker_image_digests": img_digests,
        "allowed_worker_weights_hashes": w_hashes,
        "approved_worker_policy_sha256": payload.approved_worker_policy_sha256,
        "broker_boot_id": payload.broker_boot_id,
        "broker_identity_sha256": payload.broker_identity_sha256,
        "bundle_keys": enc_bundles,
        "challenge_id": payload.challenge_id,
        "client_export_pubkey": base64.b64encode(payload.client_export_pubkey).decode("ascii"),
        "cobatch": normalize_cobatch(payload.cobatch),
        "grant_id": payload.grant_id,
        "input_manifest_sha256": payload.input_manifest_sha256,
        "job_id": payload.job_id,
        "max_attempts": 1,
        "prev_manifest_hash": payload.prev_manifest_hash,
        "prior_state_key": prior_b64,
        "seq": payload.seq,
        "tenant_id": payload.tenant_id,
        "tenant_pub_b64": base64.b64encode(payload.tenant_pub).decode("ascii"),
        "ttl_seconds": payload.ttl_seconds,
    }


def sign_park_grant(payload: ParkGrantPayload, tenant_priv: Ed25519PrivateKey) -> ParkGrantPayload:
    """Return ``payload`` carrying ``tenant_sig_b64`` over ``domain + canonical(unsigned)``."""
    unsigned = canonical_json(_unsigned_park_grant_doc(payload))
    sig = tenant_priv.sign(SIG_DOMAIN_PARK_GRANT_V2 + unsigned)
    return replace(payload, tenant_sig_b64=base64.b64encode(sig).decode("ascii"))


def encode_park_grant_plaintext(payload: ParkGrantPayload) -> bytes:
    doc = _unsigned_park_grant_doc(payload)
    _decode_b64_exact(payload.tenant_sig_b64, ED25519_SIG_LEN, "tenant_sig_b64")
    doc["tenant_sig_b64"] = payload.tenant_sig_b64
    return canonical_json(doc)


def parse_park_grant_plaintext(raw: bytes) -> ParkGrantPayload:
    """Parse + verify tenant signature and ``tenant_id == SHA256(tenant_pub)``."""
    doc = _strict_json_loads(raw)
    if not isinstance(doc, dict):
        raise KeyBrokerProtocolError("park grant plaintext must be a JSON object")
    if _FORBIDDEN_ROOT_KEY_FIELDS.intersection(doc.keys()):
        raise KeyBrokerProtocolError("reusable root keys are forbidden in park grant")
    if doc.get("schema") != PARK_GRANT_SCHEMA:
        raise KeyBrokerProtocolError("park grant schema mismatch")
    keys = set(doc.keys())
    if keys != _PARK_GRANT_V2_FIELDS and keys != (_PARK_GRANT_V2_FIELDS - {"cobatch"}):
        raise KeyBrokerProtocolError("park grant schema mismatch")
    if canonical_json(doc) != raw:
        raise KeyBrokerProtocolError("park grant plaintext is not canonical")

    tenant_pub = _decode_b64_exact(doc["tenant_pub_b64"], ED25519_KEY_LEN, "tenant_pub_b64")
    tenant_sig = _decode_b64_exact(doc["tenant_sig_b64"], ED25519_SIG_LEN, "tenant_sig_b64")
    tenant_id = _require_hex64(doc["tenant_id"], "tenant_id")
    if tenant_id_from_pub(tenant_pub) != tenant_id:
        raise KeyBrokerProtocolError("tenant_id does not equal SHA-256(tenant_pub)")
    unsigned = canonical_json({k: v for k, v in doc.items() if k != "tenant_sig_b64"})
    try:
        Ed25519PublicKey.from_public_bytes(tenant_pub).verify(
            tenant_sig, SIG_DOMAIN_PARK_GRANT_V2 + unsigned
        )
    except InvalidSignature as exc:
        raise KeyBrokerProtocolError("tenant Ed25519 signature invalid") from exc

    raw_bundles = doc["bundle_keys"]
    if not isinstance(raw_bundles, dict) or not raw_bundles:
        raise KeyBrokerProtocolError("bundle_keys must be non-empty")
    bundle_keys = {
        _require_id(bid, "bundle_id"): _decode_b64_exact(b64k, AEAD_KEY_LEN, "bundle_key")
        for bid, b64k in raw_bundles.items()
    }
    raw_prior = doc["prior_state_key"]
    prior_state_key = (
        None
        if raw_prior is None
        else _decode_b64_exact(raw_prior, AEAD_KEY_LEN, "prior_state_key")
    )
    client_export_pubkey = _decode_b64_exact(
        doc["client_export_pubkey"], X25519_KEY_LEN, "client_export_pubkey"
    )
    seq = _require_seq(doc["seq"])
    prev_manifest_hash = _require_hex64_or_null(doc["prev_manifest_hash"], "prev_manifest_hash")
    if seq == 1 and prev_manifest_hash is not None:
        raise KeyBrokerProtocolError("seq == 1 must have prev_manifest_hash == null")
    if seq > 1 and prev_manifest_hash is None:
        raise KeyBrokerProtocolError("seq > 1 requires prev_manifest_hash")

    raw_imgs = doc["allowed_worker_image_digests"]
    raw_weights = doc["allowed_worker_weights_hashes"]
    if not isinstance(raw_imgs, list) or not raw_imgs:
        raise KeyBrokerProtocolError("allowed_worker_image_digests must be non-empty list")
    if not isinstance(raw_weights, list) or not raw_weights:
        raise KeyBrokerProtocolError("allowed_worker_weights_hashes must be non-empty list")
    imgs = tuple(_require_sha256_digest(d, "allowed_worker_image_digest") for d in raw_imgs)
    weights = tuple(_require_weights_hash(w, "allowed_worker_weights_hash") for w in raw_weights)

    ttl = doc["ttl_seconds"]
    if type(ttl) is not int or not (MIN_GRANT_TTL_SECONDS <= ttl <= MAX_GRANT_TTL_SECONDS):
        raise KeyBrokerProtocolError("ttl_seconds out of bounds")
    max_att = doc["max_attempts"]
    if type(max_att) is not int or max_att != 1:
        raise KeyBrokerProtocolError("max_attempts must equal 1")
    cobatch = normalize_cobatch(doc.get("cobatch"))

    return ParkGrantPayload(
        grant_id=_require_id(doc["grant_id"], "grant_id"),
        tenant_id=tenant_id,
        job_id=_require_id(doc["job_id"], "job_id"),
        seq=seq,
        prev_manifest_hash=prev_manifest_hash,
        input_manifest_sha256=_require_hex64(doc["input_manifest_sha256"], "input_manifest_sha256"),
        bundle_keys=bundle_keys,
        prior_state_key=prior_state_key,
        client_export_pubkey=client_export_pubkey,
        broker_boot_id=_require_hex64(doc["broker_boot_id"], "broker_boot_id"),
        approved_worker_policy_sha256=_require_hex64(
            doc["approved_worker_policy_sha256"], "approved_worker_policy_sha256"
        ),
        allowed_worker_image_digests=imgs,
        allowed_worker_weights_hashes=weights,
        ttl_seconds=ttl,
        max_attempts=max_att,
        tenant_pub=tenant_pub,
        tenant_sig_b64=doc["tenant_sig_b64"],
        broker_identity_sha256=_require_hex64(
            doc["broker_identity_sha256"], "broker_identity_sha256"
        ),
        cobatch_mode=cobatch["mode"],
        cobatch_max_tenants=cobatch["max_tenants"],
        challenge_id=_require_id(doc["challenge_id"], "challenge_id"),
    )


def seal_park_grant(
    *,
    broker_hpke_pub_32b: bytes,
    aad: bytes,
    payload: ParkGrantPayload,
    _ephemeral_keypair: Any = None,
) -> bytes:
    """HPKE-seal a signed Grant v2 to the attested Broker (``_ephemeral_keypair`` pins the HPKE ephemeral key for golden vectors only)."""
    _require_bytes(broker_hpke_pub_32b, X25519_KEY_LEN, "broker_hpke_pub_32b")
    info = park_grant_info(
        broker_identity_sha256=payload.broker_identity_sha256,
        approved_worker_policy_sha256=payload.approved_worker_policy_sha256,
    )
    expected_aad = park_grant_aad(
        grant_id=payload.grant_id,
        broker_boot_id=payload.broker_boot_id,
        broker_identity_sha256=payload.broker_identity_sha256,
        challenge_id=payload.challenge_id,
        tenant_id=payload.tenant_id,
        job_id=payload.job_id,
        approved_worker_policy_sha256=payload.approved_worker_policy_sha256,
        cobatch=payload.cobatch,
    )
    if aad != expected_aad:
        raise KeyBrokerProtocolError("park grant AAD mismatch")
    pt = encode_park_grant_plaintext(payload)
    pkr = KEMKey.from_pyca_cryptography_key(_x25519_pub_from_raw(broker_hpke_pub_32b))
    enc, sender = HPKE_SUITE.create_sender_context(pkr, info=info, eks=_ephemeral_keypair)
    return enc + sender.seal(pt, aad=aad)


def open_park_grant(
    *,
    sealed: bytes,
    broker_hpke_priv: Any,
    broker_identity_sha256: str,
    aad: bytes,
) -> tuple[ParkGrantPayload, str]:
    """Open Mac's Grant v2 HPKE envelope inside the Broker TEE.

    Returns ``(parsed_grant, grant_digest_hex)`` where the digest is SHA-256 of the
    exact decrypted canonical plaintext.
    """
    if type(sealed) is not bytes or len(sealed) <= HPKE_ENC_LEN + AEAD_TAG_LEN:
        raise KeyBrokerProtocolError("park grant ciphertext too short")
    aad_doc = parse_park_grant_aad(aad)
    if aad_doc["broker_identity_sha256"] != broker_identity_sha256:
        raise KeyBrokerProtocolError("park AAD broker_identity_sha256 mismatch")
    enc = sealed[:HPKE_ENC_LEN]
    ct = sealed[HPKE_ENC_LEN:]
    info = park_grant_info(
        broker_identity_sha256=broker_identity_sha256,
        approved_worker_policy_sha256=aad_doc["approved_worker_policy_sha256"],
    )
    skr = _as_kem_private_key(broker_hpke_priv)
    try:
        pt = HPKE_SUITE.create_recipient_context(enc, skr, info=info).open(ct, aad=aad)
    except Exception as exc:
        raise KeyBrokerProtocolError("park grant HPKE decryption failed") from exc
    grant = parse_park_grant_plaintext(pt)
    expected_aad = park_grant_aad(
        grant_id=grant.grant_id,
        broker_boot_id=grant.broker_boot_id,
        broker_identity_sha256=grant.broker_identity_sha256,
        challenge_id=grant.challenge_id,
        tenant_id=grant.tenant_id,
        job_id=grant.job_id,
        approved_worker_policy_sha256=grant.approved_worker_policy_sha256,
        cobatch=grant.cobatch,
    )
    if aad != expected_aad:
        raise KeyBrokerProtocolError("park grant AAD mismatch")
    return grant, hashlib.sha256(pt).hexdigest()


# --------------------------------------------------------------------------
# Batch Merkle tree (release receipt v2)
# --------------------------------------------------------------------------


def batch_leaf_doc(
    *,
    job_id: str,
    tenant_id: str,
    grant_id: str,
    grant_digest: str,
    released_envelope_sha256: str,
) -> dict[str, str]:
    return {
        "grant_digest": _require_hex64(grant_digest, "grant_digest"),
        "grant_id": _require_id(grant_id, "grant_id"),
        "job_id": _require_id(job_id, "job_id"),
        "released_envelope_sha256": _require_hex64(
            released_envelope_sha256, "released_envelope_sha256"
        ),
        "tenant_id": _require_hex64(tenant_id, "tenant_id"),
    }


def batch_leaf_hash(leaf_doc: Mapping[str, Any]) -> bytes:
    return hashlib.sha256(BATCH_LEAF_PREFIX + canonical_json(dict(leaf_doc))).digest()


def batch_node_hash(left: bytes, right: bytes) -> bytes:
    _require_bytes(left, 32, "left")
    _require_bytes(right, 32, "right")
    return hashlib.sha256(BATCH_NODE_PREFIX + left + right).digest()


def _split_point(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def batch_merkle_root(leaf_hashes: Sequence[bytes]) -> bytes:
    n = len(leaf_hashes)
    if n == 0:
        raise KeyBrokerProtocolError("merkle tree requires at least one leaf")
    if n == 1:
        return leaf_hashes[0]
    k = _split_point(n)
    return batch_node_hash(batch_merkle_root(leaf_hashes[:k]), batch_merkle_root(leaf_hashes[k:]))


def batch_merkle_proof(leaf_hashes: Sequence[bytes], index: int) -> list[dict[str, str]]:
    """RFC 6962-style audit path as ``[{"side": "left"|"right", "hash_hex": ...}]`` (leaf -> root)."""
    n = len(leaf_hashes)
    if not (0 <= index < n):
        raise KeyBrokerProtocolError("merkle leaf index out of range")
    if n == 1:
        return []
    k = _split_point(n)
    if index < k:
        proof = batch_merkle_proof(leaf_hashes[:k], index)
        proof.append({"side": "right", "hash_hex": batch_merkle_root(leaf_hashes[k:]).hex()})
    else:
        proof = batch_merkle_proof(leaf_hashes[k:], index - k)
        proof.append({"side": "left", "hash_hex": batch_merkle_root(leaf_hashes[:k]).hex()})
    return proof


def verify_batch_merkle_proof(
    *,
    leaf_doc: Mapping[str, Any],
    proof: Sequence[Mapping[str, Any]],
    root_hex: str,
) -> None:
    _require_hex64(root_hex, "batch_merkle_root")
    acc = batch_leaf_hash(leaf_doc)
    if not isinstance(proof, (list, tuple)) or len(proof) > 16:
        raise KeyBrokerProtocolError("merkle proof malformed")
    for step in proof:
        if not isinstance(step, Mapping) or set(step.keys()) != {"side", "hash_hex"}:
            raise KeyBrokerProtocolError("merkle proof malformed")
        sib = bytes.fromhex(_require_hex64(step["hash_hex"], "merkle proof hash"))
        if step["side"] == "left":
            acc = batch_node_hash(sib, acc)
        elif step["side"] == "right":
            acc = batch_node_hash(acc, sib)
        else:
            raise KeyBrokerProtocolError("merkle proof side invalid")
    if acc.hex() != root_hex:
        raise KeyBrokerProtocolError("merkle proof does not match batch_merkle_root")


def verify_release_receipt_v2(
    receipt: Mapping[str, Any],
    signature_b64: str,
    broker_sign_pub_32b: bytes,
) -> None:
    """Verify v2 per-job receipt signature and its Merkle inclusion proof."""
    verify_broker_message(SIG_DOMAIN_BATCH_RELEASE_V2, receipt, signature_b64, broker_sign_pub_32b)
    if receipt.get("schema") != RELEASE_RECEIPT_SCHEMA_V2:
        raise KeyBrokerProtocolError("release receipt schema mismatch")
    verify_batch_merkle_proof(
        leaf_doc=batch_leaf_doc(
            job_id=receipt["job_id"],
            tenant_id=receipt["tenant_id"],
            grant_id=receipt["grant_id"],
            grant_digest=receipt["grant_digest"],
            released_envelope_sha256=receipt["released_envelope_sha256"],
        ),
        proof=receipt["batch_merkle_proof"],
        root_hex=receipt["batch_merkle_root"],
    )


def broker_release_info(
    *,
    worker_oidc_jwt_utf8: bytes,
    broker_ed25519_pub_32b: bytes,
) -> bytes:
    if type(worker_oidc_jwt_utf8) is not bytes or not worker_oidc_jwt_utf8:
        raise KeyBrokerProtocolError("worker_oidc_jwt_utf8 must be non-empty bytes")
    _require_bytes(broker_ed25519_pub_32b, ED25519_KEY_LEN, "broker_ed25519_pub_32b")
    return (
        BROKER_RELEASE_INFO_PREFIX
        + hashlib.sha256(worker_oidc_jwt_utf8).digest()
        + hashlib.sha256(broker_ed25519_pub_32b).digest()
    )


def broker_release_aad(
    *,
    broker_boot_id: str,
    batch_id: str,
    attempt_id: str,
    batch_commitment_hex: str,
    job_id: str,
    tenant_id: str,
    grant_id: str,
    grant_digest_hex: str,
    input_manifest_sha256: str,
    seq: int,
    prev_manifest_hash: str | None,
    worker_jwt_sha256: str,
    worker_ed25519_pub_b64: str,
) -> bytes:
    _require_id(broker_boot_id, "broker_boot_id")
    _require_id(batch_id, "batch_id")
    _require_id(attempt_id, "attempt_id")
    _require_hex64(batch_commitment_hex, "batch_commitment_hex")
    _require_id(job_id, "job_id")
    _require_id(tenant_id, "tenant_id")
    _require_id(grant_id, "grant_id")
    _require_hex64(grant_digest_hex, "grant_digest_hex")
    _require_hex64(input_manifest_sha256, "input_manifest_sha256")
    _require_seq(seq)
    _require_hex64_or_null(prev_manifest_hash, "prev_manifest_hash")
    _require_hex64(worker_jwt_sha256, "worker_jwt_sha256")
    _decode_b64_exact(worker_ed25519_pub_b64, ED25519_KEY_LEN, "worker_ed25519_pub_b64")
    return canonical_json({
        "attempt_id": attempt_id,
        "batch_commitment": batch_commitment_hex,
        "batch_id": batch_id,
        "broker_boot_id": broker_boot_id,
        "grant_digest": grant_digest_hex,
        "grant_id": grant_id,
        "input_manifest_sha256": input_manifest_sha256,
        "job_id": job_id,
        "prev_manifest_hash": prev_manifest_hash,
        "seq": seq,
        "tenant_id": tenant_id,
        "worker_ed25519_pub_b64": worker_ed25519_pub_b64,
        "worker_jwt_sha256": worker_jwt_sha256,
    })


def seal_broker_job_release(
    *,
    worker_x25519_pub_32b: bytes,
    worker_oidc_jwt_utf8: bytes,
    broker_ed25519_pub_32b: bytes,
    aad: bytes,
    payload: KeyReleasePayload,
) -> bytes:
    """HPKE-seal a single job's ``KeyReleasePayload`` from Broker -> H100 CC worker."""
    _require_bytes(worker_x25519_pub_32b, X25519_KEY_LEN, "worker_x25519_pub_32b")
    info = broker_release_info(
        worker_oidc_jwt_utf8=worker_oidc_jwt_utf8,
        broker_ed25519_pub_32b=broker_ed25519_pub_32b,
    )
    pt = encode_key_release_plaintext(payload)
    pkr = KEMKey.from_pyca_cryptography_key(_x25519_pub_from_raw(worker_x25519_pub_32b))
    enc, sender = HPKE_SUITE.create_sender_context(pkr, info=info)
    return enc + sender.seal(pt, aad=aad)


def open_broker_job_release(
    *,
    sealed: bytes,
    worker_x25519_priv: Any,
    worker_oidc_jwt_utf8: bytes,
    broker_ed25519_pub_32b: bytes,
    aad: bytes,
    expected_seq: int,
    expected_prev_manifest_hash: str | None,
) -> KeyReleasePayload:
    """Open Broker -> H100 job key release envelope inside the H100 worker."""
    if type(sealed) is not bytes or len(sealed) <= HPKE_ENC_LEN + AEAD_TAG_LEN:
        raise KeyBrokerProtocolError("broker release ciphertext too short")
    enc = sealed[:HPKE_ENC_LEN]
    ct = sealed[HPKE_ENC_LEN:]
    info = broker_release_info(
        worker_oidc_jwt_utf8=worker_oidc_jwt_utf8,
        broker_ed25519_pub_32b=broker_ed25519_pub_32b,
    )
    skr = _as_kem_private_key(worker_x25519_priv)
    try:
        pt = HPKE_SUITE.create_recipient_context(enc, skr, info=info).open(ct, aad=aad)
    except Exception as exc:
        raise KeyBrokerProtocolError("broker release HPKE decryption failed") from exc
    return parse_key_release_plaintext(
        pt,
        expected_seq=expected_seq,
        expected_prev_manifest_hash=expected_prev_manifest_hash,
    )


def sign_broker_message(
    domain: bytes,
    body: Mapping[str, Any],
    ed25519_priv: Ed25519PrivateKey,
) -> str:
    """Sign ``domain + canonical_json(body)`` and return base64 signature."""
    payload = canonical_json(dict(body))
    sig = ed25519_priv.sign(domain + payload)
    return base64.b64encode(sig).decode("ascii")


def verify_broker_message(
    domain: bytes,
    body: Mapping[str, Any],
    signature_b64: str,
    broker_ed25519_pub_32b: bytes,
) -> None:
    """Verify Broker Ed25519 signature over ``domain + canonical_json(body)``."""
    _require_bytes(broker_ed25519_pub_32b, ED25519_KEY_LEN, "broker_ed25519_pub_32b")
    sig = _decode_b64_exact(signature_b64, ED25519_SIG_LEN, "signature_b64")
    payload = canonical_json(dict(body))
    pub = Ed25519PublicKey.from_public_bytes(broker_ed25519_pub_32b)
    try:
        pub.verify(sig, domain + payload)
    except InvalidSignature as exc:
        raise KeyBrokerProtocolError("broker Ed25519 signature invalid") from exc


def sign_challenge_expired_proof(
    *,
    broker_boot_id: str,
    challenge_id: str,
    grant_id: str,
    job_id: str,
    expired_at_unix: int,
    ed25519_priv: Ed25519PrivateKey,
) -> dict[str, str]:
    """Mint canonical broker-signed ``expired_challenge_proof``.

    Never includes a public key in the payload; callers verify under the
    ``sign_pub`` from the previously attested ``identity_doc`` that issued ``challenge_id``.
    """
    body: dict[str, Any] = {
        "broker_boot_id": _require_hex64(broker_boot_id, "broker_boot_id"),
        "challenge_id": _require_id(challenge_id, "challenge_id"),
        "expired_at_unix": int(expired_at_unix),
        "grant_id": _require_id(grant_id, "grant_id"),
        "job_id": _require_id(job_id, "job_id"),
        "schema": CHALLENGE_EXPIRED_SCHEMA,
    }
    payload_bytes = canonical_json(body)
    sig = ed25519_priv.sign(SIG_DOMAIN_CHALLENGE_EXPIRED + payload_bytes)
    return {
        "payload_b64": base64.b64encode(payload_bytes).decode("ascii"),
        "signature_b64": base64.b64encode(sig).decode("ascii"),
    }


def verify_challenge_expired_proof(
    proof: Mapping[str, Any],
    *,
    broker_ed25519_pub_32b: bytes,
    expected_broker_boot_id: str,
    expected_challenge_id: str,
    expected_grant_id: str,
    expected_job_id: str,
) -> dict[str, Any]:
    """Verify canonical transmitted ``expired_challenge_proof`` bytes without re-canonicalizing."""
    _require_bytes(broker_ed25519_pub_32b, ED25519_KEY_LEN, "broker_ed25519_pub_32b")
    if not isinstance(proof, Mapping):
        raise KeyBrokerProtocolError("expired_challenge_proof must be an object")
    payload_b64 = proof.get("payload_b64")
    sig_b64 = proof.get("signature_b64")
    if not isinstance(payload_b64, str) or not isinstance(sig_b64, str):
        raise KeyBrokerProtocolError("expired_challenge_proof missing payload_b64 or signature_b64")
    try:
        payload_bytes = base64.b64decode(payload_b64.encode("ascii"), validate=True)
    except Exception as exc:
        raise KeyBrokerProtocolError("expired_challenge_proof payload_b64 invalid") from exc
    sig = _decode_b64_exact(sig_b64, ED25519_SIG_LEN, "signature_b64")
    pub = Ed25519PublicKey.from_public_bytes(broker_ed25519_pub_32b)
    try:
        pub.verify(sig, SIG_DOMAIN_CHALLENGE_EXPIRED + payload_bytes)
    except InvalidSignature as exc:
        raise KeyBrokerProtocolError("expired_challenge_proof signature invalid") from exc
    doc = _strict_json_loads(payload_bytes)
    if not isinstance(doc, dict):
        raise KeyBrokerProtocolError("expired_challenge_proof payload must be a JSON object")
    if doc.get("schema") != CHALLENGE_EXPIRED_SCHEMA:
        raise KeyBrokerProtocolError("expired_challenge_proof schema mismatch")
    if doc.get("broker_boot_id") != expected_broker_boot_id:
        raise KeyBrokerProtocolError("expired_challenge_proof broker_boot_id mismatch")
    if doc.get("challenge_id") != expected_challenge_id:
        raise KeyBrokerProtocolError("expired_challenge_proof challenge_id mismatch")
    if doc.get("grant_id") != expected_grant_id:
        raise KeyBrokerProtocolError("expired_challenge_proof grant_id mismatch")
    if doc.get("job_id") != expected_job_id:
        raise KeyBrokerProtocolError("expired_challenge_proof job_id mismatch")
    exp_u = doc.get("expired_at_unix")
    if type(exp_u) is not int or exp_u <= 0:
        raise KeyBrokerProtocolError("expired_challenge_proof expired_at_unix invalid")
    return doc


# --------------------------------------------------------------------------
# Shared-pool worker state & broker-signed pool addendum
# --------------------------------------------------------------------------

_WORKER_POOL_STATE_REQUIRED_FIELDS = frozenset({
    "boot_nonce",
    "worker_mode",
    "release_seq",
    "generation",
    "gen_tenant_ids",
    "active_job_ids",
})
_WORKER_POOL_STATE_ALL_FIELDS = _WORKER_POOL_STATE_REQUIRED_FIELDS | frozenset({
    "pinned_broker_epoch",
})

_POOL_ADDENDUM_V1_FIELDS = frozenset({
    "schema",
    "receipt_sha256",
    "vm_mode",
    "instance_id_sha256",
    "generation",
    "release_seq",
    "concurrent_tenants",
    "gen_tenant_count",
    "generation_cap",
    "broker_epoch",
})


def validate_worker_pool_state(state: Any) -> dict[str, Any]:
    """Strictly validate worker-attested ``worker_pool_state`` payload."""
    if not isinstance(state, Mapping):
        raise KeyBrokerProtocolError("worker_pool_state must be a JSON object")
    keys = set(state.keys())
    if not (_WORKER_POOL_STATE_REQUIRED_FIELDS <= keys <= _WORKER_POOL_STATE_ALL_FIELDS):
        raise KeyBrokerProtocolError("worker_pool_state schema mismatch")
    boot_nonce = state.get("boot_nonce")
    if (
        not isinstance(boot_nonce, str)
        or not (MIN_BOOT_NONCE_LEN <= len(boot_nonce) <= MAX_BOOT_NONCE_LEN)
        or not boot_nonce.isascii()
        or any(ch.isspace() for ch in boot_nonce)
    ):
        raise KeyBrokerProtocolError("worker_pool_state boot_nonce invalid")
    worker_mode = state.get("worker_mode")
    if worker_mode not in VM_MODES:
        raise KeyBrokerProtocolError("worker_pool_state worker_mode invalid")
    release_seq = state.get("release_seq")
    if type(release_seq) is not int or not (0 <= release_seq <= 1_000_000):
        raise KeyBrokerProtocolError("worker_pool_state release_seq invalid")
    generation = state.get("generation")
    if type(generation) is not int or not (0 <= generation <= 1_000_000):
        raise KeyBrokerProtocolError("worker_pool_state generation invalid")
    gen_tenant_ids = state.get("gen_tenant_ids")
    if not isinstance(gen_tenant_ids, list) or len(gen_tenant_ids) > 256:
        raise KeyBrokerProtocolError("worker_pool_state gen_tenant_ids invalid")
    for tid in gen_tenant_ids:
        _require_id(tid, "gen_tenant_id")
    active_job_ids = state.get("active_job_ids")
    if not isinstance(active_job_ids, list) or len(active_job_ids) > 256:
        raise KeyBrokerProtocolError("worker_pool_state active_job_ids invalid")
    for jid in active_job_ids:
        _require_id(jid, "active_job_id")
    if "pinned_broker_epoch" in state and state["pinned_broker_epoch"] is not None:
        pbe = state["pinned_broker_epoch"]
        if (
            not isinstance(pbe, str)
            or len(pbe) > 128
            or not pbe.isascii()
            or any(ch.isspace() for ch in pbe)
        ):
            raise KeyBrokerProtocolError("worker_pool_state pinned_broker_epoch invalid")
    return dict(state)


def sign_worker_pool_state(
    state: Mapping[str, Any],
    worker_ed25519_priv: Ed25519PrivateKey,
) -> str:
    """Sign ``worker_pool_state`` under ``SIG_DOMAIN_WORKER_POOL_STATE``."""
    validated = validate_worker_pool_state(state)
    sig = worker_ed25519_priv.sign(SIG_DOMAIN_WORKER_POOL_STATE + canonical_json(validated))
    return base64.b64encode(sig).decode("ascii")


def verify_worker_pool_state(
    state: Mapping[str, Any],
    signature_b64: str,
    worker_ed25519_pub_32b: bytes,
) -> dict[str, Any]:
    """Validate ``worker_pool_state`` schema and verify worker Ed25519 signature."""
    validated = validate_worker_pool_state(state)
    _require_bytes(worker_ed25519_pub_32b, ED25519_KEY_LEN, "worker_ed25519_pub_32b")
    sig = _decode_b64_exact(signature_b64, ED25519_SIG_LEN, "worker_pool_state_sig_b64")
    pub = Ed25519PublicKey.from_public_bytes(worker_ed25519_pub_32b)
    try:
        pub.verify(sig, SIG_DOMAIN_WORKER_POOL_STATE + canonical_json(validated))
    except InvalidSignature as exc:
        raise KeyBrokerProtocolError("worker_pool_state Ed25519 signature invalid") from exc
    return validated


def build_pool_addendum_v1(
    *,
    receipt_sha256: str,
    vm_mode: str,
    instance_id_sha256: str,
    generation: int,
    release_seq: int,
    concurrent_tenants: int,
    gen_tenant_count: int,
    generation_cap: int,
    broker_epoch: str,
) -> dict[str, Any]:
    """Build canonical ``tl.broker-pool-addendum/v1`` sibling metadata for shared-pool releases."""
    _require_hex64(receipt_sha256, "receipt_sha256")
    if vm_mode not in VM_MODES:
        raise KeyBrokerProtocolError("pool addendum vm_mode invalid")
    _require_hex64(instance_id_sha256, "instance_id_sha256")
    if type(generation) is not int or generation < 0:
        raise KeyBrokerProtocolError("pool addendum generation invalid")
    if type(release_seq) is not int or release_seq < 0:
        raise KeyBrokerProtocolError("pool addendum release_seq invalid")
    if type(concurrent_tenants) is not int or concurrent_tenants < 1:
        raise KeyBrokerProtocolError("pool addendum concurrent_tenants invalid")
    if type(gen_tenant_count) is not int or gen_tenant_count < 1:
        raise KeyBrokerProtocolError("pool addendum gen_tenant_count invalid")
    if type(generation_cap) is not int or generation_cap < 1:
        raise KeyBrokerProtocolError("pool addendum generation_cap invalid")
    if gen_tenant_count > generation_cap:
        raise KeyBrokerProtocolError("pool addendum gen_tenant_count exceeds generation_cap")
    if concurrent_tenants > gen_tenant_count:
        raise KeyBrokerProtocolError("pool addendum concurrent_tenants exceeds gen_tenant_count")
    _require_hex64(broker_epoch, "broker_epoch")
    return {
        "schema": POOL_ADDENDUM_SCHEMA_V1,
        "receipt_sha256": receipt_sha256,
        "vm_mode": vm_mode,
        "instance_id_sha256": instance_id_sha256,
        "generation": generation,
        "release_seq": release_seq,
        "concurrent_tenants": concurrent_tenants,
        "gen_tenant_count": gen_tenant_count,
        "generation_cap": generation_cap,
        "broker_epoch": broker_epoch,
    }


def sign_pool_addendum_v1(
    addendum: Mapping[str, Any],
    broker_ed25519_priv: Ed25519PrivateKey,
) -> dict[str, Any]:
    """Sign ``tl.broker-pool-addendum/v1`` and return ``{"addendum": ..., "sig_b64": ...}``."""
    doc = dict(addendum)
    sig_b64 = sign_broker_message(SIG_DOMAIN_POOL_ADDENDUM_V1, doc, broker_ed25519_priv)
    return {"addendum": doc, "sig_b64": sig_b64}


def verify_pool_addendum_v1(
    addendum: Mapping[str, Any],
    sig_b64: str,
    broker_sign_pub_32b: bytes,
    *,
    expected_receipt: Mapping[str, Any] | None = None,
    expected_receipt_sha256: str | None = None,
) -> dict[str, Any]:
    """Verify broker-signed ``tl.broker-pool-addendum/v1`` and optional receipt binding."""
    if not isinstance(addendum, Mapping) or set(addendum.keys()) != _POOL_ADDENDUM_V1_FIELDS:
        raise KeyBrokerProtocolError("pool addendum schema mismatch")
    if addendum.get("schema") != POOL_ADDENDUM_SCHEMA_V1:
        raise KeyBrokerProtocolError("pool addendum schema mismatch")
    verify_broker_message(SIG_DOMAIN_POOL_ADDENDUM_V1, addendum, sig_b64, broker_sign_pub_32b)
    validated = build_pool_addendum_v1(
        receipt_sha256=addendum["receipt_sha256"],
        vm_mode=addendum["vm_mode"],
        instance_id_sha256=addendum["instance_id_sha256"],
        generation=addendum["generation"],
        release_seq=addendum["release_seq"],
        concurrent_tenants=addendum["concurrent_tenants"],
        gen_tenant_count=addendum["gen_tenant_count"],
        generation_cap=addendum["generation_cap"],
        broker_epoch=addendum["broker_epoch"],
    )
    if expected_receipt is not None:
        rec_sha = hashlib.sha256(canonical_json(dict(expected_receipt))).hexdigest()
        if validated["receipt_sha256"] != rec_sha:
            raise KeyBrokerProtocolError("pool addendum receipt_sha256 mismatch")
    if expected_receipt_sha256 is not None:
        if validated["receipt_sha256"] != expected_receipt_sha256:
            raise KeyBrokerProtocolError("pool addendum receipt_sha256 mismatch")
    return validated
