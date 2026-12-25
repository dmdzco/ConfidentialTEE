"""Cryptographic, HPKE, AEAD, Ed25519, EAT-nonce, and ArtifactSchema sealing primitives.

Uses standard audited libraries only:
  - RFC 9180 HPKE via ``pyhpke`` (DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / ChaCha20Poly1305)
  - ChaCha20Poly1305 AEAD, Ed25519, and ECDSA P-256 via ``cryptography``

All domain separators and OIDC audiences are parameterized through
``AttestationDomainSpec`` (defaulting to generic ``tee-platform-*`` domains,
with ``THREADLINE_COMPAT_DOMAIN`` available as an explicit opt-in preset).
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Mapping, Sequence

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
from pyhpke import AEADId, CipherSuite, KDFId, KEMId, KEMKey, KEMKeyInterface

from .contracts import ArtifactSchema, ROLLING_BROKER_MODE, ROLLING_GRANT_MODE, ROLLING_SLOTS
from .hardening import secure_unlink, write_immutable_file, zeroize_bytearray

HPKE_SUITE = CipherSuite.new(
    KEMId.DHKEM_X25519_HKDF_SHA256,
    KDFId.HKDF_SHA256,
    AEADId.CHACHA20_POLY1305,
)
HPKE_ENC_LEN = 32
AEAD_KEY_LEN = 32
AEAD_NONCE_LEN = 12
AEAD_TAG_LEN = 16
X25519_KEY_LEN = 32
ED25519_KEY_LEN = 32
ED25519_SIG_LEN = 64

MIN_GRANT_TTL_SECONDS = 60
MAX_GRANT_TTL_SECONDS = 86_400

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_MEMBER_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")

_KEY_RELEASE_REQUIRED_FIELDS = frozenset({
    "bundle_keys",
    "prior_state_key",
    "client_export_pubkey",
    "seq",
    "prev_manifest_hash",
})

_FORBIDDEN_ROOT_KEY_FIELDS = frozenset({
    "root_key",
    "kg_root_key",
    "KG_ROOT_KEY",
    "master_key",
    "account_root_key",
})


BROKER_AUDIENCE_V2_DEFAULT = "https://tee-platform.local/attestation/key-broker/v2"


@dataclass(frozen=True)
class AttestationDomainSpec:
    """Domain-separation and OIDC audience preset for broker/worker attestation & HPKE."""

    name: str
    broker_audience: str
    batch_worker_audience: str
    direct_worker_audience: str
    broker_eat_x25519_domain: bytes
    broker_eat_identity_domain: bytes
    batch_eat_x25519_domain: bytes
    batch_eat_bind_domain: bytes
    direct_eat_x25519_domain: bytes
    direct_eat_job_domain: bytes
    direct_eat_tls_domain: bytes
    broker_park_info_prefix: bytes
    broker_release_info_prefix: bytes
    direct_key_release_info_prefix: bytes
    artifact_wrap_info_prefix: bytes
    sig_domain_park_ack: bytes
    sig_domain_batch_reserve: bytes
    sig_domain_batch_release: bytes
    sig_domain_release_receipt: bytes
    broker_audience_v2: str = BROKER_AUDIENCE_V2_DEFAULT
    manifest_schema_version: str = "tee-platform-manifest-v1"
    attempt_schema_version: str = "tee-platform-attempt-v1"
    telemetry_schema_version: str = "tee-platform-telemetry-v1"


DomainPreset = AttestationDomainSpec

DEFAULT_DOMAIN_SPEC = AttestationDomainSpec(
    name="tee-platform",
    broker_audience="https://tee-platform.local/attestation/key-broker/v1",
    batch_worker_audience="https://tee-platform.local/attestation/batch-worker/v1",
    direct_worker_audience="https://tee-platform.local/attestation/direct-worker/v1",
    broker_eat_x25519_domain=b"tee-platform-broker-x25519-v1\x00",
    broker_eat_identity_domain=b"tee-platform-broker-identity-v1\x00",
    batch_eat_x25519_domain=b"tee-platform-batch-x25519-v1\x00",
    batch_eat_bind_domain=b"tee-platform-batch-bind-v1\x00",
    direct_eat_x25519_domain=b"tee-platform-direct-x25519-v1\x00",
    direct_eat_job_domain=b"tee-platform-direct-job-v1\x00",
    direct_eat_tls_domain=b"tee-platform-direct-tls-v1\x00",
    broker_park_info_prefix=b"tee-platform-broker-park-v1|",
    broker_release_info_prefix=b"tee-platform-broker-release-v1|",
    direct_key_release_info_prefix=b"tee-platform-key-release-v1|",
    artifact_wrap_info_prefix=b"tee-platform-artifact-wrap-v1|",
    sig_domain_park_ack=b"tee-platform-broker-park-ack-v1\x00",
    sig_domain_batch_reserve=b"tee-platform-broker-batch-reserve-v1\x00",
    sig_domain_batch_release=b"tee-platform-broker-batch-release-v1\x00",
    sig_domain_release_receipt=b"tee-platform-broker-release-receipt-v1\x00",
    manifest_schema_version="tee-platform-manifest-v1",
    attempt_schema_version="tee-platform-attempt-v1",
    telemetry_schema_version="tee-platform-telemetry-v1",
)

THREADLINE_COMPAT_DOMAIN = AttestationDomainSpec(
    name="threadline-compat",
    broker_audience="https://byblio.ai/threadline/attestation/key-broker/v1",
    broker_audience_v2="https://byblio.ai/threadline/attestation/key-broker/v2",
    batch_worker_audience="https://byblio.ai/threadline/attestation/tee-gen-batch/v1",
    direct_worker_audience="https://byblio.ai/threadline/attestation/tee-gen/v1",
    broker_eat_x25519_domain=b"threadline-gcp-broker-x25519-v1\x00",
    broker_eat_identity_domain=b"threadline-gcp-broker-identity-v1\x00",
    batch_eat_x25519_domain=b"threadline-gcp-batch-x25519-v1\x00",
    batch_eat_bind_domain=b"threadline-gcp-batch-bind-v1\x00",
    direct_eat_x25519_domain=b"threadline-gcp-teegen-x25519-v1\x00",
    direct_eat_job_domain=b"threadline-gcp-teegen-job-v1\x00",
    direct_eat_tls_domain=b"threadline-gcp-teegen-tls-v1\x00",
    broker_park_info_prefix=b"threadline-broker-park-v1|",
    broker_release_info_prefix=b"threadline-broker-release-v1|",
    direct_key_release_info_prefix=b"threadline-teegen-key-release-v1|",
    artifact_wrap_info_prefix=b"threadline-teegen-artifact-wrap-v1|",
    sig_domain_park_ack=b"threadline-broker-park-ack-v1\x00",
    sig_domain_batch_reserve=b"threadline-broker-batch-reserve-v1\x00",
    sig_domain_batch_release=b"threadline-broker-batch-release-v1\x00",
    sig_domain_release_receipt=b"threadline-broker-release-receipt-v1\x00",
    manifest_schema_version="threadline-teegen-manifest-v1",
    attempt_schema_version="threadline-teegen-attempt-v1",
    telemetry_schema_version="threadline-teegen-telemetry-v1",
)

_DOMAIN_PRESETS: dict[str, AttestationDomainSpec] = {
    "default": DEFAULT_DOMAIN_SPEC,
    "tee-platform": DEFAULT_DOMAIN_SPEC,
    "threadline-compat": THREADLINE_COMPAT_DOMAIN,
    "threadline": THREADLINE_COMPAT_DOMAIN,
}


def resolve_domain_spec(spec: AttestationDomainSpec | str | None = None) -> AttestationDomainSpec:
    """Resolve an ``AttestationDomainSpec`` instance or preset name."""
    if spec is None:
        env_name = os.environ.get("TEE_CRYPTO_DOMAIN", "").strip().lower()
        if not env_name:
            return DEFAULT_DOMAIN_SPEC
        spec = env_name
    if isinstance(spec, AttestationDomainSpec):
        return spec
    if isinstance(spec, str):
        key = spec.strip().lower()
        if key in _DOMAIN_PRESETS:
            return _DOMAIN_PRESETS[key]
    raise CryptoProtocolError("unsupported attestation domain preset")


class CryptoProtocolError(ValueError):
    """Fixed-text protocol failure. Never echoes secrets, keys, or plaintext."""


# ---- Canonical JSON & Validation Helpers ---------------------------------


def canonical_json(obj: Any) -> bytes:
    """Canonical sorted compact UTF-8 JSON (``separators=(',', ':')``)."""
    try:
        return json.dumps(
            obj,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise CryptoProtocolError("invalid canonical JSON object") from exc


def _require_bytes(val: Any, length: int, name: str) -> bytes:
    if type(val) is not bytes or len(val) != length:
        raise CryptoProtocolError(f"{name} must be exactly {length} raw bytes")
    return val


def _require_hex64(val: Any, name: str) -> str:
    if not isinstance(val, str) or not _HEX64_RE.fullmatch(val):
        raise CryptoProtocolError(f"{name} must be 64 lowercase hex characters")
    return val


def _require_hex64_or_null(val: Any, name: str) -> str | None:
    if val is None:
        return None
    return _require_hex64(val, name)


def _require_id(val: Any, name: str) -> str:
    if not isinstance(val, str) or not _ID_RE.fullmatch(val):
        raise CryptoProtocolError(f"{name} must be a valid identifier")
    return val


def _require_seq(val: Any) -> int:
    if type(val) is not int or val < 1:
        raise CryptoProtocolError("seq must be a positive integer")
    return val


def _require_sha256_digest(val: Any, name: str) -> str:
    if not isinstance(val, str) or not _SHA256_DIGEST_RE.fullmatch(val):
        raise CryptoProtocolError(f"{name} must be sha256:<64hex>")
    return val


def _require_weights_hash(val: Any, name: str) -> str:
    if not isinstance(val, str) or not (
        _SHA256_DIGEST_RE.fullmatch(val) or _HEX64_RE.fullmatch(val)
    ):
        raise CryptoProtocolError(f"{name} must be sha256:<64hex> or <64hex>")
    return val


def _decode_b64_exact(val: Any, length: int, name: str) -> bytes:
    if not isinstance(val, str) or not val:
        raise CryptoProtocolError(f"{name} must be a base64 string")
    try:
        raw = base64.b64decode(val.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError, binascii.Error) as exc:
        raise CryptoProtocolError(f"{name} is not valid base64") from exc
    if len(raw) != length:
        raise CryptoProtocolError(f"{name} must decode to exactly {length} bytes")
    return raw


def _strict_json_loads(raw: bytes) -> Any:
    def _reject_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise CryptoProtocolError("duplicate JSON key")
            out[k] = v
        return out

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_dups)
    except CryptoProtocolError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CryptoProtocolError("invalid JSON payload") from exc


# ---- Keypair Helpers -----------------------------------------------------


def generate_ed25519_keypair() -> tuple[Ed25519PrivateKey, bytes]:
    """Return ``(private_key, raw_32b_public_key)``."""
    priv = Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return priv, pub_raw


def ed25519_private_seed(priv: Ed25519PrivateKey) -> bytes:
    return priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())


def ed25519_from_seed(seed_32b: bytes) -> tuple[Ed25519PrivateKey, bytes]:
    _require_bytes(seed_32b, ED25519_KEY_LEN, "seed_32b")
    priv = Ed25519PrivateKey.from_private_bytes(seed_32b)
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return priv, pub_raw


def generate_x25519_keypair() -> tuple[KEMKey, bytes]:
    """Generate a fresh ephemeral X25519 keypair via ``pyhpke``."""
    kp = HPKE_SUITE.kem.derive_key_pair(os.urandom(32))
    return kp.private_key, kp.public_key.to_public_bytes()


def x25519_keypair_from_ikm(ikm_32b: bytes) -> tuple[KEMKey, bytes]:
    """Deterministic X25519 keypair derivation (RFC 9180 DeriveKeyPair)."""
    _require_bytes(ikm_32b, 32, "ikm_32b")
    kp = HPKE_SUITE.kem.derive_key_pair(ikm_32b)
    return kp.private_key, kp.public_key.to_public_bytes()


def _x25519_pub_from_raw(raw_32b: bytes) -> X25519PublicKey:
    return X25519PublicKey.from_public_bytes(raw_32b)


def _as_kem_private_key(priv: Any) -> KEMKeyInterface:
    if isinstance(priv, (KEMKey, KEMKeyInterface)):
        return priv
    if isinstance(priv, X25519PrivateKey):
        return KEMKey.from_pyca_cryptography_key(priv)
    if type(priv) is bytes and len(priv) == X25519_KEY_LEN:
        return KEMKey.from_pyca_cryptography_key(X25519PrivateKey.from_private_bytes(priv))
    raise CryptoProtocolError("unsupported X25519 private key type")


# ---- Attestation EAT Nonce Computations ----------------------------------


def compute_broker_eat_nonces(
    *,
    client_nonce_32b: bytes,
    broker_x25519_pub_32b: bytes,
    broker_ed25519_pub_32b: bytes,
    broker_boot_id: str,
    domain_spec: AttestationDomainSpec = DEFAULT_DOMAIN_SPEC,
) -> list[str]:
    """Compute ordered ``eat_nonce`` list for CPU-TDX Key-Broker OIDC attestation."""
    _require_bytes(client_nonce_32b, 32, "client_nonce_32b")
    _require_bytes(broker_x25519_pub_32b, X25519_KEY_LEN, "broker_x25519_pub_32b")
    _require_bytes(broker_ed25519_pub_32b, ED25519_KEY_LEN, "broker_ed25519_pub_32b")
    _require_id(broker_boot_id, "broker_boot_id")

    n1 = hashlib.sha256(
        domain_spec.broker_eat_x25519_domain + client_nonce_32b + broker_x25519_pub_32b
    ).hexdigest()
    n2 = hashlib.sha256(
        domain_spec.broker_eat_identity_domain
        + client_nonce_32b
        + broker_ed25519_pub_32b
        + broker_boot_id.encode("utf-8")
    ).hexdigest()
    return [n1, n2]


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
        raise CryptoProtocolError("batch must contain at least one job")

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
            raise CryptoProtocolError("duplicate job_id or grant_id in batch commitment")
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
    domain_spec: AttestationDomainSpec = DEFAULT_DOMAIN_SPEC,
) -> list[str]:
    """Compute ordered ``eat_nonce`` list for Batch GPU CC OIDC attestation."""
    _require_bytes(broker_nonce_32b, 32, "broker_nonce_32b")
    _require_id(broker_boot_id, "broker_boot_id")
    _require_bytes(worker_x25519_pub_32b, X25519_KEY_LEN, "worker_x25519_pub_32b")
    _require_bytes(worker_ed25519_pub_32b, ED25519_KEY_LEN, "worker_ed25519_pub_32b")
    _require_id(batch_id, "batch_id")
    _require_id(attempt_id, "attempt_id")
    _require_hex64(batch_commitment_hex, "batch_commitment_hex")
    _require_hex64(runtime_manifest_hash_hex, "runtime_manifest_hash_hex")

    n1 = hashlib.sha256(
        domain_spec.batch_eat_x25519_domain + broker_nonce_32b + worker_x25519_pub_32b
    ).hexdigest()
    bind_doc = canonical_json({
        "attempt_id": attempt_id,
        "batch_commitment": batch_commitment_hex,
        "batch_id": batch_id,
        "broker_boot_id": broker_boot_id,
        "runtime_manifest_hash": runtime_manifest_hash_hex,
        "worker_ed25519_pub": base64.b64encode(worker_ed25519_pub_32b).decode("ascii"),
    })
    n2 = hashlib.sha256(
        domain_spec.batch_eat_bind_domain + broker_nonce_32b + bind_doc
    ).hexdigest()
    return [n1, n2]


def compute_direct_eat_nonces(
    *,
    client_nonce_32b: bytes,
    eph_x25519_pub_32b: bytes,
    eph_ed25519_pub_32b: bytes,
    job_id: str,
    manifest_hash_32b: bytes,
    tls_spki_sha256_32b: bytes | None = None,
    domain_spec: AttestationDomainSpec = DEFAULT_DOMAIN_SPEC,
) -> list[str]:
    """Compute ordered ``eat_nonce`` list for direct 1:1 GPU CC attestation."""
    _require_bytes(client_nonce_32b, 32, "client_nonce_32b")
    _require_bytes(eph_x25519_pub_32b, X25519_KEY_LEN, "eph_x25519_pub_32b")
    _require_bytes(eph_ed25519_pub_32b, ED25519_KEY_LEN, "eph_ed25519_pub_32b")
    _require_id(job_id, "job_id")
    _require_bytes(manifest_hash_32b, 32, "manifest_hash_32b")

    n1 = hashlib.sha256(
        domain_spec.direct_eat_x25519_domain + client_nonce_32b + eph_x25519_pub_32b
    ).hexdigest()
    n2 = hashlib.sha256(
        domain_spec.direct_eat_job_domain
        + client_nonce_32b
        + eph_ed25519_pub_32b
        + job_id.encode("utf-8")
        + manifest_hash_32b
    ).hexdigest()
    nonces = [n1, n2]
    if tls_spki_sha256_32b is not None:
        _require_bytes(tls_spki_sha256_32b, 32, "tls_spki_sha256_32b")
        n3 = hashlib.sha256(
            domain_spec.direct_eat_tls_domain + client_nonce_32b + tls_spki_sha256_32b
        ).hexdigest()
        nonces.append(n3)
    return nonces


# ---- Input Bundle AEAD Sealing -------------------------------------------


def seal_input_bundle(
    plaintext: bytes,
    *,
    key_32b: bytes | None = None,
    aad: bytes = b"",
    nonce_12b: bytes | None = None,
) -> tuple[bytes, bytes]:
    """Encrypt an input bundle with ChaCha20Poly1305: returns ``(nonce12 || ct, key_32b)``."""
    key = os.urandom(AEAD_KEY_LEN) if key_32b is None else _require_bytes(key_32b, AEAD_KEY_LEN, "key_32b")
    nonce = os.urandom(AEAD_NONCE_LEN) if nonce_12b is None else _require_bytes(nonce_12b, AEAD_NONCE_LEN, "nonce_12b")
    ct = ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
    return nonce + ct, key


def open_input_bundle(
    ciphertext: bytes,
    *,
    key_32b: bytes,
    aad: bytes = b"",
) -> bytes:
    """Decrypt a ``nonce12 || ct`` input bundle with ChaCha20Poly1305."""
    _require_bytes(key_32b, AEAD_KEY_LEN, "key_32b")
    if type(ciphertext) is not bytes or len(ciphertext) < AEAD_NONCE_LEN + AEAD_TAG_LEN:
        raise CryptoProtocolError("input bundle ciphertext too short")
    nonce = ciphertext[:AEAD_NONCE_LEN]
    ct = ciphertext[AEAD_NONCE_LEN:]
    try:
        return ChaCha20Poly1305(key_32b).decrypt(nonce, ct, aad)
    except InvalidTag as exc:
        raise CryptoProtocolError("input bundle AEAD authentication failed") from exc


# ---- Key-Release & Park-Grant HPKE Envelopes -----------------------------


@dataclass(frozen=True)
class KeyReleasePayload:
    """Validated per-job key material released to a GPU CC worker."""

    bundle_keys: dict[str, bytes]
    prior_state_key: bytes | None
    client_export_pubkey: bytes
    seq: int
    prev_manifest_hash: str | None


def encode_key_release_plaintext(payload: KeyReleasePayload) -> bytes:
    if not isinstance(payload.bundle_keys, Mapping) or not payload.bundle_keys:
        raise CryptoProtocolError("bundle_keys must be a non-empty mapping")
    encoded_bundles: dict[str, str] = {}
    for bid, key in payload.bundle_keys.items():
        _require_id(bid, "bundle_id")
        _require_bytes(key, AEAD_KEY_LEN, "bundle_key")
        encoded_bundles[bid] = base64.b64encode(key).decode("ascii")
    prior_b64: str | None = None
    if payload.prior_state_key is not None:
        _require_bytes(payload.prior_state_key, AEAD_KEY_LEN, "prior_state_key")
        prior_b64 = base64.b64encode(payload.prior_state_key).decode("ascii")
    _require_bytes(payload.client_export_pubkey, X25519_KEY_LEN, "client_export_pubkey")
    _require_seq(payload.seq)
    _require_hex64_or_null(payload.prev_manifest_hash, "prev_manifest_hash")
    if payload.seq == 1 and payload.prev_manifest_hash is not None:
        raise CryptoProtocolError("seq == 1 must have prev_manifest_hash == null")
    if payload.seq > 1 and payload.prev_manifest_hash is None:
        raise CryptoProtocolError("seq > 1 requires prev_manifest_hash")
    return canonical_json({
        "bundle_keys": encoded_bundles,
        "prior_state_key": prior_b64,
        "client_export_pubkey": base64.b64encode(payload.client_export_pubkey).decode("ascii"),
        "seq": payload.seq,
        "prev_manifest_hash": payload.prev_manifest_hash,
    })


def parse_key_release_plaintext(
    raw: bytes,
    *,
    expected_seq: int | None = None,
    expected_prev_manifest_hash: str | None = None,
) -> KeyReleasePayload:
    doc = _strict_json_loads(raw)
    if not isinstance(doc, dict):
        raise CryptoProtocolError("key-release plaintext must be a JSON object")
    if _FORBIDDEN_ROOT_KEY_FIELDS.intersection(doc.keys()):
        raise CryptoProtocolError("reusable root keys are forbidden in key-release")
    if set(doc.keys()) != _KEY_RELEASE_REQUIRED_FIELDS:
        raise CryptoProtocolError("key-release plaintext schema mismatch")

    raw_bundles = doc["bundle_keys"]
    if not isinstance(raw_bundles, dict) or not raw_bundles:
        raise CryptoProtocolError("bundle_keys must be a non-empty object")
    bundle_keys: dict[str, bytes] = {}
    for bid, b64_key in raw_bundles.items():
        _require_id(bid, "bundle_id")
        bundle_keys[bid] = _decode_b64_exact(b64_key, AEAD_KEY_LEN, "bundle_key")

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
        raise CryptoProtocolError("seq == 1 must have prev_manifest_hash == null")
    if seq > 1 and prev_manifest_hash is None:
        raise CryptoProtocolError("seq > 1 requires prev_manifest_hash")
    if expected_seq is not None and seq != expected_seq:
        raise CryptoProtocolError("key-release seq mismatch")
    if expected_seq is not None and prev_manifest_hash != expected_prev_manifest_hash:
        raise CryptoProtocolError("key-release prev_manifest_hash mismatch")

    return KeyReleasePayload(
        bundle_keys=bundle_keys,
        prior_state_key=prior_state_key,
        client_export_pubkey=client_export_pubkey,
        seq=seq,
        prev_manifest_hash=prev_manifest_hash,
    )


def key_release_info(
    oidc_jwt_utf8: bytes,
    *,
    domain_spec: AttestationDomainSpec = DEFAULT_DOMAIN_SPEC,
) -> bytes:
    if type(oidc_jwt_utf8) is not bytes or not oidc_jwt_utf8:
        raise CryptoProtocolError("oidc_jwt_utf8 must be non-empty bytes")
    return domain_spec.direct_key_release_info_prefix + hashlib.sha256(oidc_jwt_utf8).digest()


def key_release_aad(
    *,
    input_manifest_sha256: str,
    job_id: str,
    prev_manifest_hash: str | None,
    seq: int,
    tenant_id: str,
) -> bytes:
    _require_hex64(input_manifest_sha256, "input_manifest_sha256")
    _require_id(job_id, "job_id")
    _require_hex64_or_null(prev_manifest_hash, "prev_manifest_hash")
    _require_seq(seq)
    _require_id(tenant_id, "tenant_id")
    if seq == 1 and prev_manifest_hash is not None:
        raise CryptoProtocolError("seq == 1 must have prev_manifest_hash == null")
    if seq > 1 and prev_manifest_hash is None:
        raise CryptoProtocolError("seq > 1 requires prev_manifest_hash")
    return canonical_json({
        "input_manifest_sha256": input_manifest_sha256,
        "job_id": job_id,
        "prev_manifest_hash": prev_manifest_hash,
        "seq": seq,
        "tenant_id": tenant_id,
    })


def seal_key_release(
    *,
    recipient_x25519_pub_32b: bytes,
    oidc_jwt_utf8: bytes,
    aad: bytes,
    payload: KeyReleasePayload,
    domain_spec: AttestationDomainSpec = DEFAULT_DOMAIN_SPEC,
) -> bytes:
    """Single-shot RFC 9180 HPKE Base seal: returns ``enc(32B) || ct``."""
    _require_bytes(recipient_x25519_pub_32b, X25519_KEY_LEN, "recipient_x25519_pub_32b")
    info = key_release_info(oidc_jwt_utf8, domain_spec=domain_spec)
    pt = encode_key_release_plaintext(payload)
    pkr = KEMKey.from_pyca_cryptography_key(_x25519_pub_from_raw(recipient_x25519_pub_32b))
    enc, sender = HPKE_SUITE.create_sender_context(pkr, info=info)
    return enc + sender.seal(pt, aad=aad)


def open_key_release(
    *,
    sealed: bytes,
    recipient_x25519_priv: Any,
    oidc_jwt_utf8: bytes,
    aad: bytes,
    expected_seq: int,
    expected_prev_manifest_hash: str | None,
    domain_spec: AttestationDomainSpec = DEFAULT_DOMAIN_SPEC,
) -> KeyReleasePayload:
    if type(sealed) is not bytes or len(sealed) <= HPKE_ENC_LEN + AEAD_TAG_LEN:
        raise CryptoProtocolError("key-release ciphertext too short")
    enc = sealed[:HPKE_ENC_LEN]
    ct = sealed[HPKE_ENC_LEN:]
    info = key_release_info(oidc_jwt_utf8, domain_spec=domain_spec)
    skr = _as_kem_private_key(recipient_x25519_priv)
    try:
        pt = HPKE_SUITE.create_recipient_context(enc, skr, info=info).open(ct, aad=aad)
    except Exception as exc:
        raise CryptoProtocolError("key-release HPKE decryption failed") from exc
    return parse_key_release_plaintext(
        pt,
        expected_seq=expected_seq,
        expected_prev_manifest_hash=expected_prev_manifest_hash,
    )


# ---- Key-Broker v2 protocol: identity, Grant v2, release receipt v2 ---------
#
# Byte-for-byte aligned with ``tee/key_broker/protocol.py`` (names + constants). The
# OIDC *audience* is taken from the ``AttestationDomainSpec`` (``broker_audience_v2``)
# so generic ``tee-platform`` deployments keep their own audience namespace.

BROKER_AUDIENCE_V2 = "https://byblio.ai/threadline/attestation/key-broker/v2"
EAT_NONCE_CHALLENGE_DOMAIN_V2 = b"threadline-gcp-broker-challenge-v2\x00"
EAT_NONCE_IDENTITY_DOMAIN_V2 = b"threadline-gcp-broker-identity-v2\x00"
BROKER_PARK_INFO_V2_PREFIX = b"threadline-broker-park-v2\x00"
SIG_DOMAIN_BATCH_RELEASE_V2 = b"threadline/broker-release-receipt/v2\x00"
SIG_DOMAIN_PARK_GRANT_V2 = b"threadline/park-grant-v2\x00"
BROKER_RELEASE_DOMAIN = b"threadline/broker-release/v1\x00"
SIG_DOMAIN_WORKER_POOL_STATE = b"threadline/worker-pool-state/v1\x00"
SIG_DOMAIN_POOL_ADDENDUM_V1 = b"threadline/broker-pool-addendum/v1\x00"

PARK_GRANT_SCHEMA = "tl.park-grant/v2"
PARK_AAD_VERSION = "tl.park-aad/v2"
BROKER_IDENTITY_SCHEMA = "tl.broker-identity/v2"
RELEASE_RECEIPT_SCHEMA_V2 = "tl.broker-release-receipt/v2"
RELEASE_BATCH_SCHEMA_V2 = "tl.broker-release-batch/v2"
BROKER_RELEASE_SCHEMA = "tl.broker-release/v1"
POOL_ADDENDUM_SCHEMA_V1 = "tl.broker-pool-addendum/v1"
ISOLATION_PROFILE_SINGLE_TENANT = "single_tenant_3phase_v1"
ISOLATION_PROFILE_SHARED_TEE = "shared_tee_3phase_subproc_v1"
BATCH_LEAF_PREFIX = b"tl-batch-leaf-v1\x00"
BATCH_NODE_PREFIX = b"tl-batch-node-v1\x00"

VM_MODE_DISPOSABLE = "disposable"
VM_MODE_SHARED_POOL = "shared_pool"
VM_MODES = (VM_MODE_DISPOSABLE, VM_MODE_SHARED_POOL)
MAX_SUPERSEDING_RELEASES = 3
MIN_BOOT_NONCE_LEN = 32
MAX_BOOT_NONCE_LEN = 128

BROKER_COBATCH_MODES = ("single_tenant", "opt_in_shared_tee_v1", ROLLING_BROKER_MODE)
GRANT_COBATCH_MODES = ("none", "shared_tee_v1", ROLLING_GRANT_MODE)
MAX_COBATCH_TENANTS = 16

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


def broker_identity_doc(
    *,
    boot_id: str,
    hpke_pub_32b: bytes,
    sign_pub_32b: bytes,
    active_policy_sha256: str,
    active_policy_version: int,
    cobatch_mode: str = "single_tenant",
    max_grant_ttl_seconds: int = MAX_GRANT_TTL_SECONDS,
) -> dict[str, Any]:
    """Canonical ``tl.broker-identity/v2`` document (attested via ``eat_nonce[1]``)."""
    _require_hex64(boot_id, "boot_id")
    _require_bytes(hpke_pub_32b, X25519_KEY_LEN, "hpke_pub_32b")
    _require_bytes(sign_pub_32b, ED25519_KEY_LEN, "sign_pub_32b")
    _require_hex64(active_policy_sha256, "active_policy_sha256")
    if type(active_policy_version) is not int or active_policy_version < 1:
        raise CryptoProtocolError("active_policy_version must be a positive integer")
    if type(max_grant_ttl_seconds) is not int or max_grant_ttl_seconds < 1:
        raise CryptoProtocolError("max_grant_ttl_seconds must be a positive integer")
    if cobatch_mode not in BROKER_COBATCH_MODES:
        raise CryptoProtocolError("broker cobatch_mode invalid")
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
    """Strictly validate a (received) broker identity document."""
    if not isinstance(doc, dict) or set(doc.keys()) != _IDENTITY_FIELDS:
        raise CryptoProtocolError("broker identity schema mismatch")
    if doc["schema"] != BROKER_IDENTITY_SCHEMA:
        raise CryptoProtocolError("broker identity schema mismatch")
    rebuilt = broker_identity_doc(
        boot_id=doc["boot_id"] if isinstance(doc["boot_id"], str) else "",
        hpke_pub_32b=_decode_b64_exact(doc["hpke_pub_b64"], X25519_KEY_LEN, "hpke_pub_b64"),
        sign_pub_32b=_decode_b64_exact(doc["sign_pub_b64"], ED25519_KEY_LEN, "sign_pub_b64"),
        active_policy_sha256=doc["active_policy_sha256"]
        if isinstance(doc["active_policy_sha256"], str)
        else "",
        active_policy_version=doc["active_policy_version"],
        cobatch_mode=doc["cobatch_mode"] if isinstance(doc["cobatch_mode"], str) else "",
        max_grant_ttl_seconds=doc["max_grant_ttl_seconds"],
    )
    if canonical_json(rebuilt) != canonical_json(doc):
        raise CryptoProtocolError("broker identity is not canonical")
    return doc


def broker_identity_sha256_hex(identity_doc: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_json(dict(identity_doc))).hexdigest()


def compute_broker_eat_nonces_v2(
    *,
    client_nonce_32b: bytes,
    identity_doc: Mapping[str, Any],
) -> list[str]:
    """``eat_nonce`` list for ``key-broker/v2``: ``[challenge, identity]``."""
    _require_bytes(client_nonce_32b, 32, "client_nonce_32b")
    validate_broker_identity_doc(dict(identity_doc))
    n0 = hashlib.sha256(EAT_NONCE_CHALLENGE_DOMAIN_V2 + client_nonce_32b).hexdigest()
    n1 = hashlib.sha256(EAT_NONCE_IDENTITY_DOMAIN_V2 + canonical_json(dict(identity_doc))).hexdigest()
    return [n0, n1]


def normalize_cobatch(raw: Any) -> dict[str, Any]:
    """Absent -> ``{"mode":"none","max_tenants":1}``; otherwise strict ``{mode, max_tenants}``."""
    if raw is None:
        return {"mode": "none", "max_tenants": 1}
    if not isinstance(raw, dict) or set(raw.keys()) != {"mode", "max_tenants"}:
        raise CryptoProtocolError("cobatch schema mismatch")
    mode = raw["mode"]
    mt = raw["max_tenants"]
    if mode not in GRANT_COBATCH_MODES:
        raise CryptoProtocolError("cobatch mode invalid")
    if type(mt) is not int or not (1 <= mt <= MAX_COBATCH_TENANTS):
        raise CryptoProtocolError("cobatch max_tenants out of bounds")
    if mode == ROLLING_GRANT_MODE and mt != ROLLING_SLOTS:
        raise CryptoProtocolError("rolling consent requires exactly four concurrent slots")
    if mode == "none" and mt != 1:
        raise CryptoProtocolError("cobatch max_tenants must equal 1 for this mode")
    return {"mode": mode, "max_tenants": mt}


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
    """Canonical ``tl.park-aad/v2`` binding client -> Broker park grant."""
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
        raise CryptoProtocolError("park AAD schema mismatch")
    if doc["aad_version"] != PARK_AAD_VERSION:
        raise CryptoProtocolError("park AAD version mismatch")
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
        raise CryptoProtocolError("park AAD is not canonical")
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
        raise CryptoProtocolError("seq == 1 must have prev_manifest_hash == null")
    if payload.seq > 1 and payload.prev_manifest_hash is None:
        raise CryptoProtocolError("seq > 1 requires prev_manifest_hash")
    _require_hex64(payload.input_manifest_sha256, "input_manifest_sha256")
    if not isinstance(payload.bundle_keys, Mapping) or not payload.bundle_keys:
        raise CryptoProtocolError("bundle_keys must be non-empty")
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
        raise CryptoProtocolError("allowed_worker_image_digests must be non-empty")
    if not payload.allowed_worker_weights_hashes:
        raise CryptoProtocolError("allowed_worker_weights_hashes must be non-empty")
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
        raise CryptoProtocolError("ttl_seconds out of bounds")
    if type(payload.max_attempts) is not int or payload.max_attempts != 1:
        raise CryptoProtocolError("max_attempts must equal 1")
    if tenant_id_from_pub(payload.tenant_pub) != payload.tenant_id:
        raise CryptoProtocolError("tenant_id does not equal SHA-256(tenant_pub)")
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
        raise CryptoProtocolError("park grant plaintext must be a JSON object")
    if _FORBIDDEN_ROOT_KEY_FIELDS.intersection(doc.keys()):
        raise CryptoProtocolError("reusable root keys are forbidden in park grant")
    if doc.get("schema") != PARK_GRANT_SCHEMA:
        raise CryptoProtocolError("park grant schema mismatch")
    keys = set(doc.keys())
    if keys != _PARK_GRANT_V2_FIELDS and keys != (_PARK_GRANT_V2_FIELDS - {"cobatch"}):
        raise CryptoProtocolError("park grant schema mismatch")
    if canonical_json(doc) != raw:
        raise CryptoProtocolError("park grant plaintext is not canonical")

    tenant_pub = _decode_b64_exact(doc["tenant_pub_b64"], ED25519_KEY_LEN, "tenant_pub_b64")
    tenant_sig = _decode_b64_exact(doc["tenant_sig_b64"], ED25519_SIG_LEN, "tenant_sig_b64")
    tenant_id = _require_hex64(doc["tenant_id"], "tenant_id")
    if tenant_id_from_pub(tenant_pub) != tenant_id:
        raise CryptoProtocolError("tenant_id does not equal SHA-256(tenant_pub)")
    unsigned = canonical_json({k: v for k, v in doc.items() if k != "tenant_sig_b64"})
    try:
        Ed25519PublicKey.from_public_bytes(tenant_pub).verify(
            tenant_sig, SIG_DOMAIN_PARK_GRANT_V2 + unsigned
        )
    except InvalidSignature as exc:
        raise CryptoProtocolError("tenant Ed25519 signature invalid") from exc

    raw_bundles = doc["bundle_keys"]
    if not isinstance(raw_bundles, dict) or not raw_bundles:
        raise CryptoProtocolError("bundle_keys must be non-empty")
    bundle_keys = {
        _require_id(bid, "bundle_id"): _decode_b64_exact(b64k, AEAD_KEY_LEN, "bundle_key")
        for bid, b64k in raw_bundles.items()
    }
    raw_prior = doc["prior_state_key"]
    prior_state_key = (
        None if raw_prior is None else _decode_b64_exact(raw_prior, AEAD_KEY_LEN, "prior_state_key")
    )
    client_export_pubkey = _decode_b64_exact(
        doc["client_export_pubkey"], X25519_KEY_LEN, "client_export_pubkey"
    )
    seq = _require_seq(doc["seq"])
    prev_manifest_hash = _require_hex64_or_null(doc["prev_manifest_hash"], "prev_manifest_hash")
    if seq == 1 and prev_manifest_hash is not None:
        raise CryptoProtocolError("seq == 1 must have prev_manifest_hash == null")
    if seq > 1 and prev_manifest_hash is None:
        raise CryptoProtocolError("seq > 1 requires prev_manifest_hash")

    raw_imgs = doc["allowed_worker_image_digests"]
    raw_weights = doc["allowed_worker_weights_hashes"]
    if not isinstance(raw_imgs, list) or not raw_imgs:
        raise CryptoProtocolError("allowed_worker_image_digests must be non-empty list")
    if not isinstance(raw_weights, list) or not raw_weights:
        raise CryptoProtocolError("allowed_worker_weights_hashes must be non-empty list")
    imgs = tuple(_require_sha256_digest(d, "allowed_worker_image_digest") for d in raw_imgs)
    weights = tuple(_require_weights_hash(w, "allowed_worker_weights_hash") for w in raw_weights)

    ttl = doc["ttl_seconds"]
    if type(ttl) is not int or not (MIN_GRANT_TTL_SECONDS <= ttl <= MAX_GRANT_TTL_SECONDS):
        raise CryptoProtocolError("ttl_seconds out of bounds")
    max_att = doc["max_attempts"]
    if type(max_att) is not int or max_att != 1:
        raise CryptoProtocolError("max_attempts must equal 1")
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
) -> bytes:
    """HPKE-seal a signed Grant v2 to the attested Broker."""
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
        raise CryptoProtocolError("park grant AAD mismatch")
    pt = encode_park_grant_plaintext(payload)
    pkr = KEMKey.from_pyca_cryptography_key(_x25519_pub_from_raw(broker_hpke_pub_32b))
    enc, sender = HPKE_SUITE.create_sender_context(pkr, info=info)
    return enc + sender.seal(pt, aad=aad)


def open_park_grant(
    *,
    sealed: bytes,
    broker_hpke_priv: Any,
    broker_identity_sha256: str,
    aad: bytes,
) -> tuple[ParkGrantPayload, str]:
    """Open a client's Grant v2 HPKE envelope inside the Broker TEE.

    Returns ``(parsed_grant, grant_digest_hex)`` (SHA-256 of the exact decrypted plaintext).
    """
    if type(sealed) is not bytes or len(sealed) <= HPKE_ENC_LEN + AEAD_TAG_LEN:
        raise CryptoProtocolError("park grant ciphertext too short")
    aad_doc = parse_park_grant_aad(aad)
    if aad_doc["broker_identity_sha256"] != broker_identity_sha256:
        raise CryptoProtocolError("park AAD broker_identity_sha256 mismatch")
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
        raise CryptoProtocolError("park grant HPKE decryption failed") from exc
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
        raise CryptoProtocolError("park grant AAD mismatch")
    return grant, hashlib.sha256(pt).hexdigest()


# ---- Batch Merkle tree (release receipt v2) --------------------------------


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


def _batch_split_point(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def batch_merkle_root(leaf_hashes: Sequence[bytes]) -> bytes:
    n = len(leaf_hashes)
    if n == 0:
        raise CryptoProtocolError("merkle tree requires at least one leaf")
    if n == 1:
        return leaf_hashes[0]
    k = _batch_split_point(n)
    return batch_node_hash(batch_merkle_root(leaf_hashes[:k]), batch_merkle_root(leaf_hashes[k:]))


def batch_merkle_proof(leaf_hashes: Sequence[bytes], index: int) -> list[dict[str, str]]:
    """RFC 6962-style audit path ``[{"side": "left"|"right", "hash_hex": ...}]`` (leaf -> root)."""
    n = len(leaf_hashes)
    if not (0 <= index < n):
        raise CryptoProtocolError("merkle leaf index out of range")
    if n == 1:
        return []
    k = _batch_split_point(n)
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
        raise CryptoProtocolError("merkle proof malformed")
    for step in proof:
        if not isinstance(step, Mapping) or set(step.keys()) != {"side", "hash_hex"}:
            raise CryptoProtocolError("merkle proof malformed")
        sib = bytes.fromhex(_require_hex64(step["hash_hex"], "merkle proof hash"))
        if step["side"] == "left":
            acc = batch_node_hash(sib, acc)
        elif step["side"] == "right":
            acc = batch_node_hash(acc, sib)
        else:
            raise CryptoProtocolError("merkle proof side invalid")
    if acc.hex() != root_hex:
        raise CryptoProtocolError("merkle proof does not match batch_merkle_root")


def verify_release_receipt_v2(
    receipt: Mapping[str, Any],
    signature_b64: str,
    broker_sign_pub_32b: bytes,
) -> None:
    """Verify v2 per-job receipt signature and its Merkle inclusion proof."""
    verify_broker_message(SIG_DOMAIN_BATCH_RELEASE_V2, receipt, signature_b64, broker_sign_pub_32b)
    if receipt.get("schema") != RELEASE_RECEIPT_SCHEMA_V2:
        raise CryptoProtocolError("release receipt schema mismatch")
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


# ---- Root key parsing (Ed25519 + PIV ECDSA P-256) --------------------------


class _RootVerifier:
    """Unified verifier for 64-byte wire signatures (Ed25519 or raw r||s P-256)."""

    def __init__(self, algorithm: str, key: Any, pubkey_raw: bytes) -> None:
        self.algorithm = algorithm
        self._key = key
        self.pubkey_raw = pubkey_raw

    def verify(self, signature: bytes, message: bytes) -> None:
        if len(signature) != 64:
            raise InvalidSignature()
        if self.algorithm == "ed25519":
            self._key.verify(signature, message)
        else:
            r = int.from_bytes(signature[:32], "big")
            s = int.from_bytes(signature[32:], "big")
            self._key.verify(encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))


def parse_root_keys(roots_doc: Mapping[str, Any]) -> dict[str, _RootVerifier]:
    """Parse ``roots-v1.json`` root_keys (Ed25519 + 65B SEC1 P-256; rejects duplicates & dual-key entries)."""
    raw_keys = roots_doc.get("root_keys")
    if not isinstance(raw_keys, Sequence) or isinstance(raw_keys, (str, bytes)):
        raise CryptoProtocolError("roots_doc.root_keys must be a list")
    out: dict[str, _RootVerifier] = {}
    seen_pubkeys: set[tuple[str, bytes]] = set()
    for entry in raw_keys:
        if not isinstance(entry, Mapping):
            raise CryptoProtocolError("root_keys entry must be an object")
        kid = entry.get("key_id")
        if not isinstance(kid, str) or not kid:
            raise CryptoProtocolError("root key_id missing or invalid")
        if kid in out:
            raise CryptoProtocolError(f"duplicate root key_id: {kid}")
        if "ed25519_pubkey_b64" in entry and "pubkey_b64" in entry:
            raise CryptoProtocolError(f"ambiguous dual-key root entry: {kid}")
        alg = entry.get("algorithm", "ed25519")
        if alg == "ed25519":
            pub_raw = _decode_b64_exact(
                entry.get("ed25519_pubkey_b64"), ED25519_KEY_LEN, "ed25519_pubkey_b64"
            )
            if (alg, pub_raw) in seen_pubkeys:
                raise CryptoProtocolError(f"duplicate root public key: {kid}")
            seen_pubkeys.add((alg, pub_raw))
            out[kid] = _RootVerifier(alg, Ed25519PublicKey.from_public_bytes(pub_raw), pub_raw)
        elif alg == "ecdsa-p256-sha256":
            raw = _decode_b64_exact(entry.get("pubkey_b64"), 65, "pubkey_b64")
            if raw[0] != 4:
                raise CryptoProtocolError("P-256 root key must be 65-byte uncompressed SEC1")
            if (alg, raw) in seen_pubkeys:
                raise CryptoProtocolError(f"duplicate root public key: {kid}")
            try:
                pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)
            except ValueError as exc:
                raise CryptoProtocolError("invalid P-256 root public key") from exc
            seen_pubkeys.add((alg, raw))
            out[kid] = _RootVerifier(alg, pub, raw)
        else:
            raise CryptoProtocolError(f"unsupported root key algorithm: {alg}")
    return out


# ---- broker-release-v1 (client pin source) ----------------------------------


def verify_broker_release(
    roots_doc: Mapping[str, Any],
    envelope: Mapping[str, Any],
    *,
    now: int,
    expected_audience: str,
    stored_min_version: int = 0,
) -> dict[str, Any]:
    """Verify a threshold-signed ``tl.broker-release/v1`` (domain separated from worker policies)."""
    if roots_doc.get("schema_version") != 1:
        raise CryptoProtocolError("unsupported roots schema_version")
    threshold = int(roots_doc["signature_threshold"])
    if threshold < 1:
        raise CryptoProtocolError("invalid signature_threshold")
    root_map = parse_root_keys(roots_doc)
    try:
        payload_bytes = base64.b64decode(str(envelope["canonical_payload_b64"]).encode("ascii"), validate=True)
    except (KeyError, ValueError, binascii.Error) as exc:
        raise CryptoProtocolError("broker release payload invalid") from exc
    if hashlib.sha256(payload_bytes).hexdigest() != envelope.get("release_sha256_hex"):
        raise CryptoProtocolError("release_sha256_hex mismatch")
    verified: set[str] = set()
    verified_keys: set[tuple[str, bytes]] = set()
    for sig_entry in envelope.get("signatures", []):
        kid = str(sig_entry.get("key_id") or "")
        if kid in verified or kid not in root_map:
            continue
        rv = root_map[kid]
        if (rv.algorithm, rv.pubkey_raw) in verified_keys:
            continue
        try:
            sig = _decode_b64_exact(sig_entry.get("signature_b64"), ED25519_SIG_LEN, "signature_b64")
            rv.verify(sig, BROKER_RELEASE_DOMAIN + payload_bytes)
            verified.add(kid)
            verified_keys.add((rv.algorithm, rv.pubkey_raw))
        except (InvalidSignature, CryptoProtocolError):
            continue
    if len(verified) < threshold:
        raise CryptoProtocolError("broker release signature threshold not met")
    rel = _strict_json_loads(payload_bytes)
    if not isinstance(rel, dict) or canonical_json(rel) != payload_bytes:
        raise CryptoProtocolError("broker release payload is not canonical JSON object")
    if rel.get("schema") != BROKER_RELEASE_SCHEMA:
        raise CryptoProtocolError("unexpected broker-release schema")
    if rel.get("hwmodel") != "GCP_INTEL_TDX" or rel.get("require_support_attribute") != "STABLE":
        raise CryptoProtocolError("invalid broker release hwmodel / support attribute")
    if rel.get("audience") != expected_audience:
        raise CryptoProtocolError("broker release audience mismatch")
    if rel.get("cobatch_mode") not in BROKER_COBATCH_MODES:
        raise CryptoProtocolError("invalid broker release cobatch_mode")
    # Tolerant parse: allow loading existing opt_in_shared_tee_v1 releases with
    # empty multi_tenant_worker_digests (single-tenant jobs keep working); fail closed at
    # grant-seal/park/release gates whenever shared_tee_v1 or n_tenants > 1 is requested.
    mtd = rel.get("multi_tenant_worker_digests")
    if not isinstance(mtd, list):
        raise CryptoProtocolError("broker release multi_tenant_worker_digests invalid")
    for d in mtd:
        _require_sha256_digest(d, "multi_tenant_worker_digest")
    if rel["cobatch_mode"] == "single_tenant" and mtd:
        raise CryptoProtocolError("multi_tenant_worker_digests must be empty for single_tenant")
    ver = rel.get("release_version")
    if type(ver) is not int or ver < 1:
        raise CryptoProtocolError("invalid release_version")
    min_required = max(int(roots_doc.get("min_broker_release_version", 1)), stored_min_version)
    if ver < min_required:
        raise CryptoProtocolError("broker release version rollback rejected")
    if (
        type(rel.get("issued_at")) is not int
        or type(rel.get("expires_at")) is not int
        or rel["expires_at"] <= now
        or rel["expires_at"] <= rel["issued_at"]
    ):
        raise CryptoProtocolError("broker release expired or invalid validity window")
    for fld in ("project_id", "service_account"):
        if not isinstance(rel.get(fld), str) or not rel[fld]:
            raise CryptoProtocolError(f"broker release {fld} missing")
    imgs = rel.get("allowed_image_digests")
    if not isinstance(imgs, list) or not imgs:
        raise CryptoProtocolError("broker release allowed_image_digests missing")
    for d in imgs:
        _require_sha256_digest(d, "allowed_image_digest")
    if type(rel.get("min_swversion")) is not int or rel["min_swversion"] < 1:
        raise CryptoProtocolError("broker release min_swversion invalid")
    return rel


def build_signed_broker_release(
    *,
    root_signers: Sequence[tuple[str, Ed25519PrivateKey]],
    release: Mapping[str, Any],
    signature_threshold: int = 2,
    rekor_log_id_hex: str,
    rekor_origin: str,
    rekor_priv: Ed25519PrivateKey,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build ``(envelope, rekor_bundle)`` for offline/test provisioning of a broker release.

    The Rekor entry is a ``hashedrekord`` whose ``spec.data.hash.value`` is
    ``SHA256(canonical release payload)``.
    """
    canonical_payload = canonical_json(dict(release))
    release_sha = hashlib.sha256(canonical_payload).hexdigest()
    envelope = {
        "canonical_payload_b64": base64.b64encode(canonical_payload).decode("ascii"),
        "release_sha256_hex": release_sha,
        "signatures": [
            {
                "key_id": kid,
                "signature_b64": base64.b64encode(
                    priv.sign(BROKER_RELEASE_DOMAIN + canonical_payload)
                ).decode("ascii"),
            }
            for kid, priv in root_signers[:signature_threshold]
        ],
    }
    entry_bytes = canonical_json({
        "apiVersion": "0.0.1",
        "kind": "hashedrekord",
        "spec": {"data": {"hash": {"algorithm": "sha256", "value": release_sha}}},
    })
    leaf = rfc6962_leaf_hash(entry_bytes)
    root_hash = rfc6962_merkle_root([leaf])
    checkpoint_body = f"{rekor_origin}\n1\n{base64.b64encode(root_hash).decode('ascii')}\n"
    checkpoint_sig = rekor_priv.sign(checkpoint_body.encode("utf-8"))
    rekor_bundle = {
        "log_id_hex": rekor_log_id_hex,
        "log_index": 0,
        "tree_size": 1,
        "entry_bytes_b64": base64.b64encode(entry_bytes).decode("ascii"),
        "inclusion_proof_hashes_b64": [],
        "checkpoint_body": checkpoint_body,
        "checkpoint_signature_b64": base64.b64encode(checkpoint_sig).decode("ascii"),
    }
    return envelope, rekor_bundle


def broker_release_info(
    *,
    worker_oidc_jwt_utf8: bytes,
    broker_ed25519_pub_32b: bytes,
    domain_spec: AttestationDomainSpec = DEFAULT_DOMAIN_SPEC,
) -> bytes:
    if type(worker_oidc_jwt_utf8) is not bytes or not worker_oidc_jwt_utf8:
        raise CryptoProtocolError("worker_oidc_jwt_utf8 must be non-empty bytes")
    _require_bytes(broker_ed25519_pub_32b, ED25519_KEY_LEN, "broker_ed25519_pub_32b")
    return (
        domain_spec.broker_release_info_prefix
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
    domain_spec: AttestationDomainSpec = DEFAULT_DOMAIN_SPEC,
) -> bytes:
    """HPKE-seal a single job's ``KeyReleasePayload`` from Broker -> GPU CC worker."""
    _require_bytes(worker_x25519_pub_32b, X25519_KEY_LEN, "worker_x25519_pub_32b")
    info = broker_release_info(
        worker_oidc_jwt_utf8=worker_oidc_jwt_utf8,
        broker_ed25519_pub_32b=broker_ed25519_pub_32b,
        domain_spec=domain_spec,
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
    domain_spec: AttestationDomainSpec = DEFAULT_DOMAIN_SPEC,
) -> KeyReleasePayload:
    if type(sealed) is not bytes or len(sealed) <= HPKE_ENC_LEN + AEAD_TAG_LEN:
        raise CryptoProtocolError("broker release ciphertext too short")
    enc = sealed[:HPKE_ENC_LEN]
    ct = sealed[HPKE_ENC_LEN:]
    info = broker_release_info(
        worker_oidc_jwt_utf8=worker_oidc_jwt_utf8,
        broker_ed25519_pub_32b=broker_ed25519_pub_32b,
        domain_spec=domain_spec,
    )
    skr = _as_kem_private_key(worker_x25519_priv)
    try:
        pt = HPKE_SUITE.create_recipient_context(enc, skr, info=info).open(ct, aad=aad)
    except Exception as exc:
        raise CryptoProtocolError("broker release HPKE decryption failed") from exc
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
    payload = canonical_json(dict(body))
    sig = ed25519_priv.sign(domain + payload)
    return base64.b64encode(sig).decode("ascii")


def verify_broker_message(
    domain: bytes,
    body: Mapping[str, Any],
    signature_b64: str,
    broker_ed25519_pub_32b: bytes,
) -> None:
    _require_bytes(broker_ed25519_pub_32b, ED25519_KEY_LEN, "broker_ed25519_pub_32b")
    sig = _decode_b64_exact(signature_b64, ED25519_SIG_LEN, "signature_b64")
    payload = canonical_json(dict(body))
    pub = Ed25519PublicKey.from_public_bytes(broker_ed25519_pub_32b)
    try:
        pub.verify(sig, domain + payload)
    except InvalidSignature as exc:
        raise CryptoProtocolError("broker Ed25519 signature invalid") from exc


# ---- Shared-pool worker state & broker-signed pool addendum -----------------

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
        raise CryptoProtocolError("worker_pool_state must be a JSON object")
    keys = set(state.keys())
    if not (_WORKER_POOL_STATE_REQUIRED_FIELDS <= keys <= _WORKER_POOL_STATE_ALL_FIELDS):
        raise CryptoProtocolError("worker_pool_state schema mismatch")
    boot_nonce = state.get("boot_nonce")
    if (
        not isinstance(boot_nonce, str)
        or not (MIN_BOOT_NONCE_LEN <= len(boot_nonce) <= MAX_BOOT_NONCE_LEN)
        or not boot_nonce.isascii()
        or any(ch.isspace() for ch in boot_nonce)
    ):
        raise CryptoProtocolError("worker_pool_state boot_nonce invalid")
    worker_mode = state.get("worker_mode")
    if worker_mode not in VM_MODES:
        raise CryptoProtocolError("worker_pool_state worker_mode invalid")
    release_seq = state.get("release_seq")
    if type(release_seq) is not int or not (0 <= release_seq <= 1_000_000):
        raise CryptoProtocolError("worker_pool_state release_seq invalid")
    generation = state.get("generation")
    if type(generation) is not int or not (0 <= generation <= 1_000_000):
        raise CryptoProtocolError("worker_pool_state generation invalid")
    gen_tenant_ids = state.get("gen_tenant_ids")
    if not isinstance(gen_tenant_ids, list) or len(gen_tenant_ids) > 256:
        raise CryptoProtocolError("worker_pool_state gen_tenant_ids invalid")
    for tid in gen_tenant_ids:
        _require_id(tid, "gen_tenant_id")
    active_job_ids = state.get("active_job_ids")
    if not isinstance(active_job_ids, list) or len(active_job_ids) > 256:
        raise CryptoProtocolError("worker_pool_state active_job_ids invalid")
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
            raise CryptoProtocolError("worker_pool_state pinned_broker_epoch invalid")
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
        raise CryptoProtocolError("worker_pool_state Ed25519 signature invalid") from exc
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
        raise CryptoProtocolError("pool addendum vm_mode invalid")
    _require_hex64(instance_id_sha256, "instance_id_sha256")
    if type(generation) is not int or generation < 0:
        raise CryptoProtocolError("pool addendum generation invalid")
    if type(release_seq) is not int or release_seq < 0:
        raise CryptoProtocolError("pool addendum release_seq invalid")
    if type(concurrent_tenants) is not int or concurrent_tenants < 1:
        raise CryptoProtocolError("pool addendum concurrent_tenants invalid")
    if type(gen_tenant_count) is not int or gen_tenant_count < 1:
        raise CryptoProtocolError("pool addendum gen_tenant_count invalid")
    if type(generation_cap) is not int or generation_cap < 1:
        raise CryptoProtocolError("pool addendum generation_cap invalid")
    if gen_tenant_count > generation_cap:
        raise CryptoProtocolError("pool addendum gen_tenant_count exceeds generation_cap")
    if concurrent_tenants > gen_tenant_count:
        raise CryptoProtocolError("pool addendum concurrent_tenants exceeds gen_tenant_count")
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
        raise CryptoProtocolError("pool addendum schema mismatch")
    if addendum.get("schema") != POOL_ADDENDUM_SCHEMA_V1:
        raise CryptoProtocolError("pool addendum schema mismatch")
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
            raise CryptoProtocolError("pool addendum receipt_sha256 mismatch")
    if expected_receipt_sha256 is not None:
        if validated["receipt_sha256"] != expected_receipt_sha256:
            raise CryptoProtocolError("pool addendum receipt_sha256 mismatch")
    return validated


# ---- Parameterized Artifact Sealing & Client Decryption ------------------


def artifact_member_aad(
    *,
    image_digest: str,
    job_id: str,
    member: str,
    prev_manifest_hash: str | None,
    seq: int,
    tenant_id: str,
    weights_hash: str,
    schema: ArtifactSchema | None = None,
) -> bytes:
    """Canonical sorted compact JSON AAD for ChaCha20Poly1305 artifact members."""
    if not isinstance(image_digest, str) or not _SHA256_DIGEST_RE.fullmatch(image_digest):
        raise CryptoProtocolError("image_digest must be sha256:<64hex>")
    _require_id(job_id, "job_id")
    if not isinstance(member, str) or not _MEMBER_RE.fullmatch(member) or member in {".", ".."}:
        raise CryptoProtocolError("invalid artifact member name")
    if schema is not None and member not in schema.all_allowed_members():
        raise CryptoProtocolError("unsupported artifact member for schema")
    _require_hex64_or_null(prev_manifest_hash, "prev_manifest_hash")
    _require_seq(seq)
    _require_id(tenant_id, "tenant_id")
    _require_weights_hash(weights_hash, "weights_hash")
    return canonical_json({
        "image_digest": image_digest,
        "job_id": job_id,
        "member": member,
        "prev_manifest_hash": prev_manifest_hash,
        "seq": seq,
        "tenant_id": tenant_id,
        "weights_hash": weights_hash,
    })


def seal_artifact_member(
    *,
    key_32b: bytes,
    plaintext: bytes,
    aad: bytes,
    nonce_12b: bytes | None = None,
) -> bytes:
    """Encrypt one artifact member with ChaCha20Poly1305: returns ``nonce12 || ct``."""
    _require_bytes(key_32b, AEAD_KEY_LEN, "key_32b")
    nonce = os.urandom(AEAD_NONCE_LEN) if nonce_12b is None else _require_bytes(nonce_12b, AEAD_NONCE_LEN, "nonce_12b")
    return nonce + ChaCha20Poly1305(key_32b).encrypt(nonce, plaintext, aad)


def open_artifact_member(
    *,
    key_32b: bytes,
    sealed: bytes,
    aad: bytes,
) -> bytes:
    """Decrypt ``nonce12 || ct`` artifact member with ChaCha20Poly1305."""
    _require_bytes(key_32b, AEAD_KEY_LEN, "key_32b")
    if type(sealed) is not bytes or len(sealed) < AEAD_NONCE_LEN + AEAD_TAG_LEN:
        raise CryptoProtocolError("artifact ciphertext too short")
    nonce = sealed[:AEAD_NONCE_LEN]
    ct = sealed[AEAD_NONCE_LEN:]
    try:
        return ChaCha20Poly1305(key_32b).decrypt(nonce, ct, aad)
    except InvalidTag as exc:
        raise CryptoProtocolError("artifact AEAD authentication failed") from exc


def artifact_wrap_info(
    job_id: str,
    *,
    domain_spec: AttestationDomainSpec = DEFAULT_DOMAIN_SPEC,
) -> bytes:
    _require_id(job_id, "job_id")
    return domain_spec.artifact_wrap_info_prefix + job_id.encode("utf-8")


def wrap_artifact_keys(
    *,
    client_export_pubkey_32b: bytes,
    job_id: str,
    k_graph_32b: bytes,
    s_next_32b: bytes,
    domain_spec: AttestationDomainSpec = DEFAULT_DOMAIN_SPEC,
) -> bytes:
    """HPKE-wrap ``{K_graph, S_next}`` to client's public ``client_export_pubkey``."""
    _require_bytes(client_export_pubkey_32b, X25519_KEY_LEN, "client_export_pubkey_32b")
    _require_bytes(k_graph_32b, AEAD_KEY_LEN, "k_graph_32b")
    _require_bytes(s_next_32b, AEAD_KEY_LEN, "s_next_32b")
    info = artifact_wrap_info(job_id, domain_spec=domain_spec)
    pt = canonical_json({
        "K_graph": base64.b64encode(k_graph_32b).decode("ascii"),
        "S_next": base64.b64encode(s_next_32b).decode("ascii"),
    })
    pkr = KEMKey.from_pyca_cryptography_key(_x25519_pub_from_raw(client_export_pubkey_32b))
    enc, sender = HPKE_SUITE.create_sender_context(pkr, info=info)
    return enc + sender.seal(pt, aad=b"")


def unwrap_artifact_keys(
    *,
    wrapped: bytes,
    client_export_priv: Any,
    job_id: str,
    domain_spec: AttestationDomainSpec = DEFAULT_DOMAIN_SPEC,
) -> tuple[bytes, bytes]:
    """Unwrap ``(K_graph, S_next)`` using client's X25519 export private key."""
    if type(wrapped) is not bytes or len(wrapped) <= HPKE_ENC_LEN + AEAD_TAG_LEN:
        raise CryptoProtocolError("wrapped artifact keys too short")
    enc = wrapped[:HPKE_ENC_LEN]
    ct = wrapped[HPKE_ENC_LEN:]
    info = artifact_wrap_info(job_id, domain_spec=domain_spec)
    skr = _as_kem_private_key(client_export_priv)
    try:
        pt = HPKE_SUITE.create_recipient_context(enc, skr, info=info).open(ct, aad=b"")
    except Exception as exc:
        raise CryptoProtocolError("artifact key HPKE unwrap failed") from exc
    doc = _strict_json_loads(pt)
    if not isinstance(doc, dict) or set(doc.keys()) != {"K_graph", "S_next"}:
        raise CryptoProtocolError("wrapped artifact key schema mismatch")
    return (
        _decode_b64_exact(doc["K_graph"], AEAD_KEY_LEN, "K_graph"),
        _decode_b64_exact(doc["S_next"], AEAD_KEY_LEN, "S_next"),
    )


def sign_manifest(manifest_obj: Mapping[str, Any], ed25519_priv: Ed25519PrivateKey) -> tuple[bytes, bytes]:
    """Sign canonical JSON of ``manifest_obj``; returns ``(canonical_bytes, signature_64b)``."""
    manifest_bytes = canonical_json(dict(manifest_obj))
    sig = ed25519_priv.sign(manifest_bytes)
    return manifest_bytes, sig


def verify_manifest_signature(
    manifest_bytes: bytes,
    signature_64b: bytes,
    ed25519_pub_32b: bytes,
) -> None:
    """Verify Ed25519 signature over exact ``manifest_bytes``."""
    _require_bytes(signature_64b, ED25519_SIG_LEN, "signature_64b")
    _require_bytes(ed25519_pub_32b, ED25519_KEY_LEN, "ed25519_pub_32b")
    pub = Ed25519PublicKey.from_public_bytes(ed25519_pub_32b)
    try:
        pub.verify(signature_64b, manifest_bytes)
    except InvalidSignature as exc:
        raise CryptoProtocolError("manifest Ed25519 signature invalid") from exc


@dataclass(frozen=True)
class SealedAttemptBundle:
    """Metadata returned by ``seal_job_outputs``."""

    job_id: str
    attempt_dir: Path
    manifest_bytes: bytes
    manifest_sha256: str
    manifest_sig_b64: str
    wrapped_keys_sha256: str
    member_ciphertexts_sha256: dict[str, str]


@dataclass(frozen=True)
class DecryptedOutputs:
    """Verified & decrypted output members for a completed job."""

    job_id: str
    manifest: dict[str, Any]
    manifest_bytes: bytes
    members: dict[str, bytes]
    state_key_32b: bytes


def _read_regular_file(path: Path, name: str) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise CryptoProtocolError(f"required file missing or invalid: {name}")
    return path.read_bytes()


def seal_job_outputs(
    *,
    out_dir: Path,
    sealer_context: Mapping[str, Any] | Path,
    sealer_sign_key: bytes | Path,
    attempt_dir: Path,
    schema: ArtifactSchema,
    domain_spec: AttestationDomainSpec = DEFAULT_DOMAIN_SPEC,
) -> SealedAttemptBundle:
    """Seal ``ArtifactSchema`` outputs into an immutable encrypted attempt directory."""
    if isinstance(sealer_context, Path):
        ctx = _strict_json_loads(_read_regular_file(sealer_context, "sealer_context.json"))
    else:
        ctx = dict(sealer_context)

    required_ctx = (
        "job_id",
        "tenant_id",
        "seq",
        "prev_manifest_hash",
        "image_digest",
        "weights_hash",
        "runtime_manifest_sha256",
        "input_manifest_sha256",
        "client_export_pubkey_b64",
        "eph_ed25519_pub_b64",
    )
    if not isinstance(ctx, dict) or any(k not in ctx for k in required_ctx):
        raise CryptoProtocolError("sealer context missing required fields")

    required_bytes: dict[str, bytes] = {}
    for name in schema.required_members:
        if name == "manifest.json":
            continue
        required_bytes[name] = _read_regular_file(out_dir / name, name)

    optional_bytes: dict[str, bytes] = {}
    for opt_name in schema.optional_members:
        if opt_name in required_bytes or opt_name == "manifest.json":
            continue
        opt_path = out_dir / opt_name
        if opt_path.is_file() and not opt_path.is_symlink():
            optional_bytes[opt_name] = opt_path.read_bytes()

    if isinstance(sealer_sign_key, Path):
        seed_buf = bytearray(_read_regular_file(sealer_sign_key, "sealer_sign.key"))
        secure_unlink(sealer_sign_key)
    else:
        seed_buf = bytearray(sealer_sign_key)

    k_output_buf = bytearray(os.urandom(AEAD_KEY_LEN))
    s_next_buf = bytearray(os.urandom(AEAD_KEY_LEN))

    try:
        if len(seed_buf) != ED25519_KEY_LEN:
            raise CryptoProtocolError("invalid Ed25519 signing seed length")
        ed_priv, ed_pub_raw = ed25519_from_seed(bytes(seed_buf))
        if base64.b64encode(ed_pub_raw).decode("ascii") != ctx["eph_ed25519_pub_b64"]:
            raise CryptoProtocolError("Ed25519 signing key does not match attested public key")

        client_export_pubkey = _decode_b64_exact(
            ctx["client_export_pubkey_b64"], X25519_KEY_LEN, "client_export_pubkey_b64"
        )

        all_plaintexts: dict[str, bytes] = {**required_bytes, **optional_bytes}
        members_meta: dict[str, dict[str, Any]] = {
            name: {
                "sha256": hashlib.sha256(raw).hexdigest(),
                "size_bytes": len(raw),
            }
            for name, raw in all_plaintexts.items()
        }

        manifest_schema_ver = (
            schema.manifest_schema_version
            if schema.manifest_schema_version != "tee-platform-manifest-v1"
            else domain_spec.manifest_schema_version
        )
        manifest_obj = {
            "schema_version": manifest_schema_ver,
            "job_id": ctx["job_id"],
            "tenant_id": ctx["tenant_id"],
            "seq": ctx["seq"],
            "prev_manifest_hash": ctx["prev_manifest_hash"],
            "image_digest": ctx["image_digest"],
            "weights_hash": ctx["weights_hash"],
            "runtime_manifest_sha256": ctx["runtime_manifest_sha256"],
            "input_manifest_sha256": ctx["input_manifest_sha256"],
            "eph_ed25519_pub": ctx["eph_ed25519_pub_b64"],
            "members": members_meta,
        }
        manifest_bytes, manifest_sig = sign_manifest(manifest_obj, ed_priv)
        manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()

        k_output = bytes(k_output_buf)
        s_next = bytes(s_next_buf)
        member_payloads: list[tuple[str, bytes, bytes]] = []
        for name, raw in all_plaintexts.items():
            key = s_next if (schema.state_member is not None and name == schema.state_member) else k_output
            member_payloads.append((name, raw, key))
        member_payloads.append(("manifest.json", manifest_bytes, k_output))

        sealed_members: dict[str, bytes] = {}
        member_ct_hashes: dict[str, str] = {}
        for member_name, pt, key in member_payloads:
            aad = artifact_member_aad(
                image_digest=ctx["image_digest"],
                job_id=ctx["job_id"],
                member=member_name,
                prev_manifest_hash=ctx["prev_manifest_hash"],
                seq=ctx["seq"],
                tenant_id=ctx["tenant_id"],
                weights_hash=ctx["weights_hash"],
                schema=schema,
            )
            ct = seal_artifact_member(key_32b=key, plaintext=pt, aad=aad)
            sealed_members[member_name] = ct
            member_ct_hashes[member_name] = hashlib.sha256(ct).hexdigest()

        wrapped_keys = wrap_artifact_keys(
            client_export_pubkey_32b=client_export_pubkey,
            job_id=ctx["job_id"],
            k_graph_32b=k_output,
            s_next_32b=s_next,
            domain_spec=domain_spec,
        )
        wrapped_keys_sha256 = hashlib.sha256(wrapped_keys).hexdigest()

        attempt_dir.mkdir(parents=True, exist_ok=False)
        write_immutable_file(attempt_dir / "wrapped_keys.bin", wrapped_keys)
        write_immutable_file(attempt_dir / "manifest.sig", manifest_sig)
        for member_name, ct in sealed_members.items():
            write_immutable_file(attempt_dir / f"{member_name}.enc", ct)

        manifest_sig_b64 = base64.b64encode(manifest_sig).decode("ascii")
        bundle_index = {
            "schema_version": domain_spec.attempt_schema_version,
            "job_id": ctx["job_id"],
            "tenant_id": ctx["tenant_id"],
            "seq": ctx["seq"],
            "prev_manifest_hash": ctx["prev_manifest_hash"],
            "image_digest": ctx["image_digest"],
            "weights_hash": ctx["weights_hash"],
            "eph_ed25519_pub": ctx["eph_ed25519_pub_b64"],
            "manifest_sha256": manifest_sha256,
            "manifest_sig_b64": manifest_sig_b64,
            "wrapped_keys_sha256": wrapped_keys_sha256,
            "members_ciphertext_sha256": member_ct_hashes,
        }
        write_immutable_file(attempt_dir / "bundle_index.json", canonical_json(bundle_index))

        return SealedAttemptBundle(
            job_id=ctx["job_id"],
            attempt_dir=attempt_dir,
            manifest_bytes=manifest_bytes,
            manifest_sha256=manifest_sha256,
            manifest_sig_b64=manifest_sig_b64,
            wrapped_keys_sha256=wrapped_keys_sha256,
            member_ciphertexts_sha256=member_ct_hashes,
        )
    finally:
        zeroize_bytearray(seed_buf)
        zeroize_bytearray(k_output_buf)
        zeroize_bytearray(s_next_buf)


def decrypt_sealed_outputs(
    *,
    result_doc: Mapping[str, Any],
    client_export_priv: Any,
    job_id: str,
    tenant_id: str,
    seq: int,
    prev_manifest_hash: str | None,
    image_digest: str,
    weights_hash: str,
    schema: ArtifactSchema,
    worker_ed25519_pub_32b: bytes,
    domain_spec: AttestationDomainSpec = DEFAULT_DOMAIN_SPEC,
    expected_input_manifest_sha256: str | None = None,
    expected_runtime_manifest_sha256: str | None = None,
) -> DecryptedOutputs:
    """Verify Ed25519 manifest signature, unwrap HPKE keys, and decrypt all ``ArtifactSchema`` members."""
    manifest_bytes = base64.b64decode(str(result_doc["manifest_json_b64"]).encode("ascii"), validate=True)
    manifest_sig = base64.b64decode(str(result_doc["manifest_signature_b64"]).encode("ascii"), validate=True)
    verify_manifest_signature(manifest_bytes, manifest_sig, worker_ed25519_pub_32b)

    manifest_obj = _strict_json_loads(manifest_bytes)
    if not isinstance(manifest_obj, dict):
        raise CryptoProtocolError("manifest must be a JSON object")
    expected_eph_pub_b64 = base64.b64encode(worker_ed25519_pub_32b).decode("ascii")
    if (
        manifest_obj.get("job_id") != job_id
        or manifest_obj.get("tenant_id") != tenant_id
        or manifest_obj.get("seq") != seq
        or manifest_obj.get("prev_manifest_hash") != prev_manifest_hash
        or manifest_obj.get("image_digest") != image_digest
        or manifest_obj.get("weights_hash") != weights_hash
        or manifest_obj.get("eph_ed25519_pub") != expected_eph_pub_b64
    ):
        raise CryptoProtocolError("manifest identity binding mismatch")
    if (
        expected_input_manifest_sha256 is not None
        and manifest_obj.get("input_manifest_sha256") != expected_input_manifest_sha256
    ):
        raise CryptoProtocolError("manifest input_manifest_sha256 mismatch")
    if (
        expected_runtime_manifest_sha256 is not None
        and manifest_obj.get("runtime_manifest_sha256") != expected_runtime_manifest_sha256
    ):
        raise CryptoProtocolError("manifest runtime_manifest_sha256 mismatch")

    wrapped = base64.b64decode(str(result_doc["wrapped_artifact_keys_b64"]).encode("ascii"), validate=True)
    k_output, s_next = unwrap_artifact_keys(
        wrapped=wrapped,
        client_export_priv=client_export_priv,
        job_id=job_id,
        domain_spec=domain_spec,
    )

    sealed_members = result_doc.get("sealed_members")
    if not isinstance(sealed_members, Mapping):
        raise CryptoProtocolError("sealed_members must be a mapping")

    allowed = set(schema.all_allowed_members())
    for name in sealed_members:
        if name not in allowed:
            raise CryptoProtocolError(f"unexpected sealed member: {name}")
    for req_name in schema.required_members:
        if req_name not in sealed_members:
            raise CryptoProtocolError(f"missing required sealed member: {req_name}")
    if "manifest.json" not in sealed_members:
        raise CryptoProtocolError("missing sealed manifest.json")

    decrypted: dict[str, bytes] = {}
    for member_name, b64_ct in sealed_members.items():
        ct = base64.b64decode(str(b64_ct).encode("ascii"), validate=True)
        key = s_next if (schema.state_member is not None and member_name == schema.state_member) else k_output
        aad = artifact_member_aad(
            image_digest=image_digest,
            job_id=job_id,
            member=member_name,
            prev_manifest_hash=prev_manifest_hash,
            seq=seq,
            tenant_id=tenant_id,
            weights_hash=weights_hash,
            schema=schema,
        )
        decrypted[member_name] = open_artifact_member(key_32b=key, sealed=ct, aad=aad)

    if decrypted["manifest.json"] != manifest_bytes:
        raise CryptoProtocolError("decrypted manifest.json mismatch")

    manifest_members = manifest_obj.get("members")
    if not isinstance(manifest_members, Mapping):
        raise CryptoProtocolError("manifest missing members table")
    expected_member_names = set(manifest_members.keys())
    actual_member_names = set(decrypted.keys()) - {"manifest.json"}
    if actual_member_names != expected_member_names:
        raise CryptoProtocolError("sealed members do not match manifest members")
    for member_name, raw_pt in decrypted.items():
        if member_name == "manifest.json":
            continue
        meta = manifest_members.get(member_name)
        if not isinstance(meta, Mapping):
            raise CryptoProtocolError(f"member missing from manifest: {member_name}")
        if hashlib.sha256(raw_pt).hexdigest() != meta.get("sha256") or len(raw_pt) != meta.get("size_bytes"):
            raise CryptoProtocolError(f"member digest mismatch: {member_name}")

    return DecryptedOutputs(
        job_id=job_id,
        manifest=manifest_obj,
        manifest_bytes=manifest_bytes,
        members=decrypted,
        state_key_32b=s_next,
    )


# ---- Threshold Ed25519 Release Policy & RFC 6962 Rekor Verification -------


def rfc6962_leaf_hash(entry_bytes: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + entry_bytes).digest()


def rfc6962_node_hash(left: bytes, right: bytes) -> bytes:
    if len(left) != 32 or len(right) != 32:
        raise CryptoProtocolError("RFC 6962 node hashes must be 32 bytes")
    return hashlib.sha256(b"\x01" + left + right).digest()


def _largest_power_of_two_less_than(n: int) -> int:
    return 1 << ((n - 1).bit_length() - 1)


def rfc6962_merkle_root(leaf_hashes: Sequence[bytes]) -> bytes:
    if not leaf_hashes:
        raise CryptoProtocolError("Merkle tree requires at least one leaf")
    if len(leaf_hashes) == 1:
        return leaf_hashes[0]
    k = _largest_power_of_two_less_than(len(leaf_hashes))
    return rfc6962_node_hash(
        rfc6962_merkle_root(leaf_hashes[:k]),
        rfc6962_merkle_root(leaf_hashes[k:]),
    )


def rfc6962_inclusion_proof(leaf_hashes: Sequence[bytes], leaf_index: int) -> list[bytes]:
    n = len(leaf_hashes)
    if n == 0 or not (0 <= leaf_index < n):
        raise CryptoProtocolError("invalid leaf_index for Merkle tree")
    if n == 1:
        return []
    k = _largest_power_of_two_less_than(n)
    if leaf_index < k:
        return rfc6962_inclusion_proof(leaf_hashes[:k], leaf_index) + [
            rfc6962_merkle_root(leaf_hashes[k:])
        ]
    return rfc6962_inclusion_proof(leaf_hashes[k:], leaf_index - k) + [
        rfc6962_merkle_root(leaf_hashes[:k])
    ]


def compute_rfc6962_root_from_proof(
    *,
    leaf_hash: bytes,
    leaf_index: int,
    tree_size: int,
    proof: Sequence[bytes],
) -> bytes:
    if len(leaf_hash) != 32 or tree_size <= 0 or not (0 <= leaf_index < tree_size):
        raise CryptoProtocolError("invalid RFC 6962 inclusion proof bounds")
    fn = leaf_index
    sn = tree_size - 1
    r = leaf_hash
    idx = 0
    while sn != 0:
        if idx >= len(proof):
            raise CryptoProtocolError("inclusion proof truncated")
        sibling = proof[idx]
        idx += 1
        if len(sibling) != 32:
            raise CryptoProtocolError("sibling hash must be 32 bytes")
        if (fn & 1) == 1 or fn == sn:
            r = rfc6962_node_hash(sibling, r)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            r = rfc6962_node_hash(r, sibling)
        fn >>= 1
        sn >>= 1
    if idx != len(proof):
        raise CryptoProtocolError("inclusion proof has trailing hashes")
    return r


def verify_threshold_release_policy(
    roots_doc: Mapping[str, Any],
    envelope: Mapping[str, Any],
    *,
    now: int,
    stored_min_version: int = 0,
) -> dict[str, Any]:
    """Verify threshold Ed25519 signatures and monotonic version anti-rollback."""
    if roots_doc.get("schema_version") != 1:
        raise CryptoProtocolError("unsupported roots schema_version")
    threshold = int(roots_doc["signature_threshold"])
    if threshold < 1:
        raise CryptoProtocolError("invalid signature_threshold")
    root_map = parse_root_keys(roots_doc)

    payload_bytes = base64.b64decode(str(envelope["canonical_payload_b64"]).encode("ascii"), validate=True)
    verified_ids: set[str] = set()
    verified_keys: set[tuple[str, bytes]] = set()
    for sig_entry in envelope.get("signatures", []):
        kid = str(sig_entry.get("key_id") or "")
        if kid in verified_ids or kid not in root_map:
            continue
        rv = root_map[kid]
        if (rv.algorithm, rv.pubkey_raw) in verified_keys:
            continue
        try:
            sig_bytes = _decode_b64_exact(sig_entry.get("signature_b64"), ED25519_SIG_LEN, "signature_b64")
            rv.verify(sig_bytes, payload_bytes)
            verified_ids.add(kid)
            verified_keys.add((rv.algorithm, rv.pubkey_raw))
        except (InvalidSignature, CryptoProtocolError):
            continue
    if len(verified_ids) < threshold:
        raise CryptoProtocolError("release policy signature threshold not met")

    policy = _strict_json_loads(payload_bytes)
    if not isinstance(policy, dict):
        raise CryptoProtocolError("release policy must be a JSON object")
    min_required = max(int(roots_doc["min_policy_version"]), stored_min_version)
    if type(policy.get("policy_version")) is not int or policy["policy_version"] < min_required:
        raise CryptoProtocolError("release policy version rollback rejected")
    if (
        type(policy.get("expires_at")) is not int
        or type(policy.get("issued_at")) is not int
        or policy["expires_at"] <= now
        or policy["expires_at"] <= policy["issued_at"]
    ):
        raise CryptoProtocolError("release policy expired or invalid validity window")
    return policy


_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _require_hashedrekord_subject(entry_bytes: bytes, expected_sha256_hex: str) -> None:
    """Strictly require a ``hashedrekord`` entry whose data hash is ``expected_sha256_hex``."""
    if not isinstance(expected_sha256_hex, str) or not _SHA256_HEX_RE.match(expected_sha256_hex):
        raise CryptoProtocolError("expected Rekor subject must be 64 hex chars (SHA-256)")
    try:
        entry = json.loads(entry_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise CryptoProtocolError("Rekor entry is not valid JSON") from exc
    if not isinstance(entry, dict) or entry.get("kind") != "hashedrekord":
        raise CryptoProtocolError("Rekor entry kind is not hashedrekord")
    spec = entry.get("spec")
    data = spec.get("data") if isinstance(spec, dict) else None
    h = data.get("hash") if isinstance(data, dict) else None
    if not isinstance(h, dict) or h.get("algorithm") != "sha256":
        raise CryptoProtocolError("Rekor entry hash algorithm is not sha256")
    value = h.get("value")
    if not isinstance(value, str) or value.lower() != expected_sha256_hex.lower():
        raise CryptoProtocolError("Rekor entry missing expected subject")


def verify_rekor_inclusion_bundle(
    roots_doc: Mapping[str, Any],
    bundle: Mapping[str, Any],
    *,
    expected_sha256_hex: str | None = None,
    expected_subject_substring: str | None = None,
) -> dict[str, Any]:
    """Verify an offline RFC 6962 Rekor inclusion proof & signed checkpoint.

    ``expected_sha256_hex`` is matched STRICTLY against ``spec.data.hash.value`` of a
    ``hashedrekord`` entry. ``expected_subject_substring`` is a deprecated alias with
    identical strict semantics (no substring matching is ever performed).
    """
    if expected_subject_substring is not None:
        if expected_sha256_hex is not None and expected_sha256_hex != expected_subject_substring:
            raise CryptoProtocolError("conflicting expected_sha256_hex / expected_subject_substring")
        expected_sha256_hex = expected_subject_substring
    logs = {entry["log_id_hex"]: entry for entry in roots_doc.get("rekor_logs", [])}
    log_id = str(bundle.get("log_id_hex") or "")
    if log_id not in logs:
        raise CryptoProtocolError("unknown Rekor log_id")
    log_entry = logs[log_id]

    checkpoint_body = str(bundle["checkpoint_body"])
    body_bytes = checkpoint_body.encode("utf-8")
    sig_bytes = base64.b64decode(str(bundle["checkpoint_signature_b64"]).encode("ascii"), validate=True)
    pub_bytes = base64.b64decode(str(log_entry["pubkey_b64"]).encode("ascii"), validate=True)
    alg = log_entry["algorithm"]
    try:
        if alg == "ed25519":
            Ed25519PublicKey.from_public_bytes(pub_bytes).verify(sig_bytes, body_bytes)
        elif alg == "ecdsa-p256-sha256":
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub_bytes).verify(
                sig_bytes, body_bytes, ec.ECDSA(hashes.SHA256())
            )
        else:
            raise CryptoProtocolError("unsupported Rekor log algorithm")
    except InvalidSignature as exc:
        raise CryptoProtocolError("Rekor checkpoint signature invalid") from exc

    lines = checkpoint_body.split("\n")
    if len(lines) < 3 or lines[0] != log_entry["origin"] or int(lines[1]) != int(bundle["tree_size"]):
        raise CryptoProtocolError("invalid checkpoint format or tree_size mismatch")
    signed_root = base64.b64decode(lines[2].encode("ascii"), validate=True)
    if len(signed_root) != 32:
        raise CryptoProtocolError("signed checkpoint root must be 32 bytes")

    entry_bytes = base64.b64decode(str(bundle["entry_bytes_b64"]).encode("ascii"), validate=True)
    leaf_hash = rfc6962_leaf_hash(entry_bytes)
    proof_hashes = [
        base64.b64decode(str(h).encode("ascii"), validate=True)
        for h in bundle["inclusion_proof_hashes_b64"]
    ]
    computed_root = compute_rfc6962_root_from_proof(
        leaf_hash=leaf_hash,
        leaf_index=int(bundle["log_index"]),
        tree_size=int(bundle["tree_size"]),
        proof=proof_hashes,
    )
    if computed_root != signed_root:
        raise CryptoProtocolError("Rekor Merkle root mismatch")

    if expected_sha256_hex is not None:
        _require_hashedrekord_subject(entry_bytes, expected_sha256_hex)

    return {
        "log_id_hex": log_id,
        "log_index": int(bundle["log_index"]),
        "tree_size": int(bundle["tree_size"]),
        "checkpoint_root_hex": signed_root.hex(),
        "leaf_hash_hex": leaf_hash.hex(),
    }


def build_signed_policy_bundle(
    *,
    root_signers: Sequence[tuple[str, Ed25519PrivateKey]],
    rekor_log_id_hex: str,
    rekor_origin: str,
    rekor_priv: Ed25519PrivateKey,
    rekor_pub_32b: bytes,
    policy: Mapping[str, Any],
    min_policy_version: int = 1,
    signature_threshold: int = 2,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Build ``(roots_v1, signed_policy, rekor_bundle)`` for offline/test provisioning."""
    if signature_threshold < 1 or len(root_signers) < signature_threshold:
        raise CryptoProtocolError("invalid signature_threshold for root_signers")
    roots_doc = {
        "schema_version": 1,
        "min_policy_version": min_policy_version,
        "signature_threshold": signature_threshold,
        "root_keys": [
            {
                "key_id": kid,
                "ed25519_pubkey_b64": base64.b64encode(
                    priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
                ).decode("ascii"),
            }
            for kid, priv in root_signers
        ],
        "rekor_logs": [
            {
                "log_id_hex": rekor_log_id_hex,
                "origin": rekor_origin,
                "algorithm": "ed25519",
                "pubkey_b64": base64.b64encode(rekor_pub_32b).decode("ascii"),
            }
        ],
    }
    canonical_payload = canonical_json(dict(policy))
    policy_sha = hashlib.sha256(canonical_payload).hexdigest()
    signed_policy = {
        "canonical_payload_b64": base64.b64encode(canonical_payload).decode("ascii"),
        "policy_sha256_hex": policy_sha,
        "signatures": [
            {
                "key_id": kid,
                "signature_b64": base64.b64encode(priv.sign(canonical_payload)).decode("ascii"),
            }
            for kid, priv in root_signers[:signature_threshold]
        ],
    }
    entry_bytes = canonical_json({
        "apiVersion": "0.0.1",
        "kind": "hashedrekord",
        "spec": {
            "data": {
                "hash": {"algorithm": "sha256", "value": policy_sha},
                "allowed_image_digests": list(policy.get("allowed_image_digests", [])),
            }
        },
    })
    leaf = rfc6962_leaf_hash(entry_bytes)
    root_hash = rfc6962_merkle_root([leaf])
    checkpoint_body = f"{rekor_origin}\n1\n{base64.b64encode(root_hash).decode('ascii')}\n"
    checkpoint_sig = rekor_priv.sign(checkpoint_body.encode("utf-8"))
    rekor_bundle = {
        "log_id_hex": rekor_log_id_hex,
        "log_index": 0,
        "tree_size": 1,
        "entry_bytes_b64": base64.b64encode(entry_bytes).decode("ascii"),
        "inclusion_proof_hashes_b64": [],
        "checkpoint_body": checkpoint_body,
        "checkpoint_signature_b64": base64.b64encode(checkpoint_sig).decode("ascii"),
    }
    return roots_doc, signed_policy, rekor_bundle
