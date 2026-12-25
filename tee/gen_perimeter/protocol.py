"""Threadline crypto and attestation protocol shim.

Delegates all RFC 9180 HPKE, ChaCha20Poly1305 AEAD, Ed25519 manifest signing,
and EAT-nonce derivation primitives to ``tee_platform.core.{crypto,hardening}``
pinned to ``THREADLINE_COMPAT_DOMAIN`` and ``THREADLINE_ARTIFACT_SCHEMA`` for
byte-for-byte parity with ``ThreadlineTEECore`` (Swift) and
``CRYPTO_AND_ATTESTATION_SPEC.md``.
"""
from __future__ import annotations

from functools import partial

from tee_platform.core.contracts import ArtifactSchema
from tee_platform.core.crypto import (
    _FORBIDDEN_ROOT_KEY_FIELDS,
    _HEX64_RE,
    _ID_RE,
    _KEY_RELEASE_REQUIRED_FIELDS,
    _SHA256_DIGEST_RE,
    AEAD_KEY_LEN,
    AEAD_NONCE_LEN,
    AEAD_TAG_LEN,
    ED25519_KEY_LEN,
    ED25519_SIG_LEN,
    HPKE_ENC_LEN,
    HPKE_SUITE,
    THREADLINE_COMPAT_DOMAIN,
    X25519_KEY_LEN,
    CryptoProtocolError as PerimeterProtocolError,
    KeyReleasePayload,
    _as_kem_private_key,
    _decode_b64_exact,
    _require_bytes,
    _require_hex64,
    _require_hex64_or_null,
    _require_id,
    _require_seq,
    _strict_json_loads,
    _x25519_pub_from_raw,
    artifact_member_aad as _artifact_member_aad,
    artifact_wrap_info as _artifact_wrap_info,
    canonical_json,
    compute_direct_eat_nonces,
    ed25519_from_seed,
    ed25519_private_seed,
    encode_key_release_plaintext,
    generate_ed25519_keypair,
    generate_x25519_keypair,
    key_release_aad,
    key_release_info as _key_release_info,
    open_artifact_member,
    open_key_release as _open_key_release,
    parse_key_release_plaintext,
    seal_artifact_member,
    seal_key_release as _seal_key_release,
    sign_manifest,
    unwrap_artifact_keys as _unwrap_artifact_keys,
    verify_manifest_signature,
    wrap_artifact_keys as _wrap_artifact_keys,
    x25519_keypair_from_ikm,
)
from tee_platform.core.hardening import zeroize_bytearray

TEEGEN_AUDIENCE = THREADLINE_COMPAT_DOMAIN.direct_worker_audience

EAT_NONCE_X25519_DOMAIN = THREADLINE_COMPAT_DOMAIN.direct_eat_x25519_domain
EAT_NONCE_JOB_DOMAIN = THREADLINE_COMPAT_DOMAIN.direct_eat_job_domain
EAT_NONCE_TLS_DOMAIN = THREADLINE_COMPAT_DOMAIN.direct_eat_tls_domain

KEY_RELEASE_INFO_PREFIX = THREADLINE_COMPAT_DOMAIN.direct_key_release_info_prefix
ARTIFACT_WRAP_INFO_PREFIX = THREADLINE_COMPAT_DOMAIN.artifact_wrap_info_prefix

ARTIFACT_MEMBERS = ("graph.db", "graph-state.json", "manifest.json")
ANSWERS_MEMBER = "answers.bin"              # the build's saved model answers, for the person's next build (written by the closed extraction code)
ANSWERS_BUNDLE_ID = "prior-answers"         # the input bundle that brings an earlier build's `answers.bin` back
OPTIONAL_ARTIFACT_MEMBERS = ("graph.html", "telemetry.json", ANSWERS_MEMBER)

THREADLINE_ARTIFACT_SCHEMA = ArtifactSchema(
    required_members=("graph.db", "graph-state.json"),
    optional_members=OPTIONAL_ARTIFACT_MEMBERS,
    state_member="graph-state.json",
    manifest_schema_version=THREADLINE_COMPAT_DOMAIN.manifest_schema_version,
    telemetry_schema_version=THREADLINE_COMPAT_DOMAIN.telemetry_schema_version,
)

compute_eat_nonces = partial(compute_direct_eat_nonces, domain_spec=THREADLINE_COMPAT_DOMAIN)
key_release_info = partial(_key_release_info, domain_spec=THREADLINE_COMPAT_DOMAIN)
seal_key_release = partial(_seal_key_release, domain_spec=THREADLINE_COMPAT_DOMAIN)
open_key_release = partial(_open_key_release, domain_spec=THREADLINE_COMPAT_DOMAIN)
artifact_member_aad = partial(_artifact_member_aad, schema=THREADLINE_ARTIFACT_SCHEMA)
artifact_wrap_info = partial(_artifact_wrap_info, domain_spec=THREADLINE_COMPAT_DOMAIN)
wrap_artifact_keys = partial(_wrap_artifact_keys, domain_spec=THREADLINE_COMPAT_DOMAIN)
unwrap_artifact_keys = partial(_unwrap_artifact_keys, domain_spec=THREADLINE_COMPAT_DOMAIN)

__all__ = [
    "AEAD_KEY_LEN",
    "AEAD_NONCE_LEN",
    "AEAD_TAG_LEN",
    "ANSWERS_BUNDLE_ID",
    "ANSWERS_MEMBER",
    "ARTIFACT_MEMBERS",
    "ARTIFACT_WRAP_INFO_PREFIX",
    "EAT_NONCE_JOB_DOMAIN",
    "EAT_NONCE_TLS_DOMAIN",
    "EAT_NONCE_X25519_DOMAIN",
    "ED25519_KEY_LEN",
    "ED25519_SIG_LEN",
    "HPKE_ENC_LEN",
    "HPKE_SUITE",
    "KEY_RELEASE_INFO_PREFIX",
    "OPTIONAL_ARTIFACT_MEMBERS",
    "TEEGEN_AUDIENCE",
    "THREADLINE_ARTIFACT_SCHEMA",
    "THREADLINE_COMPAT_DOMAIN",
    "X25519_KEY_LEN",
    "KeyReleasePayload",
    "PerimeterProtocolError",
    "artifact_member_aad",
    "artifact_wrap_info",
    "canonical_json",
    "compute_eat_nonces",
    "ed25519_from_seed",
    "ed25519_private_seed",
    "encode_key_release_plaintext",
    "generate_ed25519_keypair",
    "generate_x25519_keypair",
    "key_release_aad",
    "key_release_info",
    "open_artifact_member",
    "open_key_release",
    "parse_key_release_plaintext",
    "seal_artifact_member",
    "seal_key_release",
    "sign_manifest",
    "unwrap_artifact_keys",
    "verify_manifest_signature",
    "wrap_artifact_keys",
    "x25519_keypair_from_ikm",
    "zeroize_bytearray",
]
