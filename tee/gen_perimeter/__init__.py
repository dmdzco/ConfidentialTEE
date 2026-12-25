"""Direct-attested private generation perimeter: the open code of a Confidential Space H100 worker.

A worker runs as a disposable batch or as a warm pool (``batch_supervisor``). In both, keys and model work are separated in time:

  decryptor.py          attests, opens the sealed key release and decrypts the inputs into memory-backed storage, then lets the keys go
  batch_supervisor.py   runs one offline model server (``vllm_launcher.py``) and one jailed process per job (``box.py``), which runs the
                        closed extraction code
  sealer.py             encrypts each job's results with ChaCha20Poly1305 and canonical AAD, wraps the keys to the person's public key
                        (HPKE) and signs the manifest with the attested Ed25519 job key
"""
from .protocol import (
    ARTIFACT_MEMBERS,
    ARTIFACT_WRAP_INFO_PREFIX,
    EAT_NONCE_JOB_DOMAIN,
    EAT_NONCE_TLS_DOMAIN,
    EAT_NONCE_X25519_DOMAIN,
    HPKE_SUITE,
    KEY_RELEASE_INFO_PREFIX,
    OPTIONAL_ARTIFACT_MEMBERS,
    TEEGEN_AUDIENCE,
    THREADLINE_ARTIFACT_SCHEMA,
    THREADLINE_COMPAT_DOMAIN,
    KeyReleasePayload,
    PerimeterProtocolError,
    artifact_member_aad,
    canonical_json,
    compute_eat_nonces,
    key_release_aad,
    key_release_info,
    open_artifact_member,
    open_key_release,
    seal_artifact_member,
    seal_key_release,
    sign_manifest,
    unwrap_artifact_keys,
    verify_manifest_signature,
    wrap_artifact_keys,
    zeroize_bytearray,
)

__all__ = [
    "ARTIFACT_MEMBERS",
    "ARTIFACT_WRAP_INFO_PREFIX",
    "EAT_NONCE_JOB_DOMAIN",
    "EAT_NONCE_TLS_DOMAIN",
    "EAT_NONCE_X25519_DOMAIN",
    "HPKE_SUITE",
    "KEY_RELEASE_INFO_PREFIX",
    "OPTIONAL_ARTIFACT_MEMBERS",
    "TEEGEN_AUDIENCE",
    "THREADLINE_ARTIFACT_SCHEMA",
    "THREADLINE_COMPAT_DOMAIN",
    "KeyReleasePayload",
    "PerimeterProtocolError",
    "artifact_member_aad",
    "canonical_json",
    "compute_eat_nonces",
    "key_release_aad",
    "key_release_info",
    "open_artifact_member",
    "open_key_release",
    "seal_artifact_member",
    "seal_key_release",
    "sign_manifest",
    "unwrap_artifact_keys",
    "verify_manifest_signature",
    "wrap_artifact_keys",
    "zeroize_bytearray",
]
