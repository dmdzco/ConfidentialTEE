"""Cross-language golden vector parity & negative security tests for gen_perimeter.protocol."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from gen_perimeter.protocol import (
    ARTIFACT_MEMBERS,
    ARTIFACT_WRAP_INFO_PREFIX,
    EAT_NONCE_JOB_DOMAIN,
    EAT_NONCE_TLS_DOMAIN,
    EAT_NONCE_X25519_DOMAIN,
    KEY_RELEASE_INFO_PREFIX,
    TEEGEN_AUDIENCE,
    KeyReleasePayload,
    PerimeterProtocolError,
    artifact_member_aad,
    artifact_wrap_info,
    compute_eat_nonces,
    ed25519_from_seed,
    key_release_aad,
    key_release_info,
    open_artifact_member,
    open_key_release,
    parse_key_release_plaintext,
    seal_artifact_member,
    seal_key_release,
    sign_manifest,
    unwrap_artifact_keys,
    verify_manifest_signature,
    wrap_artifact_keys,
    zeroize_bytearray,
)

VECTORS_PATH = Path(__file__).resolve().parent / "fixtures" / "teegen_vectors_v1.json"


@pytest.fixture(scope="module")
def vectors() -> dict:
    return json.loads(VECTORS_PATH.read_text())


def test_frozen_constants_match_golden_vectors(vectors):
    c = vectors["constants"]
    assert TEEGEN_AUDIENCE == "https://byblio.ai/threadline/attestation/tee-gen/v1"
    assert c["audience"] == TEEGEN_AUDIENCE
    assert bytes.fromhex(c["eat_nonce_x25519_domain_hex"]) == EAT_NONCE_X25519_DOMAIN
    assert bytes.fromhex(c["eat_nonce_job_domain_hex"]) == EAT_NONCE_JOB_DOMAIN
    assert bytes.fromhex(c["eat_nonce_tls_domain_hex"]) == EAT_NONCE_TLS_DOMAIN
    assert c["key_release_info_prefix_utf8"].encode("utf-8") == KEY_RELEASE_INFO_PREFIX
    assert c["artifact_wrap_info_prefix_utf8"].encode("utf-8") == ARTIFACT_WRAP_INFO_PREFIX


def test_golden_eat_nonce_vectors(vectors):
    inp = vectors["inputs"]
    n2 = compute_eat_nonces(
        client_nonce_32b=bytes.fromhex(inp["client_nonce_hex"]),
        eph_x25519_pub_32b=bytes.fromhex(inp["eph_x25519_pub_hex"]),
        eph_ed25519_pub_32b=bytes.fromhex(inp["eph_ed25519_pub_hex"]),
        job_id=inp["job_id"],
        manifest_hash_32b=bytes.fromhex(inp["runtime_manifest_hash_hex"]),
    )
    assert n2 == vectors["eat_nonce"]["without_tls"]
    assert len(n2) == 2 and all(len(x) == 64 for x in n2)

    n3 = compute_eat_nonces(
        client_nonce_32b=bytes.fromhex(inp["client_nonce_hex"]),
        eph_x25519_pub_32b=bytes.fromhex(inp["eph_x25519_pub_hex"]),
        eph_ed25519_pub_32b=bytes.fromhex(inp["eph_ed25519_pub_hex"]),
        job_id=inp["job_id"],
        manifest_hash_32b=bytes.fromhex(inp["runtime_manifest_hash_hex"]),
        tls_spki_sha256_32b=bytes.fromhex(inp["tls_spki_sha256_hex"]),
    )
    assert n3 == vectors["eat_nonce"]["with_tls"]
    assert n3[:2] == n2


def test_golden_key_release_hpke_vector_and_tamper_rejection(vectors):
    inp = vectors["inputs"]
    kr = vectors["key_release"]
    oidc = inp["oidc_jwt_utf8"].encode("utf-8")
    aad = key_release_aad(
        input_manifest_sha256=inp["input_manifest_sha256"],
        job_id=inp["job_id"],
        prev_manifest_hash=inp["prev_manifest_hash"],
        seq=inp["seq"],
        tenant_id=inp["tenant_id"],
    )
    assert aad.decode("utf-8") == kr["aad_utf8"]
    assert hashlib.sha256(aad).hexdigest() == kr["aad_sha256"]
    assert key_release_info(oidc).hex() == kr["info_hex"]

    priv = X25519PrivateKey.from_private_bytes(bytes.fromhex(inp["eph_x25519_priv_hex"]))
    sealed = base64.b64decode(kr["sealed_b64"])
    opened = open_key_release(
        sealed=sealed,
        recipient_x25519_priv=priv,
        oidc_jwt_utf8=oidc,
        aad=aad,
        expected_seq=inp["seq"],
        expected_prev_manifest_hash=inp["prev_manifest_hash"],
    )
    assert opened.seq == inp["seq"]
    assert opened.prev_manifest_hash == inp["prev_manifest_hash"]
    assert opened.client_export_pubkey == bytes.fromhex(inp["client_export_pub_hex"])
    assert "bundle-001" in opened.bundle_keys

    # Tampered OIDC JWT (binds HPKE info) must fail
    with pytest.raises(PerimeterProtocolError):
        open_key_release(
            sealed=sealed,
            recipient_x25519_priv=priv,
            oidc_jwt_utf8=oidc + b"x",
            aad=aad,
            expected_seq=inp["seq"],
            expected_prev_manifest_hash=inp["prev_manifest_hash"],
        )

    # Tampered AAD must fail
    with pytest.raises(PerimeterProtocolError):
        open_key_release(
            sealed=sealed,
            recipient_x25519_priv=priv,
            oidc_jwt_utf8=oidc,
            aad=aad.replace(b'"seq":2', b'"seq":3'),
            expected_seq=inp["seq"],
            expected_prev_manifest_hash=inp["prev_manifest_hash"],
        )


def test_key_release_rejects_reusable_root_key():
    bad_payload = json.dumps({
        "bundle_keys": {"b1": base64.b64encode(b"\x01" * 32).decode()},
        "prior_state_key": None,
        "client_export_pubkey": base64.b64encode(b"\x02" * 32).decode(),
        "seq": 1,
        "prev_manifest_hash": None,
        "KG_ROOT_KEY": base64.b64encode(b"\x99" * 32).decode(),
    }).encode("utf-8")
    with pytest.raises(PerimeterProtocolError, match="root"):
        parse_key_release_plaintext(bad_payload, expected_seq=1, expected_prev_manifest_hash=None)


def test_golden_artifact_members_and_key_wrap(vectors):
    inp = vectors["inputs"]
    wrap = vectors["artifact_wrap"]
    assert artifact_wrap_info(inp["job_id"]).decode("utf-8") == wrap["info_utf8"]

    export_priv = X25519PrivateKey.from_private_bytes(bytes.fromhex(inp["client_export_priv_hex"]))
    k_graph, s_next = unwrap_artifact_keys(
        wrapped=base64.b64decode(wrap["wrapped_b64"]),
        client_export_priv=export_priv,
        job_id=inp["job_id"],
    )
    assert k_graph.hex() == wrap["k_graph_hex"]
    assert s_next.hex() == wrap["s_next_hex"]

    # Wrong job_id in wrap info fails closed
    with pytest.raises(PerimeterProtocolError):
        unwrap_artifact_keys(
            wrapped=base64.b64decode(wrap["wrapped_b64"]),
            client_export_priv=export_priv,
            job_id="wrong-job",
        )

    for member in ARTIFACT_MEMBERS:
        mv = vectors["artifact_members"][member]
        aad = artifact_member_aad(
            image_digest=inp["image_digest"],
            job_id=inp["job_id"],
            member=member,
            prev_manifest_hash=inp["prev_manifest_hash"],
            seq=inp["seq"],
            tenant_id=inp["tenant_id"],
            weights_hash=inp["weights_hash"],
        )
        assert aad.decode("utf-8") == mv["aad_utf8"]
        assert hashlib.sha256(aad).hexdigest() == mv["aad_sha256"]
        key = s_next if member == "graph-state.json" else k_graph
        assert key.hex() == mv["key_hex"]
        sealed = base64.b64decode(mv["sealed_b64"])
        pt = open_artifact_member(key_32b=key, sealed=sealed, aad=aad)
        assert pt == base64.b64decode(mv["plaintext_b64"])
        # Re-sealing with the deterministic nonce produces identical bytes
        assert seal_artifact_member(
            key_32b=key,
            plaintext=pt,
            aad=aad,
            nonce_12b=bytes.fromhex(mv["nonce_hex"]),
        ) == sealed
        # Tampered AAD fails authentication
        with pytest.raises(PerimeterProtocolError):
            open_artifact_member(key_32b=key, sealed=sealed, aad=aad + b" ")


def test_golden_manifest_ed25519_signature(vectors):
    inp = vectors["inputs"]
    ms = vectors["manifest_signature"]
    manifest_bytes = ms["canonical_manifest_utf8"].encode("utf-8")
    sig = bytes.fromhex(ms["signature_hex"])
    pub = bytes.fromhex(inp["eph_ed25519_pub_hex"])

    assert hashlib.sha256(manifest_bytes).hexdigest() == ms["manifest_sha256"]
    verify_manifest_signature(manifest_bytes, sig, pub)

    # Re-signing with seed is deterministic (Ed25519)
    priv, derived_pub = ed25519_from_seed(bytes.fromhex(inp["eph_ed25519_seed_hex"]))
    assert derived_pub == pub
    re_bytes, re_sig = sign_manifest(json.loads(ms["canonical_manifest_utf8"]), priv)
    assert re_bytes == manifest_bytes
    assert re_sig == sig

    # Tampered manifest fails signature verification
    with pytest.raises(PerimeterProtocolError):
        verify_manifest_signature(manifest_bytes + b" ", sig, pub)


def test_zeroize_bytearray_clears_all_bytes():
    buf = bytearray(b"sensitive-ephemeral-key-material")
    zeroize_bytearray(buf)
    assert bytes(buf) == b"\x00" * len(buf)
