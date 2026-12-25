"""Verify ``fixtures/teebroker_vectors_v1.json`` against the Python reference implementation.

These are the exact checks the Swift/worker-sdk ports must reproduce.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

from gen_perimeter.protocol import canonical_json
from key_broker import protocol as P
from tee.verify import release_sign as rs

_HERE = Path(__file__).resolve().parent
_FIX = _HERE / "fixtures" / "teebroker_vectors_v1.json"
V = json.loads(_FIX.read_text(encoding="utf-8"))


def _gen():
    spec = importlib.util.spec_from_file_location("gen_teebroker_vectors", _HERE / "gen_teebroker_vectors.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def _d(s: str) -> bytes:
    return base64.b64decode(s)


def test_fixture_is_byte_identical_to_regeneration() -> None:
    assert _FIX.read_text(encoding="utf-8") == _gen().render()


def test_broker_release_v1_vectors() -> None:
    sec = V["broker_release_v1"]
    roots, env, now = sec["roots_doc"], sec["envelope"], sec["now"]
    payload = rs.verify_broker_release(roots, env, now=now, stored_min_version=0)
    assert payload == sec["release_payload"] and payload["audience"] == P.BROKER_AUDIENCE_V2
    rs.verify_mac_rekor_inclusion_bundle(roots, sec["rekor_bundle"], expected_sha256_hex=sec["release_sha256_hex"])
    for neg in sec["negative"]:
        with pytest.raises(Exception):
            if "envelope" in neg:
                rs.verify_broker_release(roots, neg["envelope"], now=now)
            else:
                rs.verify_mac_rekor_inclusion_bundle(roots, neg["rekor_bundle"], expected_sha256_hex=sec["release_sha256_hex"])


def test_identity_v2_vectors() -> None:
    sec = V["identity_v2"]
    ident = sec["identity_doc"]
    assert canonical_json(ident) == _d(sec["identity_canonical_b64"])
    assert hashlib.sha256(canonical_json(ident)).hexdigest() == sec["identity_sha256"]
    nonce = bytes.fromhex(sec["client_nonce_hex"])
    expect = [
        hashlib.sha256(b"threadline-gcp-broker-challenge-v2\x00" + nonce).hexdigest(),
        hashlib.sha256(b"threadline-gcp-broker-identity-v2\x00" + canonical_json(ident)).hexdigest(),
    ]
    assert sec["eat_nonces"] == expect == P.compute_broker_eat_nonces_v2(client_nonce_32b=nonce, identity_doc=ident)
    for neg in sec["negative"]:
        assert neg["identity_sha256"] != sec["identity_sha256"]
        if neg["expected"] == "reject_schema":
            with pytest.raises(P.KeyBrokerProtocolError):
                P.validate_broker_identity_doc(neg["identity_doc"])
        else:  # well-formed but attested eat_nonce[1] cannot match the genuine one
            n1 = hashlib.sha256(b"threadline-gcp-broker-identity-v2\x00" + canonical_json(neg["identity_doc"])).hexdigest()
            assert n1 != sec["eat_nonces"][1]


def _open(sealed_b64: str, aad_b64: str):
    return P.open_park_grant(
        sealed=_d(sealed_b64),
        broker_hpke_priv=bytes.fromhex(V["keys"]["broker_hpke"]["priv_hex"]),
        broker_identity_sha256=V["identity_v2"]["identity_sha256"],
        aad=_d(aad_b64),
    )


def test_grant_v2_vectors_open_and_negatives() -> None:
    g = V["grant_v2"]
    grant, digest = _open(g["sealed_b64"], g["aad_b64"])
    assert digest == g["grant_digest_sha256"]
    assert grant.tenant_id == g["tenant"]["tenant_id"] == hashlib.sha256(_d(g["tenant"]["pub_b64"])).hexdigest()
    assert grant.bundle_keys["bundle-0"].hex() == g["expected_bundle_key_hex"]
    assert grant.tenant_sig_b64 == g["tenant_sig_b64"]
    assert P.encode_park_grant_plaintext(grant) == _d(g["plaintext_b64"])
    assert canonical_json(g["unsigned_grant"]) == _d(g["canonical_unsigned_b64"])
    assert P.park_grant_info(
        broker_identity_sha256=V["identity_v2"]["identity_sha256"],
        approved_worker_policy_sha256=g["unsigned_grant"]["approved_worker_policy_sha256"],
    ).hex() == g["hpke_info_hex"]
    for neg in g["negative"]:
        if neg["expected_layer"].startswith("protocol:"):
            with pytest.raises(P.KeyBrokerProtocolError):
                _open(neg["sealed_b64"], neg["aad_b64"])
        else:
            # Protocol-valid but refused by the broker's state checks (boot/policy/cobatch).
            from key_broker.protocol import parse_park_grant_aad

            aad_doc = parse_park_grant_aad(_d(neg["aad_b64"]))
            reasons = (
                aad_doc["broker_boot_id"] != V["identity_v2"]["identity_doc"]["boot_id"],
                aad_doc["approved_worker_policy_sha256"] != V["identity_v2"]["identity_doc"]["active_policy_sha256"],
                aad_doc["cobatch"]["mode"] != "none",
            )
            assert any(reasons), neg["name"]


def test_release_receipt_v2_and_merkle_vectors() -> None:
    sec = V["release_receipt_v2"]
    pub = _d(V["keys"]["broker_sign"]["pub_b64"])
    for r in sec["receipts"]:
        P.verify_release_receipt_v2(r["receipt"], r["signature_b64"], pub)
        assert r["receipt"]["worker_jwt_sha256"] == sec["worker_jwt_sha256"] == hashlib.sha256(sec["worker_jwt"].encode()).hexdigest()
    for r in sec["two_tenant_receipts"]:
        P.verify_release_receipt_v2(r["receipt"], r["signature_b64"], pub)
        assert r["receipt"]["n_tenants"] == 2 and r["receipt"]["isolation_profile"] == "shared_tee_3phase_subproc_v1"
    for case in sec["merkle_cases"]:
        hs = [P.batch_leaf_hash(d) for d in case["leaf_docs"]]
        assert [h.hex() for h in hs] == case["leaf_hashes_hex"]
        assert P.batch_merkle_root(hs).hex() == case["root_hex"]
        for i, d in enumerate(case["leaf_docs"]):
            assert case["proofs"][i] == P.batch_merkle_proof(hs, i)
            P.verify_batch_merkle_proof(leaf_doc=d, proof=case["proofs"][i], root_hex=case["root_hex"])
    for neg in sec["negative"]:
        if neg["expected"] == "reject_sha_mismatch":
            assert hashlib.sha256(neg["worker_jwt"].encode()).hexdigest() != neg["receipt"]["worker_jwt_sha256"]
            continue
        with pytest.raises(P.KeyBrokerProtocolError):
            P.verify_release_receipt_v2(neg["receipt"], neg["signature_b64"], pub)


def test_receipt_key_set_matches_live_broker(tmp_path) -> None:
    """Guard against drift between the vector receipt schema and what the broker really emits."""
    from test_key_broker import (  # type: ignore[import-not-found]
        _Tenant, _make_store, _park_job, _release,
    )

    store, ps, rsa_priv, kid, *_ = _make_store(tmp_path)
    t = _Tenant()
    _park_job(store, t, policy_sha=ps.current.policy_sha256_hex, grant_id="g1", job_id="j1", bundle_key=b"K" * 32)
    rb = store.reserve_batch(batch_id="b1")["reservation"]
    kwargs, *_ = _release(store, rsa_priv, kid, "b1", rb)
    rel = store.release_batch(**kwargs)
    live = rel["release_receipts"]["j1"]["receipt"]
    assert set(live) == set(V["release_receipt_v2"]["receipts"][0]["receipt"])
    assert set(rel["batch_header"]) >= {"n_jobs", "n_tenants", "isolation_profile", "batch_merkle_root", "worker_jwt_sha256"}


def test_cobatch_consent_vectors_match_broker(tmp_path) -> None:
    """Replay the consent matrix against a live BrokerKeyStore (grants opened from the vectors)."""
    import base64 as _b
    from test_key_broker import _make_store  # type: ignore[import-not-found]

    sec = V["cobatch_consent"]
    # Grants in the fixture are sealed to the fixture broker identity; re-derive the matrix
    # semantics from their parsed cobatch consent instead of re-parking them.
    for g in sec["grants"].values():
        grant, _ = _open(g["sealed_b64"], g["aad_b64"])
        assert grant.cobatch_mode == g["cobatch"]["mode"] and grant.cobatch_max_tenants == g["cobatch"]["max_tenants"]
        assert grant.tenant_id == hashlib.sha256(_b.b64decode(g["tenant_pub_b64"])).hexdigest()
    from key_broker.state import BatchConflictError, _MutableParkedGrant

    # Consent is now pinned to the individual broker at boot.
    store, *_ = _make_store(tmp_path)
    for case in sec["cases"]:
        entries = []
        for name in case["jobs"]:
            gj, _ = _open(sec["grants"][name]["sealed_b64"], sec["grants"][name]["aad_b64"])
            entries.append(_MutableParkedGrant(grant=gj, grant_digest="0" * 64, envelope_sha256="", aad_sha256="",
                                               challenge_id="c", created_monotonic=0.0, expires_monotonic=1.0))
        if case["expected_http"] == 409:
            with pytest.raises(BatchConflictError):
                store._check_cobatch_consent(entries)
        else:
            store._check_cobatch_consent(entries)


def test_cross_package_park_grant_parity() -> None:
    """tee_platform.core.crypto and key_broker.protocol open each other's v2 grants byte-identically."""
    from tee_platform.core import crypto as TP

    g = V["grant_v2"]
    priv = bytes.fromhex(V["keys"]["broker_hpke"]["priv_hex"])
    pub = _d(V["keys"]["broker_hpke"]["pub_b64"])
    id_sha = V["identity_v2"]["identity_sha256"]

    # 1. Both open the golden vector byte-identically
    kb_grant, kb_digest = _open(g["sealed_b64"], g["aad_b64"])
    tp_grant, tp_digest = TP.open_park_grant(
        sealed=_d(g["sealed_b64"]),
        broker_hpke_priv=priv,
        broker_identity_sha256=id_sha,
        aad=_d(g["aad_b64"]),
    )
    assert kb_digest == tp_digest == g["grant_digest_sha256"]
    assert kb_grant.challenge_id == tp_grant.challenge_id == "chk-vec-1"
    assert kb_grant.tenant_id == tp_grant.tenant_id

    # 2. Bidirectional seal -> open between tee_platform.core.crypto and key_broker.protocol
    t_priv, t_pub = TP.generate_ed25519_keypair()
    t_id = TP.tenant_id_from_pub(t_pub)
    cb = {"mode": "none", "max_tenants": 1}
    pol_sha = V["identity_v2"]["identity_doc"]["active_policy_sha256"]
    boot_id = V["identity_v2"]["identity_doc"]["boot_id"]
    img = g["unsigned_grant"]["allowed_worker_image_digests"][0]
    wht = g["unsigned_grant"]["allowed_worker_weights_hashes"][0]
    cid = "chk-0123456789abcdef0123456789abcdef"

    tp_aad = TP.park_grant_aad(
        grant_id="g-xpkg-1", broker_boot_id=boot_id, broker_identity_sha256=id_sha,
        challenge_id=cid, tenant_id=t_id, job_id="j-xpkg-1",
        approved_worker_policy_sha256=pol_sha, cobatch=cb,
    )
    kb_aad = P.park_grant_aad(
        grant_id="g-xpkg-1", broker_boot_id=boot_id, broker_identity_sha256=id_sha,
        challenge_id=cid, tenant_id=t_id, job_id="j-xpkg-1",
        approved_worker_policy_sha256=pol_sha, cobatch=cb,
    )
    assert tp_aad == kb_aad

    tp_payload = TP.sign_park_grant(
        TP.ParkGrantPayload(
            grant_id="g-xpkg-1", tenant_id=t_id, job_id="j-xpkg-1", seq=1,
            prev_manifest_hash=None, input_manifest_sha256="aa" * 32,
            bundle_keys={"b0": b"K" * 32}, prior_state_key=None,
            client_export_pubkey=b"E" * 32, broker_boot_id=boot_id,
            approved_worker_policy_sha256=pol_sha,
            allowed_worker_image_digests=(img,), allowed_worker_weights_hashes=(wht,),
            ttl_seconds=3600, max_attempts=1, tenant_pub=t_pub,
            broker_identity_sha256=id_sha, cobatch_mode="none", cobatch_max_tenants=1,
            challenge_id=cid,
        ),
        t_priv,
    )
    sealed_by_tp = TP.seal_park_grant(broker_hpke_pub_32b=pub, aad=tp_aad, payload=tp_payload)
    opened_by_kb, dig_kb = P.open_park_grant(
        sealed=sealed_by_tp, broker_hpke_priv=priv, broker_identity_sha256=id_sha, aad=kb_aad,
    )
    assert opened_by_kb.challenge_id == cid and opened_by_kb.grant_id == "g-xpkg-1"

    kb_payload = P.sign_park_grant(
        P.ParkGrantPayload(
            grant_id="g-xpkg-1", tenant_id=t_id, job_id="j-xpkg-1", seq=1,
            prev_manifest_hash=None, input_manifest_sha256="aa" * 32,
            bundle_keys={"b0": b"K" * 32}, prior_state_key=None,
            client_export_pubkey=b"E" * 32, broker_boot_id=boot_id,
            approved_worker_policy_sha256=pol_sha,
            allowed_worker_image_digests=(img,), allowed_worker_weights_hashes=(wht,),
            ttl_seconds=3600, max_attempts=1, tenant_pub=t_pub,
            broker_identity_sha256=id_sha, cobatch_mode="none", cobatch_max_tenants=1,
            challenge_id=cid,
        ),
        t_priv,
    )
    sealed_by_kb = P.seal_park_grant(broker_hpke_pub_32b=pub, aad=kb_aad, payload=kb_payload)
    opened_by_tp, dig_tp = TP.open_park_grant(
        sealed=sealed_by_kb, broker_hpke_priv=priv, broker_identity_sha256=id_sha, aad=tp_aad,
    )
    assert opened_by_tp.challenge_id == cid and dig_tp == dig_kb
