"""Hardening tests for the CPU-TDX Key-Broker and verifier."""
from __future__ import annotations

import base64
import hashlib
import itertools
import json
import os
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from gen_perimeter.protocol import generate_ed25519_keypair, generate_x25519_keypair
from key_broker.app import create_broker_app
from key_broker.protocol import (
    BATCH_WORKER_AUDIENCE,
    CHALLENGE_EXPIRED_SCHEMA,
    MIN_SHARED_GRANT_TTL_SECONDS,
    ParkGrantPayload,
    broker_identity_sha256_hex,
    compute_batch_worker_eat_nonces,
    park_grant_aad,
    seal_park_grant,
    sign_park_grant,
    verify_challenge_expired_proof,
)
from key_broker.state import BrokerKeyStore
from key_broker.verifier import (
    CONFIDENTIAL_SPACE_ISSUER,
    BrokerAttestationError,
    BrokerPolicyStore,
    ConfidentialSpaceVerifier,
)
from tee.verify import release_sign

NOW = 1_800_000_000
IMAGE_DIGEST_1 = "sha256:" + "11" * 32
IMAGE_DIGEST_2 = "sha256:" + "aa" * 32
WEIGHTS_HASH = "sha256:" + "22" * 32
RM_HASH = "33" * 32
_TEST_INSTANCE_ID_SEQ = itertools.count(2_000_000_000_001)


def _make_rsa_jwks(*, kid: str = "cs-k1", key_size: int = 2048) -> tuple[Any, str, dict[str, Any]]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    jwk_dict = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(priv.public_key()))
    jwk_dict["kid"] = kid
    jwk_dict["alg"] = "RS256"
    jwk_dict["use"] = "sig"
    return priv, kid, {"keys": [jwk_dict]}


def _make_policy_material(
    tmp_path,
    *,
    version: int = 1,
    image_digests: list[str] | None = None,
    root_keys: list[Any] | None = None,
    rekor_log: Any | None = None,
    roots_doc: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], list[Any], Any]:
    keys_dir = tmp_path / "keys"
    if root_keys is None:
        root_keys = release_sign.load_or_create_mac_root_keys(keys_dir)
    if rekor_log is None:
        rekor_log = release_sign.load_or_create_staging_rekor_log(keys_dir)
    digests = image_digests or [IMAGE_DIGEST_1]
    policy = release_sign.build_mac_release_policy(
        policy_version=version,
        issued_at=NOW - 100,
        expires_at=NOW + 86_400,
        min_swversion=261100,
        allowed_zone_prefixes=["us-"],
        project_id="example-project",
        service_account="tl-teegen-worker@example-project.iam.gserviceaccount.com",
        allowed_image_digests=digests,
        allowed_weights_hashes=[WEIGHTS_HASH],
    )
    signed = release_sign.sign_mac_release_policy(policy, root_keys[:2])
    entry_bytes = json.dumps(
        {
            "apiVersion": "0.0.1",
            "kind": "hashedrekord",
            "spec": {"data": {"hash": {"algorithm": "sha256", "value": signed["policy_sha256_hex"]}}},
        },
        sort_keys=True,
    ).encode("utf-8")
    rekor = release_sign.build_mac_rekor_inclusion_bundle(
        rekor_log=rekor_log,
        entry_bytes=entry_bytes,
        log_index=version - 1,
        tree_size=version,
    )
    if roots_doc is None:
        roots_doc = release_sign.build_mac_root_trust_anchor(
            root_keys=root_keys,
            rekor_logs=[rekor_log],
            min_policy_version=1,
            signature_threshold=2,
        )
    return roots_doc, signed, rekor, root_keys, rekor_log


def _sign_cs_token(
    rsa_priv: Any,
    kid: str,
    *,
    audience: str,
    nonces: list[str],
    image_digest: str = IMAGE_DIGEST_1,
    include_nbf: bool = True,
    cmd_override: Any = None,
    env_override: Any = None,
    swversion: Any = None,
    extra_claims: dict[str, Any] | None = None,
    instance_id: str | None = None,
) -> str:
    claims: dict[str, Any] = {
        "iss": CONFIDENTIAL_SPACE_ISSUER,
        "aud": audience,
        "iat": NOW - 5,
        "exp": NOW + 600,
        "hwmodel": "GCP_INTEL_TDX",
        "swname": "CONFIDENTIAL_SPACE",
        "swversion": [261100] if swversion is None else swversion,
        "dbgstat": "disabled-since-boot",
        "secboot": True,
        "eat_nonce": nonces,
        "google_service_accounts": ["tl-teegen-worker@example-project.iam.gserviceaccount.com"],
        "submods": {
            "container": {
                "image_digest": image_digest,
                "cmd_override": [] if cmd_override is None else cmd_override,
                "env_override": {} if env_override is None else env_override,
            },
            "confidential_space": {
                "support_attributes": ["STABLE"],
                "monitoring_enabled": {"memory": False},
            },
            "gce": {
                "project_id": "example-project",
                "zone": "us-central1-a",
                "instance_id": instance_id if instance_id is not None else str(next(_TEST_INSTANCE_ID_SEQ)),
            },
            "nvidia_gpu": {"cc_mode": "ON", "cc_feature": "SPT", "gpus": [{"hwmodel": "GCP_NVIDIA_H100"}]},
        },
    }
    if include_nbf:
        claims["nbf"] = NOW - 5
    if extra_claims:
        claims.update(extra_claims)
    return jwt.encode(claims, rsa_priv, algorithm="RS256", headers={"kid": kid})


def _build_signed_grant(
    att: dict[str, Any],
    *,
    policy_sha: str,
    grant_id: str,
    job_id: str,
    cobatch_mode: str = "shared_tee_v1",
    ttl_seconds: int = 7200,
) -> tuple[bytes, bytes]:
    tenant_priv, tenant_pub = generate_ed25519_keypair()
    _, export_pub = generate_x25519_keypair()
    idoc = att["identity_doc"]
    cid = att["challenge_id"]
    tenant_id = hashlib.sha256(tenant_pub).hexdigest()
    ident_sha = broker_identity_sha256_hex(idoc)
    cob = {"mode": cobatch_mode, "max_tenants": 4 if cobatch_mode == "shared_tee_v1" else 1}
    grant = sign_park_grant(
        ParkGrantPayload(
            grant_id=grant_id,
            tenant_id=tenant_id,
            job_id=job_id,
            seq=1,
            prev_manifest_hash=None,
            input_manifest_sha256=hashlib.sha256(job_id.encode("utf-8")).hexdigest(),
            bundle_keys={"bundle-0": b"K" * 32},
            prior_state_key=None,
            client_export_pubkey=export_pub,
            broker_boot_id=idoc["boot_id"],
            approved_worker_policy_sha256=policy_sha,
            allowed_worker_image_digests=(IMAGE_DIGEST_1,),
            allowed_worker_weights_hashes=(WEIGHTS_HASH,),
            ttl_seconds=ttl_seconds,
            max_attempts=1,
            tenant_pub=tenant_pub,
            broker_identity_sha256=ident_sha,
            cobatch_mode=cob["mode"],
            cobatch_max_tenants=cob["max_tenants"],
            challenge_id=cid,
        ),
        tenant_priv,
    )
    aad = park_grant_aad(
        grant_id=grant_id,
        broker_boot_id=idoc["boot_id"],
        broker_identity_sha256=ident_sha,
        challenge_id=cid,
        tenant_id=tenant_id,
        job_id=job_id,
        approved_worker_policy_sha256=policy_sha,
        cobatch=cob,
    )
    sealed = seal_park_grant(
        broker_hpke_pub_32b=base64.b64decode(idoc["hpke_pub_b64"]),
        aad=aad,
        payload=grant,
    )
    return sealed, aad


def _park_via_http(
    client: TestClient,
    *,
    policy_sha: str,
    grant_id: str,
    job_id: str,
    cobatch_mode: str = "shared_tee_v1",
    ttl_seconds: int = 7200,
    headers: dict[str, str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any], str, str]:
    nonce = base64.b64encode(os.urandom(32)).decode("ascii")
    att_r = client.get("/v1/broker/attestation", params={"client_nonce_b64": nonce}, headers=headers)
    assert att_r.status_code == 200
    att = att_r.json()
    cid = att["challenge_id"]
    sealed, aad = _build_signed_grant(
        att,
        policy_sha=policy_sha,
        grant_id=grant_id,
        job_id=job_id,
        cobatch_mode=cobatch_mode,
        ttl_seconds=ttl_seconds,
    )
    sealed_b64 = base64.b64encode(sealed).decode("ascii")
    aad_str = aad.decode("utf-8")
    r = client.post(
        "/v1/broker/park",
        json={"challenge_id": cid, "sealed_grant_b64": sealed_b64, "aad_json": aad_str},
        headers=headers,
    )
    return r.json(), att, sealed_b64, aad_str


def test_policy_update_invalidates_stale_state_and_healthz_reports_policy(tmp_path) -> None:
    """Policy update atomically clears stale grants/reservations/challenges; /healthz exposes state."""
    roots, signed1, rekor1, root_keys, rekor_log = _make_policy_material(tmp_path, version=1)
    _, signed2, rekor2, _, _ = _make_policy_material(
        tmp_path, version=2, image_digests=[IMAGE_DIGEST_1, IMAGE_DIGEST_2],
        root_keys=root_keys, rekor_log=rekor_log, roots_doc=roots,
    )
    rsa_priv, kid, jwks = _make_rsa_jwks()
    mono = [1000.0]

    # Start with no policy loaded -> 503 broker_policy_not_loaded and policy_loaded=False on /healthz
    policy_store = BrokerPolicyStore(roots_doc=roots, clock=lambda: float(NOW))
    app = create_broker_app(
        policy_store=policy_store,
        jwks_fetcher=lambda: jwks,
        attestation_mint_fn=lambda nonces: _sign_cs_token(rsa_priv, kid, audience="broker", nonces=nonces),
        relay_bearer_token="relay-secret",
        wall_clock=lambda: float(NOW),
        monotonic_clock=lambda: mono[0],
        multi_tenant_worker_digests=[IMAGE_DIGEST_1],
    )
    client = TestClient(app)
    hdr = {"Authorization": "Bearer relay-secret"}

    hz0 = client.get("/healthz").json()
    assert hz0["policy_loaded"] is False
    assert hz0["parked_count"] == 0
    assert hz0["reserved_count"] == 0
    att_unloaded = client.get(
        "/v1/broker/attestation",
        params={"client_nonce_b64": base64.b64encode(os.urandom(32)).decode("ascii")},
        headers=hdr,
    )
    assert att_unloaded.status_code == 503
    assert att_unloaded.json()["detail"] == "broker_policy_not_loaded"

    # Install v1 policy
    r_p1 = client.post("/v1/broker/policy", json={"signed_policy": signed1, "rekor_bundle": rekor1}, headers=hdr)
    assert r_p1.status_code == 200

    # Park 2 grants and reserve 1 batch + allocate 1 spare challenge under v1
    _park_via_http(client, policy_sha=signed1["policy_sha256_hex"], grant_id="g1", job_id="j1", headers=hdr)
    _park_via_http(client, policy_sha=signed1["policy_sha256_hex"], grant_id="g2", job_id="j2", headers=hdr)
    res_r = client.post("/v1/broker/batches/b1/reserve", json={"job_ids": ["j1"]}, headers=hdr)
    assert res_r.status_code == 200
    spare_att = client.get(
        "/v1/broker/attestation",
        params={"client_nonce_b64": base64.b64encode(os.urandom(32)).decode("ascii")},
        headers=hdr,
    ).json()

    hz1 = client.get("/healthz").json()
    assert hz1["policy_loaded"] is True
    assert hz1["active_policy_version"] == 1
    assert hz1["active_policy_sha256"] == signed1["policy_sha256_hex"]
    assert hz1["parked_count"] == 1
    assert hz1["reserved_count"] == 1

    # Rotate to v2 policy -> atomically invalidates v1 parked/reserved grants, reservations, and challenges
    r_p2 = client.post("/v1/broker/policy", json={"signed_policy": signed2, "rekor_bundle": rekor2}, headers=hdr)
    assert r_p2.status_code == 200
    body2 = r_p2.json()
    assert body2["expired_grants"] == 2
    assert body2["cancelled_reservations"] == 1
    assert body2["dropped_challenges"] == 1

    hz2 = client.get("/healthz").json()
    assert hz2["active_policy_version"] == 2
    assert hz2["parked_count"] == 0
    assert hz2["reserved_count"] == 0
    assert client.get("/v1/broker/parked", headers=hdr).json()["parked"] == []
    assert spare_att["challenge_id"] not in app.state.broker_store._challenges


def test_expired_challenge_proof_http_409_and_verify(tmp_path) -> None:
    """An expired unused challenge returns top-level 409 expired_challenge_proof verified by broker pubkey."""
    roots, signed, rekor, *_ = _make_policy_material(tmp_path, version=1)
    rsa_priv, kid, jwks = _make_rsa_jwks()
    mono = [1000.0]
    wall = [float(NOW)]

    policy_store = BrokerPolicyStore(
        roots_doc=roots, initial_signed_policy=signed, initial_rekor_bundle=rekor, clock=lambda: wall[0]
    )
    app = create_broker_app(
        policy_store=policy_store,
        jwks_fetcher=lambda: jwks,
        attestation_mint_fn=lambda nonces: _sign_cs_token(rsa_priv, kid, audience="broker", nonces=nonces),
        relay_bearer_token="relay-secret",
        wall_clock=lambda: wall[0],
        monotonic_clock=lambda: mono[0],
        multi_tenant_worker_digests=[IMAGE_DIGEST_1],
    )
    client = TestClient(app)
    hdr = {"Authorization": "Bearer relay-secret"}

    att = client.get(
        "/v1/broker/attestation",
        params={"client_nonce_b64": base64.b64encode(os.urandom(32)).decode("ascii")},
        headers=hdr,
    ).json()
    idoc = att["identity_doc"]
    cid = att["challenge_id"]
    sealed, aad = _build_signed_grant(
        att,
        policy_sha=signed["policy_sha256_hex"],
        grant_id="g-exp-proof",
        job_id="j-exp-proof",
    )

    # Expire challenge (300s TTL, still within 15-min retention window)
    mono[0] += 310.0
    wall[0] += 310.0
    resp = client.post(
        "/v1/broker/park",
        json={
            "challenge_id": cid,
            "sealed_grant_b64": base64.b64encode(sealed).decode("ascii"),
            "aad_json": aad.decode("utf-8"),
        },
        headers=hdr,
    )
    assert resp.status_code == 409
    body = resp.json()
    assert body["detail"] == "challenge_expired"
    proof = body["expired_challenge_proof"]
    verified = verify_challenge_expired_proof(
        proof,
        broker_ed25519_pub_32b=base64.b64decode(idoc["sign_pub_b64"]),
        expected_broker_boot_id=idoc["boot_id"],
        expected_challenge_id=cid,
        expected_grant_id="g-exp-proof",
        expected_job_id="j-exp-proof",
    )
    assert verified["schema"] == CHALLENGE_EXPIRED_SCHEMA
    assert "sign_pub_b64" not in verified

    # After 15-min retention expires, returns plain challenge_unknown_or_used
    mono[0] += 1000.0
    resp2 = client.post(
        "/v1/broker/park",
        json={
            "challenge_id": cid,
            "sealed_grant_b64": base64.b64encode(sealed).decode("ascii"),
            "aad_json": aad.decode("utf-8"),
        },
        headers=hdr,
    )
    assert resp2.status_code == 409
    assert resp2.json()["detail"] == "challenge_unknown_or_used"


def test_shared_min_ttl_and_near_expiry_solo_reservation(tmp_path) -> None:
    """Shared grants require >= 3600s TTL; near-expiry (< 2400s) reserves solo."""
    roots, signed, rekor, *_ = _make_policy_material(tmp_path, version=1)
    rsa_priv, kid, jwks = _make_rsa_jwks()
    mono = [1000.0]
    policy_store = BrokerPolicyStore(
        roots_doc=roots, initial_signed_policy=signed, initial_rekor_bundle=rekor, clock=lambda: float(NOW)
    )
    app = create_broker_app(
        policy_store=policy_store,
        jwks_fetcher=lambda: jwks,
        attestation_mint_fn=lambda nonces: _sign_cs_token(rsa_priv, kid, audience="broker", nonces=nonces),
        wall_clock=lambda: float(NOW),
        monotonic_clock=lambda: mono[0],
        multi_tenant_worker_digests=[IMAGE_DIGEST_1],
    )
    client = TestClient(app)

    # Reject shared_tee_v1 with TTL < 3600s
    body_short, *_ = _park_via_http(
        client,
        policy_sha=signed["policy_sha256_hex"],
        grant_id="g-short",
        job_id="j-short",
        cobatch_mode="shared_tee_v1",
        ttl_seconds=MIN_SHARED_GRANT_TTL_SECONDS - 60,
    )
    assert "shared grant ttl below minimum" in body_short["detail"]

    # Park one 3600s grant and one 7200s grant; advance 2000s so g-near has 1600s (< 2400s) remaining
    _park_via_http(client, policy_sha=signed["policy_sha256_hex"], grant_id="g-near", job_id="j-near", ttl_seconds=3600)
    _park_via_http(client, policy_sha=signed["policy_sha256_hex"], grant_id="g-fresh", job_id="j-fresh", ttl_seconds=7200)
    mono[0] += 2000.0

    # Explicit multi-job reserve with a near-expiry grant fails closed -> single-job solo reserve succeeds
    r_multi = client.post("/v1/broker/batches/b-multi/reserve", json={"job_ids": ["j-near", "j-fresh"]})
    assert r_multi.status_code == 409
    r_solo = client.post("/v1/broker/batches/b-solo/reserve", json={"job_ids": ["j-near"]})
    assert r_solo.status_code == 200
    assert r_solo.json()["reservation"]["job_ids"] == ["j-near"]


def test_cancel_batch_cancel_grant_status_and_idempotency_conflict(tmp_path) -> None:
    """Covers cancel_batch, get_batch_status, cancel_grant, and reserve request-equivalence."""
    roots, signed, rekor, *_ = _make_policy_material(tmp_path, version=1)
    rsa_priv, kid, jwks = _make_rsa_jwks()
    mono = [1000.0]
    policy_store = BrokerPolicyStore(
        roots_doc=roots, initial_signed_policy=signed, initial_rekor_bundle=rekor, clock=lambda: float(NOW)
    )
    app = create_broker_app(
        policy_store=policy_store,
        jwks_fetcher=lambda: jwks,
        attestation_mint_fn=lambda nonces: _sign_cs_token(rsa_priv, kid, audience="broker", nonces=nonces),
        wall_clock=lambda: float(NOW),
        monotonic_clock=lambda: mono[0],
        multi_tenant_worker_digests=[IMAGE_DIGEST_1],
    )
    client = TestClient(app)

    _park_via_http(client, policy_sha=signed["policy_sha256_hex"], grant_id="g1", job_id="j1")
    _park_via_http(client, policy_sha=signed["policy_sha256_hex"], grant_id="g2", job_id="j2")

    r1 = client.post("/v1/broker/batches/b1/reserve", json={"job_ids": ["j1"]})
    assert r1.status_code == 200
    # Same batch_id + same job_ids -> idempotent replay
    r1_dup = client.post("/v1/broker/batches/b1/reserve", json={"job_ids": ["j1"]})
    assert r1_dup.status_code == 200
    assert r1_dup.json()["reservation"]["attempt_id"] == r1.json()["reservation"]["attempt_id"]
    # Same batch_id + DIFFERENT job_ids -> 409
    r1_diff = client.post("/v1/broker/batches/b1/reserve", json={"job_ids": ["j1", "j2"]})
    assert r1_diff.status_code == 409

    # GET batch status reports RESERVED (not released)
    st_r = client.get("/v1/broker/batches/b1")
    assert st_r.status_code == 200
    assert st_r.json()["status"] == "RESERVED"

    # Cancel batch returns j1 to PARKED
    c_r = client.post("/v1/broker/batches/b1/cancel")
    assert c_r.status_code == 200
    assert c_r.json()["cancelled"] is True
    assert c_r.json()["re_parked_grants"] == 1
    assert client.get("/v1/broker/batches/b1").json()["status"] == "UNKNOWN"

    # Cancel grant g1 permanently removes and tombstones g1 (idempotent repeat)
    cg1 = client.post("/v1/broker/grants/g1/cancel", json={"job_id": "j1"})
    assert cg1.status_code == 200
    assert cg1.json()["cancelled"] is True
    cg1_again = client.post("/v1/broker/grants/g1/cancel", json={"job_id": "j1"})
    assert cg1_again.status_code == 200
    assert cg1_again.json()["cancelled"] is False
    assert [g["grant_id"] for g in client.get("/v1/broker/parked").json()["parked"]] == ["g2"]


def test_verifier_swift_parity_and_tdx_tcb(tmp_path) -> None:
    """nbf required, null cmd/env rejected, scalar swversion rejected, dup kid / weak RSA rejected, TDX TCB."""
    roots, signed, rekor, *_ = _make_policy_material(tmp_path, version=1)
    policy_store = BrokerPolicyStore(
        roots_doc=roots, initial_signed_policy=signed, initial_rekor_bundle=rekor, clock=lambda: float(NOW)
    )
    policy = policy_store.current
    rsa_priv, kid, jwks = _make_rsa_jwks()
    _, wx_pub = generate_x25519_keypair()
    _, we_pub = generate_ed25519_keypair()
    nonces = compute_batch_worker_eat_nonces(
        broker_nonce_32b=b"N" * 32,
        broker_boot_id="44" * 32,
        worker_x25519_pub_32b=wx_pub,
        worker_ed25519_pub_32b=we_pub,
        batch_id="b1",
        attempt_id="a1",
        batch_commitment_hex="55" * 32,
        runtime_manifest_hash_hex=RM_HASH,
    )
    verifier = ConfidentialSpaceVerifier(jwks_fetcher=lambda: jwks, clock=lambda: float(NOW))

    verify_kw = dict(
        policy=policy,
        broker_nonce_32b=b"N" * 32,
        broker_boot_id="44" * 32,
        worker_x25519_pub_32b=wx_pub,
        worker_ed25519_pub_32b=we_pub,
        batch_id="b1",
        attempt_id="a1",
        batch_commitment_hex="55" * 32,
        runtime_manifest_hash_hex=RM_HASH,
        claimed_image_digest=IMAGE_DIGEST_1,
        claimed_weights_hash=WEIGHTS_HASH,
    )

    # 1. Missing nbf rejected
    tok_no_nbf = _sign_cs_token(rsa_priv, kid, audience=BATCH_WORKER_AUDIENCE, nonces=nonces, include_nbf=False)
    with pytest.raises(BrokerAttestationError, match="nbf"):
        verifier.verify_batch_worker(oidc_jwt=tok_no_nbf, **verify_kw)

    # 2. Explicit null cmd_override rejected
    claims_null_cmd = jwt.decode(
        _sign_cs_token(rsa_priv, kid, audience=BATCH_WORKER_AUDIENCE, nonces=nonces),
        options={"verify_signature": False},
    )
    claims_null_cmd["submods"]["container"]["cmd_override"] = None
    tok_null_cmd = jwt.encode(claims_null_cmd, rsa_priv, algorithm="RS256", headers={"kid": kid})
    with pytest.raises(BrokerAttestationError, match="cmd_override"):
        verifier.verify_batch_worker(oidc_jwt=tok_null_cmd, **verify_kw)

    # 3. Explicit null env_override rejected
    claims_null_env = jwt.decode(
        _sign_cs_token(rsa_priv, kid, audience=BATCH_WORKER_AUDIENCE, nonces=nonces),
        options={"verify_signature": False},
    )
    claims_null_env["submods"]["container"]["env_override"] = None
    tok_null_env = jwt.encode(claims_null_env, rsa_priv, algorithm="RS256", headers={"kid": kid})
    with pytest.raises(BrokerAttestationError, match="env_override"):
        verifier.verify_batch_worker(oidc_jwt=tok_null_env, **verify_kw)

    # 4. Scalar swversion rejected (must be non-empty list)
    tok_scalar_sw = _sign_cs_token(rsa_priv, kid, audience=BATCH_WORKER_AUDIENCE, nonces=nonces, swversion=261100)
    with pytest.raises(BrokerAttestationError, match="swversion"):
        verifier.verify_batch_worker(oidc_jwt=tok_scalar_sw, **verify_kw)

    # 5. Duplicate kid in JWKS rejected
    dup_jwks = {"keys": [jwks["keys"][0], dict(jwks["keys"][0])]}
    v_dup = ConfidentialSpaceVerifier(jwks_fetcher=lambda: dup_jwks, clock=lambda: float(NOW))
    good_tok = _sign_cs_token(rsa_priv, kid, audience=BATCH_WORKER_AUDIENCE, nonces=nonces)
    with pytest.raises(BrokerAttestationError, match="duplicate kid"):
        v_dup.verify_batch_worker(oidc_jwt=good_tok, **verify_kw)

    # 6. Weak RSA (< 2048 bit) in JWKS rejected
    weak_priv, weak_kid, weak_jwks = _make_rsa_jwks(kid="weak-1", key_size=1024)
    v_weak = ConfidentialSpaceVerifier(jwks_fetcher=lambda: weak_jwks, clock=lambda: float(NOW))
    weak_tok = _sign_cs_token(weak_priv, weak_kid, audience=BATCH_WORKER_AUDIENCE, nonces=nonces)
    with pytest.raises(BrokerAttestationError, match="2048"):
        v_weak.verify_batch_worker(oidc_jwt=weak_tok, **verify_kw)

    # 7. TDX TCB OUT_OF_DATE warns but succeeds; REVOKED fails closed
    claims_ood = jwt.decode(good_tok, options={"verify_signature": False})
    claims_ood["submods"]["intel_tdx"] = {"tcb_status": "OUT_OF_DATE"}
    tok_ood = jwt.encode(claims_ood, rsa_priv, algorithm="RS256", headers={"kid": kid})
    res_ood = verifier.verify_batch_worker(oidc_jwt=tok_ood, **verify_kw)
    assert res_ood.image_digest == IMAGE_DIGEST_1

    claims_rev = jwt.decode(good_tok, options={"verify_signature": False})
    claims_rev["submods"]["intel_tdx"] = {"tcb_status": "REVOKED"}
    tok_rev = jwt.encode(claims_rev, rsa_priv, algorithm="RS256", headers={"kid": kid})
    with pytest.raises(BrokerAttestationError, match="REVOKED"):
        verifier.verify_batch_worker(oidc_jwt=tok_rev, **verify_kw)


def test_startup_digest_allocate_false_rate_limit_b64_and_static_relay(tmp_path) -> None:
    """Digest validation, allocate_challenge=false, Retry-After, 400 b64, static relay token."""
    roots, signed, rekor, *_ = _make_policy_material(tmp_path, version=1)
    rsa_priv, kid, jwks = _make_rsa_jwks()
    policy_store = BrokerPolicyStore(
        roots_doc=roots, initial_signed_policy=signed, initial_rekor_bundle=rekor, clock=lambda: float(NOW)
    )

    # Malformed multi_tenant_worker_digests fails fast at startup
    with pytest.raises(ValueError, match="multi_tenant_worker_digest"):
        BrokerKeyStore(
            policy_store=policy_store,
            worker_verifier=ConfidentialSpaceVerifier(jwks_fetcher=lambda: jwks, clock=lambda: float(NOW)),
            attestation_mint_fn=lambda nonces: _sign_cs_token(rsa_priv, kid, audience="broker", nonces=nonces),
            multi_tenant_worker_digests=["not-a-sha256-digest"],
        )

    # release_sign.build_broker_release asserts multi_tenant subset of allowed_worker_image_digests
    with pytest.raises(ValueError, match="multi_tenant_worker_digests"):
        release_sign.build_broker_release(
            release_version=1,
            issued_at=NOW,
            expires_at=NOW + 86_400,
            min_swversion=261100,
            project_id="example-project",
            service_account="tl-key-broker@example-project.iam.gserviceaccount.com",
            allowed_image_digests=[IMAGE_DIGEST_1],
            min_worker_policy_version=1,
            multi_tenant_worker_digests=[IMAGE_DIGEST_2],
            allowed_worker_image_digests=[IMAGE_DIGEST_1],
        )

    # Static relay token + rate limit + allocate_challenge=false + malformed base64 -> 400
    relay_token = "relay-token-for-this-test"
    app = create_broker_app(
        policy_store=policy_store,
        jwks_fetcher=lambda: jwks,
        attestation_mint_fn=lambda nonces: _sign_cs_token(rsa_priv, kid, audience="broker", nonces=nonces),
        relay_bearer_token=relay_token,
        wall_clock=lambda: float(NOW),
        monotonic_clock=lambda: 1000.0,
        attest_rate_per_sec=1.0,
        attest_burst=2.0,
        multi_tenant_worker_digests=[IMAGE_DIGEST_1],
    )
    client = TestClient(app)

    # Unauthenticated and wrong-token requests are rejected with 401; the token is accepted as a bearer or X-Broker-Relay-Token
    assert client.get("/v1/broker/parked").status_code == 401
    assert client.get("/v1/broker/parked", headers={"Authorization": "Bearer wrong"}).status_code == 401
    hdr = {"Authorization": f"Bearer {relay_token}"}
    assert client.get("/v1/broker/parked", headers=hdr).status_code == 200
    assert client.get("/v1/broker/parked", headers={"X-Broker-Relay-Token": relay_token}).status_code == 200

    # allocate_challenge=false returns challenge_id=None and allocates 0 challenge slots
    nonce_b64 = base64.b64encode(os.urandom(32)).decode("ascii")
    r_preflight = client.get(
        "/v1/broker/attestation",
        params={"client_nonce_b64": nonce_b64, "allocate_challenge": "false"},
        headers=hdr,
    )
    assert r_preflight.status_code == 200
    assert r_preflight.json()["challenge_id"] is None
    assert len(app.state.broker_store._challenges) == 0

    # 2nd request consumes burst=2, 3rd returns 429 with Retry-After header
    r_second = client.get("/v1/broker/attestation", params={"client_nonce_b64": nonce_b64}, headers=hdr)
    assert r_second.status_code == 200
    r_third = client.get("/v1/broker/attestation", params={"client_nonce_b64": nonce_b64}, headers=hdr)
    assert r_third.status_code == 429
    assert r_third.headers.get("Retry-After") == "1"

    # Malformed worker pubkey base64 on release returns 400 (not 500)
    r_bad_b64 = client.post(
        "/v1/broker/batches/b-none/release",
        json={
            "attempt_id": "a1",
            "oidc_jwt": "x.y.z",
            "worker_x25519_pub_b64": "!!!not-base64!!!",
            "worker_ed25519_pub_b64": base64.b64encode(b"B" * 32).decode("ascii"),
            "runtime_manifest_hash_hex": RM_HASH,
            "image_digest": IMAGE_DIGEST_1,
            "weights_hash": WEIGHTS_HASH,
        },
        headers=hdr,
    )
    assert r_bad_b64.status_code == 400


def test_removed_scheduler_oidc_relay_env_stops_startup(monkeypatch: pytest.MonkeyPatch) -> None:
    """The scheduler-SA OIDC relay auth is not supported: its env must stop the broker, not leave the relay routes open."""
    from key_broker.app import create_app_from_env

    monkeypatch.setenv("TL_SCHEDULER_RELAY_AUDIENCE", "https://broker.internal")
    with pytest.raises(RuntimeError, match="TL_SCHEDULER_RELAY_AUDIENCE"):
        create_app_from_env()


def test_real_gcp_top_level_tdx_gcp_attester_tcb_status(tmp_path: Any, caplog: Any) -> None:
    """Verify the real GCP H100 CC top-level claims['tdx']['gcp_attester_tcb_status'] PascalCase gate."""
    from tee_platform.core.attestation import (
        BrokerAttestationError as PlatformAttestationError,
        ConfidentialSpaceVerifier as PlatformVerifier,
    )
    from gen_perimeter.protocol import THREADLINE_COMPAT_DOMAIN

    rsa_priv, kid, jwks = _make_rsa_jwks(kid="cs-tdx-real")
    roots_doc, signed, rekor, _rkeys, _rlog = _make_policy_material(tmp_path, version=1)
    ps = BrokerPolicyStore(roots_doc=roots_doc, clock=lambda: float(NOW))
    ps.update_policy(signed_policy=signed, rekor_bundle=rekor)

    _, wx_pub = generate_x25519_keypair()
    _, we_pub = generate_ed25519_keypair()
    nonces = compute_batch_worker_eat_nonces(
        broker_nonce_32b=b"N" * 32,
        broker_boot_id="44" * 32,
        worker_x25519_pub_32b=wx_pub,
        worker_ed25519_pub_32b=we_pub,
        batch_id="b-tdx",
        attempt_id="a-tdx",
        batch_commitment_hex="55" * 32,
        runtime_manifest_hash_hex=RM_HASH,
    )
    verify_kw = dict(
        policy=ps.current,
        broker_nonce_32b=b"N" * 32,
        broker_boot_id="44" * 32,
        worker_x25519_pub_32b=wx_pub,
        worker_ed25519_pub_32b=we_pub,
        batch_id="b-tdx",
        attempt_id="a-tdx",
        batch_commitment_hex="55" * 32,
        runtime_manifest_hash_hex=RM_HASH,
        claimed_image_digest=IMAGE_DIGEST_1,
        claimed_weights_hash=WEIGHTS_HASH,
    )
    v_kb = ConfidentialSpaceVerifier(jwks_fetcher=lambda: jwks, clock=lambda: float(NOW))
    v_plat = PlatformVerifier(
        jwks_fetcher=lambda: jwks, clock=lambda: float(NOW), domain_spec=THREADLINE_COMPAT_DOMAIN
    )

    def _verify_both(tok: str) -> None:
        v_kb.verify_batch_worker(oidc_jwt=tok, **verify_kw)
        v_plat.verify_batch_worker(oidc_jwt=tok, **verify_kw)

    # Real GCP Confidential Space PascalCase "UpToDate" passes silently on both verifiers
    tok_up = _sign_cs_token(
        rsa_priv,
        kid,
        audience=BATCH_WORKER_AUDIENCE,
        nonces=nonces,
        extra_claims={"tdx": {"gcp_attester_tcb_status": "UpToDate", "tcb_evaluation_data_number": 19}},
    )
    caplog.clear()
    with caplog.at_level("WARNING"):
        _verify_both(tok_up)
    assert "worker_tdx_tcb_observe" not in caplog.text

    # PascalCase "OutOfDate" logs observe warning and passes
    tok_ood = _sign_cs_token(
        rsa_priv,
        kid,
        audience=BATCH_WORKER_AUDIENCE,
        nonces=nonces,
        extra_claims={"tdx": {"gcp_attester_tcb_status": "OutOfDate"}},
    )
    caplog.clear()
    with caplog.at_level("WARNING"):
        _verify_both(tok_ood)
    assert "worker_tdx_tcb_observe status=OutOfDate" in caplog.text

    # PascalCase "Revoked" is HARD-REJECTED on both key_broker and tee_platform verifiers!
    tok_rev = _sign_cs_token(
        rsa_priv,
        kid,
        audience=BATCH_WORKER_AUDIENCE,
        nonces=nonces,
        extra_claims={"tdx": {"gcp_attester_tcb_status": "Revoked"}},
    )
    with pytest.raises(BrokerAttestationError, match="REVOKED"):
        v_kb.verify_batch_worker(oidc_jwt=tok_rev, **verify_kw)
    with pytest.raises(PlatformAttestationError, match="REVOKED"):
        v_plat.verify_batch_worker(oidc_jwt=tok_rev, **verify_kw)


def test_canonical_409_details_epoch_and_policy_mismatch(tmp_path: Any) -> None:
    """Reboot/stale boot_id -> 'broker_epoch_mismatch', rotated policy -> 'policy_mismatch'."""
    rsa_priv, kid, _jwks = _make_rsa_jwks(kid="cs-t2b2")
    roots_doc, signed1, rekor1, root_keys, rekor_log = _make_policy_material(tmp_path, version=1)
    _, signed2, rekor2, _, _ = _make_policy_material(
        tmp_path,
        version=2,
        image_digests=[IMAGE_DIGEST_1, IMAGE_DIGEST_2],
        root_keys=root_keys,
        rekor_log=rekor_log,
        roots_doc=roots_doc,
    )
    ps = BrokerPolicyStore(roots_doc=roots_doc, clock=lambda: float(NOW))
    ps.update_policy(signed_policy=signed1, rekor_bundle=rekor1)
    app = create_broker_app(
        policy_store=ps,
        attestation_mint_fn=lambda nonces: _sign_cs_token(rsa_priv, kid, audience="broker", nonces=nonces),
        relay_bearer_token="rel-tok",
        wall_clock=lambda: float(NOW),
        monotonic_clock=lambda: 1000.0,
        multi_tenant_worker_digests=[IMAGE_DIGEST_1],
    )
    client = TestClient(app)
    hdr = {"X-Broker-Relay-Token": "rel-tok"}

    # Attest on policy v1, seal grant against v1
    att = client.get(
        "/v1/broker/attestation",
        params={"client_nonce_b64": base64.b64encode(os.urandom(32)).decode("ascii")},
        headers=hdr,
    ).json()

    # Case 1: Stale broker_boot_id (simulating broker reboot) emits exact "broker_epoch_mismatch"
    stale_att = {
        "challenge_id": "chk-from-previous-boot",
        "identity_doc": {**att["identity_doc"], "boot_id": "0" * 64},
    }
    stale_boot_sealed, stale_boot_aad = _build_signed_grant(
        stale_att,
        policy_sha=signed1["policy_sha256_hex"],
        grant_id="g-stale-boot",
        job_id="j-stale-boot",
        cobatch_mode="none",
        ttl_seconds=3600,
    )
    r_boot = client.post(
        "/v1/broker/park",
        json={
            "challenge_id": "chk-from-previous-boot",
            "sealed_grant_b64": base64.b64encode(stale_boot_sealed).decode("ascii"),
            "aad_json": stale_boot_aad.decode("utf-8"),
        },
        headers=hdr,
    )
    assert r_boot.status_code == 409
    assert r_boot.json()["detail"] == "broker_epoch_mismatch"

    # Case 2: Policy rotation between attest and park clears challenges and emits exact "policy_mismatch"
    sealed_v1, aad_v1 = _build_signed_grant(
        att,
        policy_sha=signed1["policy_sha256_hex"],
        grant_id="g-stale-pol",
        job_id="j-stale-pol",
        cobatch_mode="none",
        ttl_seconds=3600,
    )
    assert client.post(
        "/v1/broker/policy",
        json={"signed_policy": signed2, "rekor_bundle": rekor2},
        headers=hdr,
    ).status_code == 200
    r_pol = client.post(
        "/v1/broker/park",
        json={
            "challenge_id": att["challenge_id"],
            "sealed_grant_b64": base64.b64encode(sealed_v1).decode("ascii"),
            "aad_json": aad_v1.decode("utf-8"),
        },
        headers=hdr,
    )
    assert r_pol.status_code == 409
    assert r_pol.json()["detail"] == "policy_mismatch"

    # Case 3: reserve_batch emits top-level lease_expires_at
    _park_via_http(
        client,
        policy_sha=signed2["policy_sha256_hex"],
        grant_id="g-res-exp",
        job_id="j-res-exp",
        cobatch_mode="none",
        headers=hdr,
    )
    r_res = client.post("/v1/broker/batches/b-exp/reserve", json={"max_jobs": 1}, headers=hdr)
    assert r_res.status_code == 200
    res_json = r_res.json()
    assert isinstance(res_json.get("lease_expires_at"), int)
    assert res_json["lease_expires_at"] >= NOW + 1700
