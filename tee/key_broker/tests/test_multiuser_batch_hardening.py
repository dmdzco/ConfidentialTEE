"""Key-Broker multi-user batching tests.

Covers:
  - 4-person reserved batch: 1 member expires pre-release -> ONLY expired member dropped,
    reservation shrinks & re-signs for the surviving 3, stale 4-member release returns
    409 batch_membership_changed (0 grants burned), re-attested 3-member release succeeds.
  - 4-person reserved batch: 1 member operator-cancelled pre-release -> ONLY cancelled member
    dropped, surviving 3 stay RESERVED and release cleanly after re-attestation.
  - Near-expiry (< 2400s TTL remaining) shared grant does NOT stall newer healthy shared
    grants from forming a batch on auto-reserve (`job_ids=None`).
"""
from __future__ import annotations

import base64
import hashlib
import itertools
import json
import os
from pathlib import Path
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from gen_perimeter.protocol import generate_ed25519_keypair, generate_x25519_keypair
from key_broker.app import create_broker_app
from key_broker.protocol import (
    BATCH_WORKER_AUDIENCE,
    BROKER_AUDIENCE_V2,
    ParkGrantPayload,
    broker_identity_sha256_hex,
    compute_batch_worker_eat_nonces,
    park_grant_aad,
    seal_park_grant,
    sign_park_grant,
)
from key_broker.verifier import BrokerPolicyStore, CONFIDENTIAL_SPACE_ISSUER
from tee.verify import release_sign

NOW = 1_800_000_000
IMAGE_DIGEST = "sha256:" + "11" * 32
WEIGHTS_HASH = "sha256:" + "22" * 32
RM_HASH = "33" * 32
_TEST_INSTANCE_ID_SEQ = itertools.count(3_000_000_000_001)


def _make_broker_harness(tmp_path: Path) -> dict[str, Any]:
    now_box = [float(NOW)]
    mono_box = [1000.0]

    def wall() -> float:
        return now_box[0]

    def mono() -> float:
        return mono_box[0]

    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk_dict = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(rsa_priv.public_key()))
    jwk_dict.update({"kid": "cs-k1", "alg": "RS256", "use": "sig"})
    jwks = {"keys": [jwk_dict]}

    keys_dir = tmp_path / "keys"
    root_keys = release_sign.load_or_create_mac_root_keys(keys_dir)
    rekor_log = release_sign.load_or_create_staging_rekor_log(keys_dir)
    policy = release_sign.build_mac_release_policy(
        policy_version=1,
        issued_at=NOW - 100,
        expires_at=NOW + 86_400,
        min_swversion=261100,
        allowed_zone_prefixes=["us-"],
        project_id="example-project",
        service_account="tl-teegen-worker@example-project.iam.gserviceaccount.com",
        allowed_image_digests=[IMAGE_DIGEST],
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
        rekor_log=rekor_log, entry_bytes=entry_bytes, log_index=0, tree_size=1
    )
    roots_doc = release_sign.build_mac_root_trust_anchor(
        root_keys=root_keys, rekor_logs=[rekor_log], min_policy_version=1, signature_threshold=2
    )

    def mint_cs(audience: str, nonces: list[str], *, instance_id: str | None = None) -> str:
        t = int(now_box[0])
        return jwt.encode(
            {
                "iss": CONFIDENTIAL_SPACE_ISSUER,
                "aud": audience,
                "iat": t - 5,
                "nbf": t - 5,
                "exp": t + 600,
                "hwmodel": "GCP_INTEL_TDX",
                "swname": "CONFIDENTIAL_SPACE",
                "swversion": [261100],
                "dbgstat": "disabled-since-boot",
                "secboot": True,
                "eat_nonce": nonces,
                "google_service_accounts": ["tl-teegen-worker@example-project.iam.gserviceaccount.com"],
                "submods": {
                    "container": {"image_digest": IMAGE_DIGEST, "cmd_override": [], "env_override": {}},
                    "confidential_space": {"support_attributes": ["STABLE"], "monitoring_enabled": {"memory": False}},
                    "gce": {
                        "project_id": "example-project",
                        "zone": "us-central1-a",
                        "instance_id": instance_id if instance_id is not None else str(next(_TEST_INSTANCE_ID_SEQ)),
                    },
                    "nvidia_gpu": {"cc_mode": "ON", "cc_feature": "SPT", "gpus": [{"hwmodel": "GCP_NVIDIA_H100"}]},
                },
            },
            rsa_priv,
            algorithm="RS256",
            headers={"kid": "cs-k1"},
        )

    pstore = BrokerPolicyStore(
        roots_doc=roots_doc,
        initial_signed_policy=signed,
        initial_rekor_bundle=rekor,
        clock=wall,
    )
    app = create_broker_app(
        policy_store=pstore,
        jwks_fetcher=lambda: jwks,
        attestation_mint_fn=lambda nonces: mint_cs(BROKER_AUDIENCE_V2, nonces),
        wall_clock=wall,
        monotonic_clock=mono,
        multi_tenant_worker_digests=[IMAGE_DIGEST],
    )

    tc = TestClient(app)

    def park(job_id: str, *, ttl_seconds: int = 7200, cobatch_mode: str = "shared_tee_v1") -> str:
        t_priv, t_pub = generate_ed25519_keypair()
        _, exp_pub = generate_x25519_keypair()
        tid = hashlib.sha256(t_pub).hexdigest()
        att = tc.get(
            "/v1/broker/attestation",
            params={"client_nonce_b64": base64.b64encode(os.urandom(32)).decode("ascii")},
        )
        assert att.status_code == 200
        att_doc = att.json()
        idoc = att_doc["identity_doc"]
        ident_sha = broker_identity_sha256_hex(idoc)
        gid = f"grant-{job_id}"
        cob = {"mode": "shared_tee_v1", "max_tenants": 4} if cobatch_mode == "shared_tee_v1" else {"mode": "none", "max_tenants": 1}
        grant = sign_park_grant(
            ParkGrantPayload(
                grant_id=gid,
                tenant_id=tid,
                job_id=job_id,
                seq=1,
                prev_manifest_hash=None,
                input_manifest_sha256="aa" * 32,
                bundle_keys={"b0": os.urandom(32)},
                prior_state_key=None,
                client_export_pubkey=exp_pub,
                broker_boot_id=idoc["boot_id"],
                approved_worker_policy_sha256=signed["policy_sha256_hex"],
                allowed_worker_image_digests=(IMAGE_DIGEST,),
                allowed_worker_weights_hashes=(WEIGHTS_HASH,),
                ttl_seconds=ttl_seconds,
                max_attempts=1,
                tenant_pub=t_pub,
                broker_identity_sha256=ident_sha,
                cobatch_mode=cob["mode"],
                cobatch_max_tenants=cob["max_tenants"],
                challenge_id=att_doc["challenge_id"],
            ),
            t_priv,
        )
        aad = park_grant_aad(
            grant_id=gid,
            broker_boot_id=idoc["boot_id"],
            broker_identity_sha256=ident_sha,
            challenge_id=att_doc["challenge_id"],
            tenant_id=tid,
            job_id=job_id,
            approved_worker_policy_sha256=signed["policy_sha256_hex"],
            cobatch=cob,
        )
        sealed = seal_park_grant(
            broker_hpke_pub_32b=base64.b64decode(idoc["hpke_pub_b64"]),
            aad=aad,
            payload=grant,
        )
        resp = tc.post(
            "/v1/broker/park",
            json={
                "challenge_id": att_doc["challenge_id"],
                "sealed_grant_b64": base64.b64encode(sealed).decode("ascii"),
                "aad_json": aad.decode("utf-8"),
            },
        )
        assert resp.status_code == 200, resp.text
        return gid

    def release(batch_id: str, res_wrap: dict[str, Any]) -> Any:
        res_body = res_wrap["reservation"]
        _, wx_pub = generate_x25519_keypair()
        _, wed_pub = generate_ed25519_keypair()
        nonces = compute_batch_worker_eat_nonces(
            broker_nonce_32b=base64.b64decode(res_body["broker_nonce_b64"]),
            broker_boot_id=res_body["broker_boot_id"],
            worker_x25519_pub_32b=wx_pub,
            worker_ed25519_pub_32b=wed_pub,
            batch_id=batch_id,
            attempt_id=res_body["attempt_id"],
            batch_commitment_hex=res_body["batch_commitment"],
            runtime_manifest_hash_hex=RM_HASH,
        )
        aud = BATCH_WORKER_AUDIENCE
        return tc.post(
            f"/v1/broker/batches/{batch_id}/release",
            json={
                "attempt_id": res_body["attempt_id"],
                "oidc_jwt": mint_cs(aud, nonces),
                "worker_x25519_pub_b64": base64.b64encode(wx_pub).decode("ascii"),
                "worker_ed25519_pub_b64": base64.b64encode(wed_pub).decode("ascii"),
                "runtime_manifest_hash_hex": RM_HASH,
                "image_digest": IMAGE_DIGEST,
                "weights_hash": WEIGHTS_HASH,
            },
        )

    return {
        "tc": tc,
        "park": park,
        "release": release,
        "advance": lambda sec: (now_box.__setitem__(0, now_box[0] + sec), mono_box.__setitem__(0, mono_box[0] + sec)),
    }


def test_four_person_batch_operator_cancel_drops_only_cancelled_member_and_releases_three(tmp_path: Path) -> None:
    env = _make_broker_harness(tmp_path)
    tc = env["tc"]
    for jid in ("j1", "j2", "j3", "j4"):
        env["park"](jid, ttl_seconds=7200)

    r_res = tc.post("/v1/broker/batches/batch-cancel/reserve", json={"job_ids": ["j1", "j2", "j3", "j4"], "max_jobs": 4})
    assert r_res.status_code == 200
    orig_res = r_res.json()
    orig_commit = orig_res["reservation"]["batch_commitment"]

    # Operator cancels j1 pre-release -> ONLY j1 dropped; surviving 3 remain RESERVED with fresh commitment!
    r_cancel = tc.post("/v1/broker/grants/grant-j1/cancel", json={"job_id": "j1"})
    assert r_cancel.status_code == 200
    cancel_doc = r_cancel.json()
    assert cancel_doc["cancelled"] is True
    assert cancel_doc["remaining_job_ids"] == ["j2", "j3", "j4"]
    updated_res = cancel_doc["updated_reservation"]
    assert updated_res is not None
    assert updated_res["reservation"]["job_ids"] == ["j2", "j3", "j4"]
    assert updated_res["reservation"]["batch_commitment"] != orig_commit

    # Batch status reports RESERVED with the 3 surviving members + updated signed reservation!
    st = tc.get("/v1/broker/batches/batch-cancel").json()
    assert st["status"] == "RESERVED"
    assert st["job_ids"] == ["j2", "j3", "j4"]
    assert st["reservation"]["reservation"]["batch_commitment"] == updated_res["reservation"]["batch_commitment"]

    # Worker attempting release with STALE 4-member commitment gets 409 batch_membership_changed (0 grants burned!)
    r_stale = env["release"]("batch-cancel", orig_res)
    assert r_stale.status_code == 409
    assert r_stale.json()["detail"] == "batch_membership_changed"

    # Worker re-attesting with updated 3-member reservation succeeds cleanly!
    r_ok = env["release"]("batch-cancel", updated_res)
    assert r_ok.status_code == 200, r_ok.text
    envelopes = r_ok.json()["job_envelopes"]
    assert sorted(e["job_id"] for e in envelopes) == ["j2", "j3", "j4"]


def test_four_person_batch_member_expiry_inside_active_lease_shrinks_not_drops_siblings(tmp_path: Path) -> None:
    """When 1 member expires before batch lease elapses, ONLY that member drops; siblings re-sign & release."""
    env = _make_broker_harness(tmp_path)
    tc = env["tc"]
    for jid in ("j1", "j2", "j3", "j4"):
        env["park"](jid, ttl_seconds=7200)

    r_res = tc.post("/v1/broker/batches/batch-exp/reserve", json={"job_ids": ["j1", "j2", "j3", "j4"], "max_jobs": 4})
    assert r_res.status_code == 200
    orig_res = r_res.json()

    # Shorten ONLY j1's grant TTL (simulating an older grant expiring 100s after reservation while lease=1800s)
    # via the store's in-memory entry (mirrors a grant with remaining TTL < lease_seconds).
    store = tc.app.state.broker_store
    with store._lock:
        gid1 = store._job_to_grant["j1"]
        store._grants[gid1].expires_monotonic = store._mono() + 100.0

    # Advance 150s: j1 expires, batch lease (1800s) still has 1650s left!
    env["advance"](150.0)
    st = tc.get("/v1/broker/batches/batch-exp").json()
    assert st["status"] == "RESERVED"
    assert st["job_ids"] == ["j2", "j3", "j4"]
    updated_res = st["reservation"]
    assert updated_res["reservation"]["job_ids"] == ["j2", "j3", "j4"]

    # Stale 4-member release -> 409 batch_membership_changed (0 grants burned)
    r_stale = env["release"]("batch-exp", orig_res)
    assert r_stale.status_code == 409
    assert r_stale.json()["detail"] == "batch_membership_changed"

    # Re-attested 3-member release -> 200 with all 3 healthy siblings!
    r_ok = env["release"]("batch-exp", updated_res)
    assert r_ok.status_code == 200, r_ok.text
    assert sorted(e["job_id"] for e in r_ok.json()["job_envelopes"]) == ["j2", "j3", "j4"]


def test_near_expiry_shared_grant_does_not_stall_newer_healthy_shared_grants(tmp_path: Path) -> None:
    """An aging shared grant with < 2400s TTL remaining must NOT block newer healthy shared grants."""
    env = _make_broker_harness(tmp_path)
    tc = env["tc"]

    # Park j-old first with TTL=3600s, advance 1500s -> j-old now has 2100s (< 2400s) remaining!
    env["park"]("j-old", ttl_seconds=3600)
    env["advance"](1500.0)
    # Park 2 fresh healthy shared grants (7200s remaining each)
    env["park"]("j-fresh-1", ttl_seconds=7200)
    env["park"]("j-fresh-2", ttl_seconds=7200)

    parked = {p["job_id"]: p for p in tc.get("/v1/broker/parked").json()["parked"]}
    assert parked["j-old"]["near_expiry"] is True
    assert parked["j-fresh-1"]["near_expiry"] is False
    assert parked["j-fresh-2"]["near_expiry"] is False

    # Auto-reserve (job_ids=None) skips j-old and cleanly reserves the 2 fresh shared grants!
    r_auto = tc.post("/v1/broker/batches/batch-healthy/reserve", json={"max_jobs": 4})
    assert r_auto.status_code == 200, r_auto.text
    assert r_auto.json()["reservation"]["job_ids"] == ["j-fresh-1", "j-fresh-2"]

    # Explicit solo reserve of j-old still succeeds cleanly (solo drain is preserved)
    r_solo = tc.post("/v1/broker/batches/batch-old-solo/reserve", json={"job_ids": ["j-old"], "max_jobs": 1})
    assert r_solo.status_code == 200
    assert r_solo.json()["reservation"]["job_ids"] == ["j-old"]
