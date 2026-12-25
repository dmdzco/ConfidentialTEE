"""Adversarial tests for the Key-Broker's reusable H100 pool.

Every test runs against the shipped broker, ``tee/key_broker``
(``key_broker.app.create_broker_app``).

Covers:
  1. Fail-closed ``submods.gce.instance_id`` (missing / non-numeric / Unicode digits -> 403).
  2. Random RAM-only ``broker_epoch`` exposed in ``/v1/broker/identity``, ``/reserve``, ``/status``, ``/healthz``.
  3. Broker restart mid-pool -> ``409 stale_epoch`` drain & second dedicated release rejected.
  4. Concurrent releases racing disposable-fresh check AND generation tenant cap (strict atomicity).
  5. Same ``instance_id`` with a new ``boot_nonce`` -> permanently kills instance (``409``).
  6. Mode mismatch (reservation ``vm_mode`` vs attested ``worker_mode``) & ``pool_worker_digests`` subset gate.
  7. Re-release idempotency, bounded supersession (<=3 with fresh ephemeral keys), and ``/status``.
  8. 5th distinct tenant in a generation -> ``409 generation_tenant_cap_exceeded`` (incl. under-reporting),
     warm rollover to ``generation + 1``, tighter co-tenant cap preservation, and override knob.
  9. Scheduler-supplied tenant-ID lies / tampered ``worker_pool_state`` -> rejected; no broker ``slot-done``.
 10. Frozen 29-field Receipt v2 + sibling broker-signed ``pool_addenda``.
 11. Key lifetime: expired keys are wiped on a timer, and an expired policy leaves no grant listed or held.
"""
from __future__ import annotations

import base64
import hashlib
import inspect
import itertools
import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Callable

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from gen_perimeter import batch_supervisor as worker
from gen_perimeter.protocol import generate_ed25519_keypair, generate_x25519_keypair
from key_broker import protocol as KB_P
from key_broker.app import create_broker_app as create_kb_app
from key_broker.state import BrokerKeyStore
from key_broker.verifier import (
    CONFIDENTIAL_SPACE_ISSUER,
    BrokerPolicyStore as KBPolicyStore,
)
from tee.verify import release_sign
from tee_platform.core import crypto as TP_P

NOW = 1_800_000_000
IMAGE_DIGEST_1 = "sha256:" + "11" * 32
IMAGE_DIGEST_2 = "sha256:" + "22" * 32
WEIGHTS_HASH = "sha256:" + "33" * 32
RM_HASH = "44" * 32
_INST_SEQ = itertools.count(5_000_000_000_001)
_SHARED_RSA_PRIV = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_SHARED_JWK = {
    **json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(_SHARED_RSA_PRIV.public_key())),
    "kid": "cs-k1",
    "alg": "RS256",
    "use": "sig",
}
_SHARED_JWKS = {"keys": [_SHARED_JWK]}


def _boot_nonce(tag: str) -> str:
    return hashlib.sha256(f"boot-nonce-{tag}".encode("utf-8")).hexdigest()


def _make_trust_material(tmp_path: Path, *, image_digests: list[str] | None = None) -> dict[str, Any]:
    keys_dir = tmp_path / "keys"
    root_keys = release_sign.load_or_create_mac_root_keys(keys_dir)
    rekor_log = release_sign.load_or_create_staging_rekor_log(keys_dir)
    digests = image_digests or [IMAGE_DIGEST_1, IMAGE_DIGEST_2]

    def sign_policy(version: int, expires_at: int) -> dict[str, Any]:
        """The body of ``POST /v1/broker/policy`` for one policy version."""
        policy = release_sign.build_mac_release_policy(
            policy_version=version,
            issued_at=NOW - 100,
            expires_at=expires_at,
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
            rekor_log=rekor_log, entry_bytes=entry_bytes, log_index=0, tree_size=1
        )
        return {"signed_policy": signed, "rekor_bundle": rekor}

    first = sign_policy(1, NOW + 86_400)
    signed = first["signed_policy"]
    roots_doc = release_sign.build_mac_root_trust_anchor(
        root_keys=root_keys, rekor_logs=[rekor_log], min_policy_version=1, signature_threshold=2
    )
    return {
        "roots_doc": roots_doc,
        "signed": signed,
        "rekor": first["rekor_bundle"],
        "sign_policy": sign_policy,
        "rsa_priv": _SHARED_RSA_PRIV,
        "jwks": _SHARED_JWKS,
        "policy_sha": signed["policy_sha256_hex"],
    }


def _make_broker(
    trust: dict[str, Any],
    *,
    multi_tenant_worker_digests: list[str] | None = None,
    pool_worker_digests: list[str] | None = None,
    rolling_pool: bool = False,
    generation_max_tenants_override: int | None = None,
    supersede_window_seconds: float | None = None,
    sweep_interval_seconds: float = 30.0,
) -> dict[str, Any]:
    now_box = [float(NOW)]
    mono_box = [1000.0]

    def wall() -> float:
        return now_box[0]

    def mono() -> float:
        return mono_box[0]

    mt_digests = [IMAGE_DIGEST_1] if multi_tenant_worker_digests is None else multi_tenant_worker_digests

    def mint_cs(
        audience: str,
        nonces: list[str],
        *,
        image_digest: str = IMAGE_DIGEST_1,
        instance_id: Any = "__AUTO__",
        omit_instance_id: bool = False,
    ) -> str:
        t = int(now_box[0])
        gce_doc: dict[str, Any] = {"project_id": "example-project", "zone": "us-central1-a"}
        if not omit_instance_id:
            gce_doc["instance_id"] = (
                str(next(_INST_SEQ)) if instance_id == "__AUTO__" else instance_id
            )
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
                    "container": {"image_digest": image_digest, "cmd_override": [], "env_override": {}},
                    "confidential_space": {"support_attributes": ["STABLE"], "monitoring_enabled": {"memory": False}},
                    "gce": gce_doc,
                    "nvidia_gpu": {"cc_mode": "ON", "cc_feature": "SPT", "gpus": [{"hwmodel": "GCP_NVIDIA_H100"}]},
                },
            },
            trust["rsa_priv"],
            algorithm="RS256",
            headers={"kid": "cs-k1"},
        )

    pstore = KBPolicyStore(
        roots_doc=trust["roots_doc"],
        initial_signed_policy=trust["signed"],
        initial_rekor_bundle=trust["rekor"],
        clock=wall,
    )
    app = create_kb_app(
        rolling_pool=rolling_pool,
        policy_store=pstore,
        jwks_fetcher=lambda: trust["jwks"],
        attestation_mint_fn=lambda nonces: mint_cs(KB_P.BROKER_AUDIENCE_V2, nonces),
        wall_clock=wall,
        monotonic_clock=mono,
        multi_tenant_worker_digests=mt_digests,
        pool_worker_digests=pool_worker_digests,
        generation_max_tenants_override=generation_max_tenants_override,
        sweep_interval_seconds=sweep_interval_seconds,
        **({} if supersede_window_seconds is None else {"supersede_window_seconds": supersede_window_seconds}),
    )
    worker_aud = KB_P.BATCH_WORKER_AUDIENCE

    tc = TestClient(app)

    def make_tenant() -> dict[str, Any]:
        t_priv, t_pub = generate_ed25519_keypair()
        return {"priv": t_priv, "pub": t_pub, "tenant_id": hashlib.sha256(t_pub).hexdigest()}

    def park(
        job_id: str,
        *,
        tenant: dict[str, Any] | None = None,
        cobatch_mode: str = "shared_tee_v1",
        max_tenants: int = 4,
        ttl_seconds: int = 7200,
        allowed_digests: tuple[str, ...] = (IMAGE_DIGEST_1, IMAGE_DIGEST_2),
        expect_status: int = 200,
        bundle_key: bytes | None = None,
    ) -> dict[str, Any]:
        ten = tenant or make_tenant()
        _, exp_pub = generate_x25519_keypair()
        bkey = bundle_key or os.urandom(32)
        att = tc.get(
            "/v1/broker/attestation",
            params={"client_nonce_b64": base64.b64encode(os.urandom(32)).decode("ascii")},
        )
        assert att.status_code == 200, att.text
        att_doc = att.json()
        idoc = att_doc["identity_doc"]
        ident_sha = KB_P.broker_identity_sha256_hex(idoc)
        gid = f"grant-{job_id}"
        cob = {"mode": cobatch_mode, "max_tenants": 1 if cobatch_mode == "none" else max_tenants}
        grant = KB_P.sign_park_grant(
            KB_P.ParkGrantPayload(
                grant_id=gid,
                tenant_id=ten["tenant_id"],
                job_id=job_id,
                seq=1,
                prev_manifest_hash=None,
                input_manifest_sha256=hashlib.sha256(job_id.encode("utf-8")).hexdigest(),
                bundle_keys={"b0": bkey},
                prior_state_key=None,
                client_export_pubkey=exp_pub,
                broker_boot_id=idoc["boot_id"],
                approved_worker_policy_sha256=trust["policy_sha"],
                allowed_worker_image_digests=allowed_digests,
                allowed_worker_weights_hashes=(WEIGHTS_HASH,),
                ttl_seconds=ttl_seconds,
                max_attempts=1,
                tenant_pub=ten["pub"],
                broker_identity_sha256=ident_sha,
                cobatch_mode=cob["mode"],
                cobatch_max_tenants=cob["max_tenants"],
                challenge_id=att_doc["challenge_id"],
            ),
            ten["priv"],
        )
        aad = KB_P.park_grant_aad(
            grant_id=gid,
            broker_boot_id=idoc["boot_id"],
            broker_identity_sha256=ident_sha,
            challenge_id=att_doc["challenge_id"],
            tenant_id=ten["tenant_id"],
            job_id=job_id,
            approved_worker_policy_sha256=trust["policy_sha"],
            cobatch=cob,
        )
        sealed = KB_P.seal_park_grant(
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
        assert resp.status_code == expect_status, resp.text
        return {"tenant": ten, "grant_id": gid, "job_id": job_id, "bundle_key": bkey}

    def build_release_req(
        batch_id: str,
        res_wrap: dict[str, Any],
        *,
        instance_id: Any = "__AUTO__",
        omit_instance_id: bool = False,
        image_digest: str = IMAGE_DIGEST_1,
        worker_pool_state: dict[str, Any] | None = None,
        sign_wps: bool = True,
        wps_sig_override: str | None = None,
        wrong_wps_signer: bool = False,
    ) -> tuple[dict[str, Any], Any, str]:
        res_body = res_wrap["reservation"]
        wx_priv, wx_pub = generate_x25519_keypair()
        we_priv, we_pub = generate_ed25519_keypair()
        nonces = KB_P.compute_batch_worker_eat_nonces(
            broker_nonce_32b=base64.b64decode(res_body["broker_nonce_b64"]),
            broker_boot_id=res_body["broker_boot_id"],
            worker_x25519_pub_32b=wx_pub,
            worker_ed25519_pub_32b=we_pub,
            batch_id=batch_id,
            attempt_id=res_body["attempt_id"],
            batch_commitment_hex=res_body["batch_commitment"],
            runtime_manifest_hash_hex=RM_HASH,
        )
        tok = mint_cs(
            worker_aud,
            nonces,
            image_digest=image_digest,
            instance_id=instance_id,
            omit_instance_id=omit_instance_id,
        )
        payload: dict[str, Any] = {
            "attempt_id": res_body["attempt_id"],
            "oidc_jwt": tok,
            "worker_x25519_pub_b64": base64.b64encode(wx_pub).decode("ascii"),
            "worker_ed25519_pub_b64": base64.b64encode(we_pub).decode("ascii"),
            "runtime_manifest_hash_hex": RM_HASH,
            "image_digest": image_digest,
            "weights_hash": WEIGHTS_HASH,
        }
        if worker_pool_state is not None:
            payload["worker_pool_state"] = worker_pool_state
            if wps_sig_override is not None:
                payload["worker_pool_state_sig_b64"] = wps_sig_override
            elif sign_wps:
                signer = generate_ed25519_keypair()[0] if wrong_wps_signer else we_priv
                payload["worker_pool_state_sig_b64"] = KB_P.sign_worker_pool_state(
                    worker_pool_state, signer
                )
        return payload, wx_priv, tok

    return {
        "app": app,
        "store": app.state.broker_store,
        "tc": tc,
        "mono": mono_box,
        "now": now_box,
        "park": park,
        "make_tenant": make_tenant,
        "build_release_req": build_release_req,
    }


# ---------------------------------------------------------------------------
# 1. Fail-closed submods.gce.instance_id
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_kwargs",
    [
        {"omit_instance_id": True},
        {"instance_id": None},
        {"instance_id": ""},
        {"instance_id": 123456789},
        {"instance_id": "abc123"},
        {"instance_id": "123-456"},
        {"instance_id": "-12345"},
        {"instance_id": "123 456"},
        {"instance_id": "¹²³"},  # Unicode superscript digits must fail closed
        {"instance_id": "١٢٣"},  # Arabic-Indic digits must fail closed
        {"instance_id": "1" * 65},
    ],
)
def test_missing_or_garbage_instance_id_fails_closed_403(
    tmp_path: Path, bad_kwargs: dict[str, Any]
) -> None:
    trust = _make_trust_material(tmp_path)
    h = _make_broker(trust)
    tc = h["tc"]
    h["park"]("j-id", cobatch_mode="none")
    res = tc.post("/v1/broker/batches/b-id/reserve", json={"job_ids": ["j-id"]}).json()
    payload, _, _ = h["build_release_req"]("b-id", res, **bad_kwargs)
    r = tc.post("/v1/broker/batches/b-id/release", json=payload)
    assert r.status_code == 403, f"expected 403 for {bad_kwargs!r}, got {r.status_code}: {r.text}"
    assert "instance_id" in r.json()["detail"].lower()


# ---------------------------------------------------------------------------
# 2. Random broker_epoch, /v1/broker/identity, /status, & zero slot-done
# ---------------------------------------------------------------------------


def test_broker_epoch_identity_status_and_no_slot_done(tmp_path: Path) -> None:
    trust = _make_trust_material(tmp_path)
    h1 = _make_broker(trust)
    h2 = _make_broker(trust)
    id1 = h1["tc"].get("/v1/broker/identity")
    id2 = h2["tc"].get("/v1/broker/identity")
    assert id1.status_code == 200 and id2.status_code == 200
    d1, d2 = id1.json(), id2.json()
    assert len(d1["broker_epoch"]) == 64 and len(d2["broker_epoch"]) == 64
    assert d1["broker_epoch"] != d2["broker_epoch"]
    assert d1["broker_epoch"] == h1["tc"].get("/healthz").json()["broker_epoch"]

    # ZERO broker slot-done endpoint.
    assert h1["tc"].post("/v1/broker/slot-done", json={}).status_code == 404
    assert h1["tc"].post("/v1/broker/batches/b1/slot-done", json={}).status_code == 404

    # Status lifecycle: unknown -> reserved -> cancelled -> reserved -> released
    tc = h1["tc"]
    st0 = tc.get("/v1/broker/batches/b-st/status").json()
    assert st0 == {
        "batch_id": "b-st",
        "attempt_id": None,
        "vm_mode": None,
        "status": "unknown",
        "release_count": 0,
        "broker_epoch": d1["broker_epoch"],
    }

    h1["park"]("j-st", cobatch_mode="shared_tee_v1")
    r_res = tc.post(
        "/v1/broker/batches/b-st/reserve",
        json={"job_ids": ["j-st"], "vm_mode": "shared_pool"},
    )
    assert r_res.status_code == 200
    res_doc = r_res.json()
    assert res_doc["broker_epoch"] == d1["broker_epoch"]
    assert res_doc["reservation"]["vm_mode"] == "shared_pool"
    assert res_doc["reservation"]["broker_epoch"] == d1["broker_epoch"]
    # Verify broker signature over reservation including vm_mode & broker_epoch.
    KB_P.verify_broker_message(
        KB_P.SIG_DOMAIN_BATCH_RESERVE,
        res_doc["reservation"],
        res_doc["signature_b64"],
        h1["store"].ed25519_pub_32b,
    )

    st1 = tc.get("/v1/broker/batches/b-st/status").json()
    assert st1["status"] == "reserved"
    assert st1["vm_mode"] == "shared_pool"
    assert st1["attempt_id"] == res_doc["reservation"]["attempt_id"]
    assert st1["release_count"] == 0
    assert st1["broker_epoch"] == d1["broker_epoch"]

    assert tc.post("/v1/broker/batches/b-st/cancel").status_code == 200
    st2 = tc.get("/v1/broker/batches/b-st/status").json()
    assert st2["status"] == "cancelled"
    assert st2["vm_mode"] == "shared_pool"
    assert st2["release_count"] == 0
    # Legacy /v1/broker/batches/{batch_id} still returns uppercase UNKNOWN after cancel!
    assert tc.get("/v1/broker/batches/b-st").json()["status"] == "UNKNOWN"


# ---------------------------------------------------------------------------
# 3. Broker restart mid-pool -> stale_epoch drain & second dedicated rejected
# ---------------------------------------------------------------------------


def test_broker_restart_stale_epoch_and_disposable_replay_blocked(tmp_path: Path) -> None:
    trust = _make_trust_material(tmp_path)
    b1 = _make_broker(trust)
    epoch1 = b1["store"].broker_epoch
    inst_id = "9000000000001"
    bn = _boot_nonce("pool-restart")

    # Release #0 succeeds on Broker 1
    b1["park"]("j-p0", cobatch_mode="shared_tee_v1")
    res0 = b1["tc"].post(
        "/v1/broker/batches/b-p0/reserve",
        json={"job_ids": ["j-p0"], "vm_mode": "shared_pool"},
    ).json()
    wps0 = {
        "boot_nonce": bn,
        "worker_mode": "shared_pool",
        "release_seq": 0,
        "generation": 0,
        "gen_tenant_ids": [],
        "active_job_ids": [],
        "pinned_broker_epoch": epoch1,
    }
    req0, _, _ = b1["build_release_req"]("b-p0", res0, instance_id=inst_id, worker_pool_state=wps0)
    assert b1["tc"].post("/v1/broker/batches/b-p0/release", json=req0).status_code == 200

    # Broker restarts -> Broker 2 with fresh random broker_epoch and empty RAM.
    b2 = _make_broker(trust)
    epoch2 = b2["store"].broker_epoch
    assert epoch2 != epoch1

    b2["park"]("j-p1", cobatch_mode="shared_tee_v1")
    res1 = b2["tc"].post(
        "/v1/broker/batches/b-p1/reserve",
        json={"job_ids": ["j-p1"], "vm_mode": "shared_pool"},
    ).json()

    # Case A: worker claims release_seq=1 with old broker_epoch -> 409 stale_epoch
    wps1_old_epoch = {
        "boot_nonce": bn,
        "worker_mode": "shared_pool",
        "release_seq": 1,
        "generation": 0,
        "gen_tenant_ids": [],
        "active_job_ids": [],
        "pinned_broker_epoch": epoch1,
    }
    req1_a, _, _ = b2["build_release_req"](
        "b-p1", res1, instance_id=inst_id, worker_pool_state=wps1_old_epoch
    )
    r_a = b2["tc"].post("/v1/broker/batches/b-p1/release", json=req1_a)
    assert r_a.status_code == 409 and r_a.json()["detail"] == "stale_epoch"

    # Case B: even with NEW epoch2, release_seq=1 on unknown instance_id -> 409 stale_epoch
    wps1_new_epoch = dict(wps1_old_epoch, pinned_broker_epoch=epoch2)
    req1_b, _, _ = b2["build_release_req"](
        "b-p1", res1, instance_id=inst_id, worker_pool_state=wps1_new_epoch
    )
    r_b = b2["tc"].post("/v1/broker/batches/b-p1/release", json=req1_b)
    assert r_b.status_code == 409 and r_b.json()["detail"] == "stale_epoch"

    # Case C: release_seq=0 with stale pinned_broker_epoch (epoch1) -> 409 stale_epoch
    wps0_stale = dict(wps0, pinned_broker_epoch=epoch1)
    req0_stale, _, _ = b2["build_release_req"](
        "b-p1", res1, instance_id="9000000000099", worker_pool_state=wps0_stale
    )
    r_c = b2["tc"].post("/v1/broker/batches/b-p1/release", json=req0_stale)
    assert r_c.status_code == 409 and r_c.json()["detail"] == "stale_epoch"

    # Case D (restart attack): operator restarts broker and tries to feed a dedicated/disposable
    # job onto the live pool VM (worker_mode="shared_pool" or release_seq=1) -> REJECTED!
    b2["park"]("j-ded", cobatch_mode="none")
    res_ded = b2["tc"].post(
        "/v1/broker/batches/b-ded/reserve",
        json={"job_ids": ["j-ded"], "vm_mode": "disposable"},
    ).json()
    req_ded_pool_mode, _, _ = b2["build_release_req"](
        "b-ded", res_ded, instance_id=inst_id, worker_pool_state=wps1_new_epoch
    )
    r_d1 = b2["tc"].post("/v1/broker/batches/b-ded/release", json=req_ded_pool_mode)
    assert r_d1.status_code == 409 and r_d1.json()["detail"] == "vm_mode_mismatch"

    wps_disp_seq1 = dict(wps1_new_epoch, worker_mode="disposable")
    req_ded_seq1, _, _ = b2["build_release_req"](
        "b-ded", res_ded, instance_id=inst_id, worker_pool_state=wps_disp_seq1
    )
    r_d2 = b2["tc"].post("/v1/broker/batches/b-ded/release", json=req_ded_seq1)
    assert r_d2.status_code == 409 and r_d2.json()["detail"] == "disposable_requires_release_seq_zero"

    # Case E: disposable VM permanently locked after 1 release (even without worker_pool_state)
    disp_id = "8000000000001"
    req_ded_ok, _, _ = b2["build_release_req"]("b-ded", res_ded, instance_id=disp_id)
    assert b2["tc"].post("/v1/broker/batches/b-ded/release", json=req_ded_ok).status_code == 200

    b2["park"]("j-ded-2", cobatch_mode="none")
    res_ded2 = b2["tc"].post(
        "/v1/broker/batches/b-ded-2/reserve",
        json={"job_ids": ["j-ded-2"], "vm_mode": "disposable"},
    ).json()
    req_ded2, _, _ = b2["build_release_req"]("b-ded-2", res_ded2, instance_id=disp_id)
    r_d3 = b2["tc"].post("/v1/broker/batches/b-ded-2/release", json=req_ded2)
    assert r_d3.status_code == 409 and r_d3.json()["detail"] == "instance_already_used"

    # And a disposable-spent instance_id cannot be reused for shared_pool either
    wps_on_disp = {
        "boot_nonce": _boot_nonce("disp-hijack"),
        "worker_mode": "shared_pool",
        "release_seq": 0,
        "generation": 0,
        "gen_tenant_ids": [],
        "active_job_ids": [],
        "pinned_broker_epoch": epoch2,
    }
    req_hijack, _, _ = b2["build_release_req"](
        "b-p1", res1, instance_id=disp_id, worker_pool_state=wps_on_disp
    )
    r_d4 = b2["tc"].post("/v1/broker/batches/b-p1/release", json=req_hijack)
    assert r_d4.status_code == 409 and r_d4.json()["detail"] == "instance_already_used_disposable"


# ---------------------------------------------------------------------------
# 4. Concurrent releases racing disposable-fresh & generation tenant cap
# ---------------------------------------------------------------------------


def test_concurrent_race_disposable_fresh_and_generation_cap(tmp_path: Path) -> None:
    trust = _make_trust_material(tmp_path)
    h = _make_broker(trust)
    store = h["store"]

    # Race 1: two disposable batches racing the EXACT same unseen instance_id
    h["park"]("j-race-d1", cobatch_mode="none")
    h["park"]("j-race-d2", cobatch_mode="none")
    res_d1 = store.reserve_batch(batch_id="b-race-d1", job_ids=["j-race-d1"], vm_mode="disposable")
    res_d2 = store.reserve_batch(batch_id="b-race-d2", job_ids=["j-race-d2"], vm_mode="disposable")
    same_disp_id = "7770000000001"
    p1, _, _ = h["build_release_req"]("b-race-d1", res_d1, instance_id=same_disp_id)
    p2, _, _ = h["build_release_req"]("b-race-d2", res_d2, instance_id=same_disp_id)

    barrier = threading.Barrier(2)
    outcomes: list[tuple[str, str]] = []
    out_lock = threading.Lock()

    def _run_release(bid: str, pay: dict[str, Any]) -> None:
        barrier.wait(timeout=5.0)
        try:
            store.release_batch(batch_id=bid, **pay)
            with out_lock:
                outcomes.append((bid, "ok"))
        except Exception as exc:
            with out_lock:
                outcomes.append((bid, f"err:{type(exc).__name__}:{exc}"))

    t1 = threading.Thread(target=_run_release, args=("b-race-d1", p1))
    t2 = threading.Thread(target=_run_release, args=("b-race-d2", p2))
    t1.start()
    t2.start()
    t1.join(timeout=5.0)
    t2.join(timeout=5.0)

    oks = [o for o in outcomes if o[1] == "ok"]
    errs = [o for o in outcomes if o[1].startswith("err:")]
    assert len(oks) == 1 and len(errs) == 1, f"expected 1 win / 1 conflict, got {outcomes}"
    assert "instance_already_used" in errs[0][1]

    # Race 2: two distinct tenants racing for the 4th/5th slot on a shared_pool VM
    pool_id = "7770000000002"
    bn = _boot_nonce("race-pool")
    epoch = store.broker_epoch
    seen_tenants: list[str] = []
    for i in range(3):
        pk = h["park"](f"j-rp-{i}", cobatch_mode="shared_tee_v1", max_tenants=4)
        res = store.reserve_batch(batch_id=f"b-rp-{i}", job_ids=[f"j-rp-{i}"], vm_mode="shared_pool")
        wps = {
            "boot_nonce": bn,
            "worker_mode": "shared_pool",
            "release_seq": i,
            "generation": 0,
            "gen_tenant_ids": list(seen_tenants),
            "active_job_ids": [],
            "pinned_broker_epoch": epoch,
        }
        pay, _, _ = h["build_release_req"](
            f"b-rp-{i}", res, instance_id=pool_id, worker_pool_state=wps
        )
        store.release_batch(batch_id=f"b-rp-{i}", **pay)
        seen_tenants.append(pk["tenant"]["tenant_id"])

    # Now launch 2 concurrent waves (Tenant 4 & Tenant 5) both claiming release_seq=3
    h["park"]("j-rp-3a", cobatch_mode="shared_tee_v1", max_tenants=4)
    h["park"]("j-rp-3b", cobatch_mode="shared_tee_v1", max_tenants=4)
    res_3a = store.reserve_batch(batch_id="b-rp-3a", job_ids=["j-rp-3a"], vm_mode="shared_pool")
    res_3b = store.reserve_batch(batch_id="b-rp-3b", job_ids=["j-rp-3b"], vm_mode="shared_pool")
    wps_3 = {
        "boot_nonce": bn,
        "worker_mode": "shared_pool",
        "release_seq": 3,
        "generation": 0,
        "gen_tenant_ids": list(seen_tenants),
        "active_job_ids": [],
        "pinned_broker_epoch": epoch,
    }
    p3a, _, _ = h["build_release_req"]("b-rp-3a", res_3a, instance_id=pool_id, worker_pool_state=wps_3)
    p3b, _, _ = h["build_release_req"]("b-rp-3b", res_3b, instance_id=pool_id, worker_pool_state=wps_3)

    barrier2 = threading.Barrier(2)
    outcomes2: list[tuple[str, str]] = []

    def _run_pool_race(bid: str, pay: dict[str, Any]) -> None:
        barrier2.wait(timeout=5.0)
        try:
            store.release_batch(batch_id=bid, **pay)
            with out_lock:
                outcomes2.append((bid, "ok"))
        except Exception as exc:
            with out_lock:
                outcomes2.append((bid, f"err:{type(exc).__name__}:{exc}"))

    t3 = threading.Thread(target=_run_pool_race, args=("b-rp-3a", p3a))
    t4 = threading.Thread(target=_run_pool_race, args=("b-rp-3b", p3b))
    t3.start()
    t4.start()
    t3.join(timeout=5.0)
    t4.join(timeout=5.0)

    oks2 = [o for o in outcomes2 if o[1] == "ok"]
    errs2 = [o for o in outcomes2 if o[1].startswith("err:")]
    assert len(oks2) == 1 and len(errs2) == 1, f"expected 1 win / 1 conflict, got {outcomes2}"
    # Exactly 4 distinct tenants recorded in generation 0 — never 5!
    assert len(store._instances[pool_id].gen_tenants) == 4


# ---------------------------------------------------------------------------
# 5. Same instance_id with new boot_nonce -> permanently killed
# ---------------------------------------------------------------------------


def test_boot_nonce_mismatch_permanently_kills_instance(tmp_path: Path) -> None:
    trust = _make_trust_material(tmp_path)
    h = _make_broker(trust)
    tc = h["tc"]
    epoch = h["store"].broker_epoch
    inst_id = "6660000000001"
    bn1 = _boot_nonce("first-boot")
    bn2 = _boot_nonce("rebooted-same-instance-id")

    h["park"]("j-bn-0", cobatch_mode="shared_tee_v1")
    h["park"]("j-bn-1", cobatch_mode="shared_tee_v1")
    res0 = tc.post("/v1/broker/batches/b-bn-0/reserve", json={"job_ids": ["j-bn-0"], "vm_mode": "shared_pool"}).json()
    res1 = tc.post("/v1/broker/batches/b-bn-1/reserve", json={"job_ids": ["j-bn-1"], "vm_mode": "shared_pool"}).json()

    wps0 = {
        "boot_nonce": bn1,
        "worker_mode": "shared_pool",
        "release_seq": 0,
        "generation": 0,
        "gen_tenant_ids": [],
        "active_job_ids": [],
        "pinned_broker_epoch": epoch,
    }
    p0, _, _ = h["build_release_req"]("b-bn-0", res0, instance_id=inst_id, worker_pool_state=wps0)
    assert tc.post("/v1/broker/batches/b-bn-0/release", json=p0).status_code == 200

    # Simulated reboot on same GCE instance_id with new boot_nonce -> 409 & permanent kill
    wps_reboot = {
        "boot_nonce": bn2,
        "worker_mode": "shared_pool",
        "release_seq": 0,
        "generation": 0,
        "gen_tenant_ids": [],
        "active_job_ids": [],
        "pinned_broker_epoch": "",
    }
    p_reb, _, _ = h["build_release_req"]("b-bn-1", res1, instance_id=inst_id, worker_pool_state=wps_reboot)
    r_reb = tc.post("/v1/broker/batches/b-bn-1/release", json=p_reb)
    assert r_reb.status_code == 409 and r_reb.json()["detail"] == "instance_boot_nonce_mismatch"

    # Even replaying original bn1 + release_seq=1 on the killed instance_id stays permanently rejected!
    wps_orig_after_kill = {
        "boot_nonce": bn1,
        "worker_mode": "shared_pool",
        "release_seq": 1,
        "generation": 0,
        "gen_tenant_ids": [],
        "active_job_ids": [],
        "pinned_broker_epoch": epoch,
    }
    p_after, _, _ = h["build_release_req"](
        "b-bn-1", res1, instance_id=inst_id, worker_pool_state=wps_orig_after_kill
    )
    r_after = tc.post("/v1/broker/batches/b-bn-1/release", json=p_after)
    assert r_after.status_code == 409 and r_after.json()["detail"] == "instance_boot_nonce_mismatch"

    # Short boot_nonce (< 32 chars) rejected with 400
    wps_short = dict(wps0, boot_nonce="too-short")
    p_short, _, _ = h["build_release_req"](
        "b-bn-1", res1, instance_id="6660000000099", worker_pool_state=wps_short, sign_wps=False, wps_sig_override="A" * 86 + "=="
    )
    assert tc.post("/v1/broker/batches/b-bn-1/release", json=p_short).status_code == 400


# ---------------------------------------------------------------------------
# 6. Mode mismatch, consent & pool_worker_digests subset gate
# ---------------------------------------------------------------------------


def test_mode_mismatch_consent_and_pool_worker_digests_subset(tmp_path: Path) -> None:
    trust = _make_trust_material(tmp_path, image_digests=[IMAGE_DIGEST_1, IMAGE_DIGEST_2])

    # Startup rejects pool_worker_digests NOT a subset of multi_tenant_worker_digests
    with pytest.raises(ValueError, match="pool_worker_digests"):
        _make_broker(
            trust,
            multi_tenant_worker_digests=[IMAGE_DIGEST_1],
            pool_worker_digests=[IMAGE_DIGEST_2],
        )

    # IMAGE_DIGEST_2 allowed for multi-tenant disposable, ONLY IMAGE_DIGEST_1 allowed for shared_pool
    h = _make_broker(
        trust,
        multi_tenant_worker_digests=[IMAGE_DIGEST_1, IMAGE_DIGEST_2],
        pool_worker_digests=[IMAGE_DIGEST_1],
    )
    tc = h["tc"]
    epoch = h["store"].broker_epoch

    h["park"]("j-none", cobatch_mode="none")
    h["park"]("j-sh1", cobatch_mode="shared_tee_v1")
    h["park"]("j-sh2", cobatch_mode="shared_tee_v1")

    # Reserving shared_pool with a cobatch=none grant fails 409 without mutating grants
    r_bad_res = tc.post(
        "/v1/broker/batches/b-bad/reserve",
        json={"job_ids": ["j-none"], "vm_mode": "shared_pool"},
    )
    assert r_bad_res.status_code == 409
    assert len(tc.get("/v1/broker/parked").json()["parked"]) == 3

    # Reserve j-sh1 as shared_pool
    res_pool = tc.post(
        "/v1/broker/batches/b-pool/reserve",
        json={"job_ids": ["j-sh1"], "vm_mode": "shared_pool"},
    ).json()

    # Missing worker_pool_state on shared_pool -> 409
    p_no_wps, _, _ = h["build_release_req"]("b-pool", res_pool)
    assert tc.post("/v1/broker/batches/b-pool/release", json=p_no_wps).status_code == 409

    # worker_mode="disposable" on shared_pool reservation -> 409 vm_mode_mismatch
    wps_wrong_mode = {
        "boot_nonce": _boot_nonce("mode-mismatch"),
        "worker_mode": "disposable",
        "release_seq": 0,
        "generation": 0,
        "gen_tenant_ids": [],
        "active_job_ids": [],
        "pinned_broker_epoch": epoch,
    }
    p_wrong_mode, _, _ = h["build_release_req"](
        "b-pool", res_pool, worker_pool_state=wps_wrong_mode
    )
    r_wm = tc.post("/v1/broker/batches/b-pool/release", json=p_wrong_mode)
    assert r_wm.status_code == 409 and r_wm.json()["detail"] == "vm_mode_mismatch"

    # IMAGE_DIGEST_2 is in multi_tenant_worker_digests but NOT pool_worker_digests -> 403!
    wps_ok = dict(wps_wrong_mode, worker_mode="shared_pool")
    p_non_pool_img, _, _ = h["build_release_req"](
        "b-pool", res_pool, image_digest=IMAGE_DIGEST_2, worker_pool_state=wps_ok
    )
    r_img = tc.post("/v1/broker/batches/b-pool/release", json=p_non_pool_img)
    assert r_img.status_code == 403 and "shared_pool" in r_img.json()["detail"]

    # Meanwhile IMAGE_DIGEST_2 succeeds on a multi-tenant DISPOSABLE batch!
    h["park"]("j-sh3", cobatch_mode="shared_tee_v1")
    res_mt_disp = tc.post(
        "/v1/broker/batches/b-mt-disp/reserve",
        json={"job_ids": ["j-sh2", "j-sh3"], "vm_mode": "disposable"},
    ).json()
    p_mt_disp, _, _ = h["build_release_req"](
        "b-mt-disp", res_mt_disp, image_digest=IMAGE_DIGEST_2
    )
    r_mt = tc.post("/v1/broker/batches/b-mt-disp/release", json=p_mt_disp)
    assert r_mt.status_code == 200
    assert r_mt.json()["batch_header"]["isolation_profile"] == "shared_tee_3phase_subproc_v1"
    assert "pool_addenda" not in r_mt.json()


def test_grant_refuses_the_worker_only_after_the_worker_itself_passed(tmp_path: Path) -> None:
    """The scheduler reads this 403 as "the worker is fine, this one grant does not allow it", so a worker the broker does not
    accept must never get it, whatever the grant says."""
    h = _make_broker(
        _make_trust_material(tmp_path, image_digests=[IMAGE_DIGEST_1, IMAGE_DIGEST_2]),
        multi_tenant_worker_digests=[IMAGE_DIGEST_1, IMAGE_DIGEST_2],
        pool_worker_digests=[IMAGE_DIGEST_1],
    )
    tc = h["tc"]
    wps = {
        "boot_nonce": _boot_nonce("grant-refusal"), "worker_mode": "shared_pool", "release_seq": 0, "generation": 0,
        "gen_tenant_ids": [], "active_job_ids": [], "pinned_broker_epoch": h["store"].broker_epoch,
    }
    for grant_allows, worker, detail in (
        (IMAGE_DIGEST_2, IMAGE_DIGEST_1, "worker image_digest rejected by Mac grant policy"),
        (IMAGE_DIGEST_1, IMAGE_DIGEST_2, "worker image_digest not approved for shared_pool batches"),
    ):
        jid, bid = f"j-{worker[-4:]}", f"b-{worker[-4:]}"
        h["park"](jid, allowed_digests=(grant_allows,))
        res = tc.post(f"/v1/broker/batches/{bid}/reserve", json={"job_ids": [jid], "vm_mode": "shared_pool"})
        assert res.status_code == 200
        req, _, _ = h["build_release_req"](bid, res.json(), image_digest=worker, worker_pool_state=wps)
        refused = tc.post(f"/v1/broker/batches/{bid}/release", json=req)
        assert (refused.status_code, refused.json()["detail"]) == (403, detail)


# ---------------------------------------------------------------------------
# 7. Re-release idempotency & bounded supersession <= 3
# ---------------------------------------------------------------------------


def test_re_release_idempotency_and_bounded_supersession(tmp_path: Path) -> None:
    trust = _make_trust_material(tmp_path)
    h = _make_broker(trust, supersede_window_seconds=120.0)
    tc = h["tc"]
    epoch = h["store"].broker_epoch
    inst_id = "5550000000001"
    bn = _boot_nonce("supersede")

    pk = h["park"]("j-sup-0", cobatch_mode="shared_tee_v1", bundle_key=b"\x77" * 32)
    res0 = tc.post(
        "/v1/broker/batches/b-sup-0/reserve",
        json={"job_ids": ["j-sup-0"], "vm_mode": "shared_pool"},
    ).json()
    wps0 = {
        "boot_nonce": bn,
        "worker_mode": "shared_pool",
        "release_seq": 0,
        "generation": 0,
        "gen_tenant_ids": [],
        "active_job_ids": [],
        "pinned_broker_epoch": epoch,
    }

    # Release #1
    req1, wx1, tok1 = h["build_release_req"](
        "b-sup-0", res0, instance_id=inst_id, worker_pool_state=wps0
    )
    r1 = tc.post("/v1/broker/batches/b-sup-0/release", json=req1)
    assert r1.status_code == 200, r1.text
    assert tc.get("/v1/broker/batches/b-sup-0/status").json()["release_count"] == 1

    # Exact-same retry returns identical cached response without incrementing release_count
    r1_dup = tc.post("/v1/broker/batches/b-sup-0/release", json=req1)
    assert r1_dup.status_code == 200 and r1_dup.json() == r1.json()
    assert tc.get("/v1/broker/batches/b-sup-0/status").json()["release_count"] == 1

    # Different instance_id trying to hijack superseding release -> 409!
    req_hijack, _, _ = h["build_release_req"](
        "b-sup-0", res0, instance_id="5550000000099", worker_pool_state=wps0
    )
    r_hj = tc.post("/v1/broker/batches/b-sup-0/release", json=req_hijack)
    assert r_hj.status_code == 409
    assert tc.get("/v1/broker/batches/b-sup-0/status").json()["release_count"] == 1

    # Superseding retry #2 with FRESH ephemeral keys & fresh JWT -> succeeds & decrypts with wx2!
    req2, wx2, tok2 = h["build_release_req"](
        "b-sup-0", res0, instance_id=inst_id, worker_pool_state=wps0
    )
    r2 = tc.post("/v1/broker/batches/b-sup-0/release", json=req2)
    assert r2.status_code == 200, r2.text
    assert tc.get("/v1/broker/batches/b-sup-0/status").json()["release_count"] == 2
    env2 = r2.json()["job_envelopes"][0]
    # Opened with tee_platform's code, as the worker does (gen_perimeter/batch_supervisor.py).
    opened2 = TP_P.open_broker_job_release(
        sealed=base64.b64decode(env2["sealed_key_release_b64"]),
        worker_x25519_priv=wx2,
        worker_oidc_jwt_utf8=tok2.encode("utf-8"),
        broker_ed25519_pub_32b=h["store"].ed25519_pub_32b,
        aad=env2["aad_json"].encode("utf-8"),
        expected_seq=1,
        expected_prev_manifest_hash=None,
        domain_spec=TP_P.THREADLINE_COMPAT_DOMAIN,
    )
    assert opened2.bundle_keys["b0"] == b"\x77" * 32

    # Superseding retry #3 (final allowed) -> succeeds, release_count == 3, keys wiped
    req3, _, _ = h["build_release_req"](
        "b-sup-0", res0, instance_id=inst_id, worker_pool_state=wps0
    )
    r3 = tc.post("/v1/broker/batches/b-sup-0/release", json=req3)
    assert r3.status_code == 200, r3.text
    assert tc.get("/v1/broker/batches/b-sup-0/status").json()["release_count"] == 3
    assert ("b-sup-0", res0["reservation"]["attempt_id"]) not in h["store"]._superseding_windows

    # Superseding retry #4 -> REJECTED 409!
    req4, _, _ = h["build_release_req"](
        "b-sup-0", res0, instance_id=inst_id, worker_pool_state=wps0
    )
    assert tc.post("/v1/broker/batches/b-sup-0/release", json=req4).status_code == 409

    # Advancing to next batch (release_seq=1) also wipes any active superseding window immediately
    h["park"]("j-sup-1", cobatch_mode="shared_tee_v1")
    h["park"]("j-sup-2", cobatch_mode="shared_tee_v1")
    res1 = tc.post("/v1/broker/batches/b-sup-1/reserve", json={"job_ids": ["j-sup-1"], "vm_mode": "shared_pool"}).json()
    res2 = tc.post("/v1/broker/batches/b-sup-2/reserve", json={"job_ids": ["j-sup-2"], "vm_mode": "shared_pool"}).json()
    wps1 = dict(wps0, release_seq=1, gen_tenant_ids=[pk["tenant"]["tenant_id"]])
    p_s1, _, _ = h["build_release_req"]("b-sup-1", res1, instance_id=inst_id, worker_pool_state=wps1)
    assert tc.post("/v1/broker/batches/b-sup-1/release", json=p_s1).status_code == 200
    assert ("b-sup-1", res1["reservation"]["attempt_id"]) in h["store"]._superseding_windows

    wps2 = dict(wps1, release_seq=2)
    p_s2, _, _ = h["build_release_req"]("b-sup-2", res2, instance_id=inst_id, worker_pool_state=wps2)
    assert tc.post("/v1/broker/batches/b-sup-2/release", json=p_s2).status_code == 200
    assert ("b-sup-1", res1["reservation"]["attempt_id"]) not in h["store"]._superseding_windows

    # Late superseding retry of b-sup-1 after advancing to b-sup-2 -> REJECTED 409!
    p_s1_late, _, _ = h["build_release_req"]("b-sup-1", res1, instance_id=inst_id, worker_pool_state=wps1)
    assert tc.post("/v1/broker/batches/b-sup-1/release", json=p_s1_late).status_code == 409


def _worker_retry_seconds() -> float:
    """The longest time from a release whose reply was lost to the broker seeing the worker's next attempt, from the worker's own constants."""
    return (
        worker.DEFAULT_POOL_STOP_WATCHDOG_SECONDS                       # what is left of the key window of the lost reply
        + max(worker.DEFAULT_POOL_MIN_SWAP_INTERVAL_SECONDS, worker.DEFAULT_POOL_RETRY_BACKOFF_SECONDS[0])     # the join gap
        + worker.POOL_PREARM_READY_TIMEOUT_SECONDS
        + worker.DEFAULT_POOL_QUIESCE_TIMEOUT_SECONDS
        + worker.DEFAULT_POOL_ENGINE_IDLE_TIMEOUT_SECONDS + worker.DEFAULT_POOL_ENGINE_IDLE_METRICS_TIMEOUT_SECONDS
        + worker.DEFAULT_POOL_HEALTH_PROBE_TIMEOUT_SECONDS              # a probe that holds the lock when the next key window opens
        + worker.DEFAULT_POOL_STOP_WATCHDOG_SECONDS                     # the next key window
    )


def _default(fn: Any, name: str) -> float:
    return float(inspect.signature(fn).parameters[name].default)


def test_the_default_supersede_window_is_one_full_worker_retry_and_no_more() -> None:
    """The broker keeps a released key only so that a worker whose reply was lost can ask again. Shorter than one retry and it never can
    (the worker's join gap alone is longer than the old default); longer only keeps the key for nothing."""
    needed = _worker_retry_seconds()
    window = _default(create_kb_app, "supersede_window_seconds")
    assert window == _default(BrokerKeyStore.__init__, "supersede_window_seconds")
    assert needed <= window <= needed + 30.0
    assert window < _default(BrokerKeyStore.__init__, "reservation_lease_seconds")


def test_a_lost_release_reply_can_be_retried_once_at_the_workers_pace_and_the_key_is_then_wiped(tmp_path: Path) -> None:
    h = _make_broker(_make_trust_material(tmp_path))          # the shipped window
    tc, store = h["tc"], h["store"]

    def _pass(seconds: float) -> None:
        h["now"][0] += seconds
        h["mono"][0] += seconds

    def _release(name: str, inst_id: str, *, parked_for: float = 0.0) -> Any:
        """Park, reserve and release ``name``, and return a function that asks for the same release again with fresh keys."""
        h["park"](f"j-{name}", ttl_seconds=7200)
        _pass(parked_for)
        res = tc.post(f"/v1/broker/batches/b-{name}/reserve", json={"job_ids": [f"j-{name}"], "vm_mode": "shared_pool"}).json()
        wps = {
            "boot_nonce": _boot_nonce(name), "worker_mode": "shared_pool", "release_seq": 0, "generation": 0, "gen_tenant_ids": [],
            "active_job_ids": [], "pinned_broker_epoch": store.broker_epoch,
        }

        def _ask() -> int:
            req, _, _ = h["build_release_req"](f"b-{name}", res, instance_id=inst_id, worker_pool_state=wps)
            return tc.post(f"/v1/broker/batches/b-{name}/release", json=req).status_code

        assert _ask() == 200
        return _ask

    again = _release("lost", "5550000000201")
    _pass(_worker_retry_seconds())
    assert again() == 200

    too_late = _release("late", "5550000000202")
    _pass(_default(create_kb_app, "supersede_window_seconds") + 1.0)
    assert too_late() == 409
    assert not store._superseding_windows

    # A grant that ends sooner ends the window: the key never outlives what the person allowed.
    ended = _release("short", "5550000000203", parked_for=7200.0 - 60.0)
    _pass(61.0)
    assert ended() == 409
    assert not store._superseding_windows


# ---------------------------------------------------------------------------
# 8. 5th distinct tenant -> 409, rollover, under-report cross-check, Receipt v2 + Addendum
# ---------------------------------------------------------------------------


def test_generation_distinct_tenant_cap_rollover_and_addendum(tmp_path: Path) -> None:
    trust = _make_trust_material(tmp_path)
    h = _make_broker(trust)
    tc = h["tc"]
    store = h["store"]
    epoch = store.broker_epoch
    inst_id = "4440000000001"
    bn = _boot_nonce("gen-cap")

    # Load golden vector 29-field key set to guarantee 100% Receipt v2 byte-shape freeze.
    vec_path = Path(__file__).resolve().parent / "fixtures" / "teebroker_vectors_v1.json"
    expected_receipt_keys = set(
        json.loads(vec_path.read_text(encoding="utf-8"))["release_receipt_v2"]["receipts"][0]["receipt"]
    )
    assert len(expected_receipt_keys) == 29

    tenants = [h["make_tenant"]() for _ in range(5)]
    gen_tenants_seen: list[str] = []

    # Waves 0..3: 4 distinct tenants join generation 0 one-by-one (n_jobs=1, n_tenants=1 each!)
    for i in range(4):
        jid = f"j-g0-{i}"
        bid = f"b-g0-{i}"
        h["park"](jid, tenant=tenants[i], cobatch_mode="shared_tee_v1", max_tenants=4)
        res = tc.post(f"/v1/broker/batches/{bid}/reserve", json={"job_ids": [jid], "vm_mode": "shared_pool"}).json()
        wps = {
            "boot_nonce": bn,
            "worker_mode": "shared_pool",
            "release_seq": i,
            "generation": 0,
            "gen_tenant_ids": list(gen_tenants_seen),
            "active_job_ids": [f"j-g0-{i - 1}"] if i > 0 else [],
            "pinned_broker_epoch": epoch,
        }
        req, _, _ = h["build_release_req"](bid, res, instance_id=inst_id, worker_pool_state=wps)
        r = tc.post(f"/v1/broker/batches/{bid}/release", json=req)
        assert r.status_code == 200, r.text
        body = r.json()

        # Receipt v2: frozen 29 fields AND ALWAYS shared_tee_3phase_subproc_v1 even for 1 job/1 tenant!
        rec_wrap = body["release_receipts"][jid]
        receipt = rec_wrap["receipt"]
        assert set(receipt.keys()) == expected_receipt_keys
        assert receipt["n_jobs"] == 1 and receipt["n_tenants"] == 1
        assert receipt["isolation_profile"] == "shared_tee_3phase_subproc_v1"
        assert body["batch_header"]["isolation_profile"] == "shared_tee_3phase_subproc_v1"
        KB_P.verify_release_receipt_v2(receipt, rec_wrap["signature_b64"], store.ed25519_pub_32b)
        TP_P.verify_release_receipt_v2(receipt, rec_wrap["signature_b64"], store.ed25519_pub_32b)

        # Sibling pool_addenda, verified by both key_broker.protocol and tee_platform (which clients use).
        add_wrap = body["pool_addenda"][jid]
        add_kb = KB_P.verify_pool_addendum_v1(
            add_wrap["addendum"],
            add_wrap["sig_b64"],
            store.ed25519_pub_32b,
            expected_receipt=receipt,
        )
        assert add_kb == TP_P.verify_pool_addendum_v1(
            add_wrap["addendum"], add_wrap["sig_b64"], store.ed25519_pub_32b, expected_receipt=receipt,
        )
        assert add_kb["vm_mode"] == "shared_pool"
        assert add_kb["instance_id_sha256"] == hashlib.sha256(inst_id.encode("utf-8")).hexdigest()
        assert add_kb["generation"] == 0
        assert add_kb["release_seq"] == i
        assert add_kb["gen_tenant_count"] == i + 1
        assert add_kb["generation_cap"] == 4
        assert add_kb["concurrent_tenants"] == (2 if i > 0 else 1)
        assert add_kb["broker_epoch"] == epoch

        # Tampering addendum fails verification
        for proto, error in ((KB_P, KB_P.KeyBrokerProtocolError), (TP_P, TP_P.CryptoProtocolError)):
            with pytest.raises(error):
                proto.verify_pool_addendum_v1(
                    {**add_wrap["addendum"], "generation": 99}, add_wrap["sig_b64"], store.ed25519_pub_32b,
                )
            with pytest.raises(error):
                proto.verify_pool_addendum_v1(
                    add_wrap["addendum"], add_wrap["sig_b64"], store.ed25519_pub_32b, expected_receipt_sha256="00" * 32,
                )
        gen_tenants_seen.append(tenants[i]["tenant_id"])

    # Repeat job from existing generation member tenant[0] still allowed (gen_tenant_count stays 4)!
    h["park"]("j-g0-t0-again", tenant=tenants[0], cobatch_mode="shared_tee_v1", max_tenants=4)
    res_rep = tc.post(
        "/v1/broker/batches/b-g0-rep/reserve",
        json={"job_ids": ["j-g0-t0-again"], "vm_mode": "shared_pool"},
    ).json()
    wps_rep = {
        "boot_nonce": bn,
        "worker_mode": "shared_pool",
        "release_seq": 4,
        "generation": 0,
        "gen_tenant_ids": list(gen_tenants_seen),
        "active_job_ids": [],
        "pinned_broker_epoch": epoch,
    }
    req_rep, _, _ = h["build_release_req"]("b-g0-rep", res_rep, instance_id=inst_id, worker_pool_state=wps_rep)
    r_rep = tc.post("/v1/broker/batches/b-g0-rep/release", json=req_rep)
    assert r_rep.status_code == 200
    assert r_rep.json()["pool_addenda"]["j-g0-t0-again"]["addendum"]["gen_tenant_count"] == 4

    # 5th distinct tenant in generation 0 -> 409 generation_tenant_cap_exceeded!
    h["park"]("j-g0-t5", tenant=tenants[4], cobatch_mode="shared_tee_v1", max_tenants=4)
    res_t5 = tc.post(
        "/v1/broker/batches/b-g0-t5/reserve",
        json={"job_ids": ["j-g0-t5"], "vm_mode": "shared_pool"},
    ).json()
    wps_t5 = {
        "boot_nonce": bn,
        "worker_mode": "shared_pool",
        "release_seq": 5,
        "generation": 0,
        "gen_tenant_ids": list(gen_tenants_seen),
        "active_job_ids": [],
        "pinned_broker_epoch": epoch,
    }
    req_t5, _, _ = h["build_release_req"]("b-g0-t5", res_t5, instance_id=inst_id, worker_pool_state=wps_t5)
    r_t5 = tc.post("/v1/broker/batches/b-g0-t5/release", json=req_t5)
    assert r_t5.status_code == 409 and r_t5.json()["detail"] == "generation_tenant_cap_exceeded"

    # Even if worker UNDER-REPORTS gen_tenant_ids=[] for generation 0, broker catches it -> 409!
    wps_t5_lie = dict(wps_t5, gen_tenant_ids=[])
    req_t5_lie, _, _ = h["build_release_req"]("b-g0-t5", res_t5, instance_id=inst_id, worker_pool_state=wps_t5_lie)
    r_t5_lie = tc.post("/v1/broker/batches/b-g0-t5/release", json=req_t5_lie)
    assert r_t5_lie.status_code == 409 and r_t5_lie.json()["detail"] == "generation_tenant_cap_exceeded"

    # Rollover to generation=1 while active_job_ids non-empty -> 409!
    wps_roll_dirty = dict(wps_t5, generation=1, gen_tenant_ids=[], active_job_ids=["j-g0-t0-again"])
    req_rd, _, _ = h["build_release_req"]("b-g0-t5", res_t5, instance_id=inst_id, worker_pool_state=wps_roll_dirty)
    r_rd = tc.post("/v1/broker/batches/b-g0-t5/release", json=req_rd)
    assert r_rd.status_code == 409 and r_rd.json()["detail"] == "generation_rollover_requires_no_active_jobs"

    # Clean warm rollover to generation=1 (active_job_ids=[]) -> 5th tenant SUCCEEDS on same VM!
    wps_roll_ok = dict(wps_t5, generation=1, gen_tenant_ids=[], active_job_ids=[])
    req_rok, _, _ = h["build_release_req"]("b-g0-t5", res_t5, instance_id=inst_id, worker_pool_state=wps_roll_ok)
    r_rok = tc.post("/v1/broker/batches/b-g0-t5/release", json=req_rok)
    assert r_rok.status_code == 200, r_rok.text
    add_g1 = r_rok.json()["pool_addenda"]["j-g0-t5"]["addendum"]
    assert add_g1["generation"] == 1 and add_g1["gen_tenant_count"] == 1 and add_g1["release_seq"] == 5

    # Generation regression (1 -> 0) -> 409!
    h["park"]("j-g-reg", tenant=tenants[0], cobatch_mode="shared_tee_v1", max_tenants=4)
    res_reg = tc.post("/v1/broker/batches/b-g-reg/reserve", json={"job_ids": ["j-g-reg"], "vm_mode": "shared_pool"}).json()
    wps_reg = dict(wps_roll_ok, release_seq=6, generation=0)
    req_reg, _, _ = h["build_release_req"]("b-g-reg", res_reg, instance_id=inst_id, worker_pool_state=wps_reg)
    r_reg = tc.post("/v1/broker/batches/b-g-reg/release", json=req_reg)
    assert r_reg.status_code == 409 and r_reg.json()["detail"] == "generation_regression"


# ---------------------------------------------------------------------------
# 9. Tighter co-tenant cap, override knob, & scheduler tenant-ID lies
# ---------------------------------------------------------------------------


def test_tighter_cotenant_cap_override_knob_and_scheduler_lies(tmp_path: Path) -> None:
    trust = _make_trust_material(tmp_path)

    # A. Tighter earlier tenant cap (max_tenants=2) protects gen 0 even when later tenant allows 4
    h = _make_broker(trust)
    tc = h["tc"]
    epoch = h["store"].broker_epoch
    inst_id = "3330000000001"
    bn = _boot_nonce("tight-cap")
    t1, t2, t3 = h["make_tenant"](), h["make_tenant"](), h["make_tenant"]()

    h["park"]("j-tc-1", tenant=t1, cobatch_mode="shared_tee_v1", max_tenants=2)
    h["park"]("j-tc-2", tenant=t2, cobatch_mode="shared_tee_v1", max_tenants=4)
    h["park"]("j-tc-3", tenant=t3, cobatch_mode="shared_tee_v1", max_tenants=4)

    res1 = tc.post("/v1/broker/batches/b-tc-1/reserve", json={"job_ids": ["j-tc-1"], "vm_mode": "shared_pool"}).json()
    res2 = tc.post("/v1/broker/batches/b-tc-2/reserve", json={"job_ids": ["j-tc-2"], "vm_mode": "shared_pool"}).json()
    res3 = tc.post("/v1/broker/batches/b-tc-3/reserve", json={"job_ids": ["j-tc-3"], "vm_mode": "shared_pool"}).json()

    wps1 = {"boot_nonce": bn, "worker_mode": "shared_pool", "release_seq": 0, "generation": 0, "gen_tenant_ids": [], "active_job_ids": [], "pinned_broker_epoch": epoch}
    p1, _, _ = h["build_release_req"]("b-tc-1", res1, instance_id=inst_id, worker_pool_state=wps1)
    assert tc.post("/v1/broker/batches/b-tc-1/release", json=p1).status_code == 200

    wps2 = dict(wps1, release_seq=1, gen_tenant_ids=[t1["tenant_id"]])
    p2, _, _ = h["build_release_req"]("b-tc-2", res2, instance_id=inst_id, worker_pool_state=wps2)
    assert tc.post("/v1/broker/batches/b-tc-2/release", json=p2).status_code == 200

    wps3 = dict(wps1, release_seq=2, gen_tenant_ids=[t1["tenant_id"], t2["tenant_id"]])
    p3, _, _ = h["build_release_req"]("b-tc-3", res3, instance_id=inst_id, worker_pool_state=wps3)
    r3 = tc.post("/v1/broker/batches/b-tc-3/release", json=p3)
    assert r3.status_code == 409 and r3.json()["detail"] == "generation_tenant_cap_exceeded"

    # B. Scheduler lies / tampering:
    #   1) forged/wrong signer on worker_pool_state -> 403
    p3_bad_sig, _, _ = h["build_release_req"](
        "b-tc-3", res3, instance_id=inst_id, worker_pool_state=wps3, wrong_wps_signer=True
    )
    assert tc.post("/v1/broker/batches/b-tc-3/release", json=p3_bad_sig).status_code == 403
    #   2) scheduler mutates gen_tenant_ids after worker signed -> 403
    p3_tampered = dict(p3)
    p3_tampered["worker_pool_state"] = dict(wps3, gen_tenant_ids=[])
    assert tc.post("/v1/broker/batches/b-tc-3/release", json=p3_tampered).status_code == 403
    #   3) extra unapproved scheduler fields (e.g. tenant_ids) rejected 422 (extra="forbid")
    r_extra = tc.post("/v1/broker/batches/b-tc-3/release", json={**p3, "tenant_ids": ["fake"]})
    assert r_extra.status_code == 422
    #   4) unknown active_job_id -> 409
    wps_unk = dict(wps1, release_seq=2, generation=0, gen_tenant_ids=[t1["tenant_id"]], active_job_ids=["j-never-released"])
    p_unk, _, _ = h["build_release_req"]("b-tc-3", res3, instance_id=inst_id, worker_pool_state=wps_unk)
    r_unk = tc.post("/v1/broker/batches/b-tc-3/release", json=p_unk)
    assert r_unk.status_code == 409 and r_unk.json()["detail"] == "unknown_active_job_id"

    # C. An operator ceiling cannot widen signed v1 consent even after a departure.
    h_ov = _make_broker(trust, generation_max_tenants_override=8)
    tc_ov = h_ov["tc"]
    ep_ov = h_ov["store"].broker_epoch
    ov_id = "3330000000002"
    bn_ov = _boot_nonce("override-cap")
    ta, tb, tc_t = h_ov["make_tenant"](), h_ov["make_tenant"](), h_ov["make_tenant"]()

    h_ov["park"]("j-ov-1", tenant=ta, cobatch_mode="shared_tee_v1", max_tenants=2)
    h_ov["park"]("j-ov-2", tenant=tb, cobatch_mode="shared_tee_v1", max_tenants=2)
    h_ov["park"]("j-ov-3", tenant=tc_t, cobatch_mode="shared_tee_v1", max_tenants=2)
    ro1 = tc_ov.post("/v1/broker/batches/b-ov-1/reserve", json={"job_ids": ["j-ov-1"], "vm_mode": "shared_pool"}).json()
    ro2 = tc_ov.post("/v1/broker/batches/b-ov-2/reserve", json={"job_ids": ["j-ov-2"], "vm_mode": "shared_pool"}).json()
    ro3 = tc_ov.post("/v1/broker/batches/b-ov-3/reserve", json={"job_ids": ["j-ov-3"], "vm_mode": "shared_pool"}).json()

    w1 = {"boot_nonce": bn_ov, "worker_mode": "shared_pool", "release_seq": 0, "generation": 0, "gen_tenant_ids": [], "active_job_ids": [], "pinned_broker_epoch": ep_ov}
    po1, _, _ = h_ov["build_release_req"]("b-ov-1", ro1, instance_id=ov_id, worker_pool_state=w1)
    assert tc_ov.post("/v1/broker/batches/b-ov-1/release", json=po1).status_code == 200

    w2 = dict(w1, release_seq=1, gen_tenant_ids=[ta["tenant_id"]], active_job_ids=["j-ov-1"])
    po2, _, _ = h_ov["build_release_req"]("b-ov-2", ro2, instance_id=ov_id, worker_pool_state=w2)
    assert tc_ov.post("/v1/broker/batches/b-ov-2/release", json=po2).status_code == 200

    # 3 concurrent tenants while max_tenants=2 -> 409 concurrent_tenant_cap_exceeded!
    w3_con = dict(w1, release_seq=2, gen_tenant_ids=[ta["tenant_id"], tb["tenant_id"]], active_job_ids=["j-ov-1", "j-ov-2"])
    po3_con, _, _ = h_ov["build_release_req"]("b-ov-3", ro3, instance_id=ov_id, worker_pool_state=w3_con)
    r_con = tc_ov.post("/v1/broker/batches/b-ov-3/release", json=po3_con)
    assert r_con.status_code == 409 and r_con.json()["detail"] == "concurrent_tenant_cap_exceeded"

    # Two simultaneous residents would fit, but the third identity still needs a fresh generation.
    w3_seq = dict(w3_con, active_job_ids=["j-ov-2"])
    po3_seq, _, _ = h_ov["build_release_req"]("b-ov-3", ro3, instance_id=ov_id, worker_pool_state=w3_seq)
    r_seq = tc_ov.post("/v1/broker/batches/b-ov-3/release", json=po3_seq)
    assert r_seq.status_code == 409 and r_seq.json()["detail"] == "generation_tenant_cap_exceeded"


# ---------------------------------------------------------------------------
# 10. Auto-reserve shared_pool filter, cancel_grant status, & supersede TTL wipe
# ---------------------------------------------------------------------------


def test_auto_reserve_shared_pool_cancel_grant_status_and_supersede_ttl_wipe(tmp_path: Path) -> None:
    trust = _make_trust_material(tmp_path)
    h = _make_broker(trust, supersede_window_seconds=30.0)
    tc = h["tc"]
    epoch = h["store"].broker_epoch
    inst_id = "2220000000001"
    bn = _boot_nonce("edge-cases")

    # Auto-reserve with vm_mode="shared_pool" skips cobatch=none grants
    h["park"]("j-only-none", cobatch_mode="none")
    assert tc.post("/v1/broker/batches/b-auto-none/reserve", json={"vm_mode": "shared_pool"}).status_code == 409

    pk_sh = h["park"]("j-auto-sh", cobatch_mode="shared_tee_v1")
    r_auto = tc.post("/v1/broker/batches/b-auto-sh/reserve", json={"vm_mode": "shared_pool"})
    assert r_auto.status_code == 200
    assert r_auto.json()["reservation"]["job_ids"] == ["j-auto-sh"]

    # Cancelling the sole grant in a reservation transitions /status to "cancelled"
    assert tc.post(f"/v1/broker/grants/{pk_sh['grant_id']}/cancel").status_code == 200
    st_c = tc.get("/v1/broker/batches/b-auto-sh/status").json()
    assert st_c["status"] == "cancelled" and st_c["vm_mode"] == "shared_pool"

    # Providing worker_pool_state without worker_pool_state_sig_b64 -> 400
    h["park"]("j-ttl-win", cobatch_mode="shared_tee_v1")
    res_w = tc.post(
        "/v1/broker/batches/b-ttl-win/reserve",
        json={"job_ids": ["j-ttl-win"], "vm_mode": "shared_pool"},
    ).json()
    wps = {
        "boot_nonce": bn,
        "worker_mode": "shared_pool",
        "release_seq": 0,
        "generation": 0,
        "gen_tenant_ids": [],
        "active_job_ids": [],
        "pinned_broker_epoch": epoch,
    }
    p_no_sig, _, _ = h["build_release_req"](
        "b-ttl-win", res_w, instance_id=inst_id, worker_pool_state=wps, sign_wps=False
    )
    assert tc.post("/v1/broker/batches/b-ttl-win/release", json=p_no_sig).status_code == 400

    # Release #1 succeeds -> advance clock past 30s supersede window -> retry #2 fails 409 & keys wiped
    p_ok, _, _ = h["build_release_req"]("b-ttl-win", res_w, instance_id=inst_id, worker_pool_state=wps)
    assert tc.post("/v1/broker/batches/b-ttl-win/release", json=p_ok).status_code == 200
    h["mono"][0] += 35.0
    p_late, _, _ = h["build_release_req"]("b-ttl-win", res_w, instance_id=inst_id, worker_pool_state=wps)
    assert tc.post("/v1/broker/batches/b-ttl-win/release", json=p_late).status_code == 409
    assert ("b-ttl-win", res_w["reservation"]["attempt_id"]) not in h["store"]._superseding_windows



_ROLLING = "shared_tee_rolling_4x16_v1"


def test_rolling_pool_separate_signed_limits_and_drain(tmp_path: Path) -> None:
    h = _make_broker(_make_trust_material(tmp_path), rolling_pool=True)
    tc = h["tc"]
    state = {
        "boot_nonce": _boot_nonce("rolling-4x16"), "worker_mode": "shared_pool",
        "generation": 0, "pinned_broker_epoch": h["store"].broker_epoch,
    }
    seen: list[str] = []
    active: list[str] = []
    for i in range(17):
        jid, bid = f"j-r-{i}", f"b-r-{i}"
        tenant = h["park"](jid, cobatch_mode=_ROLLING)["tenant"]
        path = f"/v1/broker/batches/{bid}"
        res = tc.post(f"{path}/reserve", json={"job_ids": [jid], "vm_mode": "shared_pool"})
        assert res.status_code == 200, res.text
        assert res.json()["reservation"]["cobatch_mode"] == "opt_in_shared_tee_rolling_4x16_v1"

        def release():
            wps = dict(state, release_seq=i, gen_tenant_ids=list(seen), active_job_ids=list(active))
            req, _, _ = h["build_release_req"](
                bid, res.json(), instance_id="6100000000001", worker_pool_state=wps
            )
            return tc.post(f"{path}/release", json=req)

        if len(active) == 4:
            assert release().status_code == 409
            active.pop(0)
        if i == 16:
            # One free slot, but all 16 generation memberships have been used.
            assert release().status_code == 409
            state["generation"] = 1
            assert release().status_code == 409
            active.clear()
            seen.clear()
        response = release()
        assert response.status_code == 200, response.text
        seen.append(tenant["tenant_id"])
        active.append(jid)
        add = response.json()["pool_addenda"][jid]["addendum"]
        assert add["generation_cap"] == 16 and add["generation"] == state["generation"]
        assert add["concurrent_tenants"] == len(active)
        assert add["gen_tenant_count"] == len(seen)


def test_rolling_pool_opt_in_is_never_inferred(tmp_path: Path) -> None:
    trust = _make_trust_material(tmp_path)
    legacy = _make_broker(trust, generation_max_tenants_override=16)
    legacy["park"]("wrong-policy", cobatch_mode=_ROLLING, expect_status=409)
    h = _make_broker(trust, rolling_pool=True)
    h["park"]("legacy", cobatch_mode="shared_tee_v1", expect_status=409)
    h["park"]("short", cobatch_mode=_ROLLING, ttl_seconds=3500, expect_status=409)
    tenant = h["make_tenant"]()
    jobs = [f"jr-{i}" for i in range(5)]
    for jid in jobs:
        h["park"](jid, tenant=tenant, cobatch_mode=_ROLLING)
    for vm, ids in (("disposable", jobs[:1]), ("shared_pool", jobs)):
        resp = h["tc"].post(
            "/v1/broker/batches/too-many/reserve",
            json={"job_ids": ids, "vm_mode": vm, "max_jobs": 8},
        )
        assert resp.status_code == 409, resp.text


@pytest.mark.parametrize("normalize", [KB_P.normalize_cobatch, TP_P.normalize_cobatch])
def test_rolling_grants_have_exact_concurrency(normalize: Any) -> None:
    for cap in (True, 3, 5, 16):
        with pytest.raises(ValueError):
            normalize({"mode": _ROLLING, "max_tenants": cap})
    assert normalize({"mode": _ROLLING, "max_tenants": 4})["mode"] == _ROLLING


# ---------------------------------------------------------------------------
# 11. Key lifetime: timed wipe of expired keys, and grants under an expired policy
# ---------------------------------------------------------------------------


def _held_key(h: dict[str, Any], job_id: str) -> bytearray:
    """The live key buffer itself, so a test sees it zeroed and not only dropped from a table."""
    return h["store"]._grants[f"grant-{job_id}"].bundle_key_bufs["b0"]


def _sweepers() -> set[threading.Thread]:
    return {t for t in threading.enumerate() if t.name == "tl-broker-sweep"}


def _wait_for(done: Callable[[], bool]) -> bool:
    deadline = time.monotonic() + 5.0
    while not done() and time.monotonic() < deadline:
        time.sleep(0.005)
    return done()


def test_expired_keys_are_wiped_without_a_request(tmp_path: Path) -> None:
    h = _make_broker(_make_trust_material(tmp_path), sweep_interval_seconds=0.01)
    store = h["store"]
    with h["tc"] as tc:
        h["park"]("j-parked", ttl_seconds=3600)
        h["park"]("j-live", ttl_seconds=86_400)
        for jid in ("j-reserved", "j-released"):
            h["park"](jid, ttl_seconds=3600)
        path = "/v1/broker/batches/b-{}"
        res = {
            jid: tc.post(path.format(jid) + "/reserve", json={"job_ids": [jid], "vm_mode": "shared_pool"}).json()
            for jid in ("j-reserved", "j-released")
        }
        wps = {
            "boot_nonce": _boot_nonce("sweep"), "worker_mode": "shared_pool", "release_seq": 0, "generation": 0,
            "gen_tenant_ids": [], "active_job_ids": [], "pinned_broker_epoch": store.broker_epoch,
        }
        req, _, _ = h["build_release_req"]("b-j-released", res["j-released"], worker_pool_state=wps)
        assert tc.post(path.format("j-released") + "/release", json=req).status_code == 200
        (window,) = store._superseding_windows.values()
        keys = [_held_key(h, "j-parked"), _held_key(h, "j-reserved"), window.entries[0].bundle_key_bufs["b0"]]
        live = _held_key(h, "j-live")
        assert all(any(k) for k in [*keys, live])

        h["mono"][0] += 3600.0  # from here on nobody calls the broker
        assert _wait_for(lambda: not any(any(k) for k in keys)), "expired plaintext keys are still in RAM"
        assert _wait_for(lambda: not store._reservations and not store._superseding_windows)
        assert list(store._grants) == ["grant-j-live"] and any(live)


def test_failing_sweep_is_logged_by_type_only_and_the_next_one_runs(
    tmp_path: Path, caplog: Any, capfd: Any
) -> None:
    h = _make_broker(_make_trust_material(tmp_path), sweep_interval_seconds=0.01)
    store, real, calls = h["store"], h["store"]._sweep_locked, []
    with h["tc"]:
        secret = h["park"]("j-fail", ttl_seconds=3600)["bundle_key"]
        key = _held_key(h, "j-fail")

        def flaky(now_mono: float) -> None:
            calls.append(now_mono)
            if len(calls) <= 2:
                raise ValueError(f"{secret!r} {secret.hex()} {base64.b64encode(secret).decode()}")
            real(now_mono)

        store._sweep_locked = flaky
        h["mono"][0] += 3600.0
        assert _wait_for(lambda: not any(key)), "one failing pass ended the timer"
    logged = [r.getMessage() for r in caplog.records if r.name == "tl_key_broker"]
    assert logged == ["broker_sweep_failed exc=ValueError"] * 2
    seen = caplog.text + "".join(capfd.readouterr())
    assert not any(form in seen for form in (repr(secret), secret.hex(), base64.b64encode(secret).decode()))


def test_sweep_timer_lives_exactly_as_long_as_the_served_app(tmp_path: Path) -> None:
    h = _make_broker(_make_trust_material(tmp_path), sweep_interval_seconds=30.0)
    before = _sweepers()  # another suite in this process may be serving a broker
    assert h["tc"].get("/healthz").status_code == 200
    assert _sweepers() == before  # a client that never enters the lifespan keeps its fake clocks to itself
    with h["tc"]:
        (sweeper,) = _sweepers() - before
        assert sweeper.daemon
        started = time.monotonic()
    assert not sweeper.is_alive() and time.monotonic() - started < 5.0  # shutdown wakes it, it does not wait 30 s


def test_sweep_waits_for_the_store_lock(tmp_path: Path) -> None:
    store = _make_broker(_make_trust_material(tmp_path))["store"]
    t = threading.Thread(target=store.sweep, daemon=True)
    with store._lock:
        t.start()
        t.join(0.05)
        assert t.is_alive()
    t.join(5.0)
    assert not t.is_alive()


def test_image_entry_point_runs_the_sweep_timer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from key_broker.app import create_app_from_env

    dockerfile = Path(__file__).resolve().parents[2] / "infra/gcp/images/Dockerfile.key-broker"
    (line,) = [ln for ln in dockerfile.read_text().splitlines() if ln.startswith("ENTRYPOINT ")]
    argv = json.loads(line.removeprefix("ENTRYPOINT "))
    assert argv[:5] == ["python3", "-m", "uvicorn", "key_broker.app:create_app_from_env", "--factory"]
    assert "--lifespan" not in argv and "--workers" not in argv  # uvicorn's default runs the lifespan, in one process

    (tmp_path / "roots-v1.json").write_text(json.dumps(_make_trust_material(tmp_path)["roots_doc"]))
    monkeypatch.setenv("TL_BROKER_TRUST_DIR", str(tmp_path))
    monkeypatch.setenv("TL_BROKER_HARDEN", "0")
    before = _sweepers()
    with TestClient(create_app_from_env()):
        assert len(_sweepers() - before) == 1
    assert _sweepers() == before


def test_expired_policy_leaves_no_grant_listed_or_held(tmp_path: Path) -> None:
    h = _make_broker(_make_trust_material(tmp_path))
    tc = h["tc"]
    for jid in ("j-parked", "j-reserved"):
        h["park"](jid, ttl_seconds=86_400)
    keys = {jid: _held_key(h, jid) for jid in ("j-parked", "j-reserved")}
    assert tc.post("/v1/broker/batches/b-1/reserve", json={"job_ids": ["j-reserved"]}).status_code == 200

    h["now"][0] += 86_400.0  # the policy ends; the grants' own monotonic TTL has not moved
    assert tc.get("/v1/broker/identity").json()["policy_loaded"] is False
    assert tc.get("/v1/broker/parked").json() == {"parked": []}
    assert not any(keys["j-parked"])
    # The open reservation still answers its cancel as before; its grant goes with the next pass.
    assert tc.post("/v1/broker/batches/b-1/cancel").json() == {
        "batch_id": "b-1", "cancelled": True, "re_parked_grants": 1,
    }
    assert tc.get("/v1/broker/parked").json() == {"parked": []}
    assert not any(keys["j-reserved"])
    assert tc.get("/healthz").json()["parked_count"] == 0
    assert tc.post("/v1/broker/batches/b-2/reserve", json={"job_ids": ["j-parked"]}).status_code == 503


def test_expired_policy_cannot_come_back_and_a_new_one_drops_its_grants(tmp_path: Path) -> None:
    trust = _make_trust_material(tmp_path)
    h = _make_broker(trust)
    h["park"]("j-old", ttl_seconds=86_400)
    key = _held_key(h, "j-old")
    h["now"][0] += 86_400.0
    old = {"signed_policy": trust["signed"], "rekor_bundle": trust["rekor"]}
    assert h["tc"].post("/v1/broker/policy", json=old).status_code == 400
    assert h["tc"].post("/v1/broker/policy", json=trust["sign_policy"](1, NOW + 200_000)).status_code == 400
    fresh = h["tc"].post("/v1/broker/policy", json=trust["sign_policy"](2, NOW + 200_000))
    assert fresh.status_code == 200 and fresh.json()["expired_grants"] == 1
    assert not any(key) and h["tc"].get("/v1/broker/parked").json() == {"parked": []}
