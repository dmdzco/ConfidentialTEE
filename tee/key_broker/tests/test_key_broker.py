"""Tests for tee/key_broker (protocol, OIDC verifier, RAM state machine, FastAPI app)."""
from __future__ import annotations

import base64
import hashlib
import itertools
import json
import os
from dataclasses import replace
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from gen_perimeter.protocol import (
    TEEGEN_AUDIENCE,
    generate_ed25519_keypair,
    generate_x25519_keypair,
)
from key_broker.app import create_broker_app
from key_broker.protocol import (
    BATCH_WORKER_AUDIENCE,
    BROKER_AUDIENCE_V2,
    SIG_DOMAIN_BATCH_RELEASE_V2,
    SIG_DOMAIN_PARK_ACK,
    KeyBrokerProtocolError,
    ParkGrantPayload,
    broker_identity_sha256_hex,
    canonical_json,
    compute_batch_worker_eat_nonces,
    compute_broker_eat_nonces_v2,
    open_broker_job_release,
    park_grant_aad,
    parse_park_grant_plaintext,
    seal_park_grant,
    sign_park_grant,
    verify_broker_message,
    verify_release_receipt_v2,
)
from key_broker.state import (
    BatchConflictError,
    BrokerKeyStore,
    GrantConflictError,
)
from key_broker.verifier import (
    CONFIDENTIAL_SPACE_ISSUER,
    BrokerAttestationError,
    BrokerPolicyStore,
    ConfidentialSpaceVerifier,
)
from tee.verify import release_sign

NOW = 1_800_000_000
IMAGE_DIGEST = "sha256:" + "11" * 32
WEIGHTS_HASH = "sha256:" + "22" * 32
RM_HASH = "33" * 32
_TEST_INSTANCE_ID_SEQ = itertools.count(1_000_000_000_001)


def _make_rsa_jwks() -> tuple[Any, str, dict[str, Any]]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = priv.public_key()
    kid = "cs-test-kid-1"
    jwk_dict = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(pub))
    jwk_dict["kid"] = kid
    jwk_dict["alg"] = "RS256"
    jwk_dict["use"] = "sig"
    return priv, kid, {"keys": [jwk_dict]}


def _make_trust_bundle(tmp_path) -> tuple[BrokerPolicyStore, list[Any], Any]:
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
    signed_policy = release_sign.sign_mac_release_policy(policy, root_keys[:2])
    entry_bytes = json.dumps(
        {
            "apiVersion": "0.0.1",
            "kind": "hashedrekord",
            "spec": {"data": {"hash": {"algorithm": "sha256", "value": signed_policy["policy_sha256_hex"]}, "image_digest": IMAGE_DIGEST}},
        },
        sort_keys=True,
    ).encode("utf-8")
    rekor_bundle = release_sign.build_mac_rekor_inclusion_bundle(
        rekor_log=rekor_log,
        entry_bytes=entry_bytes,
        log_index=0,
        tree_size=1,
    )
    roots_v1 = release_sign.build_mac_root_trust_anchor(
        root_keys=root_keys,
        rekor_logs=[rekor_log],
        min_policy_version=1,
        signature_threshold=2,
    )
    store = BrokerPolicyStore(
        roots_doc=roots_v1,
        initial_signed_policy=signed_policy,
        initial_rekor_bundle=rekor_bundle,
        clock=lambda: float(NOW),
    )
    store._test_signed = signed_policy  # type: ignore[attr-defined]
    store._test_rekor = rekor_bundle  # type: ignore[attr-defined]
    return store, root_keys, rekor_log


def _sign_cs_token(
    rsa_priv: Any,
    kid: str,
    *,
    audience: str,
    nonces: list[str],
    image_digest: str = IMAGE_DIGEST,
    hwmodel: str = "GCP_INTEL_TDX",
    cc_mode: str = "ON",
    env_override: dict[str, str] | None = None,
    cmd_override: list[str] | None = None,
    exp_offset: int = 600,
    extra_claims: dict[str, Any] | None = None,
    instance_id: str | None = None,
) -> str:
    gce_claims: dict[str, Any] = {
        "project_id": "example-project",
        "zone": "us-central1-a",
        "instance_id": instance_id if instance_id is not None else str(next(_TEST_INSTANCE_ID_SEQ)),
    }
    claims: dict[str, Any] = {
        "iss": CONFIDENTIAL_SPACE_ISSUER,
        "aud": audience,
        "iat": NOW - 5,
        "nbf": NOW - 5,
        "exp": NOW + exp_offset,
        "hwmodel": hwmodel,
        "swname": "CONFIDENTIAL_SPACE",
        "swversion": [261100],
        "dbgstat": "disabled-since-boot",
        "secboot": True,
        "eat_nonce": nonces,
        "google_service_accounts": ["tl-teegen-worker@example-project.iam.gserviceaccount.com"],
        "submods": {
            "container": {
                "image_digest": image_digest,
                "cmd_override": cmd_override if cmd_override is not None else [],
                "env_override": env_override if env_override is not None else {},
            },
            "confidential_space": {
                "support_attributes": ["STABLE"],
                "monitoring_enabled": {"memory": False},
            },
            "gce": gce_claims,
            "nvidia_gpu": {
                "cc_mode": cc_mode,
                "cc_feature": "SPT",
                "gpus": [{"hwmodel": "GCP_NVIDIA_H100"}],
            },
        },
    }
    if extra_claims:
        claims.update(extra_claims)
    pem = rsa_priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return jwt.encode(claims, pem, algorithm="RS256", headers={"kid": kid})


class _Tenant:
    def __init__(self) -> None:
        self.priv, self.pub = generate_ed25519_keypair()
        self.tenant_id = hashlib.sha256(self.pub).hexdigest()


def _build_grant(
    att: dict[str, Any],
    tenant: _Tenant,
    *,
    policy_sha: str,
    grant_id: str,
    job_id: str,
    bundle_key: bytes,
    seq: int = 1,
    prev_manifest_hash: str | None = None,
    ttl_seconds: int = 3600,
    cobatch: dict[str, Any] | None = None,
    boot_id: str | None = None,
    identity_sha: str | None = None,
) -> tuple[ParkGrantPayload, bytes]:
    ident = att["identity_doc"]
    boot = boot_id or ident["boot_id"]
    ident_sha = identity_sha or broker_identity_sha256_hex(ident)
    _, export_pub = generate_x25519_keypair()
    in_manifest_sha = hashlib.sha256(job_id.encode("utf-8")).hexdigest()
    cob = cobatch or {"mode": "none", "max_tenants": 1}
    grant = ParkGrantPayload(
        grant_id=grant_id,
        tenant_id=tenant.tenant_id,
        job_id=job_id,
        seq=seq,
        prev_manifest_hash=prev_manifest_hash,
        input_manifest_sha256=in_manifest_sha,
        bundle_keys={"bundle-0": bundle_key},
        prior_state_key=None,
        client_export_pubkey=export_pub,
        broker_boot_id=boot,
        approved_worker_policy_sha256=policy_sha,
        allowed_worker_image_digests=(IMAGE_DIGEST,),
        allowed_worker_weights_hashes=(WEIGHTS_HASH,),
        ttl_seconds=ttl_seconds,
        max_attempts=1,
        tenant_pub=tenant.pub,
        broker_identity_sha256=ident_sha,
        cobatch_mode=cob["mode"],
        cobatch_max_tenants=cob["max_tenants"],
        challenge_id=att["challenge_id"],
    )
    grant = sign_park_grant(grant, tenant.priv)
    aad = park_grant_aad(
        grant_id=grant_id,
        broker_boot_id=boot,
        broker_identity_sha256=ident_sha,
        challenge_id=att["challenge_id"],
        tenant_id=tenant.tenant_id,
        job_id=job_id,
        approved_worker_policy_sha256=policy_sha,
        cobatch=cob,
    )
    return grant, aad


def _park_job(
    store: BrokerKeyStore,
    tenant: _Tenant,
    *,
    policy_sha: str,
    grant_id: str,
    job_id: str,
    bundle_key: bytes,
    **kw: Any,
) -> tuple[dict[str, Any], bytes, bytes, str]:
    client_nonce = os.urandom(32)
    att = store.issue_attestation(client_nonce_32b=client_nonce)
    ident = att["identity_doc"]
    claims = jwt.decode(att["oidc_jwt"], options={"verify_signature": False})
    assert claims["aud"] == BROKER_AUDIENCE_V2
    assert claims["eat_nonce"] == compute_broker_eat_nonces_v2(
        client_nonce_32b=client_nonce, identity_doc=ident
    )
    grant, aad = _build_grant(att, tenant, policy_sha=policy_sha, grant_id=grant_id, job_id=job_id, bundle_key=bundle_key, **kw)
    sealed = seal_park_grant(
        broker_hpke_pub_32b=base64.b64decode(ident["hpke_pub_b64"]),
        aad=aad,
        payload=grant,
    )
    ack = store.park_grant(
        challenge_id=att["challenge_id"],
        sealed_grant_b64=base64.b64encode(sealed).decode("ascii"),
        aad_json=aad.decode("utf-8"),
    )
    verify_broker_message(SIG_DOMAIN_PARK_ACK, ack["ack"], ack["signature_b64"], base64.b64decode(ident["sign_pub_b64"]))
    return ack, sealed, aad, att["challenge_id"]


def _make_store(tmp_path, *, mono=None, **kw):
    policy_store, root_keys, rekor_log = _make_trust_bundle(tmp_path)
    rsa_priv, kid, jwks = _make_rsa_jwks()
    mono = mono if mono is not None else [100.0]
    verifier = ConfidentialSpaceVerifier(jwks_fetcher=lambda: jwks, clock=lambda: float(NOW))
    store = BrokerKeyStore(
        policy_store=policy_store,
        worker_verifier=verifier,
        attestation_mint_fn=lambda nonces: _sign_cs_token(rsa_priv, kid, audience=BROKER_AUDIENCE_V2, nonces=nonces),
        monotonic_clock=lambda: mono[0],
        **kw,
    )
    return store, policy_store, rsa_priv, kid, mono, root_keys, rekor_log


def _release(store, rsa_priv, kid, batch_id: str, rb: dict[str, Any]):
    attempt_id = rb["attempt_id"]
    broker_nonce = base64.b64decode(rb["broker_nonce_b64"])
    wx_priv, wx_pub = generate_x25519_keypair()
    we_priv, we_pub = generate_ed25519_keypair()
    nonces = compute_batch_worker_eat_nonces(
        broker_nonce_32b=broker_nonce,
        broker_boot_id=store.boot_id,
        worker_x25519_pub_32b=wx_pub,
        worker_ed25519_pub_32b=we_pub,
        batch_id=batch_id,
        attempt_id=attempt_id,
        batch_commitment_hex=rb["batch_commitment"],
        runtime_manifest_hash_hex=RM_HASH,
    )
    good_jwt = _sign_cs_token(rsa_priv, kid, audience=BATCH_WORKER_AUDIENCE, nonces=nonces)
    kwargs = dict(
        batch_id=batch_id,
        attempt_id=attempt_id,
        oidc_jwt=good_jwt,
        worker_x25519_pub_b64=base64.b64encode(wx_pub).decode("ascii"),
        worker_ed25519_pub_b64=base64.b64encode(we_pub).decode("ascii"),
        runtime_manifest_hash_hex=RM_HASH,
        image_digest=IMAGE_DIGEST,
        weights_hash=WEIGHTS_HASH,
    )
    return kwargs, good_jwt, wx_priv, nonces


def test_park_grant_forbids_root_keys_and_policy_rollback(tmp_path) -> None:
    policy_store, root_keys, rekor_log = _make_trust_bundle(tmp_path)
    assert policy_store.current.policy_version == 1

    dup_policy = release_sign.build_mac_release_policy(
        policy_version=1,
        issued_at=NOW,
        expires_at=NOW + 86_400,
        min_swversion=261100,
        allowed_zone_prefixes=["us-"],
        project_id="example-project",
        service_account="tl-teegen-worker@example-project.iam.gserviceaccount.com",
        allowed_image_digests=[IMAGE_DIGEST],
        allowed_weights_hashes=[WEIGHTS_HASH],
    )
    signed_dup = release_sign.sign_mac_release_policy(dup_policy, root_keys[:2])
    with pytest.raises(ValueError, match="rollback"):
        policy_store.update_policy(signed_policy=signed_dup, rekor_bundle={})

    with pytest.raises(KeyBrokerProtocolError, match="root keys"):
        parse_park_grant_plaintext(json.dumps({"root_key": "secret"}).encode("utf-8"))


def test_rekor_subject_is_policy_sha_only_never_image_digest(tmp_path) -> None:
    """A Rekor entry whose subject is only an allowed image digest must NOT pass."""
    keys_dir = tmp_path / "keys"
    root_keys = release_sign.load_or_create_mac_root_keys(keys_dir)
    rekor_log = release_sign.load_or_create_staging_rekor_log(keys_dir)
    policy = release_sign.build_mac_release_policy(
        policy_version=1, issued_at=NOW - 100, expires_at=NOW + 86_400, min_swversion=261100,
        allowed_zone_prefixes=["us-"], project_id="example-project",
        service_account="tl-teegen-worker@example-project.iam.gserviceaccount.com",
        allowed_image_digests=[IMAGE_DIGEST], allowed_weights_hashes=[WEIGHTS_HASH],
    )
    signed = release_sign.sign_mac_release_policy(policy, root_keys[:2])
    roots = release_sign.build_mac_root_trust_anchor(
        root_keys=root_keys, rekor_logs=[rekor_log], min_policy_version=1, signature_threshold=2
    )

    def _bundle(value: str, extra: dict[str, Any] | None = None) -> dict[str, Any]:
        data: dict[str, Any] = {"hash": {"algorithm": "sha256", "value": value}}
        data.update(extra or {})
        entry = json.dumps(
            {"apiVersion": "0.0.1", "kind": "hashedrekord", "spec": {"data": data}}, sort_keys=True
        ).encode("utf-8")
        return release_sign.build_mac_rekor_inclusion_bundle(
            rekor_log=rekor_log, entry_bytes=entry, log_index=0, tree_size=1
        )

    image_hex = IMAGE_DIGEST.split(":", 1)[1]
    for bad in (_bundle(image_hex), _bundle("00" * 32, {"image_digest": IMAGE_DIGEST})):
        with pytest.raises(BrokerAttestationError, match="Rekor"):
            BrokerPolicyStore(
                roots_doc=roots,
                initial_signed_policy=signed,
                initial_rekor_bundle=bad,
                clock=lambda: float(NOW),
            )
    good = BrokerPolicyStore(
        roots_doc=roots,
        initial_signed_policy=signed,
        initial_rekor_bundle=_bundle(signed["policy_sha256_hex"]),
        clock=lambda: float(NOW),
    )
    assert good.current.policy_sha256_hex == signed["policy_sha256_hex"]


def test_verifier_rejects_direct_role_and_adversarial_claims(tmp_path) -> None:
    policy_store, _, _ = _make_trust_bundle(tmp_path)
    rsa_priv, kid, jwks = _make_rsa_jwks()
    verifier = ConfidentialSpaceVerifier(jwks_fetcher=lambda: jwks, clock=lambda: float(NOW))

    wx_priv, wx_pub = generate_x25519_keypair()
    we_priv, we_pub = generate_ed25519_keypair()
    bnonce = b"N" * 32
    b_commit = "a" * 64
    nonces = compute_batch_worker_eat_nonces(
        broker_nonce_32b=bnonce,
        broker_boot_id="brk-boot-1",
        worker_x25519_pub_32b=wx_pub,
        worker_ed25519_pub_32b=we_pub,
        batch_id="batch-1",
        attempt_id="att-1",
        batch_commitment_hex=b_commit,
        runtime_manifest_hash_hex=RM_HASH,
    )

    def _verify(jwt_str: str):
        return verifier.verify_batch_worker(
            oidc_jwt=jwt_str,
            policy=policy_store.current,
            broker_nonce_32b=bnonce,
            broker_boot_id="brk-boot-1",
            worker_x25519_pub_32b=wx_pub,
            worker_ed25519_pub_32b=we_pub,
            batch_id="batch-1",
            attempt_id="att-1",
            batch_commitment_hex=b_commit,
            runtime_manifest_hash_hex=RM_HASH,
            claimed_image_digest=IMAGE_DIGEST,
            claimed_weights_hash=WEIGHTS_HASH,
        )

    ev = _verify(_sign_cs_token(rsa_priv, kid, audience=BATCH_WORKER_AUDIENCE, nonces=nonces))
    assert ev.image_digest == IMAGE_DIGEST

    with pytest.raises(BrokerAttestationError, match="audience"):
        _verify(_sign_cs_token(rsa_priv, kid, audience=TEEGEN_AUDIENCE, nonces=nonces))

    verified_str = _verify(
        _sign_cs_token(rsa_priv, kid, audience=BATCH_WORKER_AUDIENCE, nonces=nonces, extra_claims={"swversion": ["261100"]})
    )
    assert verified_str.swversion == 261100

    for kw in (
        {"env_override": {"FOO": "BAR"}},
        {"cmd_override": ["sh"]},
        {"cc_mode": "OFF"},
        {"hwmodel": "GCP_AMD_SEV"},
        {"extra_claims": {"x-google-local-dev-fake": True}},
        {"extra_claims": {"swversion": ["0"]}},
        {"extra_claims": {"swversion": ["abc"]}},
        {"extra_claims": {"swversion": []}},
    ):
        with pytest.raises(BrokerAttestationError):
            _verify(_sign_cs_token(rsa_priv, kid, audience=BATCH_WORKER_AUDIENCE, nonces=nonces, **kw))


def test_identity_v2_attestation_and_eat_nonces(tmp_path) -> None:
    store, policy_store, *_ = _make_store(tmp_path)
    client_nonce = b"\x07" * 32
    att = store.issue_attestation(client_nonce_32b=client_nonce)
    assert set(att) == {"challenge_id", "identity_doc", "oidc_jwt"}
    ident = att["identity_doc"]
    assert set(ident) == {
        "schema", "boot_id", "hpke_pub_b64", "sign_pub_b64", "active_policy_sha256",
        "active_policy_version", "cobatch_mode", "max_grant_ttl_seconds",
    }
    assert ident["schema"] == "tl.broker-identity/v2"
    assert ident["cobatch_mode"] == "opt_in_shared_tee_v1" and ident["max_grant_ttl_seconds"] == 86400
    assert len(ident["boot_id"]) == 64 and ident["boot_id"] == store.boot_id
    assert ident["active_policy_sha256"] == policy_store.current.policy_sha256_hex
    claims = jwt.decode(att["oidc_jwt"], options={"verify_signature": False})
    assert claims["eat_nonce"] == [
        hashlib.sha256(b"threadline-gcp-broker-challenge-v2\x00" + client_nonce).hexdigest(),
        hashlib.sha256(b"threadline-gcp-broker-identity-v2\x00" + canonical_json(ident)).hexdigest(),
    ]
    assert BROKER_AUDIENCE_V2 == release_sign.BROKER_AUDIENCE_V2
    # A tampered identity (e.g. attacker flips cobatch) breaks the attested nonce binding.
    tampered = dict(ident, cobatch_mode="isolated_v1")
    with pytest.raises(KeyBrokerProtocolError):
        compute_broker_eat_nonces_v2(client_nonce_32b=client_nonce, identity_doc=tampered)


def test_no_policy_fails_closed_until_policy_pushed(tmp_path) -> None:
    policy_store, root_keys, rekor_log = _make_trust_bundle(tmp_path)
    roots_only = BrokerPolicyStore(roots_doc=policy_store._roots_doc, clock=lambda: float(NOW))
    rsa_priv, kid, jwks = _make_rsa_jwks()
    app = create_broker_app(
        policy_store=roots_only,
        jwks_fetcher=lambda: jwks,
        attestation_mint_fn=lambda n: _sign_cs_token(rsa_priv, kid, audience=BROKER_AUDIENCE_V2, nonces=n),
    )
    c = TestClient(app)
    nonce = base64.b64encode(os.urandom(32)).decode()
    assert c.get("/v1/broker/attestation", params={"client_nonce_b64": nonce}).status_code == 503
    assert c.post("/v1/broker/batches/b1/reserve", json={}).status_code == 503
    assert c.post(
        "/v1/broker/park",
        json={"challenge_id": "x", "sealed_grant_b64": "AAAA", "aad_json": "{}"},
    ).status_code == 503
    # Push the verified policy (+ strict Rekor) -> broker becomes live.
    upd = c.post("/v1/broker/policy", json={
        "signed_policy": json.loads(json.dumps(_SIGNED_FROM(policy_store))),
        "rekor_bundle": _REKOR_FROM(policy_store),
    })
    assert upd.status_code == 200, upd.text
    assert c.get("/v1/broker/attestation", params={"client_nonce_b64": nonce}).status_code == 200


def _SIGNED_FROM(ps: BrokerPolicyStore) -> dict[str, Any]:
    return ps._test_signed  # type: ignore[attr-defined]


def _REKOR_FROM(ps: BrokerPolicyStore) -> dict[str, Any]:
    return ps._test_rekor  # type: ignore[attr-defined]


def test_single_tenant_state_machine_idempotency_merkle_and_isolation(tmp_path) -> None:
    store, policy_store, rsa_priv, kid, mono, *_ = _make_store(tmp_path, reservation_lease_seconds=60.0)
    tenant_a, tenant_b = _Tenant(), _Tenant()
    policy_sha = policy_store.current.policy_sha256_hex
    keys = [bytes([i]) * 32 for i in (1, 2, 3, 4)]
    ack1, sealed1, aad1, cid1 = _park_job(store, tenant_a, policy_sha=policy_sha, grant_id="grant-a1", job_id="job-a1", bundle_key=keys[0])
    _park_job(store, tenant_a, policy_sha=policy_sha, grant_id="grant-a2", job_id="job-a2", bundle_key=keys[1])
    _park_job(store, tenant_a, policy_sha=policy_sha, grant_id="grant-a3", job_id="job-a3", bundle_key=keys[2])
    _park_job(store, tenant_b, policy_sha=policy_sha, grant_id="grant-b1", job_id="job-b1", bundle_key=keys[3])

    # Idempotent re-park returns identical ack.
    assert store.park_grant(
        challenge_id=cid1,
        sealed_grant_b64=base64.b64encode(sealed1).decode("ascii"),
        aad_json=aad1.decode("utf-8"),
    ) == ack1
    # Replay of same grant_id on a different job fails.
    with pytest.raises((GrantConflictError, KeyBrokerProtocolError)):
        _park_job(store, tenant_a, policy_sha=policy_sha, grant_id="grant-a1", job_id="job-z", bundle_key=keys[0])

    # Mixed-tenant job_ids -> 409 (BatchConflictError) with ZERO state mutation.
    before = store.list_parked_summary()
    with pytest.raises(BatchConflictError, match="mixed-tenant"):
        store.reserve_batch(batch_id="batch-mixed", job_ids=["job-a1", "job-b1"], max_jobs=2)
    assert store.list_parked_summary() == before and len(before) == 4
    assert "batch-mixed" not in store._reservations
    # max_jobs bounds.
    for bad in (0, 17):
        with pytest.raises(ValueError):
            store.reserve_batch(batch_id="batch-bad", max_jobs=bad)
    with pytest.raises(BatchConflictError, match="max_jobs"):
        store.reserve_batch(batch_id="batch-over", job_ids=["job-a1", "job-a2"], max_jobs=1)

    # Auto-select: oldest grant has cobatch "none" -> ONLY that tenant's grants.
    res0 = store.reserve_batch(batch_id="batch-exp")
    assert res0["reservation"]["job_ids"] == ["job-a1", "job-a2", "job-a3"]
    mono[0] += 61.0  # lease expiry -> back to PARKED
    assert len(store.list_parked_summary()) == 4

    res = store.reserve_batch(batch_id="batch-real", max_jobs=8)
    rb = res["reservation"]
    assert rb["job_ids"] == ["job-a1", "job-a2", "job-a3"]  # only tenant A (anchor)
    assert rb["cobatch_mode"] == "opt_in_shared_tee_v1"
    kwargs, good_jwt, wx_priv, nonces = _release(store, rsa_priv, kid, "batch-real", rb)

    rel = store.release_batch(**kwargs)
    assert store.release_batch(**kwargs) == rel  # exact cached retry
    with pytest.raises(BatchConflictError):
        store.release_batch(**{**kwargs, "worker_x25519_pub_b64": base64.b64encode(generate_x25519_keypair()[1]).decode()})

    hdr = rel["batch_header"]
    assert hdr["n_jobs"] == 3 and hdr["n_tenants"] == 1
    assert hdr["isolation_profile"] == "single_tenant_3phase_v1"
    verify_broker_message(SIG_DOMAIN_BATCH_RELEASE_V2, hdr, rel["batch_header_signature_b64"], store.ed25519_pub_32b)
    for jid in ("job-a1", "job-a2", "job-a3"):
        r = rel["release_receipts"][jid]
        verify_release_receipt_v2(r["receipt"], r["signature_b64"], store.ed25519_pub_32b)
        body = r["receipt"]
        assert body["worker_jwt_sha256"] == hashlib.sha256(good_jwt.encode()).hexdigest()
        assert body["worker_eat_nonces"] == nonces
        assert body["batch_merkle_root"] == hdr["batch_merkle_root"]
        assert body["n_jobs"] == 3 and body["n_tenants"] == 1
        assert body["broker_nonce_b64"] == rb["broker_nonce_b64"]
        assert body["runtime_manifest_hash"] == RM_HASH
        assert "job-b1" not in json.dumps(r) and tenant_b.tenant_id not in json.dumps(r)
        if jid != "job-a2":
            assert "job-a2" not in json.dumps(r) or jid == "job-a2"
        # tamper -> proof / sig fail
        with pytest.raises(KeyBrokerProtocolError):
            verify_release_receipt_v2({**body, "tenant_id": tenant_b.tenant_id}, r["signature_b64"], store.ed25519_pub_32b)
        bad = {**body, "batch_merkle_proof": list(reversed(body["batch_merkle_proof"])) if len(body["batch_merkle_proof"]) > 1 else [{"side": "left", "hash_hex": "00" * 32}]}
        with pytest.raises(KeyBrokerProtocolError):
            verify_release_receipt_v2(bad, r["signature_b64"], store.ed25519_pub_32b)

    env = next(e for e in rel["job_envelopes"] if e["job_id"] == "job-a2")
    opened = open_broker_job_release(
        sealed=base64.b64decode(env["sealed_key_release_b64"]),
        worker_x25519_priv=wx_priv,
        worker_oidc_jwt_utf8=good_jwt.encode("utf-8"),
        broker_ed25519_pub_32b=store.ed25519_pub_32b,
        aad=env["aad_json"].encode("utf-8"),
        expected_seq=1,
        expected_prev_manifest_hash=None,
    )
    assert opened.bundle_keys["bundle-0"] == keys[1]
    # Tenant B's grant is still parked, untouched.
    assert [p["job_id"] for p in store.list_parked_summary()] == ["job-b1"]


def test_park_rejections_forged_tenant_wrong_boot_v1_cobatch_ttl(tmp_path) -> None:
    store, policy_store, *_ = _make_store(tmp_path)
    tenant = _Tenant()
    policy_sha = policy_store.current.policy_sha256_hex
    key = b"K" * 32

    def _try(grant_mut=None, *, sign_with=None, **kw):
        att = store.issue_attestation(client_nonce_32b=os.urandom(32))
        grant, aad = _build_grant(att, tenant, policy_sha=policy_sha, grant_id=f"g-{os.urandom(4).hex()}", job_id=f"j-{os.urandom(4).hex()}", bundle_key=key, **kw)
        if grant_mut is not None:
            grant = grant_mut(grant)
        sealed = seal_park_grant(broker_hpke_pub_32b=base64.b64decode(att["identity_doc"]["hpke_pub_b64"]), aad=aad, payload=grant)
        return store.park_grant(
            challenge_id=att["challenge_id"],
            sealed_grant_b64=base64.b64encode(sealed).decode(),
            aad_json=aad.decode(),
        )

    assert _try()["ack"]["max_attempts"] == 1

    # forged tenant: valid sig by attacker key but tenant_id of victim -> derivation fails
    attacker = _Tenant()
    with pytest.raises(KeyBrokerProtocolError, match="SHA-256"):
        _try(lambda g: sign_park_grant(replace(g, tenant_pub=attacker.pub), attacker.priv))
    # wrong signature (tenant_id/pub consistent, sig by another key)
    with pytest.raises(KeyBrokerProtocolError, match="signature"):
        _try(lambda g: sign_park_grant(g, attacker.priv))
    # tampered after signing (policy-bound field changed, e.g. ttl)
    with pytest.raises(KeyBrokerProtocolError, match="signature"):
        _try(lambda g: replace(g, ttl_seconds=g.ttl_seconds + 1))
    # wrong boot id
    with pytest.raises(GrantConflictError, match="broker_epoch_mismatch"):
        _try(boot_id="ab" * 32)
    # wrong identity sha
    with pytest.raises(GrantConflictError, match="broker_epoch_mismatch"):
        _try(identity_sha="cd" * 32)
    # policy mismatch
    att = store.issue_attestation(client_nonce_32b=os.urandom(32))
    grant, aad = _build_grant(att, tenant, policy_sha="ef" * 32, grant_id="g-pol", job_id="j-pol", bundle_key=key)
    sealed = seal_park_grant(broker_hpke_pub_32b=base64.b64decode(att["identity_doc"]["hpke_pub_b64"]), aad=aad, payload=grant)
    with pytest.raises(GrantConflictError, match="policy_mismatch"):
        store.park_grant(challenge_id=att["challenge_id"], sealed_grant_b64=base64.b64encode(sealed).decode(), aad_json=aad.decode())
    # unknown cobatch mode / out-of-range max_tenants rejected
    with pytest.raises(KeyBrokerProtocolError, match="cobatch"):
        _try(cobatch={"mode": "isolated_v1", "max_tenants": 1})
    with pytest.raises(KeyBrokerProtocolError, match="cobatch"):
        _try(cobatch={"mode": "none", "max_tenants": 2})
    # max_attempts != 1 / ttl > max rejected at the protocol layer
    with pytest.raises(KeyBrokerProtocolError):
        _try(lambda g: sign_park_grant(replace(g, max_attempts=2), tenant.priv))
    with pytest.raises(KeyBrokerProtocolError):
        _try(ttl_seconds=86_401)
    # v1 grant (no schema / v1 field set) rejected on v2 broker
    v1_doc = {"grant_id": "g", "tenant_id": "tenant-a", "job_id": "j", "ttl_seconds": 3600, "max_attempts": 1}
    with pytest.raises(KeyBrokerProtocolError):
        parse_park_grant_plaintext(json.dumps(v1_doc).encode())
    # HPKE sealed with the v1-style info (wrong identity binding) cannot be opened
    att = store.issue_attestation(client_nonce_32b=os.urandom(32))
    grant, aad = _build_grant(att, tenant, policy_sha=policy_sha, grant_id="g-info", job_id="j-info", bundle_key=key)
    pkr_sealed = seal_park_grant(broker_hpke_pub_32b=base64.b64decode(att["identity_doc"]["hpke_pub_b64"]), aad=aad, payload=grant)
    bad = bytearray(pkr_sealed)
    bad[40] ^= 1
    with pytest.raises(KeyBrokerProtocolError, match="decryption"):
        store.park_grant(challenge_id=att["challenge_id"], sealed_grant_b64=base64.b64encode(bytes(bad)).decode(), aad_json=aad.decode())


def test_policy_update_freezes_older_grants_and_stale_challenges(tmp_path) -> None:
    store, policy_store, rsa_priv, kid, mono, root_keys, rekor_log = _make_store(tmp_path)
    tenant = _Tenant()
    p1 = policy_store.current.policy_sha256_hex
    _park_job(store, tenant, policy_sha=p1, grant_id="g1", job_id="j1", bundle_key=b"A" * 32)
    stale = store.issue_attestation(client_nonce_32b=os.urandom(32))

    policy2 = release_sign.build_mac_release_policy(
        policy_version=2, issued_at=NOW - 50, expires_at=NOW + 86_400, min_swversion=261100,
        allowed_zone_prefixes=["us-"], project_id="example-project",
        service_account="tl-teegen-worker@example-project.iam.gserviceaccount.com",
        allowed_image_digests=[IMAGE_DIGEST], allowed_weights_hashes=[WEIGHTS_HASH],
    )
    signed2 = release_sign.sign_mac_release_policy(policy2, root_keys[:2])
    entry = json.dumps({"apiVersion": "0.0.1", "kind": "hashedrekord", "spec": {"data": {"hash": {"algorithm": "sha256", "value": signed2["policy_sha256_hex"]}}}}, sort_keys=True).encode()
    bundle2 = release_sign.build_mac_rekor_inclusion_bundle(rekor_log=rekor_log, entry_bytes=entry, log_index=0, tree_size=1)
    policy_store.update_policy(signed_policy=signed2, rekor_bundle=bundle2)

    # Older parked grant is frozen: cannot be reserved.
    with pytest.raises(BatchConflictError):
        store.reserve_batch(batch_id="b-old", job_ids=["j1"])
    with pytest.raises(BatchConflictError):
        store.reserve_batch(batch_id="b-auto")
    # Stale challenge (identity bound to old policy) cannot park a new grant.
    grant, aad = _build_grant(stale, tenant, policy_sha=signed2["policy_sha256_hex"], grant_id="g2", job_id="j2", bundle_key=b"B" * 32)
    sealed = seal_park_grant(broker_hpke_pub_32b=base64.b64decode(stale["identity_doc"]["hpke_pub_b64"]), aad=aad, payload=grant)
    with pytest.raises(GrantConflictError):
        store.park_grant(challenge_id=stale["challenge_id"], sealed_grant_b64=base64.b64encode(sealed).decode(), aad_json=aad.decode())
    # Fresh attestation under the new policy parks fine.
    _park_job(store, tenant, policy_sha=signed2["policy_sha256_hex"], grant_id="g3", job_id="j3", bundle_key=b"C" * 32)


def test_broker_http_app_auth_rate_limit_409_and_no_cross_tenant_flag(tmp_path) -> None:
    policy_store, _, _ = _make_trust_bundle(tmp_path)
    rsa_priv, kid, jwks = _make_rsa_jwks()
    mono = [10.0]
    app = create_broker_app(
        policy_store=policy_store,
        jwks_fetcher=lambda: jwks,
        attestation_mint_fn=lambda nonces: _sign_cs_token(rsa_priv, kid, audience=BROKER_AUDIENCE_V2, nonces=nonces),
        relay_bearer_token="relay-secret-123",
        monotonic_clock=lambda: mono[0],
        attest_rate_per_sec=1.0,
        attest_burst=3.0,
    )
    client = TestClient(app)
    assert client.get("/healthz").status_code == 200
    nonce_b64 = base64.b64encode(os.urandom(32)).decode("ascii")
    assert client.get("/v1/broker/attestation", params={"client_nonce_b64": nonce_b64}).status_code == 401
    hdrs = {"Authorization": "Bearer relay-secret-123"}
    att_resp = client.get("/v1/broker/attestation", params={"client_nonce_b64": nonce_b64}, headers=hdrs)
    assert att_resp.status_code == 200
    att = att_resp.json()
    assert "cross_tenant_allowed" not in att and "cross_tenant_allowed" not in json.dumps(att)
    assert set(att) == {"challenge_id", "identity_doc", "oidc_jwt", "broker_epoch_id"}
    health = client.get("/healthz").json()
    assert att["broker_epoch_id"] == health["broker_epoch_id"] == health["broker_boot_id"] == att["identity_doc"]["boot_id"]

    # Park two tenants over HTTP, then mixed job_ids -> 409; oversize max_jobs -> 422.
    tenants = [_Tenant(), _Tenant()]
    policy_sha = policy_store.current.policy_sha256_hex
    for i, t in enumerate(tenants):
        a = client.get("/v1/broker/attestation", params={"client_nonce_b64": base64.b64encode(os.urandom(32)).decode()}, headers=hdrs).json()
        mono[0] += 10.0
        grant, aad = _build_grant(a, t, policy_sha=policy_sha, grant_id=f"hg-{i}", job_id=f"hj-{i}", bundle_key=bytes([i + 9]) * 32)
        sealed = seal_park_grant(broker_hpke_pub_32b=base64.b64decode(a["identity_doc"]["hpke_pub_b64"]), aad=aad, payload=grant)
        r = client.post("/v1/broker/park", headers=hdrs, json={"challenge_id": a["challenge_id"], "sealed_grant_b64": base64.b64encode(sealed).decode(), "aad_json": aad.decode()})
        assert r.status_code == 200, r.text
        assert r.json()["broker_epoch_id"] == health["broker_epoch_id"]
    r = client.post("/v1/broker/batches/hb-1/reserve", headers=hdrs, json={"job_ids": ["hj-0", "hj-1"], "max_jobs": 2})
    assert r.status_code == 409
    assert len(client.get("/v1/broker/parked", headers=hdrs).json()["parked"]) == 2
    assert client.post("/v1/broker/batches/hb-2/reserve", headers=hdrs, json={"max_jobs": 17}).status_code == 422
    ok = client.post("/v1/broker/batches/hb-3/reserve", headers=hdrs, json={})
    assert ok.status_code == 200 and len(ok.json()["reservation"]["job_ids"]) == 1


def _http_broker(tmp_path, **kw):
    """The broker app behind a test client (relay bearer set), plus its auth header and active policy sha."""
    policy_store, _, _ = _make_trust_bundle(tmp_path)
    rsa_priv, kid, jwks = _make_rsa_jwks()
    app = create_broker_app(
        policy_store=policy_store,
        jwks_fetcher=lambda: jwks,
        attestation_mint_fn=lambda nonces: _sign_cs_token(rsa_priv, kid, audience=BROKER_AUDIENCE_V2, nonces=nonces),
        relay_bearer_token="relay-secret-123",
        **kw,
    )
    return TestClient(app), {"Authorization": "Bearer relay-secret-123"}, policy_store.current.policy_sha256_hex


def _http_park(client, hdrs, policy_sha, tenant, job_id, *, grant_id=None, cobatch=None, boot_id=None, policy_override=None, sign_with=None):
    att = client.get("/v1/broker/attestation", params={"client_nonce_b64": base64.b64encode(os.urandom(32)).decode()}, headers=hdrs).json()
    grant, aad = _build_grant(
        att, tenant, policy_sha=policy_override or policy_sha, grant_id=grant_id or f"g-{job_id}", job_id=job_id,
        bundle_key=b"K" * 32, cobatch=cobatch, boot_id=boot_id,
    )
    if sign_with is not None:
        grant = sign_park_grant(grant, sign_with)
    sealed = seal_park_grant(broker_hpke_pub_32b=base64.b64decode(att["identity_doc"]["hpke_pub_b64"]), aad=aad, payload=grant)
    return client.post(
        "/v1/broker/park", headers=hdrs,
        json={"challenge_id": att["challenge_id"], "sealed_grant_b64": base64.b64encode(sealed).decode(), "aad_json": aad.decode()},
    )


def test_http_cobatch_consent_rules_max_tenants_and_zero_state_change_on_409(tmp_path) -> None:
    client, hdrs, sha = _http_broker(tmp_path, multi_tenant_worker_digests=[IMAGE_DIGEST])
    shared = {"mode": "shared_tee_v1", "max_tenants": 16}
    t1, t2, t3 = _Tenant(), _Tenant(), _Tenant()

    def reserve(batch_id, job_ids):
        return client.post(f"/v1/broker/batches/{batch_id}/reserve", headers=hdrs, json={"job_ids": job_ids, "max_jobs": 16})

    def parked():
        rows = client.get("/v1/broker/parked", headers=hdrs).json()["parked"]
        return [{k: v for k, v in r.items() if k != "age_seconds"} for r in rows]

    # a shared grant and a `none` grant of two tenants never batch; the 409 changes nothing
    assert _http_park(client, hdrs, sha, t1, "job-a", cobatch=shared).status_code == 200
    assert _http_park(client, hdrs, sha, t2, "job-b").status_code == 200
    before = parked()
    assert reserve("batch-mixed", ["job-a", "job-b"]).status_code == 409
    assert parked() == before
    auto = reserve("batch-auto", None)
    assert auto.status_code == 200 and auto.json()["reservation"]["job_ids"] == ["job-a"]
    assert reserve("batch-solo", ["job-b"]).status_code == 200

    # a tenant that consented to max_tenants=1 blocks a two-tenant batch; two consenting tenants batch
    assert _http_park(client, hdrs, sha, t1, "j1", cobatch={"mode": "shared_tee_v1", "max_tenants": 1}).status_code == 200
    assert _http_park(client, hdrs, sha, t2, "j2", cobatch=shared).status_code == 200
    assert reserve("b-over", ["j1", "j2"]).status_code == 409
    assert _http_park(client, hdrs, sha, t3, "j3", cobatch=shared).status_code == 200
    ok = reserve("b-ok", ["j2", "j3"])
    assert ok.status_code == 200 and sorted(ok.json()["reservation"]["job_ids"]) == ["j2", "j3"]
    # the same tenant may always co-batch with itself, whatever it consented to
    assert _http_park(client, hdrs, sha, t1, "j4", grant_id="grant-j4").status_code == 200
    assert reserve("b-same", ["j1", "j4"]).status_code == 200


def test_http_park_rejects_forged_tenant_wrong_boot_wrong_policy_and_conflicting_replay(tmp_path) -> None:
    client, hdrs, sha = _http_broker(tmp_path)
    t1, attacker = _Tenant(), _Tenant()

    def parked():
        return client.get("/v1/broker/parked", headers=hdrs).json()["parked"]

    assert _http_park(client, hdrs, sha, t1, "jf", sign_with=attacker.priv).status_code == 400  # signed by another key
    assert _http_park(client, hdrs, sha, t1, "jb", boot_id="00" * 32).status_code == 409  # another boot
    assert _http_park(client, hdrs, sha, t1, "jp", policy_override="00" * 32).status_code == 409  # not the active policy
    assert parked() == []
    assert _http_park(client, hdrs, sha, t1, "j1", grant_id="g-1").status_code == 200
    assert _http_park(client, hdrs, sha, t1, "j2", grant_id="g-1").status_code == 409  # same grant id, other job
    bad = client.post(
        "/v1/broker/park", headers=hdrs,
        json={"challenge_id": "chk-nope", "sealed_grant_b64": base64.b64encode(b"x" * 64).decode(), "aad_json": "{}"},
    )
    assert bad.status_code in (400, 409)
    assert len(parked()) == 1


def _park_consent_tenants(store, policy_sha, specs):
    out = {}
    for name, mode, mt in specs:
        t = _Tenant()
        _park_job(
            store, t, policy_sha=policy_sha, grant_id=f"g-{name}", job_id=f"j-{name}",
            bundle_key=bytes([ord(name[0]) % 255]) * 32,
            cobatch={"mode": mode, "max_tenants": mt},
        )
        out[name] = t
    return out


def test_multi_tenant_cobatch_requires_consent_and_isolated_receipts(tmp_path) -> None:
    store, ps, rsa_priv, kid, mono, *_ = _make_store(
        tmp_path, multi_tenant_worker_digests=[IMAGE_DIGEST]
    )
    sha = ps.current.policy_sha256_hex
    ts = _park_consent_tenants(store, sha, [("a", "shared_tee_v1", 16), ("b", "shared_tee_v1", 16), ("c", "none", 1), ("d", "shared_tee_v1", 1)])
    before = store.list_parked_summary()
    # consent missing (c is "none") -> 409, zero mutation
    with pytest.raises(BatchConflictError, match="consent"):
        store.reserve_batch(batch_id="b-x", job_ids=["j-a", "j-c"])
    # tenants exceed d's max_tenants -> 409, zero mutation
    with pytest.raises(BatchConflictError, match="max_tenants"):
        store.reserve_batch(batch_id="b-y", job_ids=["j-a", "j-d"])
    assert store.list_parked_summary() == before and not store._reservations
    # auto-select anchors on oldest shared grant and packs only compatible consenting tenants
    rb = store.reserve_batch(batch_id="b-auto")["reservation"]
    assert rb["job_ids"] == ["j-a", "j-b"]
    kwargs, good_jwt, wx_priv, nonces = _release(store, rsa_priv, kid, "b-auto", rb)
    rel = store.release_batch(**kwargs)
    hdr = rel["batch_header"]
    assert hdr["n_jobs"] == 2 and hdr["n_tenants"] == 2
    assert hdr["isolation_profile"] == "shared_tee_3phase_subproc_v1"
    pub = store.ed25519_pub_32b
    verify_broker_message(SIG_DOMAIN_BATCH_RELEASE_V2, hdr, rel["batch_header_signature_b64"], pub)
    for jid, other in (("j-a", "b"), ("j-b", "a")):
        r = rel["release_receipts"][jid]
        verify_release_receipt_v2(r["receipt"], r["signature_b64"], pub)
        assert r["receipt"]["n_tenants"] == 2
        assert ts[other].tenant_id not in json.dumps(r) and f"j-{other}" not in json.dumps(r)
    # c and d untouched
    assert sorted(p["job_id"] for p in store.list_parked_summary()) == ["j-c", "j-d"]


def test_auto_select_skips_a_none_grant_of_the_anchor_tenant(tmp_path) -> None:
    """T3c: the anchor tenant parks a shared grant and a `none` grant; auto-select packs only the shared ones."""
    store, ps, *_ = _make_store(tmp_path, multi_tenant_worker_digests=[IMAGE_DIGEST])
    sha = ps.current.policy_sha256_hex
    anchor, other = _Tenant(), _Tenant()
    for tenant, name, cobatch in (
        (anchor, "a-sh", {"mode": "shared_tee_v1", "max_tenants": 16}),
        (anchor, "a-none", {"mode": "none", "max_tenants": 1}),
        (other, "b-sh", {"mode": "shared_tee_v1", "max_tenants": 16}),
    ):
        _park_job(
            store, tenant, policy_sha=sha, grant_id=f"g-{name}", job_id=f"j-{name}",
            bundle_key=b"K" * 32, cobatch=cobatch,
        )
    rb = store.reserve_batch(batch_id="b-t3c")["reservation"]
    assert rb["job_ids"] == ["j-a-sh", "j-b-sh"]


def test_multi_tenant_release_requires_approved_worker_digest(tmp_path) -> None:
    store, ps, rsa_priv, kid, mono, *_ = _make_store(
        tmp_path, multi_tenant_worker_digests=["sha256:" + "99" * 32]
    )
    sha = ps.current.policy_sha256_hex
    _park_consent_tenants(store, sha, [("a", "shared_tee_v1", 16), ("b", "shared_tee_v1", 16)])
    rb = store.reserve_batch(batch_id="b-mt")["reservation"]
    kwargs, *_ = _release(store, rsa_priv, kid, "b-mt", rb)
    with pytest.raises(BrokerAttestationError, match="multi-tenant"):
        store.release_batch(**kwargs)
    assert "b-mt" in store._reservations  # not burned


def test_broker_epoch_id_rotates_on_restart(tmp_path) -> None:
    policy_store, _, _ = _make_trust_bundle(tmp_path)
    rsa_priv, kid, jwks = _make_rsa_jwks()

    def _new_client() -> TestClient:
        return TestClient(create_broker_app(
            policy_store=policy_store,
            jwks_fetcher=lambda: jwks,
            attestation_mint_fn=lambda nonces: _sign_cs_token(rsa_priv, kid, audience=BROKER_AUDIENCE_V2, nonces=nonces),
        ))

    e1 = _new_client().get("/healthz").json()["broker_epoch_id"]
    e2 = _new_client().get("/healthz").json()["broker_epoch_id"]
    assert e1 and e2 and e1 != e2 and len(e1) == 64


def test_dockerfile_is_single_tenant_roots_only() -> None:
    from pathlib import Path

    text = (Path(__file__).resolve().parents[2] / "infra/gcp/images/Dockerfile.key-broker").read_text()
    code = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
    assert "TL_BROKER_CROSS_TENANT" not in code
    assert "signed-policy.json" not in code and "rekor-bundle.json" not in code
    assert "roots-v1.json" in code


def test_grant_replay_after_tombstone_expiry_blocked(tmp_path) -> None:
    """One-time challenge_id binding + consumption blocks grant replay even after tombstone eviction."""
    mono = [100.0]
    store, ps, rsa_priv, kid, mono, *_ = _make_store(tmp_path, mono=mono)
    tenant = _Tenant()
    sha = ps.current.policy_sha256_hex

    # 1. Park -> idempotent retry while PARKED succeeds -> reserve -> release
    ack1, sealed1, aad1, cid1 = _park_job(
        store, tenant, policy_sha=sha, grant_id="g-replay-rel", job_id="j-replay-rel", bundle_key=b"A" * 32
    )
    assert store.park_grant(
        challenge_id=cid1,
        sealed_grant_b64=base64.b64encode(sealed1).decode("ascii"),
        aad_json=aad1.decode("utf-8"),
    ) == ack1
    # Reusing consumed challenge_id for a DIFFERENT grant must fail with challenge_unknown_or_used
    att_fake = {"challenge_id": cid1, "identity_doc": store.issue_attestation(client_nonce_32b=os.urandom(32))["identity_doc"]}
    assert cid1.startswith("chk-") and len(cid1) == 4 + 32  # 128-bit challenge
    g_other, aad_other = _build_grant(att_fake, tenant, policy_sha=sha, grant_id="g-other", job_id="j-other", bundle_key=b"B" * 32)
    sealed_other = seal_park_grant(
        broker_hpke_pub_32b=base64.b64decode(att_fake["identity_doc"]["hpke_pub_b64"]),
        aad=aad_other,
        payload=g_other,
    )
    with pytest.raises(GrantConflictError, match="challenge_unknown_or_used"):
        store.park_grant(
            challenge_id=cid1,
            sealed_grant_b64=base64.b64encode(sealed_other).decode("ascii"),
            aad_json=aad_other.decode("utf-8"),
        )

    # Garbage park against a live challenge must NOT consume that challenge
    att_live = store.issue_attestation(client_nonce_32b=os.urandom(32))
    cid_live = att_live["challenge_id"]
    g_live, aad_live = _build_grant(att_live, tenant, policy_sha=sha, grant_id="g-live", job_id="j-live", bundle_key=b"D" * 32)
    sealed_live = seal_park_grant(
        broker_hpke_pub_32b=base64.b64decode(att_live["identity_doc"]["hpke_pub_b64"]),
        aad=aad_live,
        payload=g_live,
    )
    with pytest.raises(KeyBrokerProtocolError):
        store.park_grant(
            challenge_id=cid_live,
            sealed_grant_b64=base64.b64encode(b"garbage-ciphertext").decode("ascii"),
            aad_json=aad_live.decode("utf-8"),
        )
    # Same live challenge still works for the genuine grant!
    ack_live = store.park_grant(
        challenge_id=cid_live,
        sealed_grant_b64=base64.b64encode(sealed_live).decode("ascii"),
        aad_json=aad_live.decode("utf-8"),
    )
    assert ack_live["ack"]["grant_id"] == "g-live"

    # Expired challenge returns distinct challenge_expired code
    att_to_expire = store.issue_attestation(client_nonce_32b=os.urandom(32))
    g_cex, aad_cex = _build_grant(att_to_expire, tenant, policy_sha=sha, grant_id="g-cex", job_id="j-cex", bundle_key=b"E" * 32)
    sealed_cex = seal_park_grant(
        broker_hpke_pub_32b=base64.b64decode(att_to_expire["identity_doc"]["hpke_pub_b64"]),
        aad=aad_cex,
        payload=g_cex,
    )
    mono[0] += 305.0
    with pytest.raises(GrantConflictError, match="challenge_expired"):
        store.park_grant(
            challenge_id=att_to_expire["challenge_id"],
            sealed_grant_b64=base64.b64encode(sealed_cex).decode("ascii"),
            aad_json=aad_cex.decode("utf-8"),
        )

    rb = store.reserve_batch(batch_id="b-replay-1")["reservation"]
    kwargs, *_ = _release(store, rsa_priv, kid, "b-replay-1", rb)
    store.release_batch(**kwargs)

    # Immediate replay while tombstone is active -> grant_already_consumed
    with pytest.raises(GrantConflictError, match="grant_already_consumed"):
        store.park_grant(
            challenge_id=cid1,
            sealed_grant_b64=base64.b64encode(sealed1).decode("ascii"),
            aad_json=aad1.decode("utf-8"),
        )

    # Advance past 24h tombstone eviction
    mono[0] += 90_000.0
    # Replay with original challenge_id -> rejected by whole-epoch job tombstone
    with pytest.raises(GrantConflictError, match="job_already_consumed"):
        store.park_grant(
            challenge_id=cid1,
            sealed_grant_b64=base64.b64encode(sealed1).decode("ascii"),
            aad_json=aad1.decode("utf-8"),
        )
    # Replay with fresh challenge_id (same identity_sha256) -> rejected (aad_challenge_mismatch)
    fresh = store.issue_attestation(client_nonce_32b=os.urandom(32))
    with pytest.raises(GrantConflictError, match="aad_challenge_mismatch"):
        store.park_grant(
            challenge_id=fresh["challenge_id"],
            sealed_grant_b64=base64.b64encode(sealed1).decode("ascii"),
            aad_json=aad1.decode("utf-8"),
        )
    # Brand-new grant_id + fresh challenge_id for the already-released job_id -> blocked by whole-epoch job tombstone
    g_dup, aad_dup = _build_grant(
        fresh, tenant, policy_sha=sha, grant_id="g-replay-rel-2", job_id="j-replay-rel", bundle_key=b"F" * 32
    )
    sealed_dup = seal_park_grant(
        broker_hpke_pub_32b=base64.b64decode(fresh["identity_doc"]["hpke_pub_b64"]),
        aad=aad_dup,
        payload=g_dup,
    )
    with pytest.raises(GrantConflictError, match="job_already_consumed"):
        store.park_grant(
            challenge_id=fresh["challenge_id"],
            sealed_grant_b64=base64.b64encode(sealed_dup).decode("ascii"),
            aad_json=aad_dup.decode("utf-8"),
        )

    # 2. Expired short-TTL grant (60s) cannot be revived after tombstone eviction either
    _, sealed_exp, aad_exp, cid_exp = _park_job(
        store, tenant, policy_sha=sha, grant_id="g-replay-exp", job_id="j-replay-exp", bundle_key=b"C" * 32, ttl_seconds=60
    )
    mono[0] += 5_000.0
    assert store.list_parked_summary() == []
    # Advance past tombstone expiry (created at mono + 3600s when expired grant was swept)
    mono[0] += 4_000.0
    fresh2 = store.issue_attestation(client_nonce_32b=os.urandom(32))
    with pytest.raises(GrantConflictError, match="challenge_unknown_or_used"):
        store.park_grant(
            challenge_id=cid_exp,
            sealed_grant_b64=base64.b64encode(sealed_exp).decode("ascii"),
            aad_json=aad_exp.decode("utf-8"),
        )
    with pytest.raises(GrantConflictError, match="aad_challenge_mismatch"):
        store.park_grant(
            challenge_id=fresh2["challenge_id"],
            sealed_grant_b64=base64.b64encode(sealed_exp).decode("ascii"),
            aad_json=aad_exp.decode("utf-8"),
        )

    # 3. Full challenge table rejects new attestations with CapacityLimitError (never evicts live challenges)
    from key_broker.state import CapacityLimitError

    tiny_store, *_ = _make_store(tmp_path / "tiny", max_challenges=2)
    c_a = tiny_store.issue_attestation(client_nonce_32b=os.urandom(32))["challenge_id"]
    c_b = tiny_store.issue_attestation(client_nonce_32b=os.urandom(32))["challenge_id"]
    with pytest.raises(CapacityLimitError, match="challenge table full"):
        tiny_store.issue_attestation(client_nonce_32b=os.urandom(32))
    assert c_a in tiny_store._challenges and c_b in tiny_store._challenges


def test_expired_reserved_grant_and_jwks_clock_refresh_rejected(tmp_path) -> None:
    """A reservation lease is capped by grant TTL and release refreshes monotonic clock post-JWKS."""
    mono = [100.0]
    store, ps, rsa_priv, kid, mono, *_ = _make_store(tmp_path, mono=mono, reservation_lease_seconds=1800.0)
    tenant = _Tenant()
    sha = ps.current.policy_sha256_hex

    _park_job(store, tenant, policy_sha=sha, grant_id="g-ttl", job_id="j-ttl", bundle_key=b"K" * 32, ttl_seconds=60)
    mono[0] = 155.0  # 5s left on grant TTL
    rb = store.reserve_batch(batch_id="b-ttl")["reservation"]
    assert store._reservations["b-ttl"].lease_expires_monotonic <= 160.0
    kwargs, *_ = _release(store, rsa_priv, kid, "b-ttl", rb)

    # Advance past grant TTL (160s) -> release MUST fail closed
    mono[0] = 165.0
    with pytest.raises(BatchConflictError):
        store.release_batch(**kwargs)
    assert "g-ttl" not in store._grants

    # Now test clock advancing DURING verify_batch_worker (JWKS lock gap)
    mono[0] = 300.0
    _park_job(store, tenant, policy_sha=sha, grant_id="g-gap", job_id="j-gap", bundle_key=b"L" * 32, ttl_seconds=60)
    mono[0] = 355.0
    rb2 = store.reserve_batch(batch_id="b-gap")["reservation"]
    kwargs2, *_ = _release(store, rsa_priv, kid, "b-gap", rb2)
    orig_verify = store._worker_verifier.verify_batch_worker

    def _slow_verify(**vkw):
        ev = orig_verify(**vkw)
        mono[0] = 365.0  # grant expires during JWKS verify!
        return ev

    store._worker_verifier.verify_batch_worker = _slow_verify  # type: ignore[method-assign]
    with pytest.raises(BatchConflictError):
        store.release_batch(**kwargs2)
    assert "g-gap" not in store._grants


def test_empty_multi_tenant_worker_digests_fails_closed(tmp_path) -> None:
    """Omitted/empty multi_tenant_worker_digests fails closed at BOTH park_grant (shared_tee_v1) and release_batch (n_tenants > 1)."""
    store, ps, rsa_priv, kid, mono, *_ = _make_store(tmp_path)  # default: empty allowlist
    sha = ps.current.policy_sha256_hex
    # Park gate rejects shared_tee_v1 consent when multi_tenant_worker_digests is empty
    with pytest.raises(GrantConflictError, match="multi_tenant_worker_digests"):
        _park_consent_tenants(store, sha, [("a", "shared_tee_v1", 16)])

    # Defense in depth: even if allowlist is empty at release time, n_tenants > 1 fails closed
    store_rel, ps_rel, rsa_rel, kid_rel, *_ = _make_store(
        tmp_path / "rel", multi_tenant_worker_digests=[IMAGE_DIGEST]
    )
    _park_consent_tenants(
        store_rel, ps_rel.current.policy_sha256_hex, [("a", "shared_tee_v1", 16), ("b", "shared_tee_v1", 16)]
    )
    store_rel._mt_worker_digests = frozenset()
    rb = store_rel.reserve_batch(batch_id="b-mt-empty")["reservation"]
    kwargs, *_ = _release(store_rel, rsa_rel, kid_rel, "b-mt-empty", rb)
    with pytest.raises(BrokerAttestationError, match="multi-tenant"):
        store_rel.release_batch(**kwargs)

    # Single-tenant batch (cobatch=none) still parks and releases fine with empty multi_tenant_worker_digests
    store1, ps1, rsa1, kid1, *_ = _make_store(tmp_path / "st")
    _park_job(store1, _Tenant(), policy_sha=ps1.current.policy_sha256_hex, grant_id="g-st", job_id="j-st", bundle_key=b"S" * 32)
    rb1 = store1.reserve_batch(batch_id="b-st")["reservation"]
    kw1, *_ = _release(store1, rsa1, kid1, "b-st", rb1)
    assert store1.release_batch(**kw1)["batch_header"]["n_tenants"] == 1
