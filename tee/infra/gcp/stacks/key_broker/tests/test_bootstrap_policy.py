"""Offline tests for ``bootstrap_policy.py`` (mocked / in-process HTTP only, zero live network)."""
from __future__ import annotations

import base64
import json
import sys
from pathlib import Path
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

STACK_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(STACK_DIR))

import bootstrap_policy as bp  # noqa: E402
from key_broker.app import create_broker_app  # noqa: E402
from key_broker.protocol import BROKER_AUDIENCE_V2  # noqa: E402
from key_broker.verifier import CONFIDENTIAL_SPACE_ISSUER, BrokerPolicyStore  # noqa: E402
from tee.verify import release_sign  # noqa: E402

NOW = 1_800_000_000
IMAGE = "sha256:" + "11" * 32
WEIGHTS = "sha256:" + "22" * 32
TOKEN = "relay-secret-xyz"
URL = "https://broker.test"


def _material(tmp_path, *, version: int = 1, rekor_subject: str | None = None, sigs: int = 2):
    keys_dir = tmp_path / f"keys{version}"
    root_keys = release_sign.load_or_create_mac_root_keys(keys_dir)
    log = release_sign.load_or_create_staging_rekor_log(keys_dir)
    policy = release_sign.build_mac_release_policy(
        policy_version=version, issued_at=NOW - 100, expires_at=NOW + 86_400, min_swversion=261100,
        allowed_zone_prefixes=["us-"], project_id="byblios-test",
        service_account="tl-teegen-worker@byblios-test.iam.gserviceaccount.com",
        allowed_image_digests=[IMAGE], allowed_weights_hashes=[WEIGHTS],
    )
    signed = release_sign.sign_mac_release_policy(policy, root_keys[:sigs])
    subject = rekor_subject or signed["policy_sha256_hex"]
    entry = json.dumps(
        {"apiVersion": "0.0.1", "kind": "hashedrekord",
         "spec": {"data": {"hash": {"algorithm": "sha256", "value": subject}}}}, sort_keys=True,
    ).encode()
    bundle = release_sign.build_mac_rekor_inclusion_bundle(
        rekor_log=log, entry_bytes=entry, log_index=0, tree_size=1
    )
    roots = release_sign.build_mac_root_trust_anchor(
        root_keys=root_keys, rekor_logs=[log], min_policy_version=1, signature_threshold=2
    )
    return roots, signed, bundle


def _broker_client(roots) -> tuple[TestClient, BrokerPolicyStore]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = priv.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )

    def mint(nonces: list[str]) -> str:
        return jwt.encode(
            {"iss": CONFIDENTIAL_SPACE_ISSUER, "aud": BROKER_AUDIENCE_V2, "iat": NOW, "exp": NOW + 600,
             "eat_nonce": nonces},
            pem, algorithm="RS256", headers={"kid": "k"},
        )

    store = BrokerPolicyStore(roots_doc=roots, clock=lambda: float(NOW))  # roots-only: fail closed
    app = create_broker_app(
        policy_store=store, attestation_mint_fn=mint, relay_bearer_token=TOKEN,
        wall_clock=lambda: float(NOW),
    )
    return TestClient(app, base_url=URL), store


def test_end_to_end_against_real_broker_app(tmp_path) -> None:
    roots, signed, bundle = _material(tmp_path)
    client, store = _broker_client(roots)
    # Fail closed before bootstrap.
    nonce = base64.b64encode(b"\x01" * 32).decode()
    hdr = {"Authorization": f"Bearer {TOKEN}"}
    assert client.get("/v1/broker/attestation", params={"client_nonce_b64": nonce}, headers=hdr).status_code == 503
    report = bp.bootstrap(
        broker_url=URL, roots_doc=roots, signed_policy=signed, rekor_bundle=bundle,
        relay_token=TOKEN, client=client, now=NOW,
    )
    assert report["ok"] and report["policy_version"] == 1
    assert report["policy_sha256_hex"] == signed["policy_sha256_hex"] == store.current.policy_sha256_hex
    assert len(report["expected_eat_nonces"]) == 2 and len(report["broker_boot_id"]) == 64


def _recording_client(handler) -> tuple[httpx.Client, list[httpx.Request]]:
    seen: list[httpx.Request] = []

    def wrapped(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return handler(req)

    return httpx.Client(transport=httpx.MockTransport(wrapped)), seen


@pytest.mark.parametrize("mode", ["one_sig", "image_subject", "expired"])
def test_local_verification_failures_send_nothing(tmp_path, mode) -> None:
    kw: dict[str, Any] = {}
    if mode == "one_sig":
        kw["sigs"] = 1
    if mode == "image_subject":
        kw["rekor_subject"] = IMAGE.split(":", 1)[1]
    roots, signed, bundle = _material(tmp_path, **kw)
    client, seen = _recording_client(lambda r: httpx.Response(200, json={}))
    with pytest.raises(bp.BootstrapError) as ei:
        bp.bootstrap(
            broker_url=URL, roots_doc=roots, signed_policy=signed, rekor_bundle=bundle,
            relay_token=TOKEN, client=client, now=NOW + (10 * 86_400 if mode == "expired" else 0),
        )
    assert ei.value.code == bp.EXIT_LOCAL_VERIFY
    assert seen == []  # nothing left the machine


def test_tampered_payload_sha_and_wrong_declared_sha(tmp_path) -> None:
    roots, signed, bundle = _material(tmp_path)
    bad = dict(signed, policy_sha256_hex="00" * 32)
    client, seen = _recording_client(lambda r: httpx.Response(200, json={}))
    with pytest.raises(bp.BootstrapError) as ei:
        bp.bootstrap(broker_url=URL, roots_doc=roots, signed_policy=bad, rekor_bundle=bundle,
                     relay_token=TOKEN, client=client, now=NOW)
    assert ei.value.code == bp.EXIT_LOCAL_VERIFY and not seen


def test_unauthorized_push_and_unsafe_url(tmp_path) -> None:
    roots, signed, bundle = _material(tmp_path)
    broker, _ = _broker_client(roots)
    with pytest.raises(bp.BootstrapError) as ei:
        bp.bootstrap(broker_url=URL, roots_doc=roots, signed_policy=signed, rekor_bundle=bundle,
                     relay_token="wrong", client=broker, now=NOW)
    assert ei.value.code == bp.EXIT_PUSH
    with pytest.raises(bp.BootstrapError) as ei2:
        bp.bootstrap(broker_url="http://broker.example", roots_doc=roots, signed_policy=signed,
                     rekor_bundle=bundle, relay_token=TOKEN, now=NOW)
    assert ei2.value.code == bp.EXIT_USAGE


def test_broker_ack_or_attestation_mismatch_is_detected(tmp_path) -> None:
    roots, signed, bundle = _material(tmp_path)
    sha = signed["policy_sha256_hex"]
    # 1) broker acknowledges a different policy.
    c1, _ = _recording_client(lambda r: httpx.Response(200, json={"policy_sha256_hex": "ab" * 32, "policy_version": 1}))
    with pytest.raises(bp.BootstrapError) as e1:
        bp.bootstrap(broker_url=URL, roots_doc=roots, signed_policy=signed, rekor_bundle=bundle,
                     relay_token=TOKEN, client=c1, now=NOW)
    assert e1.value.code == bp.EXIT_ATTEST

    # 2) ack ok but attested identity reports a stale policy (rollback after reboot).
    real, _ = _broker_client(roots)

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/healthz":
            return httpx.Response(200, json=real.get("/healthz").json())
        if req.method == "POST":
            return httpx.Response(200, json={"policy_sha256_hex": sha, "policy_version": 1})
        resp = real.post("/v1/broker/policy", headers={"Authorization": f"Bearer {TOKEN}"},
                         json={"signed_policy": signed, "rekor_bundle": bundle})
        assert resp.status_code == 200
        att = real.get("/v1/broker/attestation", params=dict(req.url.params),
                       headers={"Authorization": f"Bearer {TOKEN}"}).json()
        att["identity_doc"] = dict(att["identity_doc"], active_policy_version=99)
        return httpx.Response(200, json=att)

    c2, _ = _recording_client(handler)
    with pytest.raises(bp.BootstrapError) as e2:
        bp.bootstrap(broker_url=URL, roots_doc=roots, signed_policy=signed, rekor_bundle=bundle,
                     relay_token=TOKEN, client=c2, now=NOW)
    assert e2.value.code == bp.EXIT_ATTEST


def test_cli_requires_token_and_prints_report(tmp_path, monkeypatch, capsys) -> None:
    roots, signed, bundle = _material(tmp_path)
    for name, doc in (("roots.json", roots), ("policy.json", signed), ("rekor.json", bundle)):
        (tmp_path / name).write_text(json.dumps(doc))
    base = ["--broker-url", URL, "--roots", str(tmp_path / "roots.json"),
            "--signed-policy", str(tmp_path / "policy.json"), "--rekor-bundle", str(tmp_path / "rekor.json"),
            "--now", str(NOW)]
    monkeypatch.delenv("TL_BROKER_RELAY_TOKEN", raising=False)
    assert bp.main(base) == bp.EXIT_USAGE
    monkeypatch.setenv("TL_BROKER_RELAY_TOKEN", TOKEN)
    client, _ = _broker_client(roots)
    assert bp.main(base, client=client) == bp.EXIT_OK
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True and out["policy_sha256_hex"] == signed["policy_sha256_hex"]
    assert TOKEN not in json.dumps(out)


def test_bootstrap_custom_path_prefix_via_scheduler_relay(tmp_path) -> None:
    roots, signed, bundle = _material(tmp_path)
    real, _ = _broker_client(roots)
    seen_paths: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen_paths.append(req.url.path)
        assert req.url.path.startswith("/v1/teegen/broker/")
        upstream_path = "/healthz" if req.url.path.endswith("/broker/health") else "/v1" + req.url.path[len("/v1/teegen"):]
        if req.method == "POST":
            r = real.post(upstream_path, headers=dict(req.headers), content=req.read())
        else:
            r = real.get(upstream_path, headers=dict(req.headers), params=dict(req.url.params))
        return httpx.Response(r.status_code, json=r.json())

    client, _ = _recording_client(handler)
    rep = bp.bootstrap(
        broker_url=URL,
        roots_doc=roots,
        signed_policy=signed,
        rekor_bundle=bundle,
        relay_token=TOKEN,
        client=client,
        now=NOW,
        path_prefix="/v1/teegen",
    )
    assert rep["ok"] is True
    assert seen_paths == ["/v1/teegen/broker/health", "/v1/teegen/broker/policy", "/v1/teegen/broker/attestation"]


def test_bootstrap_idempotent_when_400_repush_matches_attested_policy(tmp_path) -> None:
    roots, signed, bundle = _material(tmp_path)
    real, _ = _broker_client(roots)

    def handler(req: httpx.Request) -> httpx.Response:
        if req.method == "POST":
            # First push into broker so attestation reflects active policy, then simulate 400 on re-push.
            r = real.post(req.url.path, headers=dict(req.headers), content=req.read())
            assert r.status_code == 200
            return httpx.Response(400, json={"detail": "policy_version too low"})
        r = real.get(req.url.path, headers=dict(req.headers), params=dict(req.url.params))
        return httpx.Response(r.status_code, json=r.json())

    client, _ = _recording_client(handler)
    rep = bp.bootstrap(
        broker_url=URL,
        roots_doc=roots,
        signed_policy=signed,
        rekor_bundle=bundle,
        relay_token=TOKEN,
        client=client,
        now=NOW,
    )
    assert rep["ok"] is True
    assert rep["already_active"] is True
    assert rep["policy_version"] == 1


def test_bootstrap_refuses_rotation_when_queue_nonempty_unless_force(tmp_path) -> None:
    """Refuse policy rotation when parked_count or reserved_count > 0 unless --force."""
    roots, signed, bundle = _material(tmp_path)
    real, _ = _broker_client(roots)
    post_called = {"n": 0}

    def busy_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/healthz":
            return httpx.Response(
                200,
                json={
                    "status": "ok",
                    "policy_loaded": True,
                    "active_policy_sha256": "00" * 32,
                    "active_policy_version": 0,
                    "parked_count": 2,
                    "reserved_count": 0,
                },
            )
        post_called["n"] += 1
        if req.method == "POST":
            r = real.post(req.url.path, headers=dict(req.headers), content=req.read())
        else:
            r = real.get(req.url.path, headers=dict(req.headers), params=dict(req.url.params))
        return httpx.Response(r.status_code, json=r.json())

    client_busy, _ = _recording_client(busy_handler)
    with pytest.raises(bp.BootstrapError) as exc_info:
        bp.bootstrap(
            broker_url=URL,
            roots_doc=roots,
            signed_policy=signed,
            rekor_bundle=bundle,
            relay_token=TOKEN,
            client=client_busy,
            now=NOW,
        )
    assert exc_info.value.code == bp.EXIT_USAGE
    assert "parked" in str(exc_info.value)
    assert post_called["n"] == 0

    # --force overrides queue-drain refusal and pushes the new policy.
    rep = bp.bootstrap(
        broker_url=URL,
        roots_doc=roots,
        signed_policy=signed,
        rekor_bundle=bundle,
        relay_token=TOKEN,
        client=client_busy,
        now=NOW,
        force=True,
    )
    assert rep["ok"] is True
    assert post_called["n"] >= 1

    # Same policy SHA re-push is allowed even when parked_count > 0.
    def same_sha_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/healthz":
            return httpx.Response(
                200,
                json={
                    "status": "ok",
                    "policy_loaded": True,
                    "active_policy_sha256": signed["policy_sha256_hex"],
                    "active_policy_version": 1,
                    "parked_count": 3,
                    "reserved_count": 1,
                },
            )
        if req.method == "POST":
            r = real.post(req.url.path, headers=dict(req.headers), content=req.read())
        else:
            r = real.get(req.url.path, headers=dict(req.headers), params=dict(req.url.params))
        return httpx.Response(r.status_code, json=r.json())

    client_same, _ = _recording_client(same_sha_handler)
    rep_same = bp.bootstrap(
        broker_url=URL,
        roots_doc=roots,
        signed_policy=signed,
        rekor_bundle=bundle,
        relay_token=TOKEN,
        client=client_same,
        now=NOW,
    )
    assert rep_same["ok"] is True


