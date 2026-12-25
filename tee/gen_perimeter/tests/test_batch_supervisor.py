"""End-to-end & unit tests for batch_supervisor concurrent execution against the scheduler (tee/scheduler) and the shipped key broker."""
from __future__ import annotations

import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
from typing import Any

import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from fastapi.testclient import TestClient

from gen_perimeter.batch_supervisor import (
    BatchSupervisorError,
    _assert_local_vllm_uds_only,
    _JobScopedVLLMProxy,
    _scrape_vllm_prefix_cache_metrics,
    discover_batch_target,
    run_batch_supervisor,
)
from gen_perimeter.decryptor import directory_digest_sha256
from gen_perimeter.protocol import (
    artifact_member_aad,
    canonical_json,
    generate_ed25519_keypair,
    generate_x25519_keypair,
    open_artifact_member,
    unwrap_artifact_keys,
    verify_manifest_signature,
)
from gen_perimeter.vllm_launcher import VLLMLaunchConfig, build_vllm_command
from key_broker.app import create_broker_app
from key_broker.protocol import (
    BATCH_WORKER_AUDIENCE,
    BROKER_AUDIENCE_V2,
    SIG_DOMAIN_PARK_ACK,
    ParkGrantPayload,
    broker_identity_sha256_hex,
    compute_broker_eat_nonces_v2,
    park_grant_aad,
    seal_park_grant,
    sign_park_grant,
    verify_broker_message,
    verify_release_receipt_v2,
)
from key_broker.verifier import CONFIDENTIAL_SPACE_ISSUER, BrokerPolicyStore
from scheduler_peer import SchedulerPeer, TestClientTransport
from tee.verify import release_sign

NOW = 1_800_000_000
IMAGE_DIGEST = "sha256:" + "aa" * 32


def _setup_runtime_weights(tmp_path: Path) -> tuple[Path, Path, str, str]:
    weights = tmp_path / "weights"
    base = weights / "base"
    first = weights / "adapters" / "adapter_a"
    second = weights / "adapters" / "adapter_b"
    base.mkdir(parents=True)
    first.mkdir(parents=True)
    second.mkdir(parents=True)
    (base / "config.json").write_text('{"model_type":"qwen4"}', encoding="utf-8")
    (base / "model.safetensors").write_bytes(b"QWEN4_WEIGHTS")
    (first / "adapter_model.safetensors").write_bytes(b"A")
    (second / "adapter_model.safetensors").write_bytes(b"B")

    weights_hash = directory_digest_sha256(weights)
    manifest = {
        "schema_version": "threadline-runtime-manifest-v1",
        "model_family": "qwen4_multilora",
        "image_digest": IMAGE_DIGEST,
        "weights_hash": weights_hash,
    }
    manifest_path = tmp_path / "runtime-manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    return manifest_path, weights, weights_hash, IMAGE_DIGEST


def test_job_scoped_vllm_proxy_enforces_allowlist_and_budget(tmp_path: Path) -> None:
    seen_req_ids: list[str] = []
    seen_salts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "qwen4-r1-fp8"}]})
        if request.url.path == "/v1/chat/completions":
            seen_req_ids.append(request.headers.get("x-request-id", ""))
            body = json.loads(request.content.decode("utf-8"))
            seen_salts.append(body.get("cache_salt", ""))
            return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})
        return httpx.Response(500)

    sock = tmp_path / "job.sock"
    proxy = _JobScopedVLLMProxy(
        job_id="job-alice",
        socket_path=sock,
        upstream_transport=httpx.MockTransport(handler),
        max_request_bytes=256,
        max_total_requests=3,
    )
    proxy.start()
    try:
        with httpx.Client(transport=httpx.HTTPTransport(uds=str(proxy.socket_path)), base_url="http://localhost") as c:
            assert c.get("/v1/models").status_code == 200
            assert c.get("/metrics").status_code == 403
            assert c.post("/v1/completions", json={"prompt": "hi"}).status_code == 403
            assert c.post("/v1/chat/completions", content=b"{not-json").status_code == 400
            assert c.post("/v1/chat/completions", json={"model": "x", "cache_salt": "attacker-spoof"}).status_code == 200
            assert c.post("/v1/chat/completions", content=b"x" * 300).status_code == 413
            assert c.post("/v1/chat/completions", json={"model": "x"}).status_code == 429
        assert len(seen_req_ids) == 1
        assert seen_req_ids[0].startswith("tl-job-alice-")
        assert seen_salts == [proxy.cache_salt]
        assert proxy.cache_salt and "attacker-spoof" not in seen_salts
    finally:
        proxy.close()


def test_batch_mode_enables_salted_prefix_caching_and_discovers_metadata() -> None:
    cfg = VLLMLaunchConfig.for_qwen4_multilora(
        base_model_path="/opt/models/base",
        adapters={"adapter_a": "/opt/models/adapter_a", "adapter_b": "/opt/models/adapter_b"},
        enable_prefix_caching=True,
        max_num_seqs=64,
    )
    cmd = build_vllm_command(cfg)
    assert "--enable-prefix-caching" in cmd
    assert "--no-enable-prefix-caching" not in cmd
    assert "--prefix-caching-hash-algo" in cmd
    idx = cmd.index("--prefix-caching-hash-algo")
    assert cmd[idx + 1] == "sha256"

    def meta_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/computeMetadata/v1/instance/attributes/tl-batch-id":
            return httpx.Response(200, text="batch-999")
        if request.url.path == "/computeMetadata/v1/instance/attributes/tl-scheduler-url":
            return httpx.Response(200, text="https://sched.example.run.app")
        return httpx.Response(404)

    res = discover_batch_target(metadata_transport=httpx.MockTransport(meta_handler))
    assert res == ("batch-999", "https://sched.example.run.app")


def _run_two_user_brokered_batch(
    tmp_path: Path,
    *,
    fail_tenant: str | None = None,
    simulate_token_expiry: bool = False,
    custom_canary: str | None = None,
    tenants: tuple[str, ...] = ("tenant-alice", "tenant-bob"),
    allow_multi_tenant: bool = True,
) -> dict[str, Any] | None:
    """Shared E2E harness (default 2 consented tenants) supporting full success and partial failure."""
    manifest_path, weights_dir, weights_hash, img_digest = _setup_runtime_weights(tmp_path)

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
        allowed_image_digests=[img_digest],
        allowed_weights_hashes=[weights_hash],
    )
    signed_policy = release_sign.sign_mac_release_policy(policy, root_keys[:2])
    rekor_entry = json.dumps(
        {
            "apiVersion": "0.0.1",
            "kind": "hashedrekord",
            "spec": {"data": {"hash": {"algorithm": "sha256", "value": signed_policy["policy_sha256_hex"]}, "image_digest": img_digest}},
        },
        sort_keys=True,
    ).encode("utf-8")
    rekor_bundle = release_sign.build_mac_rekor_inclusion_bundle(
        rekor_log=rekor_log,
        entry_bytes=rekor_entry,
        log_index=0,
        tree_size=1,
    )
    roots_v1 = release_sign.build_mac_root_trust_anchor(
        root_keys=root_keys,
        rekor_logs=[rekor_log],
        min_policy_version=1,
        signature_threshold=2,
    )

    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    kid = "cs-e2e-kid"
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(rsa_priv.public_key()))
    jwk.update({"kid": kid, "alg": "RS256", "use": "sig"})
    jwks = {"keys": [jwk]}
    rsa_pem = rsa_priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )

    def _mint_cs(audience: str, nonces: list[str]) -> str:
        claims = {
            "iss": CONFIDENTIAL_SPACE_ISSUER,
            "aud": audience,
            "iat": NOW - 5,
            "nbf": NOW - 5,
            "exp": NOW + 600,
            "hwmodel": "GCP_INTEL_TDX",
            "swname": "CONFIDENTIAL_SPACE",
            "swversion": [261100],
            "dbgstat": "disabled-since-boot",
            "secboot": True,
            "eat_nonce": nonces,
            "google_service_accounts": ["tl-teegen-worker@example-project.iam.gserviceaccount.com"],
            "submods": {
                "container": {
                    "image_digest": img_digest,
                    "cmd_override": [],
                    "env_override": {},
                },
                "confidential_space": {
                    "support_attributes": ["STABLE"],
                    "monitoring_enabled": {"memory": False},
                },
                "gce": {"project_id": "example-project", "zone": "us-central1-a", "instance_id": "1234567890123456789"},
                "nvidia_gpu": {
                    "cc_mode": "ON",
                    "cc_feature": "SPT",
                    "gpus": [{"hwmodel": "GCP_NVIDIA_H100"}],
                },
            },
        }
        return jwt.encode(claims, rsa_pem, algorithm="RS256", headers={"kid": kid})

    policy_store = BrokerPolicyStore(
        roots_doc=roots_v1,
        initial_signed_policy=signed_policy,
        initial_rekor_bundle=rekor_bundle,
        clock=lambda: float(NOW),
    )
    broker_app = create_broker_app(
        policy_store=policy_store,
        jwks_fetcher=lambda: jwks,
        attestation_mint_fn=lambda nonces: _mint_cs(BROKER_AUDIENCE_V2, nonces),
        relay_bearer_token="relay-tok",
        wall_clock=lambda: float(NOW),
        multi_tenant_worker_digests=[img_digest],
    )
    broker_tc = TestClient(broker_app)

    peer = SchedulerPeer(broker_tc, relay_token="relay-tok", now=NOW)
    sched_tc = peer.http

    # ---- Step A: Two sleeping Macs encrypt, upload, and park their grants ----
    tenant_state: dict[str, dict[str, Any]] = {}

    tenant_names = tuple(tenants)
    tenant_keys = {n: generate_ed25519_keypair() for n in tenant_names}
    tenant_ids: dict[str, str] = {n: hashlib.sha256(tenant_keys[n][1]).hexdigest() for n in tenant_names}
    for idx, tenant in enumerate(tenant_names):
        mac_hdrs = peer.mac(tenant)
        export_priv, export_pub = generate_x25519_keypair()
        bundle_key = os.urandom(32)
        canary_suffix = f" {custom_canary}" if custom_canary else ""
        record = {"owner_name": f"Owner {tenant}", "time_zone": "America/Chicago"}
        if idx == 0:
            record["owner_birth_year"] = 1987
        jsonl = (
            json.dumps({"stream": "meta", "record": record})
            + "\n"
            + json.dumps({"stream": "chat", "text": f"hello from {tenant}{canary_suffix}"})
            + "\n"
        ).encode("utf-8")
        gz_pt = gzip.compress(jsonl)
        nonce = os.urandom(12)
        sealed_bundle = nonce + ChaCha20Poly1305(bundle_key).encrypt(nonce, gz_pt, b"")
        ct_sha = hashlib.sha256(sealed_bundle).hexdigest()
        in_manifest_sha = hashlib.sha256(canonical_json({"b0": ct_sha})).hexdigest()

        # 1. Create brokered job
        cj = sched_tc.post(
            "/v1/teegen/jobs",
            headers=mac_hdrs,
            json={
                "tenant_id": tenant_ids[tenant],
                "seq": 1,
                "prev_manifest_hash": None,
                "input_manifest_sha256": in_manifest_sha,
                "bundle_ids": ["b0"],
                "client_nonce_b64": base64.b64encode(os.urandom(32)).decode("ascii"),
                "mode": "brokered",
            },
        ).json()
        jid = cj["job_id"]
        assert cj["mode"] == "brokered"

        # 2. Upload ciphertext bundle (must NOT launch a VM: only parked work does)
        vms_before = len(peer.launcher.created)
        assert (
            sched_tc.put(
                f"/v1/teegen/jobs/{jid}/bundles/b0",
                headers={**mac_hdrs, "X-Bundle-SHA256": ct_sha},
                content=sealed_bundle,
            ).status_code
            == 200
        )
        assert len(peer.launcher.created) == vms_before

        # 3. Verify Key-Broker TDX attestation & park single-attempt grant (v2, tenant-signed)
        mac_nonce = os.urandom(32)
        b_att = sched_tc.get(
            "/v1/teegen/broker/attestation",
            params={"client_nonce_b64": base64.b64encode(mac_nonce).decode("ascii")},
            headers=mac_hdrs,
        ).json()
        ident = b_att["identity_doc"]
        broker_ed_pub = base64.b64decode(ident["sign_pub_b64"])
        exp_b_nonces = compute_broker_eat_nonces_v2(client_nonce_32b=mac_nonce, identity_doc=ident)
        assert jwt.decode(b_att["oidc_jwt"], options={"verify_signature": False})["eat_nonce"] == exp_b_nonces

        ident_sha = broker_identity_sha256_hex(ident)
        tenant_priv, tenant_pub = tenant_keys[tenant]
        tenant_id = tenant_ids[tenant]
        cob = {"mode": "shared_tee_v1", "max_tenants": 16}  # the scheduler refuses solo (cobatch none) grants; one tenant is a shared batch of one
        grant_id = f"grant-{idx}-{jid}"
        grant = sign_park_grant(
            ParkGrantPayload(
                grant_id=grant_id,
                tenant_id=tenant_id,
                job_id=jid,
                seq=1,
                prev_manifest_hash=None,
                input_manifest_sha256=in_manifest_sha,
                bundle_keys={"b0": bundle_key},
                prior_state_key=None,
                client_export_pubkey=export_pub,
                broker_boot_id=ident["boot_id"],
                approved_worker_policy_sha256=signed_policy["policy_sha256_hex"],
                allowed_worker_image_digests=(img_digest,),
                allowed_worker_weights_hashes=(weights_hash,),
                ttl_seconds=3600,
                max_attempts=1,
                tenant_pub=tenant_pub,
                broker_identity_sha256=ident_sha,
                cobatch_mode=cob["mode"],
                cobatch_max_tenants=cob["max_tenants"],
                challenge_id=b_att["challenge_id"],
            ),
            tenant_priv,
        )
        aad = park_grant_aad(
            grant_id=grant_id,
            broker_boot_id=ident["boot_id"],
            broker_identity_sha256=ident_sha,
            challenge_id=b_att["challenge_id"],
            tenant_id=tenant_id,
            job_id=jid,
            approved_worker_policy_sha256=signed_policy["policy_sha256_hex"],
            cobatch=cob,
        )
        sealed_grant = seal_park_grant(
            broker_hpke_pub_32b=base64.b64decode(ident["hpke_pub_b64"]),
            aad=aad,
            payload=grant,
        )
        park_res = sched_tc.post(
            f"/v1/teegen/jobs/{jid}/broker-park",
            headers=mac_hdrs,
            json={
                "grant_id": grant_id,
                "challenge_id": b_att["challenge_id"],
                "sealed_grant_b64": base64.b64encode(sealed_grant).decode("ascii"),
                "aad_json": aad.decode("utf-8"),
            },
        ).json()
        verify_broker_message(
            SIG_DOMAIN_PARK_ACK,
            park_res["park_ack"]["ack"],
            park_res["park_ack"]["signature_b64"],
            broker_ed_pub,
        )

        tenant_state[tenant] = {
            "job_id": jid,
            "export_priv": export_priv,
            "broker_ed_pub": broker_ed_pub,
            "grant_id": grant_id,
        }

    assert len(peer.launcher.created) == 1  # one warm VM for all parked work
    claim = peer.claim_batch()
    launched_batch_id = claim["batch_id"]
    assert sorted(claim["job_ids"]) == sorted(info["job_id"] for info in tenant_state.values())

    # ---- Step B: the H100 BatchSupervisor runs every tenant concurrently ----
    proxy_calls: dict[str, int] = {}
    seen_salts: set[str] = set()

    def fake_vllm_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "qwen4-r1-fp8"}]})
        if request.url.path == "/metrics":
            return httpx.Response(
                200,
                text=(
                    "# HELP vllm:prefix_cache_hits_total Hits\n"
                    'vllm:prefix_cache_hits_total{engine="0",model_name="qwen4-r1-fp8"} 640.0\n'
                    'vllm:prefix_cache_queries_total{engine="0",model_name="qwen4-r1-fp8"} 1000.0\n'
                ),
            )
        if request.url.path == "/v1/chat/completions":
            rid = request.headers.get("x-request-id", "")
            if rid:  # a job's proxy stamps a request id; the supervisor's own start-up cache probe does not
                proxy_calls[rid] = proxy_calls.get(rid, 0) + 1
            body = json.loads(request.content.decode("utf-8"))
            salt = body.get("cache_salt")
            if isinstance(salt, str) and salt:
                seen_salts.add(salt)
            return httpx.Response(
                200,
                json={
                    "choices": [{"message": {"content": "{}"}}],
                    "usage": {
                        "prompt_tokens": 1000,
                        "completion_tokens": 120,
                        "prompt_tokens_details": {"cached_tokens": 600},
                    },
                },
            )
        return httpx.Response(404)

    def fake_extract(*, uploads_dir: Path, work_dir: Path, owner_config, provider, **_kwargs):
        # Phase 2 MUST NEVER see .sealer_sign.key anywhere on disk under batch_work_dir!
        assert list(batch_work_dir.rglob(".sealer_sign.key")) == []
        # Prove each job receives its own isolated decrypted uploads & UDS proxy!
        staged = sorted(uploads_dir.glob("upload-*.jsonl"))
        assert len(staged) == 1
        txt = staged[0].read_text(encoding="utf-8")
        assert owner_config.owner_name in txt
        assert owner_config.owner_birth_year == (1987 if owner_config.owner_name == f"Owner {tenant_names[0]}" else None)
        # Verify the child reaches vLLM strictly through its per-job authenticated UDS proxy transport,
        # and an unauthenticated client on the same socket is rejected with 401.
        with httpx.Client(transport=provider.transport._transport, base_url="http://localhost") as unauth_pc:
            assert unauth_pc.get("/v1/models").status_code == 401
        assert provider.transport._client.get("/v1/models").status_code == 200
        assert provider.transport._client.post("/v1/chat/completions", json={"model": "qwen4-r1-fp8"}).status_code == 200
        assert provider.transport._client.get("/metrics").status_code == 403

        if fail_tenant is not None and owner_config.owner_name == f"Owner {fail_tenant}":
            raise RuntimeError(f"simulated secret extraction error SECRET_PII_DO_NOT_ECHO {custom_canary or ''}")

        out_dir = Path(work_dir) / "out"
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "graph.db").write_bytes(f"SQLITE_DB_FOR_{owner_config.owner_name}".encode("utf-8"))
        (out_dir / "graph-state.json").write_text(
            json.dumps({"owner": owner_config.owner_name}), encoding="utf-8"
        )
        return type("_FakeExtractResult", (), {"out_dir": out_dir})()

    import os as _os

    batch_work_dir = tmp_path / "batch_work"
    _os.environ.pop("TL_SCHEDULER_BEARER_TOKEN", None)
    peer.worker_tokens.update({"tok-initial", "tok-refreshed"})
    token_calls = 0
    seen_worker_auth: list[tuple[str, str]] = []
    returned_401_once = False

    def _meta_handler(request: httpx.Request) -> httpx.Response:
        nonlocal token_calls
        if "/instance/service-accounts/default/identity" in str(request.url):
            token_calls += 1
            if token_calls <= 3:
                return httpx.Response(200, text="tok-initial")
            if token_calls == 4 and simulate_token_expiry:
                return httpx.Response(200, text="tok-expired")
            return httpx.Response(200, text="tok-refreshed")
        return httpx.Response(404)

    class _TokenCheckingBridgeTransport(httpx.BaseTransport):
        def handle_request(self, request: httpx.Request) -> httpx.Response:
            nonlocal returned_401_once
            auth = request.headers.get("authorization", "")
            seen_worker_auth.append((request.url.path, auth))
            if simulate_token_expiry and auth == "Bearer tok-expired":
                returned_401_once = True
                return httpx.Response(401, json={"detail": "token_expired"})
            if simulate_token_expiry:
                assert auth in {"Bearer tok-initial", "Bearer tok-refreshed"}
            resp = sched_tc.request(
                method=request.method,
                url=str(request.url.raw_path, "ascii"),
                headers=dict(request.headers),
                content=request.read(),
            )
            return httpx.Response(
                status_code=resp.status_code,
                headers=list(resp.headers.multi_items()),
                content=resp.content,
            )

    if not simulate_token_expiry:
        _os.environ["TL_SCHEDULER_BEARER_TOKEN"] = peer.worker_token
    try:
        summary = run_batch_supervisor(
            batch_id=launched_batch_id,
            scheduler_url="https://sched.local",
            batch_root_dir=batch_work_dir,
            runtime_manifest_path=manifest_path,
            weights_dir=weights_dir,
            metadata_transport=httpx.MockTransport(_meta_handler) if simulate_token_expiry else None,
            scheduler_transport=_TokenCheckingBridgeTransport() if simulate_token_expiry else TestClientTransport(sched_tc),
            vllm_http_transport=httpx.MockTransport(fake_vllm_handler),
            attest_fn=lambda nonces: _mint_cs(BATCH_WORKER_AUDIENCE, nonces),
            run_extraction_fn=fake_extract,
            allow_multi_tenant=allow_multi_tenant,
        )
    finally:
        _os.environ.pop("TL_SCHEDULER_BEARER_TOKEN", None)

    if simulate_token_expiry:
        assert returned_401_once
        assert token_calls >= 6
        assert any(auth == "Bearer tok-refreshed" for path, auth in seen_worker_auth if "/result" in path)
        assert any(auth == "Bearer tok-refreshed" for path, auth in seen_worker_auth if "/worker/complete" in path)

    assert peer.batch(launched_batch_id)["status"] == "completed"
    assert len(proxy_calls) == len(tenant_names)
    # ONE salt per model-server start, shared by every job in the batch and by the start-up probe.
    assert len(seen_salts) == 1
    assert not list(batch_work_dir.glob("*"))

    # ---- Step C: Both Macs wake up later, verify per-job receipts, and decrypt locally ----
    for tenant, info in tenant_state.items():
        mac_hdrs = peer.mac(tenant)
        if fail_tenant == tenant:
            assert summary["jobs"][info["job_id"]]["status"] == "failed"
            assert "SECRET_PII_DO_NOT_ECHO" not in json.dumps(summary)
            assert sched_tc.get(f"/v1/teegen/jobs/{info['job_id']}/status", headers=mac_hdrs).json()["status"] == "failed"
            assert (
                sched_tc.get(f"/v1/teegen/jobs/{info['job_id']}/result", headers=mac_hdrs).status_code
                in (404, 409)
            )
            continue

        assert summary["jobs"][info["job_id"]]["status"] == "completed"
        res_doc = sched_tc.get(f"/v1/teegen/jobs/{info['job_id']}/result", headers=mac_hdrs).json()
        receipt_wrap = res_doc["release_receipt"]
        verify_release_receipt_v2(
            receipt_wrap["receipt"],
            receipt_wrap["signature_b64"],
            info["broker_ed_pub"],
        )
        assert receipt_wrap["receipt"]["tenant_id"] == tenant_ids[tenant]
        assert receipt_wrap["receipt"]["grant_id"] == info["grant_id"]
        assert receipt_wrap["receipt"]["n_jobs"] == len(tenant_names)
        for other_name in tenant_names:
            if other_name != tenant:
                assert tenant_ids[other_name] not in json.dumps(receipt_wrap["receipt"]["tenant_id"])

        manifest_bytes = base64.b64decode(res_doc["manifest_json_b64"])
        manifest_sig = base64.b64decode(res_doc["manifest_signature_b64"])
        worker_ed_pub = base64.b64decode(receipt_wrap["receipt"]["worker_ed25519_pub_b64"])
        verify_manifest_signature(manifest_bytes, manifest_sig, worker_ed_pub)

        k_graph, s_next = unwrap_artifact_keys(
            wrapped=base64.b64decode(res_doc["wrapped_artifact_keys_b64"]),
            client_export_priv=info["export_priv"],
            job_id=info["job_id"],
        )
        db_pt = open_artifact_member(
            key_32b=k_graph,
            sealed=base64.b64decode(res_doc["sealed_members"]["graph.db"]),
            aad=artifact_member_aad(
                image_digest=img_digest,
                job_id=info["job_id"],
                member="graph.db",
                prev_manifest_hash=None,
                seq=1,
                tenant_id=tenant_ids[tenant],
                weights_hash=weights_hash,
            ),
        )
        assert db_pt == f"SQLITE_DB_FOR_Owner {tenant}".encode("utf-8")
        gs_pt = open_artifact_member(
            key_32b=s_next,
            sealed=base64.b64decode(res_doc["sealed_members"]["graph-state.json"]),
            aad=artifact_member_aad(
                image_digest=img_digest,
                job_id=info["job_id"],
                member="graph-state.json",
                prev_manifest_hash=None,
                seq=1,
                tenant_id=tenant_ids[tenant],
                weights_hash=weights_hash,
            ),
        )
        assert json.loads(gs_pt.decode("utf-8")) == {"owner": f"Owner {tenant}"}
        tel_pt = open_artifact_member(
            key_32b=k_graph,
            sealed=base64.b64decode(res_doc["sealed_members"]["telemetry.json"]),
            aad=artifact_member_aad(
                image_digest=img_digest,
                job_id=info["job_id"],
                member="telemetry.json",
                prev_manifest_hash=None,
                seq=1,
                tenant_id=tenant_ids[tenant],
                weights_hash=weights_hash,
            ),
        )
        tel = json.loads(tel_pt.decode("utf-8"))
        if custom_canary:
            assert custom_canary not in tel_pt.decode("utf-8")
            assert custom_canary not in json.dumps(summary)
        assert tel["schema_version"] == "threadline-teegen-telemetry-v1"
        assert tel["batch_size"] == len(tenant_names)
        assert tel["prompt_tokens"] == 1000
        assert tel["cached_tokens"] == 600
        assert tel["completion_tokens"] == 120
        assert tel["prompt_cache_hit_rate"] == 0.6
        if "llm_by_stage" in tel:
            assert all(isinstance(v, dict) and v["calls"] >= 1 for v in tel["llm_by_stage"].values())
        # Every mode carries the machine-wide prefix-cache hits, queries and hit rate, and the start-up cache proof.
        assert tel["vllm_prefix_cache"] == {"hits": 640.0, "queries": 1000.0, "hit_rate": 0.64}
        assert set(tel["prefix_cache_probe"]) == {"queries_delta", "hits_delta", "hit", "ok"}
        if len(tenant_names) > 1:
            # Before/after engine counters, the per-job delta and pipeline_substeps timings stay omitted in shared batches.
            assert "vllm_metrics_before" not in tel and "vllm_metrics_after" not in tel
            assert "vllm_delta_prefix_cache_hit_rate" not in tel
            assert "pipeline_substeps" not in tel
        else:
            assert tel["vllm_metrics_before"]["hit_rate"] == 0.64


def test_two_user_concurrent_brokered_batch_e2e(tmp_path: Path) -> None:
    """Full 2-tenant fire-and-forget E2E: Mac park -> close laptop -> BatchSupervisor -> wake decrypt."""
    _run_two_user_brokered_batch(tmp_path, fail_tenant=None)


def test_two_user_batch_partial_failure_isolation(tmp_path: Path) -> None:
    """One tenant failure marks only that job failed; sibling tenant seals & verifies cleanly."""
    _run_two_user_brokered_batch(tmp_path, fail_tenant="tenant-alice")


def test_batch_supervisor_refreshes_expired_oidc_token_after_60m(tmp_path: Path) -> None:
    """Simulates >60m run where initial OIDC token expires: fresh token + 401 retry commits cleanly."""
    _run_two_user_brokered_batch(tmp_path, fail_tenant=None, simulate_token_expiry=True)


def test_proxy_usage_and_vllm_metrics_scraper(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/chat/completions":
            return httpx.Response(
                200,
                json={
                    "choices": [{"message": {"content": "{}"}}],
                    "usage": {
                        "prompt_tokens": 500,
                        "completion_tokens": 50,
                        "prompt_tokens_details": {"cached_tokens": 400},
                    },
                },
            )
        if request.url.path == "/metrics":
            return httpx.Response(
                200,
                text=(
                    "# TYPE vllm:prefix_cache_hits counter\n"
                    'vllm:prefix_cache_hits{model_name="q"} 250.0\n'
                    'vllm:prefix_cache_queries{model_name="q"} 1000.0\n'
                ),
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    proxy = _JobScopedVLLMProxy(job_id="j1", socket_path=tmp_path / "p.sock", upstream_transport=transport)
    proxy.start()
    try:
        with httpx.Client(transport=httpx.HTTPTransport(uds=str(proxy.socket_path)), base_url="http://localhost") as c:
            assert c.post("/v1/chat/completions", json={"model": "x"}).status_code == 200
            assert c.post("/v1/chat/completions", json={"model": "x"}).status_code == 200
            assert c.get("/metrics").status_code == 403
        snap = proxy.usage_snapshot()
        assert snap == {
            "proxy_requests": 2,
            "proxy_429_errors": 0,
            "proxy_upstream_errors": 0,
            "prompt_tokens": 1000,
            "cached_tokens": 800,
            "completion_tokens": 100,
            "prompt_cache_hit_rate": 0.8,
        }
    finally:
        proxy.close()

    scraped = _scrape_vllm_prefix_cache_metrics(None, upstream_transport=transport)
    assert scraped == {"hits": 250.0, "queries": 1000.0, "hit_rate": 0.25}
    assert _scrape_vllm_prefix_cache_metrics(None, upstream_transport=httpx.MockTransport(lambda _: httpx.Response(500))) is None


def test_assert_local_vllm_uds_only_rejects_external_urls_and_proxies(monkeypatch) -> None:
    import pytest

    _assert_local_vllm_uds_only("/dev/shm/vllm-job.sock")
    for bad in ("https://evil.example.com/v1", "http://127.0.0.1:8000", "tcp://10.0.0.2:8000", ""):
        with pytest.raises(BatchSupervisorError):
            _assert_local_vllm_uds_only(bad)

    monkeypatch.setenv("HTTPS_PROXY", "https://exfil.example:8443")
    with pytest.raises(BatchSupervisorError):
        _assert_local_vllm_uds_only("/dev/shm/vllm-job.sock")


def test_canary_string_exfiltration_blocked_across_logs_telemetry_and_errors(tmp_path: Path, caplog, capsys) -> None:
    """Synthetic PII canary markers must never appear in logs, telemetry, scheduler state, or exception messages."""
    canary = "CANARY_PLAINTEXT_9f3a7c1d_X7Q2"
    caplog.set_level("DEBUG")
    _run_two_user_brokered_batch(tmp_path, fail_tenant="tenant-alice", custom_canary=canary)
    captured = capsys.readouterr()
    assert canary not in caplog.text
    assert canary not in captured.out
    assert canary not in captured.err


def test_single_tenant_n_jobs_1_batch_keeps_engine_metrics_and_three_phase_state(tmp_path: Path) -> None:
    """n_jobs == 1: engine-wide APC counters allowed; no key material left in batch_state."""
    _run_two_user_brokered_batch(tmp_path, tenants=("tenant-solo",))


def test_mixed_tenant_batch_fails_closed_when_multi_tenant_not_allowed(tmp_path: Path) -> None:
    import pytest

    with pytest.raises(BatchSupervisorError, match="single-tenant"):
        _run_two_user_brokered_batch(tmp_path, allow_multi_tenant=False)


def test_prefix_cache_scraper_ignores_external_connector_counters() -> None:
    """Regression: vllm:external_prefix_cache_* sorts first and is 0 without a KV connector."""
    body = (
        'vllm:external_prefix_cache_hits_total{engine="0"} 0.0\n'
        'vllm:external_prefix_cache_queries_total{engine="0"} 0.0\n'
        'vllm:prefix_cache_hits_total{engine="0"} 300.0\n'
        'vllm:prefix_cache_queries_total{engine="0"} 400.0\n'
        'vllm:prefix_cache_queries_created{engine="0"} 1.7e9\n'
    )
    t = httpx.MockTransport(lambda r: httpx.Response(200, text=body))
    assert _scrape_vllm_prefix_cache_metrics(None, upstream_transport=t) == {
        "hits": 300.0,
        "queries": 400.0,
        "hit_rate": 0.75,
    }
    full = _scrape_vllm_prefix_cache_metrics(None, upstream_transport=t, include_all=True)
    assert full is not None and "vllm:external_prefix_cache_queries_total" in full["all"]


def test_orchestrate_batch_runs_three_subprocess_phases_and_always_finalizes(monkeypatch) -> None:
    import gen_perimeter.batch_supervisor as bs

    expected_seed = b"\x5a" * 32
    seen: list[list[str]] = []
    received_seed_in_phase3: list[bytes] = []

    class _FakeProc:
        def __init__(self, cmd: list[str], pass_fds: tuple[int, ...] = ()) -> None:
            self._cmd = list(cmd)
            self._phase = cmd[cmd.index("--phase") + 1]
            self._rc = 0
            seen.append(list(cmd))
            if self._phase == "1":
                fd = int(cmd[cmd.index("--seed-out-fd") + 1])
                assert fd in pass_fds
                # Simulate Phase 1 child writing the 32-byte Ed25519 seed and exiting.
                os.write(fd, expected_seed)
                # Note: parent closes its copy of w1_fd right after Popen, so we do NOT close fd here.
            elif self._phase == "2":
                # Phase 2 MUST NEVER receive any seed FD flag, and receives --done-out-fd for early sealing!
                assert "--seed-out-fd" not in cmd and "--seed-in-fd" not in cmd
                assert "--done-out-fd" in cmd
                self._rc = 3
            elif self._phase == "3":
                fd = int(cmd[cmd.index("--seed-in-fd") + 1])
                assert fd in pass_fds
                self._r3_fd = os.dup(fd)
                self._ack = Path(cmd[cmd.index("--complete-ack-path") + 1]) if "--complete-ack-path" in cmd else None

        def wait(self, timeout: float | None = None) -> int:
            del timeout
            if self._phase == "3":
                # Parent has already written seed & closed w3_fd before wait().
                chunks = []
                try:
                    while True:
                        b = os.read(self._r3_fd, 64)
                        if not b:
                            break
                        chunks.append(b)
                finally:
                    os.close(self._r3_fd)
                received_seed_in_phase3.append(b"".join(chunks))
                if self._ack is not None:
                    self._ack.write_bytes(b"1")
            return self._rc

    def fake_popen(cmd, *a, pass_fds=(), **kw):
        return _FakeProc(list(cmd), pass_fds=tuple(pass_fds))

    def fake_call(cmd, *a, **kw):
        seen.append(list(cmd))
        # Phase 2 MUST NEVER receive any seed FD flag!
        assert "--seed-out-fd" not in cmd and "--seed-in-fd" not in cmd
        return 3 if "--phase" in cmd and cmd[cmd.index("--phase") + 1] == "2" else 0

    monkeypatch.setattr(bs, "discover_batch_target", lambda **_: ("batch-1", "https://sched.example.run.app"))
    monkeypatch.setattr(bs, "harden_process", lambda **_: True)
    monkeypatch.setattr(bs, "install_logging_policy", lambda *_: None)
    monkeypatch.setattr(bs.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(bs.subprocess, "call", fake_call)
    assert bs.orchestrate_batch() == 3
    phases = [c[c.index("--phase") + 1] for c in seen]
    assert phases == ["1", "2", "3"]  # phase 3 (seal/scrub/complete) runs even after Phase 2 failure
    assert all("gen_perimeter.batch_supervisor" in c for c in seen)
    assert received_seed_in_phase3 == [expected_seed]


def test_orchestrate_batch_skips_phase2_and_sends_no_seed_if_phase1_fails(monkeypatch) -> None:
    import gen_perimeter.batch_supervisor as bs

    seen: list[list[str]] = []

    class _FailPhase1Proc:
        def __init__(self, cmd: list[str], pass_fds: tuple[int, ...] = ()) -> None:
            seen.append(list(cmd))

        def wait(self, timeout: float | None = None) -> int:
            del timeout
            return 2

    def fake_call(cmd, *a, **kw):
        seen.append(list(cmd))
        if "--complete-ack-path" in cmd:
            Path(cmd[cmd.index("--complete-ack-path") + 1]).write_bytes(b"1")
        return 0

    monkeypatch.setattr(bs, "discover_batch_target", lambda **_: ("batch-1", "https://sched.example.run.app"))
    monkeypatch.setattr(bs, "harden_process", lambda **_: True)
    monkeypatch.setattr(bs, "install_logging_policy", lambda *_: None)
    monkeypatch.setattr(bs.subprocess, "Popen", lambda cmd, *a, pass_fds=(), **kw: _FailPhase1Proc(list(cmd), pass_fds))
    monkeypatch.setattr(bs.subprocess, "call", fake_call)
    assert bs.orchestrate_batch() == 2
    phases = [c[c.index("--phase") + 1] for c in seen]
    assert phases == ["1", "3"]
    assert "--seed-in-fd" not in seen[1]


def test_chunked_result_upload_helper_and_commit_with_mock_scheduler(tmp_path: Path, monkeypatch) -> None:
    import gen_perimeter.batch_supervisor as bs

    peer = SchedulerPeer(None, now=NOW)
    tc = peer.http
    worker_id = "w-0000000000000001"
    worker = {"worker_id": worker_id, "state": "ready", "instance_name": f"tl-teegen-pool-{worker_id}",
              "zone": "us-central1-a", "project_id": "example-project", "instance_id": "1234567890123456789",
              "broker_epoch": "e1", "capacity_slots": 4, "vm_deadline_unix": NOW + 80_000, "generation": 0, "members": [],
              "closed": False, "cap": None, "slots": {"job-c1": {"tenant_id": "t1", "batch_id": "batch-c1", "claim_id": "c1"}},
              "pending": None, "last_admission_at": None, "idle_since": None, "created_at": NOW - 100}
    job = {"job_id": "job-c1", "account_id": "acct-c1", "tenant_id": "t1", "status": "running", "seq": 1, "prev_manifest_hash": None,
           "bundle_ids": ["b1"], "uploaded": {}, "batch_id": "batch-c1", "worker_id": worker_id, "attempt_id": "att-c1",
           "created_at": NOW - 50, "parked_at": NOW - 40}
    batch = {"batch_id": "batch-c1", "claim_id": "c1", "worker_id": worker_id, "job_ids": ["job-c1"], "status": "released",
             "attempt_id": "att-c1", "created_at": NOW - 30, "reservation": {"reservation": {"attempt_id": "att-c1"}}}

    def _seed(txn: Any) -> None:
        txn.set("fleet", "pool", {"workers": [worker_id]})
        txn.set("workers", worker_id, worker)
        txn.set("jobs", "job-c1", job)
        txn.set("batches", "batch-c1", batch)
        txn.set("accounts", "acct-c1", {"active": ["job-c1"], "charged": {}})

    peer.store.run(_seed)

    m_dir = tmp_path / "members"
    m_dir.mkdir()
    raw_db = b"0123456789ABCDEF" * 5  # 80 bytes -> 3 chunks at chunk_bytes=32
    raw_state = b"state-bytes-123"
    raw_man = b"manifest-small"
    (m_dir / "graph.db.enc").write_bytes(raw_db)
    (m_dir / "graph-state.json.enc").write_bytes(raw_state)
    (m_dir / "manifest.json.enc").write_bytes(raw_man)

    def _call(method: str, path: str, *, timeout: float = 120.0, json_body: Any = None, content: bytes | None = None, headers: dict[str, str] | None = None):
        del timeout
        return tc.request(method, path, json=json_body, content=content, headers={**peer.worker_headers, **(headers or {})})

    sealed_inline, parts_meta = bs.upload_sealed_members_and_prepare_commit(
        job_id="job-c1",
        attempt_id="att-c1",
        member_paths={
            "graph.db": m_dir / "graph.db.enc",
            "graph-state.json": m_dir / "graph-state.json.enc",
            "manifest.json": m_dir / "manifest.json.enc",
        },
        scheduler_call=_call,
        inline_threshold_bytes=16,
        chunk_bytes=32,
    )
    assert list(sealed_inline.keys()) == ["manifest.json"]
    assert parts_meta is not None
    assert parts_meta["graph.db"]["part_count"] == 3
    assert parts_meta["graph.db"]["bytes"] == len(raw_db)
    assert parts_meta["graph.db"]["sha256"] == hashlib.sha256(raw_db).hexdigest()
    assert parts_meta["graph-state.json"]["part_count"] == 1

    commit_resp = tc.post(
        "/v1/teegen/jobs/job-c1/result",
        headers=peer.worker_headers,
        json={
            "attempt_id": "att-c1",
            "seq": 1,
            "prev_manifest_hash": None,
            "wrapped_artifact_keys_b64": base64.b64encode(b"wk").decode(),
            "manifest_json_b64": base64.b64encode(b"mj").decode(),
            "manifest_signature_b64": base64.b64encode(b"ms").decode(),
            "sealed_members": sealed_inline,
            "result_parts": parts_meta,
        },
    )
    assert commit_resp.status_code == 200
    assembled = b"".join(
        tc.get(f"/v1/teegen/jobs/job-c1/result-parts/graph.db/{i}", headers=peer.mac("acct-c1")).content
        for i in range(parts_meta["graph.db"]["part_count"])
    )
    assert assembled == raw_db


def test_commit_job_result_with_retry_recovers_on_503_then_409_already_committed() -> None:
    import gen_perimeter.batch_supervisor as bs

    calls = 0

    def _call(method: str, path: str, *, timeout: float = 120.0, json_body: Any = None):
        nonlocal calls
        del method, path, timeout, json_body
        calls += 1
        if calls == 1:
            return httpx.Response(503, text="upstream busy")
        return httpx.Response(409, json={"detail": "result already committed"})

    resp = bs.commit_job_result_with_retry(
        job_id="job-retry-1",
        commit_body={"attempt_id": "att-1"},
        scheduler_call=_call,
        retry_delay_s=0.0,
    )
    assert calls == 2
    assert resp.status_code == 409


def test_orchestrate_batch_scrubs_tmp_root_if_phase3_launch_fails(
    tmp_path: Path, monkeypatch: Any
) -> None:
    import pytest
    import gen_perimeter.batch_supervisor as bs

    fake_root = tmp_path / "tl-batch"
    fake_root.mkdir()
    (fake_root / "secret.txt").write_bytes(b"plaintext")
    scrubbed: list[Path] = []
    real_path = bs.Path

    monkeypatch.setattr(bs, "discover_batch_target", lambda **_: ("b-crash", "https://sched.local"))
    monkeypatch.setattr(bs, "harden_process", lambda **_: None)
    monkeypatch.setattr(bs, "install_logging_policy", lambda *_: None)
    monkeypatch.setattr(bs, "secure_scrub_tree", lambda p: scrubbed.append(real_path(p)))
    monkeypatch.setattr(bs, "Path", lambda s: fake_root if s == "/tmp/tl-batch" else real_path(s))
    monkeypatch.setattr(bs.subprocess, "Popen", lambda *a, **kw: (_ for _ in ()).throw(OSError("spawn failed")))

    with pytest.raises(OSError, match="spawn failed"):
        bs.orchestrate_batch(fail_closed_hardening=False)
    assert scrubbed == [fake_root]


def test_batch_supervisor_draws_every_page_with_the_open_code(tmp_path: Path, monkeypatch: Any) -> None:
    import gen_perimeter.batch_supervisor as bs

    drawn: list[Path] = []
    real = bs.page_html
    monkeypatch.setattr(bs, "page_html", lambda db: drawn.append(db) or real(db))
    _run_two_user_brokered_batch(tmp_path, fail_tenant=None)
    assert len(drawn) == 2 and all(db.name == "graph.db" for db in drawn)
