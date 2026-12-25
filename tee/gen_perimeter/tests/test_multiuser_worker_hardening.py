"""Worker perimeter isolation and early per-job sealing.

Covers:
  1. Early sealing (in-process and ``orchestrate_batch``): in a two-person batch, the first person's result is sealed, uploaded and
     committed, and their scratch folder scrubbed, before the second person's extraction finishes.
  2. The parent-confined output path (``_resolve_confined_job_out_dir``): a tampered ``extract_result.json`` that points into another
     job, and a symlinked ``out`` folder, are rejected without harming the other jobs.
  3. The per-job proxy's Bearer token (``--proxy-auth-fd``): a missing or wrong token gets 401 before it uses request budget or
     reaches the model server.
  4. ``spawn_vllm_process`` and ``build_vllm_env``: service and proxy tokens are stripped, symlinked log paths refused and log files
     created with mode 0o600.
  5. The heartbeat of every phase, and the capped, backed-off batch-complete notice.
  6. One refresh and new attestation in Phase 1 on ``409 batch_membership_changed``.
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import json
import os
import stat
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from fastapi.testclient import TestClient

from gen_perimeter import batch_supervisor as bs
from gen_perimeter.protocol import (
    canonical_json,
    generate_ed25519_keypair,
    generate_x25519_keypair,
)
from key_broker.app import create_broker_app
from key_broker.protocol import (
    BATCH_WORKER_AUDIENCE,
    ParkGrantPayload,
    broker_identity_sha256_hex,
    park_grant_aad,
    seal_park_grant,
    sign_park_grant,
)
from key_broker.verifier import BrokerPolicyStore, CONFIDENTIAL_SPACE_ISSUER
from scheduler_peer import SchedulerPeer
from tee.verify import release_sign
from tee_platform.core.contracts import VLLMLaunchSpec
from tee_platform.core.crypto import THREADLINE_COMPAT_DOMAIN
from tee_platform.core.hardening import directory_digest_sha256
from tee_platform.perimeter import supervisor as psup
from tee_platform.perimeter.vllm import (
    JobScopedVLLMProxy,
    VLLMConfigError,
    build_vllm_env,
    spawn_vllm_process,
)

NOW = 1_800_000_000
WORKER_IMAGE = "sha256:" + "44" * 32


def _make_full_stack(tmp_path: Path) -> dict[str, Any]:
    weights_dir = tmp_path / "weights"
    weights_dir.mkdir(parents=True, exist_ok=True)
    (weights_dir / "model.safetensors").write_bytes(b"weights")
    weights_hash = directory_digest_sha256(weights_dir)
    rm_path = tmp_path / "runtime-manifest.json"
    rm_path.write_text(
        json.dumps({"model": "other", "weights_hash": weights_hash, "image_digest": WORKER_IMAGE}),
        encoding="utf-8",
    )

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
        allowed_image_digests=[WORKER_IMAGE],
        allowed_weights_hashes=[weights_hash],
    )
    signed_policy = release_sign.sign_mac_release_policy(policy, root_keys[:2])
    entry_bytes = json.dumps(
        {
            "apiVersion": "0.0.1",
            "kind": "hashedrekord",
            "spec": {"data": {"hash": {"algorithm": "sha256", "value": signed_policy["policy_sha256_hex"]}}},
        },
        sort_keys=True,
    ).encode("utf-8")
    rekor_bundle = release_sign.build_mac_rekor_inclusion_bundle(
        rekor_log=rekor_log, entry_bytes=entry_bytes, log_index=0, tree_size=1
    )
    roots_doc = release_sign.build_mac_root_trust_anchor(
        root_keys=root_keys, rekor_logs=[rekor_log], min_policy_version=1, signature_threshold=2
    )
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk_dict = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(rsa_priv.public_key()))
    jwk_dict.update({"kid": "cs-k1", "alg": "RS256", "use": "sig"})
    jwks = {"keys": [jwk_dict]}

    def mint_cs(aud: str, nonces: list[str]) -> str:
        return jwt.encode(
            {
                "iss": CONFIDENTIAL_SPACE_ISSUER,
                "aud": aud,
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
                    "container": {"image_digest": WORKER_IMAGE, "cmd_override": [], "env_override": {}},
                    "confidential_space": {"support_attributes": ["STABLE"], "monitoring_enabled": {"memory": False}},
                    "gce": {"project_id": "example-project", "zone": "us-central1-a", "instance_id": "1234567890123456789"},
                    "nvidia_gpu": {"cc_mode": "ON", "cc_feature": "SPT", "gpus": [{"hwmodel": "GCP_NVIDIA_H100"}]},
                },
            },
            rsa_priv,
            algorithm="RS256",
            headers={"kid": "cs-k1"},
        )

    pstore = BrokerPolicyStore(
        roots_doc=roots_doc,
        initial_signed_policy=signed_policy,
        initial_rekor_bundle=rekor_bundle,
        clock=lambda: float(NOW),
    )
    broker_app = create_broker_app(
        policy_store=pstore,
        jwks_fetcher=lambda: jwks,
        attestation_mint_fn=lambda nonces: mint_cs(THREADLINE_COMPAT_DOMAIN.broker_audience, nonces),
        wall_clock=lambda: float(NOW),
        multi_tenant_worker_digests=[WORKER_IMAGE],
    )
    broker_tc = TestClient(broker_app)

    peer = SchedulerPeer(broker_tc, now=NOW)
    sched_tc = peer.http

    def park_tenant(label: str) -> dict[str, Any]:
        t_priv, t_pub = generate_ed25519_keypair()
        exp_priv, exp_pub = generate_x25519_keypair()
        tid = hashlib.sha256(t_pub).hexdigest()
        b_key = os.urandom(32)
        jsonl = (json.dumps({"stream": "meta", "record": {"owner_name": f"Owner {label}", "time_zone": "UTC"}}) + "\n").encode()
        nonce = os.urandom(12)
        ct = nonce + ChaCha20Poly1305(b_key).encrypt(nonce, gzip.compress(jsonl), b"")
        manifest_sha = hashlib.sha256(canonical_json({"b0": hashlib.sha256(ct).hexdigest()})).hexdigest()
        mac = peer.mac(label)
        cr = sched_tc.post(
            "/v1/teegen/jobs",
            headers=mac,
            json={
                "tenant_id": tid,
                "seq": 1,
                "prev_manifest_hash": None,
                "input_manifest_sha256": manifest_sha,
                "bundle_ids": ["b0"],
                "client_nonce_b64": base64.b64encode(os.urandom(32)).decode("ascii"),
                "mode": "brokered",
            },
        )
        assert cr.status_code == 201
        jid = cr.json()["job_id"]
        assert sched_tc.put(f"/v1/teegen/jobs/{jid}/bundles/b0", content=ct, headers=mac).status_code == 200
        att = sched_tc.get(
            "/v1/teegen/broker/attestation",
            params={"client_nonce_b64": base64.b64encode(os.urandom(32)).decode("ascii")},
            headers=mac,
        ).json()
        idoc = att["identity_doc"]
        ident_sha = broker_identity_sha256_hex(idoc)
        cob = {"mode": "shared_tee_v1", "max_tenants": 4}
        gid = f"grant-{label}"
        grant = sign_park_grant(
            ParkGrantPayload(
                grant_id=gid,
                tenant_id=tid,
                job_id=jid,
                seq=1,
                prev_manifest_hash=None,
                input_manifest_sha256=manifest_sha,
                bundle_keys={"b0": b_key},
                prior_state_key=None,
                client_export_pubkey=exp_pub,
                broker_boot_id=idoc["boot_id"],
                approved_worker_policy_sha256=signed_policy["policy_sha256_hex"],
                allowed_worker_image_digests=(WORKER_IMAGE,),
                allowed_worker_weights_hashes=(weights_hash,),
                ttl_seconds=7200,
                max_attempts=1,
                tenant_pub=t_pub,
                broker_identity_sha256=ident_sha,
                cobatch_mode="shared_tee_v1",
                cobatch_max_tenants=4,
                challenge_id=att["challenge_id"],
            ),
            t_priv,
        )
        aad = park_grant_aad(
            grant_id=gid,
            broker_boot_id=idoc["boot_id"],
            broker_identity_sha256=ident_sha,
            challenge_id=att["challenge_id"],
            tenant_id=tid,
            job_id=jid,
            approved_worker_policy_sha256=signed_policy["policy_sha256_hex"],
            cobatch=cob,
        )
        sealed = seal_park_grant(
            broker_hpke_pub_32b=base64.b64decode(idoc["hpke_pub_b64"]),
            aad=aad,
            payload=grant,
        )
        pk = sched_tc.post(
            f"/v1/teegen/jobs/{jid}/broker-park",
            headers=mac,
            json={
                "grant_id": gid,
                "challenge_id": att["challenge_id"],
                "sealed_grant_b64": base64.b64encode(sealed).decode("ascii"),
                "aad_json": aad.decode("utf-8"),
            },
        )
        assert pk.status_code == 200
        return {"job_id": jid, "tenant_id": tid, "export_priv": exp_priv}

    return {
        "weights_dir": weights_dir,
        "rm_path": rm_path,
        "sched_tc": sched_tc,
        "peer": peer,
        "mint_cs": mint_cs,
        "park_tenant": park_tenant,
    }


def test_early_per_job_sealing_commits_and_scrubs_tenant_a_before_tenant_b_finishes(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Tenant A seals, uploads, commits, and scrubs BEFORE Tenant B finishes extracting!"""
    stack = _make_full_stack(tmp_path)
    sched_tc, peer = stack["sched_tc"], stack["peer"]
    fast_info = stack["park_tenant"]("fast")
    slow_info = stack["park_tenant"]("slow")
    fast_jid = fast_info["job_id"]
    slow_jid = slow_info["job_id"]

    batch_id = peer.claim_batch()["batch_id"]

    fast_committed_on_sched = threading.Event()
    slow_observations: dict[str, Any] = {}
    batch_root = tmp_path / "batch_root_128"
    sched_lock = threading.Lock()

    class _Bridge(httpx.BaseTransport):
        def handle_request(self, request: httpx.Request) -> httpx.Response:
            with sched_lock:
                resp = sched_tc.request(
                    method=request.method,
                    url=str(request.url.raw_path, "ascii"),
                    headers=dict(request.headers),
                    content=request.read(),
                )
            if request.method == "POST" and request.url.path == f"/v1/teegen/jobs/{fast_jid}/result" and resp.status_code == 200:
                fast_committed_on_sched.set()
            return httpx.Response(
                status_code=resp.status_code,
                headers=list(resp.headers.multi_items()),
                content=resp.content,
            )

    def _fake_extract(*, uploads_dir: Path, work_dir: Path, owner_config: Any, **_kw: Any) -> Any:
        # Extraction children must NEVER see signing keys or sealer contexts on disk!
        assert list(batch_root.rglob(".sealer_sign.key")) == []
        assert list(batch_root.rglob("sealer_context.json")) == []
        if owner_config.owner_name == "Owner slow":
            # Block Tenant B until Tenant A has ALREADY been sealed, uploaded & committed to scheduler!
            assert fast_committed_on_sched.wait(timeout=10.0), (
                "Tenant A was NOT committed early while Tenant B was still extracting!"
            )
            # Wait briefly for Tenant A's immediate scrub right after commit returns
            deadline = time.monotonic() + 3.0
            while (batch_root / fast_jid).exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            with sched_lock:
                fast_status = sched_tc.get(f"/v1/teegen/jobs/{fast_jid}/status", headers=peer.mac("fast")).json()
                fast_result = sched_tc.get(f"/v1/teegen/jobs/{fast_jid}/result", headers=peer.mac("fast"))
            slow_observations["fast_status_while_slow_running"] = fast_status["status"]
            slow_observations["fast_result_http_while_slow_running"] = fast_result.status_code
            slow_observations["fast_dir_scrubbed_while_slow_running"] = not (batch_root / fast_jid).exists()
            slow_observations["slow_status_while_slow_running"] = peer.job(slow_jid)["status"]
        out = Path(work_dir) / "out"
        out.mkdir(parents=True, exist_ok=True)
        (out / "graph.db").write_bytes(f"DB:{owner_config.owner_name}".encode("utf-8"))
        (out / "graph-state.json").write_text(json.dumps({"owner": owner_config.owner_name}), encoding="utf-8")
        return SimpleNamespace(out_dir=out)

    monkeypatch.setenv("TL_SCHEDULER_BEARER_TOKEN", peer.worker_token)
    summary = bs.run_batch_supervisor(
        batch_id=batch_id,
        scheduler_url="https://sched.local",
        batch_root_dir=batch_root,
        runtime_manifest_path=stack["rm_path"],
        weights_dir=stack["weights_dir"],
        scheduler_transport=_Bridge(),
        vllm_http_transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"data": []})),
        attest_fn=lambda nonces: stack["mint_cs"](BATCH_WORKER_AUDIENCE, nonces),
        run_extraction_fn=_fake_extract,
        heartbeat_interval_s=3600.0,
    )

    # Prove Tenant A was completed, downloadable, AND scrubbed while Tenant B was still extracting!
    assert slow_observations["fast_status_while_slow_running"] == "completed"
    assert slow_observations["fast_result_http_while_slow_running"] == 200
    assert slow_observations["fast_dir_scrubbed_while_slow_running"] is True
    assert slow_observations["slow_status_while_slow_running"] == "running"

    # Both tenants complete cleanly and batch finishes!
    assert summary["jobs"][fast_jid]["status"] == "completed"
    assert summary["jobs"][slow_jid]["status"] == "completed"
    assert sched_tc.get(f"/v1/teegen/jobs/{fast_jid}/status", headers=peer.mac("fast")).json()["status"] == "completed"
    assert sched_tc.get(f"/v1/teegen/jobs/{slow_jid}/status", headers=peer.mac("slow")).json()["status"] == "completed"
    assert peer.batch(batch_id)["status"] == "completed"
    assert not batch_root.exists()


def test_orchestrate_batch_early_seal_job_subprocess_commits_while_phase2_runs(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Production orchestrate_batch spawns --seal-job immediately on --done-out-fd BEFORE Phase 2 exits."""
    seed = os.urandom(32)
    ipc_payload = bs._encode_phase1_ipc_payload(
        seed_bytes=seed,
        attempt_id="att-early",
        release_state="released",
        sealer_contexts={
            "j-fast": {"job_id": "j-fast", "tenant_id": "t-a", "seq": 1, "prev_manifest_hash": None},
            "j-slow": {"job_id": "j-slow", "tenant_id": "t-b", "seq": 1, "prev_manifest_hash": None},
        },
        phase1_failures={},
    )
    events: list[str] = []
    fast_sealed_ev = threading.Event()
    phase3_received: list[dict[str, Any]] = []

    class _FakeProc:
        def __init__(self, cmd: list[str], pass_fds: tuple[int, ...] = (), **_kw: Any) -> None:
            self._cmd = list(cmd)
            self._mode = "seal" if "--seal-job" in cmd else f"phase_{cmd[cmd.index('--phase') + 1]}"
            if self._mode == "phase_1":
                events.append("start_phase_1")
                w_dup = os.dup(int(cmd[cmd.index("--seed-out-fd") + 1]))
                threading.Thread(target=lambda: bs._write_ipc_frame(w_dup, ipc_payload)).start()
            elif self._mode == "phase_2":
                events.append("start_phase_2")
                assert "--seed-out-fd" not in cmd and "--seed-in-fd" not in cmd
                w_done = os.dup(int(cmd[cmd.index("--done-out-fd") + 1]))

                def _emit_two_jobs() -> None:
                    try:
                        # Tenant A finishes first!
                        bs._write_done_event(w_done, {"event": "extracted", "job_id": "j-fast"})
                        # Wait until parent ACTUALLY spawns and completes --seal-job for j-fast
                        # WHILE Phase 2 is still running j-slow!
                        assert fast_sealed_ev.wait(timeout=5.0)
                        events.append("j_slow_extracted_after_j_fast_sealed")
                        bs._write_done_event(w_done, {"event": "extracted", "job_id": "j-slow"})
                    finally:
                        os.close(w_done)

                self._t = threading.Thread(target=_emit_two_jobs)
                self._t.start()
            elif self._mode == "seal":
                jid = cmd[cmd.index("--seal-job") + 1]
                self._jid = jid
                events.append(f"start_seal_{jid}")
                r_seal = os.dup(int(cmd[cmd.index("--seed-in-fd") + 1]))
                w_stat = os.dup(int(cmd[cmd.index("--status-out-fd") + 1]))

                def _run_seal() -> None:
                    try:
                        raw = bs._read_ipc_frame(r_seal)
                        s, doc = bs._decode_single_job_seal_ipc_payload(raw)
                        assert bytes(s) == seed
                        assert doc["item"]["job_id"] == jid
                        bs._write_done_event(
                            w_stat,
                            {"job_id": jid, "status": "completed", "manifest_sha256": f"sha-{jid}"},
                        )
                    finally:
                        os.close(w_stat)
                    events.append(f"exit_seal_{jid}")
                    if jid == "j-fast":
                        fast_sealed_ev.set()

                self._t = threading.Thread(target=_run_seal)
                self._t.start()
            elif self._mode == "phase_3":
                events.append("start_phase_3")
                self._r3 = os.dup(int(cmd[cmd.index("--seed-in-fd") + 1]))
                self._ack = Path(cmd[cmd.index("--complete-ack-path") + 1]) if "--complete-ack-path" in cmd else None

        def wait(self, timeout: float | None = None) -> int:
            del timeout
            if self._mode == "phase_2":
                self._t.join(timeout=5.0)
                events.append("exit_phase_2")
            elif self._mode == "seal":
                self._t.join(timeout=5.0)
            elif self._mode == "phase_3":
                raw = bs._read_ipc_frame(self._r3)
                s, doc = bs._decode_phase1_ipc_payload(raw)
                assert bytes(s) == seed
                phase3_received.append(doc)
                if self._ack is not None:
                    self._ack.write_bytes(b"1")
                events.append("exit_phase_3")
            else:
                events.append(f"exit_{self._mode}")
            return 0

    monkeypatch.setattr(bs, "discover_batch_target", lambda **_: ("b-early", "https://sched.example"))
    monkeypatch.setattr(bs, "harden_process", lambda **_: True)
    monkeypatch.setattr(bs, "install_logging_policy", lambda *_: None)
    monkeypatch.setattr(bs.subprocess, "Popen", lambda cmd, *a, pass_fds=(), **kw: _FakeProc(list(cmd), pass_fds))

    rc = bs.orchestrate_batch(prewarm_vllm=False, batch_root_dir=tmp_path / "b_early")
    assert rc == 0
    assert events.index("exit_seal_j-fast") < events.index("j_slow_extracted_after_j_fast_sealed")
    assert events.index("j_slow_extracted_after_j_fast_sealed") < events.index("exit_phase_2")
    assert events.index("exit_phase_2") < events.index("start_phase_3")
    assert sorted(phase3_received[0]["early_completed"].keys()) == ["j-fast", "j-slow"]


def test_parent_confined_out_dir_rejects_tampered_redirect_and_symlink_without_harming_sibling(
    tmp_path: Path, monkeypatch: Any
) -> None:
    batch_root = tmp_path / "batch_confine"
    victim_out = batch_root / "job-victim" / "work" / "out"
    evil_work = batch_root / "job-evil" / "work"
    victim_out.mkdir(parents=True)
    evil_work.mkdir(parents=True)
    (evil_work / "out").mkdir()

    # 1. Tampered cross-tenant redirect rejected fail-closed
    with pytest.raises(bs.BatchSupervisorError, match="confinement"):
        psup._resolve_confined_job_out_dir(batch_root, "job-evil", candidate=victim_out, allow_work_root=False)
    # 2. Traversal via '..' rejected fail-closed
    with pytest.raises(bs.BatchSupervisorError, match="confinement"):
        psup._resolve_confined_job_out_dir(
            batch_root, "job-evil", candidate=str(evil_work / ".." / ".." / "job-victim" / "work" / "out")
        )
    # 3. Symlinked out dir pointing at sibling rejected fail-closed
    (evil_work / "out").rmdir()
    (evil_work / "out").symlink_to(victim_out)
    with pytest.raises(bs.BatchSupervisorError, match="symlink"):
        psup._resolve_confined_job_out_dir(batch_root, "job-evil", allow_work_root=False)

    # 4. In Phase 3, job-evil's tampered out_dir fails ONLY job-evil; job-victim still seals & commits!
    state = {
        "attempt_id": "att-c",
        "jobs": [{"job_id": "job-evil", "seq": 1}, {"job_id": "job-victim", "seq": 1}],
        "phase2_outcomes": {
            "job-evil": {"status": "extracted", "out_dir": str(victim_out)},
            "job-victim": {"status": "extracted", "out_dir": str(victim_out)},
        },
    }
    monkeypatch.setattr(bs, "_read_batch_state", lambda _: state)
    monkeypatch.setattr(bs, "_make_scheduler_call", lambda *a, **kw: lambda *a, **kw: httpx.Response(200))
    sealed: list[str] = []
    monkeypatch.setattr(
        bs,
        "_seal_and_commit_job",
        lambda **kw: sealed.append(kw["item"]["job_id"]) or {"job_id": kw["item"]["job_id"], "status": "completed"},
    )
    res = bs.run_batch_phase3(
        batch_id="b-conf",
        scheduler_url="https://sched.example",
        batch_root_dir=batch_root,
        sealer_sign_seed=b"k" * 32,
        heartbeat_interval_s=3600.0,
    )
    assert sealed == ["job-victim"]
    assert res["jobs"]["job-evil"]["status"] == "failed"
    assert res["jobs"]["job-victim"]["status"] == "completed"


def test_per_job_proxy_auth_token_rejects_unauth_and_wrong_token_before_budget(tmp_path: Path) -> None:
    upstream_hits = 0

    def _upstream(req: httpx.Request) -> httpx.Response:
        nonlocal upstream_hits
        upstream_hits += 1
        return httpx.Response(200, json={"choices": [{"message": {"content": '{"ok":true}'}}]})

    sock = tmp_path / "p.sock"
    proxy = JobScopedVLLMProxy(
        job_id="job-a",
        socket_path=sock,
        upstream_transport=httpx.MockTransport(_upstream),
        max_total_requests=2,
        auth_token="secret-token-job-a",
    )
    proxy.start()
    try:
        with httpx.Client(transport=httpx.HTTPTransport(uds=str(proxy.socket_path)), base_url="http://localhost") as cli:
            # Missing token -> 401 on GET and POST (must NOT touch upstream or decrement budget!)
            assert cli.get("/v1/models").status_code == 401
            assert cli.post("/v1/chat/completions", json={"model": "m"}).status_code == 401
            # Wrong token (e.g. sibling job-b) -> 401 (must NOT touch upstream or decrement budget!)
            wrong = {"Authorization": "Bearer secret-token-job-b"}
            assert cli.get("/v1/models", headers=wrong).status_code == 401
            assert cli.post("/v1/chat/completions", json={"model": "m"}, headers=wrong).status_code == 401
            assert upstream_hits == 0

            # Correct token succeeds and still has its FULL 2-request budget intact!
            good = {"Authorization": "Bearer secret-token-job-a"}
            assert cli.get("/v1/models", headers=good).status_code == 200
            assert cli.post("/v1/chat/completions", json={"model": "m"}, headers=good).status_code == 200
            assert cli.post("/v1/chat/completions", json={"model": "m"}, headers=good).status_code == 200
            assert cli.post("/v1/chat/completions", json={"model": "m"}, headers=good).status_code == 429
            assert upstream_hits == 3  # 1 GET /v1/models + 2 POST /v1/chat/completions
    finally:
        proxy.close()


def test_spawn_vllm_process_refuses_symlink_log_and_strips_service_tokens(tmp_path: Path) -> None:
    env = build_vllm_env(
        {
            "PATH": "/usr/bin",
            "HTTP_PROXY": "http://evil:8080",
            "TL_SCHEDULER_BEARER_TOKEN": "sched-secret",
            "TL_SCHEDULER_OPERATOR_TOKEN": "op-secret",
            "TL_VLLM_PROXY_TOKEN": "proxy-secret",
            "GOOGLE_APPLICATION_CREDENTIALS": "/tmp/sa.json",
        }
    )
    for stripped in (
        "HTTP_PROXY",
        "TL_SCHEDULER_BEARER_TOKEN",
        "TL_SCHEDULER_OPERATOR_TOKEN",
        "TL_VLLM_PROXY_TOKEN",
        "GOOGLE_APPLICATION_CREDENTIALS",
    ):
        assert stripped not in env

    spec = VLLMLaunchSpec(
        model_path=str(tmp_path),
        served_model_name="test-m",
        uds_path=str(tmp_path / "v.sock"),
        vllm_executable=sys.executable,
    )
    # Symlink log_path rejected fail-closed!
    real_target = tmp_path / "victim.txt"
    real_target.write_text("do-not-overwrite", encoding="utf-8")
    sym_log = tmp_path / "vllm.log"
    sym_log.symlink_to(real_target)
    with pytest.raises(VLLMConfigError, match="symlink"):
        spawn_vllm_process(spec, log_path=sym_log)
    assert real_target.read_text(encoding="utf-8") == "do-not-overwrite"

    # Regular log_path created 0o600 cleanly
    ok_log = tmp_path / "sub" / "vllm_ok.log"
    proc, fh = spawn_vllm_process(
        VLLMLaunchSpec(
            model_path=str(tmp_path),
            served_model_name="test-m",
            uds_path=str(tmp_path / "v2.sock"),
            vllm_executable=sys.executable,
            extra_args=(),
        ),
        log_path=ok_log,
    )
    try:
        proc.wait(timeout=5)
    finally:
        fh.close()
    assert stat.S_IMODE(ok_log.stat().st_mode) == 0o600


def test_worker_heartbeats_cover_all_phases_and_complete_callback_exponential_backoff() -> None:
    seen_hbs: list[dict[str, Any]] = []

    def _hb_call(method: str, path: str, **kw: Any) -> httpx.Response:
        seen_hbs.append({"path": path, "body": kw.get("json_body")})
        return httpx.Response(200)

    hb = bs._WorkerHeartbeat(scheduler_call=_hb_call, batch_id="b-1", attempt_id="", phase="boot", interval_s=0.05)
    with hb:
        time.sleep(0.08)
        hb.set_phase("phase1")
        hb.set_attempt_id("att-1")
        time.sleep(0.08)
        hb.set_phase("phase3")
        time.sleep(0.08)
    phases = [h["body"].get("phase") for h in seen_hbs if isinstance(h["body"], dict)]
    assert "boot" in phases
    assert any(p in ("phase1", "phase3") for p in phases)
    # Empty attempt_id omitted on boot heartbeat!
    boot_bodies = [h["body"] for h in seen_hbs if isinstance(h["body"], dict) and h["body"].get("phase") == "boot"]
    assert boot_bodies and "attempt_id" not in boot_bodies[0]

    # Exponential backoff capped at 30s over 10 attempts, omitting empty attempt_id
    delays: list[float] = []
    sent_bodies: list[Any] = []

    def _failing_complete(method: str, path: str, **kw: Any) -> httpx.Response:
        sent_bodies.append(kw.get("json_body"))
        return httpx.Response(503)

    psup._notify_batch_complete(
        _failing_complete,
        "/v1/teegen/batches/b-1/worker/complete",
        "b-1",
        json_body={"attempt_id": "", "release_state": "released", "job_failures": {}},
        sleep_fn=delays.append,
    )
    assert len(sent_bodies) == 10
    assert delays == [1.0, 2.0, 4.0, 8.0, 16.0, 30.0, 30.0, 30.0, 30.0]
    assert all("attempt_id" not in b for b in sent_bodies)


def test_phase1_retries_once_on_409_batch_membership_changed(tmp_path: Path, monkeypatch: Any) -> None:
    """When 1 member is operator-cancelled between /worker/batch and /worker/release, Phase 1 retries cleanly."""
    stack = _make_full_stack(tmp_path)
    sched_tc, peer = stack["sched_tc"], stack["peer"]
    j1 = stack["park_tenant"]("drop")["job_id"]
    j2 = stack["park_tenant"]("keep")["job_id"]
    batch_id = peer.claim_batch()["batch_id"]

    cancelled_mid_flight = False
    release_statuses: list[int] = []

    class _RaceBridge(httpx.BaseTransport):
        def handle_request(self, request: httpx.Request) -> httpx.Response:
            nonlocal cancelled_mid_flight
            if request.url.path == f"/v1/teegen/batches/{batch_id}/worker/release" and not cancelled_mid_flight:
                cancelled_mid_flight = True
                # Simulate operator cancelling j1 right before the worker's first release POST!
                peer.cancel_member(j1)
            resp = sched_tc.request(
                method=request.method,
                url=str(request.url.raw_path, "ascii"),
                headers=dict(request.headers),
                content=request.read(),
            )
            if request.url.path == f"/v1/teegen/batches/{batch_id}/worker/release":
                release_statuses.append(resp.status_code)

            return httpx.Response(
                status_code=resp.status_code,
                headers=list(resp.headers.multi_items()),
                content=resp.content,
            )

    monkeypatch.setenv("TL_SCHEDULER_BEARER_TOKEN", peer.worker_token)
    seed_buf = bytearray()
    state = bs.run_batch_phase1(
        batch_id=batch_id,
        scheduler_url="https://sched.local",
        batch_root_dir=tmp_path / "p1_retry",
        runtime_manifest_path=stack["rm_path"],
        weights_dir=stack["weights_dir"],
        scheduler_transport=_RaceBridge(),
        attest_fn=lambda nonces: stack["mint_cs"](BATCH_WORKER_AUDIENCE, nonces),
        seed_out_buf=seed_buf,
        retry_sleep=lambda _s: None,
        heartbeat_interval_s=3600.0,
    )
    assert release_statuses == [409, 200]
    assert [j["job_id"] for j in state["jobs"]] == [j2]
    assert peer.job(j1)["status"] == "cancelled"
    assert peer.job(j2)["status"] == "running"


def test_orchestrate_batch_default_phase1_ipc_timeout_covers_real_phase1_budget(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Orchestrate_batch waits >= 600 s (default 900 s) on Phase 1 IPC instead of 30 s."""
    import gen_perimeter.batch_supervisor as bs

    assert bs.DEFAULT_PHASE1_IPC_TIMEOUT_SECONDS == 900.0
    observed_timeouts: list[float] = []
    real_read = bs._read_seed_or_ipc_fd

    def _spy_read(fd: int, *, timeout_s: float = 30.0) -> tuple[bytearray, bool]:
        observed_timeouts.append(timeout_s)
        return real_read(fd, timeout_s=timeout_s)

    class _FastPhase1:
        def __init__(self, cmd: list[str], pass_fds: tuple[int, ...] = ()) -> None:
            self._phase = cmd[cmd.index("--phase") + 1]
            if self._phase == "1":
                fd = int(cmd[cmd.index("--seed-out-fd") + 1])
                assert fd in pass_fds
                payload = bs._encode_phase1_ipc_payload(
                    seed_bytes=b"\x77" * 32,
                    attempt_id="att-to-default",
                    release_state="released",
                    sealer_contexts={},
                    phase1_failures={},
                )
                w_dup = os.dup(fd)
                threading.Thread(target=lambda: bs._write_ipc_frame(w_dup, payload)).start()
            elif self._phase == "3":
                self._r3 = os.dup(int(cmd[cmd.index("--seed-in-fd") + 1]))
                self._ack = Path(cmd[cmd.index("--complete-ack-path") + 1]) if "--complete-ack-path" in cmd else None

        def wait(self, timeout: float | None = None) -> int:
            del timeout
            if self._phase == "3":
                bs._read_ipc_frame(self._r3)
                if self._ack is not None:
                    self._ack.write_bytes(b"1")
            return 0

    monkeypatch.setattr(bs, "discover_batch_target", lambda **_: ("b-to-default", "https://sched.local"))
    monkeypatch.setattr(bs, "harden_process", lambda **_: True)
    monkeypatch.setattr(bs, "install_logging_policy", lambda *_: None)
    monkeypatch.setattr(bs, "_read_seed_or_ipc_fd", _spy_read)
    monkeypatch.setattr(bs.subprocess, "Popen", lambda cmd, *a, pass_fds=(), **kw: _FastPhase1(list(cmd), pass_fds))
    monkeypatch.setattr(bs.subprocess, "call", lambda *a, **kw: 0)

    rc = bs.orchestrate_batch(prewarm_vllm=False, batch_root_dir=tmp_path / "b_to_default")
    assert rc == 0
    assert observed_timeouts == [bs.DEFAULT_PHASE1_IPC_TIMEOUT_SECONDS]


def test_orchestrate_batch_phase1_ipc_timeout_terminates_child_skips_phase2_and_reports_via_phase3(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Phase 1 IPC timeout kills/reaps hung Phase 1, force-kills vLLM, skips Phase 2, and reports via Phase 3."""
    import gen_perimeter.batch_supervisor as bs

    events: list[str] = []
    phase3_cmds: list[list[str]] = []
    complete_bodies: list[dict[str, Any]] = []
    batch_dir = tmp_path / "b_ipc_timeout"

    class _FakeVllm:
        pid = 515151

    class _HungPhase1:
        def __init__(self, cmd: list[str], pass_fds: tuple[int, ...] = ()) -> None:
            phase = cmd[cmd.index("--phase") + 1]
            assert phase == "1", f"Phase 2 must never spawn after Phase 1 IPC timeout (got phase={phase})"
            events.append("start_phase_1")
            fd = int(cmd[cmd.index("--seed-out-fd") + 1])
            assert fd in pass_fds
            # Hold a duplicate of the write FD open (simulating a still-running Phase 1 process)
            # until the parent terminates us.
            self._held_w = os.dup(fd)
            self._terminated = False

        def poll(self) -> int | None:
            return -15 if self._terminated else None

        def terminate(self) -> None:
            events.append("terminate_phase_1")
            self._terminated = True
            if self._held_w is not None:
                try:
                    os.close(self._held_w)
                except OSError:
                    pass
                self._held_w = None

        def kill(self) -> None:
            events.append("kill_phase_1")
            self.terminate()

        def wait(self, timeout: float | None = None) -> int:
            del timeout
            assert self._terminated, "Parent must terminate hung Phase 1 before wait() instead of hanging"
            events.append("reap_phase_1")
            return -15

    def _sched_call(method: str, path: str, **kw: Any) -> httpx.Response:
        if method == "GET" and path.endswith("/worker/batch"):
            return httpx.Response(
                200,
                json={"attempt_id": "att-ipc-to", "jobs": [{"job_id": "job-a"}, {"job_id": "job-b"}]},
            )
        if method == "POST" and path.endswith("/worker/complete"):
            complete_bodies.append(dict(kw.get("json_body") or {}))
            return httpx.Response(200, json={"status": "completed"})
        return httpx.Response(200, json={"ok": True})

    def _run_phase3_fallback(cmd: list[str], **_kw: Any) -> int:
        phase3_cmds.append(list(cmd))
        events.append("run_phase_3")
        assert "--seed-in-fd" not in cmd
        assert cmd[cmd.index("--phase") + 1] == "3"
        assert cmd[cmd.index("--phase1-failure-code") + 1] == "worker_timeout"
        assert cmd[cmd.index("--fallback-attempt-id") + 1] == "att-ipc-to"
        ack_path = Path(cmd[cmd.index("--complete-ack-path") + 1])
        fallback_jobs = [cmd[i + 1] for i, tok in enumerate(cmd) if tok == "--fallback-job-id"]
        assert fallback_jobs == ["job-a", "job-b"]
        # Execute real run_batch_phase3 with these CLI values (no batch_state.json written by Phase 1)
        res = bs.run_batch_phase3(
            batch_id="b-ipc-to",
            scheduler_url="https://sched.local",
            batch_root_dir=batch_dir,
            fail_closed_hardening=False,
            default_failure_code="worker_timeout",
            fallback_attempt_id="att-ipc-to",
            fallback_job_ids=fallback_jobs,
            complete_ack_path=ack_path,
            heartbeat_interval_s=3600.0,
        )
        assert ack_path.is_file()
        return 0 if not [j for j, d in res["jobs"].items() if d.get("status") != "completed"] else 1

    monkeypatch.setattr(bs, "discover_batch_target", lambda **_: ("b-ipc-to", "https://sched.local"))
    monkeypatch.setattr(bs, "harden_process", lambda **_: True)
    monkeypatch.setattr(bs, "install_logging_policy", lambda *_: None)
    monkeypatch.setattr(bs, "_make_scheduler_call", lambda *a, **kw: _sched_call)
    monkeypatch.setattr(
        bs, "_start_and_smoke_vllm", lambda **kw: (events.append("start_vllm") or _FakeVllm(), None, {})
    )
    monkeypatch.setattr(bs, "_suspend_process_group", lambda _p: events.append("sigstop_vllm"))
    monkeypatch.setattr(
        bs,
        "_resume_process_group",
        lambda _p: (_ for _ in ()).throw(AssertionError("vLLM must NEVER resume after Phase 1 IPC timeout")),
    )
    monkeypatch.setattr(
        bs,
        "_terminate_vllm_proc",
        lambda p, force_kill=False, **_kw: events.append(f"terminate_vllm_force={force_kill}") if p is not None else None,
    )
    monkeypatch.setattr(bs.subprocess, "Popen", lambda cmd, *a, pass_fds=(), **kw: _HungPhase1(list(cmd), pass_fds))
    monkeypatch.setattr(bs.subprocess, "call", _run_phase3_fallback)

    rc = bs.orchestrate_batch(
        prewarm_vllm=True,
        batch_root_dir=batch_dir,
        phase1_ipc_timeout_s=0.15,
        heartbeat_interval_s=3600.0,
    )
    assert rc != 0
    assert len(phase3_cmds) == 1
    assert events == [
        "start_vllm",
        "sigstop_vllm",
        "start_phase_1",
        "terminate_phase_1",
        "reap_phase_1",
        "terminate_vllm_force=True",
        "run_phase_3",
    ]
    assert complete_bodies == [
        {
            "attempt_id": "att-ipc-to",
            "release_state": "unknown",
            "job_failures": {"job-a": "worker_timeout", "job-b": "worker_timeout"},
        }
    ]


def test_orchestrate_batch_phase1_corrupt_ipc_frame_reports_decrypt_failure_preserving_released_state(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Truncated/corrupt Phase 1 IPC frame skips Phase 2, forces non-zero rc, and Phase 3 reports failure."""
    import gen_perimeter.batch_supervisor as bs

    batch_dir = tmp_path / "b_corrupt_ipc"
    batch_dir.mkdir(parents=True)
    complete_bodies: list[dict[str, Any]] = []
    seen_phases: list[str] = []

    class _CorruptPhase1:
        def __init__(self, cmd: list[str], pass_fds: tuple[int, ...] = ()) -> None:
            phase = cmd[cmd.index("--phase") + 1]
            seen_phases.append(phase)
            assert phase == "1"
            fd = int(cmd[cmd.index("--seed-out-fd") + 1])
            assert fd in pass_fds
            # Simulate Phase 1 having written batch_state.json (release_state="released") before writing a truncated frame.
            bs._write_batch_state(
                batch_dir,
                {
                    "batch_id": "b-corrupt",
                    "attempt_id": "att-corrupt",
                    "release_state": "released",
                    "n_jobs": 1,
                    "n_tenants": 1,
                    "isolation_profile": "single_tenant",
                    "jobs": [{"job_id": "job-1", "tenant_id": "t1", "seq": 1, "prev_manifest_hash": None}],
                    "phase1_failures": {},
                },
            )
            os.write(fd, bs.IPC_FRAME_MAGIC + b"\x00\x00\x00\x40truncated")

        def wait(self, timeout: float | None = None) -> int:
            del timeout
            return 0  # Even if child exited 0, parent must return non-zero!

    def _sched_call(method: str, path: str, **kw: Any) -> httpx.Response:
        if method == "POST" and path.endswith("/worker/complete"):
            complete_bodies.append(dict(kw.get("json_body") or {}))
        return httpx.Response(200, json={"status": "completed"})

    def _run_phase3(cmd: list[str], **_kw: Any) -> int:
        seen_phases.append(cmd[cmd.index("--phase") + 1])
        assert "--seed-in-fd" not in cmd
        fcode = cmd[cmd.index("--phase1-failure-code") + 1]
        assert fcode == "worker_decrypt_failed"
        ack_path = Path(cmd[cmd.index("--complete-ack-path") + 1])
        bs.run_batch_phase3(
            batch_id="b-corrupt",
            scheduler_url="https://sched.local",
            batch_root_dir=batch_dir,
            fail_closed_hardening=False,
            default_failure_code=fcode,
            complete_ack_path=ack_path,
            heartbeat_interval_s=3600.0,
        )
        return 1

    monkeypatch.setattr(bs, "discover_batch_target", lambda **_: ("b-corrupt", "https://sched.local"))
    monkeypatch.setattr(bs, "harden_process", lambda **_: True)
    monkeypatch.setattr(bs, "install_logging_policy", lambda *_: None)
    monkeypatch.setattr(bs, "_make_scheduler_call", lambda *a, **kw: _sched_call)
    monkeypatch.setattr(bs.subprocess, "Popen", lambda cmd, *a, pass_fds=(), **kw: _CorruptPhase1(list(cmd), pass_fds))
    monkeypatch.setattr(bs.subprocess, "call", _run_phase3)

    rc = bs.orchestrate_batch(prewarm_vllm=False, batch_root_dir=batch_dir)
    assert rc == 1
    assert seen_phases == ["1", "3"]
    assert complete_bodies == [
        {
            "attempt_id": "att-corrupt",
            "release_state": "released",
            "job_failures": {"job-1": "worker_decrypt_failed"},
        }
    ]
    assert not batch_dir.exists()


def test_orchestrate_batch_phase3_spawn_error_after_phase1_ipc_failure_still_notifies_scheduler(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """If Phase 3 fails to spawn after Phase 1 IPC timeout, parent sends best-effort /worker/complete."""
    import gen_perimeter.batch_supervisor as bs

    complete_bodies: list[dict[str, Any]] = []
    batch_dir = tmp_path / "b_p3_spawn_err"

    class _FakeVllm:
        pid = 616161

    class _SlowPhase1:
        def __init__(self, cmd: list[str], pass_fds: tuple[int, ...] = ()) -> None:
            self._held = os.dup(int(cmd[cmd.index("--seed-out-fd") + 1]))

        def terminate(self) -> None:
            if self._held is not None:
                try:
                    os.close(self._held)
                except OSError:
                    pass
                self._held = None

        def wait(self, timeout: float | None = None) -> int:
            del timeout
            return -15

    def _sched_call(method: str, path: str, **kw: Any) -> httpx.Response:
        if method == "GET" and path.endswith("/worker/batch"):
            return httpx.Response(200, json={"attempt_id": "att-spawn-err", "jobs": [{"job_id": "job-x"}]})
        if method == "POST" and path.endswith("/worker/complete"):
            complete_bodies.append(dict(kw.get("json_body") or {}))
        return httpx.Response(200, json={"ok": True})

    monkeypatch.setattr(bs, "discover_batch_target", lambda **_: ("b-spawn-err", "https://sched.local"))
    monkeypatch.setattr(bs, "harden_process", lambda **_: True)
    monkeypatch.setattr(bs, "install_logging_policy", lambda *_: None)
    monkeypatch.setattr(bs, "_make_scheduler_call", lambda *a, **kw: _sched_call)
    monkeypatch.setattr(bs, "_start_and_smoke_vllm", lambda **kw: (_FakeVllm(), None, {}))
    monkeypatch.setattr(bs, "_suspend_process_group", lambda _p: None)
    monkeypatch.setattr(bs, "_terminate_vllm_proc", lambda *_a, **_kw: None)
    monkeypatch.setattr(bs.subprocess, "Popen", lambda cmd, *a, pass_fds=(), **kw: _SlowPhase1(list(cmd), pass_fds))
    monkeypatch.setattr(
        bs.subprocess,
        "call",
        lambda *a, **kw: (_ for _ in ()).throw(OSError("phase3 exec failed")),
    )

    with pytest.raises(OSError, match="phase3 exec failed"):
        bs.orchestrate_batch(
            prewarm_vllm=True,
            batch_root_dir=batch_dir,
            phase1_ipc_timeout_s=0.15,
            heartbeat_interval_s=3600.0,
        )
    assert complete_bodies == [
        {
            "attempt_id": "att-spawn-err",
            "release_state": "unknown",
            "job_failures": {"job-x": "worker_timeout"},
        }
    ]


def test_orchestrate_batch_vllm_resume_failure_runs_phase3_instead_of_silent_exit(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """If SIGCONT fails after Phase 1 exits, vLLM is force-killed, Phase 2 is skipped, and Phase 3 runs."""
    import gen_perimeter.batch_supervisor as bs

    events: list[str] = []
    phase3_cmds: list[list[str]] = []

    class _FakeVllm:
        pid = 717171

    class _OkPhase1:
        def __init__(self, cmd: list[str], pass_fds: tuple[int, ...] = ()) -> None:
            phase = cmd[cmd.index("--phase") + 1]
            assert phase == "1"
            events.append("start_phase_1")
            fd = int(cmd[cmd.index("--seed-out-fd") + 1])
            payload = bs._encode_phase1_ipc_payload(
                seed_bytes=b"\x88" * 32,
                attempt_id="att-resume-fail",
                release_state="released",
                sealer_contexts={"job-r": {"job_id": "job-r"}},
                phase1_failures={},
            )
            w_dup = os.dup(fd)
            threading.Thread(target=lambda: bs._write_ipc_frame(w_dup, payload)).start()

        def wait(self, timeout: float | None = None) -> int:
            del timeout
            events.append("exit_phase_1")
            return 0

    def _sched_call(method: str, path: str, **kw: Any) -> httpx.Response:
        return httpx.Response(200, json={"attempt_id": "att-resume-fail", "jobs": [{"job_id": "job-r"}]})

    def _fake_call(cmd: list[str], **_kw: Any) -> int:
        phase3_cmds.append(list(cmd))
        events.append("run_phase_3")
        Path(cmd[cmd.index("--complete-ack-path") + 1]).write_bytes(b"1")
        return 1

    monkeypatch.setattr(bs, "discover_batch_target", lambda **_: ("b-resume-fail", "https://sched.local"))
    monkeypatch.setattr(bs, "harden_process", lambda **_: True)
    monkeypatch.setattr(bs, "install_logging_policy", lambda *_: None)
    monkeypatch.setattr(bs, "_make_scheduler_call", lambda *a, **kw: _sched_call)
    monkeypatch.setattr(bs, "_start_and_smoke_vllm", lambda **kw: (_FakeVllm(), None, {}))
    monkeypatch.setattr(bs, "_suspend_process_group", lambda _p: events.append("sigstop_vllm"))
    monkeypatch.setattr(
        bs,
        "_resume_process_group",
        lambda _p: (_ for _ in ()).throw(bs.BatchSupervisorError("sigcont failed")),
    )
    monkeypatch.setattr(
        bs,
        "_terminate_vllm_proc",
        lambda p, force_kill=False, **_kw: events.append(f"terminate_vllm_force={force_kill}") if p is not None else None,
    )
    monkeypatch.setattr(bs.subprocess, "Popen", lambda cmd, *a, pass_fds=(), **kw: _OkPhase1(list(cmd), pass_fds))
    monkeypatch.setattr(bs.subprocess, "call", _fake_call)

    rc = bs.orchestrate_batch(prewarm_vllm=True, batch_root_dir=tmp_path / "b_resume_fail")
    assert rc == 1
    assert events == ["sigstop_vllm", "start_phase_1", "exit_phase_1", "terminate_vllm_force=True", "run_phase_3"]
    assert len(phase3_cmds) == 1
    assert "--seed-in-fd" not in phase3_cmds[0]
    assert phase3_cmds[0][phase3_cmds[0].index("--phase1-failure-code") + 1] == "worker_vllm_failed"


def test_unreaped_phase1_fails_closed_without_running_phase2_or_phase3(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Failed KILL / consecutive wait timeouts abort via whole-worker containment (no Phase 2/3)."""
    import subprocess as _sp
    import gen_perimeter.batch_supervisor as bs

    events: list[str] = []
    complete_bodies: list[dict[str, Any]] = []
    batch_dir = tmp_path / "b_unreaped"

    class _FakeVllm:
        pid = 818181

    class _UnkillablePhase1:
        def __init__(self, cmd: list[str], pass_fds: tuple[int, ...] = ()) -> None:
            self._held = os.dup(int(cmd[cmd.index("--seed-out-fd") + 1]))

        def poll(self) -> int | None:
            return None  # Still alive!

        def terminate(self) -> None:
            events.append("terminate_phase_1")

        def kill(self) -> None:
            events.append("kill_phase_1_failed")
            raise OSError("EPERM")

        def wait(self, timeout: float | None = None) -> int:
            raise _sp.TimeoutExpired(cmd="phase1", timeout=timeout or 0.1)

    def _sched_call(method: str, path: str, **kw: Any) -> httpx.Response:
        if method == "GET" and path.endswith("/worker/batch"):
            return httpx.Response(200, json={"attempt_id": "att-unreaped", "jobs": [{"job_id": "job-u"}]})
        if method == "POST" and path.endswith("/worker/complete"):
            complete_bodies.append(dict(kw.get("json_body") or {}))
        return httpx.Response(200, json={"ok": True})

    monkeypatch.setattr(bs, "discover_batch_target", lambda **_: ("b-unreaped", "https://sched.local"))
    monkeypatch.setattr(bs, "harden_process", lambda **_: True)
    monkeypatch.setattr(bs, "install_logging_policy", lambda *_: None)
    monkeypatch.setattr(bs, "_make_scheduler_call", lambda *a, **kw: _sched_call)
    monkeypatch.setattr(bs, "_start_and_smoke_vllm", lambda **kw: (_FakeVllm(), None, {}))
    monkeypatch.setattr(bs, "_suspend_process_group", lambda _p: events.append("sigstop_vllm"))
    monkeypatch.setattr(
        bs,
        "_terminate_vllm_proc",
        lambda p, force_kill=False, **_kw: events.append(f"terminate_vllm_force={force_kill}") if p is not None else None,
    )
    unkillable_holder: list[_UnkillablePhase1] = []

    def _spawn_unkillable(cmd: list[str], *a: Any, pass_fds: tuple[int, ...] = (), **kw: Any) -> _UnkillablePhase1:
        p = _UnkillablePhase1(list(cmd), pass_fds)
        unkillable_holder.append(p)
        return p

    monkeypatch.setattr(bs.subprocess, "Popen", _spawn_unkillable)
    monkeypatch.setattr(
        bs.subprocess,
        "call",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("Phase 3 must NOT run while Phase 1 is unreaped")),
    )

    try:
        # Also directly verify poll() is None after wait() returns raises BatchSupervisorError.
        class _ZombieFake:
            def poll(self) -> int | None:
                return None

            def terminate(self) -> None:
                pass

            def kill(self) -> None:
                pass

            def wait(self, timeout: float | None = None) -> int:
                del timeout
                return 0

        with pytest.raises(bs.BatchSupervisorError, match="unreaped"):
            bs._terminate_child_proc(_ZombieFake(), grace_s=0.01)

        rc = bs.orchestrate_batch(
            prewarm_vllm=True,
            batch_root_dir=batch_dir,
            phase1_ipc_timeout_s=0.1,
            heartbeat_interval_s=3600.0,
        )
        assert rc == 1
        assert events == ["sigstop_vllm", "terminate_phase_1", "kill_phase_1_failed", "terminate_vllm_force=True"]
        assert complete_bodies == [
            {
                "attempt_id": "att-unreaped",
                "release_state": "unknown",
                "job_failures": {"job-u": "worker_timeout"},
            }
        ]
    finally:
        for p in unkillable_holder:
            try:
                os.close(p._held)
            except OSError:
                pass


def test_atomic_batch_state_and_corrupt_state_falls_back_to_complete_callback(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """_write_batch_state writes atomically and Phase 3 handles truncated batch_state.json."""
    import gen_perimeter.batch_supervisor as bs

    # 1. Atomic write leaves no leftover .tmp files and round-trips cleanly.
    good_dir = tmp_path / "good_state"
    bs._write_batch_state(good_dir, {"batch_id": "b-ok", "jobs": []})
    assert [p.name for p in good_dir.iterdir()] == [bs.BATCH_STATE_FILENAME]
    assert bs._read_batch_state(good_dir) == {"batch_id": "b-ok", "jobs": []}

    # 2. Corrupt/truncated batch_state.json does NOT abort run_batch_phase3 before /worker/complete.
    corrupt_dir = tmp_path / "corrupt_state"
    corrupt_dir.mkdir(parents=True)
    (corrupt_dir / bs.BATCH_STATE_FILENAME).write_text('{"batch_id": "b-corrupt", "jobs": [', encoding="utf-8")
    complete_bodies: list[dict[str, Any]] = []

    def _sched_call(method: str, path: str, **kw: Any) -> httpx.Response:
        if method == "POST" and path.endswith("/worker/complete"):
            complete_bodies.append(dict(kw.get("json_body") or {}))
        return httpx.Response(200, json={"status": "completed"})

    monkeypatch.setattr(bs, "_make_scheduler_call", lambda *a, **kw: _sched_call)
    ack_file = tmp_path / "corrupt.ack"
    res = bs.run_batch_phase3(
        batch_id="b-corrupt",
        scheduler_url="https://sched.local",
        batch_root_dir=corrupt_dir,
        fail_closed_hardening=False,
        default_failure_code="worker_timeout",
        fallback_attempt_id="att-corrupt",
        fallback_job_ids=["job-c1"],
        complete_ack_path=ack_file,
        heartbeat_interval_s=3600.0,
    )
    assert res["jobs"]["job-c1"]["failure_code"] == "worker_timeout"
    assert ack_file.is_file()
    assert not corrupt_dir.exists()
    assert complete_bodies == [
        {
            "attempt_id": "att-corrupt",
            "release_state": "unknown",
            "job_failures": {"job-c1": "worker_timeout"},
        }
    ]


def test_phase1_eof_then_stalled_exit_is_bounded_and_terminated(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Stalled Phase 1 cleanup after immediate pipe EOF is bounded by phase1_exit_grace_s."""
    import subprocess as _sp
    import gen_perimeter.batch_supervisor as bs

    events: list[str] = []
    phase3_cmds: list[list[str]] = []

    class _StalledAfterEofPhase1:
        def __init__(self, cmd: list[str], pass_fds: tuple[int, ...] = ()) -> None:
            phase = cmd[cmd.index("--phase") + 1]
            assert phase == "1"
            events.append("start_phase_1")
            # Do not keep fd open -> immediate EOF after parent closes w1_fd, yet child hangs in cleanup!
            self._terminated = False

        def poll(self) -> int | None:
            return -15 if self._terminated else None

        def terminate(self) -> None:
            events.append("terminate_stalled_phase_1")
            self._terminated = True

        def wait(self, timeout: float | None = None) -> int:
            if not self._terminated:
                raise _sp.TimeoutExpired(cmd="phase1", timeout=timeout or 0.1)
            events.append("reap_stalled_phase_1")
            return -15

    def _fake_call(cmd: list[str], **_kw: Any) -> int:
        phase3_cmds.append(list(cmd))
        Path(cmd[cmd.index("--complete-ack-path") + 1]).write_bytes(b"1")
        return 1

    monkeypatch.setattr(bs, "discover_batch_target", lambda **_: ("b-eof-hang", "https://sched.local"))
    monkeypatch.setattr(bs, "harden_process", lambda **_: True)
    monkeypatch.setattr(bs, "install_logging_policy", lambda *_: None)
    monkeypatch.setattr(bs.subprocess, "Popen", lambda cmd, *a, pass_fds=(), **kw: _StalledAfterEofPhase1(list(cmd), pass_fds))
    monkeypatch.setattr(bs.subprocess, "call", _fake_call)

    rc = bs.orchestrate_batch(
        prewarm_vllm=False,
        batch_root_dir=tmp_path / "b_eof_hang",
        phase1_ipc_timeout_s=5.0,
        phase1_exit_grace_s=0.1,
    )
    assert rc != 0
    assert events == ["start_phase_1", "terminate_stalled_phase_1", "reap_stalled_phase_1"]
    assert len(phase3_cmds) == 1
    assert phase3_cmds[0][phase3_cmds[0].index("--phase1-failure-code") + 1] == "worker_timeout"


def test_phase3_fallback_timeout_and_unacknowledged_crash_trigger_parent_recovery_without_duplicates(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Hung or unacknowledged crashed Phase 3 triggers parent fallback; Step-0 miss recovers jobs."""
    import subprocess as _sp
    import gen_perimeter.batch_supervisor as bs

    # Case 1: Phase 3 fallback times out AND Step-0 metadata had failed (503) -> parent recovers jobs and posts once.
    complete_bodies_1: list[dict[str, Any]] = []
    batch_get_calls = 0

    def _sched_1(method: str, path: str, **kw: Any) -> httpx.Response:
        nonlocal batch_get_calls
        if method == "GET" and path.endswith("/worker/batch"):
            batch_get_calls += 1
            if batch_get_calls == 1:
                return httpx.Response(503, text="temporary outage during step 0")
            return httpx.Response(200, json={"attempt_id": "att-rec", "jobs": [{"job_id": "job-rec"}]})
        if method == "POST" and path.endswith("/worker/complete"):
            complete_bodies_1.append(dict(kw.get("json_body") or {}))
        return httpx.Response(200, json={"ok": True})

    class _HungP1:
        def __init__(self, cmd: list[str], pass_fds: tuple[int, ...] = ()) -> None:
            self._held = os.dup(int(cmd[cmd.index("--seed-out-fd") + 1]))

        def terminate(self) -> None:
            if self._held is not None:
                os.close(self._held)
                self._held = None

        def wait(self, timeout: float | None = None) -> int:
            del timeout
            return -15

    monkeypatch.setattr(bs, "discover_batch_target", lambda **_: ("b-p3-to", "https://sched.local"))
    monkeypatch.setattr(bs, "harden_process", lambda **_: True)
    monkeypatch.setattr(bs, "install_logging_policy", lambda *_: None)
    monkeypatch.setattr(bs, "_make_scheduler_call", lambda *a, **kw: _sched_1)
    monkeypatch.setattr(bs, "_start_and_smoke_vllm", lambda **kw: (type("V", (), {"pid": 1})(), None, {}))
    monkeypatch.setattr(bs, "_suspend_process_group", lambda _p: None)
    monkeypatch.setattr(bs, "_terminate_vllm_proc", lambda *_a, **_kw: None)
    monkeypatch.setattr(bs.subprocess, "Popen", lambda cmd, *a, pass_fds=(), **kw: _HungP1(list(cmd), pass_fds))
    monkeypatch.setattr(
        bs.subprocess,
        "call",
        lambda cmd, **kw: (_ for _ in ()).throw(_sp.TimeoutExpired(cmd=cmd, timeout=kw.get("timeout", 1.0))),
    )

    rc = bs.orchestrate_batch(
        prewarm_vllm=True,
        batch_root_dir=tmp_path / "b_p3_to",
        phase1_ipc_timeout_s=0.1,
        phase3_fallback_timeout_s=0.2,
        heartbeat_interval_s=3600.0,
    )
    assert rc != 0
    assert complete_bodies_1 == [
        {
            "attempt_id": "att-rec",
            "release_state": "unknown",
            "job_failures": {"job-rec": "worker_timeout"},
        }
    ]

    # Case 2: Phase 3 exits non-zero WITHOUT writing complete.ack -> parent sends single fallback callback.
    complete_bodies_2: list[dict[str, Any]] = []

    def _sched_2(method: str, path: str, **kw: Any) -> httpx.Response:
        if method == "GET" and path.endswith("/worker/batch"):
            return httpx.Response(200, json={"attempt_id": "att-unack", "jobs": [{"job_id": "job-unack"}]})
        if method == "POST" and path.endswith("/worker/complete"):
            complete_bodies_2.append(dict(kw.get("json_body") or {}))
        return httpx.Response(200, json={"ok": True})

    monkeypatch.setattr(bs, "_make_scheduler_call", lambda *a, **kw: _sched_2)
    monkeypatch.setattr(bs.subprocess, "call", lambda *a, **kw: 1)  # crashes before writing complete.ack
    rc2 = bs.orchestrate_batch(
        prewarm_vllm=True,
        batch_root_dir=tmp_path / "b_p3_unack",
        phase1_ipc_timeout_s=0.1,
        heartbeat_interval_s=3600.0,
    )
    assert rc2 != 0
    assert complete_bodies_2 == [
        {
            "attempt_id": "att-unack",
            "release_state": "unknown",
            "job_failures": {"job-unack": "worker_timeout"},
        }
    ]


def test_malformed_inner_ipc_payload_and_nonzero_phase1_never_resume_vllm_or_forward_seed(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Invalid JSON inside valid frame or nonzero Phase 1 exit skips vLLM/Phase 2 and seed forwarding."""
    import gen_perimeter.batch_supervisor as bs

    # Case A: Validly framed invalid JSON + rc=0 -> must NOT resume vLLM, must NOT run Phase 2, must NOT pass --seed-in-fd!
    p3_cmds_a: list[list[str]] = []

    class _BadInnerJsonPhase1:
        def __init__(self, cmd: list[str], pass_fds: tuple[int, ...] = ()) -> None:
            phase = cmd[cmd.index("--phase") + 1]
            assert phase == "1", f"Phase 2 must NEVER launch on invalid inner IPC JSON (got phase={phase})"
            w_dup = os.dup(int(cmd[cmd.index("--seed-out-fd") + 1]))
            threading.Thread(target=lambda: bs._write_ipc_frame(w_dup, b"{not valid json")).start()

        def wait(self, timeout: float | None = None) -> int:
            del timeout
            return 0

    monkeypatch.setattr(bs, "discover_batch_target", lambda **_: ("b-bad-inner", "https://sched.local"))
    monkeypatch.setattr(bs, "harden_process", lambda **_: True)
    monkeypatch.setattr(bs, "install_logging_policy", lambda *_: None)
    monkeypatch.setattr(
        bs,
        "_make_scheduler_call",
        lambda *a, **kw: (lambda m, p, **k: httpx.Response(200, json={"attempt_id": "att-bi", "jobs": [{"job_id": "j1"}]})),
    )
    monkeypatch.setattr(bs, "_start_and_smoke_vllm", lambda **kw: (type("V", (), {"pid": 1})(), None, {}))
    monkeypatch.setattr(bs, "_suspend_process_group", lambda _p: None)
    monkeypatch.setattr(
        bs,
        "_resume_process_group",
        lambda _p: (_ for _ in ()).throw(AssertionError("vLLM must NEVER resume on malformed inner IPC payload")),
    )
    monkeypatch.setattr(bs, "_terminate_vllm_proc", lambda *_a, **_kw: None)
    monkeypatch.setattr(bs.subprocess, "Popen", lambda cmd, *a, pass_fds=(), **kw: _BadInnerJsonPhase1(list(cmd), pass_fds))
    monkeypatch.setattr(
        bs.subprocess,
        "call",
        lambda cmd, **kw: (
            p3_cmds_a.append(list(cmd))
            or Path(cmd[cmd.index("--complete-ack-path") + 1]).write_bytes(b"1")
            and 1
        ),
    )

    rc_a = bs.orchestrate_batch(prewarm_vllm=True, batch_root_dir=tmp_path / "b_bad_inner", heartbeat_interval_s=3600.0)
    assert rc_a == 1
    assert len(p3_cmds_a) == 1
    assert "--seed-in-fd" not in p3_cmds_a[0]
    assert p3_cmds_a[0][p3_cmds_a[0].index("--phase1-failure-code") + 1] == "worker_decrypt_failed"

    # Case B: Valid IPC frame + nonzero Phase 1 exit (rc=2) -> must NOT forward seed to Phase 3!
    p3_cmds_b: list[list[str]] = []

    class _ValidFrameNonzeroExitPhase1:
        def __init__(self, cmd: list[str], pass_fds: tuple[int, ...] = ()) -> None:
            phase = cmd[cmd.index("--phase") + 1]
            assert phase == "1", f"Neither Phase 2 nor seeded Phase 3 may spawn via Popen (got phase={phase})"
            payload = bs._encode_phase1_ipc_payload(
                seed_bytes=b"\x99" * 32,
                attempt_id="att-nz",
                release_state="released",
                sealer_contexts={"j1": {"job_id": "j1"}},
                phase1_failures={},
            )
            w_dup = os.dup(int(cmd[cmd.index("--seed-out-fd") + 1]))
            threading.Thread(target=lambda: bs._write_ipc_frame(w_dup, payload)).start()

        def wait(self, timeout: float | None = None) -> int:
            del timeout
            return 2

    monkeypatch.setattr(
        bs.subprocess, "Popen", lambda cmd, *a, pass_fds=(), **kw: _ValidFrameNonzeroExitPhase1(list(cmd), pass_fds)
    )
    monkeypatch.setattr(
        bs.subprocess,
        "call",
        lambda cmd, **kw: (
            p3_cmds_b.append(list(cmd))
            or Path(cmd[cmd.index("--complete-ack-path") + 1]).write_bytes(b"1")
            and 1
        ),
    )

    rc_b = bs.orchestrate_batch(prewarm_vllm=False, batch_root_dir=tmp_path / "b_valid_nz")
    assert rc_b == 2
    assert len(p3_cmds_b) == 1
    assert "--seed-in-fd" not in p3_cmds_b[0]
    assert p3_cmds_b[0][p3_cmds_b[0].index("--phase1-failure-code") + 1] == "worker_decrypt_failed"

    # Case C: Truncated frame raises without retaining seed bytes in the reader frame locals.
    r_fd, w_fd = os.pipe()
    os.write(w_fd, bs.IPC_FRAME_MAGIC + b"\x00\x00\x00\x40" + b"SECRET_SEED_BYTES_32B_MARKER_123")
    os.close(w_fd)
    try:
        bs._read_seed_or_ipc_fd(r_fd, timeout_s=5.0)
        raise AssertionError("expected truncated error")
    except bs.BatchSupervisorError as exc:
        tb = exc.__traceback__
        while tb is not None:
            for val in tb.tb_frame.f_locals.values():
                if isinstance(val, (bytes, bytearray)):
                    assert b"SECRET_SEED_BYTES_32B_MARKER_123" not in bytes(val)
            tb = tb.tb_next


def test_terminate_child_proc_real_subprocesses_sigterm_and_sigkill_escalation() -> None:
    """Real OS subprocess verification of _terminate_child_proc for SIGTERM and SIGTERM-ignoring -> SIGKILL."""
    import subprocess as _sp
    import sys as _sys
    import gen_perimeter.batch_supervisor as bs

    # 1. Normal sleeping Python child exits on SIGTERM and is confirmed reaped.
    p_term = _sp.Popen([_sys.executable, "-c", "import time; time.sleep(60)"])
    rc_term = bs._terminate_child_proc(p_term, grace_s=2.0)
    assert rc_term != 0
    assert p_term.poll() is not None

    # 2. Child that ignores SIGTERM (signals ready via stdout pipe) escalates to SIGKILL and is confirmed reaped.
    p_kill = _sp.Popen(
        [
            _sys.executable,
            "-c",
            "import signal, sys, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); sys.stdout.write('R\\n'); sys.stdout.flush(); time.sleep(60)",
        ],
        stdout=_sp.PIPE,
    )
    try:
        assert p_kill.stdout is not None
        assert p_kill.stdout.readline() == b"R\n"
    finally:
        if p_kill.stdout is not None:
            p_kill.stdout.close()
    rc_kill = bs._terminate_child_proc(p_kill, grace_s=0.15)
    assert rc_kill == -9
    assert p_kill.poll() is not None


def test_phase3_complete_ack_crosses_real_subprocess_boundary_and_rejects_503_and_409(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Real subprocess writes complete.ack into parent 0o700 dir; 503 exhaustion and 409 stale_attempt do not."""
    import subprocess as _sp
    import sys as _sys
    import gen_perimeter.batch_supervisor as bs

    # 1. Real child OS subprocess running run_batch_phase3 with umask 0o077 writes complete.ack into parent's 0o700 dir.
    ack_dir = tmp_path / "p3ack_real"
    ack_dir.mkdir(mode=0o700)
    os.chmod(ack_dir, 0o700)
    ack_file = ack_dir / "complete.ack"
    child_code = (
        "import os, sys, httpx; from pathlib import Path; "
        "os.umask(0o077); "
        "import gen_perimeter.batch_supervisor as bs; "
        "bs._make_scheduler_call = lambda *a, **k: (lambda m, p, **kw: httpx.Response(200, json={'status':'completed'})); "
        "bs.run_batch_phase3(batch_id='b-xproc', scheduler_url='https://sched.local', "
        "batch_root_dir=Path(sys.argv[1]), fail_closed_hardening=False, default_failure_code='worker_timeout', "
        "fallback_attempt_id='att-x', fallback_job_ids=['j-x'], complete_ack_path=Path(sys.argv[2]), heartbeat_interval_s=3600.0)"
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(sys.path)
    res = _sp.run(
        [_sys.executable, "-c", child_code, str(tmp_path / "b_xproc"), str(ack_file)],
        env=env,
        timeout=15.0,
        check=False,
    )
    assert res.returncode == 0
    assert ack_file.is_file() and ack_file.read_bytes() == b"1"

    # 2. Exhausted HTTP 503 retries and non-stale HTTP 409 MUST NOT write complete.ack,
    #    while HTTP 409 {"detail": "stale_attempt"} IS terminal and writes complete.ack so a
    #    superseded worker never retries or overwrites a newer attempt!
    orig_notify = bs._notify_batch_complete
    monkeypatch.setattr(
        bs,
        "_notify_batch_complete",
        lambda *a, **kw: orig_notify(*a, max_attempts=2, max_backoff_s=0.0, sleep_fn=lambda _s: None, **kw),
    )
    for label, resp_obj, expect_ack, expected_posts in (
        ("503", httpx.Response(503, text="down"), False, 2),
        ("409_cas", httpx.Response(409, json={"detail": "cas_conflict"}), False, 1),
        ("409_stale", httpx.Response(409, json={"detail": "stale_attempt"}), True, 1),
    ):
        ack_err = tmp_path / f"fail_{label}.ack"
        post_count = 0

        def _counting_sched(m: str, p: str, _r: httpx.Response = resp_obj, **k: Any) -> httpx.Response:
            nonlocal post_count
            if m == "POST" and p.endswith("/worker/complete"):
                post_count += 1
            return _r

        monkeypatch.setattr(bs, "_make_scheduler_call", lambda *a, fn=_counting_sched, **kw: fn)
        res_err = bs.run_batch_phase3(
            batch_id=f"b-{label}",
            scheduler_url="https://sched.local",
            batch_root_dir=tmp_path / f"missing_{label}",
            fail_closed_hardening=False,
            default_failure_code="worker_timeout",
            fallback_attempt_id=f"att-{label}",
            fallback_job_ids=[f"job-{label}"],
            complete_ack_path=ack_err,
            heartbeat_interval_s=3600.0,
        )
        assert ack_err.is_file() is expect_ack, f"{label}: expected ack={expect_ack}"
        assert res_err["complete_acked"] is expect_ack
        assert post_count == expected_posts, f"{label}: expected {expected_posts} POSTs, got {post_count}"


def test_phase3_null_jobs_state_refreshes_membership_while_preserving_pinned_attempt_id(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Structurally invalid batch_state refreshes job membership while preserving known attempt_id (stale_attempt fence)."""
    import gen_perimeter.batch_supervisor as bs

    null_dir = tmp_path / "null_jobs_state"
    null_dir.mkdir(parents=True)
    (null_dir / bs.BATCH_STATE_FILENAME).write_text(
        json.dumps({"batch_id": "b-null", "attempt_id": "att-bad", "release_state": "released", "jobs": [None]}),
        encoding="utf-8",
    )
    bodies: list[dict[str, Any]] = []
    monkeypatch.setattr(
        bs,
        "_make_scheduler_call",
        lambda *a, **kw: (
            lambda m, p, **k: (
                bodies.append(dict(k.get("json_body") or {})) or httpx.Response(200, json={"ok": True})
                if m == "POST" and p.endswith("/worker/complete")
                else httpx.Response(200, json={"attempt_id": "att-newer-attempt", "jobs": [{"job_id": "job-fresh"}]})
            )
        ),
    )
    ack_null = tmp_path / "null.ack"
    bs.run_batch_phase3(
        batch_id="b-null",
        scheduler_url="https://sched.local",
        batch_root_dir=null_dir,
        fail_closed_hardening=False,
        default_failure_code="worker_timeout",
        fallback_attempt_id="att-pinned-step0",
        fallback_job_ids=["job-stale-dropped", "job-fresh"],
        complete_ack_path=ack_null,
        heartbeat_interval_s=3600.0,
    )
    assert ack_null.is_file()
    assert bodies == [
        {
            "attempt_id": "att-pinned-step0",  # Preserved! Never replaced with att-newer-attempt!
            "release_state": "unknown",
            "job_failures": {"job-fresh": "worker_timeout"},
        }
    ]


def test_framed_32byte_invalid_json_rejected_without_resuming_vllm_or_forwarding_seed(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """32-byte invalid JSON inside a TEEIPC1 frame cannot hit the legacy raw-seed shortcut."""
    import gen_perimeter.batch_supervisor as bs

    bad_32b = b'{"not_valid_json_exact_32_bytes!'
    assert len(bad_32b) == 32
    with pytest.raises(bs.BatchSupervisorError, match="invalid worker IPC payload"):
        bs._decode_phase1_ipc_payload(bad_32b, require_framed=True)

    p3_cmds: list[list[str]] = []

    class _Bad32bFramedPhase1:
        def __init__(self, cmd: list[str], pass_fds: tuple[int, ...] = ()) -> None:
            assert cmd[cmd.index("--phase") + 1] == "1"
            w_dup = os.dup(int(cmd[cmd.index("--seed-out-fd") + 1]))
            threading.Thread(target=lambda: bs._write_ipc_frame(w_dup, bad_32b)).start()

        def wait(self, timeout: float | None = None) -> int:
            del timeout
            return 0

    monkeypatch.setattr(bs, "discover_batch_target", lambda **_: ("b-32b", "https://sched.local"))
    monkeypatch.setattr(bs, "harden_process", lambda **_: True)
    monkeypatch.setattr(bs, "install_logging_policy", lambda *_: None)
    monkeypatch.setattr(
        bs,
        "_make_scheduler_call",
        lambda *a, **kw: (lambda m, p, **k: httpx.Response(200, json={"attempt_id": "att-32b", "jobs": [{"job_id": "j32"}]})),
    )
    monkeypatch.setattr(bs, "_start_and_smoke_vllm", lambda **kw: (type("V", (), {"pid": 1})(), None, {}))
    monkeypatch.setattr(bs, "_suspend_process_group", lambda _p: None)
    monkeypatch.setattr(
        bs,
        "_resume_process_group",
        lambda _p: (_ for _ in ()).throw(AssertionError("32-byte invalid framed JSON must NEVER resume vLLM")),
    )
    monkeypatch.setattr(bs, "_terminate_vllm_proc", lambda *_a, **_kw: None)
    monkeypatch.setattr(bs.subprocess, "Popen", lambda cmd, *a, pass_fds=(), **kw: _Bad32bFramedPhase1(list(cmd), pass_fds))
    monkeypatch.setattr(
        bs.subprocess,
        "call",
        lambda cmd, **kw: (
            p3_cmds.append(list(cmd))
            or Path(cmd[cmd.index("--complete-ack-path") + 1]).write_bytes(b"1")
            and 1
        ),
    )
    rc = bs.orchestrate_batch(prewarm_vllm=True, batch_root_dir=tmp_path / "b_32b", heartbeat_interval_s=3600.0)
    assert rc == 1
    assert len(p3_cmds) == 1
    assert "--seed-in-fd" not in p3_cmds[0]
    assert p3_cmds[0][p3_cmds[0].index("--phase1-failure-code") + 1] == "worker_decrypt_failed"


def test_phase3_fallback_mkdtemp_failure_still_runs_phase3_and_notifies_scheduler(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Tempfile.mkdtemp failure in Phase 3 fallback must not bypass Phase 3 or /worker/complete."""
    import gen_perimeter.batch_supervisor as bs

    p3_cmds: list[list[str]] = []
    complete_bodies: list[dict[str, Any]] = []

    def _sched_call(method: str, path: str, **kw: Any) -> httpx.Response:
        if method == "GET" and path.endswith("/worker/batch"):
            return httpx.Response(200, json={"attempt_id": "att-enospc", "jobs": [{"job_id": "job-enospc"}]})
        if method == "POST" and path.endswith("/worker/complete"):
            complete_bodies.append(dict(kw.get("json_body") or {}))
        return httpx.Response(200, json={"ok": True})

    class _FailP1:
        def __init__(self, cmd: list[str], pass_fds: tuple[int, ...] = ()) -> None:
            del cmd, pass_fds

        def wait(self, timeout: float | None = None) -> int:
            del timeout
            return 2

    monkeypatch.setattr(bs, "discover_batch_target", lambda **_: ("b-enospc", "https://sched.local"))
    monkeypatch.setattr(bs, "harden_process", lambda **_: True)
    monkeypatch.setattr(bs, "install_logging_policy", lambda *_: None)
    monkeypatch.setattr(bs, "_make_scheduler_call", lambda *a, **kw: _sched_call)
    monkeypatch.setattr(bs, "_start_and_smoke_vllm", lambda **kw: (type("V", (), {"pid": 1})(), None, {}))
    monkeypatch.setattr(bs, "_suspend_process_group", lambda _p: None)
    monkeypatch.setattr(bs, "_terminate_vllm_proc", lambda *_a, **_kw: None)
    monkeypatch.setattr(bs.subprocess, "Popen", lambda cmd, *a, pass_fds=(), **kw: _FailP1(list(cmd), pass_fds))
    monkeypatch.setattr(bs.tempfile, "mkdtemp", lambda **_kw: (_ for _ in ()).throw(OSError("ENOSPC")))
    monkeypatch.setattr(bs.subprocess, "call", lambda cmd, **kw: (p3_cmds.append(list(cmd)) or 1))

    rc = bs.orchestrate_batch(prewarm_vllm=True, batch_root_dir=tmp_path / "b_enospc", heartbeat_interval_s=3600.0)
    assert rc == 2
    assert len(p3_cmds) == 1
    assert "--complete-ack-path" not in p3_cmds[0]
    assert complete_bodies == [
        {
            "attempt_id": "att-enospc",
            "release_state": "unknown",
            "job_failures": {"job-enospc": "worker_decrypt_failed"},
        }
    ]


def test_step0_outage_and_phase3_crash_performs_single_parent_recovery_get(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Step-0 GET outage + unacknowledged Phase 3 crash recovers fresh membership once and posts /worker/complete."""
    import gen_perimeter.batch_supervisor as bs

    get_count = 0
    post_bodies: list[dict[str, Any]] = []

    def _sched_once(method: str, path: str, **kw: Any) -> httpx.Response:
        nonlocal get_count
        if method == "GET" and path.endswith("/worker/batch"):
            get_count += 1
            if get_count == 1:
                return httpx.Response(503, text="step0 outage")
            return httpx.Response(200, json={"attempt_id": "att-once", "jobs": [{"job_id": "job-once"}]})
        if method == "POST" and path.endswith("/worker/complete"):
            post_bodies.append(dict(kw.get("json_body") or {}))
        return httpx.Response(200, json={"ok": True})

    class _FailP1:
        def __init__(self, cmd: list[str], pass_fds: tuple[int, ...] = ()) -> None:
            del cmd, pass_fds

        def wait(self, timeout: float | None = None) -> int:
            del timeout
            return 2

    monkeypatch.setattr(bs, "discover_batch_target", lambda **_: ("b-once", "https://sched.local"))
    monkeypatch.setattr(bs, "harden_process", lambda **_: True)
    monkeypatch.setattr(bs, "install_logging_policy", lambda *_: None)
    monkeypatch.setattr(bs, "_make_scheduler_call", lambda *a, **kw: _sched_once)
    monkeypatch.setattr(bs, "_start_and_smoke_vllm", lambda **kw: (type("V", (), {"pid": 1})(), None, {}))
    monkeypatch.setattr(bs, "_suspend_process_group", lambda _p: None)
    monkeypatch.setattr(bs, "_terminate_vllm_proc", lambda *_a, **_kw: None)
    monkeypatch.setattr(bs.subprocess, "Popen", lambda cmd, *a, pass_fds=(), **kw: _FailP1(list(cmd), pass_fds))
    monkeypatch.setattr(bs.subprocess, "call", lambda cmd, **kw: 1)  # crashes before writing complete.ack

    rc = bs.orchestrate_batch(prewarm_vllm=True, batch_root_dir=tmp_path / "b_once", heartbeat_interval_s=3600.0)
    assert rc == 2
    assert get_count == 2  # 1 failed Step-0 GET + 1 parent recovery GET
    assert post_bodies == [
        {
            "attempt_id": "att-once",
            "release_state": "unknown",
            "job_failures": {"job-once": "worker_decrypt_failed"},
        }
    ]


def test_seeded_phase3_unacknowledged_crash_triggers_parent_fallback_with_released_state(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """If seeded Phase 3 crashes before writing complete.ack (e.g. OOM), parent notifies /worker/complete."""
    import gen_perimeter.batch_supervisor as bs

    complete_bodies: list[dict[str, Any]] = []

    class _SeededP3CrashProc:
        def __init__(self, cmd: list[str], pass_fds: tuple[int, ...] = ()) -> None:
            self._phase = cmd[cmd.index("--phase") + 1]
            if self._phase == "1":
                payload = bs._encode_phase1_ipc_payload(
                    seed_bytes=b"\x44" * 32,
                    attempt_id="att-seeded-crash",
                    release_state="released",
                    sealer_contexts={"job-s1": {"job_id": "job-s1"}},
                    phase1_failures={},
                )
                w_dup = os.dup(int(cmd[cmd.index("--seed-out-fd") + 1]))
                threading.Thread(target=lambda: bs._write_ipc_frame(w_dup, payload)).start()
            elif self._phase == "3":
                assert "--complete-ack-path" in cmd
                self._r3 = os.dup(int(cmd[cmd.index("--seed-in-fd") + 1]))

        def wait(self, timeout: float | None = None) -> int:
            del timeout
            if self._phase == "3":
                bs._read_ipc_frame(self._r3)
                # Simulate OOM/crash before writing complete.ack!
                return 137
            return 0

    def _sched_call(method: str, path: str, **kw: Any) -> httpx.Response:
        if method == "GET" and path.endswith("/worker/batch"):
            return httpx.Response(200, json={"attempt_id": "att-seeded-crash", "jobs": [{"job_id": "job-s1"}]})
        if method == "POST" and path.endswith("/worker/complete"):
            complete_bodies.append(dict(kw.get("json_body") or {}))
        return httpx.Response(200, json={"ok": True})

    monkeypatch.setattr(bs, "discover_batch_target", lambda **_: ("b-seeded-crash", "https://sched.local"))
    monkeypatch.setattr(bs, "harden_process", lambda **_: True)
    monkeypatch.setattr(bs, "install_logging_policy", lambda *_: None)
    monkeypatch.setattr(bs, "_make_scheduler_call", lambda *a, **kw: _sched_call)
    monkeypatch.setattr(bs.subprocess, "Popen", lambda cmd, *a, pass_fds=(), **kw: _SeededP3CrashProc(list(cmd), pass_fds))

    rc = bs.orchestrate_batch(prewarm_vllm=False, batch_root_dir=tmp_path / "b_seeded_crash")
    assert rc == 137
    assert complete_bodies == [
        {
            "attempt_id": "att-seeded-crash",
            "release_state": "released",
            "job_failures": {"job-s1": "worker_seal_failed"},
        }
    ]


def test_seeded_phase3_timeout_and_acked_nonzero_and_early_completed_exclusion(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Seeded Phase 3 timeout kills child and notifies once; acked nonzero sends no duplicate; early-completed excluded."""
    import subprocess as _sp
    import gen_perimeter.batch_supervisor as bs

    # 1. Seeded Phase 3 timeout -> terminates child and reports worker_timeout with released state, excluding early_completed job.
    complete_timeout: list[dict[str, Any]] = []
    terminated: list[bool] = []

    class _SeededTimeoutProc:
        def __init__(self, cmd: list[str], pass_fds: tuple[int, ...] = ()) -> None:
            self._mode = "seal" if "--seal-job" in cmd else cmd[cmd.index("--phase") + 1]
            self._killed = False
            if self._mode == "1":
                payload = bs._encode_phase1_ipc_payload(
                    seed_bytes=b"\x55" * 32,
                    attempt_id="att-s-to",
                    release_state="released",
                    sealer_contexts={
                        "job-done": {"job_id": "job-done", "tenant_id": "t1", "seq": 1, "prev_manifest_hash": None},
                        "job-pend": {"job_id": "job-pend", "tenant_id": "t2", "seq": 1, "prev_manifest_hash": None},
                    },
                    phase1_failures={},
                )
                w_dup = os.dup(int(cmd[cmd.index("--seed-out-fd") + 1]))
                threading.Thread(target=lambda: bs._write_ipc_frame(w_dup, payload)).start()
            elif self._mode == "2":
                w_ev = os.dup(int(cmd[cmd.index("--done-out-fd") + 1]))
                def _emit() -> None:
                    os.write(w_ev, (json.dumps({"event": "extracted", "job_id": "job-done"}) + "\n").encode())
                    os.close(w_ev)
                threading.Thread(target=_emit).start()
            elif self._mode == "seal":
                r_in = os.dup(int(cmd[cmd.index("--seed-in-fd") + 1]))
                w_st = os.dup(int(cmd[cmd.index("--status-out-fd") + 1]))
                def _seal() -> None:
                    bs._read_ipc_frame(r_in)
                    os.write(w_st, (json.dumps({"job_id": "job-done", "status": "completed"}) + "\n").encode())
                    os.close(w_st)
                threading.Thread(target=_seal).start()
            elif self._mode == "3":
                self._r3 = os.dup(int(cmd[cmd.index("--seed-in-fd") + 1]))

        def poll(self) -> int | None:
            return -15 if self._killed else (None if self._mode == "3" else 0)

        def terminate(self) -> None:
            self._killed = True
            terminated.append(True)

        def wait(self, timeout: float | None = None) -> int:
            if self._mode == "3":
                if not self._killed:
                    bs._read_ipc_frame(self._r3)
                    raise _sp.TimeoutExpired(cmd="phase3", timeout=timeout or 0.1)
                return -15
            return 0

    def _sched_to(method: str, path: str, **kw: Any) -> httpx.Response:
        if method == "GET" and path.endswith("/worker/batch"):
            return httpx.Response(
                200,
                json={"attempt_id": "att-s-to", "jobs": [{"job_id": "job-done"}, {"job_id": "job-pend"}]},
            )
        if method == "POST" and path.endswith("/worker/complete"):
            complete_timeout.append(dict(kw.get("json_body") or {}))
        return httpx.Response(200, json={"ok": True})

    monkeypatch.setattr(bs, "discover_batch_target", lambda **_: ("b-s-to", "https://sched.local"))
    monkeypatch.setattr(bs, "harden_process", lambda **_: True)
    monkeypatch.setattr(bs, "install_logging_policy", lambda *_: None)
    monkeypatch.setattr(bs, "_make_scheduler_call", lambda *a, **kw: _sched_to)
    monkeypatch.setattr(bs.subprocess, "Popen", lambda cmd, *a, pass_fds=(), **kw: _SeededTimeoutProc(list(cmd), pass_fds))

    rc = bs.orchestrate_batch(
        prewarm_vllm=False,
        batch_root_dir=tmp_path / "b_s_to",
        phase3_seeded_timeout_s=0.1,
    )
    assert rc == 1
    assert terminated == [True]
    assert complete_timeout == [
        {
            "attempt_id": "att-s-to",
            "release_state": "released",
            "job_failures": {"job-pend": "worker_timeout"},
        }
    ]

    # 2. Seeded Phase 3 exits nonzero WITH complete.ack written (non-empty batch) -> ZERO duplicate parent POST!
    parent_posts: list[dict[str, Any]] = []

    class _SeededAckedNonzeroProc:
        def __init__(self, cmd: list[str], pass_fds: tuple[int, ...] = ()) -> None:
            self._phase = cmd[cmd.index("--phase") + 1]
            self._ack = Path(cmd[cmd.index("--complete-ack-path") + 1]) if "--complete-ack-path" in cmd else None
            if self._phase == "1":
                payload = bs._encode_phase1_ipc_payload(
                    seed_bytes=b"\x66" * 32,
                    attempt_id="att-s-ack",
                    release_state="released",
                    sealer_contexts={"job-acked": {"job_id": "job-acked", "tenant_id": "t1", "seq": 1}},
                    phase1_failures={},
                )
                w_dup = os.dup(int(cmd[cmd.index("--seed-out-fd") + 1]))
                threading.Thread(target=lambda: bs._write_ipc_frame(w_dup, payload)).start()
            elif self._phase == "3":
                self._r3 = os.dup(int(cmd[cmd.index("--seed-in-fd") + 1]))

        def wait(self, timeout: float | None = None) -> int:
            del timeout
            if self._phase == "3":
                bs._read_ipc_frame(self._r3)
                assert self._ack is not None
                self._ack.write_bytes(b"1")
                return 1
            return 0

    def _sched_acked_nonzero(m: str, p: str, **k: Any) -> httpx.Response:
        if m == "GET" and p.endswith("/worker/batch"):
            return httpx.Response(200, json={"attempt_id": "att-s-ack", "jobs": [{"job_id": "job-acked"}]})
        if m == "POST" and p.endswith("/worker/complete"):
            parent_posts.append(dict(k.get("json_body") or {}))
        return httpx.Response(200, json={"ok": True})

    monkeypatch.setattr(bs, "_make_scheduler_call", lambda *a, **kw: _sched_acked_nonzero)
    monkeypatch.setattr(
        bs.subprocess, "Popen", lambda cmd, *a, pass_fds=(), **kw: _SeededAckedNonzeroProc(list(cmd), pass_fds)
    )
    rc2 = bs.orchestrate_batch(prewarm_vllm=False, batch_root_dir=tmp_path / "b_s_ack")
    assert rc2 == 1
    assert parent_posts == []


def test_phase3_staged_sweep_on_ipc_failure_and_corrupt_state_ipc_fallback(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """IPC/seed error sweeps staged_for_seal jobs into worker_seal_failed; corrupt state sweeps ipc_contexts."""
    import gen_perimeter.batch_supervisor as bs

    # Case 1: Valid batch_state with an extracted job in staged_for_seal, but IPC seed read/decode fails ->
    # finally sweeps staged_for_seal into job_failures["job-staged"] = "worker_seal_failed" before /worker/complete.
    bdir1 = tmp_path / "b_staged_ipc_fail"
    bdir1.mkdir(parents=True)
    (bdir1 / bs.BATCH_STATE_FILENAME).write_text(
        json.dumps(
            {
                "batch_id": "b-staged",
                "attempt_id": "att-staged",
                "release_state": "released",
                "jobs": [{"job_id": "job-staged", "seq": 1, "prev_manifest_hash": None}],
                "phase2_outcomes": {"job-staged": {"status": "extracted"}},
            }
        ),
        encoding="utf-8",
    )
    posts1: list[dict[str, Any]] = []
    monkeypatch.setattr(
        bs,
        "_make_scheduler_call",
        lambda *a, **kw: (
            lambda m, p, **k: (
                posts1.append(dict(k.get("json_body") or {})) or httpx.Response(200, json={"ok": True})
                if m == "POST" and p.endswith("/worker/complete")
                else httpx.Response(200, json={"ok": True})
            )
        ),
    )
    r_bad, w_bad = os.pipe()
    bs._write_ipc_frame(w_bad, b"{corrupt_json_payload")
    with pytest.raises(bs.BatchSupervisorError):
        bs.run_batch_phase3(
            batch_id="b-staged",
            scheduler_url="https://sched.local",
            batch_root_dir=bdir1,
            fail_closed_hardening=False,
            seed_in_fd=r_bad,
            heartbeat_interval_s=3600.0,
        )
    assert posts1 == [
        {
            "attempt_id": "att-staged",
            "release_state": "released",
            "job_failures": {"job-staged": "worker_seal_failed"},
        }
    ]

    # Case 2: Seeded path with corrupt batch_state.json -> fails ipc_contexts jobs minus early_completed!
    bdir2 = tmp_path / "b_corrupt_seeded"
    bdir2.mkdir(parents=True)
    (bdir2 / bs.BATCH_STATE_FILENAME).write_text("{corrupt", encoding="utf-8")
    posts2: list[dict[str, Any]] = []
    monkeypatch.setattr(
        bs,
        "_make_scheduler_call",
        lambda *a, **kw: (
            lambda m, p, **k: (
                posts2.append(dict(k.get("json_body") or {})) or httpx.Response(200, json={"ok": True})
                if m == "POST" and p.endswith("/worker/complete")
                else httpx.Response(200, json={"ok": True})
            )
        ),
    )
    r_ok, w_ok = os.pipe()
    payload = bs._encode_phase1_ipc_payload(
        seed_bytes=b"\x71" * 32,
        attempt_id="att-cs",
        release_state="released",
        sealer_contexts={
            "job-done": {"job_id": "job-done"},
            "job-unsealed": {"job_id": "job-unsealed"},
        },
        phase1_failures={},
        early_completed={"job-done": {"job_id": "job-done", "status": "completed", "manifest_sha256": "abc"}},
    )
    bs._write_ipc_frame(w_ok, payload)
    res2 = bs.run_batch_phase3(
        batch_id="b-cs",
        scheduler_url="https://sched.local",
        batch_root_dir=bdir2,
        fail_closed_hardening=False,
        seed_in_fd=r_ok,
        heartbeat_interval_s=3600.0,
    )
    assert res2["jobs"]["job-done"]["status"] == "completed"
    assert res2["jobs"]["job-unsealed"]["failure_code"] == "worker_seal_failed"
    assert posts2 == [
        {
            "attempt_id": "att-cs",
            "release_state": "released",
            "job_failures": {"job-unsealed": "worker_seal_failed"},
        }
    ]


def test_phase3_preserves_phase1_failure_code_clamps_unreleased_and_guards_out_dir_and_hb_exit(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Preserves phase1_failures over worker_extract_failed, clamps unreleased->unknown in finally, tolerates non-str out_dir & hb exit error."""
    import gen_perimeter.batch_supervisor as bs

    bdir = tmp_path / "b_p1_clamp"
    bdir.mkdir(parents=True)
    (bdir / bs.BATCH_STATE_FILENAME).write_text(
        json.dumps(
            {
                "batch_id": "b-clamp",
                "attempt_id": "att-clamp",
                "release_state": "unreleased",
                "jobs": [
                    {"job_id": "job-p1fail", "seq": 1, "prev_manifest_hash": None},
                    {"job_id": "job-badout", "seq": 1, "prev_manifest_hash": None},
                ],
                "phase1_failures": {"job-p1fail": "worker_decrypt_failed"},
                "phase2_outcomes": {
                    "job-badout": {"status": "extracted", "out_dir": 12345},
                },
            }
        ),
        encoding="utf-8",
    )
    posts: list[dict[str, Any]] = []
    monkeypatch.setattr(
        bs,
        "_make_scheduler_call",
        lambda *a, **kw: (
            lambda m, p, **k: (
                posts.append(dict(k.get("json_body") or {})) or httpx.Response(200, json={"ok": True})
                if m == "POST" and p.endswith("/worker/complete")
                else httpx.Response(200, json={"ok": True})
            )
        ),
    )

    class _ExplodingHB:
        def __init__(self, **kw: Any) -> None:
            del kw

        def __enter__(self) -> Any:
            return self

        def set_attempt_id(self, _att: str) -> None:
            pass

        def __exit__(self, *args: Any) -> None:
            raise RuntimeError("heartbeat stop error")

    monkeypatch.setattr(bs, "_WorkerHeartbeat", _ExplodingHB)
    # Also pass framed IPC with release_state="unreleased" to prove the clamp in finally is final.
    r_ipc, w_ipc = os.pipe()
    bs._write_ipc_frame(
        w_ipc,
        bs._encode_phase1_ipc_payload(
            seed_bytes=b"\x82" * 32,
            attempt_id="att-clamp",
            release_state="unreleased",
            sealer_contexts={},
            phase1_failures={},
        ),
    )
    ack = tmp_path / "clamp.ack"
    # Seal for job-badout will fail cleanly (missing files) without aborting on int out_dir=12345,
    # and hb_ctx.__exit__ raising will not block /worker/complete.
    bs.run_batch_phase3(
        batch_id="b-clamp",
        scheduler_url="https://sched.local",
        batch_root_dir=bdir,
        fail_closed_hardening=False,
        seed_in_fd=r_ipc,
        default_failure_code="worker_timeout",
        complete_ack_path=ack,
        heartbeat_interval_s=3600.0,
    )
    assert ack.is_file()
    assert len(posts) == 1
    assert posts[0]["release_state"] == "unknown"  # Clamped from "unreleased"!
    assert posts[0]["job_failures"]["job-p1fail"] == "worker_decrypt_failed"  # Preserved over worker_extract_failed!
    assert "job-badout" in posts[0]["job_failures"]


def test_phase3_exit_zero_without_ack_and_phase_main_cli_ack_handling_and_pipe_popen_failures(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Parent retries on unacked rc3==0; _phase_main parses --complete-ack-path & exits 1 on unacked 503; pipe/Popen errors notify once."""
    import gen_perimeter.batch_supervisor as bs

    # 1. Real _phase_main CLI parsing of --phase 3 --complete-ack-path: 200 -> rc=0 + ack; 503 -> rc=1 + no ack.
    monkeypatch.setattr(bs, "harden_process", lambda **_: True)
    monkeypatch.setattr(bs, "install_logging_policy", lambda *_: None)
    orig_notify = bs._notify_batch_complete
    monkeypatch.setattr(
        bs,
        "_notify_batch_complete",
        lambda *a, **kw: orig_notify(*a, max_attempts=1, max_backoff_s=0.0, sleep_fn=lambda _s: None, **kw),
    )

    ack_cli_ok = tmp_path / "cli_ok.ack"
    monkeypatch.setattr(
        bs,
        "_make_scheduler_call",
        lambda *a, **kw: (lambda m, p, **k: httpx.Response(200, json={"status": "completed"})),
    )
    rc_ok = bs._phase_main(
        [
            "--phase",
            "3",
            "--batch-id",
            "b-cli-ok",
            "--scheduler-url",
            "https://sched.local",
            "--batch-root",
            str(tmp_path / "empty_cli_ok"),
            "--complete-ack-path",
            str(ack_cli_ok),
        ]
    )
    assert rc_ok == 0
    assert ack_cli_ok.is_file()

    ack_cli_503 = tmp_path / "cli_503.ack"
    monkeypatch.setattr(
        bs,
        "_make_scheduler_call",
        lambda *a, **kw: (lambda m, p, **k: httpx.Response(503, text="unavailable")),
    )
    rc_503 = bs._phase_main(
        [
            "--phase",
            "3",
            "--batch-id",
            "b-cli-503",
            "--scheduler-url",
            "https://sched.local",
            "--batch-root",
            str(tmp_path / "empty_cli_503"),
            "--complete-ack-path",
            str(ack_cli_503),
        ]
    )
    assert rc_503 == 1
    assert not ack_cli_503.is_file()

    # 2. Seeded Phase 3 exits 0 WITHOUT writing complete.ack -> parent still posts fallback!
    unacked_zero_posts: list[dict[str, Any]] = []

    class _SeededUnackedZeroProc:
        def __init__(self, cmd: list[str], pass_fds: tuple[int, ...] = ()) -> None:
            self._phase = cmd[cmd.index("--phase") + 1]
            if self._phase == "1":
                payload = bs._encode_phase1_ipc_payload(
                    seed_bytes=b"\x91" * 32,
                    attempt_id="att-u0",
                    release_state="released",
                    sealer_contexts={"job-u0": {"job_id": "job-u0"}},
                    phase1_failures={},
                )
                w_dup = os.dup(int(cmd[cmd.index("--seed-out-fd") + 1]))
                threading.Thread(target=lambda: bs._write_ipc_frame(w_dup, payload)).start()
            elif self._phase == "3":
                self._r3 = os.dup(int(cmd[cmd.index("--seed-in-fd") + 1]))

        def wait(self, timeout: float | None = None) -> int:
            del timeout
            if self._phase == "3":
                bs._read_ipc_frame(self._r3)
                return 0  # Exits 0 without creating complete.ack!
            return 0

    def _sched_u0(m: str, p: str, **k: Any) -> httpx.Response:
        if m == "GET" and p.endswith("/worker/batch"):
            return httpx.Response(200, json={"attempt_id": "att-u0", "jobs": [{"job_id": "job-u0"}]})
        if m == "POST" and p.endswith("/worker/complete"):
            unacked_zero_posts.append(dict(k.get("json_body") or {}))
        return httpx.Response(200, json={"ok": True})

    monkeypatch.setattr(bs, "discover_batch_target", lambda **_: ("b-u0", "https://sched.local"))
    monkeypatch.setattr(bs, "_make_scheduler_call", lambda *a, **kw: _sched_u0)
    monkeypatch.setattr(
        bs.subprocess, "Popen", lambda cmd, *a, pass_fds=(), **kw: _SeededUnackedZeroProc(list(cmd), pass_fds)
    )
    bs.orchestrate_batch(prewarm_vllm=False, batch_root_dir=tmp_path / "b_u0")
    assert unacked_zero_posts == [
        {
            "attempt_id": "att-u0",
            "release_state": "released",
            "job_failures": {"job-u0": "worker_seal_failed"},
        }
    ]

    # 3. Seeded Phase 3 os.pipe() and Popen() failures both invoke parent fallback with released state!
    for fail_mode in ("pipe", "popen"):
        err_posts: list[dict[str, Any]] = []

        def _sched_err(m: str, p: str, _posts: list[dict[str, Any]] = err_posts, **k: Any) -> httpx.Response:
            if m == "GET" and p.endswith("/worker/batch"):
                return httpx.Response(200, json={"attempt_id": f"att-{fail_mode}", "jobs": [{"job_id": f"job-{fail_mode}"}]})
            if m == "POST" and p.endswith("/worker/complete"):
                _posts.append(dict(k.get("json_body") or {}))
            return httpx.Response(200, json={"ok": True})

        real_pipe = os.pipe
        pipe_calls = 0

        def _failing_pipe() -> tuple[int, int]:
            nonlocal pipe_calls
            pipe_calls += 1
            # pipe 1 = Phase 1, pipe 2 = Phase 2, pipe 3 = seeded Phase 3
            if fail_mode == "pipe" and pipe_calls == 3:
                raise OSError("EMFILE")
            return real_pipe()

        def _popen_for_mode(cmd: list[str], *a: Any, pass_fds: tuple[int, ...] = (), **kw: Any) -> Any:
            phase = cmd[cmd.index("--phase") + 1]
            if fail_mode == "popen" and phase == "3":
                raise OSError("ENOMEM")
            return _SeededUnackedZeroProc(list(cmd), pass_fds)

        monkeypatch.setattr(bs, "_make_scheduler_call", lambda *a, fn=_sched_err, **kw: fn)
        monkeypatch.setattr(bs.os, "pipe", _failing_pipe)
        monkeypatch.setattr(bs.subprocess, "Popen", _popen_for_mode)
        with pytest.raises(OSError):
            bs.orchestrate_batch(prewarm_vllm=False, batch_root_dir=tmp_path / f"b_{fail_mode}")
        monkeypatch.setattr(bs.os, "pipe", real_pipe)
        assert err_posts == [
            {
                "attempt_id": "att-u0",  # Pinned from Phase 1 IPC; never overwritten by GET /worker/batch!
                "release_state": "released",
                "job_failures": {f"job-{fail_mode}": "worker_seal_failed"},
            }
        ]
