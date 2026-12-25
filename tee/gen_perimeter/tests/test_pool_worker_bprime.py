"""The reusable warm-pool worker: the stop-the-world join and the model server's hardening.

Covered:
  1. The server's `--disable-uvicorn-access-log`, `VLLM_API_KEY` by environment only (never argv, `repr=False`), the post-exec
     `PR_SET_DUMPABLE=0` wrapper and the bounded ring-buffered 0o600 log pipe (truncatable at rollover).
  2. `scrape_vllm_engine_state()`: running and waiting requests and prefix-cache queries, with Bearer auth, fail-closed on a missing gauge.
  3. `GlobalFairQueue` quiesce and resume, paused-time deadline credit, `register()` held while quiesced, a clean revert on timeout.
  4. `JobScopedVLLMProxy`: the upstream key stays with the parent, a strict list of body fields, upstream pool close and one retry after resume.
  5. The binary seed IPC with an mlock'd `bytearray` and no base64 copy of the seed.
  6. The `/proc` state `T` check, which holds back GO while any other process is runnable.
  7. A traced Phase 1 exits with its own code and the pool drains, with no key generated.
  8. A stalled `/worker/release` is ended by the dead-man watchdog, the partial `in/` is scrubbed and the other jobs resume.
  9. An orphan engine request blocks the stop.
 10. The health probe is held back during the stop, so the stop cannot poison the pool.
 11. A person alone on a warm VM gets no engine metrics or latency percentiles in telemetry, and vLLM log tails are never reported.
 12. Warm in-VM generation rollover restarts the server, sweeps orphans, rotates the key and scrubs the jobs.
 13. `409 stale_epoch` drains at once, another VM mode is refused before the stop, and the worker finds its target in metadata.
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import http.server
import json
import os
import socketserver
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from cache_engine_mock import CacheEngine  # the mock model server with prefix-cache counters

from gen_perimeter import batch_supervisor as bs
from gen_perimeter.runner import discover_worker_target as runner_discover_worker_target
from gen_perimeter.vllm_launcher import VLLMLaunchConfig, build_vllm_command as launcher_build_cmd
from tee_platform.core.contracts import VLLMLaunchSpec
from tee_platform.core.crypto import (
    ISOLATION_PROFILE_SHARED_TEE,
    RELEASE_BATCH_SCHEMA_V2,
    RELEASE_RECEIPT_SCHEMA_V2,
    SIG_DOMAIN_BATCH_RELEASE_V2,
    THREADLINE_COMPAT_DOMAIN,
    KeyReleasePayload,
    batch_leaf_doc,
    batch_leaf_hash,
    batch_merkle_proof,
    batch_merkle_root,
    broker_release_aad,
    canonical_json,
    compute_batch_commitment,
    generate_ed25519_keypair,
    generate_x25519_keypair,
    seal_broker_job_release,
    sign_broker_message,
    verify_broker_message,
)
from tee_platform.core.hardening import directory_digest_sha256, write_private_bytes
from tee_platform.perimeter.vllm import (
    BoundedRingLogWriter,
    FairQueueTimeoutError,
    FairQueueUnavailableError,
    GlobalFairQueue,
    JobScopedVLLMProxy,
    VLLMConfigError,
    build_vllm_command,
    build_vllm_env,
    scrape_vllm_engine_state,
    spawn_vllm_process,
)

NOW = 1_800_000_000
WORKER_IMAGE = "sha256:" + "77" * 32
BROKER_BOOT_ID = "bb" * 32
BROKER_EPOCH_1 = "e1" * 32


def _setup_mock_weights(tmp_path: Path) -> tuple[Path, Path, str]:
    weights_dir = tmp_path / "weights"
    weights_dir.mkdir(parents=True, exist_ok=True)
    (weights_dir / "model.safetensors").write_bytes(b"FAKE_H100_WEIGHTS")
    weights_hash = directory_digest_sha256(weights_dir)
    rm_path = tmp_path / "runtime-manifest.json"
    rm_path.write_text(
        json.dumps({
            "schema_version": "threadline-runtime-manifest-v1",
            "model_family": "other",
            "image_digest": WORKER_IMAGE,
            "weights_hash": weights_hash,
        }),
        encoding="utf-8",
    )
    return rm_path, weights_dir, weights_hash


def _make_encrypted_bundle(owner: str = "Alice") -> tuple[bytes, bytes, str]:
    b_key = os.urandom(32)
    jsonl = (
        json.dumps({"stream": "meta", "record": {"owner_name": owner, "time_zone": "UTC"}}) + "\n"
    ).encode("utf-8")
    nonce = os.urandom(12)
    ct = nonce + ChaCha20Poly1305(b_key).encrypt(nonce, gzip.compress(jsonl), b"")
    manifest_sha = hashlib.sha256(
        canonical_json({"b0": hashlib.sha256(ct).hexdigest()})
    ).hexdigest()
    return b_key, ct, manifest_sha


class _MiniSignedPoolBroker:
    """Minimal cryptographically authentic Key-Broker responder for pool-worker unit tests."""

    def __init__(self, *, weights_hash: str, broker_epoch: str = BROKER_EPOCH_1) -> None:
        self.ed_priv, self.ed_pub = generate_ed25519_keypair()
        self.ed_pub_b64 = base64.b64encode(self.ed_pub).decode("ascii")
        self.boot_id = BROKER_BOOT_ID
        self.broker_epoch = broker_epoch
        self.weights_hash = weights_hash
        self.instance_id_sha = hashlib.sha256(b"1234567890123456789").hexdigest()

    def build_batch_doc(
        self,
        *,
        batch_id: str,
        attempt_id: str,
        jobs_spec: list[dict[str, Any]],
        vm_mode: str = "shared_pool",
        broker_epoch: str | None = None,
    ) -> tuple[dict[str, Any], bytes, str]:
        broker_nonce = os.urandom(32)
        commit_specs = [
            {
                "job_id": j["job_id"],
                "grant_id": j["grant_id"],
                "tenant_id": j["tenant_id"],
                "grant_digest": j["grant_digest"],
                "input_manifest_sha256": j["input_manifest_sha256"],
                "seq": j["seq"],
                "prev_manifest_hash": j["prev_manifest_hash"],
            }
            for j in jobs_spec
        ]
        commitment = compute_batch_commitment(
            batch_id=batch_id,
            attempt_id=attempt_id,
            job_specs=commit_specs,
        )
        res_body = {
            "batch_id": batch_id,
            "attempt_id": attempt_id,
            "broker_boot_id": self.boot_id,
            "broker_ed25519_pub_b64": self.ed_pub_b64,
            "broker_nonce_b64": base64.b64encode(broker_nonce).decode("ascii"),
            "batch_commitment": commitment,
            "job_ids": sorted(j["job_id"] for j in jobs_spec),
            "vm_mode": vm_mode,
        }
        res_sig = sign_broker_message(bs.SIG_DOMAIN_BATCH_RESERVE, res_body, self.ed_priv)
        doc = {
            "batch_id": batch_id,
            "attempt_id": attempt_id,
            "vm_mode": vm_mode,
            "broker_epoch": broker_epoch or self.broker_epoch,
            "reservation": {"reservation": res_body, "signature_b64": res_sig},
            "jobs": [
                {
                    "job_id": j["job_id"],
                    "tenant_id": j["tenant_id"],
                    "grant_id": j["grant_id"],
                    "seq": j["seq"],
                    "prev_manifest_hash": j["prev_manifest_hash"],
                    "input_manifest_sha256": j["input_manifest_sha256"],
                    "bundle_ids": ["b0"],
                    "uploaded_bundles": {"b0": {"sha256": hashlib.sha256(j["ct"]).hexdigest()}},
                }
                for j in jobs_spec
            ],
        }
        return doc, broker_nonce, commitment

    def build_release_response(
        self,
        *,
        batch_id: str,
        attempt_id: str,
        broker_nonce: bytes,
        commitment: str,
        jobs_spec: list[dict[str, Any]],
        release_req: dict[str, Any],
        generation_cap: int = 4,
    ) -> dict[str, Any]:
        worker_x_pub = base64.b64decode(release_req["worker_x25519_pub_b64"])
        worker_ed_pub_b64 = release_req["worker_ed25519_pub_b64"]
        worker_ed_pub = base64.b64decode(worker_ed_pub_b64)
        oidc_jwt = release_req["oidc_jwt"]
        worker_jwt_bytes = oidc_jwt.encode("utf-8")
        worker_jwt_sha = hashlib.sha256(worker_jwt_bytes).hexdigest()

        # Verify worker_pool_state Ed25519 signature exactly as Key-Broker does!
        pool_state = release_req["worker_pool_state"]
        verify_broker_message(
            bs.SIG_DOMAIN_WORKER_POOL_STATE,
            pool_state,
            release_req["worker_pool_state_sig_b64"],
            worker_ed_pub,
        )

        sorted_jobs = sorted(jobs_spec, key=lambda x: x["job_id"])
        envelopes: list[dict[str, Any]] = []
        for j in sorted_jobs:
            aad_bytes = broker_release_aad(
                broker_boot_id=self.boot_id,
                batch_id=batch_id,
                attempt_id=attempt_id,
                batch_commitment_hex=commitment,
                job_id=j["job_id"],
                tenant_id=j["tenant_id"],
                grant_id=j["grant_id"],
                grant_digest_hex=j["grant_digest"],
                input_manifest_sha256=j["input_manifest_sha256"],
                seq=j["seq"],
                prev_manifest_hash=j["prev_manifest_hash"],
                worker_jwt_sha256=worker_jwt_sha,
                worker_ed25519_pub_b64=worker_ed_pub_b64,
            )
            kr_payload = KeyReleasePayload(
                bundle_keys={"b0": j["b_key"]},
                prior_state_key=None,
                client_export_pubkey=j["exp_pub"],
                seq=j["seq"],
                prev_manifest_hash=j["prev_manifest_hash"],
            )
            sealed = seal_broker_job_release(
                worker_x25519_pub_32b=worker_x_pub,
                worker_oidc_jwt_utf8=worker_jwt_bytes,
                broker_ed25519_pub_32b=self.ed_pub,
                aad=aad_bytes,
                payload=kr_payload,
                domain_spec=THREADLINE_COMPAT_DOMAIN,
            )
            env_sha = hashlib.sha256(sealed).hexdigest()
            envelopes.append({
                "job_id": j["job_id"],
                "tenant_id": j["tenant_id"],
                "grant_id": j["grant_id"],
                "grant_digest": j["grant_digest"],
                "seq": j["seq"],
                "prev_manifest_hash": j["prev_manifest_hash"],
                "input_manifest_sha256": j["input_manifest_sha256"],
                "sealed_key_release_b64": base64.b64encode(sealed).decode("ascii"),
                "aad_json": aad_bytes.decode("utf-8"),
                "envelope_sha256": env_sha,
            })

        leaf_hashes = [
            batch_leaf_hash(
                batch_leaf_doc(
                    job_id=e["job_id"],
                    tenant_id=e["tenant_id"],
                    grant_id=e["grant_id"],
                    grant_digest=e["grant_digest"],
                    released_envelope_sha256=e["envelope_sha256"],
                )
            )
            for e in envelopes
        ]
        merkle_root_hex = batch_merkle_root(leaf_hashes).hex()
        env_tenants = {e["tenant_id"] for e in envelopes}
        all_gen_tenants = set(pool_state["gen_tenant_ids"]) | env_tenants

        receipts: dict[str, dict[str, Any]] = {}
        pool_addenda: dict[str, dict[str, Any]] = {}
        for idx, (j, env) in enumerate(zip(sorted_jobs, envelopes)):
            receipt_body = {
                "schema": RELEASE_RECEIPT_SCHEMA_V2,
                "attempt_id": attempt_id,
                "batch_commitment": commitment,
                "batch_id": batch_id,
                "batch_merkle_proof": batch_merkle_proof(leaf_hashes, idx),
                "batch_merkle_root": merkle_root_hex,
                "broker_boot_id": self.boot_id,
                "broker_ed25519_pub_b64": self.ed_pub_b64,
                "broker_nonce_b64": base64.b64encode(broker_nonce).decode("ascii"),
                "grant_digest": j["grant_digest"],
                "grant_id": j["grant_id"],
                "input_manifest_sha256": j["input_manifest_sha256"],
                "isolation_profile": ISOLATION_PROFILE_SHARED_TEE,
                "job_id": j["job_id"],
                "n_jobs": len(sorted_jobs),
                "n_tenants": len(env_tenants),
                "policy_sha256_hex": "cc" * 32,
                "prev_manifest_hash": j["prev_manifest_hash"],
                "released_envelope_sha256": env["envelope_sha256"],
                "runtime_manifest_hash": release_req["runtime_manifest_hash_hex"],
                "seq": j["seq"],
                "tenant_id": j["tenant_id"],
                "verified_at_unix": NOW,
                "worker_eat_nonces": ["n1", "n2"],
                "worker_ed25519_pub_b64": worker_ed_pub_b64,
                "worker_image_digest": WORKER_IMAGE,
                "worker_jwt_sha256": worker_jwt_sha,
                "worker_weights_hash": self.weights_hash,
                "worker_x25519_pub_b64": release_req["worker_x25519_pub_b64"],
            }
            rec_sig = sign_broker_message(SIG_DOMAIN_BATCH_RELEASE_V2, receipt_body, self.ed_priv)
            receipts[j["job_id"]] = {"receipt": receipt_body, "signature_b64": rec_sig}

            addendum = {
                "schema": bs.POOL_ADDENDUM_SCHEMA_V1,
                "receipt_sha256": hashlib.sha256(canonical_json(receipt_body)).hexdigest(),
                "vm_mode": "shared_pool",
                "instance_id_sha256": self.instance_id_sha,
                "generation": int(pool_state["generation"]),
                "release_seq": int(pool_state["release_seq"]),
                "concurrent_tenants": len(env_tenants),
                "gen_tenant_count": len(all_gen_tenants),
                "generation_cap": generation_cap,
                "broker_epoch": self.broker_epoch,
            }
            add_sig = sign_broker_message(bs.SIG_DOMAIN_BROKER_POOL_ADDENDUM, addendum, self.ed_priv)
            pool_addenda[j["job_id"]] = {"addendum": addendum, "sig_b64": add_sig}

        batch_header = {
            "schema": RELEASE_BATCH_SCHEMA_V2,
            "attempt_id": attempt_id,
            "batch_commitment": commitment,
            "batch_id": batch_id,
            "batch_merkle_root": merkle_root_hex,
            "broker_boot_id": self.boot_id,
            "broker_ed25519_pub_b64": self.ed_pub_b64,
            "envelopes_sha256": [e["envelope_sha256"] for e in envelopes],
            "isolation_profile": ISOLATION_PROFILE_SHARED_TEE,
            "n_jobs": len(sorted_jobs),
            "n_tenants": len(env_tenants),
            "policy_sha256_hex": "cc" * 32,
            "worker_ed25519_pub_b64": worker_ed_pub_b64,
            "worker_jwt_sha256": worker_jwt_sha,
        }
        header_sig = sign_broker_message(SIG_DOMAIN_BATCH_RELEASE_V2, batch_header, self.ed_priv)
        return {
            "batch_header": batch_header,
            "batch_header_signature_b64": header_sig,
            "job_envelopes": envelopes,
            "release_receipts": receipts,
            "pool_addenda": pool_addenda,
            "verified_worker": {"image_digest": WORKER_IMAGE},
        }


# ---- 1. vLLM Command, Env-Only API Key, Post-Exec Hardening & Ring Log ----


def test_vllm_spec_command_env_and_hardened_spawn_no_api_key_in_argv(tmp_path: Path) -> None:
    secret_key = "vllm-super-secret-gen-key-0123456789abcdef"
    spec = VLLMLaunchSpec(
        model_path=str(tmp_path),
        served_model_name="qwen4-r1-fp8",
        uds_path=str(tmp_path / "v.sock"),
        enable_prefix_caching=False,
        disable_uvicorn_access_log=True,
        api_key=secret_key,
    )
    # repr=False prevents accidental secret leakage into logs/reprs!
    assert secret_key not in repr(spec)

    # The pool's model server takes prefix caching from the recipe (on); nothing in the pool passes False any more.
    cfg = VLLMLaunchConfig.for_qwen4_multilora(
        base_model_path=str(tmp_path / "base"),
        adapters={"adapter_a": str(tmp_path / "adapter_a")},
        disable_uvicorn_access_log=True,
        api_key=secret_key,
    )
    assert secret_key not in repr(cfg)

    cmd = build_vllm_command(spec)
    cfg_cmd = launcher_build_cmd(cfg)
    for c in (cmd, cfg_cmd):
        assert "--no-enable-log-requests" in c and "--disable-log-requests" not in c
        assert "--disable-uvicorn-access-log" in c
        assert "--api-key" not in c
        assert all(secret_key not in tok for tok in c)
    assert "--enable-prefix-caching" in cfg_cmd and "--no-enable-prefix-caching" not in cfg_cmd
    # The generic launcher still renders an operator's explicit off for a spec that asks for it (nothing in a worker does).
    assert "--no-enable-prefix-caching" in cmd and "--enable-prefix-caching" not in cmd

    # Putting --api-key in extra_args must fail closed!
    with pytest.raises(VLLMConfigError, match="VLLM_API_KEY"):
        build_vllm_command(
            VLLMLaunchSpec(
                model_path=str(tmp_path),
                served_model_name="m",
                uds_path=str(tmp_path / "v.sock"),
                extra_args=("--api-key", "leaked"),
            )
        )
    with pytest.raises(VLLMConfigError, match="VLLM_API_KEY"):
        build_vllm_command(
            VLLMLaunchSpec(
                model_path=str(tmp_path),
                served_model_name="m",
                uds_path=str(tmp_path / "v.sock"),
                extra_args=("--api-key=leaked",),
            )
        )

    # build_vllm_env strips ambient VLLM_API_KEY and sets only explicit api_key.
    stripped_env = build_vllm_env({"PATH": "/usr/bin", "VLLM_API_KEY": "ambient-leak"})
    assert "VLLM_API_KEY" not in stripped_env
    keyed_env = build_vllm_env({"PATH": "/usr/bin", "VLLM_API_KEY": "ambient-leak"}, api_key=secret_key)
    assert keyed_env["VLLM_API_KEY"] == secret_key

    # Real Python shebang script launched via spawn_vllm_process with api_key + bounded ring log:
    # verifies post-exec --hardened-exec shim runs, VLLM_API_KEY is in env only (not argv),
    # and ring log stays strictly <= max_log_bytes (4096) with 0o600 permissions & clean truncate().
    fake_vllm = tmp_path / "fake_vllm_cli"
    report_path = tmp_path / "child_report.json"
    fake_vllm.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        f"open({str(report_path)!r}, 'w').write(json.dumps({{'argv': sys.argv, 'api_key': os.environ.get('VLLM_API_KEY')}}))\n"
        "sys.stdout.write('LOG_LINE_' * 2000 + '\\nTAIL_MARKER_OK\\n')\n"
        "sys.stdout.flush()\n",
        encoding="utf-8",
    )
    os.chmod(fake_vllm, 0o700)

    ring_log = tmp_path / "runtime" / "vllm_supervisor.log"
    proc, log_handle = spawn_vllm_process(
        VLLMLaunchSpec(
            model_path=str(tmp_path),
            served_model_name="m",
            uds_path=str(tmp_path / "v_ring.sock"),
            vllm_executable=str(fake_vllm),
            enable_prefix_caching=False,
            disable_uvicorn_access_log=True,
            api_key=secret_key,
        ),
        log_path=ring_log,
        max_log_bytes=4096,
        fail_closed_hardening=False,
    )
    try:
        assert proc.wait(timeout=10) == 0
        assert isinstance(log_handle, BoundedRingLogWriter)
        # Allow ring pump thread to drain pipe to EOF
        log_handle.close()
    finally:
        log_handle.close()

    child_info = json.loads(report_path.read_text(encoding="utf-8"))
    assert child_info["api_key"] == secret_key
    assert all(secret_key not in a and "--api-key" not in a for a in child_info["argv"])
    assert "--disable-uvicorn-access-log" in child_info["argv"]
    assert stat.S_IMODE(ring_log.stat().st_mode) == 0o600
    assert ring_log.stat().st_size <= 4096
    assert b"TAIL_MARKER_OK" in ring_log.read_bytes()

    # Verify ring truncation works cleanly.
    rw = BoundedRingLogWriter(tmp_path / "trunc.log", max_bytes=2048)
    rw.write(b"x" * 3000)
    assert (tmp_path / "trunc.log").stat().st_size <= 2048
    rw.truncate()
    assert (tmp_path / "trunc.log").stat().st_size == 0
    rw.close()


# ---- 2. scrape_vllm_engine_state() ----------------------------------------


def test_scrape_vllm_engine_state_and_prefix_cache_queries() -> None:
    seen_auth: list[str] = []

    def _ok_metrics(req: httpx.Request) -> httpx.Response:
        seen_auth.append(req.headers.get("authorization", ""))
        body = (
            "# HELP vllm:num_requests_running Number of requests in model execution batches.\n"
            'vllm:num_requests_running{engine="0",model_name="qwen4"} 2.0\n'
            'vllm:num_requests_waiting{engine="0",model_name="qwen4"} 3.0\n'
            'vllm:external_prefix_cache_queries_total{engine="0"} 999.0\n'
            'vllm:prefix_cache_queries_total{engine="0"} 0.0\n'
            'vllm:prefix_cache_queries_created{engine="0"} 1700000000.0\n'
        )
        return httpx.Response(200, text=body)

    st = scrape_vllm_engine_state(
        None,
        upstream_transport=httpx.MockTransport(_ok_metrics),
        api_key="tok-123",
    )
    assert st == {
        "num_requests_running": 2,
        "num_requests_waiting": 3,
        "prefix_cache_queries": 0.0,
        "ok": True,
    }
    assert seen_auth == ["Bearer tok-123"]

    # Non-zero local prefix_cache_queries detected accurately
    st_pc = scrape_vllm_engine_state(
        None,
        upstream_transport=httpx.MockTransport(
            lambda _r: httpx.Response(
                200,
                text="vllm:num_requests_running 0\nvllm:num_requests_waiting 0\nvllm:prefix_cache_queries_total 12.0\n",
            )
        ),
    )
    assert st_pc["ok"] is True
    assert st_pc["prefix_cache_queries"] == 12.0

    # Fail closed on missing gauges or HTTP 500
    st_missing = scrape_vllm_engine_state(
        None,
        upstream_transport=httpx.MockTransport(lambda _r: httpx.Response(200, text="# empty\n")),
    )
    assert st_missing["ok"] is False
    st_err = scrape_vllm_engine_state(
        None,
        upstream_transport=httpx.MockTransport(lambda _r: httpx.Response(500, text="err")),
    )
    assert st_err["ok"] is False


# ---- 3. GlobalFairQueue Quiesce / Resume / Pause Credit / Prune -----------


def test_fair_queue_quiesce_resume_pause_credit_register_gate_and_unregistered_prune() -> None:
    fq = GlobalFairQueue(max_global_in_flight=4, min_floor=1)
    fq.register("job-a")
    fq.register("job-b")

    entered_a = threading.Event()
    release_a = threading.Event()
    new_job_entered = threading.Event()
    b_acquired = threading.Event()
    b_errors: list[BaseException] = []

    def _hold_a() -> None:
        with fq.slot("job-a"):
            entered_a.set()
            release_a.wait(timeout=5.0)

    ta = threading.Thread(target=_hold_a)
    ta.start()
    assert entered_a.wait(timeout=2.0)

    # Long-tail request prevents quiesce(0.08s) -> returns False cleanly without wedging queue!
    assert fq.quiesce(timeout_seconds=0.08) is False
    assert fq.is_quiesced is False

    # Start a quiesce that succeeds once job-a drains.
    quiesce_done = threading.Event()
    quiesce_ok: list[bool] = []

    def _do_quiesce() -> None:
        quiesce_ok.append(fq.quiesce(timeout_seconds=3.0))
        quiesce_done.set()

    tq = threading.Thread(target=_do_quiesce)
    tq.start()
    time.sleep(0.05)

    # While quiescing, register("job-new") MUST NOT bypass quiesce, and slot() with short timeout
    # MUST credit paused time rather than timing out!
    fq.register("job-new")

    def _wait_new() -> None:
        with fq.slot("job-new", timeout_seconds=0.15):
            new_job_entered.set()

    def _wait_b_short_timeout() -> None:
        try:
            with fq.slot("job-b", timeout_seconds=0.15):
                b_acquired.set()
        except BaseException as exc:  # noqa: BLE001
            b_errors.append(exc)

    tn = threading.Thread(target=_wait_new)
    tb = threading.Thread(target=_wait_b_short_timeout)
    tn.start()
    tb.start()

    # Release job-a -> quiesce completes, yet neither job-new nor job-b may enter while quiesced!
    release_a.set()
    assert quiesce_done.wait(timeout=2.0)
    assert quiesce_ok == [True]
    assert fq.is_quiesced is True
    assert fq.total_in_flight == 0

    # Hold quiesced for 0.35s (>2x the 0.15s timeout of job-b and job-new!)
    time.sleep(0.35)
    assert not new_job_entered.is_set()
    assert not b_acquired.is_set()
    assert b_errors == []

    # Resume -> both waiters acquire cleanly with zero spurious FairQueueTimeoutError!
    fq.resume()
    assert new_job_entered.wait(timeout=2.0)
    assert b_acquired.wait(timeout=2.0)
    assert b_errors == []
    for t in (ta, tq, tn, tb):
        t.join(timeout=2.0)

    # Unregistering sequential jobs prunes _unregistered once in_flight == 0!
    for i in range(25):
        jid = f"pool-job-{i}"
        fq.register(jid)
        with fq.slot(jid):
            pass
        fq.unregister(jid)
    fq.unregister("job-a")
    fq.unregister("job-b")
    fq.unregister("job-new")
    assert fq._unregistered == set()
    assert fq._in_flight == {}
    assert fq._waiters == {}
    assert fq.total_in_flight == 0
    with pytest.raises(FairQueueUnavailableError):
        with fq.slot("pool-job-0"):
            pass


# ---- 4. Proxy Upstream API Key, Body Allowlist, & Post-Resume Retry -------


def test_proxy_upstream_api_key_body_allowlist_and_post_resume_keepalive_retry(tmp_path: Path) -> None:
    upstream_key = "parent-only-vllm-key-9876543210"
    job_token = "tenant-job-proxy-token-abcdef"
    captured_bodies: list[dict[str, Any]] = []
    captured_headers: list[dict[str, str]] = []

    # Real UDS mock upstream vLLM requiring Authorization: Bearer <upstream_key>
    uds_dir = Path(tempfile.mkdtemp(prefix="tl-vllm-test-", dir="/tmp"))
    upstream_uds = str(uds_dir / "v.sock")

    class _UDSServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        daemon_threads = True

    class _UpstreamHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _auth_ok(self) -> bool:
            if self.headers.get("Authorization") != f"Bearer {upstream_key}":
                body = b'{"error":"unauthorized_upstream"}'
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)
                self.close_connection = True
                return False
            return True

        def do_GET(self) -> None:
            if not self._auth_ok():
                return
            body = b'{"data":[{"id":"qwen4"}]}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            if not self._auth_ok():
                return
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(length)
            captured_bodies.append(json.loads(raw.decode("utf-8")))
            captured_headers.append({k.lower(): v for k, v in self.headers.items()})
            body = json.dumps({
                "choices": [{"message": {"content": '{"ok":true}'}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 12, "completion_tokens": 4},
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = _UDSServer(upstream_uds, _UpstreamHandler)
    srv_t = threading.Thread(target=srv.serve_forever, daemon=True)
    srv_t.start()
    proxy = bs._JobScopedVLLMProxy(
        job_id="job-allowlist",
        socket_path=tmp_path / "p.sock",
        upstream_uds=upstream_uds,
        auth_token=job_token,
        upstream_api_key=upstream_key,
    )
    proxy.start()
    try:
        # 1) Extract-job trying to talk DIRECTLY to upstream UDS without VLLM_API_KEY -> 401!
        with httpx.Client(transport=httpx.HTTPTransport(uds=upstream_uds), base_url="http://localhost") as direct:
            assert direct.get("/v1/models").status_code == 401
            assert direct.post("/v1/chat/completions", json={"model": "adapter_a"}).status_code == 401
            assert direct.get("/v1/models", headers={"Authorization": f"Bearer {job_token}"}).status_code == 401

        # 2) Through JobScopedVLLMProxy with job_token: upstream receives VLLM_API_KEY + sanitized body!
        with httpx.Client(
            transport=httpx.HTTPTransport(uds=str(proxy.socket_path)),
            base_url="http://localhost",
            headers={"Authorization": f"Bearer {job_token}"},
        ) as cli:
            assert cli.get("/v1/models").status_code == 200
            r = cli.post(
                "/v1/chat/completions",
                headers={"X-Request-Id": "attacker-hdr-id"},
                json={
                    "model": "adapter_a",
                    "messages": [{"role": "user", "content": "hi"}],
                    "temperature": 0.2,
                    "max_tokens": 128,
                    "top_p": 0.95,
                    "repetition_penalty": 1.08,
                    "presence_penalty": 0.1,
                    "frequency_penalty": 0.05,
                    "chat_template_kwargs": {"enable_thinking": False},
                    "response_format": {"type": "json_object"},
                    "stream": False,
                    "cache_salt": "attacker-spoofed-salt",
                    "request_id": "attacker-body-req-id",
                    "priority": -999,
                    "vllm_xargs": {"escape": True},
                    "unknown_evil_key": "drop-me",
                    "extra_body": {
                        "repetition_penalty": 1.05,
                        "cache_salt": "nested-evil-salt",
                        "priority": -50,
                        "request_id": "nested-evil-req",
                    },
                },
            )
            assert r.status_code == 200
        assert len(captured_bodies) == 1
        sent = captured_bodies[0]
        assert sent["cache_salt"] == proxy.cache_salt
        assert "request_id" not in sent
        assert "priority" not in sent
        assert "vllm_xargs" not in sent
        assert "unknown_evil_key" not in sent
        assert sent["extra_body"] == {"repetition_penalty": 1.05}
        assert sent["model"] == "adapter_a"
        assert sent["repetition_penalty"] == 1.08
        assert sent["chat_template_kwargs"] == {"enable_thinking": False}
        assert sent["response_format"] == {"type": "json_object"}
        assert captured_headers[0]["x-request-id"].startswith("tl-job-allowlist-")
        assert captured_headers[0]["x-request-id"] != "attacker-hdr-id"
    finally:
        proxy.close()
        srv.shutdown()
        srv.server_close()
        if os.path.exists(upstream_uds):
            os.unlink(upstream_uds)
        try:
            uds_dir.rmdir()
        except OSError:
            pass

    # 3) Post-resume keep-alive reset is retried ONCE cleanly!
    calls = {"n": 0}

    def _flaky_resume(req: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            raise httpx.RemoteProtocolError("Server disconnected without sending a response.", request=req)
        return httpx.Response(200, json={"choices": [{"message": {"content": "recovered"}}]})

    retry_proxy = bs._JobScopedVLLMProxy(
        job_id="job-retry",
        socket_path=tmp_path / "retry.sock",
        upstream_transport=httpx.MockTransport(_flaky_resume),
        upstream_api_key=upstream_key,
    )
    retry_proxy.start()
    try:
        retry_proxy.close_upstream_pool()
        assert retry_proxy._pool_reset_count == 1
        with httpx.Client(transport=httpx.HTTPTransport(uds=str(retry_proxy.socket_path)), base_url="http://localhost") as c:
            resp = c.post("/v1/chat/completions", json={"model": "adapter_a", "messages": []})
            assert resp.status_code == 200
            assert resp.json()["choices"][0]["message"]["content"] == "recovered"
        assert calls["n"] == 2
        assert retry_proxy.usage_snapshot()["proxy_upstream_errors"] == 0
    finally:
        retry_proxy.close()


# ---- 5. Binary Seed IPC (mlock + readinto, ZERO seed_b64) -----------------


def test_binary_seed_ipc_readinto_mlock_zero_seed_b64() -> None:
    seed = os.urandom(32)
    r_fd, w_fd = os.pipe()
    meta = {"attempt_id": "att-bin", "jobs": [{"job_id": "j1"}], "release_state": "released"}

    # Must reject seed_b64 in binary IPC metadata!
    r_bad, w_bad = os.pipe()
    with pytest.raises(bs.BatchSupervisorError, match="seed_b64"):
        bs._write_binary_seed_ipc_frame(w_bad, seed, {"seed_b64": "forbidden"})
    os.close(r_bad)

    t = threading.Thread(target=bs._write_binary_seed_ipc_frame, args=(w_fd, bytearray(seed), meta))
    t.start()
    got_seed, got_meta = bs._read_binary_seed_ipc_frame(r_fd, timeout_s=5.0)
    t.join(timeout=2.0)
    try:
        assert isinstance(got_seed, bytearray)
        assert bytes(got_seed) == seed
        assert got_meta == meta
        assert "seed_b64" not in got_meta
    finally:
        bs._zeroize_and_munlock(got_seed)
        assert bytes(got_seed) == b"\x00" * 32


# ---- 6. /proc State T Verification ----------------------------


def test_proc_state_T_verification_blocks_go_when_tainted_pid_runnable(tmp_path: Path) -> None:
    mock_proc = tmp_path / "proc"
    for pid, uid, st in (
        (100, 10001, "S (sleeping)"),  # parent
        (101, 10001, "S (sleeping)"),  # phase1
        (200, 10001, "T (stopped)"),   # vLLM API server
        (201, 10001, "T (stopped)"),   # vLLM EngineCore
        (300, 10001, "T (stopped)"),   # sibling gen_perimeter.box
        (999, 0, "R (running)"),       # root system daemon (different UID)
    ):
        d = mock_proc / str(pid)
        d.mkdir(parents=True)
        (d / "status").write_text(f"Name:\tproc{pid}\nState:\t{st}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n", encoding="utf-8")

    # All tainted UID-10001 PIDs are in state T -> verified!
    assert bs._verify_all_tainted_stopped(
        exclude_pids={100, 101},
        proc_root=mock_proc,
        uid=10001,
        platform="linux",
        wait_timeout_s=0.1,
    ) is True

    # If vLLM EngineCore helper (pid 201) is still runnable ("S"), verification FAILS closed!
    (mock_proc / "201" / "status").write_text(
        "Name:\tvllm_core\nState:\tS (sleeping)\nUid:\t10001\t10001\t10001\t10001\n",
        encoding="utf-8",
    )
    assert bs._verify_all_tainted_stopped(
        exclude_pids={100, 101},
        proc_root=mock_proc,
        uid=10001,
        platform="linux",
        wait_timeout_s=0.05,
    ) is False


# ---- 7. TracerPid != 0 -> Immediate Poison-Drain --------------


def test_ptrace_attach_tracer_pid_nonzero_triggers_immediate_poison_drain(tmp_path: Path) -> None:
    mock_proc = tmp_path / "proc"
    (mock_proc / "self").mkdir(parents=True)
    (mock_proc / "self" / "status").write_text(
        "Name:\tpython3\nState:\tR (running)\nTracerPid:\t4242\nUid:\t10001\t10001\t10001\t10001\n",
        encoding="utf-8",
    )
    assert bs._read_self_tracer_pid(proc_root=mock_proc, platform="linux") == 4242

    release_called = False

    def _sched_handler(req: httpx.Request) -> httpx.Response:
        nonlocal release_called
        if req.url.path.endswith("/worker/release"):
            release_called = True
        return httpx.Response(200, json={})

    rm_path, w_dir, w_hash = _setup_mock_weights(tmp_path)
    broker = _MiniSignedPoolBroker(weights_hash=w_hash)
    b_key, ct, man_sha = _make_encrypted_bundle("Victim")
    _, exp_pub = generate_x25519_keypair()
    jobs_spec = [{
        "job_id": "job-traced",
        "tenant_id": "11" * 32,
        "grant_id": "grant-traced",
        "grant_digest": "22" * 32,
        "seq": 1,
        "prev_manifest_hash": None,
        "input_manifest_sha256": man_sha,
        "b_key": b_key,
        "ct": ct,
        "exp_pub": exp_pub,
    }]
    batch_doc, _, _ = broker.build_batch_doc(
        batch_id="batch-traced", attempt_id="att-traced", jobs_spec=jobs_spec
    )
    jobs_root = tmp_path / "pool" / "jobs"
    enc_dir = jobs_root / "job-traced" / "enc"
    enc_dir.mkdir(parents=True)
    enc_file = enc_dir / "b0.enc"
    enc_file.write_bytes(ct)

    prework = {
        "batch_id": "batch-traced",
        "attempt_id": "att-traced",
        "pinned_broker_pub_b64": broker.ed_pub_b64,
        "broker_boot_id": broker.boot_id,
        "broker_nonce_b64": batch_doc["reservation"]["reservation"]["broker_nonce_b64"],
        "batch_commitment": batch_doc["reservation"]["reservation"]["batch_commitment"],
        "rm_hash_hex": "aa" * 32,
        "weights_hash": w_hash,
        "image_digest": WORKER_IMAGE,
        "jobs": batch_doc["jobs"],
        "job_enc_manifests": {"job-traced": {"bundles": {"b0": str(enc_file)}, "prior_state": None}},
        "download_errors": {},
        "generation_cap": 4,
        "jobs_root": str(jobs_root),
    }

    rc, meta = bs.run_pool_phase1_release(
        prework=prework,
        scheduler_url="https://sched.local",
        worker_pool_state={
            "boot_nonce": "00" * 32,
            "worker_mode": "shared_pool",
            "release_seq": 0,
            "generation": 0,
            "gen_tenant_ids": [],
            "active_job_ids": [],
            "pinned_broker_epoch": BROKER_EPOCH_1,
        },
        scheduler_transport=httpx.MockTransport(_sched_handler),
        fail_closed_hardening=False,
        proc_root=mock_proc,
    )
    assert rc == bs.PHASE1_TRACER_DETECTED_EXIT_CODE
    assert meta.get("tracer_detected") is True
    assert release_called is False  # Zero keys generated, zero broker call!

    # Now verify PoolWorker converts TracerPid exit 86 into immediate poison-drain + /shutdown!
    shutdown_reasons: list[str] = []
    claim_calls = {"n": 0}

    def _pool_sched(req: httpx.Request) -> httpx.Response:
        p = req.url.path
        if p.endswith("/register"):
            return httpx.Response(200, json={
                "worker_id": "w-trace",
                "instance_id": "12345",
                "vm_deadline_unix": NOW + 28800,
                "broker_epoch": BROKER_EPOCH_1,
                "capacity_slots": 4,
                "drain_headroom_seconds": 2400,
                "idle_timeout_seconds": 600,
                "generation_max_tenants": 4,
            })
        if p.endswith("/claim"):
            claim_calls["n"] += 1
            if claim_calls["n"] == 1:
                return httpx.Response(200, json={
                    "action": "run_claim",
                    "claim_id": "c-trace",
                    "batch_id": "batch-traced",
                    "attempt_id": "att-traced",
                    "job_ids": ["job-traced"],
                    "vm_mode": "shared_pool",
                })
            return httpx.Response(200, json={"action": "drain", "drain_reason": "done"})
        if p.endswith("/worker/batch"):
            return httpx.Response(200, json=batch_doc)
        if p.endswith("/worker/bundles/b0"):
            return httpx.Response(200, content=ct)
        if p.endswith("/slot-done"):
            return httpx.Response(200, json={"ok": True, "rollover_requested": False, "should_drain": False, "drain_reason": None})
        if p.endswith("/worker/complete") or p.endswith("/heartbeat"):
            return httpx.Response(200, json={"ok": True})
        if p.endswith("/shutdown"):
            shutdown_reasons.append(json.loads(req.content)["reason"])
            return httpx.Response(200, json={"ok": True, "vm_deleted": True})
        return httpx.Response(404)

    worker = bs.PoolWorker(
        worker_id="w-trace",
        scheduler_url="https://sched.local",
        pool_root_dir=tmp_path / "pw_trace",
        runtime_manifest_path=rm_path,
        weights_dir=w_dir,
        metadata_transport=httpx.MockTransport(lambda _r: httpx.Response(200, text="tok")),
        scheduler_transport=httpx.MockTransport(_pool_sched),
        vllm_http_transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"data": []})),
        engine_state_fn=lambda: {"num_requests_running": 0, "num_requests_waiting": 0, "prefix_cache_queries": 0.0, "ok": True},
        verify_stopped_fn=lambda _ex, _tr: True,
        phase1_runner=lambda **kw: (bs.PHASE1_TRACER_DETECTED_EXIT_CODE, bytearray(), {"release_state": "unreleased", "tracer_detected": True}),
        fail_closed_hardening=False,
        heartbeat_interval_s=60.0,
        health_probe_interval_s=60.0,
        sleep_fn=lambda _s: None,
        clock=lambda: float(NOW),
    )
    exit_code = worker.run()
    assert exit_code == 1
    assert worker.poisoned is True
    assert worker.vllm_healthy is False
    assert shutdown_reasons == ["poison_tracer_detected"]


# ---- 8. Stalled 60s Release -> Real Dead-Man Watchdog + 0 Dropped Sibling Requests ----


def test_stalled_release_60s_triggers_deadman_watchdog_siblings_zero_dropped_zero_keys_survive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rm_path, w_dir, w_hash = _setup_mock_weights(tmp_path)
    broker = _MiniSignedPoolBroker(weights_hash=w_hash)
    b_key, ct, man_sha = _make_encrypted_bundle("Newcomer")
    _, exp_pub = generate_x25519_keypair()
    jobs_spec = [{
        "job_id": "job-stall",
        "tenant_id": "33" * 32,
        "grant_id": "grant-stall",
        "grant_digest": "44" * 32,
        "seq": 1,
        "prev_manifest_hash": None,
        "input_manifest_sha256": man_sha,
        "b_key": b_key,
        "ct": ct,
        "exp_pub": exp_pub,
    }]
    batch_doc, _, _ = broker.build_batch_doc(
        batch_id="batch-stall", attempt_id="att-stall", jobs_spec=jobs_spec
    )

    # 1) Real local UDS mock Confidential Space launcher socket returning a fake JWT
    cs_dir = Path(tempfile.mkdtemp(prefix="tl-cs-", dir="/tmp"))
    cs_sock = str(cs_dir / "cs.sock")

    class _UDSServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        daemon_threads = True

    class _CSHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            _ = self.rfile.read(length)
            body = b"hdr.payload.sig"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    cs_srv = _UDSServer(cs_sock, _CSHandler)
    threading.Thread(target=cs_srv.serve_forever, daemon=True).start()

    # 2) Real loopback HTTP mock scheduler whose /worker/release stalls for 60s!
    release_started = threading.Event()
    release_unblock = threading.Event()

    class _SchedHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, obj: Any) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if "/worker/batch" in self.path:
                self._send_json(200, batch_doc)
                return
            if "/worker/bundles/b0" in self.path:
                self.send_response(200)
                self.send_header("Content-Length", str(len(ct)))
                self.end_headers()
                self.wfile.write(ct)
                return
            self._send_json(404, {"detail": "not_found"})

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            _ = self.rfile.read(length)
            if self.path.endswith("/worker/release"):
                release_started.set()
                # Simulate a 60s stalled Key-Broker release!
                release_unblock.wait(timeout=60.0)
                try:
                    self._send_json(504, {"detail": "stalled"})
                except BrokenPipeError:
                    pass
                return
            self._send_json(200, {"ok": True, "rollover_requested": False, "should_drain": False, "drain_reason": None})

    sched_srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _SchedHandler)
    sched_srv.daemon_threads = True
    sched_port = sched_srv.server_address[1]
    threading.Thread(target=sched_srv.serve_forever, daemon=True).start()

    # 3) Real UDS mock vLLM + real sleeper process representing a running sibling gen_perimeter.box
    vllm_uds = str(cs_dir / "vllm.sock")
    vllm_key = "real-vllm-key-deadman"

    class _VLLMHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            body = b'{"data":[{"id":"m"}]}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            _ = self.rfile.read(length)
            body = b'{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":5,"completion_tokens":2}}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    vllm_srv = _UDSServer(vllm_uds, _VLLMHandler)
    threading.Thread(target=vllm_srv.serve_forever, daemon=True).start()

    sibling_proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        start_new_session=True,
        stdin=subprocess.DEVNULL,
    )
    monkeypatch.setenv("TL_SCHEDULER_BEARER_TOKEN", "test-static-token")

    worker = bs.PoolWorker(
        worker_id="w-deadman",
        scheduler_url=f"http://127.0.0.1:{sched_port}",
        pool_root_dir=tmp_path / "pw_deadman",
        supervisor_uds=vllm_uds,
        runtime_manifest_path=rm_path,
        weights_dir=w_dir,
        engine_state_fn=lambda: {"num_requests_running": 0, "num_requests_waiting": 0, "prefix_cache_queries": 0.0, "ok": True},
        verify_stopped_fn=lambda _ex, _tr: True,
        launcher_socket=cs_sock,
        fail_closed_hardening=False,
        watchdog_timeout_s=0.6,
        release_read_timeout_s=60.0,
        release_max_attempts=1,
        min_swap_interval_s=0.0,
        sleep_fn=lambda _s: None,
        clock=lambda: float(NOW),
    )
    worker._cached_runtime = bs._load_runtime_once(rm_path, w_dir)
    worker._vllm_api_key = vllm_key
    worker.pinned_broker_epoch = BROKER_EPOCH_1
    worker.pool_root.mkdir(parents=True, exist_ok=True)
    worker.jobs_root.mkdir(parents=True, exist_ok=True)

    # Register an active sibling slot with a real JobScopedVLLMProxy + real sleeper PID!
    sib_proxy = bs._JobScopedVLLMProxy(
        job_id="job-sibling",
        socket_path=tmp_path / "sib.sock",
        upstream_uds=vllm_uds,
        global_fair_queue=worker.fair_queue,
        upstream_api_key=vllm_key,
    )
    sib_proxy.start()
    sib_slot = bs._ActivePoolSlot(
        job_id="job-sibling",
        batch_id="batch-sib",
        attempt_id="att-sib",
        tenant_id="99" * 32,
        item={"job_id": "job-sibling"},
        sealer_context={},
        seed_buf=bytearray(32),
        proxy=sib_proxy,
    )
    sib_slot.extract_pid = sibling_proc.pid
    worker._active_slots["job-sibling"] = sib_slot

    # Sibling continuously sends requests through the proxy while the stalled swap executes!
    sib_stop = threading.Event()
    sib_statuses: list[int] = []
    sib_errors: list[BaseException] = []

    def _sibling_traffic() -> None:
        with httpx.Client(
            transport=httpx.HTTPTransport(uds=str(sib_proxy.socket_path)),
            base_url="http://localhost",
            timeout=10.0,
        ) as cli:
            while not sib_stop.is_set():
                try:
                    r = cli.post("/v1/chat/completions", json={"model": "m", "messages": []})
                    sib_statuses.append(r.status_code)
                except BaseException as exc:  # noqa: BLE001
                    sib_errors.append(exc)
                time.sleep(0.02)

    sib_t = threading.Thread(target=_sibling_traffic, daemon=True)
    sib_t.start()
    time.sleep(0.08)

    try:
        t0 = time.monotonic()
        ok = worker._run_claim_swap({
            "claim_id": "claim-stall",
            "batch_id": "batch-stall",
            "attempt_id": "att-stall",
            "job_ids": ["job-stall"],
            "vm_mode": "shared_pool",
        })
        elapsed = time.monotonic() - t0
        assert ok is False
        assert release_started.is_set()
        # Dead-man watchdog fired at ~0.6s instead of hanging for 60s! The time includes starting a real phase 1
        # process, which took over 4s on a busy machine, so the limit only separates "fired" from "waited out the stall".
        assert elapsed < 20.0
        assert worker.fair_queue.is_quiesced is False
        # Zero key material or partial decrypted files survive for job-stall!
        assert not (worker.jobs_root / "job-stall" / "in").exists()
        assert not (worker.jobs_root / "job-stall").exists()

        # Let sibling run a bit after resume and confirm ZERO failed requests!
        time.sleep(0.15)
        sib_stop.set()
        sib_t.join(timeout=3.0)
        assert sib_errors == []
        assert len(sib_statuses) >= 4
        assert all(code == 200 for code in sib_statuses)
        # Real sibling process group was resumed via SIGCONT (still alive, not stuck stopped!).
        assert sibling_proc.poll() is None
    finally:
        sib_stop.set()
        release_unblock.set()
        sib_proxy.close()
        bs._terminate_vllm_proc(sibling_proc, force_kill=True)
        sched_srv.shutdown()
        sched_srv.server_close()
        vllm_srv.shutdown()
        vllm_srv.server_close()
        cs_srv.shutdown()
        cs_srv.server_close()
        for p in (cs_sock, vllm_uds):
            if os.path.exists(p):
                os.unlink(p)
        try:
            cs_dir.rmdir()
        except OSError:
            pass


# ---- 9. Long-Tail Backoff, Orphan Engine Request Blocks Stop, Poison PC ---


def test_long_tail_in_flight_backoff_and_orphan_engine_request_blocks_stop(tmp_path: Path) -> None:
    rm_path, w_dir, w_hash = _setup_mock_weights(tmp_path)
    broker = _MiniSignedPoolBroker(weights_hash=w_hash)
    b_key, ct, man_sha = _make_encrypted_bundle("OrphanCheck")
    _, exp_pub = generate_x25519_keypair()
    jobs_spec = [{
        "job_id": "job-orphan",
        "tenant_id": "55" * 32,
        "grant_id": "grant-orphan",
        "grant_digest": "66" * 32,
        "seq": 1,
        "prev_manifest_hash": None,
        "input_manifest_sha256": man_sha,
        "b_key": b_key,
        "ct": ct,
        "exp_pub": exp_pub,
    }]
    batch_doc, _, _ = broker.build_batch_doc(
        batch_id="batch-orphan", attempt_id="att-orphan", jobs_spec=jobs_spec
    )

    def _sched(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/worker/batch"):
            return httpx.Response(200, json=batch_doc)
        if req.url.path.endswith("/worker/bundles/b0"):
            return httpx.Response(200, content=ct)
        return httpx.Response(200, json={"ok": True, "rollover_requested": False, "should_drain": False, "drain_reason": None})

    # Part A: Orphan engine request (`num_requests_running == 1`) blocks stop-the-world!
    phase1_calls = {"n": 0}
    backoffs: list[float] = []

    worker = bs.PoolWorker(
        worker_id="w-orphan",
        scheduler_url="https://sched.local",
        pool_root_dir=tmp_path / "pw_orphan",
        runtime_manifest_path=rm_path,
        weights_dir=w_dir,
        metadata_transport=httpx.MockTransport(lambda _r: httpx.Response(200, text="tok")),
        scheduler_transport=httpx.MockTransport(_sched),
        vllm_http_transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"data": []})),
        engine_state_fn=lambda: {"num_requests_running": 1, "num_requests_waiting": 0, "prefix_cache_queries": 0.0, "ok": True},
        verify_stopped_fn=lambda _ex, _tr: True,
        phase1_runner=lambda **kw: (phase1_calls.__setitem__("n", phase1_calls["n"] + 1) or 0, bytearray(32), {}),
        fail_closed_hardening=False,
        quiesce_backoff_s=(30.0, 60.0, 120.0),
        release_max_attempts=2,
        engine_idle_timeout_s=0.05,
        engine_idle_sample_delay_s=0.01,
        sleep_fn=lambda s: backoffs.append(s) if s >= 1.0 else None,
        clock=lambda: float(NOW),
    )
    worker._cached_runtime = bs._load_runtime_once(rm_path, w_dir)
    worker.pinned_broker_epoch = BROKER_EPOCH_1
    worker.pool_root.mkdir(parents=True, exist_ok=True)
    worker.jobs_root.mkdir(parents=True, exist_ok=True)

    ok = worker._run_claim_swap({
        "claim_id": "c-orph",
        "batch_id": "batch-orphan",
        "attempt_id": "att-orphan",
        "job_ids": ["job-orphan"],
        "vm_mode": "shared_pool",
    })
    assert ok is False
    assert phase1_calls["n"] == 0  # Orphan engine request strictly blocked stop-the-world!
    assert worker.fair_queue.is_quiesced is False
    assert backoffs == [30.0]

    # Part B: non-zero prefix_cache_queries is normal operation. The engine-idle check
    # confirms an idle engine on two samples and does not poison-drain on a query count; the swap goes on to phase 1.
    worker._engine_state_fn = lambda: {
        "num_requests_running": 0,
        "num_requests_waiting": 0,
        "prefix_cache_queries": 4.0,
        "ok": True,
    }
    assert worker._confirm_engine_idle_twice() is True
    assert worker.poisoned is False
    assert worker.vllm_healthy is True
    assert worker.drain_reason is None
    # A busy engine is still not idle: the gauge check stays, whatever the query count.
    worker._engine_state_fn = lambda: {
        "num_requests_running": 1,
        "num_requests_waiting": 0,
        "prefix_cache_queries": 4000.0,
        "ok": True,
    }
    assert worker._confirm_engine_idle_twice() is False
    assert worker.poisoned is False and worker.drain_reason is None


# ---- 10. Health Probe Strictly Gated During Stop Window ------------


def test_health_probe_gated_during_stop_window_zero_false_poison(tmp_path: Path) -> None:
    rm_path, w_dir, w_hash = _setup_mock_weights(tmp_path)
    broker = _MiniSignedPoolBroker(weights_hash=w_hash)
    b_key, ct, man_sha = _make_encrypted_bundle("Gated")
    _, exp_pub = generate_x25519_keypair()
    jobs_spec = [{
        "job_id": "job-gate",
        "tenant_id": "77" * 32,
        "grant_id": "grant-gate",
        "grant_digest": "88" * 32,
        "seq": 1,
        "prev_manifest_hash": None,
        "input_manifest_sha256": man_sha,
        "b_key": b_key,
        "ct": ct,
        "exp_pub": exp_pub,
    }]
    batch_doc, _, _ = broker.build_batch_doc(
        batch_id="batch-gate", attempt_id="att-gate", jobs_spec=jobs_spec
    )
    in_stop_window = threading.Event()
    probe_ran_while_stopped = threading.Event()

    def _engine_state() -> dict[str, Any]:
        if in_stop_window.is_set():
            probe_ran_while_stopped.set()
            return {"num_requests_running": -1, "num_requests_waiting": -1, "prefix_cache_queries": 0.0, "ok": False}
        return {"num_requests_running": 0, "num_requests_waiting": 0, "prefix_cache_queries": 0.0, "ok": True}

    def _slow_phase1(**_kw: Any) -> tuple[int, bytearray, dict[str, Any]]:
        in_stop_window.set()
        try:
            time.sleep(0.25)
        finally:
            in_stop_window.clear()
        return 1, bytearray(), {"release_state": "unreleased"}

    def _sched(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/worker/batch"):
            return httpx.Response(200, json=batch_doc)
        if req.url.path.endswith("/worker/bundles/b0"):
            return httpx.Response(200, content=ct)
        return httpx.Response(200, json={"ok": True, "rollover_requested": False, "should_drain": False, "drain_reason": None})

    worker = bs.PoolWorker(
        worker_id="w-gate",
        scheduler_url="https://sched.local",
        pool_root_dir=tmp_path / "pw_gate",
        runtime_manifest_path=rm_path,
        weights_dir=w_dir,
        metadata_transport=httpx.MockTransport(lambda _r: httpx.Response(200, text="tok")),
        scheduler_transport=httpx.MockTransport(_sched),
        vllm_http_transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"data": []})),
        engine_state_fn=_engine_state,
        verify_stopped_fn=lambda _ex, _tr: True,
        phase1_runner=_slow_phase1,
        fail_closed_hardening=False,
        health_probe_interval_s=0.02,
        release_max_attempts=1,
        engine_idle_sample_delay_s=0.01,
        sleep_fn=lambda _s: None,
        clock=lambda: float(NOW),
    )
    worker._cached_runtime = bs._load_runtime_once(rm_path, w_dir)
    worker.pinned_broker_epoch = BROKER_EPOCH_1
    worker.pool_root.mkdir(parents=True, exist_ok=True)
    worker.jobs_root.mkdir(parents=True, exist_ok=True)

    hb_health = threading.Thread(target=worker._health_probe_loop, daemon=True)
    hb_health.start()
    try:
        worker._run_claim_swap({
            "claim_id": "c-gate",
            "batch_id": "batch-gate",
            "attempt_id": "att-gate",
            "job_ids": ["job-gate"],
            "vm_mode": "shared_pool",
        })
    finally:
        worker._stop_threads.set()
        hb_health.join(timeout=2.0)

    assert not probe_ran_while_stopped.is_set()
    assert worker._health_probe_ticks_during_stop >= 1
    assert worker.vllm_healthy is True
    assert worker.poisoned is False


def test_health_probe_does_not_poison_on_prefix_cache_queries_but_still_poisons_on_a_dead_engine(tmp_path: Path) -> None:
    """A non-zero query count is normal (the cache is on). The other health triggers are unchanged."""
    rm_path, w_dir, _w_hash = _setup_mock_weights(tmp_path)
    state = {"prefix_cache_queries": 123456.0, "ok": True}
    mono = {"now": 5000.0}

    worker = bs.PoolWorker(
        worker_id="w-health",
        scheduler_url="https://sched.local",
        pool_root_dir=tmp_path / "pw_health",
        runtime_manifest_path=rm_path,
        weights_dir=w_dir,
        metadata_transport=httpx.MockTransport(lambda _r: httpx.Response(200, text="tok")),
        scheduler_transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"ok": True})),
        vllm_http_transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"data": []})),
        engine_state_fn=lambda: {
            "num_requests_running": 0,
            "num_requests_waiting": 0,
            "prefix_cache_queries": state["prefix_cache_queries"],
            "ok": state["ok"],
        },
        fail_closed_hardening=False,
        sleep_fn=lambda _s: None,
        clock=lambda: float(NOW),
        monotonic_fn=lambda: mono["now"],
    )
    for _ in range(5):
        assert worker._health_probe_once() is True
    assert worker.poisoned is False and worker.vllm_healthy is True and worker.drain_reason is None

    # A server that stops answering is drained once it has failed continuously for the whole span (test_pool_worker_resilience.py has
    # the finer cases: a slow but alive server survives short stalls, a dead process drains at once).
    state["ok"] = False
    for _ in range(3):
        worker._health_probe_once()
    assert worker.poisoned is False
    mono["now"] += bs.DEFAULT_POOL_HEALTH_FAILURE_SPAN_SECONDS
    worker._health_probe_once()
    assert worker.poisoned is True
    assert worker.drain_reason == "vllm_health_probe_failed"


# ---- 11. Solo Warm Wave Telemetry (engine_metrics_ok=False + stripped pct) & Deadline ----


def test_solo_warm_wave_telemetry_strips_engine_metrics_and_percentiles_and_deadline_enforced(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rm_path, w_dir, w_hash = _setup_mock_weights(tmp_path)
    broker = _MiniSignedPoolBroker(weights_hash=w_hash)
    b_key, ct, man_sha = _make_encrypted_bundle("SoloWarm")
    _, exp_pub = generate_x25519_keypair()
    jobs_spec = [{
        "job_id": "job-solo-warm",
        "tenant_id": "ab" * 32,
        "grant_id": "grant-solo",
        "grant_digest": "cd" * 32,
        "seq": 1,
        "prev_manifest_hash": None,
        "input_manifest_sha256": man_sha,
        "b_key": b_key,
        "ct": ct,
        "exp_pub": exp_pub,
    }]
    batch_doc, broker_nonce, commitment = broker.build_batch_doc(
        batch_id="batch-solo", attempt_id="att-solo", jobs_spec=jobs_spec
    )
    captured_telemetry: dict[str, Any] = {}
    slot_done_posts: list[dict[str, Any]] = []
    registered_pub: list[bytes] = []
    claim_n = {"n": 0}
    engine = CacheEngine(cache_on=True)  # a model server whose prefix-cache counters rise like a real one
    made_proxies: list[Any] = []

    class _RecordingProxy(bs._JobScopedVLLMProxy):
        def __init__(self, *a: Any, **kw: Any) -> None:
            super().__init__(*a, **kw)
            made_proxies.append(self)

    monkeypatch.setattr(bs, "_JobScopedVLLMProxy", _RecordingProxy)

    def _sched(req: httpx.Request) -> httpx.Response:
        p = req.url.path
        if p.endswith("/register"):
            engine.events.append("register")
            body = json.loads(req.content)
            registered_pub.append(base64.b64decode(body["worker_boot_pub_b64"]))
            return httpx.Response(200, json={
                "worker_id": "w-solo",
                "instance_id": "12345",
                "vm_deadline_unix": NOW + 3600,
                "broker_epoch": BROKER_EPOCH_1,
                "capacity_slots": 4,
                "drain_headroom_seconds": 1200,
                "idle_timeout_seconds": 600,
                "generation_max_tenants": 4,
            })
        if p.endswith("/claim"):
            claim_n["n"] += 1
            if claim_n["n"] == 1:
                return httpx.Response(200, json={
                    "action": "run_claim",
                    "claim_id": "claim-solo-1",
                    "batch_id": "batch-solo",
                    "attempt_id": "att-solo",
                    "job_ids": ["job-solo-warm"],
                    "vm_mode": "shared_pool",
                })
            return httpx.Response(200, json={"action": "drain", "drain_reason": "idle"})
        if p.endswith("/worker/batch"):
            return httpx.Response(200, json=batch_doc)
        if p.endswith("/worker/bundles/b0"):
            return httpx.Response(200, content=ct)
        if p.endswith("/worker/release"):
            rel_req = json.loads(req.content)
            return httpx.Response(
                200,
                json=broker.build_release_response(
                    batch_id="batch-solo",
                    attempt_id="att-solo",
                    broker_nonce=broker_nonce,
                    commitment=commitment,
                    jobs_spec=jobs_spec,
                    release_req=rel_req,
                ),
            )
        if p.endswith("/slot-done"):
            slot_done_posts.append(json.loads(req.content))
            return httpx.Response(200, json={"ok": True, "rollover_requested": False, "should_drain": False, "drain_reason": None})
        return httpx.Response(200, json={"ok": True, "vm_deleted": True})

    def _fake_extract(**kw: Any) -> Any:
        work_dir = Path(kw["work_dir"])
        out_dir = work_dir / "out"
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "graph.db").write_bytes(b"SQLITE_FAKE")
        (out_dir / "graph-state.json").write_text('{"v":2}', encoding="utf-8")
        # Record a real stage telemetry call via provider transport so latency percentiles exist in sidecar!
        kw["provider"].transport._stage_telemetry.record("notes", 123.4, in_tok=50, out_tok=20)
        run_dir = work_dir / "run"                       # what the extraction leaves: the counts each step printed
        run_dir.mkdir(parents=True, exist_ok=True)
        (run_dir / "manifest.json").write_text(json.dumps({"steps": {
            "notes": {"seconds": 4.0, "counts": [{"month_summaries_capped": 3, "month_summaries_condensed": 2}]},
            "build": {"counts": [{"descriptions": {"contacts_over_rows_budget": 1}}]},
        }}), encoding="utf-8")
        return type("Res", (), {"out_dir": str(out_dir)})()

    def _capture_seal(*, slot: Any, out_dir: Path, **_kw: Any) -> dict[str, Any]:
        captured_telemetry.update(json.loads((out_dir / "telemetry.json").read_text(encoding="utf-8")))
        return {"job_id": slot.job_id, "status": "completed", "manifest_sha256": "ff" * 32}

    def _inproc_phase1(*, prework: Any, worker_pool_state: Any, **_kw: Any) -> tuple[int, bytearray, dict[str, Any]]:
        engine.events.append("phase1")
        sbuf = bytearray(32)
        rc, meta = bs.run_pool_phase1_release(
            prework=prework,
            scheduler_url="https://sched.local",
            worker_pool_state=worker_pool_state,
            metadata_transport=httpx.MockTransport(lambda _r: httpx.Response(200, text="tok")),
            scheduler_transport=httpx.MockTransport(_sched),
            attest_fn=lambda _n: "hdr.solo.sig",
            fail_closed_hardening=False,
            seed_out_buf=sbuf,
        )
        return rc, sbuf, meta

    worker = bs.PoolWorker(
        worker_id="w-solo",
        scheduler_url="https://sched.local",
        pool_root_dir=tmp_path / "pw_solo",
        runtime_manifest_path=rm_path,
        weights_dir=w_dir,
        metadata_transport=httpx.MockTransport(lambda _r: httpx.Response(200, text="tok")),
        scheduler_transport=httpx.MockTransport(_sched),
        vllm_http_transport=engine.transport(),
        engine_state_fn=lambda: {"num_requests_running": 0, "num_requests_waiting": 0, "prefix_cache_queries": 0.0, "ok": True},
        verify_stopped_fn=lambda _ex, _tr: True,
        run_extraction_fn=_fake_extract,
        phase1_runner=_inproc_phase1,
        seal_runner=_capture_seal,
        fail_closed_hardening=False,
        seal_margin_s=300.0,
        claim_poll_interval_s=0.05,
        heartbeat_interval_s=60.0,
        health_probe_interval_s=60.0,
        engine_idle_sample_delay_s=0.01,
        sleep_fn=lambda _s: None,
        clock=lambda: float(NOW),
    )

    assert worker.run() == 0

    # The scheduler fences
    # admission by the headroom; a running job is bounded only by the VM deadline minus the seal margin.
    assert worker.drain_headroom_seconds == 1200  # the scheduler's register reply overwrote the in-class default (2400)
    assert worker._compute_job_hard_timeout() == 3300.0  # (NOW + 3600 - NOW) - 300, NOT headroom - 300
    for headroom in (600, 1200, 21600, 86400):
        worker.drain_headroom_seconds = headroom
        assert worker._compute_job_hard_timeout() == 3300.0, headroom  # the headroom no longer matters at all
    worker.vm_deadline_unix = NOW + 500
    assert worker._compute_job_hard_timeout() == 200.0  # bounded by (deadline - now) - seal_margin!
    for remaining in (0, 1, 299, 300, 301, 5000, 27_700, 86_100):
        worker.vm_deadline_unix = NOW + remaining
        got = worker._compute_job_hard_timeout()
        assert got >= 1.0
        assert got == max(1.0, remaining - 300.0)
        assert got <= max(1.0, remaining - 300.0)

    # The start-up cache proof ran at the model-server start, BEFORE the worker registered or any key was released,
    # and its result is in the telemetry. It sent the model-start salt, and the job's proxy was given that same salt.
    first_register = engine.events.index("register")
    assert engine.events[:first_register] == ["metrics", "chat", "chat", "metrics"]
    assert engine.events.index("phase1") > first_register
    assert captured_telemetry["prefix_cache_probe"] == {
        "queries_delta": 6000.0, "hits_delta": 2176.0, "hit": True, "ok": True,
    }
    assert [b["cache_salt"] for b in engine.chat_bodies] == [worker._cache_salt] * 2
    assert len(made_proxies) == 1 and made_proxies[0].cache_salt == worker._cache_salt
    # Telemetry carries the machine-wide prefix-cache counters, no longer forced to zero queries.
    assert captured_telemetry["vllm_prefix_cache"] == {"hits": 2176.0, "queries": 6000.0, "hit_rate": 0.3627}

    # Solo warm wave MUST still force engine_metrics_ok=False and strip_latency_percentiles=True!
    assert captured_telemetry["per_job_workers"] == bs.DEFAULT_POOL_PER_JOB_WORKERS == 96   # The recipe's workers (the pool ran 64)
    for forbidden in (
        "vllm_metrics_before",
        "vllm_metrics_after",
        "vllm_delta_prefix_cache_hit_rate",
        "vllm_prefix_cache_all_metrics",
        "vllm_apc_startup_diagnostics",
        "pipeline_substeps",
    ):
        assert forbidden not in captured_telemetry
    # The counts reach the sealed telemetry.json even in the pool, which strips every timing (counts are not timing)
    assert captured_telemetry["pipeline_counters"] == {"notes": {"month_summaries_capped": 3, "month_summaries_condensed": 2},
                                                       "build": {"contacts_over_rows_budget": 1}}
    notes_tel = captured_telemetry["llm_by_stage"]["notes"]
    assert notes_tel["calls"] == 1
    assert notes_tel["in_tok"] == 50
    for pct_field in ("p50_ms", "p90_ms", "p99_ms", "max_ms", "mean_ms", "total_ms"):
        assert pct_field not in notes_tel

    # Verify scheduler-side slot-done Ed25519 signature verifies with registered worker_boot_pub_b64!
    assert len(slot_done_posts) == 1
    sd = slot_done_posts[0]
    assert sd["job_id"] == "job-solo-warm"
    assert sd["outcome"] == "completed"
    verify_broker_message(
        bs.SIG_DOMAIN_WORKER_SLOT_DONE,
        {
            "worker_id": "w-solo",
            "job_id": sd["job_id"],
            "batch_id": sd["batch_id"],
            "attempt_id": sd["attempt_id"],
            "outcome": sd["outcome"],
        },
        sd["sig_b64"],
        registered_pub[0],
    )


# ---- 12. Warm Generation Rollover ---------------------


def test_warm_generation_rollover_kills_restarts_vllm_rotates_key_scrubs_and_truncates_log(
    tmp_path: Path,
) -> None:
    rm_path, w_dir, _w_hash = _setup_mock_weights(tmp_path)
    started_keys: list[str] = []
    started_flags: list[tuple[bool, bool]] = []
    started_salts: list[str] = []
    terminated_procs: list[Any] = []
    orphan_sweeps: list[set[int]] = []
    claim_generations: list[int] = []
    claim_step = {"n": 0}

    def _fake_vllm_start(**kw: Any) -> tuple[Any, Any, dict[str, Any]]:
        started_keys.append(str(kw["api_key"]))
        started_flags.append((bool(kw["enable_prefix_caching"]), bool(kw["disable_uvicorn_access_log"])))
        started_salts.append(str(kw.get("cache_salt")))
        log_path = Path(kw["vllm_log_path"])
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_bytes(b"GEN_LOG_CANARY_DATA_12345")
        proc = type("FakeVLLM", (), {"pid": 50000 + len(started_keys), "poll": lambda self: None})()
        return proc, None, {"model_family": "other", "is_qwen4": False}

    def _sched(req: httpx.Request) -> httpx.Response:
        p = req.url.path
        if p.endswith("/register"):
            return httpx.Response(200, json={
                "worker_id": "w-roll",
                "instance_id": "12345",
                "vm_deadline_unix": NOW + 28800,
                "broker_epoch": BROKER_EPOCH_1,
                "capacity_slots": 4,
                "drain_headroom_seconds": 2400,
                "idle_timeout_seconds": 600,
                "generation_max_tenants": 4,
            })
        if p.endswith("/claim"):
            body = json.loads(req.content)
            claim_generations.append(int(body["generation"]))
            claim_step["n"] += 1
            if claim_step["n"] == 1:
                # Plant leftover file in jobs/ and tenant in gen_tenant_ids before rollover!
                leftover = worker.jobs_root / "old-job" / "canary.txt"
                leftover.parent.mkdir(parents=True, exist_ok=True)
                leftover.write_text("TENANT_A_CANARY", encoding="utf-8")
                worker.gen_tenant_ids.update({"t1", "t2", "t3", "t4"})
                return httpx.Response(200, json={"action": "rollover"})
            if claim_step["n"] == 2:
                # After rollover, generation must be 1, gen_tenant_ids empty, leftover scrubbed!
                assert body["generation"] == 1
                assert body["gen_tenant_ids"] == []
                assert not (worker.jobs_root / "old-job").exists()
                assert worker.runtime_dir.is_dir()
                return httpx.Response(200, json={"action": "drain", "drain_reason": "rollover_verified"})
            return httpx.Response(200, json={"action": "drain", "drain_reason": "done"})
        return httpx.Response(200, json={"ok": True, "vm_deleted": True})

    worker = bs.PoolWorker(
        worker_id="w-roll",
        scheduler_url="https://sched.local",
        pool_root_dir=tmp_path / "pw_roll",
        runtime_manifest_path=rm_path,
        weights_dir=w_dir,
        metadata_transport=httpx.MockTransport(lambda _r: httpx.Response(200, text="tok")),
        scheduler_transport=httpx.MockTransport(_sched),
        vllm_starter=_fake_vllm_start,
        vllm_terminator=lambda p: terminated_procs.append(p.pid),
        orphan_sweep_fn=lambda ex: orphan_sweeps.append(set(ex)) or [],
        engine_state_fn=lambda: {"num_requests_running": 0, "num_requests_waiting": 0, "prefix_cache_queries": 0.0, "ok": True},
        run_extraction_fn=lambda **_kw: {"status": "ok"},
        fail_closed_hardening=False,
        claim_poll_interval_s=0.02,
        heartbeat_interval_s=60.0,
        health_probe_interval_s=60.0,
        sleep_fn=lambda _s: None,
        clock=lambda: float(NOW),
    )

    assert worker.run() == 0
    assert claim_generations == [0, 1]
    assert len(started_keys) == 2
    assert started_keys[0] != started_keys[1]  # Fresh VLLM_API_KEY per generation!
    # Prefix caching is the recipe's value (on) at the first start and at every rollover; the access log stays off.
    assert started_flags == [(True, True), (True, True)]
    assert len(started_salts) == 2 and started_salts[0] != started_salts[1]  # a new cache salt at every model-server start
    assert terminated_procs == [50001, 50002]  # Gen 0 killed at rollover, Gen 1 killed at shutdown!
    assert len(orphan_sweeps) == 1


# ---- 13. stale_epoch Drain, Mode Mismatch Refused, & Metadata Discovery ---


def test_stale_epoch_409_immediate_drain_and_mode_mismatch_rejected_pre_window(
    tmp_path: Path,
) -> None:
    rm_path, w_dir, w_hash = _setup_mock_weights(tmp_path)
    broker = _MiniSignedPoolBroker(weights_hash=w_hash)
    b_key, ct, man_sha = _make_encrypted_bundle("EpochTest")
    _, exp_pub = generate_x25519_keypair()
    jobs_spec = [{
        "job_id": "job-ep",
        "tenant_id": "ef" * 32,
        "grant_id": "grant-ep",
        "grant_digest": "fe" * 32,
        "seq": 1,
        "prev_manifest_hash": None,
        "input_manifest_sha256": man_sha,
        "b_key": b_key,
        "ct": ct,
        "exp_pub": exp_pub,
    }]

    # Part A: Reservation with vm_mode="disposable" rejected BEFORE stop window!
    disp_batch_doc, _, _ = broker.build_batch_doc(
        batch_id="batch-disp", attempt_id="att-disp", jobs_spec=jobs_spec, vm_mode="disposable"
    )
    phase1_entered = {"n": 0}

    def _sched_disp(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/worker/batch"):
            return httpx.Response(200, json=disp_batch_doc)
        if req.url.path.endswith("/worker/bundles/b0"):
            return httpx.Response(200, content=ct)
        return httpx.Response(200, json={"ok": True, "rollover_requested": False, "should_drain": False, "drain_reason": None})

    w_disp = bs.PoolWorker(
        worker_id="w-disp",
        scheduler_url="https://sched.local",
        pool_root_dir=tmp_path / "pw_disp",
        runtime_manifest_path=rm_path,
        weights_dir=w_dir,
        metadata_transport=httpx.MockTransport(lambda _r: httpx.Response(200, text="tok")),
        scheduler_transport=httpx.MockTransport(_sched_disp),
        vllm_http_transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"data": []})),
        phase1_runner=lambda **kw: (phase1_entered.__setitem__("n", phase1_entered["n"] + 1) or 0, bytearray(32), {}),
        fail_closed_hardening=False,
        sleep_fn=lambda _s: None,
        clock=lambda: float(NOW),
    )
    w_disp._cached_runtime = bs._load_runtime_once(rm_path, w_dir)
    w_disp.pinned_broker_epoch = BROKER_EPOCH_1
    w_disp.pool_root.mkdir(parents=True, exist_ok=True)
    w_disp.jobs_root.mkdir(parents=True, exist_ok=True)

    assert w_disp._run_claim_swap({
        "claim_id": "c-disp",
        "batch_id": "batch-disp",
        "attempt_id": "att-disp",
        "job_ids": ["job-ep"],
        "vm_mode": "shared_pool",
    }) is False
    assert phase1_entered["n"] == 0  # Refused pre-window!

    # Part B: Broker 409 stale_epoch -> Phase 1 exits 87 -> immediate drain-and-die!
    pool_batch_doc, _, _ = broker.build_batch_doc(
        batch_id="batch-ep", attempt_id="att-ep", jobs_spec=jobs_spec, vm_mode="shared_pool"
    )
    shutdown_reasons: list[str] = []
    claim_n = {"n": 0}

    def _sched_stale(req: httpx.Request) -> httpx.Response:
        p = req.url.path
        if p.endswith("/register"):
            return httpx.Response(200, json={
                "worker_id": "w-stale",
                "instance_id": "12345",
                "vm_deadline_unix": NOW + 28800,
                "broker_epoch": BROKER_EPOCH_1,
                "capacity_slots": 4,
                "drain_headroom_seconds": 2400,
                "idle_timeout_seconds": 600,
                "generation_max_tenants": 4,
            })
        if p.endswith("/claim"):
            claim_n["n"] += 1
            return httpx.Response(200, json={
                "action": "run_claim",
                "claim_id": "c-stale",
                "batch_id": "batch-ep",
                "attempt_id": "att-ep",
                "job_ids": ["job-ep"],
                "vm_mode": "shared_pool",
            })
        if p.endswith("/worker/batch"):
            return httpx.Response(200, json=pool_batch_doc)
        if p.endswith("/worker/bundles/b0"):
            return httpx.Response(200, content=ct)
        if p.endswith("/worker/release"):
            return httpx.Response(409, json={"detail": "stale_epoch"})
        if p.endswith("/shutdown"):
            shutdown_reasons.append(json.loads(req.content)["reason"])
            return httpx.Response(200, json={"ok": True, "vm_deleted": True})
        return httpx.Response(200, json={"ok": True, "rollover_requested": False, "should_drain": False, "drain_reason": None})

    def _stale_phase1(*, prework: Any, worker_pool_state: Any, **_kw: Any) -> tuple[int, bytearray, dict[str, Any]]:
        rc, meta = bs.run_pool_phase1_release(
            prework=prework,
            scheduler_url="https://sched.local",
            worker_pool_state=worker_pool_state,
            metadata_transport=httpx.MockTransport(lambda _r: httpx.Response(200, text="tok")),
            scheduler_transport=httpx.MockTransport(_sched_stale),
            attest_fn=lambda _n: "hdr.stale.sig",
            fail_closed_hardening=False,
        )
        return rc, bytearray(), meta

    w_stale = bs.PoolWorker(
        worker_id="w-stale",
        scheduler_url="https://sched.local",
        pool_root_dir=tmp_path / "pw_stale",
        runtime_manifest_path=rm_path,
        weights_dir=w_dir,
        metadata_transport=httpx.MockTransport(lambda _r: httpx.Response(200, text="tok")),
        scheduler_transport=httpx.MockTransport(_sched_stale),
        vllm_http_transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"data": []})),
        engine_state_fn=lambda: {"num_requests_running": 0, "num_requests_waiting": 0, "prefix_cache_queries": 0.0, "ok": True},
        verify_stopped_fn=lambda _ex, _tr: True,
        phase1_runner=_stale_phase1,
        fail_closed_hardening=False,
        engine_idle_sample_delay_s=0.01,
        heartbeat_interval_s=60.0,
        health_probe_interval_s=60.0,
        sleep_fn=lambda _s: None,
        clock=lambda: float(NOW),
    )
    assert w_stale.run() == 0
    assert w_stale.should_drain is True
    assert w_stale.drain_reason == "stale_epoch"
    assert shutdown_reasons == ["stale_epoch"]

    # Part C: discover_worker_target() GCE metadata routing!
    def _meta_pool(req: httpx.Request) -> httpx.Response:
        table = {
            "/computeMetadata/v1/instance/attributes/tl-worker-mode": "shared_pool",
            "/computeMetadata/v1/instance/attributes/tl-worker-id": "pool-vm-01",
            "/computeMetadata/v1/instance/attributes/tl-scheduler-url": "https://sched.example.run.app",
            "/computeMetadata/v1/instance/attributes/tl-max-run-seconds": "28800",
        }
        if req.url.path in table:
            return httpx.Response(200, text=table[req.url.path])
        return httpx.Response(404)

    target = runner_discover_worker_target(metadata_transport=httpx.MockTransport(_meta_pool))
    assert target == bs.PoolWorkerTarget(
        worker_mode="shared_pool",
        worker_id="pool-vm-01",
        scheduler_url="https://sched.example.run.app",
        max_run_seconds=28800,
    )
    assert runner_discover_worker_target(
        metadata_transport=httpx.MockTransport(lambda _r: httpx.Response(404))
    ) is None
    with pytest.raises(bs.BatchSupervisorError, match="unsupported tl-worker-mode"):
        runner_discover_worker_target(
            metadata_transport=httpx.MockTransport(
                lambda r: httpx.Response(200, text="evil_mode")
                if r.url.path.endswith("tl-worker-mode")
                else httpx.Response(404)
            )
        )


def _live_pool_stack(tmp_path: Path, *, people: int = 2, monotonic_clock: Any = time.monotonic) -> types.SimpleNamespace:
    """REAL Key-Broker + REAL Scheduler in one process, and what a REAL PoolWorker with a REAL Phase 1 needs to join them.
    `people` is the slots per worker and the people per model generation; `monotonic_clock` is the broker's."""
    import jwt
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    from fastapi.testclient import TestClient

    from key_broker.app import create_broker_app
    from key_broker.protocol import (
        BROKER_AUDIENCE_V2,
        ParkGrantPayload,
        broker_identity_sha256_hex,
        park_grant_aad,
        seal_park_grant,
        sign_park_grant,
    )
    from key_broker.verifier import CONFIDENTIAL_SPACE_ISSUER, BrokerPolicyStore
    from scheduler_peer import SchedulerPeer
    from tee.verify import release_sign

    class _Clock:
        def __init__(self, t: float) -> None:
            self.t = float(t)

        def __call__(self) -> float:
            return self.t

    clock = _Clock(float(NOW))
    rm_path, w_dir, weights_hash = _setup_mock_weights(tmp_path)
    img_digest = WORKER_IMAGE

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
            "spec": {"data": {"hash": {"algorithm": "sha256", "value": signed_policy["policy_sha256_hex"]}}},
        },
        sort_keys=True,
        separators=(",", ":"),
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
    kid = "cs-pool-e2e-kid"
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
            "iat": int(clock()) - 5,
            "nbf": int(clock()) - 5,
            "exp": int(clock()) + 600,
            "hwmodel": "GCP_INTEL_TDX",
            "swname": "CONFIDENTIAL_SPACE",
            "swversion": [261100],
            "dbgstat": "disabled-since-boot",
            "secboot": True,
            "eat_nonce": nonces,
            "google_service_accounts": ["tl-teegen-worker@example-project.iam.gserviceaccount.com"],
            "submods": {
                "container": {"image_digest": img_digest, "cmd_override": [], "env_override": {}},
                "confidential_space": {
                    "support_attributes": ["STABLE"],
                    "monitoring_enabled": {"memory": False},
                },
                "gce": {
                    "project_id": "example-project",
                    "zone": "us-central1-a",
                    "instance_id": "9876543210987654321",
                },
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
        clock=clock,
    )
    broker_app = create_broker_app(
        policy_store=policy_store,
        jwks_fetcher=lambda: jwks,
        attestation_mint_fn=lambda nonces: _mint_cs(BROKER_AUDIENCE_V2, nonces),
        relay_bearer_token="relay-tok",
        wall_clock=clock,
        multi_tenant_worker_digests=[img_digest],
        pool_worker_digests=[img_digest],
        generation_max_tenants_override=people,
        monotonic_clock=monotonic_clock,
    )
    broker_tc = TestClient(broker_app)

    # The scheduler in standard sharing: as many slots per worker as people per model generation (the broker's cap is the same).
    peer = SchedulerPeer(
        broker_tc,
        relay_token="relay-tok",
        clock=clock,
        one_shot=False,
        slots_per_worker=people,
        members_per_generation=people,
        worker_idle_timeout_seconds=60,
        worker_max_run_seconds=28_800,
        worker_drain_headroom_seconds=2400,
    )
    sched_tc = peer.http

    class _BridgeTransport(httpx.BaseTransport):
        def __init__(self) -> None:
            self._lock = threading.Lock()
            self.claim_calls = 0

        def handle_request(self, request: httpx.Request) -> httpx.Response:
            with self._lock:
                if request.url.path.endswith("/claim"):
                    self.claim_calls += 1
                    if self.claim_calls > 200:
                        clock.t += 300.0
                r = sched_tc.request(
                    method=request.method,
                    url=str(request.url.raw_path.decode("ascii")),
                    headers=dict(request.headers),
                    content=request.content,
                )
            content = r.content
            if request.url.path.endswith("/claim") and r.status_code == 200:
                doc = json.loads(content.decode("utf-8"))
                if doc.get("action") == "wait":
                    doc["poll_after_seconds"] = 0.01
                    content = json.dumps(doc).encode("utf-8")
            return httpx.Response(r.status_code, headers=dict(r.headers), content=content)

    bridge = _BridgeTransport()
    tenant_info: dict[str, dict[str, Any]] = {}

    def _submit_and_park(name: str) -> str:
        t_priv, t_pub = generate_ed25519_keypair()
        t_id = hashlib.sha256(t_pub).hexdigest()
        ex_priv, ex_pub = generate_x25519_keypair()
        b_key = os.urandom(32)
        jsonl = (
            json.dumps({"stream": "meta", "record": {"owner_name": name, "time_zone": "UTC"}}) + "\n"
        ).encode("utf-8")
        pt = gzip.compress(jsonl)
        nonce = os.urandom(12)
        ct = nonce + ChaCha20Poly1305(b_key).encrypt(nonce, pt, b"")
        ct_sha = hashlib.sha256(ct).hexdigest()
        m_sha = hashlib.sha256(canonical_json({"b0": ct_sha})).hexdigest()

        with bridge._lock:
            hdrs = peer.mac(name)
            cr = sched_tc.post(
                "/v1/teegen/jobs",
                headers=hdrs,
                json={
                    "tenant_id": t_id,
                    "seq": 1,
                    "prev_manifest_hash": None,
                    "input_manifest_sha256": m_sha,
                    "bundle_ids": ["b0"],
                    "client_nonce_b64": base64.b64encode(os.urandom(32)).decode("ascii"),
                    "mode": "brokered",
                    "cobatch_mode": "shared_tee_v1",
                    "cobatch_max_tenants": 4,
                },
            )
            assert cr.status_code in (200, 201), cr.text
            jid = cr.json()["job_id"]
            up = sched_tc.put(
                f"/v1/teegen/jobs/{jid}/bundles/b0",
                headers={**hdrs, "X-Bundle-SHA256": ct_sha},
                content=ct,
            )
            assert up.status_code == 200, up.text

            c_nonce = base64.b64encode(os.urandom(32)).decode("ascii")
            att = sched_tc.get(
                "/v1/teegen/broker/attestation",
                params={"client_nonce_b64": c_nonce},
                headers=hdrs,
            )
            assert att.status_code == 200, att.text
            att_doc = att.json()
            id_doc = att_doc["identity_doc"]
            id_sha = broker_identity_sha256_hex(id_doc)
            b_hpke = base64.b64decode(id_doc["hpke_pub_b64"])
            gid = f"grant-{name}"
            cob = {"mode": "shared_tee_v1", "max_tenants": 4}
            grant = sign_park_grant(
                ParkGrantPayload(
                    grant_id=gid,
                    tenant_id=t_id,
                    job_id=jid,
                    seq=1,
                    prev_manifest_hash=None,
                    input_manifest_sha256=m_sha,
                    bundle_keys={"b0": b_key},
                    prior_state_key=None,
                    client_export_pubkey=ex_pub,
                    broker_boot_id=id_doc["boot_id"],
                    approved_worker_policy_sha256=id_doc["active_policy_sha256"],
                    allowed_worker_image_digests=(img_digest,),
                    allowed_worker_weights_hashes=(weights_hash,),
                    ttl_seconds=3600,
                    max_attempts=1,
                    tenant_pub=t_pub,
                    broker_identity_sha256=id_sha,
                    cobatch_mode=cob["mode"],
                    cobatch_max_tenants=cob["max_tenants"],
                    challenge_id=att_doc["challenge_id"],
                ),
                t_priv,
            )
            aad = park_grant_aad(
                grant_id=gid,
                broker_boot_id=id_doc["boot_id"],
                broker_identity_sha256=id_sha,
                challenge_id=att_doc["challenge_id"],
                tenant_id=t_id,
                job_id=jid,
                approved_worker_policy_sha256=id_doc["active_policy_sha256"],
                cobatch=cob,
            )
            sealed_g = seal_park_grant(
                broker_hpke_pub_32b=b_hpke,
                aad=aad,
                payload=grant,
            )
            pr = sched_tc.post(
                f"/v1/teegen/jobs/{jid}/broker-park",
                headers=hdrs,
                json={
                    "grant_id": gid,
                    "challenge_id": att_doc["challenge_id"],
                    "sealed_grant_b64": base64.b64encode(sealed_g).decode("ascii"),
                    "aad_json": aad.decode("utf-8"),
                },
            )
            assert pr.status_code == 200, pr.text
        tenant_info[name] = {
            "job_id": jid,
            "tenant_id": t_id,
            "export_priv": ex_priv,
        }
        return jid

    def _real_phase1(
        *, prework: Any, worker_pool_state: Any, transport: httpx.BaseTransport = bridge, **_kw: Any
    ) -> tuple[int, bytearray, dict[str, Any]]:
        seed_buf = bytearray(32)
        rc, meta = bs.run_pool_phase1_release(
            prework=prework,
            scheduler_url="https://sched.local",
            worker_pool_state=worker_pool_state,
            metadata_transport=httpx.MockTransport(lambda _r: httpx.Response(200, text=peer.worker_token)),
            scheduler_transport=transport,
            attest_fn=lambda nonces: _mint_cs(bs.THREADLINE_COMPAT_DOMAIN.batch_worker_audience, nonces),
            fail_closed_hardening=False,
            seed_out_buf=seed_buf,
        )
        return rc, seed_buf, meta

    return types.SimpleNamespace(
        clock=clock, rm_path=rm_path, w_dir=w_dir, weights_hash=weights_hash, img_digest=img_digest, peer=peer, bridge=bridge,
        tenant_info=tenant_info, submit_and_park=_submit_and_park, phase1=_real_phase1,
    )


def test_three_layer_live_e2e_broker_scheduler_pool_worker_rollover(tmp_path: Path) -> None:
    """Live 3-layer wire test: REAL Key-Broker + REAL Scheduler + REAL PoolWorker + REAL Phase 1.

    Drives Wave 1 (Tenant A, gen=0, release_seq=0) -> Wave 2 (Tenant B, gen=0, release_seq=1)
    -> Warm Rollover (gen=0 -> gen=1 on same VM when Tenant C hits generation_max_tenants=2)
    -> Wave 3 (Tenant C, gen=1, release_seq=2) -> idle drain -> /shutdown.
    Verifies client output decryption, byte-frozen Receipt v2, and signed Pool Addendum v1.
    """
    from tee_platform.core.crypto import decrypt_sealed_outputs
    from gen_perimeter.protocol import THREADLINE_ARTIFACT_SCHEMA, THREADLINE_COMPAT_DOMAIN

    s = _live_pool_stack(tmp_path)
    clock, rm_path, w_dir, weights_hash, img_digest = s.clock, s.rm_path, s.w_dir, s.weights_hash, s.img_digest
    peer, sched_tc, store, bridge = s.peer, s.peer.http, s.peer.store, s.bridge
    tenant_info, _submit_and_park, _real_phase1 = s.tenant_info, s.submit_and_park, s.phase1

    # Park Wave 1 (Tenant A) -> scheduler launches 1 warm pool VM!
    jid_a = _submit_and_park("alice")
    worker_id = peer.worker_id()  # one warm pool VM launched for the parked work
    assert len(peer.launcher.created) == 1

    vllm_keys_seen: list[str] = []
    stage = {"n": 0}
    extracted_jobs: list[str] = []

    def _fake_extract(
        *,
        uploads_dir: Path,
        work_dir: Path,
        owner_config: Any,
        **_kw: Any,
    ) -> Any:
        out_dir = work_dir / "out"
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "graph.db").write_bytes(f"SQLITE-{owner_config.owner_name}".encode("utf-8"))
        (out_dir / "graph-state.json").write_text(
            json.dumps({"owner": owner_config.owner_name}), encoding="utf-8"
        )
        extracted_jobs.append(str(owner_config.owner_name))
        return types.SimpleNamespace(out_dir=out_dir)

    def _vllm_starter(**kw: Any) -> tuple[Any, Any, dict[str, Any]]:
        vllm_keys_seen.append(str(kw["api_key"]))
        return None, None, {"model_family": "qwen4_multilora", "is_qwen4": True}

    # Orchestrate wave progression via sleep hook when worker finishes each wave:
    orig_send_slot_done = bs.PoolWorker._send_slot_done

    def _advancing_slot_done(self_w: bs.PoolWorker, **kw: Any) -> dict[str, Any] | None:
        res = orig_send_slot_done(self_w, **kw)
        if kw["job_id"] == jid_a and stage["n"] == 0:
            stage["n"] = 1
            _submit_and_park("bob")
        elif stage["n"] == 1 and kw["job_id"] == tenant_info["bob"]["job_id"]:
            stage["n"] = 2
            _submit_and_park("carol")
        elif stage["n"] == 2 and kw["job_id"] == tenant_info["carol"]["job_id"]:
            stage["n"] = 3
            clock.t += 120.0  # advance past 60s worker_idle_timeout_seconds -> clean drain!
        return res

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(bs.PoolWorker, "_send_slot_done", _advancing_slot_done)
        worker = bs.PoolWorker(
            worker_id=worker_id,
            scheduler_url="https://sched.local",
            pool_root_dir=tmp_path / "live_pool",
            runtime_manifest_path=rm_path,
            weights_dir=w_dir,
            capacity_slots=2,
            metadata_transport=httpx.MockTransport(lambda _r: httpx.Response(200, text=peer.worker_token)),
            scheduler_transport=bridge,
            vllm_http_transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"data": []})),
            run_extraction_fn=_fake_extract,
            vllm_starter=_vllm_starter,
            engine_state_fn=lambda: {
                "num_requests_running": 0,
                "num_requests_waiting": 0,
                "prefix_cache_queries": 0.0,
                "ok": True,
            },
            verify_stopped_fn=lambda _ex, _tr: True,
            orphan_sweep_fn=lambda _ex: [],
            phase1_runner=_real_phase1,
            fail_closed_hardening=False,
            min_swap_interval_s=0.0,
            engine_idle_sample_delay_s=0.005,
            claim_poll_interval_s=0.02,
            heartbeat_interval_s=60.0,
            health_probe_interval_s=60.0,
            sleep_fn=lambda _s: None,
            clock=clock,
        )
        rc = worker.run()

    assert rc == 0
    assert worker.generation == 1
    assert worker.release_seq == 3
    assert len(vllm_keys_seen) == 2 and vllm_keys_seen[0] != vllm_keys_seen[1]
    assert store.get("workers", worker_id)["state"] == "terminated"
    assert len(peer.launcher.created) == 1
    assert len(extracted_jobs) == 3

    expected_meta = [
        ("alice", 0, 0, 1),
        ("bob", 0, 1, 2),
        ("carol", 1, 2, 1),
    ]
    for name, exp_gen, exp_seq, exp_gen_cnt in expected_meta:
        info = tenant_info[name]
        hdrs = peer.mac(name)
        st = sched_tc.get(f"/v1/teegen/jobs/{info['job_id']}/status", headers=hdrs).json()
        assert st["status"] == "completed", (name, st)
        res_doc = sched_tc.get(f"/v1/teegen/jobs/{info['job_id']}/result", headers=hdrs).json()
        rec_wrap = res_doc["release_receipt"]
        assert rec_wrap["receipt"]["isolation_profile"] == "shared_tee_3phase_subproc_v1"
        add_wrap = res_doc["pool_addendum"]
        assert add_wrap["addendum"]["generation"] == exp_gen
        assert add_wrap["addendum"]["release_seq"] == exp_seq
        assert add_wrap["addendum"]["gen_tenant_count"] == exp_gen_cnt
        assert add_wrap["addendum"]["generation_cap"] == 2
        dec = decrypt_sealed_outputs(
            result_doc=res_doc,
            client_export_priv=info["export_priv"],
            worker_ed25519_pub_32b=base64.b64decode(rec_wrap["receipt"]["worker_ed25519_pub_b64"]),
            job_id=info["job_id"],
            tenant_id=info["tenant_id"],
            seq=1,
            prev_manifest_hash=None,
            image_digest=img_digest,
            weights_hash=weights_hash,
            schema=THREADLINE_ARTIFACT_SCHEMA,
            domain_spec=THREADLINE_COMPAT_DOMAIN,
        )
        assert name.encode("utf-8") in dec.members["graph.db"]
        tel = json.loads(dec.members["telemetry.json"].decode("utf-8"))
        assert "vllm_metrics_before" not in tel
        assert "vllm_metrics_after" not in tel

