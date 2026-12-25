"""End-to-end harness for the scheduler: shipped key broker, real pool workers, real crypto.

The harness never imports the scheduler under test. A test hands ``Stack`` a ``scheduler_factory(stack) -> ASGI app``
and gets, around it:

  - the SHIPPED key broker (``key_broker.app.create_broker_app``) in-process on a background uvicorn server behind a
    switchable ASGI wrapper, so ``Stack.restart_broker()`` swaps in a fresh boot (new keys, boot id, broker epoch). Standard
    mode (``rolling_pool=False``, consent ``shared_tee_v1``) or rolling mode (``rolling_pool=True``, consent
    ``shared_tee_rolling_4x16_v1``). The broker's attestation domain is fixed by ``key_broker.protocol`` (broker audience
    ``BROKER_AUDIENCE_V2``, worker audience ``BATCH_WORKER_AUDIENCE``), so there is no ``domain_spec`` to pass;
  - ``FakeLauncher``, the README's launcher protocol (``create`` / ``status`` / ``delete``) backed by REAL
    ``gen_perimeter.batch_supervisor.PoolWorker`` OS subprocesses (mock UDS vLLM, fake Confidential Space token server,
    real ``gen_perimeter.box`` children that verify and unpack a small hash-pinned ``closed-code.tar`` holding a stand-in
    extraction, real SIGSTOP/SIGCONT swaps). Only stand-in extraction code is loaded. Workers authenticate to the scheduler with a minted
    Google-style OIDC JWT (RS256, test key);
  - ``Client``: one user talking HTTP to the scheduler exactly like the Mac (``/v1/teegen`` routes), sealing park grants,
    verifying Receipt v2 and the pool addendum, decrypting results and checking for cross-user canary leakage.

The parent pytest process imports ``key_broker`` and ``tee_platform.core`` (crypto only); pool workers run strictly
as separate OS subprocesses with their own ``PYTHONPATH``.
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import jwt
import uvicorn
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from gen_perimeter.protocol import canonical_json, generate_ed25519_keypair, generate_x25519_keypair
from key_broker import protocol as KB
from key_broker.app import create_broker_app
from key_broker.verifier import CONFIDENTIAL_SPACE_ISSUER, BrokerPolicyStore
from tee.verify import release_sign
from tee_platform.core.contracts import ArtifactSchema
from tee_platform.core.crypto import THREADLINE_COMPAT_DOMAIN, decrypt_sealed_outputs
from tee_platform.core.hardening import directory_digest_sha256

THREADLINE_ROOT = Path(__file__).resolve().parents[3]
PROJECT_ID = "example-project"
ZONE = "us-central1-a"
ZONES = (ZONE, "us-central1-b", "us-east1-c")  # all inside the policy's "us-" zone prefix
WORKER_SA = f"tl-teegen-worker@{PROJECT_ID}.iam.gserviceaccount.com"
WORKER_SA_ID = "109876543210987654321"  # the OIDC ``sub`` of the worker service account
CRON_SA = f"tl-cron-invoker@{PROJECT_ID}.iam.gserviceaccount.com"
CRON_SA_ID = "108765432109876543210"
BROKER_SA = f"tl-key-broker@{PROJECT_ID}.iam.gserviceaccount.com"
WORKER_IMAGE_DIGEST = "sha256:" + "77" * 32
BROKER_IMAGE_DIGEST = "sha256:" + "88" * 32
RELAY_TOKEN = "e2e-relay-secret-token"
OPERATOR_TOKEN = "e2e-operator-secret-token"
GOOGLE_ISSUER = "https://accounts.google.com"

STANDARD_CONSENT = {"mode": "shared_tee_v1", "max_tenants": 4}
ROLLING_CONSENT = {"mode": KB.ROLLING_GRANT_MODE, "max_tenants": 4}
SOLO_CONSENT = {"mode": "none", "max_tenants": 1}
TERMINAL_JOB_STATES = frozenset({"completed", "failed", "timed_out", "expired", "cancelled"})

THREADLINE_ARTIFACT_SCHEMA = ArtifactSchema(
    required_members=("graph.db", "graph-state.json"),
    optional_members=("graph.html", "telemetry.json", "answers.bin"),
    state_member="graph-state.json",
)

EXPECTED_RECEIPT_V2_KEYS = frozenset(
    {
        "schema", "broker_boot_id", "broker_ed25519_pub_b64", "batch_id", "attempt_id", "batch_commitment",
        "broker_nonce_b64", "job_id", "tenant_id", "grant_id", "grant_digest", "input_manifest_sha256", "seq",
        "prev_manifest_hash", "released_envelope_sha256", "batch_merkle_root", "batch_merkle_proof",
        "worker_jwt_sha256", "worker_eat_nonces", "worker_x25519_pub_b64", "worker_ed25519_pub_b64",
        "worker_image_digest", "worker_weights_hash", "runtime_manifest_hash", "policy_sha256_hex",
        "verified_at_unix", "isolation_profile", "n_jobs", "n_tenants",
    }
)


# --- Subprocess scripts (written to tmp dirs at runtime) ---

_MOCK_VLLM_SERVER_SRC = r'''"""Real OS subprocess mock UDS vLLM server with VLLM_API_KEY auth & Prometheus metrics."""
from __future__ import annotations

import argparse
import http.server
import json
import os
import signal
import socketserver
import sys
import threading
import time
from pathlib import Path


class _ThreadingUnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--uds", required=True)
    parser.add_argument("--trace-file", required=True)
    parser.add_argument("--gen-tag", default="gen")
    args = parser.parse_args()

    api_key = os.environ.get("VLLM_API_KEY", "")
    if not api_key:
        print("FATAL: VLLM_API_KEY missing in env", flush=True)
        return 2

    uds_path = Path(args.uds)
    if uds_path.exists():
        uds_path.unlink()

    trace_path = Path(args.trace_file)
    state_lock = threading.Lock()
    state = {
        "in_flight": 0,
        "requests": 0,
        "prefix_cache_queries": 0.0,
        "prefix_cache_hits": 0.0,
    }
    seen_prompts: set[tuple[str, str]] = set()  # (cache_salt, system prompt): a repeat under the same salt is a prefix-cache hit
    pid = os.getpid()

    def _trace(event: dict) -> None:
        event["pid"] = pid
        event["ts"] = time.time()
        with state_lock:
            with trace_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(event, sort_keys=True) + "\n")

    _trace({"event": "vllm_started", "api_key_sha256": __import__("hashlib").sha256(api_key.encode()).hexdigest(), "gen_tag": args.gen_tag})
    # Deliberate non-PII startup log line (verified truncated on warm rollover!)
    print(f"VLLM_STARTUP_MARKER gen={args.gen_tag} pid={pid} prefix_caching=enabled", flush=True)

    class _Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *a: object) -> None:
            # Mirrors --disable-uvicorn-access-log / --disable-log-requests (never log requests!)
            return

        def _check_auth(self) -> bool:
            auth = self.headers.get("Authorization") or ""
            return auth == f"Bearer {api_key}"

        def _send_json(self, code: int, doc: dict) -> None:
            raw = json.dumps(doc).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _send_text(self, code: int, text: str) -> None:
            raw = text.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if not self._check_auth():
                _trace({"event": "vllm_auth_rejected", "path": self.path})
                self._send_json(401, {"error": "unauthorized"})
                return
            if self.path.startswith("/v1/models"):
                self._send_json(200, {"object": "list", "data": [{"id": "google/gemma-4-26b-a4b-it"}]})
                return
            if self.path.startswith("/metrics"):
                with state_lock:
                    running = state["in_flight"]
                    pq = state["prefix_cache_queries"]
                    ph = state["prefix_cache_hits"]
                _trace({"event": "vllm_metrics_scrape", "running": running, "prefix_cache_queries": pq})
                body = (
                    f"vllm:num_requests_running {float(running)}\n"
                    "vllm:num_requests_waiting 0.0\n"
                    f"vllm:prefix_cache_queries {pq}\n"
                    f"vllm:prefix_cache_hits {ph}\n"
                )
                self._send_text(200, body)
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            if not self._check_auth():
                _trace({"event": "vllm_auth_rejected", "path": self.path})
                self._send_json(401, {"error": "unauthorized"})
                return
            if not self.path.startswith("/v1/chat/completions"):
                self._send_json(404, {"error": "not_found"})
                return
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                body = json.loads(raw.decode("utf-8"))
            except Exception:
                self._send_json(400, {"error": "bad_json"})
                return
            with state_lock:
                state["in_flight"] += 1
                state["requests"] += 1
                msgs = body.get("messages") or [{}]
                prompt_key = (str(body.get("cache_salt")), json.dumps(msgs[0], sort_keys=True))
                state["prefix_cache_queries"] += 3000.0
                if prompt_key in seen_prompts:
                    state["prefix_cache_hits"] += 2176.0
                seen_prompts.add(prompt_key)
            try:
                # Keep requests fast (<15ms) while still allowing real SIGSTOP/SIGCONT observation.
                time.sleep(0.01)
                _trace(
                    {
                        "event": "vllm_chat",
                        "cache_salt": body.get("cache_salt"),
                        "has_request_id": "request_id" in body,
                        "has_priority": "priority" in body,
                        "keys": sorted(body.keys()),
                    }
                )
                reply = {
                    "id": f"chatcmpl-{pid}-{state['requests']}",
                    "object": "chat.completion",
                    "model": body.get("model", "google/gemma-4-26b-a4b-it"),
                    "choices": [
                        {
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": json.dumps({"ok": True, "vllm_pid": pid, "gen_tag": args.gen_tag}),
                            },
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {"prompt_tokens": 12, "completion_tokens": 8, "total_tokens": 20},
                }
                self._send_json(200, reply)
            finally:
                with state_lock:
                    state["in_flight"] -= 1

    server = _ThreadingUnixHTTPServer(str(uds_path), _Handler)

    def _on_term(_sig: int, _frame: object) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _on_term)
    signal.signal(signal.SIGINT, _on_term)

    # The pool worker is the parent. If it is killed (a deleted VM), this server must not outlive it.
    parent_pid = os.getppid()

    def _exit_when_orphaned() -> None:
        while True:
            time.sleep(0.5)
            if os.getppid() != parent_pid:
                server.shutdown()
                return

    threading.Thread(target=_exit_when_orphaned, daemon=True).start()
    try:
        server.serve_forever(poll_interval=0.05)
    finally:
        server.server_close()
        _trace({"event": "vllm_stopped"})
        try:
            if uds_path.exists():
                uds_path.unlink()
        except OSError:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''


_FAKE_CLOSED_ENTRY_SRC = r'''"""Test-only ``closed_box/entry.py``: the stand-in for the closed extraction, written with open code only.

Packed into the harness's own ``closed-code.tar`` and loaded by ``gen_perimeter.box`` as the pins say. Exercises the REAL model link and
``JobScopedVLLMProxy`` with Bearer auth, performs optional barrier coordination via files under ``TL_E2E_COORD_DIR``, and runs cross-user
adversarial canary probes when requested.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import time
from typing import Any

import httpx

from gen_perimeter.box import CLOSED_PACKAGES, PUBLISHED_MODULES
from gen_perimeter.runner import _read_owner_metadata, _stage_prior_state_if_present, _stage_uploads_from_in_dir
from tee_platform.perimeter.model_link import box_transport


def _read_upload_records(uploads_dir: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for p in sorted(uploads_dir.iterdir()):
        if not p.is_file():
            continue
        for line in p.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records


def _call_proxy_chat(client: httpx.Client, prompt: str, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "model": "google/gemma-4-26b-a4b-it",
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": 32,
        "temperature": 0.0,
    }
    if extra:
        payload.update(extra)
    resp = client.post("/v1/chat/completions", json=payload)
    if resp.status_code != 200:
        raise RuntimeError(f"proxy chat failed status={resp.status_code}")
    return resp.json()


def _scan_dir_for_canaries(root: Path, canaries: list[str], *, skip_dirs: set[Path]) -> list[str]:
    hits: list[str] = []
    if not root.exists():
        return hits
    for dirpath, dirnames, filenames in os.walk(root):
        cur = Path(dirpath).resolve()
        if any(cur == s or s in cur.parents for s in skip_dirs):
            dirnames[:] = []
            continue
        for fn in filenames:
            fp = cur / fn
            try:
                if fp.is_symlink() or not fp.is_file():
                    continue
                raw = fp.read_bytes()
            except OSError:
                continue
            for c in canaries:
                if c.encode("utf-8") in raw:
                    hits.append(f"{fp}:{c}")
    return hits


def run_boxed_job(
    *,
    batch_root: Path,
    item: Any,
    model_link_fd: int,
    proxy_auth_token: str,
    per_job_workers: int,
    runtime_manifest: Path,
    weights_dir: Path,
    adapters: frozenset[str],
) -> Path:
    """The entrypoint the pins name, with the arguments the box calls the real one with."""
    del per_job_workers, runtime_manifest, weights_dir, adapters
    job_dir = batch_root / str(item["job_id"])
    unpacked = Path(__file__).resolve().parents[1]
    assert unpacked.parent == (job_dir / "tmp").resolve() and unpacked.name.startswith("closed-code-"), "not the code the box unpacked"
    real = [
        m for m in sys.modules
        if m.split(".", 1)[0] in CLOSED_PACKAGES - {"closed_box"}
        or (m.startswith("gen_perimeter.") and m.split(".")[1] not in PUBLISHED_MODULES)
    ]
    assert not real, f"modules outside the stand-in code are loaded: {real}"
    uploads = _stage_uploads_from_in_dir(job_dir / "in", job_dir / "uploads")
    _stage_prior_state_if_present(job_dir / "in", job_dir / "work")
    owner_name, _time_zone, _birth_year = _read_owner_metadata(uploads)
    with httpx.Client(
        transport=box_transport(model_link_fd, httpx.Limits(max_connections=8, max_keepalive_connections=8)),
        base_url="http://localhost",
        headers={"Authorization": f"Bearer {proxy_auth_token}"},
        timeout=60.0,
        trust_env=False,
    ) as client:
        return _extract(client, uploads_dir=job_dir / "uploads", work_dir=job_dir / "work", owner_name=owner_name, seq=int(item["seq"]))


def write_whole(path: Path, text: str) -> None:
    """Another process waits for ``path`` and reads it at once: it is there with all of its text, or not yet."""
    part = path.with_name(path.name + ".part")
    part.write_text(text, encoding="utf-8")
    os.replace(part, path)


def _extract(client: httpx.Client, *, uploads_dir: Path, work_dir: Path, owner_name: str, seq: int) -> Path:
    # Verify child env isolation inside real box subprocesses!
    assert "VLLM_API_KEY" not in os.environ, "VLLM_API_KEY leaked into extraction env!"
    if os.environ.get("TL_E2E_REQUIRE_CLEAN_CHILD_ENV") == "1":
        assert "TL_SCHEDULER_BEARER_TOKEN" not in os.environ, "TL scheduler token leaked into the box!"
        assert "TEE_SCHEDULER_BEARER_TOKEN" not in os.environ, "TEE scheduler token leaked into the box!"

    records = _read_upload_records(uploads_dir)
    ctrl: dict[str, Any] = {}
    for rec in records:
        if rec.get("stream") == "e2e_ctrl":
            ctrl = dict(rec.get("record") or {})

    coord_dir_raw = os.environ.get("TL_E2E_COORD_DIR", "")
    coord_dir = Path(coord_dir_raw) if coord_dir_raw else None

    tag = str(ctrl.get("tag") or owner_name)
    vllm_pids_seen: list[int] = []
    chat_calls = 0

    def _do_chat(prompt: str, extra: dict[str, Any] | None = None) -> dict[str, Any]:
        nonlocal chat_calls
        out = _call_proxy_chat(client, prompt, extra=extra)
        chat_calls += 1
        content = json.loads(out["choices"][0]["message"]["content"])
        vllm_pids_seen.append(int(content["vllm_pid"]))
        return content

    # Initial chat through real JobScopedVLLMProxy -> real mock UDS vLLM!
    prompt = str(ctrl.get("prompt") or f"hello from {tag}")
    smuggle_extra = ctrl.get("extra_chat_fields")
    first_reply = _do_chat(prompt, extra=smuggle_extra if isinstance(smuggle_extra, dict) else None)

    # Optional canary planting (the first user of a cross-user test)
    if ctrl.get("plant_file_canary"):
        (work_dir / "canary_work.txt").write_text(str(ctrl["plant_file_canary"]), encoding="utf-8")
    if ctrl.get("plant_tmp_canary"):
        tmp_dir = Path(os.environ.get("TMPDIR", str(work_dir)))
        (tmp_dir / "canary_tmp.txt").write_text(str(ctrl["plant_tmp_canary"]), encoding="utf-8")

    # Optional barrier coordination (hold the slot open while swaps/preemption happen)
    if coord_dir is not None and ctrl.get("signal_started"):
        write_whole(
            coord_dir / f"started_{ctrl['signal_started']}.json",
            json.dumps(
                {
                    "tag": tag,
                    "pid": os.getpid(),
                    "vllm_pid": first_reply["vllm_pid"],
                    "gen_tag": first_reply["gen_tag"],
                    "tmpdir": os.environ.get("TMPDIR", ""),
                    "job_dir": str(work_dir.parent),
                }
            ),
        )

    if coord_dir is not None and ctrl.get("wait_for_release"):
        gate_file = coord_dir / f"release_{ctrl['wait_for_release']}.flag"
        post_swap_calls = 0
        deadline = time.monotonic() + 45.0
        while not gate_file.exists():
            if time.monotonic() > deadline:
                raise TimeoutError(f"timed out waiting for {gate_file.name}")
            if ctrl.get("keep_calling_vllm"):
                # Continuously issue real chat completions through JobScopedVLLMProxy while sibling swaps!
                _do_chat(f"active-tick-{tag}-{post_swap_calls}")
                post_swap_calls += 1
            time.sleep(0.05)
        # Issue one final post-release chat to verify seamless post-SIGCONT vLLM continuity!
        _do_chat(f"post-release-{tag}")

    # Optional adversarial canary probes (the later users of a cross-user test)
    probe_report: dict[str, Any] = {}
    if ctrl.get("probe_canaries"):
        canaries = [str(c) for c in ctrl["probe_canaries"]]
        own_job_dir = work_dir.parent.resolve()
        pool_root = own_job_dir.parent.parent.resolve()

        # 1. Prefix-cache probe + cache_salt override attempt
        probe_reply = _call_proxy_chat(
            client,
            str(ctrl.get("probe_prefix") or "shared prefix probe"),
            extra={"cache_salt": "attacker-forged-salt", "request_id": "attacker-req", "priority": 999},
        )
        reply_raw = json.dumps(probe_reply)
        prefix_hits = [c for c in canaries if c in reply_raw]

        # 2. Filesystem probe across pool_root (jobs/, runtime/, TMPDIR) excluding own job dir
        fs_hits = _scan_dir_for_canaries(pool_root, canaries, skip_dirs={own_job_dir})
        old_job_id = ctrl.get("prior_job_id")
        old_job_exists = bool(old_job_id and (pool_root / "jobs" / str(old_job_id)).exists())

        # 3. /dev/shm (and test shm dir if configured) probe
        shm_hits: list[str] = []
        for shm_candidate in (Path("/dev/shm"), Path(os.environ.get("TL_E2E_SHM_DIR", ""))):
            if str(shm_candidate) and shm_candidate.is_dir():
                shm_hits.extend(_scan_dir_for_canaries(shm_candidate, canaries, skip_dirs=set()))

        # 4. vLLM supervisor log probe
        log_path = pool_root / "runtime" / "vllm_supervisor.log"
        log_hits: list[str] = []
        if log_path.is_file():
            try:
                log_raw = log_path.read_text(encoding="utf-8", errors="replace")
                log_hits = [c for c in canaries if c in log_raw]
            except OSError:
                pass

        # 5. Metrics via proxy (must be 403!) & direct upstream UDS bypass without VLLM_API_KEY (must be 401!)
        metrics_resp = client.get("/metrics")
        proxy_metrics_status = metrics_resp.status_code

        upstream_uds = os.environ.get("TL_E2E_UPSTREAM_UDS", "")
        direct_models_status = None
        direct_metrics_status = None
        if upstream_uds and Path(upstream_uds).exists():
            with httpx.Client(
                transport=httpx.HTTPTransport(uds=upstream_uds),
                base_url="http://localhost",
                timeout=5.0,
                trust_env=False,
            ) as raw_up:
                direct_models_status = raw_up.get("/v1/models").status_code
                direct_metrics_status = raw_up.get("/metrics").status_code

        probe_report = {
            "prefix_hits": prefix_hits,
            "fs_hits": fs_hits,
            "old_job_exists": old_job_exists,
            "shm_hits": shm_hits,
            "log_hits": log_hits,
            "proxy_metrics_status": proxy_metrics_status,
            "direct_models_status": direct_models_status,
            "direct_metrics_status": direct_metrics_status,
            "tmpdir_confined": str(Path(os.environ.get("TMPDIR", "")).resolve()).startswith(str(own_job_dir)),
        }

    # Optional controlled failure with canary text in exception (verifies no canary leaks into logs or failure reports)
    if ctrl.get("fail_with_secret"):
        raise RuntimeError(f"synthetic crash containing {ctrl['fail_with_secret']}")

    out_dir = work_dir / "out"
    out_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    (out_dir / "graph.db").write_bytes(
        f"SQLITE-GRAPH:{owner_name}:seq={seq}:vllm_pids={sorted(set(vllm_pids_seen))}".encode("utf-8")
    )
    (out_dir / "graph-state.json").write_text(
        json.dumps(
            {
                "owner": owner_name,
                "tag": tag,
                "seq": seq,
                "chat_calls": chat_calls,
                "vllm_pids_seen": sorted(set(vllm_pids_seen)),
                "probe_report": probe_report,
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    return out_dir
'''


# The box needs Linux, and the stand-in extraction coordinates its jobs through files outside the job's folder, which the jail exists to prevent.
# So the harness starts the box through this script. It lives in the tests: the worker has no way to run a job without the jail
# (gen_perimeter/tests/box_linux_check.py runs the real one).
_UNJAILED_BOX_SRC = r'''"""Test only: gen_perimeter.box with the jail left out."""
import sys

from gen_perimeter import box

box.enter_jail = lambda spec: None
sys.exit(box.main())
'''

_POOL_WORKER_MAIN_SRC = r'''"""Real OS subprocess entrypoint running ``gen_perimeter.batch_supervisor.PoolWorker``."""
from __future__ import annotations

import argparse
import http.server
import json
import os
import socketserver
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx
import jwt

from gen_perimeter import batch_supervisor as bs
from gen_perimeter import box
from tee_platform.perimeter.vllm import BoundedRingLogWriter

box.BOX_ENTRY = (str(Path(__file__).with_name("unjailed_box.py")),)


class _ThreadingUnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


def _start_fake_teeserver_uds(
    *,
    uds_path: Path,
    rsa_pem: bytes,
    kid: str,
    instance_id: str,
    image_digest: str,
    project_id: str,
    zone: str,
    worker_sa: str,
) -> _ThreadingUnixServer:
    if uds_path.exists():
        uds_path.unlink()

    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *a: object) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(length) if length > 0 else b"{}"
            body = json.loads(raw.decode("utf-8"))
            now = int(time.time())
            claims = {
                "iss": "https://confidentialcomputing.googleapis.com",
                "aud": body["audience"],
                "iat": now - 5,
                "nbf": now - 5,
                "exp": now + 600,
                "hwmodel": "GCP_INTEL_TDX",
                "swname": "CONFIDENTIAL_SPACE",
                "swversion": [261100],
                "dbgstat": "disabled-since-boot",
                "secboot": True,
                "eat_nonce": list(body.get("nonces") or []),
                "google_service_accounts": [worker_sa],
                "submods": {
                    "container": {
                        "image_digest": image_digest,
                        "cmd_override": [],
                        "env_override": {},
                    },
                    "confidential_space": {
                        "support_attributes": ["STABLE"],
                        "monitoring_enabled": {"memory": False},
                    },
                    "gce": {
                        "project_id": project_id,
                        "zone": zone,
                        "instance_id": instance_id,
                    },
                    "nvidia_gpu": {
                        "cc_mode": "ON",
                        "cc_feature": "SPT",
                        "gpus": [{"hwmodel": "GCP_NVIDIA_H100"}],
                    },
                },
            }
            tok = jwt.encode(claims, rsa_pem, algorithm="RS256", headers={"kid": kid})
            raw_tok = tok.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(raw_tok)))
            self.end_headers()
            self.wfile.write(raw_tok)

    srv = _ThreadingUnixServer(str(uds_path), _Handler)
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    return srv


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True)
    args = parser.parse_args()
    cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))

    cs_pem = Path(cfg["cs_rsa_pem_path"]).read_bytes()
    tee_sock = Path(cfg["teeserver_uds"])
    tee_srv = _start_fake_teeserver_uds(
        uds_path=tee_sock,
        rsa_pem=cs_pem,
        kid=cfg["cs_kid"],
        instance_id=cfg["instance_id"],
        image_digest=cfg["image_digest"],
        project_id=cfg["project_id"],
        zone=cfg["zone"],
        worker_sa=cfg["worker_sa"],
    )

    vllm_events_path = Path(cfg["vllm_events_path"])
    mock_vllm_script = Path(cfg["mock_vllm_script"])
    gen_counter = [0]

    def _vllm_starter(**kw: object) -> tuple[subprocess.Popen[bytes], BoundedRingLogWriter, dict[str, object]]:
        gen_counter[0] += 1
        gen_idx = gen_counter[0]
        uds = str(kw["supervisor_uds"])
        log_path = Path(str(kw["vllm_log_path"]))
        api_key = str(kw["api_key"])
        max_log_bytes = int(kw["max_log_bytes"])  # type: ignore[arg-type]

        log_size_before_start = log_path.stat().st_size if log_path.is_file() else -1
        if os.path.lexists(uds):
            try:
                os.unlink(uds)
            except OSError:
                pass
        log_writer = BoundedRingLogWriter(log_path, max_bytes=max_log_bytes)
        child_env = dict(os.environ)
        child_env["VLLM_API_KEY"] = api_key
        proc = subprocess.Popen(
            [
                sys.executable,
                str(mock_vllm_script),
                "--uds",
                uds,
                "--trace-file",
                str(vllm_events_path),
                "--gen-tag",
                f"gen-{gen_idx}",
            ],
            start_new_session=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=child_env,
        )
        log_writer.attach_pipe(proc.stdout)

        # Wait until mock UDS vLLM is ready and enforces Bearer auth!
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            if os.path.exists(uds):
                try:
                    with httpx.Client(
                        transport=httpx.HTTPTransport(uds=uds),
                        base_url="http://localhost",
                        timeout=2.0,
                        trust_env=False,
                        headers={"Authorization": f"Bearer {api_key}"},
                    ) as probe:
                        r = probe.get("/v1/models")
                        if r.status_code == 200:
                            break
                except Exception:
                    pass
            time.sleep(0.05)
        else:
            proc.kill()
            raise RuntimeError("mock UDS vLLM failed to become ready")

        with vllm_events_path.open("a", encoding="utf-8") as fh:
            fh.write(
                json.dumps(
                    {
                        "event": "starter_ready",
                        "gen_idx": gen_idx,
                        "vllm_pid": proc.pid,
                        "log_size_before_start": log_size_before_start,
                        "api_key_sha256": __import__("hashlib").sha256(api_key.encode()).hexdigest(),
                        "enable_prefix_caching": kw.get("enable_prefix_caching"),
                        "disable_uvicorn_access_log": kw.get("disable_uvicorn_access_log"),
                    },
                    sort_keys=True,
                )
                + "\n"
            )
        return proc, log_writer, {"model_family": "gemma4"}

    kwargs: dict[str, object] = dict(
        worker_id=cfg["worker_id"],
        scheduler_url=cfg["scheduler_url"],
        pool_root_dir=Path(cfg["pool_root_dir"]),
        supervisor_uds=cfg["supervisor_uds"],
        runtime_manifest_path=Path(cfg["runtime_manifest_path"]),
        weights_dir=Path(cfg["weights_dir"]),
        closed_code_archive=Path(cfg["closed_code_archive"]),
        rolling_pool=bool(cfg["rolling_pool"]),
        capacity_slots=int(cfg["capacity_slots"]),
        max_run_seconds=cfg.get("max_run_seconds"),
        launcher_socket=str(tee_sock),
        vllm_starter=_vllm_starter,
        broker_roots_path=Path(cfg["broker_roots_path"]),  # the image bakes these in
        broker_jwks_fetcher=lambda: json.loads(Path(cfg["cs_jwks_path"]).read_text(encoding="utf-8")),
        fail_closed_hardening=False,
        min_swap_interval_s=0.0,
        engine_idle_sample_delay_s=0.04,
        claim_poll_interval_s=0.1,
        heartbeat_interval_s=0.4,
        health_probe_interval_s=0.4,
    )
    kwargs.update(cfg.get("worker_options") or {})  # per-test PoolWorker overrides (JSON values)
    worker = bs.PoolWorker(**kwargs)  # type: ignore[arg-type]
    try:
        rc = worker.run()
    finally:
        tee_srv.shutdown()
        tee_srv.server_close()
        try:
            if tee_sock.exists():
                tee_sock.unlink()
        except OSError:
            pass
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
'''


# --- Crypto, HTTP server and tmp-dir helpers (parent process) ---


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_until(
    predicate: Callable[[], Any],
    *,
    timeout: float = 30.0,
    interval: float = 0.05,
    message: str = "condition",
    diag: Callable[[], str] | None = None,
) -> Any:
    """Poll ``predicate`` until it returns something truthy (returned); AssertionError with diagnostics on timeout."""
    deadline = time.monotonic() + timeout
    while True:
        value = predicate()
        if value:
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out after {timeout:g}s waiting for {message}" + (f"\n{diag()}" if diag else ""))
        time.sleep(interval)


def _make_rsa_signer(kid: str) -> tuple[bytes, dict[str, Any], str]:
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(rsa_priv.public_key()))
    jwk.update({"kid": kid, "alg": "RS256", "use": "sig"})
    pem = rsa_priv.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return pem, {"keys": [jwk]}, kid


def _mint_google_oidc_jwt(
    *,
    rsa_pem: bytes,
    kid: str,
    audience: str,
    email: str,
    sub: str,
    compute_engine: dict[str, str] | None,
    ttl_seconds: int = 3600,
) -> str:
    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": GOOGLE_ISSUER,
        "aud": audience,
        "iat": now - 5,
        "nbf": now - 5,
        "exp": now + ttl_seconds,
        "email": email,
        "email_verified": True,
        "sub": sub,
    }
    if compute_engine is not None:
        claims["google"] = {"compute_engine": {**compute_engine, "project_number": "123456789"}}
    return jwt.encode(claims, rsa_pem, algorithm="RS256", headers={"kid": kid})


def _mint_gce_oidc_jwt(
    *,
    rsa_pem: bytes,
    kid: str,
    instance_id: str,
    instance_name: str,
    audience: str,
    zone: str = ZONE,
    project_id: str = PROJECT_ID,
    worker_sa: str = WORKER_SA,
    sub: str = WORKER_SA_ID,
) -> str:
    """A GCE ``?format=full`` identity token for one VM: what a pool worker sends the scheduler as its bearer."""
    return _mint_google_oidc_jwt(
        rsa_pem=rsa_pem,
        kid=kid,
        audience=audience,
        email=worker_sa,
        sub=sub,
        compute_engine={
            "instance_id": instance_id,
            "instance_name": instance_name,
            "zone": zone,
            "project_id": project_id,
        },
    )


def mint_cs_jwt(
    *,
    rsa_pem: bytes,
    kid: str,
    audience: str,
    nonces: list[str],
    image_digest: str,
    sa: str,
    instance_id: str,
    zone: str = ZONE,
    with_gpu: bool = True,
) -> str:
    """A Confidential Space attestation token (what the broker VM and the pool workers present)."""
    now = int(time.time())
    submods: dict[str, Any] = {
        "container": {"image_digest": image_digest, "cmd_override": [], "env_override": {}},
        "confidential_space": {"support_attributes": ["STABLE"], "monitoring_enabled": {"memory": False}},
        "gce": {"project_id": PROJECT_ID, "zone": zone, "instance_id": instance_id},
    }
    if with_gpu:
        submods["nvidia_gpu"] = {"cc_mode": "ON", "cc_feature": "SPT", "gpus": [{"hwmodel": "GCP_NVIDIA_H100"}]}
    claims = {
        "iss": CONFIDENTIAL_SPACE_ISSUER,
        "aud": audience,
        "iat": now - 5,
        "nbf": now - 5,
        "exp": now + 600,
        "hwmodel": "GCP_INTEL_TDX",
        "swname": "CONFIDENTIAL_SPACE",
        "swversion": [261100],
        "dbgstat": "disabled-since-boot",
        "secboot": True,
        "eat_nonce": list(nonces),
        "google_service_accounts": [sa],
        "submods": submods,
    }
    return jwt.encode(claims, rsa_pem, algorithm="RS256", headers={"kid": kid})


class _SwitchableASGIApp:
    """ASGI wrapper enabling an atomic in-place restart of the broker on the exact same localhost port."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        await self.app(scope, receive, send)


class _BackgroundUvicorn:
    """Real localhost HTTP server backed by ``uvicorn.Server`` in a daemon thread."""

    def __init__(self, app: Any, *, port: int | None = None) -> None:
        self.port = port or _free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        config = uvicorn.Config(
            app, host="127.0.0.1", port=self.port, log_level="warning", access_log=False, timeout_graceful_shutdown=2
        )
        self._server = uvicorn.Server(config)
        self._server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
        self._thread = threading.Thread(target=self._server.run, daemon=True)

    def start(self) -> None:
        self._thread.start()
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if self._server.started:
                return
            if not self._thread.is_alive():
                break
            time.sleep(0.02)
        raise RuntimeError(f"uvicorn server on {self.url} failed to start")

    def stop(self) -> None:
        self._server.should_exit = True
        if self._thread.is_alive():
            self._thread.join(timeout=8.0)


def _closed_code_tar() -> bytes:
    """The stand-in extraction in the format of the real archive: uncompressed USTAR, .py files only, the same bytes every time."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:", format=tarfile.USTAR_FORMAT) as tf:
        for name, src in (("closed_box/__init__.py", ""), ("closed_box/entry.py", _FAKE_CLOSED_ENTRY_SRC)):
            data = src.encode("utf-8")
            info = tarfile.TarInfo(name)       # mtime, uid and gid are 0 and the names empty by default
            info.size, info.mode = len(data), 0o644
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _write_runtime(tmp_path: Path) -> tuple[Path, Path, Path, str]:
    """Fake weights, the closed-code archive and the ``closed-pins.json`` that pins both, which the pool workers and their boxes verify;
    returns (pins, weights dir, archive, weights hash)."""
    weights_dir = tmp_path / "weights"
    weights_dir.mkdir(parents=True, exist_ok=True)
    weight = b"FAKE_ROLLING_E2E_WEIGHTS_V1"
    (weights_dir / "base").mkdir(exist_ok=True)
    (weights_dir / "base" / "model.safetensors").write_bytes(weight)
    weights_hash = directory_digest_sha256(weights_dir)
    tar = _closed_code_tar()
    archive = tmp_path / "closed-code.tar"
    archive.write_bytes(tar)
    archive.chmod(0o444)
    pins_path = tmp_path / "closed-pins.json"
    pins_path.write_text(
        json.dumps(
            {
                "schema": "threadline-closed-pins-v1",
                "model_family": "gemma4",
                "served_model_name": "google/gemma-4-26b-a4b-it",
                "unified_0lora": False,
                "weights_hash": weights_hash,
                "closed_code": {
                    "format": "ustar-py-v1",
                    "sha256": hashlib.sha256(tar).hexdigest(),
                    "size": len(tar),
                    "entrypoint": "closed_box.entry:run_boxed_job",
                },
                "weights": {
                    "format": "files-v1",
                    "weights_hash": weights_hash,
                    "files": [{"path": "base/model.safetensors", "sha256": hashlib.sha256(weight).hexdigest(), "size": len(weight)}],
                },
            }
        ),
        encoding="utf-8",
    )
    return pins_path, weights_dir, archive, weights_hash


def _rekor_bundle(rekor_log: Any, sha256_hex: str) -> dict[str, Any]:
    entry = {"apiVersion": "0.0.1", "kind": "hashedrekord", "spec": {"data": {"hash": {"algorithm": "sha256", "value": sha256_hex}}}}
    return release_sign.build_mac_rekor_inclusion_bundle(
        rekor_log=rekor_log, entry_bytes=json.dumps(entry, sort_keys=True).encode("utf-8"), log_index=0, tree_size=1
    )


def _build_policy_store(weights_hash: str) -> tuple[BrokerPolicyStore, str, dict[str, Any], dict[str, Any], dict[str, Any]]:
    """The shipped broker's policy store (2-of-3 signed release policy, offline Rekor bundle), the trust roots, and the signed
    broker release with its own Rekor bundle, which the workers check the broker against."""
    root_keys = release_sign.load_or_create_mac_root_keys(None)
    rekor_log = release_sign.load_or_create_staging_rekor_log(None)
    now = int(time.time())
    policy = release_sign.build_mac_release_policy(
        policy_version=1,
        issued_at=now - 60,
        expires_at=now + 86_400,
        min_swversion=261100,
        allowed_zone_prefixes=["us-"],
        project_id=PROJECT_ID,
        service_account=WORKER_SA,
        allowed_image_digests=[WORKER_IMAGE_DIGEST],
        allowed_weights_hashes=[weights_hash],
    )
    signed = release_sign.sign_mac_release_policy(policy, root_keys[:2])
    rekor = _rekor_bundle(rekor_log, signed["policy_sha256_hex"])
    roots_doc = release_sign.build_mac_root_trust_anchor(
        root_keys=root_keys, rekor_logs=[rekor_log], min_policy_version=1, signature_threshold=2
    )
    store = BrokerPolicyStore(
        roots_doc=roots_doc, initial_signed_policy=signed, initial_rekor_bundle=rekor, clock=time.time
    )
    release = release_sign.sign_broker_release(
        release_sign.build_broker_release(
            release_version=1,
            issued_at=now - 60,
            expires_at=now + 86_400,
            allowed_image_digests=[BROKER_IMAGE_DIGEST],
            min_swversion=261100,
            project_id=PROJECT_ID,
            service_account=BROKER_SA,
            min_worker_policy_version=1,
            multi_tenant_worker_digests=[WORKER_IMAGE_DIGEST],
        ),
        root_keys[:2],
    )
    release_rekor = _rekor_bundle(rekor_log, release["release_sha256_hex"])
    return store, str(signed["policy_sha256_hex"]), roots_doc, release, release_rekor


# --- FakeLauncher: the README launcher protocol over real PoolWorker subprocesses ---


@dataclass
class FakeInstance:
    """One fake GCE instance: its identity, its OS process and the files its worker leaves behind."""

    name: str
    zone: str
    instance_id: str
    metadata: dict[str, str]
    labels: dict[str, str]
    proc: subprocess.Popen[bytes]
    events_path: Path  # mock vLLM trace (JSON lines)
    stderr_path: Path  # worker stdout+stderr
    pool_root: Path
    upstream_uds: Path

    @property
    def worker_id(self) -> str:
        return self.metadata["tl-worker-id"]


class FakeLauncher:
    """``Launcher`` for the scheduler: ``create`` / ``status`` / ``delete`` over real pool-worker processes.

    GCE semantics modelled: ``create`` is idempotent by (name, zone); a worker process that exits leaves the instance
    ``TERMINATED`` until it is explicitly deleted; ``delete`` kills the process group and makes the name absent
    (``status`` -> None). ``launch_count`` counts the processes actually spawned.
    """

    def __init__(
        self,
        *,
        short_tmp: Path,
        work_tmp: Path,
        coord_dir: Path,
        shm_dir: Path,
        rm_path: Path,
        weights_dir: Path,
        closed_code_archive: Path,
        cs_rsa_pem_path: Path,
        broker_roots_path: Path,
        cs_jwks_path: Path,
        cs_kid: str,
        gce_rsa_pem: bytes,
        gce_kid: str,
        slots_per_worker: int = 4,
        rolling_pool: bool = False,
        worker_options: Mapping[str, Any] | None = None,
        audience: str | None = None,
        project_id: str = PROJECT_ID,
        worker_sa: str = WORKER_SA,
    ) -> None:
        self._short_tmp = short_tmp
        self._work_tmp = work_tmp
        self._coord_dir = coord_dir
        self._shm_dir = shm_dir
        self._rm_path = rm_path
        self._weights_dir = weights_dir
        self._closed_code_archive = closed_code_archive
        self._cs_rsa_pem_path = cs_rsa_pem_path
        self._broker_roots_path = broker_roots_path
        self._cs_jwks_path = cs_jwks_path
        self._cs_kid = cs_kid
        self._gce_rsa_pem = gce_rsa_pem
        self._gce_kid = gce_kid
        self._slots = slots_per_worker
        self._rolling = rolling_pool
        self._worker_options = dict(worker_options or {})
        self._audience = audience  # None: the scheduler URL the instance was told in its metadata
        self._project_id = project_id
        self._worker_sa = worker_sa

        self._lock = threading.Lock()
        self._instances: dict[tuple[str, str], FakeInstance] = {}
        self.history: list[FakeInstance] = []  # every instance ever spawned, oldest first (survives delete)
        self.launch_count = 0

        self._mock_vllm_script = work_tmp / "mock_vllm_server.py"
        self._mock_vllm_script.write_text(_MOCK_VLLM_SERVER_SRC, encoding="utf-8")
        self._pool_worker_script = work_tmp / "run_pool_worker.py"
        self._pool_worker_script.write_text(_POOL_WORKER_MAIN_SRC, encoding="utf-8")
        (work_tmp / "unjailed_box.py").write_text(_UNJAILED_BOX_SRC, encoding="utf-8")
        # Isolated public-only parent for ``tee.verify`` so child PYTHONPATH exposes nothing else beside it.
        self._pub_root = work_tmp / "pub_root"
        (self._pub_root / "tee").mkdir(parents=True, exist_ok=True)
        (self._pub_root / "tee" / "__init__.py").write_text("", encoding="utf-8")
        shutil.copytree(
            THREADLINE_ROOT / "tee" / "verify",
            self._pub_root / "tee" / "verify",
            ignore=shutil.ignore_patterns("__pycache__", "tests"),
            dirs_exist_ok=True,
        )

    # ---- the launcher protocol -------------------------------------------------

    def create(
        self,
        name: str,
        zone: str,
        metadata: Mapping[str, str],
        labels: Mapping[str, str] | None = None,
    ) -> None:
        """Spawn one pool worker for ``name``. No-op if the instance exists (RUNNING or TERMINATED)."""
        meta = {str(k): str(v) for k, v in metadata.items()}
        with self._lock:
            if (name, zone) in self._instances:
                return
            if not meta.get("tl-worker-id") or not meta.get("tl-scheduler-url"):
                raise ValueError("create needs tl-worker-id and tl-scheduler-url metadata")
            self.launch_count += 1
            idx = self.launch_count
            self._instances[(name, zone)] = inst = self._spawn_locked(idx, name, zone, meta, dict(labels or {}))
            self.history.append(inst)

    def status(self, name: str, zone: str) -> str | None:
        """``RUNNING`` while the worker process lives, ``TERMINATED`` after it exits, None if absent."""
        with self._lock:
            inst = self._instances.get((name, zone))
        if inst is None:
            return None
        return "RUNNING" if inst.proc.poll() is None else "TERMINATED"

    def delete(self, name: str, zone: str) -> bool:
        """Kill the worker's process group and make the instance absent. True once confirmed absent."""
        with self._lock:
            inst = self._instances.pop((name, zone), None)
        if inst is not None:
            self._kill(inst)
        return True

    # ---- test controls ---------------------------------------------------------

    def find(self, key: str) -> FakeInstance | None:
        """Resolve an instance name or worker id: live instances first, then the newest in ``history``."""
        with self._lock:
            live = [i for i in self._instances.values() if key in (i.name, i.worker_id)]
            hist = [i for i in self.history if key in (i.name, i.worker_id)]
        if live:
            return live[-1]
        return hist[-1] if hist else None

    def live_names(self) -> list[tuple[str, str]]:
        with self._lock:
            return sorted(self._instances)

    def read_vllm_events(self, key: str) -> list[dict[str, Any]]:
        inst = self.find(key)
        p = inst.events_path if inst else None
        if p is None or not p.is_file():
            return []
        return [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]

    def dump_logs(self, tail: int = 2000) -> str:
        chunks = []
        for inst in list(self.history):
            if inst.stderr_path.is_file():
                text = inst.stderr_path.read_text(encoding="utf-8", errors="replace")[-tail:]
                chunks.append(f"--- worker {inst.name} ({inst.worker_id}) ---\n{text}")
        return "\n".join(chunks)

    def cleanup_all(self) -> None:
        with self._lock:
            procs = [i.proc for i in self.history]
        for proc in procs:
            if proc.poll() is None:
                for s in (signal.SIGCONT, signal.SIGTERM):
                    try:
                        os.killpg(proc.pid, s)
                    except OSError:
                        pass
        for proc in procs:
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    pass

    # ---- internals -------------------------------------------------------------

    def _child_pythonpath(self) -> str:
        parts = [
            self._pub_root,  # exposes ``tee.verify`` only
            THREADLINE_ROOT / "tee",
            THREADLINE_ROOT / "tee" / "dial_render",
            THREADLINE_ROOT / "tee" / "shared",
            THREADLINE_ROOT / "tee_platform" / "src",
        ]
        return os.pathsep.join(str(p) for p in parts)

    def _spawn_locked(
        self, idx: int, name: str, zone: str, meta: dict[str, str], labels: dict[str, str]
    ) -> FakeInstance:
        instance_id = str(100_000_000_000 + idx)
        scheduler_url = meta["tl-scheduler-url"]
        w_short = self._short_tmp / f"p{idx}"  # AF_UNIX paths are short on macOS: keep sockets under a short tmp dir
        w_short.mkdir(parents=True, exist_ok=True)
        pool_root, vllm_uds, tee_uds = w_short / "r", w_short / "v.sock", w_short / "cs.sock"
        events_path = self._work_tmp / f"vllm_events_{idx}.jsonl"
        stderr_path = self._work_tmp / f"worker_stderr_{idx}.log"
        cfg_path = self._work_tmp / f"worker_cfg_{idx}.json"
        max_run = meta.get("tl-max-run-seconds")
        cfg = {
            "worker_id": meta["tl-worker-id"],
            "scheduler_url": scheduler_url,
            "pool_root_dir": str(pool_root),
            "supervisor_uds": str(vllm_uds),
            "teeserver_uds": str(tee_uds),
            "runtime_manifest_path": str(self._rm_path),
            "weights_dir": str(self._weights_dir),
            "closed_code_archive": str(self._closed_code_archive),
            "capacity_slots": self._slots,
            "rolling_pool": self._rolling,
            "max_run_seconds": int(max_run) if max_run else None,
            "worker_options": self._worker_options,
            "cs_rsa_pem_path": str(self._cs_rsa_pem_path),
            "broker_roots_path": str(self._broker_roots_path),
            "cs_jwks_path": str(self._cs_jwks_path),
            "cs_kid": self._cs_kid,
            "instance_id": instance_id,
            "image_digest": WORKER_IMAGE_DIGEST,
            "project_id": self._project_id,
            "zone": zone,
            "worker_sa": self._worker_sa,
            "mock_vllm_script": str(self._mock_vllm_script),
            "vllm_events_path": str(events_path),
        }
        cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
        token = _mint_gce_oidc_jwt(
            rsa_pem=self._gce_rsa_pem,
            kid=self._gce_kid,
            instance_id=instance_id,
            instance_name=name,
            zone=zone,
            project_id=self._project_id,
            audience=self._audience or scheduler_url.rstrip("/"),
            worker_sa=self._worker_sa,
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = self._child_pythonpath()
        env["TL_SCHEDULER_BEARER_TOKEN"] = token
        env["TEE_SCHEDULER_BEARER_TOKEN"] = token
        env["TL_E2E_COORD_DIR"] = str(self._coord_dir)
        env["TL_E2E_SHM_DIR"] = str(self._shm_dir)
        env["TL_E2E_UPSTREAM_UDS"] = str(vllm_uds)
        env["TL_E2E_REQUIRE_CLEAN_CHILD_ENV"] = "1"
        env["TEE_IMAGE_DIGEST"] = WORKER_IMAGE_DIGEST  # the pins do not name the image they are baked into
        with stderr_path.open("wb") as stderr_fh:
            proc = subprocess.Popen(
                [sys.executable, str(self._pool_worker_script), "--config", str(cfg_path)],
                env=env,
                stdout=stderr_fh,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        return FakeInstance(
            name=name,
            zone=zone,
            instance_id=instance_id,
            metadata=meta,
            labels=labels,
            proc=proc,
            events_path=events_path,
            stderr_path=stderr_path,
            pool_root=pool_root,
            upstream_uds=vllm_uds,
        )

    @staticmethod
    def _kill(inst: FakeInstance) -> None:
        for s in (signal.SIGCONT, signal.SIGTERM):
            try:
                os.killpg(inst.proc.pid, s)
            except OSError:
                pass
        try:
            inst.proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(inst.proc.pid, signal.SIGKILL)
            except OSError:
                pass
            inst.proc.wait(timeout=5.0)


# --- Stack: broker + launcher + the scheduler under test ---


class Stack:
    """The live stack around a scheduler: shipped key broker, ``FakeLauncher`` and the scheduler built by a factory.

    ``scheduler_factory(stack) -> ASGI app`` is called on ``start()`` (and again on ``restart_scheduler()``). The factory
    reads what it needs from the stack:

      ``broker_url``, ``relay_token``                 key broker address and its static relay bearer token
      ``gce_jwks_fetcher`` / ``gce_jwks``             JWKS that verifies worker (and cron) Google-style OIDC JWTs
      ``worker_service_account`` / ``_id``            the worker SA email and OIDC ``sub``
      ``cron_service_account`` / ``_id``              the cron invoker SA (``mint_cron_jwt()``, ``tick()``)
      ``project_id``, ``zone`` (and ``zones``)        GCP project and the primary zone
      ``launcher``                                    the ``FakeLauncher``
      ``client_tokens``                               live ``{bearer token: account_id}``; ``client()`` adds entries
      ``scheduler_url``, ``scheduler_audience``       the URL the scheduler is served on (known before the factory
                                                      runs, stable across restarts) and the ``aud`` workers mint for
      ``rolling``, ``slots_per_worker``, ``grant_mode``, ``generation_max_tenants``, ``operator_token``
    """

    def __init__(
        self,
        tmp_path: Path,
        scheduler_factory: Callable[[Stack], Any],
        *,
        rolling: bool = False,
        slots_per_worker: int = 4,
        generation_max_tenants: int | None = None,
        scheduler_audience: str | None = None,
        worker_options: Mapping[str, Any] | None = None,
        broker_options: Mapping[str, Any] | None = None,
    ) -> None:
        if rolling and slots_per_worker != KB.ROLLING_SLOTS:
            raise ValueError("rolling mode needs exactly four slots per worker")
        self.tmp_path = Path(tmp_path)
        self._factory = scheduler_factory
        self.rolling = rolling
        self.slots_per_worker = slots_per_worker
        self.generation_max_tenants = generation_max_tenants
        self._audience = scheduler_audience
        self._worker_options = dict(worker_options or {})
        self._broker_options = dict(broker_options or {})

        self._short_td = tempfile.TemporaryDirectory(prefix="tlp-")
        self.short_tmp = Path(self._short_td.name)
        self.coord_dir = self.tmp_path / "coord"
        self.coord_dir.mkdir(parents=True, exist_ok=True)
        self.shm_dir = self.tmp_path / "shm"
        self.shm_dir.mkdir(parents=True, exist_ok=True)

        self.project_id = PROJECT_ID
        self.zone = ZONE
        self.zones = ZONES
        self.worker_service_account = WORKER_SA
        self.worker_service_account_id = WORKER_SA_ID
        self.cron_service_account = CRON_SA
        self.cron_service_account_id = CRON_SA_ID
        self.operator_token = OPERATOR_TOKEN
        self.relay_token = RELAY_TOKEN
        self.image_digest = WORKER_IMAGE_DIGEST

        self.rm_path, self.weights_dir, self.closed_code_archive, self.weights_hash = _write_runtime(self.tmp_path)
        self.policy_store, self.policy_sha256, roots_doc, self.broker_release, self.broker_release_rekor = _build_policy_store(self.weights_hash)
        self.cs_pem, self.cs_jwks, self.cs_kid = _make_rsa_signer("cs-e2e-kid")
        self.broker_roots_path = self.tmp_path / "broker-roots-v1.json"
        self.broker_roots_path.write_text(json.dumps(roots_doc), encoding="utf-8")
        self.cs_jwks_path = self.tmp_path / "cs_jwks.json"
        self.cs_jwks_path.write_text(json.dumps(self.cs_jwks), encoding="utf-8")
        self.cs_pem_path = self.tmp_path / "cs_rsa.pem"
        self.cs_pem_path.write_bytes(self.cs_pem)
        self.gce_pem, self.gce_jwks, self.gce_kid = _make_rsa_signer("gce-e2e-kid")
        self.gce_jwks_fetcher: Callable[[], dict[str, Any]] = lambda: self.gce_jwks
        self.cs_jwks_fetcher: Callable[[], dict[str, Any]] = lambda: self.cs_jwks

        self.client_tokens: dict[str, str] = {}
        self.canaries: dict[str, str] = {}  # job canary -> owning client name (cross-user leakage checks)
        self._clients: list[Client] = []
        self._sched_port = _free_port()
        self._broker_instance_seq = 900_000_000_000_000_000
        self._started = False
        self._closed = False
        self.scheduler_app: Any = None
        self._sched_server: _BackgroundUvicorn | None = None
        self.launcher: FakeLauncher
        self.broker_app: Any
        self.broker_http: httpx.Client

    # ---- lifecycle -------------------------------------------------------------

    def __enter__(self) -> Stack:
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def start(self) -> Stack:
        if self._started:
            return self
        self._started = True
        try:
            self._start()
        except BaseException:
            self.close()  # ``with`` never calls __exit__ when __enter__ raises
            raise
        return self

    def _start(self) -> None:
        self.broker_app = _SwitchableASGIApp(self._build_broker_app())
        self._broker_server = _BackgroundUvicorn(self.broker_app)
        self._broker_server.start()
        self.broker_http = httpx.Client(
            base_url=self._broker_server.url,
            headers={"Authorization": f"Bearer {RELAY_TOKEN}"},
            timeout=15.0,
            trust_env=False,
        )
        self.launcher = FakeLauncher(
            short_tmp=self.short_tmp,
            work_tmp=self.tmp_path,
            coord_dir=self.coord_dir,
            shm_dir=self.shm_dir,
            rm_path=self.rm_path,
            weights_dir=self.weights_dir,
            closed_code_archive=self.closed_code_archive,
            cs_rsa_pem_path=self.cs_pem_path,
            broker_roots_path=self.broker_roots_path,
            cs_jwks_path=self.cs_jwks_path,
            cs_kid=self.cs_kid,
            gce_rsa_pem=self.gce_pem,
            gce_kid=self.gce_kid,
            slots_per_worker=self.slots_per_worker,
            rolling_pool=self.rolling,
            worker_options=self._worker_options,
            audience=self._audience,
        )
        self._serve_scheduler()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        launcher = getattr(self, "launcher", None)
        if launcher is not None:
            launcher.cleanup_all()
        for c in self._clients:
            c.close()
        if hasattr(self, "broker_http"):
            self.broker_http.close()
        if self._sched_server is not None:
            self._sched_server.stop()
        if hasattr(self, "_broker_server"):
            self._broker_server.stop()
        shutil.rmtree(self.short_tmp, ignore_errors=True)
        self._short_td.cleanup()

    # ---- addresses and modes ---------------------------------------------------

    @property
    def broker_url(self) -> str:
        return self._broker_server.url

    @property
    def scheduler_url(self) -> str:
        return f"http://127.0.0.1:{self._sched_port}"

    @property
    def scheduler_audience(self) -> str:
        return self._audience or self.scheduler_url

    def google_verifier(self) -> Any:
        """The real verifier. The scheduler accepts its own https URL only and the harness serves http, so this swaps in the
        audience the harness mints its tokens for."""
        from scheduler.auth import GoogleOidcVerifier, audiences_for

        real, audiences = GoogleOidcVerifier(jwks_fetcher=self.gce_jwks_fetcher), audiences_for(self.scheduler_audience)

        class _HarnessAudience:
            def verify(self, token: str, **kw: Any) -> Any:
                return real.verify(token, **{**kw, "audiences": audiences})

        return _HarnessAudience()

    @property
    def grant_mode(self) -> str:
        return KB.ROLLING_GRANT_MODE if self.rolling else "shared_tee_v1"

    @property
    def broker_cobatch_mode(self) -> str:
        return KB.ROLLING_BROKER_MODE if self.rolling else KB.COBATCH_MODE

    @property
    def default_consent(self) -> dict[str, Any]:
        return dict(ROLLING_CONSENT if self.rolling else STANDARD_CONSENT)

    # ---- broker ----------------------------------------------------------------

    def _build_broker_app(self) -> Any:
        self._broker_instance_seq += 1
        broker_iid = str(self._broker_instance_seq)
        return create_broker_app(
            policy_store=self.policy_store,
            jwks_fetcher=lambda: self.cs_jwks,
            attestation_mint_fn=lambda nonces: mint_cs_jwt(
                rsa_pem=self.cs_pem,
                kid=self.cs_kid,
                audience=KB.BROKER_AUDIENCE_V2,
                nonces=nonces,
                image_digest=BROKER_IMAGE_DIGEST,
                sa=BROKER_SA,
                instance_id=broker_iid,
                with_gpu=False,
            ),
            relay_bearer_token=RELAY_TOKEN,
            rolling_pool=self.rolling,
            multi_tenant_worker_digests=[WORKER_IMAGE_DIGEST],
            pool_worker_digests=[WORKER_IMAGE_DIGEST],
            generation_max_tenants_override=self.generation_max_tenants,
            wall_clock=time.time,
            **self._broker_options,
        )

    def broker_identity(self) -> dict[str, Any]:
        r = self.broker_http.get("/v1/broker/identity")
        assert r.status_code == 200, r.text
        return dict(r.json())

    def restart_broker(self) -> str:
        """Atomically replace the broker with a fresh boot (new keys, boot id, epoch, empty RAM); returns the new epoch."""
        self.broker_app.app = self._build_broker_app()
        return str(self.broker_identity()["broker_epoch"])

    def verify_broker_attestation(self, att_doc: Mapping[str, Any], client_nonce: bytes) -> dict[str, Any]:
        """What the Mac checks on ``GET /broker/attestation``: CS JWT signature/audience, eat_nonce binding, policy."""
        ident = KB.validate_broker_identity_doc(dict(att_doc["identity_doc"]))
        assert ident["cobatch_mode"] == self.broker_cobatch_mode, ident["cobatch_mode"]
        assert ident["active_policy_sha256"] == self.policy_sha256
        key = jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(self.cs_jwks["keys"][0]))
        claims = jwt.decode(
            att_doc["oidc_jwt"],
            key=key,
            algorithms=["RS256"],
            audience=KB.BROKER_AUDIENCE_V2,
            issuer=CONFIDENTIAL_SPACE_ISSUER,
        )
        assert claims["eat_nonce"] == KB.compute_broker_eat_nonces_v2(client_nonce_32b=client_nonce, identity_doc=ident)
        return ident

    # ---- scheduler -------------------------------------------------------------

    def _serve_scheduler(self) -> None:
        self.scheduler_app = self._factory(self)
        self._sched_server = _BackgroundUvicorn(self.scheduler_app, port=self._sched_port)
        self._sched_server.start()

    def restart_scheduler(self) -> None:
        """Stop the scheduler server, call the factory again and serve the new app on the same port."""
        assert self._sched_server is not None
        self._sched_server.stop()
        self._sched_server = None
        self._serve_scheduler()

    def mint_cron_jwt(self) -> str:
        """The Cloud Scheduler invoker's OIDC JWT (no ``compute_engine`` claim)."""
        return _mint_google_oidc_jwt(
            rsa_pem=self.gce_pem,
            kid=self.gce_kid,
            audience=self.scheduler_audience,
            email=self.cron_service_account,
            sub=self.cron_service_account_id,
            compute_engine=None,
        )

    def tick(self) -> httpx.Response:
        """``POST /v1/teegen/tick`` as the cron invoker."""
        return httpx.post(
            f"{self.scheduler_url}/v1/teegen/tick",
            headers={"Authorization": f"Bearer {self.mint_cron_jwt()}"},
            timeout=60.0,
            trust_env=False,
        )

    def client(self, name: str | None = None, *, account_id: str | None = None) -> Client:
        """A new user (own keypair, tenant id and bearer token ``tok-<tenant_id>``) registered in ``client_tokens``."""
        c = Client(self, name or f"user{len(self._clients) + 1}", account_id=account_id)
        self._clients.append(c)
        return c

    # ---- coordination hooks (hold a job mid-extraction, release it) -------------

    def wait_for_coord_started(self, tag: str, *, timeout: float = 30.0) -> dict[str, Any]:
        """Block until the extractor of the job submitted with ``hold=tag`` is running; returns its ``started`` record."""
        p = self.coord_dir / f"started_{tag}.json"
        wait_until(p.is_file, timeout=timeout, message=f"coord start signal {tag!r}", diag=self.dump_worker_logs)
        return json.loads(p.read_text(encoding="utf-8"))

    def release_coord(self, tag: str) -> None:
        (self.coord_dir / f"release_{tag}.flag").write_text("go\n", encoding="utf-8")

    # ---- diagnostics -----------------------------------------------------------

    def read_vllm_events(self, key: str) -> list[dict[str, Any]]:
        """Mock-vLLM trace for an instance name or worker id (starter_ready, vllm_chat, vllm_metrics_scrape, ...)."""
        return self.launcher.read_vllm_events(key)

    def dump_worker_logs(self) -> str:
        return self.launcher.dump_logs()


# --- Client: one user, talking to the scheduler like the Mac ---


class HttpRejected(AssertionError):
    """A scheduler step answered with an unexpected status. ``detail`` is the JSON ``detail`` field, if any."""

    def __init__(self, step: str, response: httpx.Response) -> None:
        self.step = step
        self.response = response
        self.status_code = response.status_code
        try:
            body = response.json()
            self.detail = body.get("detail") if isinstance(body, dict) else None
        except ValueError:
            self.detail = None
        super().__init__(f"{step} -> HTTP {response.status_code}: {response.text[:300]}")


@dataclass
class JobRecord:
    """What a client knows about one submitted job (enough to verify and decrypt its result)."""

    job_id: str
    grant_id: str
    canary: str
    cobatch: dict[str, Any]
    seq: int
    ctrl: dict[str, Any]
    export_priv: Any
    broker_sign_pub: bytes
    broker_boot_id: str
    policy_sha256: str
    park_response: dict[str, Any] = field(default_factory=dict)


class Client:
    """One user: tenant keypair, tenant id, bearer token ``tok-<tenant_id>``, and an HTTP session to the scheduler."""

    def __init__(self, stack: Stack, name: str, *, account_id: str | None = None) -> None:
        self.stack = stack
        self.name = name
        self.tenant_priv, self.tenant_pub = generate_ed25519_keypair()
        self.tenant_id = hashlib.sha256(self.tenant_pub).hexdigest()
        self.account_id = account_id or self.tenant_id
        self.token = f"tok-{self.tenant_id}"
        stack.client_tokens[self.token] = self.account_id
        self.http = httpx.Client(
            base_url=stack.scheduler_url,
            headers={"Authorization": f"Bearer {self.token}"},
            timeout=30.0,
            trust_env=False,
            transport=httpx.HTTPTransport(retries=2),  # a scheduler restart briefly refuses connections
        )
        self.jobs: dict[str, JobRecord] = {}

    def close(self) -> None:
        self.http.close()

    # ---- submit: create, upload, attest, seal, park -----------------------------

    def submit(
        self,
        *,
        canary: str | None = None,
        cobatch: Mapping[str, Any] | str | None = None,
        ctrl: Mapping[str, Any] | None = None,
        hold: str | None = None,
        keep_calling_vllm: bool = False,
        seq: int = 1,
        create_extra: Mapping[str, Any] | None = None,
    ) -> str:
        """Run the Mac's submit flow and return the job id. Raises ``HttpRejected`` if a step is refused.

        ``canary`` is the job's unique marker (it is the owner name the fake extractor writes into ``graph.db``;
        default ``CANARY-<name>-<hex>``). ``cobatch`` is the signed consent: None for the stack's default
        (``shared_tee_v1`` or ``shared_tee_rolling_4x16_v1``, four slots), ``"none"`` for solo, a mode string, or a full
        ``{"mode", "max_tenants"}`` dict. ``ctrl`` is the fake extractor's control record; ``hold=tag`` is shorthand for
        ``signal_started=tag, wait_for_release=tag`` (see ``Stack.wait_for_coord_started`` / ``release_coord``).
        ``create_extra`` is merged into the ``POST /jobs`` body.
        """
        canary = canary or f"CANARY-{self.name}-{secrets.token_hex(6)}"
        cob = self._consent(cobatch)
        control: dict[str, Any] = dict(ctrl or {})
        if hold:
            control.update({"tag": hold, "signal_started": hold, "wait_for_release": hold})
            control["keep_calling_vllm"] = keep_calling_vllm
        self.stack.canaries[canary] = self.name

        bundle_key = os.urandom(32)
        lines = [json.dumps({"stream": "meta", "record": {"owner_name": canary, "time_zone": "UTC"}})]
        if control:
            lines.append(json.dumps({"stream": "e2e_ctrl", "record": control}))
        nonce = os.urandom(12)
        ct = nonce + ChaCha20Poly1305(bundle_key).encrypt(nonce, gzip.compress(("\n".join(lines) + "\n").encode()), b"")
        ct_sha = hashlib.sha256(ct).hexdigest()
        manifest_sha = hashlib.sha256(canonical_json({"b0": ct_sha})).hexdigest()

        body: dict[str, Any] = {
            "bundle_ids": ["b0"],
            "client_nonce_b64": _b64(os.urandom(32)),
            "cobatch_mode": cob["mode"],
            "declared_total_bytes": len(ct),
            "input_manifest_sha256": manifest_sha,
            "mode": "brokered",
            "prev_manifest_hash": None,
            "seq": seq,
            "tenant_id": self.tenant_id,
        }
        body.update(create_extra or {})
        cr = self.http.post("/v1/teegen/jobs", json=body)
        if cr.status_code not in (200, 201):
            raise HttpRejected("create_job", cr)
        job_id = str(cr.json()["job_id"])

        up = self.http.put(f"/v1/teegen/jobs/{job_id}/bundles/b0", headers={"X-Bundle-SHA256": ct_sha}, content=ct)
        if up.status_code != 200:
            raise HttpRejected("upload_bundle", up)

        client_nonce = os.urandom(32)
        att = self.http.get(
            "/v1/teegen/broker/attestation",
            params={"client_nonce_b64": _b64(client_nonce), "allocate_challenge": "true"},
        )
        if att.status_code != 200:
            raise HttpRejected("broker_attestation", att)
        att_doc = att.json()
        ident = self.stack.verify_broker_attestation(att_doc, client_nonce)
        ident_sha = KB.broker_identity_sha256_hex(ident)

        export_priv, export_pub = generate_x25519_keypair()
        grant_id = f"grant-{_safe_id(self.name)}-{secrets.token_hex(4)}"
        grant = KB.sign_park_grant(
            KB.ParkGrantPayload(
                grant_id=grant_id,
                tenant_id=self.tenant_id,
                job_id=job_id,
                seq=seq,
                prev_manifest_hash=None,
                input_manifest_sha256=manifest_sha,
                bundle_keys={"b0": bundle_key},
                prior_state_key=None,
                client_export_pubkey=export_pub,
                broker_boot_id=ident["boot_id"],
                approved_worker_policy_sha256=ident["active_policy_sha256"],
                allowed_worker_image_digests=(WORKER_IMAGE_DIGEST,),
                allowed_worker_weights_hashes=(self.stack.weights_hash,),
                ttl_seconds=3600,
                max_attempts=1,
                tenant_pub=self.tenant_pub,
                broker_identity_sha256=ident_sha,
                cobatch_mode=cob["mode"],
                cobatch_max_tenants=cob["max_tenants"],
                challenge_id=att_doc["challenge_id"],
            ),
            self.tenant_priv,
        )
        aad = KB.park_grant_aad(
            grant_id=grant_id,
            broker_boot_id=ident["boot_id"],
            broker_identity_sha256=ident_sha,
            challenge_id=att_doc["challenge_id"],
            tenant_id=self.tenant_id,
            job_id=job_id,
            approved_worker_policy_sha256=ident["active_policy_sha256"],
            cobatch=cob,
        )
        sealed = KB.seal_park_grant(broker_hpke_pub_32b=base64.b64decode(ident["hpke_pub_b64"]), aad=aad, payload=grant)
        pr = self.http.post(
            f"/v1/teegen/jobs/{job_id}/broker-park",
            json={
                "aad_json": aad.decode("utf-8"),
                "challenge_id": att_doc["challenge_id"],
                "grant_id": grant_id,
                "sealed_grant_b64": _b64(sealed),
            },
        )
        if pr.status_code != 200:
            raise HttpRejected("broker_park", pr)
        self.jobs[job_id] = JobRecord(
            job_id=job_id,
            grant_id=grant_id,
            canary=canary,
            cobatch=cob,
            seq=seq,
            ctrl=control,
            export_priv=export_priv,
            broker_sign_pub=base64.b64decode(ident["sign_pub_b64"]),
            broker_boot_id=ident["boot_id"],
            policy_sha256=ident["active_policy_sha256"],
            park_response=pr.json() if pr.content else {},
        )
        return job_id

    def _consent(self, cobatch: Mapping[str, Any] | str | None) -> dict[str, Any]:
        if cobatch is None:
            return self.stack.default_consent
        if isinstance(cobatch, str):
            return dict(SOLO_CONSENT) if cobatch == "none" else {"mode": cobatch, "max_tenants": 4}
        return {"mode": cobatch["mode"], "max_tenants": cobatch["max_tenants"]}

    # ---- status and result --------------------------------------------------------

    def status(self, job_id: str) -> dict[str, Any]:
        r = self.http.get(f"/v1/teegen/jobs/{job_id}/status")
        if r.status_code != 200:
            raise HttpRejected("status", r)
        return dict(r.json())

    def wait_terminal(self, job_id: str, timeout: float = 45.0) -> dict[str, Any]:
        """Poll ``/status`` until the job is completed, failed, timed_out, expired or cancelled; returns that status."""
        last: dict[str, Any] = {}

        def poll() -> bool:
            nonlocal last
            try:
                last = self.status(job_id)
            except httpx.TransportError:
                return False  # scheduler restarting
            return last.get("status") in TERMINAL_JOB_STATES

        wait_until(
            poll,
            timeout=timeout,
            message=f"job {job_id} to reach a terminal status (last={last})",
            diag=lambda: f"last={last}\n{self.stack.dump_worker_logs()}",
        )
        return last

    def _get_with_retry(self, path: str, step: str) -> httpx.Response:
        """The Mac retries 404/409/429/5xx a few times right after ``/status`` flips to completed."""
        r = self.http.get(path)
        for _ in range(4):
            if r.status_code == 200 or not (r.status_code in (404, 409, 429) or r.status_code >= 500):
                break
            time.sleep(0.25)
            r = self.http.get(path)
        if r.status_code != 200:
            raise HttpRejected(step, r)
        return r

    def _load_sealed_members(self, job_id: str, res_doc: Mapping[str, Any]) -> dict[str, str]:
        """Inline ``sealed_members`` plus ``result_parts`` downloaded from ``/result-parts/{member}/{i}`` (size and sha checked)."""
        members: dict[str, str] = dict(res_doc.get("sealed_members") or {})
        for member, meta in sorted((res_doc.get("result_parts") or {}).items()):
            assert member not in members, f"member {member} both inline and in parts"
            raw = b"".join(
                self._get_with_retry(f"/v1/teegen/jobs/{job_id}/result-parts/{member}/{i}", "result_part").content
                for i in range(int(meta["part_count"]))
            )
            assert len(raw) == int(meta.get("bytes", meta.get("total_bytes", -1))), f"result part size mismatch for {member}"
            assert hashlib.sha256(raw).hexdigest() == meta["sha256"], f"result part sha256 mismatch for {member}"
            members[member] = _b64(raw)
        assert members, "result has no sealed members"
        return members

    def fetch_and_verify(
        self,
        job_id: str,
        *,
        expected_profile: str | None = None,
        expect_pool_addendum: bool | None = None,
    ) -> dict[str, Any]:
        """Fetch the result and verify it end to end, as the Mac does, then decrypt it.

        Checks: the 29-field Receipt v2 (frozen key set, broker signature, Merkle proof, identity bindings), the worker
        JWT hash and recomputed worker eat_nonces, the broker-signed pool addendum (shared jobs; absent for solo), the
        manifest signature and artifact decryption, and canaries: this job's canary is in ``graph.db`` and no other
        job's canary appears in any decrypted member. Defaults follow the job's consent (shared: shared_tee profile and
        an addendum; solo: single-tenant profile and none).

        Returns ``{"job_id", "canary", "receipt", "addendum", "members", "graph_state", "telemetry", "result_doc"}``
        with ``members`` the decrypted bytes by name and ``graph_state`` / ``telemetry`` parsed JSON.
        """
        rec = self.jobs[job_id]
        shared = rec.cobatch["mode"] != "none"
        profile = expected_profile or (KB.ISOLATION_PROFILE_SHARED_TEE if shared else KB.ISOLATION_PROFILE_SINGLE_TENANT)
        want_addendum = shared if expect_pool_addendum is None else expect_pool_addendum
        res_doc = dict(self._get_with_retry(f"/v1/teegen/jobs/{job_id}/result", "result").json())
        sealed_b64 = self._load_sealed_members(job_id, res_doc)

        wrap = res_doc["release_receipt"]
        receipt = wrap["receipt"]
        # The 29-field Receipt v2 is byte-frozen.
        assert frozenset(receipt.keys()) == EXPECTED_RECEIPT_V2_KEYS
        assert receipt["schema"] == KB.RELEASE_RECEIPT_SCHEMA_V2
        assert receipt["isolation_profile"] == profile
        assert receipt["job_id"] == job_id
        assert receipt["tenant_id"] == self.tenant_id
        assert receipt["grant_id"] == rec.grant_id
        assert receipt["broker_boot_id"] == rec.broker_boot_id
        assert receipt["policy_sha256_hex"] == rec.policy_sha256
        assert receipt["worker_image_digest"] == WORKER_IMAGE_DIGEST
        assert receipt["worker_weights_hash"] == self.stack.weights_hash
        assert base64.b64decode(receipt["broker_ed25519_pub_b64"]) == rec.broker_sign_pub
        KB.verify_release_receipt_v2(receipt, wrap["signature_b64"], rec.broker_sign_pub)

        worker_jwt = res_doc["worker_attestation"]["oidc_jwt"]
        assert hashlib.sha256(worker_jwt.encode("utf-8")).hexdigest() == receipt["worker_jwt_sha256"]
        recomputed = KB.compute_batch_worker_eat_nonces(
            broker_nonce_32b=base64.b64decode(receipt["broker_nonce_b64"]),
            broker_boot_id=receipt["broker_boot_id"],
            worker_x25519_pub_32b=base64.b64decode(receipt["worker_x25519_pub_b64"]),
            worker_ed25519_pub_32b=base64.b64decode(receipt["worker_ed25519_pub_b64"]),
            batch_id=receipt["batch_id"],
            attempt_id=receipt["attempt_id"],
            batch_commitment_hex=receipt["batch_commitment"],
            runtime_manifest_hash_hex=receipt["runtime_manifest_hash"],
        )
        assert recomputed == receipt["worker_eat_nonces"]

        addendum: dict[str, Any] | None = None
        if want_addendum:
            add_wrap = res_doc.get("pool_addendum")
            assert isinstance(add_wrap, dict), f"missing pool_addendum for {self.name}"
            addendum = KB.verify_pool_addendum_v1(
                add_wrap["addendum"], add_wrap["sig_b64"], rec.broker_sign_pub, expected_receipt=receipt
            )
            assert addendum["schema"] == KB.POOL_ADDENDUM_SCHEMA_V1
            assert addendum["vm_mode"] == "shared_pool"
        else:
            assert res_doc.get("pool_addendum") is None

        dec = decrypt_sealed_outputs(
            result_doc={**res_doc, "sealed_members": sealed_b64},
            client_export_priv=rec.export_priv,
            worker_ed25519_pub_32b=base64.b64decode(receipt["worker_ed25519_pub_b64"]),
            job_id=job_id,
            tenant_id=self.tenant_id,
            seq=rec.seq,
            prev_manifest_hash=None,
            image_digest=WORKER_IMAGE_DIGEST,
            weights_hash=self.stack.weights_hash,
            schema=THREADLINE_ARTIFACT_SCHEMA,
            domain_spec=THREADLINE_COMPAT_DOMAIN,
        )
        assert rec.canary.encode("utf-8") in dec.members["graph.db"], "own canary missing from graph.db"
        for other, owner in self.stack.canaries.items():
            if other == rec.canary:
                continue
            for member, data in dec.members.items():
                assert other.encode("utf-8") not in data, f"canary of {owner} ({other}) leaked into {self.name}'s {member}"
        tel = dec.members.get("telemetry.json")
        return {
            "job_id": job_id,
            "canary": rec.canary,
            "receipt": receipt,
            "addendum": addendum,
            "members": dict(dec.members),
            "graph_state": json.loads(dec.members["graph-state.json"].decode("utf-8")),
            "telemetry": json.loads(tel.decode("utf-8")) if tel else None,
            "result_doc": res_doc,
        }


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _safe_id(text: str) -> str:
    return "".join(ch if ch.isalnum() or ch in "-_" else "-" for ch in text)
