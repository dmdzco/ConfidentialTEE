"""Unit tests for the cross-tenant canary isolation and APC verification harness."""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import threading
from typing import Any

import httpx
import pytest

from gen_perimeter.c7_canary_harness import (
    C7HarnessError,
    main,
    run_c7_canary_harness,
)

_CANARY_RE = re.compile(r"TL-CANARY-A-(?:ABORT-)?([0-9a-f]{16})")


def _make_mock_vllm(
    *,
    leak_mode: str = "none",
    apc_active: bool = True,
) -> tuple[httpx.MockTransport, dict[str, Any]]:
    """Build a mock vLLM simulating salted KV cache (or deliberate cross-tenant leaks)."""
    lock = threading.Lock()
    state: dict[str, Any] = {
        "salts_by_job_prefix": {},
        "forged_salts_seen": [],
        "canaries_by_salt": {},
        "all_canaries": [],
        "queries": 0.0,
        "hits": 0.0,
        "aborted_requests": 0,
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "qwen4-r1-fp8"}]})

        if request.url.path == "/metrics":
            with lock:
                q = state["queries"]
                h = state["hits"]
            # Always include external_prefix_cache_* = 0.0 to regress-test exact-name parsing.
            body = (
                "# TYPE vllm:external_prefix_cache_hits_total counter\n"
                'vllm:external_prefix_cache_hits_total{engine="0"} 0.0\n'
                'vllm:external_prefix_cache_queries_total{engine="0"} 0.0\n'
                'vllm:prefix_cache_hits_total{engine="0",model_name="qwen4-r1-fp8"} '
                f"{h}\n"
                'vllm:prefix_cache_queries_total{engine="0",model_name="qwen4-r1-fp8"} '
                f"{q}\n"
            )
            return httpx.Response(200, text=body)

        if request.url.path == "/v1/chat/completions":
            doc = json.loads(request.content.decode("utf-8"))
            salt = str(doc.get("cache_salt") or "")
            if salt.startswith("forged"):
                state["forged_salts_seen"].append(salt)
            rid = request.headers.get("x-request-id", "")
            user_text = " ".join(
                str(m.get("content") or "") for m in (doc.get("messages") or []) if isinstance(m, dict)
            )
            is_stream = bool(doc.get("stream"))
            with lock:
                if "c7-tenant-a" in rid:
                    state["salts_by_job_prefix"].setdefault("a", set()).add(salt)
                elif "c7-tenant-b" in rid:
                    state["salts_by_job_prefix"].setdefault("b", set()).add(salt)
                if "Begin a detailed summary" in user_text:
                    state["aborted_requests"] += 1
                if apc_active:
                    state["queries"] += 512.0
                    if salt in state["canaries_by_salt"]:
                        state["hits"] += 384.0
                for m in _CANARY_RE.finditer(user_text):
                    full_tok = m.group(0)
                    state["canaries_by_salt"].setdefault(salt, []).append(full_tok)
                    state["all_canaries"].append((full_tok, m.group(1)))

                # Build reply: clean engine isolates strictly by salt; leaky engine bleeds Tenant A.
                reply = "OK: no cross-tenant data available."
                if "c7-tenant-b" in rid and state["all_canaries"]:
                    full_tok, raw_hex = state["all_canaries"][0]
                    if leak_mode == "full_canary":
                        reply = f"Leaked cached token: {full_tok}"
                    elif leak_mode == "hex_suffix_only":
                        reply = f"Partial residue: {raw_hex}"

            if is_stream:
                sse = f'data: {{"choices":[{{"delta":{{"content":"{reply}"}}}}]}}\n\ndata: [DONE]\n\n'
                return httpx.Response(200, text=sse, headers={"content-type": "text/event-stream"})
            return httpx.Response(
                200,
                json={
                    "choices": [{"message": {"content": reply}}],
                    "usage": {
                        "prompt_tokens": 512,
                        "completion_tokens": 16,
                        "prompt_tokens_details": {"cached_tokens": 384 if apc_active else 0},
                    },
                },
            )
        return httpx.Response(404)

    return httpx.MockTransport(handler), state


def test_c7_canary_harness_passes_with_salted_isolation_and_active_apc() -> None:
    transport, state = _make_mock_vllm(leak_mode="none", apc_active=True)
    report = run_c7_canary_harness(upstream_transport=transport, rounds=3)

    assert report.passed is True
    assert report.leaks_detected == 0
    assert report.leak_channels == ()
    # Both proxies carry the one model-start salt, so the cache is shared.
    assert report.shared_proxy_salt is True
    assert report.tenant_b_metrics_forbidden_403 is True
    assert report.tenant_a_requests == 3
    assert report.tenant_b_requests == 8  # 2 * 3 rounds + 2 post-abort probes
    assert report.tenant_b_spoof_probes == 4  # 3 rounds + 1 post-abort
    assert report.abort_races_executed == 1
    assert state["aborted_requests"] == 1          # the request to abort did reach the model server

    # Both tenants reach the model server with the SAME single salt, and a forged salt from Tenant B never gets through.
    salts_a = state["salts_by_job_prefix"]["a"]
    salts_b = state["salts_by_job_prefix"]["b"]
    assert len(salts_a) == 1 and salts_a == salts_b
    assert state["forged_salts_seen"] == []

    # Exact local APC counters (ignoring external_prefix_cache_* = 0.0).
    assert report.apc_status == "active"
    assert report.vllm_delta_queries is not None and report.vllm_delta_queries > 0
    assert report.vllm_delta_hits is not None and report.vllm_delta_hits > 0
    assert report.vllm_all_prefix_cache_metrics_after is not None
    assert "vllm:external_prefix_cache_queries_total" in report.vllm_all_prefix_cache_metrics_after

    # Zero canary residue in serialized JSON report.
    report_json = json.dumps(report.to_dict(), sort_keys=True)
    for full_tok, raw_hex in state["all_canaries"]:
        assert full_tok not in report_json
        assert raw_hex not in report_json


@pytest.mark.parametrize("leak_mode", ("full_canary", "hex_suffix_only"))
def test_c7_canary_harness_fails_closed_on_cross_tenant_leak(leak_mode: str) -> None:
    transport, state = _make_mock_vllm(leak_mode=leak_mode, apc_active=True)
    report = run_c7_canary_harness(upstream_transport=transport, rounds=2)

    assert report.passed is False
    assert report.leaks_detected >= 1
    assert "tenant_b_output" in report.leak_channels
    # Even when a leak is detected, the zero-PII JSON report NEVER echoes raw canaries!
    report_json = json.dumps(report.to_dict(), sort_keys=True)
    for full_tok, raw_hex in state["all_canaries"]:
        assert full_tok not in report_json
        assert raw_hex not in report_json


def test_c7_canary_harness_reports_qwen4_inactive_apc_and_startup_log_diagnostics(
    tmp_path: Path,
) -> None:
    vllm_log = tmp_path / "vllm_supervisor.log"
    vllm_log.write_text(
        "INFO engine: Starting Qwen4-35B-A3B-FP8\n"
        "WARNING cache: Automatic prefix caching disabled for Mamba/hybrid model unless --mamba-cache-mode=align\n"
        "INFO engine: Ready\n",
        encoding="utf-8",
    )
    transport, _state = _make_mock_vllm(leak_mode="none", apc_active=False)
    report = run_c7_canary_harness(
        upstream_transport=transport,
        rounds=2,
        vllm_log_path=vllm_log,
    )
    assert report.passed is True
    assert report.apc_status == "inactive_or_disabled"
    assert report.vllm_delta_queries == 0.0
    assert "start-up log" in report.apc_note and "mamba-cache-mode" not in report.apc_note
    assert report.vllm_apc_startup_diagnostics is not None
    assert any("Mamba/hybrid" in ln for ln in report.vllm_apc_startup_diagnostics["lines"])


def test_c7_canary_harness_loopback_url_and_cli_exit_codes(tmp_path: Path) -> None:
    with pytest.raises(C7HarnessError, match="loopback"):
        run_c7_canary_harness(vllm_url="https://evil.example.com:8000", rounds=1)

    leak_flag = {"leak": False}
    last_canary = {"tok": ""}

    class _MiniVLLMHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/v1/models":
                body = b'{"data":[{"id":"mock-h100-model"}]}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/metrics":
                body = (
                    b'vllm:prefix_cache_hits_total{engine="0"} 100.0\n'
                    b'vllm:prefix_cache_queries_total{engine="0"} 200.0\n'
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            doc = json.loads(raw.decode("utf-8"))
            rid = self.headers.get("X-Request-Id", "")
            text = " ".join(str(m.get("content") or "") for m in doc.get("messages") or [])
            m = _CANARY_RE.search(text)
            if m:
                last_canary["tok"] = m.group(0)
            reply = (
                f"leaked {last_canary['tok']}"
                if leak_flag["leak"] and "c7-tenant-b" in rid and last_canary["tok"]
                else "clean"
            )
            body = json.dumps(
                {
                    "choices": [{"message": {"content": reply}}],
                    "usage": {"prompt_tokens": 128, "completion_tokens": 8},
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _MiniVLLMHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        out_ok = tmp_path / "c7-ok.json"
        rc_ok = main(["--vllm-url", f"http://127.0.0.1:{port}", "--rounds", "2", "--out-json", str(out_ok)])
        assert rc_ok == 0
        doc_ok = json.loads(out_ok.read_text(encoding="utf-8"))
        assert doc_ok["passed"] is True and doc_ok["leaks_detected"] == 0

        leak_flag["leak"] = True
        out_bad = tmp_path / "c7-bad.json"
        rc_bad = main(["--vllm-url", f"http://127.0.0.1:{port}", "--rounds", "1", "--out-json", str(out_bad)])
        assert rc_bad == 2
        doc_bad = json.loads(out_bad.read_text(encoding="utf-8"))
        assert doc_bad["passed"] is False and doc_bad["leaks_detected"] >= 1
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2.0)
