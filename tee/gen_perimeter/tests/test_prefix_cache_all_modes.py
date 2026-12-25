"""Prompt caching in every worker mode: the start-up cache proof, the shared per-start salt, the fair-queue wait.

The model server keeps prefix caching on in the solo runner, the disposable batch and the warm pool. One random cache salt is
drawn per model-server start and given to every job's proxy; a job cannot choose its own. Before any key exists a synthetic
public prompt is sent twice to one adapter and the prefix-cache counters before and after say whether the cache works; a miss is
a measurement and never fails a job.
"""
from __future__ import annotations

import inspect
import json
import re
from pathlib import Path
from typing import Any

import httpx
import pytest
from cache_engine_mock import CacheEngine

from gen_perimeter import batch_supervisor as bs
from gen_perimeter import cache_probe, serving
from tee_platform.perimeter import vllm as plat_vllm
from tee_platform.perimeter.vllm import (
    PREFIX_CACHE_PROBE_TEXT,
    GlobalFairQueue,
    JobScopedVLLMProxy,
    run_prefix_cache_probe,
)

CLIENT_TIMEOUT_SECONDS = float(serving.SMOKE_TIMEOUT_SECONDS)


# ---- the probe itself ---------------------------------------------------------------------------------------------------


def test_probe_records_a_hit_when_the_counters_rise() -> None:
    engine = CacheEngine(cache_on=True)
    res = run_prefix_cache_probe(
        None, upstream_transport=engine.transport(), cache_salt="salt-start-1", model="adapter_a", api_key="k-1"
    )
    assert res["hit"] is True
    assert res["hits_delta"] == 2176.0
    assert res["queries_delta"] == 6000.0
    assert res["ok"] is True
    # Two requests, the second only after the first finished, both to one adapter with the model-start salt and one token.
    assert [e for e in engine.events if e == "chat"] == ["chat", "chat"]
    assert engine.max_chat_active == 1
    assert [b["model"] for b in engine.chat_bodies] == ["adapter_a", "adapter_a"]
    assert [b["cache_salt"] for b in engine.chat_bodies] == ["salt-start-1", "salt-start-1"]
    assert [b["max_tokens"] for b in engine.chat_bodies] == [1, 1]
    assert engine.chat_bodies[0] == engine.chat_bodies[1]
    # Counters are read before the first request and after the second.
    assert engine.events[0] == "metrics" and engine.events[-1] == "metrics"
    assert engine.events.count("metrics") == 2
    assert all(a == "Bearer k-1" for a in engine.auth)


def test_probe_records_a_miss_and_does_not_raise() -> None:
    engine = CacheEngine(cache_on=False)
    res = run_prefix_cache_probe(None, upstream_transport=engine.transport(), cache_salt="s", model="adapter_a")
    assert res["hit"] is False
    assert res["hits_delta"] == 0.0
    assert res["queries_delta"] == 6000.0
    assert res["ok"] is True


def test_probe_with_unreadable_counters_or_a_failing_server_is_a_miss_never_an_error() -> None:
    res_metrics = run_prefix_cache_probe(
        None, upstream_transport=CacheEngine(metrics_ok=False).transport(), cache_salt="s", model="adapter_a"
    )
    assert res_metrics["hit"] is False and res_metrics["ok"] is False
    assert res_metrics["queries_delta"] == 0.0 and res_metrics["hits_delta"] == 0.0

    def _boom(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down")

    res_down = run_prefix_cache_probe(None, upstream_transport=httpx.MockTransport(_boom), cache_salt="s", model="adapter_a")
    assert res_down == {"queries_delta": 0.0, "hits_delta": 0.0, "hit": False, "ok": False}
    # No transport and no socket at all.
    assert run_prefix_cache_probe(None, cache_salt="s", model="adapter_a")["hit"] is False


def test_the_threadline_wrapper_asks_an_adapter_when_adapters_are_loaded_and_the_served_model_when_none_are() -> None:
    """Merged weights have no adapter (the server would answer 404), so the proof asks the served model by its name."""
    assert cache_probe.probe_model(adapters=("adapter_b", "adapter_a"), served_model_name="qwen4-r1-fp8") == "adapter_a"
    assert cache_probe.probe_model(adapters=(), served_model_name="qwen4-r1-fp8") == "qwen4-r1-fp8"


def test_the_start_up_proof_is_a_hit_on_merged_weights_when_it_asks_the_served_model_and_a_miss_when_it_asks_an_adapter() -> None:
    served = {"qwen4-r1-fp8"}
    right = CacheEngine(served_models=served)
    ok = cache_probe.run_startup_cache_probe(
        supervisor_uds=None, transport=right.transport(), api_key=None, cache_salt="s",
        model=cache_probe.probe_model(adapters=(), served_model_name="qwen4-r1-fp8"),
    )
    assert ok["hit"] is True and ok["ok"] is True
    assert {b["model"] for b in right.chat_bodies} == {"qwen4-r1-fp8"}
    # A model the server does not have is a 404: recorded as a miss, never raised.
    wrong = CacheEngine(served_models=served)
    miss = cache_probe.run_startup_cache_probe(supervisor_uds=None, transport=wrong.transport(), api_key=None, cache_salt="s", model="adapter_a")
    assert miss["hit"] is False and miss["ok"] is False and "chat_404" in wrong.events


def test_with_adapters_loaded_the_proof_asks_an_adapter() -> None:
    engine = CacheEngine(served_models={"adapter_a", "adapter_b", "qwen4-r1-fp8"})
    res = cache_probe.run_startup_cache_probe(
        supervisor_uds=None, transport=engine.transport(), api_key=None, cache_salt="s",
        model=cache_probe.probe_model(adapters=("adapter_a", "adapter_b"), served_model_name="qwen4-r1-fp8"),
    )
    assert res["hit"] is True and {b["model"] for b in engine.chat_bodies} == {"adapter_a"}


def test_every_caller_of_the_start_up_proof_names_the_model_through_probe_model() -> None:
    """The batch (real and mock-server paths) and the pool (real and mock-server paths) each pick the model; none relies on the default."""
    import ast

    for module in (bs,):
        tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "id", getattr(n.func, "attr", "")) in ("_run_startup_cache_probe", "run_startup_cache_probe")]
        assert calls, module.__name__
        for call in calls:
            kw = {k.arg: k.value for k in call.keywords}
            assert "model" in kw, f"{module.__name__}:{call.lineno} does not say which model the proof asks"
            assert isinstance(kw["model"], ast.Call) and getattr(kw["model"].func, "id", "") in ("_probe_model", "probe_model"), f"{module.__name__}:{call.lineno}"
    assert len([n for n in ast.walk(ast.parse(Path(bs.__file__).read_text(encoding="utf-8"))) if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "_run_startup_cache_probe"]) == 4


def test_probe_text_is_public_filler_about_three_thousand_tokens_past_one_cache_block() -> None:
    text = PREFIX_CACHE_PROBE_TEXT
    assert text == plat_vllm.build_prefix_cache_probe_text()  # deterministic: the same text every start
    # About 4 characters per token: well past one 2,176-token cache block, about 3,000 tokens in all.
    assert 11_000 <= len(text) <= 14_000
    assert plat_vllm.PREFIX_CACHE_PROBE_APPROX_TOKENS == 3000
    assert text.isascii()
    # Public filler only: no digits beyond the passage counters, no addresses, no @, no URLs.
    assert "@" not in text and "http" not in text
    assert not re.search(r"\d{5,}", text)


# ---- one salt per model-server start, overwritten on every request ------------------------------------------------------


def _chat_through(proxy: JobScopedVLLMProxy, body: dict[str, Any]) -> int:
    with httpx.Client(transport=httpx.HTTPTransport(uds=str(proxy.socket_path)), base_url="http://localhost") as c:
        return c.post("/v1/chat/completions", json=body).status_code


def test_two_jobs_given_the_start_salt_send_the_same_salt_and_a_forged_salt_is_overwritten(tmp_path: Path) -> None:
    engine = CacheEngine()
    start_salt = "model-start-salt-0123456789abcdef"
    p1 = bs._JobScopedVLLMProxy(
        job_id="job-a", socket_path=tmp_path / "a.sock", upstream_transport=engine.transport(), cache_salt=start_salt
    )
    p2 = bs._JobScopedVLLMProxy(
        job_id="job-b", socket_path=tmp_path / "b.sock", upstream_transport=engine.transport(), cache_salt=start_salt
    )
    p1.start()
    p2.start()
    try:
        body = {"model": "adapter_a", "messages": [{"role": "system", "content": "same prompt"}], "max_tokens": 1}
        assert _chat_through(p1, body) == 200
        assert _chat_through(p2, body) == 200
        assert _chat_through(p2, {**body, "cache_salt": "attacker-chosen"}) == 200
        assert _chat_through(p1, {**body, "cache_salt": p2.cache_salt, "extra_body": {"cache_salt": "x"}}) == 200
    finally:
        p1.close()
        p2.close()
    sent = [b["cache_salt"] for b in engine.chat_bodies]
    assert sent == [start_salt] * 4
    assert "attacker-chosen" not in sent
    # The second job's identical prompt hit the first job's cached prefix: the extraction prompts are shared.
    assert engine.hits > 0


def test_a_proxy_without_a_given_salt_still_draws_its_own_random_one(tmp_path: Path) -> None:
    a = JobScopedVLLMProxy(job_id="a", socket_path=tmp_path / "a.sock", upstream_transport=CacheEngine().transport())
    b = JobScopedVLLMProxy(job_id="b", socket_path=tmp_path / "b.sock", upstream_transport=CacheEngine().transport())
    try:
        assert a.cache_salt and b.cache_salt and a.cache_salt != b.cache_salt
    finally:
        a.close()
        b.close()


# ---- the fair queue waits as long as the client does --------------------------------------------------------------------


def test_fair_queue_slot_wait_equals_the_provider_request_timeout() -> None:
    default = inspect.signature(GlobalFairQueue.slot).parameters["timeout_seconds"].default
    assert default == plat_vllm.FAIR_QUEUE_SLOT_TIMEOUT_SECONDS
    assert default == plat_vllm.PROXY_UPSTREAM_TIMEOUT_SECONDS
    assert default == CLIENT_TIMEOUT_SECONDS == 900.0
    src = inspect.getsource(plat_vllm)
    assert "timeout_seconds: float | None = 300.0" not in src


def test_the_proxy_waits_for_a_slot_for_the_provider_timeout_not_300_seconds(tmp_path: Path) -> None:
    waited: list[Any] = []

    class _Queue(GlobalFairQueue):
        def slot(self, job_id: str, *, timeout_seconds: float | None = plat_vllm.FAIR_QUEUE_SLOT_TIMEOUT_SECONDS):  # type: ignore[override]
            waited.append(timeout_seconds)
            return super().slot(job_id, timeout_seconds=timeout_seconds)

    fq = _Queue(max_global_in_flight=4, min_floor=1)
    fq.register("job-q")
    proxy = JobScopedVLLMProxy(
        job_id="job-q", socket_path=tmp_path / "q.sock", upstream_transport=CacheEngine().transport(), global_fair_queue=fq
    )
    proxy.start()
    try:
        assert _chat_through(proxy, {"model": "adapter_a", "messages": [{"role": "system", "content": "q"}], "max_tokens": 1}) == 200
    finally:
        proxy.close()
    assert waited and all(w == CLIENT_TIMEOUT_SECONDS for w in waited)


# ---- the start-up probe in _start_and_smoke_vllm (solo runner, batch, pool) -------------------------------------------------


class _StartHarness:
    """Monkeypatched process start so ``_start_and_smoke_vllm`` runs without a model server."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, *, probe_result: dict[str, Any] | Exception) -> None:
        self.events: list[str] = []
        self.specs: list[Any] = []
        self.probe_kwargs: list[dict[str, Any]] = []
        weights = tmp_path / "w"
        weights.mkdir(exist_ok=True)
        self.paths = bs.RunnerPaths(runtime_manifest_path=tmp_path / "rm.json", weights_dir=weights)

        def _spawn(spec: Any, **_kw: Any) -> tuple[Any, Any]:
            self.events.append("spawn")
            self.specs.append(spec)
            return type("P", (), {"poll": lambda self: None, "pid": 1})(), None

        def _ready(**_kw: Any) -> None:
            self.events.append("ready")

        def _smoke(**_kw: Any) -> None:
            self.events.append("smoke")

        def _probe(*a: Any, **kw: Any) -> dict[str, Any]:
            self.events.append("probe")
            self.probe_kwargs.append({"args": a, **kw})
            if isinstance(probe_result, Exception):
                raise probe_result
            return dict(probe_result)

        monkeypatch.setattr(bs, "_resolve_model_family", lambda _p: "other")
        monkeypatch.setattr(bs, "_platform_spawn_vllm_process", _spawn)
        monkeypatch.setattr(bs, "wait_for_vllm_ready", _ready)
        monkeypatch.setattr(bs, "run_structured_smoke", _smoke)
        monkeypatch.setattr(cache_probe, "_platform_run_prefix_cache_probe", _probe)


def test_start_and_smoke_records_a_hit_after_the_smoke_with_the_start_salt(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    hit = {"queries_delta": 6000.0, "hits_delta": 2176.0, "hit": True, "ok": True}
    h = _StartHarness(monkeypatch, tmp_path, probe_result=hit)
    with caplog.at_level("INFO", logger="gen_perimeter.cache_probe"):
        _proc, _log, meta = bs._start_and_smoke_vllm(
            paths=h.paths,
            supervisor_uds=str(tmp_path / "v.sock"),
            vllm_log_path=tmp_path / "v.log",
            api_key="api-k",
            cache_salt="salt-123",
        )
    assert h.events == ["spawn", "ready", "smoke", "probe"]  # the probe runs after the model server is smoke-tested
    assert meta["prefix_cache_probe"] == hit
    assert h.probe_kwargs[0]["cache_salt"] == "salt-123" and h.probe_kwargs[0]["api_key"] == "api-k"
    assert h.specs[0].enable_prefix_caching is serving.QWEN4_SERVING["enable_prefix_caching"] is True  # with nothing passed
    assert any("vllm_prefix_cache_probe" in r.getMessage() and "hit=True" in r.getMessage() for r in caplog.records)


def test_start_and_smoke_with_a_cache_miss_or_a_failing_probe_still_starts(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    miss = {"queries_delta": 6000.0, "hits_delta": 0.0, "hit": False, "ok": True}
    h = _StartHarness(monkeypatch, tmp_path, probe_result=miss)
    _p, _l, meta = bs._start_and_smoke_vllm(
        paths=h.paths, supervisor_uds=str(tmp_path / "v.sock"), vllm_log_path=tmp_path / "v.log"
    )
    assert meta["prefix_cache_probe"] == miss
    assert h.events[-1] == "probe"

    h2 = _StartHarness(monkeypatch, tmp_path, probe_result=RuntimeError("probe blew up"))
    _p, _l, meta2 = bs._start_and_smoke_vllm(
        paths=h2.paths, supervisor_uds=str(tmp_path / "v2.sock"), vllm_log_path=tmp_path / "v2.log"
    )
    assert meta2["prefix_cache_probe"] == {"queries_delta": 0.0, "hits_delta": 0.0, "hit": False, "ok": False}
    assert h2.events == ["spawn", "ready", "smoke", "probe"]


def test_start_and_smoke_draws_a_random_salt_when_none_is_given(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    h = _StartHarness(monkeypatch, tmp_path, probe_result={"queries_delta": 0.0, "hits_delta": 0.0, "hit": False, "ok": True})
    for i in range(2):
        bs._start_and_smoke_vllm(
            paths=h.paths, supervisor_uds=str(tmp_path / f"v{i}.sock"), vllm_log_path=tmp_path / f"v{i}.log"
        )
    salts = [k["cache_salt"] for k in h.probe_kwargs]
    assert len(salts) == 2 and all(len(s) >= 32 for s in salts) and salts[0] != salts[1]


# ---- the stale advice is gone from the C7 harness ---------------------------------------------------------------------------


def test_c7_harness_no_longer_advises_an_invalid_mamba_flag() -> None:
    from gen_perimeter import c7_canary_harness

    src = Path(c7_canary_harness.__file__).read_text(encoding="utf-8")
    assert "--mamba-cache-mode align" not in src
    assert "evaluate --mamba-cache-mode" not in src


# ---- the proof reaches Phase 2 of a disposable batch, and it runs before any key exists ---------------------------------------


def test_startup_probe_result_is_handed_to_phase_2_through_a_private_file(tmp_path: Path) -> None:
    probe = {"queries_delta": 6000.0, "hits_delta": 2176.0, "hit": True, "ok": True}
    root = tmp_path / "batch"
    assert bs._read_startup_probe_file(root) is None
    bs._write_startup_probe_file(root, probe)
    assert bs._read_startup_probe_file(root) == probe
    assert ((root / bs.STARTUP_PROBE_FILENAME).stat().st_mode & 0o777) == 0o600
    (root / bs.STARTUP_PROBE_FILENAME).write_text("not json", encoding="utf-8")
    assert bs._read_startup_probe_file(root) is None
    bs._write_startup_probe_file(root, None)  # nothing to write is not an error


def test_batch_and_pool_start_the_model_server_and_probe_before_phase_1_and_before_registering() -> None:
    """Ordering: the proof runs inside the pre-release start, which comes before the Phase 1 process that releases keys."""
    src = Path(bs.__file__).read_text(encoding="utf-8")
    orch = src[src.index("def orchestrate_batch("):src.index("def orchestrate_pool_worker(")]
    assert orch.index("_start_and_smoke_vllm(") < orch.index("p1_cmd = ")
    assert orch.index("_write_startup_probe_file(") < orch.index("p1_cmd = ")
    pool_run = src[src.index("    def run(self) -> int:", src.index("class PoolWorker")):]
    assert pool_run.index("self._start_vllm_generation()") < pool_run.index("self._register_with_scheduler()")
    # The probe itself is part of the start (smoke, then probe), so it can never come after a key release.
    start = src[src.index("def _start_and_smoke_vllm("):src.index("def discover_batch_target(")]
    assert start.index("run_structured_smoke(") < start.index("_run_startup_cache_probe(")
