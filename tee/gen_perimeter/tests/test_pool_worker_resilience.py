"""Warm-pool resilience under real load.

1. A person joining a warm pool VM needs every in-flight model request to finish inside `quiesce`, and heavy requests run long. The window
   is sized from the recipe, and the queued requests' own client timer (the transport timeout, which the fair queue's paused wait clock does
   not cover) is checked against the whole pause here.
2. The health probe: a model server that is alive but slow to answer `/metrics` under load must not be drained and its builds SIGKILLed. It
   drains after a span of continuous failure, and a dead process still drains at once.
"""
from __future__ import annotations

import random
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx
import pytest

from gen_perimeter import batch_supervisor as bs
from gen_perimeter import serving
from test_pool_worker_bprime import NOW, _setup_mock_weights

CLIENT_TIMEOUT_SECONDS = float(serving.SMOKE_TIMEOUT_SECONDS)

# The longest ordinary request, by construction: the largest output one request may ask for, at the slowest steady rate assumed for a busy
# GPU. A sizing assumption; the test below fails if the supervisor's constant falls under it.
LARGEST_NORMAL_OUTPUT_TOKENS = 16_384
SLOWEST_STEADY_TOKENS_PER_SECOND = 55.0
LONGEST_NORMAL_REQUEST_SECONDS = LARGEST_NORMAL_OUTPUT_TOKENS / SLOWEST_STEADY_TOKENS_PER_SECOND      # about 298 s


def _worker(tmp_path: Path, *, engine_state_fn, mono, proc=None, **kw: Any) -> bs.PoolWorker:
    rm_path, w_dir, _hash = _setup_mock_weights(tmp_path)

    def sleep(seconds: float) -> None:
        # The idle confirmation waits on the worker's injected clock, so a sleep moves the fake clock; a sleep that
        # moved nothing left a not-idle engine waiting forever on a frozen clock.
        if hasattr(mono, "now"):
            mono.now += seconds

    worker = bs.PoolWorker(
        worker_id="w-resilience",
        scheduler_url="https://sched.local",
        pool_root_dir=tmp_path / "pw_res",
        runtime_manifest_path=rm_path,
        weights_dir=w_dir,
        metadata_transport=httpx.MockTransport(lambda _r: httpx.Response(200, text="tok")),
        scheduler_transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"ok": True})),
        vllm_http_transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"data": []})),
        engine_state_fn=engine_state_fn,
        fail_closed_hardening=False,
        sleep_fn=sleep,
        clock=lambda: float(NOW),
        monotonic_fn=mono,
        **kw,
    )
    worker._vllm_proc = proc
    return worker


class _Proc:
    def __init__(self) -> None:
        self.rc: int | None = None

    def poll(self) -> int | None:
        return self.rc


class _Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


_OK = {"num_requests_running": 3, "num_requests_waiting": 0, "prefix_cache_queries": 1.0, "ok": True}
_NO_ANSWER = {"num_requests_running": -1, "num_requests_waiting": -1, "prefix_cache_queries": 0.0, "ok": False}


# ---- 1. the quiesce window ------------------------------------------------------------------------------------------------

def test_the_quiesce_window_lets_the_longest_normal_request_finish():
    assert bs.POOL_LONGEST_NORMAL_REQUEST_SECONDS >= LONGEST_NORMAL_REQUEST_SECONDS
    assert bs.DEFAULT_POOL_QUIESCE_TIMEOUT_SECONDS >= 0.75 * bs.POOL_LONGEST_NORMAL_REQUEST_SECONDS, "30 s failed every join that met a heavy request"


def test_the_key_window_and_the_stop_the_world_rule_are_unchanged():
    assert bs.DEFAULT_POOL_STOP_WATCHDOG_SECONDS == 15.0
    assert bs.DEFAULT_POOL_RELEASE_MAX_ATTEMPTS == 3


def test_the_whole_pause_plus_the_longest_normal_request_fits_the_clients_timeout_with_room_for_ordinary_queueing():
    """A queued request is not admitted until the pool pauses end, and its client's own timer keeps running through them (only the
    fair queue's wait clock is paused). Worst single pause = quiesce + the engine-idle confirmation + a health probe that holds the
    probe lock at the moment the window starts + the key window. After it the request may itself be the longest normal request.
    A quarter of the client's budget stays free for ordinary queueing behind other people."""
    client = CLIENT_TIMEOUT_SECONDS
    pause = (bs.DEFAULT_POOL_QUIESCE_TIMEOUT_SECONDS + bs.DEFAULT_POOL_ENGINE_IDLE_TIMEOUT_SECONDS
             + bs.DEFAULT_POOL_ENGINE_IDLE_METRICS_TIMEOUT_SECONDS      # the idle check's last /metrics read starts just inside its timeout
             + bs.DEFAULT_POOL_HEALTH_PROBE_TIMEOUT_SECONDS + bs.DEFAULT_POOL_STOP_WATCHDOG_SECONDS)
    assert pause + bs.POOL_LONGEST_NORMAL_REQUEST_SECONDS <= 0.75 * client
    # the proxy's slot wait and upstream wait are the same number as the client's, so none of them expires before the client does
    from tee_platform.perimeter import vllm as perimeter_vllm
    assert perimeter_vllm.FAIR_QUEUE_SLOT_TIMEOUT_SECONDS == perimeter_vllm.PROXY_UPSTREAM_TIMEOUT_SECONDS == client


def test_a_failed_quiesce_resumes_the_queue_so_pauses_do_not_add_up_across_attempts():
    q = bs.GlobalFairQueue(max_global_in_flight=2, min_floor=1)
    q.register("job-a")
    with q.slot("job-a"):
        assert q.quiesce(timeout_seconds=0.05) is False      # one request is still running
        assert q.is_quiescing_or_quiesced is False           # the queue went back to dispatching at once
        with q.slot("job-a", timeout_seconds=1.0):           # and a second request is admitted straight away
            pass


def test_the_worker_uses_the_sized_window_by_default(tmp_path: Path):
    worker = _worker(tmp_path, engine_state_fn=lambda: dict(_OK), mono=_Clock())
    assert worker._quiesce_timeout_s == bs.DEFAULT_POOL_QUIESCE_TIMEOUT_SECONDS


# ---- 2. the health probe --------------------------------------------------------------------------------------------------

def test_the_health_probe_waits_long_enough_for_a_loaded_server_but_the_idle_check_keeps_its_short_timeout(tmp_path: Path, monkeypatch):
    seen: list[float] = []

    def fake_scrape(upstream_uds, *, upstream_transport=None, api_key=None, timeout_seconds=5.0):
        seen.append(timeout_seconds)
        return dict(_OK)

    monkeypatch.setattr(bs, "_scrape_vllm_engine_state", fake_scrape)
    worker = _worker(tmp_path, engine_state_fn=None, mono=_Clock(), proc=_Proc(), engine_idle_timeout_s=0.05)
    assert worker._health_probe_once() is True
    assert worker._confirm_engine_idle_twice() is False      # running == 3, so not idle; only the timeout it asked with matters
    assert seen[0] == bs.DEFAULT_POOL_HEALTH_PROBE_TIMEOUT_SECONDS >= 30.0
    assert set(seen[1:]) == {5.0}


def test_a_slow_but_alive_server_is_not_drained_until_it_has_failed_for_the_whole_span(tmp_path: Path):
    mono = _Clock()
    state = {"st": _NO_ANSWER}
    worker = _worker(tmp_path, engine_state_fn=lambda: dict(state["st"]), mono=mono, proc=_Proc())
    for _ in range(12):                                       # twelve misses in a row (the old rule drained at three)
        assert worker._health_probe_once() is True
        mono.now += 20.0
    assert worker.poisoned is False and worker.vllm_healthy is True and worker.drain_reason is None
    mono.now = 1000.0 + bs.DEFAULT_POOL_HEALTH_FAILURE_SPAN_SECONDS - 1.0
    worker._health_probe_once()
    assert worker.poisoned is False
    mono.now = 1000.0 + bs.DEFAULT_POOL_HEALTH_FAILURE_SPAN_SECONDS
    worker._health_probe_once()
    assert worker.poisoned is True and worker.drain_reason == "vllm_health_probe_failed"


def test_one_answer_ends_the_failure_span(tmp_path: Path):
    mono = _Clock()
    state = {"st": _NO_ANSWER}
    worker = _worker(tmp_path, engine_state_fn=lambda: dict(state["st"]), mono=mono, proc=_Proc())
    worker._health_probe_once()
    mono.now += bs.DEFAULT_POOL_HEALTH_FAILURE_SPAN_SECONDS - 10.0
    state["st"] = _OK
    worker._health_probe_once()                               # it answered: the span starts over
    state["st"] = _NO_ANSWER
    mono.now += 5.0
    worker._health_probe_once()
    mono.now += bs.DEFAULT_POOL_HEALTH_FAILURE_SPAN_SECONDS - 10.0
    worker._health_probe_once()
    assert worker.poisoned is False
    mono.now += 10.0
    worker._health_probe_once()
    assert worker.poisoned is True


def test_a_dead_model_server_process_still_drains_at_once(tmp_path: Path):
    mono = _Clock()
    proc = _Proc()
    worker = _worker(tmp_path, engine_state_fn=lambda: dict(_OK), mono=mono, proc=proc)
    assert worker._health_probe_once() is True and worker.poisoned is False
    proc.rc = -9                                              # the process is gone; no span, no second probe
    worker._health_probe_once()
    assert worker.poisoned is True and worker.drain_reason == "vllm_process_exited"


def test_the_failure_span_is_several_minutes_and_longer_than_a_few_stalled_probes():
    assert bs.DEFAULT_POOL_HEALTH_FAILURE_SPAN_SECONDS >= 180.0
    assert bs.DEFAULT_POOL_HEALTH_FAILURE_SPAN_SECONDS >= 4 * (bs.DEFAULT_POOL_HEALTH_PROBE_INTERVAL_SECONDS
                                                              + bs.DEFAULT_POOL_HEALTH_PROBE_TIMEOUT_SECONDS)


def test_the_longest_join_stays_inside_the_brokers_reservation_lease():
    """A claim the scheduler finds unreleased past its reservation lease is rolled back (service `_clear_expired_pending_claim`), so a join must
    end inside the broker's lease (`reservation_lease_seconds`, 1,800 s).

    The worst case includes the minimum swap interval the join waits first, the pre-arm of each attempt (up
    to 15 s), and the idle check, probe-lock wait and key window of every attempt, plus the longest wait between
    attempts (a quiesce backoff, or the minimum swap interval that the next attempt waits out after a pause,
    whichever is longer). With the gaps that keep two pauses from stacking on one request (330 s,
    `test_pool_join_safety.py`) that is 330 + 3 x 370 + 2 x 330 = 2,100 s, which does not fit 1,800 s. So the
    join counts its own time (`DEFAULT_POOL_JOIN_BUDGET_SECONDS`, 1,650 s) and starts no attempt that could not
    end inside it; this test applies that rule to the worst case and asserts what remains."""
    import ast

    tree = ast.parse((Path(__file__).resolve().parents[2] / "key_broker/state.py").read_text(encoding="utf-8"))
    lease = None
    for node in ast.walk(tree):
        if isinstance(node, ast.arguments):
            names = [a.arg for a in node.args + node.kwonlyargs]
            defaults = [None] * (len(node.args) - len(node.defaults)) + list(node.defaults) + list(node.kw_defaults)
            for name, default in zip(names, defaults):
                if name == "reservation_lease_seconds" and default is not None:
                    lease = float(ast.literal_eval(default))
    assert lease == 1800.0, "the broker's lease moved; read this test again"
    attempts = bs.DEFAULT_POOL_RELEASE_MAX_ATTEMPTS
    attempt = (bs.POOL_PREARM_READY_TIMEOUT_SECONDS + bs.DEFAULT_POOL_QUIESCE_TIMEOUT_SECONDS + bs.DEFAULT_POOL_ENGINE_IDLE_TIMEOUT_SECONDS
               + bs.DEFAULT_POOL_ENGINE_IDLE_METRICS_TIMEOUT_SECONDS
               + bs.DEFAULT_POOL_HEALTH_PROBE_TIMEOUT_SECONDS + bs.DEFAULT_POOL_STOP_WATCHDOG_SECONDS)
    gaps = [max(bs.DEFAULT_POOL_QUIESCE_BACKOFF_SECONDS[min(i, len(bs.DEFAULT_POOL_QUIESCE_BACKOFF_SECONDS) - 1)],
                bs.DEFAULT_POOL_RETRY_BACKOFF_SECONDS[min(i, len(bs.DEFAULT_POOL_RETRY_BACKOFF_SECONDS) - 1)],
                bs.DEFAULT_POOL_MIN_SWAP_INTERVAL_SECONDS) for i in range(attempts - 1)]

    def admitted_attempts(first_wait: float) -> tuple[int, float]:
        elapsed, done = first_wait, 0
        for i in range(attempts):
            if i > 0:
                if elapsed + gaps[i - 1] + attempt > bs.DEFAULT_POOL_JOIN_BUDGET_SECONDS:
                    break
                elapsed += gaps[i - 1]
            elapsed += attempt
            done += 1
        return done, elapsed

    unbounded = bs.DEFAULT_POOL_MIN_SWAP_INTERVAL_SECONDS + attempts * attempt + sum(gaps)
    behind_a_swap = admitted_attempts(bs.DEFAULT_POOL_MIN_SWAP_INTERVAL_SECONDS)
    alone = admitted_attempts(0.0)
    assert unbounded > lease, "if three attempts fit the lease by themselves the join budget is not needed; read this test again"
    for done, end in (behind_a_swap, alone):
        assert end <= bs.DEFAULT_POOL_JOIN_BUDGET_SECONDS <= lease - 150.0, (done, end, lease)
    # with every attempt at its longest (an attempt that fails after holding the whole 360 s pause) two attempts fit, behind a swap or alone;
    # a third fits only when the earlier ones failed in the quiesce (300 s), which test_pool_join_safety.py runs through the real join
    assert behind_a_swap[0] >= 2 and alone[0] >= 2, (behind_a_swap, alone, "joins stay possible: the first attempt and a retry")


@pytest.mark.parametrize("callback", ["heartbeat", "slot-done", "retried-slot-done"])
@pytest.mark.parametrize("newer,latched,expected", [(True, False, False), (False, False, True), (True, True, True)])
def test_pool_callback_rollover_is_bound_to_original_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, callback: str, newer: bool, latched: bool, expected: bool
) -> None:
    worker = _worker(tmp_path, engine_state_fn=lambda: None, mono=lambda: 0.0)
    sent: list[dict[str, Any]] = []
    deadline = int(NOW) + 120

    def reply(_method: str, _path: str, *, json_body: dict[str, Any], **_kw: Any) -> httpx.Response:
        sent.append(dict(json_body))
        if len(sent) == 1:
            # The scheduler accepted generation 0. Generation 1 can start before its reply arrives.
            with worker._state_lock:
                if newer:
                    worker.generation += 1
                    worker._active_slots["new-job"] = object()
                worker.rollover_requested = latched
            if callback == "retried-slot-done":
                return httpx.Response(503)
        return httpx.Response(200, json={
            "rollover_requested": True, "should_drain": True, "drain_reason": "maintenance",
            "vm_deadline_unix": deadline,
        })

    monkeypatch.setattr(worker, "_scheduler_call", reply)
    if callback == "heartbeat":
        worker._heartbeat_once()
        assert len(sent) == 1 and sent[0]["generation"] == 0
        assert worker.vm_deadline_unix == deadline
    else:
        worker._send_slot_done(job_id="j1", batch_id="b1", attempt_id="a1", outcome="completed")
        assert len(sent) == (2 if callback == "retried-slot-done" else 1)
        assert set(sent[0]) == {"job_id", "batch_id", "attempt_id", "outcome", "sig_b64"}
        assert all(body == sent[0] for body in sent)
    assert worker.should_drain and worker.drain_reason == "maintenance"
    assert worker.rollover_requested is expected


def test_last_slot_uses_generation_from_before_it_left_the_pool(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from test_pool_join_safety import _slot

    worker = _worker(tmp_path, engine_state_fn=lambda: None, mono=lambda: 0.0)
    slot = _slot("last")
    monkeypatch.setattr(slot.proxy, "close", lambda **_kw: True)
    worker._active_slots[slot.job_id] = slot
    send = worker._send_slot_done
    responses = []

    def fail_before_extraction() -> None:
        raise RuntimeError("synthetic failure")

    def send_after_rollover(**kwargs: Any) -> None:
        assert not worker._active_slots
        worker.generation += 1
        responses.append(send(**kwargs))

    monkeypatch.setattr(worker, "_compute_job_hard_timeout", fail_before_extraction)
    monkeypatch.setattr(worker, "_send_slot_done", send_after_rollover)
    monkeypatch.setattr(worker, "_scheduler_call", lambda *_a, **_kw: httpx.Response(200, json={"rollover_requested": True}))
    worker._execute_active_slot(slot, "unused")
    assert responses == [{"rollover_requested": True}]
    assert worker.generation == 1 and not worker.rollover_requested

@pytest.mark.parametrize("failure", ["proxy", "handlers", "uncertain", "exception", "residue"])
def test_failed_cleanup_never_releases_a_slot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str,
) -> None:
    from test_pool_join_safety import _slot

    worker = _worker(tmp_path, engine_state_fn=lambda: None, mono=lambda: 0.0)
    slot = _slot("dirty")
    worker._active_slots[slot.job_id] = slot
    target = worker.jobs_root / slot.job_id
    target.mkdir(parents=True)
    (target / "scratch").write_bytes(b"synthetic")
    sent = []

    def fail(*_args: Any) -> None:
        raise OSError("synthetic")

    monkeypatch.setattr(worker, "_compute_job_hard_timeout", fail)
    monkeypatch.setattr(worker, "_send_slot_done", lambda **kw: sent.append(kw))
    monkeypatch.setattr(worker, "_scheduler_call", lambda *_a, **_kw: httpx.Response(200, json={}))
    if failure == "proxy":
        monkeypatch.setattr(slot.proxy, "close", fail)
    elif failure in {"handlers", "uncertain"}:
        monkeypatch.setattr(slot.proxy, "close", lambda **_kw: False if failure == "handlers" else None)
    else:
        monkeypatch.setattr(bs, "secure_scrub_tree", fail if failure == "exception" else lambda _: None)
    worker._execute_active_slot(slot, "unused")
    assert worker.should_drain and worker.poisoned
    assert slot.job_id in worker._active_slots
    assert sent == []
    assert not any(slot.seed_buf)


@pytest.mark.parametrize("capacity, members", [(5, 16), (4, 4), (4, 17), (True, 16)])
def test_rolling_worker_requires_exact_registration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capacity: Any, members: int,
) -> None:
    worker = _worker(tmp_path, engine_state_fn=lambda: None, mono=lambda: 0.0, rolling_pool=True)
    reply = {"capacity_slots": capacity, "generation_max_tenants": members}
    monkeypatch.setattr(worker, "_scheduler_call", lambda *_a, **_kw: httpx.Response(200, json=reply))
    with pytest.raises(bs.BatchSupervisorError):
        worker._register_with_scheduler()


@pytest.mark.parametrize("first", [False, "raise"])
def test_pre_seal_proxy_retirement_failure_is_sticky(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, first: Any,
) -> None:
    from test_pool_join_safety import _slot

    worker = _worker(tmp_path, engine_state_fn=lambda: None, mono=_Clock(), rolling_pool=True)
    slot = _slot("sticky")
    worker._active_slots[slot.job_id] = slot
    slot.seed_buf[:] = b"x" * len(slot.seed_buf)
    closed, sent = [], []

    def close(**_kw: Any) -> bool:
        closed.append(True)
        if len(closed) == 1 and first == "raise":
            raise OSError("synthetic")
        return len(closed) > 1

    monkeypatch.setattr(slot.proxy, "usage_snapshot", lambda: {}, raising=False)
    monkeypatch.setattr(slot.proxy, "close", close)
    monkeypatch.setattr(worker, "_compute_job_hard_timeout", lambda: 10)
    def extraction_failed(*_args: Any) -> None:
        raise OSError("synthetic")

    monkeypatch.setattr(worker, "_run_pool_extraction_for_slot", extraction_failed)
    monkeypatch.setattr(worker, "_send_slot_done", lambda **kw: sent.append(kw))
    monkeypatch.setattr(worker, "_scheduler_call", lambda *_a, **_kw: httpx.Response(200, json={}))
    worker._execute_active_slot(slot, "unused")
    assert closed and not sent and worker.poisoned
    assert slot.job_id in worker._active_slots and not any(slot.seed_buf)


def test_fast_join_requires_a_successful_resume_and_respects_pause_budget(tmp_path: Path) -> None:
    from test_pool_join_safety import _slot

    mono = _Clock()
    worker = _worker(tmp_path, engine_state_fn=lambda: None, mono=mono, rolling_pool=True)
    queue = worker.fair_queue
    slot = _slot("one")
    worker._active_slots[slot.job_id] = slot

    def wait(since: float) -> float:
        start = mono()
        worker._wait_for_join_gap(mono() - since)
        return mono() - start

    worker._last_join_succeeded = True
    assert wait(10) == 320  # missing resume snapshot
    assert queue.quiesce()
    queue.resume()
    worker._last_join_succeeded = False
    assert wait(10) == 320
    worker._last_join_succeeded = True
    assert wait(0) == 1
    assert wait(3.25) == 0.75
    assert wait(40) == 0
    worker.rolling_pool = False
    assert wait(10) == 320
    worker.rolling_pool = True
    for _ in range(2):
        start = mono()
        mono.now += 9
        worker._record_pause_locked(start)
    assert wait(0) == 330  # two pauses exceed the burst allowance
    assert wait(0) == 1    # sufficient uninterrupted time since the initial pause


@pytest.mark.parametrize("end", ["finish", "cancel", "timeout"])
def test_resume_snapshot_requires_completion_or_cancellation(end: str) -> None:
    from tee_platform.perimeter.vllm import FairQueueTimeoutError, FairQueueUnavailableError

    q = bs.GlobalFairQueue(max_global_in_flight=1, min_floor=1)
    assert not q.wait_for_resumed_requests(0)
    assert q.quiesce()
    entered, release, peer, later = (threading.Event() for _ in range(4))

    def request(name: str, signal: threading.Event, timeout: float) -> None:
        with q.slot(name, timeout_seconds=timeout):
            signal.set()
            assert release.wait(5)

    def start(pool: ThreadPoolExecutor, name: str, signal: threading.Event, timeout: float = 5):
        q.register(name)
        f = pool.submit(request, name, signal, timeout)
        with q._cond:
            assert q._cond.wait_for(lambda: bool(q._waiters[name]), timeout=2)
        return f

    with ThreadPoolExecutor(max_workers=3) as pool:
        try:
            old = start(pool, "before", entered)
            second = start(pool, "through", peer, 0.05 if end == "timeout" else 5)
            q.resume()
            assert entered.wait(2)
            assert not q.wait_for_resumed_requests(0)  # dispatched but still running
            if end == "cancel":
                q.unregister("through")
                with pytest.raises(FairQueueUnavailableError):
                    second.result(timeout=2)
            if end == "timeout":
                with pytest.raises(FairQueueTimeoutError):
                    second.result(timeout=2)
            assert not q.wait_for_resumed_requests(0)
            # An arrival after resume must never extend this cohort.
            def fresh() -> None:
                with q.slot("after"):
                    assert later.wait(5)
            q.register("after")
            new = pool.submit(fresh)
            release.set()
            old.result(timeout=2)
            if end == "finish":
                second.result(timeout=2)
            assert q.wait_for_resumed_requests(1)
            assert not new.done()
            later.set()
            new.result(timeout=2)
        finally:
            release.set()
            later.set()
            q.resume()
    assert q.total_in_flight == 0


def test_join_gap_ends_when_the_last_running_build_finishes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The gap protects running builds from repeated pauses. With none left, waiting only idles the GPU."""
    from test_pool_join_safety import _slot

    mono = _Clock()
    worker = _worker(tmp_path, engine_state_fn=lambda: None, mono=mono)
    slot = _slot("one")
    worker._active_slots[slot.job_id] = slot
    start = mono()

    def sleep(seconds: float) -> None:
        mono.now += seconds
        if mono() - start >= 12:
            worker._active_slots.clear()

    monkeypatch.setattr(worker, "_sleep", sleep)
    worker._wait_for_join_gap(start)
    assert 12 <= mono() - start <= 13


def test_seeded_rolling_join_gaps_do_not_compound_failed_pauses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Vary cohort completion, missed acknowledgements and retries on the worker clock."""
    from test_pool_join_safety import _slot

    mono = _Clock()
    worker = _worker(tmp_path, engine_state_fn=lambda: None, mono=mono, rolling_pool=True)
    worker._active_slots["one"] = _slot("one")
    rng = random.Random(573)
    interval = bs.DEFAULT_POOL_MIN_SWAP_INTERVAL_SECONDS

    def wait_for_cohort(timeout: float) -> bool:
        mono.now += min(cohort, timeout)
        return cohort <= timeout and acknowledged

    monkeypatch.setattr(worker.fair_queue, "wait_for_resumed_requests", wait_for_cohort)
    for _ in range(2_000):
        elapsed = rng.random() * interval
        cohort = rng.random() * (interval + 60)
        acknowledged = rng.random() > 0.1
        worker._last_join_succeeded = rng.random() > 0.1
        last = mono()
        mono.now += elapsed
        worker._wait_for_join_gap(last)
        gap = mono() - last
        assert 1 <= gap <= interval + 1e-6
        if not acknowledged or not worker._last_join_succeeded or elapsed + cohort >= interval:
            assert gap == pytest.approx(interval)
        else:
            assert elapsed + cohort <= gap + 1e-6 <= elapsed + cohort + 1 + 2e-6


@pytest.mark.parametrize("capacity", [4.0, "4", True, 5])
def test_rolling_worker_requires_integer_config(tmp_path: Path, capacity: Any) -> None:
    with pytest.raises(ValueError, match="rolling pool requires"):
        _worker(tmp_path, engine_state_fn=lambda: None, mono=_Clock(),
                rolling_pool=True, capacity_slots=capacity)
