"""Warm-pool join safety.

1. A join ends the health probe's failure span, so a miss before it and one miss after it are not "300 s of continuous failure".
2. A queued request's own 900 s client timer keeps running through every pause; the worst cumulative pause one request can see
   across retried and back-to-back joins, plus the longest normal request, stays inside it.
3. A join never starts an attempt that cannot finish before the broker's reservation lease runs out.
4. A request whose client already gave up is not dispatched to the model server after a pause.
5. A poison drain also kills the seal subprocess, and the seal status read has a deadline.
6. The health probe thread cannot die: the failure span is reset only under the probe lock, read once into a local, and the loop survives
   an unexpected exception without swallowing a poison decision.
7. The idle confirmation reads the worker's injected clock, ends in at most idle timeout + one /metrics call, and the join budget counts that.
8. The pause arithmetic is the real invariant (gap longer than the longest request, one pause per request, worst life inside 900 s), not
   a window sum that counts the gap twice.
9. Every seal path, seams included, refuses to start on a poisoned worker.
"""
from __future__ import annotations

import os
import signal
import socket
import stat
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from gen_perimeter import batch_supervisor as bs
from gen_perimeter import serving
from tee_platform.core.crypto import generate_x25519_keypair
from tee_platform.perimeter.vllm import GlobalFairQueue, JobScopedVLLMProxy
from test_pool_worker_bprime import (
    BROKER_EPOCH_1,
    NOW,
    _MiniSignedPoolBroker,
    _make_encrypted_bundle,
    _setup_mock_weights,
)

CLIENT_TIMEOUT_SECONDS = float(serving.SMOKE_TIMEOUT_SECONDS)

IDLE_OK = {"num_requests_running": 0, "num_requests_waiting": 0, "prefix_cache_queries": 0.0, "ok": True}
NO_ANSWER = {"num_requests_running": -1, "num_requests_waiting": -1, "prefix_cache_queries": 0.0, "ok": False}


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def advance(mono: Clock):
    """A sleep that moves the fake clock, for code that waits on the worker's injected clock (the idle confirmation)."""
    def _sleep(seconds: float) -> None:
        mono.now += seconds
    return _sleep


def make_join_worker(tmp_path: Path, name: str, **kw: Any) -> tuple[bs.PoolWorker, dict[str, Any]]:
    """A pool worker and a real, signed claim for one person, so `_run_claim_swap` runs end to end with injected seams."""
    rm_path, w_dir, w_hash = _setup_mock_weights(tmp_path)
    broker = _MiniSignedPoolBroker(weights_hash=w_hash)
    b_key, ct, man_sha = _make_encrypted_bundle("Joiner")
    _, exp_pub = generate_x25519_keypair()
    spec = [{
        "job_id": f"job-{name}", "tenant_id": "55" * 32, "grant_id": f"grant-{name}", "grant_digest": "66" * 32, "seq": 1,
        "prev_manifest_hash": None, "input_manifest_sha256": man_sha, "b_key": b_key, "ct": ct, "exp_pub": exp_pub,
    }]
    batch_doc, _, _ = broker.build_batch_doc(batch_id=f"batch-{name}", attempt_id=f"att-{name}", jobs_spec=spec)

    def _sched(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/worker/batch"):
            return httpx.Response(200, json=batch_doc)
        if req.url.path.endswith("/worker/bundles/b0"):
            return httpx.Response(200, content=ct)
        return httpx.Response(200, json={"ok": True, "rollover_requested": False, "should_drain": False, "drain_reason": None})

    args: dict[str, Any] = {
        "worker_id": f"w-{name}",
        "scheduler_url": "https://sched.local",
        "pool_root_dir": tmp_path / f"pw_{name}",
        "runtime_manifest_path": rm_path,
        "weights_dir": w_dir,
        "metadata_transport": httpx.MockTransport(lambda _r: httpx.Response(200, text="tok")),
        "scheduler_transport": httpx.MockTransport(_sched),
        "vllm_http_transport": httpx.MockTransport(lambda _r: httpx.Response(200, json={"data": []})),
        "verify_stopped_fn": lambda _ex, _tr: True,
        "fail_closed_hardening": False,
        "engine_idle_timeout_s": 0.05,
        "engine_idle_sample_delay_s": 0.01,
        "sleep_fn": lambda _s: None,
        "clock": lambda: float(NOW),
    }
    args.update(kw)
    worker = bs.PoolWorker(**args)
    worker._cached_runtime = bs._load_runtime_once(rm_path, w_dir)
    worker.pinned_broker_epoch = BROKER_EPOCH_1
    worker.pool_root.mkdir(parents=True, exist_ok=True)
    worker.jobs_root.mkdir(parents=True, exist_ok=True)
    claim = {"claim_id": f"c-{name}", "batch_id": f"batch-{name}", "attempt_id": f"att-{name}", "job_ids": [f"job-{name}"], "vm_mode": "shared_pool"}
    return worker, claim


def _failed_phase1(**_kw: Any) -> tuple[int, bytearray, dict[str, Any]]:
    return 1, bytearray(), {"release_state": "unreleased"}


# ---- 1. the health failure span ends at a join ----------------------------------------------------------------------------

def test_confirming_the_engine_idle_ends_the_health_failure_span(tmp_path: Path):
    """Two consecutive `/metrics` answers are two observations of a healthy server: whatever span of failed probes came before them is over."""
    mono = Clock()
    worker, _claim = make_join_worker(tmp_path, "span1", engine_state_fn=lambda: dict(IDLE_OK), monotonic_fn=mono)
    worker._health_failing_since = 700.0
    worker._consecutive_health_failures = 6
    assert worker._confirm_engine_idle_twice() is True
    assert worker._health_failing_since is None
    assert worker._consecutive_health_failures == 0


def test_a_failed_idle_confirmation_does_not_end_the_span(tmp_path: Path):
    mono = Clock()
    busy = {"num_requests_running": 2, "num_requests_waiting": 0, "prefix_cache_queries": 0.0, "ok": True}
    worker, _claim = make_join_worker(tmp_path, "span2", engine_state_fn=lambda: dict(busy), monotonic_fn=mono, sleep_fn=advance(mono))
    worker._health_failing_since = 700.0
    worker._consecutive_health_failures = 6
    assert worker._confirm_engine_idle_twice() is False
    assert worker._health_failing_since == 700.0 and worker._consecutive_health_failures == 6


def test_the_key_window_starts_with_no_failure_span_even_if_a_probe_missed_just_before_it(tmp_path: Path):
    """A probe that was still running when the join asked for the probe lock can finish with a miss after the idle confirmation. The window
    ends that span too, under the lock, so no span survives into the key window."""
    mono = Clock()
    seen: dict[str, Any] = {}
    box: dict[str, Any] = {}

    def phase1(**_kw: Any):
        w = box["worker"]
        seen["since"], seen["n"] = w._health_failing_since, w._consecutive_health_failures
        return 1, bytearray(), {"release_state": "unreleased"}

    worker, claim = make_join_worker(
        tmp_path, "span3", engine_state_fn=lambda: dict(IDLE_OK), monotonic_fn=mono, phase1_runner=phase1, release_max_attempts=1)
    box["worker"] = worker

    def confirm_then_a_late_miss() -> bool:
        worker._health_failing_since = 900.0          # the probe that was running finished with a miss after the confirmation
        worker._consecutive_health_failures = 4
        return True

    worker._confirm_engine_idle_twice = confirm_then_a_late_miss          # type: ignore[method-assign]
    assert worker._run_claim_swap(claim) is False
    assert seen == {"since": None, "n": 0}


def test_a_join_does_not_leave_a_stale_span_that_one_later_miss_turns_into_a_poison_drain(tmp_path: Path):
    mono = Clock()
    state = {"st": dict(NO_ANSWER)}

    def phase1(**_kw: Any):
        mono.now += 350.0                              # the whole pause, as the probe clock sees it
        return 1, bytearray(), {"release_state": "unreleased"}

    class _Alive:
        def poll(self) -> None:
            return None

    worker, claim = make_join_worker(
        tmp_path, "span4", engine_state_fn=lambda: dict(state["st"]), monotonic_fn=mono, phase1_runner=phase1, release_max_attempts=1)
    worker._vllm_proc = _Alive()
    assert worker._health_probe_once() is True                       # one miss under load: the span starts at 1000
    state["st"] = dict(IDLE_OK)
    assert worker._run_claim_swap(claim) is False             # the join: idle confirmed, key window, resumed
    state["st"] = dict(NO_ANSWER)
    assert worker._health_probe_once() is True                       # the server is still catching up: one more miss, 350 s after the first
    assert worker.poisoned is False, "a join must end the span; one miss after it is not 300 s of continuous failure"


# ---- 1b. the health probe thread cannot die -------------------------------------------------------------------------------

class _Alive:
    def poll(self) -> None:
        return None


class _Dead:
    def poll(self) -> int:
        return 139


class _Ticks:
    """Stands in for the stop event of the probe loop: `wait` returns False (run another tick) `n` times, then True (stop). Drives the real
    `_health_probe_loop` on the test's own thread, tick by tick, with no sleeping."""

    def __init__(self, n: int) -> None:
        self.n = n

    def wait(self, _timeout: float | None = None) -> bool:
        if self.n <= 0:
            return True
        self.n -= 1
        return False

    def is_set(self) -> bool:
        return self.n <= 0

    def set(self) -> None:
        self.n = 0


def test_a_reset_of_the_span_between_the_probes_check_and_its_subtraction_cannot_raise(tmp_path: Path):
    """The old probe read `_health_failing_since` twice (is it None? then now - it). The clock read between the two is where a reset from
    another thread lands; the injected clock drives exactly that interleaving."""
    box: dict[str, Any] = {}
    calls = {"n": 0}

    def mono() -> float:
        calls["n"] += 1
        if calls["n"] == 2:                      # the read between the None check and the subtraction
            box["worker"]._health_failing_since = None
        return 1000.0 + calls["n"]

    worker, _claim = make_join_worker(tmp_path, "race1", engine_state_fn=lambda: dict(NO_ANSWER), monotonic_fn=mono)
    box["worker"] = worker
    worker._vllm_proc = _Alive()
    worker._health_failing_since = 900.0         # an earlier miss, 100 s ago: the check sees a value, and the span is not yet 300 s
    assert worker._health_probe_once() is True   # TypeError ("float - None") before the fix
    assert worker.poisoned is False


def test_the_idle_confirmation_does_not_touch_the_span_while_a_probe_holds_the_probe_lock(tmp_path: Path):
    """The span belongs to the probe lock. A probe that is running (it holds the lock) must not have its span reset from under it by the
    idle confirmation, and the confirmation must not wait for the probe (that wait would lengthen the pause)."""
    mono = Clock()
    worker, _claim = make_join_worker(tmp_path, "race2", engine_state_fn=lambda: dict(IDLE_OK), monotonic_fn=mono, sleep_fn=advance(mono))
    worker._health_failing_since = 700.0
    worker._consecutive_health_failures = 6
    with worker._health_probe_lock:              # a probe is in the middle of its read
        assert worker._confirm_engine_idle_twice() is True
        assert worker._health_failing_since == 700.0 and worker._consecutive_health_failures == 6
    # the key window (which takes the lock itself) is the authority in that case, and is tested above; with the lock free it resets here
    assert worker._confirm_engine_idle_twice() is True
    assert worker._health_failing_since is None and worker._consecutive_health_failures == 0


def test_the_probe_thread_survives_an_unexpected_error_and_still_drains_a_dead_model_server_on_the_next_tick(tmp_path: Path, caplog):
    secret = "message text that must never reach a log"
    answers = {"n": 0}

    def engine() -> dict[str, Any]:
        answers["n"] += 1
        if answers["n"] == 1:
            raise RuntimeError(secret)
        return dict(IDLE_OK)

    worker, _claim = make_join_worker(tmp_path, "survive", engine_state_fn=engine, health_probe_interval_s=15.0)
    worker._vllm_proc = _Alive()
    worker._stop_threads = _Ticks(2)             # type: ignore[assignment]
    with caplog.at_level("ERROR"):
        worker._health_probe_loop()              # tick 1 raises, tick 2 answers: the loop is still running
    assert answers["n"] == 2
    assert worker._health_probe_errors == 1
    assert worker.poisoned is False
    assert secret not in caplog.text and "RuntimeError" in caplog.text, "the type is logged, never the message"
    assert worker._health_probe_lock.acquire(blocking=False), "an error inside a probe must release the probe lock"
    worker._health_probe_lock.release()
    worker._vllm_proc = _Dead()                  # the model server dies; the very next tick (one probe interval) must drain it
    worker._stop_threads = _Ticks(1)             # type: ignore[assignment]
    worker._health_probe_loop()
    assert worker.poisoned is True and worker.drain_reason == "vllm_process_exited"


def test_an_error_in_the_probe_never_swallows_a_poison_decision(tmp_path: Path):
    def engine() -> dict[str, Any]:
        raise RuntimeError("the metrics reader is broken")

    worker, _claim = make_join_worker(tmp_path, "nopass", engine_state_fn=engine)
    worker._vllm_proc = _Dead()                  # the process has exited: that is decided before /metrics is read
    worker._stop_threads = _Ticks(1)             # type: ignore[assignment]
    worker._health_probe_loop()
    assert worker.poisoned is True and worker.drain_reason == "vllm_process_exited"
    # and an exception raised by the drain itself is counted, not fatal to the loop (the next tick decides again: the process is still dead)
    worker2, _c = make_join_worker(tmp_path, "nopass2", engine_state_fn=lambda: dict(IDLE_OK))
    worker2._vllm_proc = _Dead()
    seen = {"n": 0}
    real = worker2._trigger_poison_drain

    def flaky_drain(reason: str) -> None:
        seen["n"] += 1
        if seen["n"] == 1:
            raise OSError("first attempt fails")
        real(reason)

    worker2._trigger_poison_drain = flaky_drain  # type: ignore[method-assign]
    worker2._stop_threads = _Ticks(2)            # type: ignore[assignment]
    worker2._health_probe_loop()
    assert worker2._health_probe_errors == 1 and worker2.poisoned is True


# ---- 1c. the idle confirmation reads the injected clock and is bounded ----------------------------------------------------

def test_the_idle_confirmation_waits_on_the_workers_clock_not_the_wall_clock(tmp_path: Path):
    mono = Clock()
    calls = {"n": 0}

    def busy() -> dict[str, Any]:
        calls["n"] += 1
        assert calls["n"] < 50, "the confirmation is waiting on the wall clock"
        return {"num_requests_running": 2, "num_requests_waiting": 0, "prefix_cache_queries": 0.0, "ok": True}

    def sleep(s: float) -> None:
        mono.now += 100.0                        # one sleep carries the fake clock far past the 10 s timeout

    worker, _claim = make_join_worker(tmp_path, "clock", engine_state_fn=busy, monotonic_fn=mono, sleep_fn=sleep,
                                      engine_idle_timeout_s=bs.DEFAULT_POOL_ENGINE_IDLE_TIMEOUT_SECONDS)
    assert worker._confirm_engine_idle_twice() is False
    assert calls["n"] == 1, calls


def test_the_idle_confirmation_ends_within_its_timeout_plus_one_metrics_call_even_when_every_answer_is_slow(tmp_path: Path):
    """An answer that starts just inside the 10 s deadline can take the 5 s /metrics timeout: 15 s. The first idle sample must not be
    followed by a second, unbounded one once the deadline has passed."""
    mono = Clock()
    start = mono.now
    seq = [True, False, True]                    # idle, busy, idle: then the deadline has passed with one sample in hand
    calls = {"n": 0}

    def engine() -> dict[str, Any]:
        calls["n"] += 1
        assert calls["n"] <= len(seq), "a fourth /metrics read after the deadline: the idle check is not bounded"
        mono.now += 4.9
        idle = seq[calls["n"] - 1]
        return {"num_requests_running": 0 if idle else 1, "num_requests_waiting": 0, "prefix_cache_queries": 0.0, "ok": True}

    worker, _claim = make_join_worker(tmp_path, "bound", engine_state_fn=engine, monotonic_fn=mono, sleep_fn=advance(mono),
                                      engine_idle_timeout_s=bs.DEFAULT_POOL_ENGINE_IDLE_TIMEOUT_SECONDS)
    assert worker._confirm_engine_idle_twice() is False
    assert mono.now - start <= bs.DEFAULT_POOL_ENGINE_IDLE_TIMEOUT_SECONDS + bs.DEFAULT_POOL_ENGINE_IDLE_METRICS_TIMEOUT_SECONDS


def test_the_join_budget_counts_the_idle_check_at_its_true_worst_not_at_its_timeout(tmp_path: Path):
    """After one failed quiesce (300 s) and the 330 s backoff, another attempt at its true longest costs the 15 s pre-arm, the 300 s quiesce, the
    10 s idle timeout plus one 5 s /metrics call, the 30 s probe lock wait and the 15 s key window: 375 s (the budget used to count 370)."""
    first = bs.DEFAULT_POOL_QUIESCE_TIMEOUT_SECONDS
    backoff = bs.DEFAULT_POOL_QUIESCE_BACKOFF_SECONDS[0]
    true_attempt = (bs.POOL_PREARM_READY_TIMEOUT_SECONDS + bs.DEFAULT_POOL_QUIESCE_TIMEOUT_SECONDS + bs.DEFAULT_POOL_ENGINE_IDLE_TIMEOUT_SECONDS
                    + bs.DEFAULT_POOL_ENGINE_IDLE_METRICS_TIMEOUT_SECONDS + bs.DEFAULT_POOL_HEALTH_PROBE_TIMEOUT_SECONDS
                    + bs.DEFAULT_POOL_STOP_WATCHDOG_SECONDS)
    assert true_attempt == 375.0
    edge = first + backoff + true_attempt
    refused, _e, _ok = _run_failing_quiesce_join(tmp_path, "edge-a", swapped_just_before=False, join_budget_s=edge - 3.0)
    allowed, _e2, _ok2 = _run_failing_quiesce_join(tmp_path, "edge-b", swapped_just_before=False, join_budget_s=edge)
    assert refused == 1, "a budget 3 s short of the true worst attempt must not start it"
    assert allowed == 2


# ---- 2. the pauses one queued request can see ---------------------------------------------------------------------------

def _longest_single_pause() -> float:
    """Quiesce + the idle check at its true worst (the idle timeout plus one /metrics call that starts just inside it) + a probe that holds
    its lock when the window is asked for + the key window: 300 + 15 + 30 + 15 = 360 s."""
    return (bs.DEFAULT_POOL_QUIESCE_TIMEOUT_SECONDS + bs.DEFAULT_POOL_ENGINE_IDLE_TIMEOUT_SECONDS
            + bs.DEFAULT_POOL_ENGINE_IDLE_METRICS_TIMEOUT_SECONDS
            + bs.DEFAULT_POOL_HEALTH_PROBE_TIMEOUT_SECONDS + bs.DEFAULT_POOL_STOP_WATCHDOG_SECONDS)


def _shortest_gap_between_two_pauses() -> float:
    """After a pause ends (a failed quiesce, a failed idle check, a failed or successful key window), the next pause of the same worker starts no
    sooner than this: a retry inside one claim waits its quiesce backoff (the first ones, up to the last attempt), and every pause, failed or not,
    stamps the minimum swap interval that the next join, retried or from the next claim, waits before it quiesces (the phase 1 retry backoffs of
    10 to 60 s are shorter and are covered by it)."""
    backoffs = bs.DEFAULT_POOL_QUIESCE_BACKOFF_SECONDS[: max(1, bs.DEFAULT_POOL_RELEASE_MAX_ATTEMPTS - 1)]
    return min(min(backoffs), bs.DEFAULT_POOL_MIN_SWAP_INTERVAL_SECONDS)


def pauses_one_request_can_see(gap: float, longest_request: float) -> int:
    """A request that is queued when pause 1 ends enters the model server within one wave of requests (each at most `longest_request`, the
    wave it queued behind) and is then in flight, where a pause waits for it instead of holding it. If the gap to the next pause is longer than
    that wave, the request is in the model server before pause 2 begins: it sees one pause. If not, pause 2 can catch it still queued."""
    return 1 if gap > longest_request else 2


# What one request's life can hold, said once. The 900 s client timer starts when the request is sent and runs through every pause (only the
# fair queue's wait clock is paused). A request is queued when a pause begins (or arrives during it), waits it out (at most the longest pause),
# waits behind the wave of requests that was queued ahead of it, and then runs (at most the longest normal request). It does not see a second
# pause, because the gap between pauses is longer than the wave ahead of it (above). The queue wait after the pause is an ALLOWANCE, not a
# bound: the share of the client's budget left for ordinary queueing, a quarter of it (the same quarter test_pool_worker_resilience.py keeps
# free). The one case it does not cover (a request at the back of a second wave behind 112 requests that all run the full 300 s) is below.
QUEUE_WAIT_ALLOWANCE_SECONDS = 0.25 * CLIENT_TIMEOUT_SECONDS


def worst_request_life(pause: float, queue_wait: float, longest_request: float) -> float:
    return pause + queue_wait + longest_request


def test_a_request_sees_at_most_one_pause_because_the_gap_between_pauses_is_longer_than_the_longest_request():
    """The invariant, from the constants. The gap between two pauses (330 s) is longer than the longest normal request (300 s, an assumption
    until the first live run measures it), so the queued wave is in the model server during the gap and pause 2 waits for it there. The
    allowance for the wait behind that wave must also fit inside the gap, or pause 2 could begin with the request still queued."""
    longest_request = bs.POOL_LONGEST_NORMAL_REQUEST_SECONDS
    gap = _shortest_gap_between_two_pauses()
    assert gap == 330.0 and longest_request == 300.0
    assert pauses_one_request_can_see(gap, longest_request) == 1
    assert QUEUE_WAIT_ALLOWANCE_SECONDS < gap
    # the gaps these constants were (30, 60, 120 s) let pause 2 begin while the request was still queued: two pauses, 355 + 60 + 355 = 770 s
    assert pauses_one_request_can_see(30.0, longest_request) == 2
    assert pauses_one_request_can_see(60.0, longest_request) == 2


def test_the_worst_a_request_sees_is_one_pause_plus_its_queue_wait_plus_its_run_and_it_is_inside_the_clients_timeout():
    """Not `570 s of pause + 300 s`: two pauses 330 s apart cannot both be in one request's life, and the gap is time the request spends in the
    model server, not pause. The life is one longest pause (360 s: quiesce 300, idle check 15, probe lock 30... as `_longest_single_pause`
    counts it), a queue wait of at most the stated allowance (225 s), and the longest normal request (300 s): 885 s of 900 s."""
    pause = _longest_single_pause()
    assert pause == 360.0
    assert pauses_one_request_can_see(_shortest_gap_between_two_pauses(), bs.POOL_LONGEST_NORMAL_REQUEST_SECONDS) == 1
    worst = worst_request_life(pause, QUEUE_WAIT_ALLOWANCE_SECONDS, bs.POOL_LONGEST_NORMAL_REQUEST_SECONDS)
    assert worst == 885.0
    assert worst <= CLIENT_TIMEOUT_SECONDS, f"a request can spend {worst:.0f} s of a {CLIENT_TIMEOUT_SECONDS:.0f} s timeout"
    # the most queue wait this pause and this longest request leave
    assert CLIENT_TIMEOUT_SECONDS - pause - bs.POOL_LONGEST_NORMAL_REQUEST_SECONDS == 240.0


def test_the_one_case_the_queue_wait_allowance_does_not_cover_is_stated_not_hidden():
    """A request at the back of a second wave, queued behind 112 requests that all run the full 300 s, waits 300 s (not 225 s) after a full 360 s
    pause: 960 s, 60 s over the 900 s timeout. It needs a 360 s pause (a request in flight for the whole 300 s quiesce) and a whole wave at its
    maximum at once; nothing measured says it happens. The fix, if the first live run shows it does, is a smaller quiesce window (225 s, the
    least that keeps the 0.75 rule: a 285 s pause, 885 s) or a longer client timeout. When this test fails because a constant was changed so
    that this case now closes, change it to assert that and delete the allowance wording in the README."""
    full_wave = worst_request_life(_longest_single_pause(), bs.POOL_LONGEST_NORMAL_REQUEST_SECONDS, bs.POOL_LONGEST_NORMAL_REQUEST_SECONDS)
    assert full_wave == 960.0
    assert full_wave > CLIENT_TIMEOUT_SECONDS


def test_every_pause_stamps_the_minimum_swap_interval_so_a_rejected_claim_cannot_be_followed_at_once_by_another_pause(tmp_path: Path):
    """A failed quiesce is a pause too (admissions stop for the whole window). Without a stamp, the claim the scheduler hands out next could
    quiesce again within seconds."""
    mono = Clock()
    worker, claim = make_join_worker(
        tmp_path, "stamp", engine_state_fn=lambda: dict(IDLE_OK), monotonic_fn=mono, release_max_attempts=1, phase1_runner=_failed_phase1)
    worker._active_slots["someone"] = object()                           # a person is running: there are requests to protect
    worker.fair_queue.quiesce = lambda timeout_seconds=0.0: False        # type: ignore[method-assign]
    assert worker._last_non_idle_swap_mono is None
    assert worker._run_claim_swap(claim) is False
    assert worker._last_non_idle_swap_mono is not None


# ---- 3. a join never starts an attempt the lease cannot cover -----------------------------------------------------------

def _run_failing_quiesce_join(tmp_path: Path, name: str, *, swapped_just_before: bool, join_budget_s: float | None = None) -> tuple[int, float, bool]:
    """A join whose every quiesce times out, on a fake clock that the quiesce and the sleeps advance by the real constants."""
    mono = Clock()
    start = mono.now
    sleeps: list[float] = []

    def sleep(s: float) -> None:
        sleeps.append(s)
        mono.now += s

    extra: dict[str, Any] = {} if join_budget_s is None else {"join_budget_s": join_budget_s}
    worker, claim = make_join_worker(tmp_path, name, engine_state_fn=lambda: dict(IDLE_OK), monotonic_fn=mono, sleep_fn=sleep,
                                     phase1_runner=_failed_phase1, engine_idle_timeout_s=bs.DEFAULT_POOL_ENGINE_IDLE_TIMEOUT_SECONDS, **extra)
    quiesces: list[float] = []

    def failing_quiesce(timeout_seconds: float = 0.0) -> bool:
        quiesces.append(mono.now - start)
        mono.now += worker._quiesce_timeout_s
        return False

    worker.fair_queue.quiesce = failing_quiesce            # type: ignore[method-assign]
    if swapped_just_before:
        worker._active_slots["someone"] = object()
        worker._last_non_idle_swap_mono = mono()
    ok = worker._run_claim_swap(claim)
    return len(quiesces), mono.now - start, ok


def test_a_join_stops_retrying_when_the_next_attempt_could_not_finish_inside_its_budget(tmp_path: Path):
    attempt_cost = bs.POOL_PREARM_READY_TIMEOUT_SECONDS + _longest_single_pause()
    # nobody was swapped just before: three attempts of a full quiesce each fit
    n, elapsed, ok = _run_failing_quiesce_join(tmp_path, "budget-a", swapped_just_before=False)
    assert ok is False and n == bs.DEFAULT_POOL_RELEASE_MAX_ATTEMPTS
    assert elapsed <= bs.DEFAULT_POOL_JOIN_BUDGET_SECONDS
    # a join right behind another swap first waits the minimum interval; the third attempt would run past the budget, so it is not started
    n2, elapsed2, ok2 = _run_failing_quiesce_join(tmp_path, "budget-b", swapped_just_before=True)
    assert ok2 is False and n2 == 2, (n2, elapsed2)
    assert elapsed2 + bs.DEFAULT_POOL_QUIESCE_BACKOFF_SECONDS[1] + attempt_cost > bs.DEFAULT_POOL_JOIN_BUDGET_SECONDS
    assert elapsed2 <= bs.DEFAULT_POOL_JOIN_BUDGET_SECONDS


# ---- 4. a request whose client is gone is not dispatched ---------------------------------------------------------------

def test_a_request_whose_client_gave_up_while_it_was_queued_is_not_sent_to_the_model_server(tmp_path: Path):
    hits: list[bytes] = []

    def upstream(req: httpx.Request) -> httpx.Response:
        hits.append(req.content)
        return httpx.Response(200, json={"choices": [{"message": {"content": "{}"}}]})

    q = GlobalFairQueue(max_global_in_flight=4, min_floor=1)
    proxy = JobScopedVLLMProxy(
        job_id="job-zombie", socket_path=tmp_path / "z.sock", upstream_transport=httpx.MockTransport(upstream), global_fair_queue=q)
    proxy.start()
    try:
        assert q.quiesce(timeout_seconds=1.0) is True                      # a join: the queue admits nothing
        body = b'{"model":"adapter_a","messages":[{"role":"user","content":"hi"}]}'
        req = (b"POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: "
               + str(len(body)).encode() + b"\r\n\r\n" + body)
        gone = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        gone.connect(str(proxy.socket_path))
        gone.sendall(req)
        time.sleep(0.3)                                                    # the handler has read it and waits in the queue
        gone.close()                                                       # the client's 900 s ran out: it hangs up
        time.sleep(0.2)
        # a second client that is still waiting
        live = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        live.connect(str(proxy.socket_path))
        live.sendall(req)
        time.sleep(0.3)
        q.resume()                                                         # the pause ends
        live.settimeout(5.0)
        answer = live.recv(65536)
        live.close()
        assert answer.startswith(b"HTTP/1.1 200")
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and proxy.dropped_gone_clients < 1:
            time.sleep(0.05)
        assert len(hits) == 1, "only the client that is still there reaches the model server"
        assert proxy.dropped_gone_clients == 1
        assert "dropped_gone_clients" not in proxy.usage_snapshot(), "the sealed telemetry keys are unchanged"
    finally:
        proxy.close()


# ---- 5. a poison drain also kills the seal process, and the seal status read has a deadline ------------------------------

class _NullProxy:
    def close(self, **_kw: Any) -> None:
        pass


def _slot(name: str) -> bs._ActivePoolSlot:
    return bs._ActivePoolSlot(
        job_id=f"job-{name}", batch_id=f"batch-{name}", attempt_id=f"att-{name}", tenant_id="55" * 32, item={"job_id": f"job-{name}"},
        sealer_context={}, seed_buf=bytearray(32), proxy=_NullProxy())          # type: ignore[arg-type]


def test_a_poison_drain_kills_the_seal_process_group_as_well_as_the_extract_process(tmp_path: Path):
    worker, _claim = make_join_worker(tmp_path, "poison", engine_state_fn=lambda: dict(IDLE_OK))
    slot = _slot("poison")
    seal = subprocess.Popen(["sleep", "60"], start_new_session=True)
    extract = subprocess.Popen(["sleep", "60"], start_new_session=True)
    slot.seal_pid = seal.pid
    slot.extract_pid = extract.pid
    worker._active_slots[slot.job_id] = slot
    try:
        worker._abort_active_slots_on_poison()
        assert extract.wait(timeout=5.0) == -signal.SIGKILL
        assert seal.wait(timeout=5.0) == -signal.SIGKILL, "the seal subprocess holds the signing seed; a poisoned VM must not leave it running"
    finally:
        for p in (seal, extract):
            if p.poll() is None:
                p.kill()
                p.wait()


def test_the_seal_status_read_has_a_deadline_and_kills_a_seal_process_that_never_answers(tmp_path: Path, monkeypatch):
    stub = tmp_path / "silent-seal"
    stub.write_text("#!/bin/sh\nexec sleep 60\n", encoding="utf-8")
    stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
    worker, _claim = make_join_worker(tmp_path, "sealtimeout", engine_state_fn=lambda: dict(IDLE_OK), seal_status_timeout_s=0.5)
    worker._scheduler_transport = None                    # the production path: an isolated --seal-job subprocess
    worker._metadata_transport = None
    monkeypatch.setattr(bs.sys, "executable", str(stub))
    slot = _slot("sealtimeout")
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    started = time.monotonic()
    with pytest.raises(bs.BatchSupervisorError, match="worker_seal_failed"):
        worker._run_pool_seal_for_slot(slot, out_dir)
    assert time.monotonic() - started < 10.0
    assert slot.seal_pid is None


def test_the_seal_status_deadline_default_is_the_phase_3_seeded_bound():
    assert bs.DEFAULT_POOL_SEAL_STATUS_TIMEOUT_SECONDS == bs.DEFAULT_PHASE3_SEEDED_TIMEOUT_SECONDS == 1800.0


# ---- 6. the seal seams refuse a poisoned worker like the subprocess path does ---------------------------------------------

def test_every_seal_path_refuses_to_start_on_a_poisoned_worker(tmp_path: Path, monkeypatch):
    ran: list[str] = []

    def runner(**_kw: Any) -> dict[str, Any]:
        ran.append("runner")
        return {}

    worker, _claim = make_join_worker(tmp_path, "sealseam", engine_state_fn=lambda: dict(IDLE_OK), seal_runner=runner)
    worker._trigger_poison_drain("poison_tracer_detected")
    out_dir = tmp_path / "out-seam"
    out_dir.mkdir()
    with pytest.raises(bs.BatchSupervisorError):
        worker._run_pool_seal_for_slot(_slot("sealseam"), out_dir)       # the runner seam
    assert ran == []
    worker._seal_runner = None
    sealed: list[str] = []
    monkeypatch.setattr(bs, "_seal_and_commit_job", lambda **_kw: sealed.append("sealed") or {})
    with pytest.raises(bs.BatchSupervisorError):
        worker._run_pool_seal_for_slot(_slot("sealseam"), out_dir)       # the in-process transport seam (the worker has a scheduler transport)
    assert sealed == []
