"""The warm-pool join safety invariants, computed a second way.

The pause arithmetic here does not reuse the other test file's formulas: the real `_run_claim_swap` runs on a fake clock (chained claims,
every mix of failed quiesce, failed idle check, failed key window and success), the interval during which the fair queue really admitted
nothing is recorded, and the worst 900 s window is read off those intervals.
"""
from __future__ import annotations

import itertools
import os
import stat
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from gen_perimeter import batch_supervisor as bs
from gen_perimeter import serving
from test_pool_join_safety import IDLE_OK, NO_ANSWER, Clock, _NullProxy, _slot, make_join_worker
from test_pool_worker_resilience import _Proc

CLIENT_TIMEOUT_SECONDS = float(serving.SMOKE_TIMEOUT_SECONDS)

# What each kind of attempt costs at its LONGEST, as the real code can spend it (not as a constant list says):
QUIESCE_WAIT = bs.DEFAULT_POOL_QUIESCE_TIMEOUT_SECONDS - 1.0       # in-flight work drains just before the limit
IDLE_CHECK_WORST = bs.DEFAULT_POOL_ENGINE_IDLE_TIMEOUT_SECONDS + 5.0   # a last 5 s /metrics read that starts just inside the 10 s deadline
PROBE_LOCK_WAIT = bs.DEFAULT_POOL_HEALTH_PROBE_TIMEOUT_SECONDS
KEY_WINDOW = bs.DEFAULT_POOL_STOP_WATCHDOG_SECONDS


class _SlowLock:
    """The probe lock, as a join sees it when a probe is still running: acquiring it takes `wait` seconds of the fake clock."""

    def __init__(self, mono: Clock, wait: float) -> None:
        self._lock = threading.Lock()
        self._mono, self._wait = mono, wait

    def acquire(self, blocking: bool = True, timeout: float = -1) -> bool:
        if blocking:
            self._mono.now += self._wait
        return self._lock.acquire(blocking)

    def release(self) -> None:
        self._lock.release()

    def __enter__(self) -> "_SlowLock":
        self.acquire()
        return self

    def __exit__(self, *_a: Any) -> None:
        self.release()


def _worst_window(intervals: list[tuple[float, float]], client: float) -> float:
    starts = {s for s, _e in intervals} | {e - client for _s, e in intervals}
    best = 0.0
    for w0 in starts:
        w1 = w0 + client
        best = max(best, sum(max(0.0, min(e, w1) - max(s, w0)) for s, e in intervals))
    return best


def _run_chain(tmp_path: Path, name: str, outcomes: tuple[str, ...], claims: int = 3) -> tuple[list[tuple[float, float]], float]:
    """Run `claims` back-to-back claims against a worker with a person already running. `outcomes` is the fate of each attempt, in order:
    q = the quiesce times out, i = the idle check fails, w = the key window fails after the whole window, s = the join succeeds. After the
    list is used up every attempt succeeds. Returns the intervals in which the fair queue admitted nothing, and the elapsed fake time."""
    mono = Clock()
    start = mono.now
    todo = list(outcomes)
    cur: dict[str, str] = {"o": "s"}
    pauses: list[tuple[float, float]] = []
    open_at: list[float] = []

    def sleep(s: float) -> None:
        mono.now += s

    def phase1(**_kw: Any):
        if cur["o"] == "s":
            return 0, bytearray(32), {"release_state": "released"}
        mono.now += KEY_WINDOW
        return 1, bytearray(), {"release_state": "unreleased"}

    worker, claim = make_join_worker(
        tmp_path, name, engine_state_fn=lambda: dict(IDLE_OK), monotonic_fn=mono, sleep_fn=sleep, phase1_runner=phase1)
    worker._active_slots["someone"] = _slot("someone")
    worker._health_probe_lock = _SlowLock(mono, PROBE_LOCK_WAIT)                        # type: ignore[assignment]
    worker._commit_released_claim_slots = lambda **_kw: None                            # type: ignore[method-assign]
    real_quiesce, real_resume = worker.fair_queue.quiesce, worker.fair_queue.resume

    def quiesce(timeout_seconds: float = 0.0) -> bool:
        cur["o"] = todo.pop(0) if todo else "s"
        open_at.append(mono.now)
        if cur["o"] == "q":
            mono.now += bs.DEFAULT_POOL_QUIESCE_TIMEOUT_SECONDS
            pauses.append((open_at.pop(), mono.now))
            return False
        mono.now += QUIESCE_WAIT
        return real_quiesce(timeout_seconds=0.0)

    def resume() -> None:
        if open_at:
            pauses.append((open_at.pop(), mono.now))
        real_resume()

    def confirm_idle() -> bool:
        mono.now += IDLE_CHECK_WORST
        return cur["o"] != "i"

    worker.fair_queue.quiesce = quiesce                                                 # type: ignore[method-assign]
    worker.fair_queue.resume = resume                                                   # type: ignore[method-assign]
    worker._confirm_engine_idle_twice = confirm_idle                                    # type: ignore[method-assign]
    for n in range(claims):
        c = dict(claim, claim_id=f"c-{name}-{n}")
        worker._run_claim_swap(c)
    return pauses, mono.now - start


def test_in_no_sequence_of_failed_and_back_to_back_joins_can_one_request_see_two_pauses_or_outlive_its_client(tmp_path: Path):
    """Every mix of the four outcomes over the first five attempts of three back-to-back claims, on the real join code, recorded as the
    intervals in which the fair queue admitted nothing. The invariant is not a sum of pause inside a 900 s window (the gap between two pauses
    is time a request spends in the model server, and a window sum counts it twice): it is that in every sequence the gap between two
    consecutive pauses is longer than the longest normal request, so a request queued through one pause is in the model server before the
    next begins, and that one pause (the longest recorded), the stated queue-wait allowance and the longest request fit the client's timeout."""
    longest = bs.POOL_LONGEST_NORMAL_REQUEST_SECONDS
    allowance = 0.25 * CLIENT_TIMEOUT_SECONDS
    longest_pause, shortest_gap, worst_seq = 0.0, float("inf"), ()
    for i, seq in enumerate(itertools.product("qiws", repeat=5)):
        pauses, _elapsed = _run_chain(tmp_path, f"chain{i}", seq)
        assert pauses, seq
        longest_pause = max(longest_pause, max(e - s for s, e in pauses))
        for k in range(len(pauses) - 1):
            gap = pauses[k + 1][0] - pauses[k][1]
            if gap < shortest_gap:
                shortest_gap, worst_seq = gap, seq
    assert shortest_gap > longest, f"two pauses {shortest_gap:.0f} s apart (sequence {''.join(worst_seq)}): a request can see both"
    assert longest_pause + allowance + longest <= CLIENT_TIMEOUT_SECONDS, (
        f"one pause of {longest_pause:.0f} s, a queue wait of {allowance:.0f} s and a {longest:.0f} s request do not fit {CLIENT_TIMEOUT_SECONDS:.0f} s")


def test_a_pause_is_never_longer_than_the_constants_the_gaps_were_sized_for(tmp_path: Path):
    """The gap was sized from a 355 s longest pause (idle check 10 s). The real code can spend 15 s in the idle check (a 5 s /metrics read
    that begins at 9.9 s), so the longest pause is 360 s (the code counts it so now); every gap between two recorded pauses is longer than
    the longest normal request, which is what keeps a request to one pause."""
    pauses, _ = _run_chain(tmp_path, "longest", tuple("w" * 6))
    longest_seen = max(e - s for s, e in pauses)
    assert longest_seen <= QUIESCE_WAIT + IDLE_CHECK_WORST + PROBE_LOCK_WAIT + KEY_WINDOW + 1e-6
    gaps = [pauses[k + 1][0] - pauses[k][1] for k in range(len(pauses) - 1)]
    assert min(gaps) > bs.POOL_LONGEST_NORMAL_REQUEST_SECONDS, gaps


def test_a_join_that_fails_every_way_still_ends_inside_the_brokers_lease_less_the_reservation_latency(tmp_path: Path):
    """The broker's reservation lease is 1,800 s from the reservation. One claim, every outcome mix, taken at its longest, must end inside
    1,800 s less the latency the join budget assumes (150 s) plus the 5 s per attempt the budget's attempt cost leaves out."""
    lease = 1800.0
    worst = 0.0
    for i, seq in enumerate(itertools.product("qiw", repeat=3)):
        _p, elapsed = _run_chain(tmp_path, f"lease{i}", seq, claims=1)
        worst = max(worst, elapsed)
    assert worst <= lease - 100.0, worst


# ---- the health probe -------------------------------------------------------------------------------------------------------

def test_a_dead_model_server_is_drained_by_the_first_probe_tick_and_not_hidden_by_a_gated_tick(tmp_path: Path):
    mono = Clock()
    proc = _Proc()
    worker, _claim = make_join_worker(tmp_path, "dead", engine_state_fn=lambda: dict(IDLE_OK), monotonic_fn=mono)
    worker._vllm_proc = proc
    assert worker._health_probe_once() is True and worker.poisoned is False
    proc.rc = 1                                                 # the model server died
    worker._health_gate.clear()                                 # a key window is open at the tick: nothing is read, nothing is forgotten
    assert worker._health_probe_once() is False and worker.poisoned is False
    worker._health_gate.set()
    assert worker._health_probe_once() is True
    assert worker.poisoned is True and worker.drain_reason == "vllm_process_exited"
    assert bs.DEFAULT_POOL_HEALTH_PROBE_INTERVAL_SECONDS <= 15.0


def test_a_dead_model_server_drains_within_one_probe_interval_in_the_real_probe_thread(tmp_path: Path):
    proc = _Proc()
    worker, _claim = make_join_worker(
        tmp_path, "deadthread", engine_state_fn=lambda: dict(IDLE_OK), health_probe_interval_s=0.2)
    worker._vllm_proc = proc
    t = threading.Thread(target=worker._health_probe_loop, daemon=True)
    t.start()
    try:
        time.sleep(0.5)
        assert worker.poisoned is False
        died = time.monotonic()
        proc.rc = 139
        while time.monotonic() - died < 2.0 and not worker.poisoned:
            time.sleep(0.01)
        assert worker.poisoned is True
        assert time.monotonic() - died <= 0.2 + 0.5, "one probe interval plus scheduling slack"
    finally:
        worker._stop_threads.set()
        t.join(timeout=3.0)


def test_a_wedged_model_server_is_drained_once_its_failures_span_the_whole_span_even_with_failed_joins_in_between(tmp_path: Path):
    """A server that is alive and never answers: probes cost the probe timeout plus the tick. Failed join attempts (the idle check cannot be
    confirmed) must not end the span; the drain comes at the first probe whose failures span 300 s, and not before."""
    mono = Clock()
    worker, claim = make_join_worker(
        tmp_path, "wedged", engine_state_fn=lambda: dict(NO_ANSWER), monotonic_fn=mono, release_max_attempts=1,
        sleep_fn=lambda s: setattr(mono, "now", mono.now + s))        # the idle check waits on this clock (third review): its sleeps move it
    worker._vllm_proc = _Proc()
    first = mono.now
    cycle = bs.DEFAULT_POOL_HEALTH_PROBE_TIMEOUT_SECONDS + bs.DEFAULT_POOL_HEALTH_PROBE_INTERVAL_SECONDS
    span = bs.DEFAULT_POOL_HEALTH_FAILURE_SPAN_SECONDS
    n = 0
    while not worker.poisoned and n < 100:
        worker._health_probe_once()
        mono.now += bs.DEFAULT_POOL_HEALTH_PROBE_TIMEOUT_SECONDS          # the probe itself waited its timeout; _monotonic is read after it
        if n % 2 == 1 and not worker.poisoned:
            worker._run_claim_swap(claim)                        # a join in the middle: idle cannot be confirmed
            assert worker._health_failing_since == first or worker.poisoned, "a failed idle check is not an observation of a healthy server"
        mono.now += bs.DEFAULT_POOL_HEALTH_PROBE_INTERVAL_SECONDS
        n += 1
    assert worker.poisoned is True and worker.drain_reason == "vllm_health_probe_failed"
    drained_after = mono.now - first - bs.DEFAULT_POOL_HEALTH_PROBE_INTERVAL_SECONDS
    assert span <= drained_after <= span + 2 * cycle, drained_after


def test_a_successful_join_leaves_no_failure_span_behind(tmp_path: Path):
    mono = Clock()
    state = {"st": dict(NO_ANSWER)}

    def phase1(**_kw: Any):
        mono.now += 350.0
        return 0, bytearray(32), {"release_state": "released"}

    worker, claim = make_join_worker(
        tmp_path, "okjoin", engine_state_fn=lambda: dict(state["st"]), monotonic_fn=mono, phase1_runner=phase1, release_max_attempts=1)
    worker._commit_released_claim_slots = lambda **_kw: None            # type: ignore[method-assign]
    worker._vllm_proc = _Proc()
    assert worker._health_probe_once() is True
    state["st"] = dict(IDLE_OK)
    assert worker._run_claim_swap(claim) is True
    assert worker._health_failing_since is None and worker._consecutive_health_failures == 0
    state["st"] = dict(NO_ANSWER)
    assert worker._health_probe_once() is True
    assert worker.poisoned is False


# ---- the seal subprocess -------------------------------------------------------------------------------------------------

def test_a_poisoned_vm_does_not_start_a_seal_subprocess_after_the_drain_has_taken_its_snapshot(tmp_path: Path, monkeypatch):
    """The drain kills the seal process that exists when it runs. An extraction that finishes a moment later reaches `_run_pool_seal_for_slot`
    on a VM that is already poisoned (a tracer, a dead model server) and would start a seal that holds the signing seed, seals and uploads,
    with nothing left that will kill it. A poisoned worker must refuse to start one."""
    marker = tmp_path / "seal-started"
    stub = tmp_path / "seal-stub"
    stub.write_text(f"#!/bin/sh\ntouch {marker}\nexec sleep 30\n", encoding="utf-8")
    stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
    worker, _claim = make_join_worker(tmp_path, "latesea", engine_state_fn=lambda: dict(IDLE_OK), seal_status_timeout_s=0.5)
    worker._scheduler_transport = None
    worker._metadata_transport = None
    monkeypatch.setattr(bs.sys, "executable", str(stub))
    worker._trigger_poison_drain("poison_tracer_detected")
    slot = _slot("latesea")
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    with pytest.raises(bs.BatchSupervisorError):
        worker._run_pool_seal_for_slot(slot, out_dir)
    time.sleep(0.3)
    assert not marker.exists(), "a seal subprocess was started on a poisoned VM"
