"""Concurrency of the shared batch and the warm pool matches the single-tenant serving config.

The server exposes 128 sequences (`max_num_seqs`) and a job runs 96 workers (`DEFAULT_POOL_PER_JOB_WORKERS`). Every mode starts the same workers per person, and fairness between people is
the fair queue's job, not a smaller thread count: each active person is guaranteed `max_global // active` requests in flight, and a person who is
alone may use all of them. The constants below are derived, not chosen: a test fails when one moves without the others."""
from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest

from gen_perimeter import batch_supervisor as bs
from gen_perimeter import serving
from tee_platform.perimeter.vllm import GlobalFairQueue

WORKERS = bs.DEFAULT_POOL_PER_JOB_WORKERS
MAX_NUM_SEQS = int(serving.QWEN4_SERVING["max_num_seqs"])

# Sizing figures for one model request, for the arithmetic below: a typical one, and a long one.
TYPICAL_REQUEST_SECONDS = 10.0
LONG_REQUEST_SECONDS = 150.0
QUEUE_WAIT_ALLOWANCE_SECONDS = 0.25 * 900.0       # the quarter of the client's budget that test_pool_join_safety.py leaves for ordinary queueing


def test_the_pools_numbers_are_the_recipes():
    """The recipe is not published, so the numbers are stated here; a test in the closed repository ties both to it."""
    assert (WORKERS, MAX_NUM_SEQS) == (96, 128)
    assert bs.DEFAULT_POOL_MAX_GLOBAL_IN_FLIGHT == MAX_NUM_SEQS - bs.POOL_ENGINE_RESERVE_SEQUENCES


def test_every_mode_runs_the_recipes_workers_per_person():
    for n_jobs in (1, 2, 3, 4):
        assert bs.shared_batch_concurrency(n_jobs)["per_job_workers"] == WORKERS, n_jobs


def test_the_global_cap_is_the_servers_sequences_minus_a_stated_reserve_for_requests_outside_the_fair_queue():
    """The health probe, the start-up smoke and the cache proof go straight to the engine; with fewer than max_num_seqs requests admitted by the fair
    queue they never wait behind a full engine (a probe that waited out its 30 s would count toward draining the VM and killing every build)."""
    seqs = MAX_NUM_SEQS
    assert bs.DEFAULT_POOL_MAX_GLOBAL_IN_FLIGHT == seqs - bs.POOL_ENGINE_RESERVE_SEQUENCES == 112
    assert 8 <= bs.POOL_ENGINE_RESERVE_SEQUENCES <= seqs // 4
    assert bs.DEFAULT_POOL_PER_JOB_WORKERS <= bs.DEFAULT_POOL_MAX_GLOBAL_IN_FLIGHT, "one person alone is never held below its workers"
    assert bs.shared_batch_concurrency(4)["max_global_in_flight"] == bs.DEFAULT_POOL_MAX_GLOBAL_IN_FLIGHT


def test_a_single_job_batch_has_no_fair_queue_and_the_proxy_is_as_wide_as_its_workers():
    one = bs.shared_batch_concurrency(1)
    assert (one["per_job_workers"], one["proxy_max_in_flight"], one["fair_queue"]) == (WORKERS, WORKERS, False)
    many = bs.shared_batch_concurrency(2)
    assert (many["proxy_max_in_flight"], many["fair_queue"]) == (bs.DEFAULT_POOL_MAX_GLOBAL_IN_FLIGHT, True)


def test_the_pools_fair_queue_and_proxies_are_built_from_the_same_numbers():
    src = Path(bs.__file__).read_text(encoding="utf-8")
    pool = src[src.index("class PoolWorker"):]
    assert "max_global_in_flight=DEFAULT_POOL_MAX_GLOBAL_IN_FLIGHT" in pool and "max_in_flight=DEFAULT_POOL_MAX_GLOBAL_IN_FLIGHT" in pool
    assert pool.count("DEFAULT_POOL_PER_JOB_WORKERS") >= 3, "the child's --per-job-workers, the owner config and the telemetry"
    assert "min_floor=DEFAULT_POOL_MIN_FLOOR" in pool


# ---- the queue wait of the crowded pool, from the typical request time -------------------------------------------------------------------------
def test_with_every_slot_busy_a_request_waits_a_fraction_of_the_join_safety_allowance():
    """Little's law: the people outstanding beyond the global cap wait for the cap to turn over, which it does `cap / mean request` times a second.
    Four people at 96 workers keep 384 requests outstanding against 112 slots: 272 queued, each waiting for 272 / (112 / 10 s) = 24 s. The join-safety
    allowance for that wait is 225 s; the result must hold with an eight-fold slower request."""
    outstanding = bs.DEFAULT_POOL_CAPACITY_SLOTS * bs.DEFAULT_POOL_PER_JOB_WORKERS
    queued = outstanding - bs.DEFAULT_POOL_MAX_GLOBAL_IN_FLIGHT
    wait = queued * TYPICAL_REQUEST_SECONDS / bs.DEFAULT_POOL_MAX_GLOBAL_IN_FLIGHT
    assert (outstanding, queued) == (384, 272) and round(wait) == 24
    assert wait * 8 <= QUEUE_WAIT_ALLOWANCE_SECONDS
    # the longest ordinary request the join-safety arithmetic assumes (300 s) covers a long one twice over
    assert bs.POOL_LONGEST_NORMAL_REQUEST_SECONDS >= 2 * LONG_REQUEST_SECONDS


# ---- fairness: behaviour of the real fair queue at the recipe's numbers ----------------------------------------------------------------------
class _Holder(threading.Thread):
    def __init__(self, queue: GlobalFairQueue, job: str) -> None:
        super().__init__(daemon=True)
        self.queue, self.job = queue, job
        self.in_slot, self.release = threading.Event(), threading.Event()

    def run(self) -> None:
        try:
            with self.queue.slot(self.job, timeout_seconds=60.0):
                self.in_slot.set()
                self.release.wait(60.0)
        except Exception:      # a test that fails early leaves its holders to time out
            pass


def _until(predicate, seconds: float = 10.0) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


def _queue(jobs: list[str]) -> GlobalFairQueue:
    queue = GlobalFairQueue(max_global_in_flight=bs.DEFAULT_POOL_MAX_GLOBAL_IN_FLIGHT, min_floor=bs.DEFAULT_POOL_MIN_FLOOR)
    for job in jobs:
        queue.register(job)
    return queue


def _hold(queue: GlobalFairQueue, job: str, n: int) -> list[_Holder]:
    holders = [_Holder(queue, job) for _ in range(n)]
    for h in holders:
        h.start()
    return holders


def test_a_person_alone_on_a_warm_vm_runs_all_96_workers_at_once():
    queue = _queue(["a"])
    holders = _hold(queue, "a", WORKERS)
    try:
        assert _until(lambda: all(h.in_slot.is_set() for h in holders))
        assert queue.total_in_flight == WORKERS
    finally:
        for h in holders:
            h.release.set()


def test_a_newcomer_reaches_its_fair_share_as_the_incumbents_requests_finish_and_nobody_is_starved():
    """Person a is alone with 96 in flight; b, c and d join with 96 workers each. As a's requests finish, the freed slots go to whoever is under its
    share (112 // 4 = 28), so the four settle at 28 each, with the 112 slots all in use."""
    jobs = ["a", "b", "c", "d"]
    queue = _queue(jobs)
    a = _hold(queue, "a", WORKERS)
    assert _until(lambda: all(h.in_slot.is_set() for h in a))
    others = {job: _hold(queue, job, WORKERS) for job in jobs[1:]}
    everyone = a + [h for hs in others.values() for h in hs]
    try:
        assert _until(lambda: queue.total_in_flight == bs.DEFAULT_POOL_MAX_GLOBAL_IN_FLIGHT)
        for h in a[: WORKERS - 28]:
            h.release.set()
        share = bs.DEFAULT_POOL_MAX_GLOBAL_IN_FLIGHT // len(jobs)
        assert _until(lambda: all(queue._in_flight.get(job, 0) == share for job in jobs) and queue.total_in_flight == bs.DEFAULT_POOL_MAX_GLOBAL_IN_FLIGHT), (
            {job: queue._in_flight.get(job, 0) for job in jobs}, queue.total_in_flight)
        assert all(any(h.in_slot.is_set() for h in hs) for hs in others.values()), "every newcomer is running"
    finally:
        for h in everyone:
            h.release.set()


def test_two_people_split_the_pool_evenly_and_the_remainder_is_not_wasted():
    jobs = ["a", "b"]
    queue = _queue(jobs)
    a = _hold(queue, "a", WORKERS)
    assert _until(lambda: all(h.in_slot.is_set() for h in a))
    b = _hold(queue, "b", WORKERS)
    try:
        for h in a[: WORKERS - 56]:
            h.release.set()
        assert _until(lambda: queue._in_flight.get("a", 0) == 56 and queue._in_flight.get("b", 0) == 56)
        assert queue.total_in_flight == 112
    finally:
        for h in a + b:
            h.release.set()
