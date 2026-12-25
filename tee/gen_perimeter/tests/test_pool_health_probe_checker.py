"""More checks of the warm-pool health probe: time the probe did not observe is not failure time."""
from __future__ import annotations

from pathlib import Path

from gen_perimeter import batch_supervisor as bs
from test_pool_join_safety import IDLE_OK, make_join_worker
from test_pool_worker_resilience import _NO_ANSWER, _Clock, _Proc


def test_a_gap_in_probing_is_not_failure_time(tmp_path: Path):
    """A failure threshold expressed as CONTINUOUS FAILURE time. One miss just before a join, then one miss just after it, is two
    failed probes with no observation between them, yet the span measured from the first miss to the second is the whole pause and the VM
    would be poison-drained, killing every build. A server that is slow while it recovers from the SIGSTOP/SIGCONT of the key window is the
    case the longer threshold was meant to tolerate.

    Driven through the real join (`_run_claim_swap`): the idle confirmation and the start of the key window end the span."""
    mono = _Clock()
    state = {"st": dict(_NO_ANSWER)}

    def phase1(**_kw):
        mono.now += bs.DEFAULT_POOL_QUIESCE_TIMEOUT_SECONDS + 60.0        # the whole pause, as the probe clock sees it
        return 1, bytearray(), {"release_state": "unreleased"}

    worker, claim = make_join_worker(
        tmp_path, "gap", engine_state_fn=lambda: dict(state["st"]), monotonic_fn=mono, phase1_runner=phase1, release_max_attempts=1)
    worker._vllm_proc = _Proc()
    assert worker._health_probe_once() is True                       # one miss under load
    state["st"] = dict(IDLE_OK)                                       # the server answers while the join waits for it to go idle
    assert worker._run_claim_swap(claim) is False              # quiesce, idle confirmation, key window, resume
    state["st"] = dict(_NO_ANSWER)                                    # resumed; the server is still catching up and misses once more
    assert worker._health_probe_once() is True
    assert worker.poisoned is False, "two missed probes with a join between them are not 300 s of continuous failure"


def test_the_quiesce_window_is_long_enough_for_the_longest_normal_request_to_finish_and_that_fits_the_clients_timeout():
    """The window must let normal long requests finish. A request that starts the moment a join begins can run as long as the
    longest normal request (`POOL_LONGEST_NORMAL_REQUEST_SECONDS`, 300 s); a 240 s window fails the join on it, although the worker's own bound
    (pause + longest request <= 75 % of the 900 s client timeout) allows a 300 s window: 300 + 10 + 30 + 15 + 300 = 655 s <= 675 s, and a join
    can still make two full attempts, the second behind a swap, inside its budget (the lease clause was "three attempts fit 60 % of the broker's
    1,800 s lease" with backoffs of 30 s and 60 s; updated 2026-12-18 because the backoffs are now 330 s, which three full attempts cannot fit,
    so the lease is held by `DEFAULT_POOL_JOIN_BUDGET_SECONDS`, tested in test_pool_join_safety.py). So the window can be the longest request
    and every bound still holds."""
    longest = bs.POOL_LONGEST_NORMAL_REQUEST_SECONDS
    other = (bs.DEFAULT_POOL_ENGINE_IDLE_TIMEOUT_SECONDS + bs.DEFAULT_POOL_HEALTH_PROBE_TIMEOUT_SECONDS + bs.DEFAULT_POOL_STOP_WATCHDOG_SECONDS)
    assert longest + other + longest <= 0.75 * 900.0, "feasibility: a window equal to the longest request still fits the client's timeout"
    attempt = bs.POOL_PREARM_READY_TIMEOUT_SECONDS + longest + other
    assert (bs.DEFAULT_POOL_MIN_SWAP_INTERVAL_SECONDS + 2 * attempt + bs.DEFAULT_POOL_QUIESCE_BACKOFF_SECONDS[0]
            <= bs.DEFAULT_POOL_JOIN_BUDGET_SECONDS), "feasibility: and the join budget that holds the broker's lease: a swap wait, a failed attempt, a backoff, a second attempt"
    assert bs.DEFAULT_POOL_QUIESCE_TIMEOUT_SECONDS >= longest, (
        f"a {bs.DEFAULT_POOL_QUIESCE_TIMEOUT_SECONDS:.0f} s window fails the join when a {longest:.0f} s request is in flight at the start")
