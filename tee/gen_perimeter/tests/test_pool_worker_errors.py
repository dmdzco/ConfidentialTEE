"""What an error does to a warm-pool worker that other people are building on.

1. A lost key-release reply: the broker counted a release the worker never saw, so the worker's own `release_seq` may be one behind for the
   life of the VM and the broker would refuse everybody who joins later. The worker takes nobody new, lets the running builds finish and exits.
2. An error during a join is a failed attempt, not the end of the worker: everything stopped is resumed, the pre-armed child is gone, and the
   person goes back to the queue if no key can have been released.
3. A claim reply the worker cannot read is a failed poll; an idle worker puts up with a bounded number of them.
4. The scheduler learns how every claim ended, also when the calls that say so are lost, while the other people's builds go on.
5. Whatever ends the claim loop, heartbeats and the health probe go on until the last running build is done.

The live tests run the REAL key broker, scheduler, PoolWorker and phase 1 code in one process (`_live_pool_stack`). Process stops (`/proc`),
the model server and attestation are stubbed, as in the other pool tests: only a Linux VM can prove those.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
import types
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable

import httpx
import pytest

from gen_perimeter import batch_supervisor as bs
from gen_perimeter.runner import RunnerError
from test_pool_join_safety import IDLE_OK, Clock, advance, make_join_worker
from test_pool_worker_bprime import _live_pool_stack


def until(ready: Callable[[], Any], timeout: float = 20.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if ready():
            return True
        time.sleep(0.01)
    return False


class LivePool:
    """One pool VM (worker thread) with the real broker and scheduler. `reply(request, response)` may change or lose any reply the worker gets;
    a request for which `unreachable(request)` is true is never sent. A person named in `hold` builds until `let_finish(name)`."""

    def __init__(self, tmp_path: Path, *, hold: tuple[str, ...] = (), reply: Callable[..., httpx.Response] | None = None, **worker_kw: Any):
        self.mono = Clock()          # the broker's and the worker's clock: it moves only when the worker sleeps
        self.stack = stack = _live_pool_stack(tmp_path, people=4, monotonic_clock=self.mono)
        self.peer = stack.peer
        self.gates = {name: threading.Event() for name in hold}
        self.reply = reply
        self.unreachable: Callable[[httpx.Request], bool] = lambda _request: False
        self.calls: list[tuple[str, Any]] = []
        self.outcome: list[Any] = []
        rig = self

        class _Net(httpx.BaseTransport):
            def handle_request(self, request: httpx.Request) -> httpx.Response:
                rig.calls.append((request.url.path.rsplit("/", 1)[-1], request))
                if rig.unreachable(request):
                    raise httpx.ConnectError("no route", request=request)
                resp = stack.bridge.handle_request(request)
                return rig.reply(request, resp) if rig.reply is not None else resp

        self.net = _Net()

        def _extract(*, work_dir: Path, owner_config: Any, **_kw: Any) -> Any:
            gate = rig.gates.get(owner_config.owner_name)
            assert gate is None or gate.wait(60)
            out_dir = work_dir / "out"
            out_dir.mkdir(parents=True, exist_ok=True)
            (out_dir / "graph.db").write_bytes(b"DB")
            (out_dir / "graph-state.json").write_text("{}", encoding="utf-8")
            return types.SimpleNamespace(out_dir=out_dir)

        self.kw: dict[str, Any] = dict(
            scheduler_url="https://sched.local", pool_root_dir=tmp_path / "live_pool", runtime_manifest_path=stack.rm_path, weights_dir=stack.w_dir,
            metadata_transport=httpx.MockTransport(lambda _r: httpx.Response(200, text=stack.peer.worker_token)), scheduler_transport=self.net,
            vllm_http_transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"data": []})), run_extraction_fn=_extract,
            vllm_starter=lambda **_k: (None, None, {"model_family": "qwen4_multilora", "is_qwen4": True}),
            engine_state_fn=lambda: dict(IDLE_OK), verify_stopped_fn=lambda _ex, _tr: True, orphan_sweep_fn=lambda _ex: [],
            phase1_runner=lambda **k: stack.phase1(transport=self.net, **k), fail_closed_hardening=False, engine_idle_sample_delay_s=0.0,
            claim_poll_interval_s=0.01, heartbeat_interval_s=0.05, health_probe_interval_s=0.05, monotonic_fn=self.mono,
            sleep_fn=advance(self.mono), clock=stack.clock)
        self.kw.update(worker_kw)

    def park(self, name: str) -> str:
        return self.stack.submit_and_park(name)

    def job(self, name: str) -> dict[str, Any]:
        return self.peer.job(self.stack.tenant_info[name]["job_id"])

    def start(self) -> bs.PoolWorker:
        self.worker = bs.PoolWorker(worker_id=self.peer.worker_id(), **self.kw)

        def _run() -> None:
            try:
                self.outcome.append(self.worker.run())
            except BaseException as exc:  # noqa: BLE001
                self.outcome.append(exc)

        self.thread = threading.Thread(target=_run, daemon=True)
        self.thread.start()
        return self.worker

    def start_with(self, name: str) -> bs.PoolWorker:
        """Start the VM with `name` building on it."""
        jid = self.park(name)
        worker = self.start()
        assert until(lambda: jid in worker._active_slots)
        return worker

    def let_finish(self, name: str) -> None:
        self.gates[name].set()

    def count(self, route: str) -> int:
        return sum(1 for r, _ in list(self.calls) if r == route)

    def sent(self, route: str, field: str) -> list[Any]:
        """`field` of every request the worker made to `route`."""
        return [json.loads(req.content)[field] for r, req in list(self.calls) if r == route]

    def heartbeats_go_on(self) -> bool:
        seen = self.count("heartbeat")
        return until(lambda: self.count("heartbeat") >= seen + 3, 5.0)

    def close(self) -> None:
        for gate in self.gates.values():
            gate.set()
        if hasattr(self, "worker"):
            self.worker._trigger_drain("test_end")
            self.thread.join(20)


@pytest.fixture
def live(tmp_path: Path):
    pools: list[LivePool] = []

    def _make(**kw: Any) -> LivePool:
        pools.append(LivePool(tmp_path, **kw))
        return pools[-1]

    yield _make
    for pool in pools:
        pool.close()


def _lose_release_replies(pool: LivePool, how_many: int) -> Callable[..., httpx.Response]:
    left = {"n": how_many}

    def _reply(request: httpx.Request, resp: httpx.Response) -> httpx.Response:
        if request.url.path.endswith("/worker/release") and resp.status_code == 200 and left["n"] > 0:
            left["n"] -= 1
            raise httpx.ReadTimeout("the reply was lost", request=request)
        return resp

    return _reply


# ---- 1. a lost key-release reply ------------------------------------------------------------------------------------------

def test_one_lost_release_reply_is_retried_in_time_while_someone_else_is_building(live):
    """Every timing constant is the shipped one. The retry comes after the join gap, and the broker must still accept it then."""
    pool = live(hold=("alice",))
    worker = pool.start_with("alice")
    pool.reply = _lose_release_replies(pool, 1)
    pool.park("bob")
    assert until(lambda: pool.job("bob")["status"] in ("completed", "failed"))
    assert pool.job("bob")["status"] == "completed", pool.job("bob").get("failure_code")
    assert worker.release_seq == 2 and worker.should_drain is False
    pool.reply = None
    pool.park("carol")
    assert until(lambda: pool.job("carol")["status"] in ("completed", "failed"))
    assert pool.job("carol")["status"] == "completed"


def test_people_who_wait_get_a_new_vm_while_a_worker_that_drains_by_itself_still_builds(live) -> None:
    """The worker says so in its heartbeat, and the scheduler stops counting its free slots."""
    from scheduler.core import Ctx
    from scheduler.reconcile import reconcile

    pool = live(hold=("alice",))
    worker = pool.start_with("alice")
    pool.reply = _lose_release_replies(pool, 99)
    pool.park("bob")
    assert until(lambda: pool.job("bob")["status"] == "failed")
    pool.reply = None
    assert until(lambda: worker.should_drain) and worker.drain_reason == "release_seq_unknown"
    pool.park("carol")
    assert pool.heartbeats_go_on()
    p = pool.peer
    reconcile(Ctx(replace(p.settings, max_workers=2), p.store, p.bundles, p.results, p.broker, p.launcher, None, p, pool.stack.clock))
    assert (pool.job("alice")["status"], pool.job("carol")["status"]) == ("running", "parked")
    assert len(p.launcher.created) == 2


def test_a_worker_that_lost_every_release_reply_takes_nobody_new_and_exits_after_the_running_builds(live):
    pool = live(hold=("alice",))
    worker = pool.start_with("alice")
    pool.reply = _lose_release_replies(pool, 99)
    pool.park("bob")
    assert until(lambda: pool.job("bob")["status"] == "failed")           # bob WAS released: that build is lost, as before
    pool.reply = None
    assert until(lambda: worker.should_drain)
    assert worker.drain_reason == "release_seq_unknown"
    pool.calls.clear()
    carol = pool.park("carol")
    assert pool.heartbeats_go_on()
    assert not any(pool.sent("claim", "free_slots")), "a draining worker asked for another person"
    assert pool.job("alice")["status"] == "running" and worker.poisoned is False
    pool.let_finish("alice")
    pool.thread.join(20)
    assert pool.outcome == [0]
    assert pool.job("alice")["status"] == "completed"
    # Carol was never handed to this VM: she waits for the fresh one, which the scheduler has already asked for.
    assert pool.peer.job(carol)["status"] == "parked"
    assert len(pool.peer.launcher.created) == 2


def test_a_release_request_that_was_never_sent_released_nothing(live):
    """The scheduler cannot be reached for a whole claim (all of its attempts). No key can be out, so the person builds later on the same VM."""
    pool = live(hold=("alice",))
    worker = pool.start_with("alice")
    left = {"n": bs.DEFAULT_POOL_RELEASE_MAX_ATTEMPTS}

    def _unreachable(request: httpx.Request) -> bool:
        if not request.url.path.endswith("/worker/release") or left["n"] == 0:
            return False
        left["n"] -= 1
        return True

    pool.unreachable = _unreachable
    pool.park("bob")
    assert until(lambda: pool.job("bob")["status"] in ("completed", "failed"))
    assert pool.job("bob")["status"] == "completed", pool.job("bob").get("failure_code")
    assert left["n"] == 0 and worker.should_drain is False and worker.release_seq == 2


@pytest.mark.parametrize("siblings", [True, False])
def test_an_outage_of_every_route_during_a_join_that_released_nothing_costs_nobody_a_build(live, siblings):
    """The scheduler is gone from the first release request until after the worker has said how the claim ended and asked for the next one.
    It never heard "unreleased", so the claim must not be acknowledged: it would fail the person."""
    pool = live(hold=("alice",))
    if siblings:
        pool.start_with("alice")
    outage = {"on": False, "over": False}
    lost: list[str] = []

    def _unreachable(request: httpx.Request) -> bool:
        route = request.url.path.rsplit("/", 1)[-1]
        outage["on"] = outage["on"] or (route == "release" and not outage["over"])
        if not outage["on"]:
            return False
        lost.append(route)
        if route == "claim":
            outage.update(on=False, over=True)
        return True

    pool.unreachable = _unreachable
    pool.park("bob")
    if not siblings:
        pool.start()
    assert until(lambda: pool.job("bob")["status"] in ("completed", "failed"))
    assert {"release", "slot-done", "complete", "claim"} <= set(lost)
    assert pool.job("bob")["status"] == "completed", pool.job("bob").get("failure_code")
    assert pool.job("bob").get("claim_failures", 0) == 0 and pool.worker.should_drain is False


def test_a_person_refused_for_the_release_sequence_goes_back_to_the_queue(live):
    """The broker is ahead of the worker (an earlier reply was lost). It released nothing to this person, and no retry on this VM can succeed."""
    pool = live(hold=("alice",))
    worker = pool.start_with("alice")
    worker.release_seq += 7          # any number the broker does not expect: it answers 409 release_seq_not_monotonic
    pool.park("carol")
    assert until(lambda: worker.should_drain)
    assert worker.drain_reason == "release_seq_unknown"
    assert until(lambda: pool.job("carol")["status"] == "parked")
    assert pool.job("carol")["claim_failures"] == 1, "one refused claim is one failure, not one per pause"
    assert pool.count("release") == 2          # alice's and carol's: the refusal is not retried on this VM
    pool.let_finish("alice")
    pool.thread.join(20)
    assert pool.outcome == [0]
    assert pool.job("alice")["status"] == "completed" and pool.job("carol")["status"] == "parked"
    assert len(pool.peer.launcher.created) == 2


def test_a_batch_that_ended_while_the_broker_released_it_counts_as_released(live):
    """The scheduler answers 409 in its own words although the broker has released: the worker's sequence is behind from here on."""
    pool = live(hold=("alice",), release_max_attempts=1)
    worker = pool.start_with("alice")
    release, store = pool.peer.broker.release, pool.peer.store

    def _release_then_end(batch_id: str, body: dict[str, Any]) -> dict[str, Any]:
        out = release(batch_id, body)
        store.run(lambda txn: txn.set("batches", batch_id, {**txn.get("batches", batch_id), "status": "failed"}))
        return out

    pool.peer.broker.release = _release_then_end
    pool.park("bob")
    assert until(lambda: worker.should_drain)
    assert worker.drain_reason == "release_seq_unknown" and worker.release_seq == 1
    assert pool.count("release") == 2, "the next person must not be the one who finds out"
    assert pool.heartbeats_go_on() and pool.job("alice")["status"] == "running"


def test_a_person_whose_phase_1_was_cut_off_after_decrypting_can_use_the_retry(live):
    """Bob's phase 1 has decrypted his upload when it is killed. The broker releases once more; his encrypted upload must still be there."""
    pool = live(hold=("alice",))
    worker = pool.start_with("alice")
    assert not (worker.jobs_root / pool.stack.tenant_info["alice"]["job_id"] / "enc").exists(), "kept after the build had started"
    phase1, attempts = worker._phase1_runner, []

    def _cut_off_once(**kw: Any) -> tuple[int, bytearray, dict[str, Any]]:
        out = phase1(**kw)
        attempts.append(out[2].get("phase1_failures"))
        return (-9, bytearray(), {}) if len(attempts) == 1 else out

    worker._phase1_runner = _cut_off_once
    pool.park("bob")
    assert until(lambda: pool.job("bob")["status"] in ("completed", "failed"))
    assert attempts == [{}, {}]
    assert pool.job("bob")["status"] == "completed", pool.job("bob").get("failure_code")
    assert worker.should_drain is False


# ---- 1b. what the parent concludes from the phase 1 child -----------------------------------------------------------------

def _record_scheduler(worker: bs.PoolWorker) -> list[tuple[str, dict[str, Any]]]:
    """Record what the worker tells the scheduler about the claim."""
    said: list[tuple[str, dict[str, Any]]] = []
    call = worker._scheduler_call

    def _spy(method: str, path: str, **kw: Any) -> httpx.Response:
        if method == "POST":
            said.append((path.rsplit("/", 1)[-1], dict(kw.get("json_body") or {})))
        return call(method, path, **kw)

    worker._scheduler_call = _spy          # type: ignore[method-assign]
    return said


def _outcomes(said: list[tuple[str, dict[str, Any]]]) -> tuple[list[str], list[str]]:
    return [b["outcome"] for r, b in said if r == "slot-done"], [b["release_state"] for r, b in said if r == "complete"]


def _assert_world_runs(worker: bs.PoolWorker) -> None:
    assert worker.fair_queue.is_quiesced is False
    assert worker._health_gate.is_set()
    assert worker._health_probe_lock.acquire(blocking=False), "the health probe lock is still held"
    worker._health_probe_lock.release()
    assert worker._phase == "ready"
    assert not [p.name for p in worker.jobs_root.iterdir()], "the claim left files behind"


_CHILD = """
import os, signal, sys
ready, go, ipc = (int(a) for a in sys.argv[1:4])
os.write(ready, b"R")
assert os.read(go, 1) == b"G"
{act}
"""


def _fake_child(monkeypatch: pytest.MonkeyPatch, act: str) -> list[subprocess.Popen]:
    """Replace the phase 1 child by a tiny real process that keeps the pipe protocol and then does `act`."""
    children: list[subprocess.Popen] = []
    popen = subprocess.Popen

    def _popen(cmd: list[str], **kw: Any) -> subprocess.Popen:
        if "--phase1-pool-release" in cmd:
            fds = [cmd[cmd.index(flag) + 1] for flag in ("--ready-out-fd", "--go-in-fd", "--ipc-out-fd")]
            cmd = [sys.executable, "-S", "-c", _CHILD.format(act=act), *fds]
        children.append(popen(cmd, **kw))
        return children[-1]

    monkeypatch.setattr(bs.subprocess, "Popen", _popen)
    return children


@pytest.mark.parametrize("act, released, drains", [
    ("sys.exit(1)", False, False),                                                          # phase 1 says: nothing was released
    ("sys.exit(int({seq}))", False, True),                                                  # the broker refused the sequence
    ("sys.exit(int({unknown}))", True, True),                                               # the reply was lost
    ("sys.exit(int({mode}))", True, True),                                                  # released, and refused by the worker
    ("sys.exit(0)", True, True),                                                            # says released, but its seed and metadata never came
    ("os.kill(os.getpid(), signal.SIGKILL)", True, True),                                   # killed (memory) after GO: nobody can tell
])
def test_the_state_of_a_claim_follows_what_the_phase_1_child_could_have_done(tmp_path, monkeypatch, act, released, drains):
    act = act.format(seq=getattr(bs, "PHASE1_RELEASE_SEQ_EXIT_CODE", 90), unknown=bs.PHASE1_UNKNOWN_STATE_EXIT_CODE, mode=bs.PHASE1_MODE_MISMATCH_EXIT_CODE)
    children = _fake_child(monkeypatch, act)
    worker, claim = make_join_worker(tmp_path, "child", engine_state_fn=lambda: dict(IDLE_OK), release_max_attempts=1)
    said = _record_scheduler(worker)
    assert worker._run_claim_swap(claim) is False
    outcomes, states = _outcomes(said)
    assert outcomes == (["failed"] if released else ["unreleased"])
    assert (states != ["unreleased"]) is released
    assert worker.should_drain is drains and worker.drain_reason == ("release_seq_unknown" if drains else None)
    assert worker.poisoned is False
    assert len(children) == 1 and children[0].poll() is not None
    _assert_world_runs(worker)


def test_a_watchdog_that_fires_before_go_released_nothing(tmp_path, monkeypatch):
    """The key window can run out while the processes are still being stopped. Phase 1 never got its GO, so no key can have been released."""
    _fake_child(monkeypatch, "sys.exit(0)")
    fired = threading.Event()

    def _slow_check(_ex: set[int], _tr: set[int]) -> bool:
        return fired.wait(5) or True

    worker, claim = make_join_worker(
        tmp_path, "early", engine_state_fn=lambda: dict(IDLE_OK), release_max_attempts=1, watchdog_timeout_s=0.05, verify_stopped_fn=_slow_check)
    resume = worker.fair_queue.resume
    worker.fair_queue.resume = lambda: (resume(), fired.set())          # type: ignore[method-assign]  # the watchdog resumed the world
    said = _record_scheduler(worker)
    assert worker._run_claim_swap(claim) is False
    assert _outcomes(said) == (["unreleased"], ["unreleased"])
    assert worker.should_drain is False
    _assert_world_runs(worker)


def _phase1_against(stack: types.SimpleNamespace, pool: LivePool, change: Callable[[httpx.Response], httpx.Response]):
    """The worker's prework for the parked person, then the real phase 1 with `change` applied to the scheduler's release reply."""
    def _reply(request: httpx.Request, resp: httpx.Response) -> httpx.Response:
        return change(resp) if request.url.path.endswith("/worker/release") else resp

    pool.reply = _reply
    seen: list[tuple[int, dict[str, Any]]] = []

    def _phase1(**kw: Any) -> tuple[int, bytearray, dict[str, Any]]:
        try:
            rc, seed, meta = stack.phase1(transport=pool.net, **kw)
        except Exception as exc:  # noqa: BLE001  # the real child would exit 1 with a traceback
            rc, seed, meta = 1, bytearray(), {"raised": type(exc).__name__}
        seen.append((rc, meta))
        return rc, seed, meta

    pool.kw["phase1_runner"] = _phase1
    return seen


@pytest.mark.parametrize("change", [
    lambda r: httpx.Response(200, content=b"<html>proxy page</html>"),
    lambda r: httpx.Response(200, json={k: v for k, v in r.json().items() if k != "batch_header"}),
    lambda r: httpx.Response(200, json={**r.json(), "batch_header_signature_b64": "AAAA"}),
], ids=["not-json", "field-missing", "bad-signature"])
def test_phase_1_reports_unknown_when_the_release_reply_cannot_be_used(live, change):
    """The broker has released by the time a bad 200 arrives, so phase 1 must not exit as if it had not."""
    pool = live(release_max_attempts=1)
    seen = _phase1_against(pool.stack, pool, change)
    pool.park("alice")
    worker = pool.start()
    assert until(lambda: pool.outcome)
    assert seen[0][0] == bs.PHASE1_UNKNOWN_STATE_EXIT_CODE and seen[0][1]["release_state"] == "unknown"
    assert worker.drain_reason == "release_seq_unknown" and pool.outcome == [0]


# ---- 2. an error during a join --------------------------------------------------------------------------------------------

def _open_fds() -> int:
    return len(os.listdir("/dev/fd"))


def test_a_prearmed_child_that_is_never_ready_is_a_failed_attempt(tmp_path, monkeypatch):
    children = _fake_child(monkeypatch, "")
    monkeypatch.setattr(sys.modules[__name__], "_CHILD", "import time\ntime.sleep(60)\n")
    monkeypatch.setattr(bs, "POOL_PREARM_READY_TIMEOUT_SECONDS", 0.05)
    worker, claim = make_join_worker(tmp_path, "prearm", engine_state_fn=lambda: dict(IDLE_OK), monotonic_fn=Clock())
    said = _record_scheduler(worker)
    before = _open_fds()
    assert worker._run_claim_swap(claim) is False
    assert _outcomes(said) == (["unreleased"], ["unreleased"])
    assert worker.should_drain is False and worker.poisoned is False and worker.ack_claim_id == claim["claim_id"]
    assert len(children) == bs.DEFAULT_POOL_RELEASE_MAX_ATTEMPTS and all(c.poll() is not None for c in children)
    assert _open_fds() == before
    _assert_world_runs(worker)


def _raise(kind: Any = None, *_a: Any, **_k: Any) -> Any:
    raise (OSError if kind is OSError else RuntimeError)("unexpected")


@pytest.mark.parametrize("where", ["state file", "pipe", "spawn", "quiesce", "idle check", "process check", "stop"])
def test_an_error_before_a_release_is_a_failed_attempt_and_everything_runs_again(tmp_path, monkeypatch, where):
    children = _fake_child(monkeypatch, "sys.exit(1)")
    worker, claim = make_join_worker(tmp_path, "early", engine_state_fn=lambda: dict(IDLE_OK), monotonic_fn=Clock())
    if where == "state file":
        write = bs.write_private_bytes
        monkeypatch.setattr(bs, "write_private_bytes", lambda p, d: _raise() if ".poolstate" in p.name else write(p, d))
    elif where == "pipe":
        pipe, calls = os.pipe, []
        monkeypatch.setattr(bs.os, "pipe", lambda: (calls.append(1), _raise(OSError) if len(calls) % 2 == 0 else pipe())[1])
    elif where == "spawn":
        monkeypatch.setattr(bs.subprocess, "Popen", _raise)
    elif where == "quiesce":
        monkeypatch.setattr(worker.fair_queue, "quiesce", _raise)
    elif where == "idle check":
        worker._engine_state_fn = _raise
    elif where == "process check":
        worker._verify_stopped_fn = _raise
    else:
        monkeypatch.setattr(worker, "_collect_tainted_pgids_and_pids", _raise)
    said = _record_scheduler(worker)
    before = _open_fds()
    assert worker._run_claim_swap(claim) is False
    assert _outcomes(said) == (["unreleased"], ["unreleased"])
    assert worker.should_drain is False and worker.poisoned is False and worker.ack_claim_id == claim["claim_id"]
    assert all(c.poll() is not None for c in children)
    assert _open_fds() == before
    _assert_world_runs(worker)


def test_a_full_disk_when_the_join_starts_does_not_end_the_worker(tmp_path, monkeypatch):
    worker, claim = make_join_worker(tmp_path, "disk", engine_state_fn=lambda: dict(IDLE_OK), monotonic_fn=Clock())
    write = bs.write_private_bytes
    monkeypatch.setattr(bs, "write_private_bytes", lambda p, d: _raise() if ".prework" in p.name else write(p, d))
    said = _record_scheduler(worker)
    assert worker._run_claim_swap(claim) is False
    assert _outcomes(said) == (["unreleased"], ["unreleased"]) and worker.should_drain is False
    _assert_world_runs(worker)


def test_a_failed_prearm_leaves_the_running_build_alone_and_the_next_claim_works(live):
    pool = live(hold=("alice",), release_max_attempts=1)
    worker = pool.start_with("alice")
    engine, failures = worker._engine_state_fn, []

    def _break_once() -> dict[str, Any]:
        if not failures and worker.fair_queue.is_quiesced:
            failures.append(1)
            raise RuntimeError("unexpected")
        return engine()

    worker._engine_state_fn = _break_once
    pool.park("bob")
    assert until(lambda: pool.job("bob")["status"] in ("completed", "failed"))
    assert failures and pool.job("bob")["status"] == "completed", "the second claim of the same person works"
    assert pool.job("bob")["claim_failures"] == 1 and worker.should_drain is False
    assert pool.heartbeats_go_on() and pool.job("alice")["status"] == "running"


def test_a_pause_that_ended_in_an_error_counts_for_the_join_gap(live):
    """Alice's requests were held, so the next pause must wait out the whole gap, as after any other failed attempt."""
    pool = live(hold=("alice",))
    worker = pool.start_with("alice")
    engine, starts, ends = worker._engine_state_fn, [], []
    quiesce, resume = worker.fair_queue.quiesce, worker.fair_queue.resume
    worker.fair_queue.quiesce = lambda **k: (starts.append(pool.mono.now), quiesce(**k))[1]          # type: ignore[method-assign]
    worker.fair_queue.resume = lambda: (ends.append(pool.mono.now), resume())[1]                     # type: ignore[method-assign]

    def _break_once() -> dict[str, Any]:
        if len(starts) == 1 and worker.fair_queue.is_quiesced:
            raise RuntimeError("unexpected")
        return engine()

    worker._engine_state_fn = _break_once
    pool.park("bob")
    assert until(lambda: pool.job("bob")["status"] in ("completed", "failed"))
    assert len(starts) == 2 and starts[1] - ends[0] >= bs.DEFAULT_POOL_MIN_SWAP_INTERVAL_SECONDS, (starts, ends)


@pytest.mark.parametrize("fault", ["spawn", "never ready", "process check"])
def test_a_vm_that_can_never_start_phase_1_is_replaced_before_it_fails_anybody(live, monkeypatch, fault):
    """The scheduler fails a person at the third failed claim. A VM that cannot join people must be gone before that."""
    popen = subprocess.Popen

    def _popen(cmd: list[str], **kw: Any) -> subprocess.Popen:
        if "--phase1-pool-release" in cmd:
            if fault == "spawn":
                raise BlockingIOError(35, "Resource temporarily unavailable")
            cmd = ["/bin/sh", "-c", "exec sleep 60"]
        return popen(cmd, **kw)

    monkeypatch.setattr(bs.subprocess, "Popen", _popen)
    monkeypatch.setattr(bs, "POOL_PREARM_READY_TIMEOUT_SECONDS", 0.05)
    pool = live(**({"verify_stopped_fn": lambda _ex, _tr: False} if fault == "process check" else {"phase1_runner": None}))
    bob = pool.park("bob")
    worker = pool.start()
    pool.thread.join(20)
    assert pool.outcome == [0] and worker.drain_reason == "join_setup_failed"
    assert pool.count("release") == 0
    assert pool.peer.job(bob)["status"] == "parked" and pool.peer.job(bob)["claim_failures"] == bs.DEFAULT_POOL_MAX_BROKEN_CLAIMS
    assert len(pool.peer.launcher.created) == 2


def test_only_claims_in_a_row_that_never_reached_phase_1_drain_the_worker(tmp_path, monkeypatch):
    _fake_child(monkeypatch, "sys.exit(1)")
    stops = {"ok": False}
    worker, claim = make_join_worker(
        tmp_path, "row", engine_state_fn=lambda: dict(IDLE_OK), monotonic_fn=Clock(), verify_stopped_fn=lambda _ex, _tr: stops["ok"])
    for ok, drains in ((False, False), (True, False), (False, False), (False, True)):
        stops["ok"] = ok
        assert worker._run_claim_swap(claim) is False
        assert worker.should_drain is drains
    assert worker.drain_reason == "join_setup_failed" and worker.poisoned is False
    _assert_world_runs(worker)


def test_an_error_after_the_release_fails_that_person_and_drains(live, monkeypatch):
    """The proxy of the released build cannot start. The key is out, so the person's build is over; the others finish and the VM is replaced."""
    pool = live(hold=("alice",))
    worker = pool.start_with("alice")
    monkeypatch.setattr(bs._JobScopedVLLMProxy, "start", _raise)
    bob = pool.park("bob")
    assert until(lambda: pool.job("bob")["status"] == "failed")
    assert until(lambda: worker.should_drain)
    assert worker.drain_reason == "slot_start_failed" and worker.poisoned is False
    assert until(lambda: not (worker.jobs_root / bob).exists()), "the decrypted input stayed on disk"
    assert set(worker._active_slots) == {pool.stack.tenant_info["alice"]["job_id"]}
    assert pool.heartbeats_go_on()
    pool.let_finish("alice")
    pool.thread.join(20)
    assert pool.outcome == [0] and pool.job("alice")["status"] == "completed"


def test_a_commit_that_raises_fails_the_released_person_at_once_and_drains(live, monkeypatch):
    pool = live(hold=("alice",))
    worker = pool.start_with("alice")
    monkeypatch.setattr(bs.PoolWorker, "_commit_released_claim_slots", _raise)
    bob = pool.park("bob")
    assert until(lambda: worker.should_drain)
    assert worker.drain_reason == "release_seq_unknown"
    assert until(lambda: pool.peer.job(bob)["status"] == "failed", 5.0)
    assert until(lambda: not (worker.jobs_root / bob).exists(), 5.0), "the decrypted input stayed on disk"
    assert pool.heartbeats_go_on() and pool.job("alice")["status"] == "running"
    pool.let_finish("alice")
    pool.thread.join(20)
    assert pool.outcome == [0] and pool.job("alice")["status"] == "completed"


def test_one_build_that_cannot_start_does_not_stop_the_others_of_its_claim(live, monkeypatch):
    pool = live()
    bob, carol = pool.park("bob"), pool.park("carol")
    start = bs._JobScopedVLLMProxy.start
    monkeypatch.setattr(bs._JobScopedVLLMProxy, "start", lambda self: _raise() if self.job_id == bob else start(self))
    worker = pool.start()
    pool.thread.join(20)
    assert pool.outcome == [0] and worker.drain_reason == "slot_start_failed"
    assert pool.count("release") == 1, "both people were in one claim"
    assert pool.peer.job(bob)["status"] == "failed" and pool.peer.job(carol)["status"] == "completed"
    assert pool.count("complete") == 1


# ---- 3. a claim reply the worker cannot read ------------------------------------------------------------------------------

GOOD_CLAIM = {"action": "run_claim", "claim_id": "c", "batch_id": "b", "attempt_id": "a", "job_ids": ["j"], "vm_mode": "shared_pool"}
MALFORMED = {
    "html": b"<html>proxy page</html>", "empty": b"", "list": b"[]", "null": b"null", "string": b'"run_claim"', "binary": b"\xff\xfe\x00",
    "action": {"action": 5}, "deadline": {"action": "wait", "vm_deadline_unix": "soon"}, "deadline-bool": {"action": "wait", "vm_deadline_unix": True},
    "poll-text": {"action": "wait", "poll_after_seconds": "x"}, "poll-nan": b'{"action": "wait", "poll_after_seconds": NaN}',
    "poll-list": {"action": "wait", "poll_after_seconds": [1]}, "poll-negative": {"action": "wait", "poll_after_seconds": -1},
    "poll-huge": {"action": "wait", "poll_after_seconds": 10 ** 400}, "deadline-huge": {"action": "wait", "vm_deadline_unix": 10 ** 400},
    "drain-reason": {"action": "drain", "drain_reason": {"a": 1}},
    "no-ids": {"action": "run_claim"}, "claim-id": {**GOOD_CLAIM, "claim_id": None}, "batch-id": {**GOOD_CLAIM, "batch_id": 7},
    "attempt-id": {**GOOD_CLAIM, "attempt_id": "../x"}, "jobs-text": {**GOOD_CLAIM, "job_ids": "job"}, "jobs-number": {**GOOD_CLAIM, "job_ids": 3},
    "jobs-mixed": {**GOOD_CLAIM, "job_ids": ["j", None]}, "jobs-null": {**GOOD_CLAIM, "job_ids": None}, "jobs-empty": {**GOOD_CLAIM, "job_ids": []},
    "jobs-twice": {**GOOD_CLAIM, "job_ids": ["j", "j"]},
}


def _change_claims(change: Callable[[dict[str, Any]], None], *, times: int) -> Callable[..., httpx.Response]:
    """A scheduler that alters the first `times` claims it hands out."""
    left = {"n": times}

    def _reply(request: httpx.Request, resp: httpx.Response) -> httpx.Response:
        if left["n"] and request.url.path.endswith("/claim") and b"run_claim" in resp.content:
            left["n"] -= 1
            doc = resp.json()
            change(doc)
            return httpx.Response(200, json=doc)
        return resp

    return _reply


def test_a_claim_that_does_not_name_a_job_the_broker_signed_never_reaches_the_key_window(live):
    """The worker wipes and reports the jobs a claim names. With another name in it, bob's decrypted upload could stay on the shared disk."""
    pool = live(hold=("alice",))
    worker = pool.start_with("alice")
    pool.reply = _change_claims(lambda doc: doc.update(job_ids=["decoy"]), times=1)
    left_behind: list[bool] = []
    fetch = worker._scheduler_call

    def _spy(method: str, path: str, **kw: Any) -> httpx.Response:
        if path.endswith("/worker/complete"):
            left_behind.append((worker.jobs_root / pool.stack.tenant_info["bob"]["job_id"]).exists())
        return fetch(method, path, **kw)

    worker._scheduler_call = _spy          # type: ignore[method-assign]
    pool.park("bob")
    assert until(lambda: pool.job("bob")["status"] in ("completed", "failed"))
    assert pool.job("bob")["status"] == "completed" and pool.job("bob")["claim_failures"] == 1, "refused once, then built from an honest claim"
    assert left_behind[0] is False and pool.count("release") == 2          # alice's, and bob's second claim
    assert worker.should_drain is False


def test_an_old_batch_under_another_name_does_not_wipe_the_running_build(live):
    """The scheduler hands out alice's own batch again and names somebody else. Refused; the folder alice builds in is not touched."""
    pool = live(hold=("alice",))
    worker = pool.start_with("alice")
    slot = next(iter(worker._active_slots.values()))
    state = worker.jobs_root / slot.job_id / "job_state.json"
    assert state.exists()
    pool.reply = _change_claims(lambda doc: doc.update(batch_id=slot.batch_id, attempt_id=slot.attempt_id, job_ids=["decoy"]), times=1)
    pool.park("bob")
    assert until(lambda: "complete" in [r for r, _ in pool.calls])
    assert state.exists() and worker.poisoned is False
    assert pool.count("release") == 1


def test_malformed_claim_replies_are_failed_polls_and_the_claim_is_then_delivered(live):
    """Alice is building. Each reply that hands over bob is unreadable in another way; the scheduler still holds his claim, and the first
    reply that can be read delivers it."""
    pool = live(hold=("alice",))
    worker = pool.start_with("alice")
    left, polls = list(MALFORMED.items()), []

    def _reply(request: httpx.Request, resp: httpx.Response) -> httpx.Response:
        if left and request.url.path.endswith("/claim") and b"run_claim" in resp.content:
            name, bad = left.pop(0)
            polls.append((name, time.monotonic()))
            return httpx.Response(200, content=bad if isinstance(bad, bytes) else json.dumps(bad).encode())
        return resp

    pool.reply = _reply
    pool.park("bob")
    assert until(lambda: pool.job("bob")["status"] in ("completed", "failed") or pool.outcome), polls[-1:]
    assert left == [] and pool.outcome == [], f"the worker did not ask again after {polls[-1][0]}"
    assert pool.job("bob")["status"] == "completed"
    assert pool.job("bob").get("claim_failures", 0) == 0
    spun = [name for (name, at), (_, later) in zip(polls, polls[1:]) if later - at < 0.04]          # a failed poll waits at least 0.05 s
    assert spun == []
    assert worker.should_drain is False and worker.poisoned is False
    assert pool.heartbeats_go_on() and pool.job("alice")["status"] == "running"


@pytest.mark.parametrize("bad", MALFORMED.values(), ids=MALFORMED.keys())
def test_a_claim_reply_with_a_field_the_worker_cannot_use_is_refused(bad):
    with pytest.raises((ValueError, OverflowError, bs.BatchSupervisorError, RunnerError)):
        bs.PoolWorker._read_claim_reply(httpx.Response(200, content=bad if isinstance(bad, bytes) else json.dumps(bad).encode()))


@pytest.mark.parametrize("good", [
    GOOD_CLAIM, {**GOOD_CLAIM, "job_ids": ["j", "k"], "vm_deadline_unix": 1_800_000_000}, {"action": "wait", "poll_after_seconds": 0.5}, {}, {"action": None},
    {"action": "drain", "drain_reason": None}, {"action": "something new", "poll_after_seconds": 5},
])
def test_a_claim_reply_the_worker_understood_before_is_still_read(good):
    assert bs.PoolWorker._read_claim_reply(httpx.Response(200, json=good)) == good


def test_a_deadline_no_clock_can_reach_in_a_heartbeat_reply_is_ignored(tmp_path):
    """Kept, it would raise in the claim loop and again while the worker waits for its running builds."""
    worker, _claim = make_join_worker(tmp_path, "heartbeat")
    before = worker.vm_deadline_unix
    replies = [{"vm_deadline_unix": 10 ** 400}, {"vm_deadline_unix": before + 60}]
    worker._scheduler_call = lambda *_a, **_k: httpx.Response(200, content=json.dumps(replies.pop(0)).encode())   # type: ignore[method-assign]
    worker._heartbeat_once()
    assert worker.vm_deadline_unix == before
    worker._heartbeat_once()
    assert worker.vm_deadline_unix == before + 60


def test_a_scheduler_that_never_sends_a_readable_claim_is_left_after_a_bounded_number_of_polls(live):
    """The scheduler hands the same pending claim out for ever. The worker gives up, so the person is queued again and a fresh VM is asked for."""
    pool = live(claim_poll_interval_s=0.005)
    pool.reply = lambda request, resp: httpx.Response(200, content=b"[]") if request.url.path.endswith("/claim") else resp
    pool.park("bob")
    worker = pool.start()
    assert until(lambda: pool.outcome)
    assert pool.outcome == [0] and worker.drain_reason == "claim_reply_malformed"
    assert pool.count("claim") == bs.DEFAULT_POOL_MAX_MALFORMED_CLAIMS
    assert pool.job("bob")["status"] == "parked"
    assert len(pool.peer.launcher.created) == 2


def test_unreadable_claim_replies_do_not_drain_a_worker_that_is_building(live, monkeypatch):
    """A draining worker would never take the claim that is waiting for it. While alice builds, bob's is delivered as soon as a reply can be read;
    once nobody builds, the worker does not wait for ever."""
    monkeypatch.setattr(bs, "DEFAULT_POOL_MAX_MALFORMED_CLAIMS", 3)
    pool = live(hold=("alice",))
    worker = pool.start_with("alice")
    fault = {"on": True}
    pool.reply = lambda request, resp: httpx.Response(200, content=b"<html>") if fault["on"] and request.url.path.endswith("/claim") else resp
    pool.park("bob")
    pool.calls.clear()
    assert until(lambda: pool.count("claim") >= 6)
    assert worker.should_drain is False
    fault["on"] = False
    assert until(lambda: pool.job("bob")["status"] in ("completed", "failed"))
    assert pool.job("bob")["status"] == "completed" and pool.job("bob").get("claim_failures", 0) == 0
    fault["on"] = True
    pool.let_finish("alice")
    pool.thread.join(20)
    assert pool.outcome == [0] and worker.drain_reason == "claim_reply_malformed"


# ---- 4. the scheduler learns how a claim ended, while the others still build -----------------------------------------------

def _lose_the_end_of_the_next_claim(pool: LivePool) -> dict[str, bool]:
    """From the next key release on, nothing the worker says about its claims arrives, until the returned switch is turned off."""
    lost, releases = {"on": True}, pool.count("release")
    pool.unreachable = lambda request: (lost["on"] and pool.count("release") > releases
                                        and request.url.path.endswith(("/slot-done", "/worker/complete", "/claim")))
    return lost


@pytest.mark.parametrize("answer, acknowledged", [(200, True), (409, True), (503, False), (None, False)])
def test_an_unreleased_claim_is_acknowledged_only_if_the_scheduler_answered(tmp_path, answer, acknowledged):
    """Any answer settles it, a refusal too: the scheduler would hand the same claim out for ever otherwise."""
    worker, claim = make_join_worker(tmp_path, "ack")
    call = worker._scheduler_call

    def _answer(method: str, path: str, **kw: Any) -> httpx.Response:
        if not path.endswith("/slot-done"):
            return call(method, path, **kw)
        if answer is None:
            raise httpx.ConnectError("no route")
        return httpx.Response(answer, json={})

    worker._scheduler_call = _answer          # type: ignore[method-assign]
    assert worker._run_claim_swap(claim, refuse=True) is False
    assert worker.ack_claim_id == (claim["claim_id"] if acknowledged else None)


def test_the_scheduler_hears_of_a_lost_build_while_the_draining_worker_still_builds(live):
    """The outage that lost the release reply also lost the calls that end the claim. Bob must not wait for alice, who may build for hours."""
    pool = live(hold=("alice",))
    worker = pool.start_with("alice")
    pool.reply = _lose_release_replies(pool, 99)
    lost = _lose_the_end_of_the_next_claim(pool)
    pool.park("bob")
    assert until(lambda: worker.should_drain and worker._phase == "draining")
    assert worker.drain_reason == "release_seq_unknown" and pool.job("bob")["status"] == "running"
    lost["on"] = False
    assert until(lambda: pool.job("bob")["status"] == "failed", 5.0), "the scheduler was not told"
    # It then drains the worker itself, and the worker stops asking.
    assert until(lambda: pool.peer.worker_doc()["state"] == "draining", 5.0)
    assert pool.heartbeats_go_on()
    pool.calls.clear()
    assert pool.heartbeats_go_on() and pool.count("claim") == 0
    assert pool.job("alice")["status"] == "running" and worker.poisoned is False


def test_a_refused_person_is_queued_again_while_the_draining_worker_still_builds(live):
    """Nothing was released to carol, and "unreleased" never arrived. The scheduler hands her claim out again; the worker takes nobody new and
    gives it back."""
    pool = live(hold=("alice",))
    worker = pool.start_with("alice")
    worker.release_seq += 7
    lost = _lose_the_end_of_the_next_claim(pool)
    carol = pool.park("carol")
    assert until(lambda: worker.should_drain and worker._phase == "draining")
    assert pool.peer.job(carol)["status"] == "batched"
    lost["on"] = False
    assert until(lambda: pool.peer.job(carol)["status"] == "parked", 5.0), pool.peer.job(carol)
    assert pool.peer.job(carol)["claim_failures"] == 1 and pool.count("release") == 2
    assert pool.heartbeats_go_on() and pool.job("alice")["status"] == "running"
    assert pool.peer.job(carol)["status"] == "parked", "the draining worker was given her again"
    assert until(lambda: not (worker.jobs_root / carol).exists())


@pytest.mark.parametrize("reply", ["rollover", "a claim it fails to give back"])
def test_a_draining_worker_that_goes_on_asking_does_not_spin(live, monkeypatch, reply):
    pool = live(hold=("alice",), claim_poll_interval_s=0.1)
    worker = pool.start_with("alice")
    doc = {"action": "rollover"} if reply == "rollover" else {**GOOD_CLAIM}
    pool.reply = lambda request, resp: httpx.Response(200, json=doc) if request.url.path.endswith("/claim") else resp
    monkeypatch.setattr(worker, "_send_slot_done", _raise)
    worker._trigger_drain("test")
    pool.calls.clear()
    time.sleep(0.5)
    assert 2 <= pool.count("claim") <= 7
    assert worker._vllm_generation_count == 1 and pool.job("alice")["status"] == "running"
    monkeypatch.undo()


# ---- 5. whatever ends the claim loop, the running builds finish ------------------------------------------------------------

class _BrokenClock:
    """The worker's wall clock. `break_loop()` makes the claim loop's next read of it raise."""

    def __init__(self, clock: Callable[[], float]) -> None:
        self.clock, self.broken = clock, False

    def __call__(self) -> float:
        if self.broken:
            self.broken = False
            raise RuntimeError("unexpected")
        return self.clock()


def test_heartbeats_and_the_health_probe_go_on_until_the_last_build_is_done(live):
    pool = live(hold=("alice",))
    pool.kw["clock"] = clock = _BrokenClock(pool.stack.clock)
    worker = pool.start_with("alice")
    clock.broken = True
    assert until(lambda: worker.should_drain or worker._stop_threads.is_set())
    claims, probes = pool.count("claim"), worker._health_probe_runs
    assert pool.heartbeats_go_on(), "the heartbeats stopped while alice was still building"
    assert until(lambda: worker._health_probe_runs > probes, 5.0), "the health probe stopped while alice was still building"
    assert pool.count("claim") == claims and pool.count("shutdown") == 0
    pool.let_finish("alice")
    pool.thread.join(20)
    assert len(pool.outcome) == 1 and isinstance(pool.outcome[0], RuntimeError)
    assert pool.job("alice")["status"] == "completed"
    assert pool.count("shutdown") == 1 and pool.calls[-1][0] == "shutdown"
    assert json.loads(pool.calls[-1][1].content)["reason"] == "claim_loop_error"


@pytest.mark.parametrize("ends", ["poison", "dead model server", "deadline"])
def test_a_poisoned_worker_and_a_passed_deadline_do_not_wait_for_the_builds(live, ends):
    pool = live(hold=("alice",))
    pool.kw["clock"] = clock = _BrokenClock(pool.stack.clock)
    worker = pool.start_with("alice")
    clock.broken = True
    assert until(lambda: worker.should_drain)
    time.sleep(0.05)
    assert not worker._stop_threads.is_set()
    if ends == "poison":
        worker._trigger_poison_drain("poison_tracer_detected")
    elif ends == "dead model server":
        worker._vllm_proc = types.SimpleNamespace(poll=lambda: 139)
    else:
        with worker._state_lock:
            worker.vm_deadline_unix = int(pool.stack.clock())
        pool.reply = lambda request, resp: httpx.Response(503) if request.url.path.endswith("/heartbeat") else resp   # keeps the deadline
    assert until(lambda: worker._stop_threads.is_set(), 5.0)
    slot = next(iter(worker._active_slots.values()))
    assert until(lambda: not Path(slot.proxy.socket_path).exists(), 5.0), "the build was not aborted"


def test_an_idle_worker_still_exits_at_once_when_the_loop_breaks(live):
    pool = live()
    pool.kw["clock"] = clock = _BrokenClock(pool.stack.clock)
    pool.park("alice")
    worker = pool.start()
    assert until(lambda: pool.job("alice")["status"] == "completed" and not worker._active_slots)
    clock.broken = True
    started = time.monotonic()
    pool.thread.join(20)
    assert not pool.thread.is_alive() and time.monotonic() - started < 5.0
    assert isinstance(pool.outcome[0], RuntimeError)
