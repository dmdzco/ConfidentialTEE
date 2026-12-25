"""Acceptance: the scheduler with the shipped key broker and real pool-worker processes.

Run with ACCEPTANCE=1. Each test starts a broker, a scheduler and real worker subprocesses with a mock model.
"""

from __future__ import annotations

import base64
import os
import uuid
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from scheduler.app import create_app
from scheduler.auth import AuthError, GoogleOidcVerifier
from scheduler.blobs import MemoryBlobs
from fastapi.responses import JSONResponse

from scheduler.broker import BrokerClient, BrokerError
from scheduler.config import Settings
from scheduler.store import FirestoreStore, MemoryStore

from .harness import HttpRejected, Stack, wait_until

pytestmark = pytest.mark.acceptance
AUDIENCE = "https://scheduler.test"


class _TokenAccounts:
    """Client auth for tests: the harness hands each user a bearer token mapped to an account."""

    def __init__(self, stack: Stack) -> None:
        self._stack = stack

    def verify(self, token: str) -> str:
        account = self._stack.client_tokens.get(token)
        if account is None:
            raise AuthError(401, "unauthorized")
        return account


def _store() -> Any:
    """The in-memory store, or Firestore when its emulator is running (FIRESTORE_EMULATOR_HOST)."""
    if not os.environ.get("FIRESTORE_EMULATOR_HOST"):
        return MemoryStore()
    from google.cloud import firestore

    return FirestoreStore(firestore.Client(project="rs-acceptance"), prefix=f"a{uuid.uuid4().hex[:8]}_")


class Drops:
    """Wraps the broker client or launcher: the named call happens, then its reply is lost (raises)."""

    def __init__(self, error: Exception) -> None:
        self.inner: Any = None
        self.error = error
        self.pending: dict[str, int] = {}
        self.dropped: list[str] = []

    def drop(self, method: str, times: int = 1) -> None:
        self.pending[method] = self.pending.get(method, 0) + times

    def __getattr__(self, name: str) -> Any:
        fn = getattr(self.inner, name)
        if not callable(fn):
            return fn

        def call(*args: Any, **kwargs: Any) -> Any:
            out = fn(*args, **kwargs)
            if self.pending.get(name, 0) > 0:
                self.pending[name] -= 1
                self.dropped.append(name)
                raise self.error
            return out
        return call


class Scheduler:
    """Builds the app for a Stack and keeps its state across scheduler restarts."""

    def __init__(self, **settings: Any) -> None:
        self.overrides = settings
        self.store = _store()
        self.bundles = MemoryBlobs()
        self.results = MemoryBlobs()
        self.app: Any = None
        self.broker = Drops(BrokerError(504, "broker_timeout"))
        self.launcher = Drops(RuntimeError("compute engine reply lost"))
        self.refuse: dict[str, int] = {}  # route suffix -> number of requests to answer 503 before handling

    def __call__(self, stack: Stack) -> Any:
        settings = replace(Settings(
            rolling=stack.rolling, slots_per_worker=stack.slots_per_worker,
            members_per_generation=stack.generation_max_tenants or 0, base_url=stack.scheduler_url,
            gcp_project=stack.project_id, gpu_zones=tuple(stack.zones), broker_url=stack.broker_url,
            broker_relay_token=stack.relay_token, broker_release=stack.broker_release,
            broker_release_rekor=stack.broker_release_rekor, worker_service_account=stack.worker_service_account,
            cron_service_account=stack.cron_service_account, operator_token=stack.operator_token,
            worker_idle_timeout_seconds=5), **self.overrides)
        self.broker.inner = BrokerClient(stack.broker_url, relay_token=stack.relay_token)
        self.launcher.inner = stack.launcher
        self.app = create_app(settings, store=self.store, bundles=self.bundles, results=self.results,
                              broker=self.broker, launcher=self.launcher, client_verifier=_TokenAccounts(stack),
                              worker_verifier=stack.google_verifier())

        @self.app.middleware("http")
        async def refuse(request: Any, call_next: Any) -> Any:
            for suffix, left in self.refuse.items():
                if left > 0 and request.url.path.endswith(suffix):
                    self.refuse[suffix] = left - 1
                    return JSONResponse({"detail": "unavailable"}, status_code=503)
            return await call_next(request)
        return self.app

    def charges(self) -> list[str]:
        return [jid for _, a in self.store.query("accounts") for ids in a.get("charged", {}).values() for jid in ids]

    def worker_docs(self) -> list[dict[str, Any]]:
        return [d for _, d in self.store.query("workers")]


@pytest.fixture
def standard(tmp_path: Path):
    sched = Scheduler()
    with Stack(tmp_path, sched, scheduler_audience=AUDIENCE) as stack:
        yield stack, sched


def test_one_job_runs_end_to_end(standard) -> None:
    stack, sched = standard
    alice = stack.client("alice")
    job_id = alice.submit()
    status = alice.wait_terminal(job_id, timeout=90)
    assert status["status"] == "completed", (status, stack.dump_worker_logs())
    out = alice.fetch_and_verify(job_id)
    assert out["canary"] and out["receipt"]["job_id"] == job_id
    assert stack.launcher.launch_count == 1


def test_the_worker_refuses_a_broker_the_scheduler_made_up(standard) -> None:
    """The scheduler is untrusted. If it answers the worker with a broker identity of its own (here a swapped signing key), the attestation
    no longer matches, so the worker downloads nothing, asks for no keys and never starts the job."""
    stack, sched = standard
    real = sched.broker.inner.attestation
    forged: list[str] = []

    def attestation(nonce: str, *, allocate_challenge: bool = True, **kw: Any) -> dict[str, Any]:
        att = real(nonce, allocate_challenge=allocate_challenge, **kw)
        if not allocate_challenge:  # the worker's proof, not the client's
            forged.append(nonce)
            att = {**att, "identity_doc": {**att["identity_doc"], "sign_pub_b64": base64.b64encode(b"\x07" * 32).decode()}}
        return att

    sched.broker.inner.attestation = attestation
    alice = stack.client("alice")
    job_id = alice.submit()
    assert alice.wait_terminal(job_id, timeout=120)["status"] == "failed"
    assert forged and "pool_prework_failed" in stack.dump_worker_logs()
    assert not [d for _, d in sched.store.query("batches") if d.get("released_at")]


def _model_starts(stack: Stack) -> int:
    name = stack.launcher.history[0].name  # one VM in these scenarios
    return sum(1 for e in stack.read_vllm_events(name) if e.get("event") == "vllm_started")


def _status(client: Any, job_id: str) -> str:
    return client.status(job_id)["status"]


def _four_running(stack: Stack, names: str) -> tuple[dict[str, Any], dict[str, str]]:
    clients = {n: stack.client(n) for n in names}
    jobs = {n: clients[n].submit(hold=n) for n in names[:4]}
    for n in names[:4]:
        stack.wait_for_coord_started(n, timeout=90)
    return clients, jobs


def test_standard_sharing_refills_from_the_same_four_and_holds_a_fifth_until_rollover(standard) -> None:
    stack, sched = standard
    clients, jobs = _four_running(stack, "abcde")
    jobs["e"] = clients["e"].submit(hold="e")
    stack.release_coord("a")
    assert clients["a"].wait_terminal(jobs["a"], timeout=60)["status"] == "completed"
    # A fifth distinct person may not join this model generation; the generation closes instead.
    wait_until(lambda: any(w.get("closed") for w in sched.worker_docs()), timeout=30, message="generation closed")
    assert _status(clients["e"], jobs["e"]) == "parked"
    assert all(_status(clients[n], jobs[n]) == "running" for n in "bcd")
    for n in "bcd":
        stack.release_coord(n)
    stack.wait_for_coord_started("e", timeout=90)  # after B-D drain, the worker restarts its model and E runs
    stack.release_coord("e")
    for n in "abcde":
        assert clients[n].wait_terminal(jobs[n], timeout=90)["status"] == "completed", stack.dump_worker_logs()
        clients[n].fetch_and_verify(jobs[n])
    assert stack.launcher.launch_count == 1
    assert _model_starts(stack) == 2


@pytest.fixture
def rolling(tmp_path: Path):
    sched = Scheduler()
    with Stack(tmp_path, sched, rolling=True, scheduler_audience=AUDIENCE) as stack:
        yield stack, sched


def test_rolling_sharing_gives_e_the_slot_a_freed_while_b_to_d_keep_running(rolling) -> None:
    stack, sched = rolling
    clients, jobs = _four_running(stack, "abcde")
    jobs["e"] = clients["e"].submit(hold="e")
    stack.release_coord("a")
    assert clients["a"].wait_terminal(jobs["a"], timeout=60)["status"] == "completed"
    stack.wait_for_coord_started("e", timeout=60)  # E is running on the same model while B-D are still held
    assert all(_status(clients[n], jobs[n]) == "running" for n in "bcd")
    for n in "bcde":
        stack.release_coord(n)
    for n in "abcde":
        assert clients[n].wait_terminal(jobs[n], timeout=90)["status"] == "completed", stack.dump_worker_logs()
        out = clients[n].fetch_and_verify(jobs[n])
        assert out["addendum"]["generation_cap"] == 16
    assert stack.launcher.launch_count == 1
    assert _model_starts(stack) == 1


def test_lost_replies_at_every_external_call_still_give_one_vm_one_charge_one_result(standard) -> None:
    stack, sched = standard
    sched.launcher.drop("create")  # the VM starts but the scheduler never hears back
    sched.broker.drop("reserve")   # the broker reserves but the reply is lost
    sched.broker.drop("release")   # keys are released but the reply is lost; the worker retries
    alice = stack.client("alice")
    job_id = alice.submit()
    wait_until(lambda: "create" in sched.launcher.dropped, timeout=30, message="dropped VM create")
    assert stack.tick().status_code == 200  # reconcile retries the create under the same VM name
    status = alice.wait_terminal(job_id, timeout=180)
    assert status["status"] == "completed", (status, stack.dump_worker_logs())
    alice.fetch_and_verify(job_id)
    assert sorted(sched.launcher.dropped + sched.broker.dropped) == ["create", "release", "reserve"]
    assert stack.launcher.launch_count == 1
    assert sched.charges() == [job_id]


def test_a_lost_slot_done_does_not_strand_the_slot(tmp_path: Path) -> None:
    sched = Scheduler(slots_per_worker=1)
    with Stack(tmp_path, sched, slots_per_worker=1, scheduler_audience=AUDIENCE) as stack:
        sched.refuse["/slot-done"] = 3  # every retry the worker makes for the first slot fails
        alice, bob = stack.client("alice"), stack.client("bob")
        first = alice.submit()
        assert alice.wait_terminal(first, timeout=90)["status"] == "completed"
        # The worker gives up after three attempts (about 3 s); only then is the slot truly stranded.
        wait_until(lambda: sched.refuse["/slot-done"] == 0, timeout=30, message="all slot-done attempts refused")
        second = bob.submit()
        assert bob.wait_terminal(second, timeout=90)["status"] == "completed", stack.dump_worker_logs()
        assert stack.launcher.launch_count == 1


def test_a_scheduler_restart_mid_run_loses_nothing(standard) -> None:
    stack, sched = standard
    clients = {n: stack.client(n) for n in "ab"}
    jobs = {n: clients[n].submit(hold=n) for n in "ab"}
    for n in "ab":
        stack.wait_for_coord_started(n, timeout=90)
    stack.restart_scheduler()
    for n in "ab":
        stack.release_coord(n)
    for n in "ab":
        assert clients[n].wait_terminal(jobs[n], timeout=90)["status"] == "completed", stack.dump_worker_logs()
        clients[n].fetch_and_verify(jobs[n])
    assert stack.launcher.launch_count == 1
    assert sorted(sched.charges()) == sorted(jobs.values())


def test_a_broker_restart_drains_the_old_worker_and_a_new_one_serves_new_work(standard) -> None:
    stack, sched = standard
    alice, bob = stack.client("alice"), stack.client("bob")
    first = alice.submit(hold="a")
    stack.wait_for_coord_started("a", timeout=90)
    stack.restart_broker()
    stack.release_coord("a")
    assert alice.wait_terminal(first, timeout=90)["status"] == "completed"  # released work still finishes
    second = bob.submit()  # parked with the new broker
    status = bob.wait_terminal(second, timeout=180)
    assert status["status"] == "completed", (status, stack.dump_worker_logs())
    old = stack.launcher.history[0]
    assert stack.launcher.status(old.name, old.zone) is None  # the stale-epoch worker drained and was deleted
    assert stack.launcher.launch_count == 2


def test_an_idle_worker_shuts_down_and_its_vm_is_deleted(standard) -> None:
    stack, sched = standard
    alice = stack.client("alice")
    assert alice.wait_terminal(alice.submit(), timeout=90)["status"] == "completed"
    vm = stack.launcher.history[0]
    wait_until(lambda: stack.launcher.status(vm.name, vm.zone) is None, timeout=60, message="idle VM deleted")
    # The VM is deleted first and the record marked terminated right after, so wait for both.
    wait_until(lambda: [w["state"] for w in sched.worker_docs()] == ["terminated"], timeout=30,
               message="worker recorded as terminated")


def test_solo_jobs_are_refused_and_one_active_job_per_account(standard) -> None:
    stack, _ = standard
    alice = stack.client("alice")
    with pytest.raises(HttpRejected) as solo:
        alice.submit(cobatch="none")
    assert (solo.value.status_code, solo.value.detail) == (403, "solo_mode_unavailable")
    alice.submit(hold="a")
    with pytest.raises(HttpRejected) as busy:
        alice.submit()
    assert (busy.value.status_code, busy.value.detail) == (409, "active_job_limit_reached")
    stack.release_coord("a")


def test_a_lost_reply_to_a_vm_delete_is_retried_until_the_vm_is_confirmed_gone(standard) -> None:
    stack, sched = standard
    sched.launcher.drop("delete")
    alice = stack.client("alice")
    assert alice.wait_terminal(alice.submit(), timeout=90)["status"] == "completed"
    wait_until(lambda: "delete" in sched.launcher.dropped, timeout=60, message="dropped VM delete")
    assert [w["state"] for w in sched.worker_docs()] == ["terminating"]  # not marked gone without confirmation
    assert stack.tick().status_code == 200
    vm = stack.launcher.history[0]
    assert stack.launcher.status(vm.name, vm.zone) is None
    assert [w["state"] for w in sched.worker_docs()] == ["terminated"]
    assert stack.launcher.launch_count == 1


def test_standard_sharing_admits_a_returning_member_and_a_new_person_into_a_busy_worker(standard) -> None:
    stack, sched = standard
    a, b, c = (stack.client(n) for n in "abc")
    first_a, first_b = a.submit(hold="a1"), b.submit(hold="b1")
    stack.wait_for_coord_started("a1", timeout=90)
    stack.wait_for_coord_started("b1", timeout=90)
    stack.release_coord("a1")
    assert a.wait_terminal(first_a, timeout=60)["status"] == "completed"
    again_a, first_c = a.submit(hold="a2"), c.submit(hold="c1")
    stack.wait_for_coord_started("a2", timeout=60)
    stack.wait_for_coord_started("c1", timeout=60)
    assert _status(b, first_b) == "running"  # B kept running while A returned and C joined
    for tag in ("b1", "a2", "c1"):
        stack.release_coord(tag)
    for client, job in ((b, first_b), (a, again_a), (c, first_c)):
        assert client.wait_terminal(job, timeout=90)["status"] == "completed", stack.dump_worker_logs()
        client.fetch_and_verify(job)
    assert stack.launcher.launch_count == 1
    assert _model_starts(stack) == 1
    assert sorted(sched.charges()) == sorted([first_a, first_b, again_a, first_c])
