"""Three machines in a row that never release a job pause launches for everybody. One account must not be able to cause that,
whatever it does to its own build, and a worker that is really broken still must."""

# ruff: noqa: F811  (a test that takes an imported fixture names it again)
from __future__ import annotations

import base64
import hashlib
import inspect
import itertools
import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from scheduler import worker_api
from scheduler.app import create_app
from scheduler.blobs import GcsBlobs
from scheduler.broker import SHORT_TIMEOUT, BrokerError
from scheduler.config import STANDARD_GRANT_MODE, Settings
from scheduler.reconcile import reconcile
from scheduler.tests.test_api_auth_fixes import OTHER_TWIN, TWIN, CloudBucket
from scheduler.tests.test_routes import WORKER_AUTH, _attest, _register, _release, _releases, _tick, env  # noqa: F401  (a fixture)
from scheduler.tests.test_updates import _ack, _call, _new, _send, on  # noqa: F401  (a fixture)

NONCE = base64.b64encode(b"n" * 32).decode()


def _upload(env: Any, jid: str, bundle: str, data: bytes, account: str = "A") -> int:
    return _call(env[2], "PUT", f"/jobs/{jid}/bundles/{bundle}", account, content=data).status_code


def _park(env: Any, jid: str, account: str = "A", grant: str | None = None) -> int:
    grant = grant or f"g-{jid}"
    aad = {"aad_version": "tl.park-aad/v2", "job_id": jid, "grant_id": grant, "tenant_id": account,
           "cobatch": {"mode": STANDARD_GRANT_MODE, "max_tenants": 4}}
    env[1].park = lambda challenge_id, sealed, aad_json: _ack(env[1], json.loads(aad_json))
    return _call(env[2], "POST", f"/jobs/{jid}/broker-park", account, json={
        "grant_id": grant, "challenge_id": "c", "sealed_grant_b64": "eA==", "aad_json": json.dumps(aad)}).status_code


def _job(env: Any, account: str = "A", bundles: tuple[str, ...] = ("b1",), **extra: Any) -> str | None:
    """A new build; None once the account's daily limit refuses it."""
    r = _new(env[2], account, kind="build", bundle_ids=list(bundles), **extra)
    assert r.status_code == 201 or r.json()["detail"] == "daily_job_limit_reached", r.text
    return r.json().get("job_id")


def _good(env: Any, account: str = "A", grant: str | None = None) -> str | None:
    if jid := _job(env, account):
        assert (_upload(env, jid, "b1", b"sealed", account), _park(env, jid, account, grant)) == (200, 200)
    return jid


def _at_create(env: Any, when: str, then: Callable[[], Any]) -> None:
    """Run ``then`` once, just before or after the next object is written: another upload that is under way at that moment."""
    bundles = env[2].app.state.ctx.bundles
    real = bundles.create

    def create(name: str, data: bytes) -> None:
        del bundles.create
        if when == "before":
            then()
        real(name, data)
        if when == "after":
            then()
    bundles.create = create


# What an account can do so that no worker can build its job.

def _sibling(env: Any) -> str | None:
    """The upload of ``a`` is refused after its object is written, while ``a.bin``, whose object name starts the same way, is recorded."""
    if jid := _job(env, bundles=("a", "a.bin"), declared_total_bytes=100):
        _at_create(env, "after", lambda: _upload(env, jid, "a.bin", b"x" * 10))
        assert [_upload(env, jid, "a", b"x" * 95), _upload(env, jid, "a", b"x"), _park(env, jid)] == [413, 200, 200]
    return jid


def _gone(env: Any) -> str | None:
    """The object goes after the park: a delete still on its way from a refused upload, or the bucket's age rule."""
    if jid := _good(env):
        env[2].app.state.ctx.bundles.delete_prefix(f"jobs/{jid}/bundles/b1.bin")
    return jid


def _twin(env: Any) -> str | None:
    """Two uploads of one bundle at once with the same size and MD5. The second must not be recorded for the object of the first."""
    if jid := _job(env):
        _at_create(env, "after", lambda: _upload(env, jid, "b1", OTHER_TWIN))
        assert (_upload(env, jid, "b1", TWIN), _park(env, jid)) == (200, 200)
    return jid


def _work(env: Any, wid: str, ack: str | None = None, *, broken: bool = False, asks: tuple[str, ...] | None = None,
          keys_gone: Callable[[], bool] = lambda: False) -> str | None:
    """The worker until it gets no more work. As the shipped one does, it fetches and checks every bundle first,
    and hands the claim back unreleased if that fails. A ``broken`` one always hands it back; ``asks`` are the bundles it asks for."""
    store, broker, http, clock = env
    while True:
        clock["now"] += 1
        r = http.post(f"/v1/teegen/workers/{wid}/claim", headers=WORKER_AUTH,
                      json={"free_slots": 4, "generation": 0, "ack_claim_id": ack}).json()
        if r["action"] != "run_claim":
            return ack
        ack, base = r["claim_id"], f"/v1/teegen/batches/{r['batch_id']}/worker"
        doc = http.get(f"{base}/batch", headers=WORKER_AUTH, params={"client_nonce_b64": NONCE})
        fetched = doc.status_code == 200
        for job in doc.json()["jobs"] if fetched else []:
            for bundle in job["bundle_ids"] if asks is None else asks:
                got = http.get(f"/v1/teegen/jobs/{job['job_id']}/worker/bundles/{bundle}", headers=WORKER_AUTH)
                kept = job["uploaded_bundles"].get(bundle, {}).get("sha256")
                fetched = fetched and got.status_code == 200 and hashlib.sha256(got.content).hexdigest() == kept
        if fetched and not broken and not keys_gone():
            _releases(broker, *r["job_ids"])
            assert _release(http, r["batch_id"], r["attempt_id"]).status_code == 200
            for jid in r["job_ids"]:  # how the build ends does not matter here
                assert http.post(f"/v1/teegen/jobs/{jid}/worker/fail", headers=WORKER_AUTH, json={}).status_code == 200
            continue
        assert http.post(f"{base}/complete", headers=WORKER_AUTH,
                         json={"attempt_id": r["attempt_id"], "release_state": "unreleased"}).status_code == 200


def _boot(env: Any) -> str:
    _tick(env)
    env[3]["now"] += 1200
    return _register(env)


def _idle_out(env: Any, wid: str, ack: str | None) -> dict[str, Any]:
    """The worker finds no work until its idle time is over, and stops. Returns the fleet."""
    store, _, http, clock = env
    clock["now"] += 901
    r = http.post(f"/v1/teegen/workers/{wid}/claim", headers=WORKER_AUTH,
                  json={"free_slots": 4, "generation": 0, "ack_claim_id": ack}).json()
    assert (r["action"], r["drain_reason"]) == ("drain", "idle_timeout")
    assert http.post(f"/v1/teegen/workers/{wid}/shutdown", headers=WORKER_AUTH, json={"reason": "idle_timeout"}).json()["vm_deleted"]
    return store.get("fleet", "pool")


@pytest.mark.parametrize(("way", "cloud"), [(_sibling, False), (_sibling, True), (_gone, False), (_gone, True), (_twin, True)])
def test_one_account_cannot_stop_launches_for_everybody(env, way, cloud) -> None:
    store, _, http, _ = env
    ctx = http.app.state.ctx
    if cloud:
        ctx.bundles = GcsBlobs(CloudBucket())
    rounds = 0
    while (jid := way(env)) and rounds < 12:
        rounds += 1
        wid = _boot(env)
        fleet = _idle_out(env, wid, _work(env, wid))
        assert store.get("jobs", jid)["status"] == "failed"
        assert not fleet.get("launches_paused"), f"paused after {rounds} rounds"
    assert 3 <= rounds == len(ctx.launcher.created) <= 6  # twice the daily limit, as for every build that ends uncharged
    victim = _good(env, "B")
    wid = _boot(env)
    _work(env, wid)
    assert store.get("workers", wid)["first_released_at"] and store.get("jobs", victim)["release_receipt"]


@pytest.mark.parametrize(("when", "answers"), [("before", [200, 409]), ("after", [409, 200])])
def test_of_two_files_with_one_md5_the_recorded_one_is_the_stored_one(env, when, answers) -> None:
    """``when``: whether the other upload comes just before or just after this one is written."""
    bucket = CloudBucket()
    env[2].app.state.ctx.bundles = GcsBlobs(bucket)
    jid, other = _job(env), []
    _at_create(env, when, lambda: other.append(_upload(env, jid, "b1", TWIN)))
    answer = _upload(env, jid, "b1", OTHER_TWIN)
    assert [*other, answer] == answers
    kept = env[0].get("jobs", jid)["uploaded"]["b1"]["sha256"]
    assert [hashlib.sha256(data).hexdigest() for data in bucket.objects.values()] == [kept]
    assert _park(env, jid) == 200
    _work(env, _boot(env))
    assert env[0].get("jobs", jid)["release_receipt"]


def test_twenty_accounts_cannot_use_up_the_attestations_a_claim_needs(env, monkeypatch) -> None:
    """The limits count in each scheduler instance; ten instances share the broker's own limiter with the workers."""
    from key_broker.app import _TokenBucketLimiter

    store, broker, http, clock = env
    limiter, answer, waits = _TokenBucketLimiter(clock=lambda: clock["now"]), broker.attestation, []

    def attestation(nonce: str, **kw: Any) -> dict[str, Any]:
        if not limiter.allow():
            raise BrokerError(429, "attestation_rate_limited")
        return answer(nonce, **kw)

    def sleep(seconds: float) -> None:
        waits.append(seconds)
        clock["now"] += seconds
        flood()

    def flood() -> None:
        for app in instances:
            for n in range(20):
                for params in ({}, {"allocate_challenge": "false"}):
                    while _attest(app, f"evil{n}", **params).status_code == 200:
                        pass
    old = http.app.state.ctx
    instances = [TestClient(create_app(old.settings, store=store, bundles=old.bundles, results=old.results, broker=broker,
                                       launcher=old.launcher, client_verifier=old.client_verifier, worker_verifier=old.worker_verifier,
                                       clock=lambda: clock["now"])) for _ in range(10)]
    broker.attestation = attestation
    monkeypatch.setattr(worker_api.time, "sleep", sleep)
    reserve = broker.reserve
    broker.reserve = lambda *a, **kw: (reserve(*a, **kw), flood())[0]  # the status says that the build was taken
    _good(env)
    wid = _boot(env)
    _work(env, wid)
    assert store.get("workers", wid)["first_released_at"] and not waits


def test_a_worker_waits_for_a_broker_whose_attestations_are_used_up(env, monkeypatch) -> None:
    store, broker, _, _ = env
    waits: list[float] = []

    def sleep(seconds: float) -> None:
        waits.append(seconds)
        if len(waits) == 3:
            broker.attestation_error = None
    monkeypatch.setattr(worker_api.time, "sleep", sleep)
    _good(env)
    wid = _boot(env)
    broker.attestation_error = BrokerError(429, "attestation_rate_limited")
    _work(env, wid)
    assert store.get("workers", wid)["first_released_at"] and waits == [1, 2, 4]


def test_a_broker_that_goes_on_refusing_attestations_is_asked_a_few_times_only(env, monkeypatch) -> None:
    store, broker, http, _ = env
    waits: list[float] = []
    monkeypatch.setattr(worker_api.time, "sleep", waits.append)
    _good(env)
    wid = _boot(env)
    r = http.post(f"/v1/teegen/workers/{wid}/claim", headers=WORKER_AUTH, json={"free_slots": 4, "generation": 0}).json()
    for status, waited in ((429, 27), (503, 27), (504, 27), (500, 0), (400, 0)):
        broker.attestation_error = BrokerError(status, "no")
        answer = http.get(f"/v1/teegen/batches/{r['batch_id']}/worker/batch", headers=WORKER_AUTH, params={"client_nonce_b64": NONCE})
        assert (answer.status_code, sum(waits)) == (503, waited)  # the worker's own limit for this call is 60 s
        waits.clear()


TRY = SHORT_TIMEOUT.connect + SHORT_TIMEOUT.read


def _away(env: Any, monkeypatch: Any, status: int, takes: float | tuple[float, ...], seconds: float) -> None:
    """A broker that gives no attestations for the first ``seconds`` of each claim: it answers ``status`` after ``takes`` seconds, or
    after each of them in turn. A call that is still open when it comes back is answered."""
    broker, clock, answer, backs = env[1], env[3], env[1].attestation, {}
    times = itertools.cycle(takes if isinstance(takes, tuple) else (takes,))

    def attestation(nonce: str, *, timeout: Any = None, **kw: Any) -> dict[str, Any]:
        assert timeout is SHORT_TIMEOUT
        back = backs.setdefault(broker.calls.count("reserve"), clock["now"] + seconds)
        if clock["now"] + (took := next(times)) < back:
            clock["now"] += took
            raise BrokerError(status, "away")
        clock["now"] = max(clock["now"], back)
        return answer(nonce, **kw)
    broker.attestation = attestation
    monkeypatch.setattr(worker_api.time, "sleep", lambda wait: clock.update(now=clock["now"] + wait))


@pytest.mark.parametrize(("status", "takes", "seconds"), [(504, TRY, 20.5), (504, TRY, 41), (503, 0, 27), (503, 15, 30), (429, 0, 27)])
def test_a_broker_that_is_away_during_every_claim_and_comes_back_in_time_does_not_pause_launches(
        env, monkeypatch, status, takes, seconds) -> None:
    store, _, http, _ = env
    _away(env, monkeypatch, status, takes, seconds)
    for n in range(4):
        jid, wid = _good(env, f"P{n}"), _boot(env)
        fleet = _idle_out(env, wid, _work(env, wid))
        assert store.get("jobs", jid)["release_receipt"] and store.get("jobs", jid).get("claim_failures", 0) == 0
        assert not fleet.get("failed_launches") and not fleet.get("launches_paused")
    assert len(http.app.state.ctx.launcher.created) == 4


def test_a_broker_that_is_away_for_longer_fails_the_build_and_three_such_machines_pause_launches(env, monkeypatch) -> None:
    """Every new machine would only find the same broker, so this stays. The operator resumes launches when the broker is back."""
    store, _, http, _ = env
    _away(env, monkeypatch, 504, TRY, 3600)
    for n in range(1, 4):
        jid, wid = _good(env, f"P{n}"), _boot(env)
        fleet = _idle_out(env, wid, _work(env, wid))
        assert store.get("jobs", jid)["failure_code"] == "worker_vllm_failed" and fleet["failed_launches"] == n
    assert fleet["launches_paused"] is True


def test_a_broker_that_answers_nothing_at_all_costs_no_claim(env) -> None:
    """Each claim asks the broker who it is first. The machine waits and builds when the broker is back."""
    store, broker, _, clock = env
    known, jid, wid = broker.identity, _good(env), _boot(env)

    def identity() -> dict[str, str]:
        raise BrokerError(504, "broker_timeout")
    broker.identity = identity
    for _ in range(4):
        assert _work(env, wid) is None
        clock["now"] += 300
    broker.identity = known
    _work(env, wid)
    assert store.get("jobs", jid)["release_receipt"] and not store.get("fleet", "pool").get("failed_launches")


@pytest.mark.parametrize("status", [429, 503, 504])
@pytest.mark.parametrize("takes", [0, 1, 5, 9.9, 15, TRY, (14, 13, TRY), (TRY, 17, TRY)])  # (14, 13, 20) takes the longest: 50 s
def test_a_worker_gets_its_answer_before_it_stops_waiting(env, monkeypatch, status, takes) -> None:
    supervisor = (Path(worker_api.__file__).parents[1] / "gen_perimeter/batch_supervisor.py").read_text()
    fetch = supervisor.split("def _pool_prework_fetch_and_download(")[1]
    waits_for = float(re.search(r"worker/batch\",\s+timeout=([\d.]+)", fetch)[1])
    _good(env)
    wid = _boot(env)
    r = env[2].post(f"/v1/teegen/workers/{wid}/claim", headers=WORKER_AUTH, json={"free_slots": 4, "generation": 0}).json()
    _away(env, monkeypatch, status, takes, 3600)
    asked = env[3]["now"]
    answer = env[2].get(f"/v1/teegen/batches/{r['batch_id']}/worker/batch", headers=WORKER_AUTH, params={"client_nonce_b64": NONCE})
    assert answer.status_code == 503 and env[3]["now"] - asked <= waits_for - 9  # the rest is for the way there and back


def test_cancelling_an_old_update_again_does_not_take_the_keys_of_a_newer_build(on) -> None:
    """The broker drops a grant by its id alone, and takes the same id again a day after that."""
    store, broker, http, clock = on
    olds, grants, dropped = [], {}, set()
    for _ in range(3):
        olds.append(_send(http)[0])
        assert _call(http, "POST", f"/jobs/{olds[-1]}/cancel").json()["status"] == "cancelled"
    clock["now"] += 86401

    def cancel_grant(grant_id: str, job_id: str) -> dict[str, Any]:
        dropped.add(grant_id)
        broker.parked_ids = [j for j in broker.parked_ids if grants.get(j) != grant_id]
        return {"grant_id": grant_id, "cancelled": True}
    broker.cancel_grant = cancel_grant
    for old in olds:
        jid = _good(on, grant=f"g-{old}")
        grants[jid] = f"g-{old}"

        def again(old: str = old) -> bool:
            assert _call(http, "POST", f"/jobs/{old}/cancel").json() == {"job_id": old, "status": "cancelled"}
            return f"g-{old}" in dropped
        wid = _boot(on)
        ack = _work(on, wid, keys_gone=again)
        assert not _idle_out(on, wid, ack).get("failed_launches")
        assert store.get("jobs", jid)["release_receipt"]


def test_a_build_cancelled_while_its_machine_starts_does_not_count_against_launches(on) -> None:
    """Later the owner cannot cancel it: test_only_an_update_no_worker_has_can_be_cancelled."""
    _, _, http, _ = on
    for _ in range(4):
        jid = _send(http)[0]
        assert _call(http, "POST", f"/jobs/{jid}/start").status_code == 200
        assert _call(http, "POST", f"/jobs/{jid}/cancel").json()["status"] == "cancelled"
        assert not _idle_out(on, _register(on), None).get("failed_launches")


def test_no_grant_ends_while_a_worker_may_still_ask_for_its_keys() -> None:
    from key_broker.state import BrokerKeyStore

    lease = inspect.signature(BrokerKeyStore).parameters["reservation_lease_seconds"].default
    assert lease < Settings().min_grant_remaining_seconds


@pytest.mark.parametrize("asks", [(), ("b1",), ("b1", "never-declared")])
def test_a_broken_worker_still_pauses_launches_after_three_when_one_account_builds(env, asks) -> None:
    for n in range(1, 4):
        jid, wid = _good(env), _boot(env)
        fleet = _idle_out(env, wid, _work(env, wid, broken=True, asks=asks))
        assert env[0].get("jobs", jid)["status"] == "failed" and fleet["failed_launches"] == n
    assert fleet["launches_paused"] is True


def test_a_bad_input_excuses_only_its_own_claim(env) -> None:
    """A worker that then hands back a good build too is broken."""
    _gone(env)
    wid = _boot(env)
    ack = _work(env, wid)
    _good(env, "B")
    assert _idle_out(env, wid, _work(env, wid, ack, broken=True))["failed_launches"] == 1


def test_a_worker_that_asks_after_its_claim_is_over_is_not_excused(env) -> None:
    """The objects of a build that is over are deleted, which says nothing about the input the worker was given."""
    store, _, http, clock = env
    jid, wid = _good(env), _boot(env)
    r = http.post(f"/v1/teegen/workers/{wid}/claim", headers=WORKER_AUTH, json={"free_slots": 4, "generation": 0}).json()
    assert http.post(f"/v1/teegen/jobs/{jid}/worker/fail", headers=WORKER_AUTH, json={}).status_code == 200
    reconcile(http.app.state.ctx)
    assert store.get("jobs", jid)["bundles_purged"]
    assert http.get(f"/v1/teegen/jobs/{jid}/worker/bundles/b1", headers=WORKER_AUTH).status_code == 404
    clock["now"] += 1
    ack = _work(env, wid, r["claim_id"])
    assert _idle_out(env, wid, ack)["failed_launches"] == 1
