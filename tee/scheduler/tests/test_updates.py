"""Background updates wait for one scheduled run and never start a GPU before it (updates.py)."""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

import pytest
from fastapi import HTTPException

from scheduler.broker import BrokerError
from scheduler.config import STANDARD_GRANT_MODE, Settings, settings_from_env
from scheduler.reconcile import drain_unserved, reconcile
from scheduler.tests.test_routes import W, _create, _register, claim, env, parked_job, put, ready_worker  # noqa: F401  (env is a fixture)
from scheduler.updates import cancel, must_start, queue_order, release_due, start, window

SUNDAY = int(datetime(2027, 1, 3, 9, tzinfo=UTC).timestamp())
HOUR, WEEK = 3600, 7 * 86400
ON = {"update_weekdays": frozenset({6}), "update_hour_utc": 9}


def _app(env: Any, **change: Any) -> Any:
    """The scheduler with a weekly run, five hours before it. The routes read their settings when they are made, so it is a new app."""
    from fastapi.testclient import TestClient

    from scheduler.app import create_app

    store, broker, http, clock = env
    old = http.app.state.ctx
    broker.park = lambda challenge_id, sealed, aad_json: _ack(broker, json.loads(aad_json))
    settings = replace(old.settings, **ON, max_queued_jobs=2, max_queued_updates=2, **change)
    app = create_app(settings, store=store, bundles=old.bundles, results=old.results,
                     broker=broker, launcher=old.launcher, client_verifier=old.client_verifier, worker_verifier=old.worker_verifier,
                     clock=lambda: clock["now"])
    clock["now"] = SUNDAY - 5 * HOUR
    return store, broker, TestClient(app, raise_server_exceptions=False), clock


@pytest.fixture
def on(env):  # noqa: F811
    return _app(env)


def _ack(broker: Any, aad: dict[str, Any]) -> dict[str, Any]:
    broker.parked_ids = [*(broker.parked_ids or []), aad["job_id"]]
    return {"ack": {"grant_id": aad["grant_id"], "cobatch": {"mode": STANDARD_GRANT_MODE, "max_tenants": 4},
                    "expires_in_seconds": 86400, "broker_boot_id": broker.boot}}


def _call(http: Any, method: str, path: str, account: str = "A", **kw: Any) -> Any:
    return http.request(method, f"/v1/teegen{path}", headers={"Authorization": f"Bearer {account}"}, **kw)


def _new(http: Any, account: str = "A", **extra: Any) -> Any:
    return _call(http, "POST", "/jobs", account, json={
        "tenant_id": account, "seq": 1, "input_manifest_sha256": "a" * 64, "bundle_ids": ["b1"], "client_nonce_b64": "n",
        "cobatch_mode": STANDARD_GRANT_MODE, "kind": "update", **extra})


def _park(http: Any, jid: str, account: str = "A") -> Any:
    aad = {"aad_version": "tl.park-aad/v2", "job_id": jid, "grant_id": f"g-{jid}", "tenant_id": account,
           "cobatch": {"mode": STANDARD_GRANT_MODE, "max_tenants": 4}}
    return _call(http, "POST", f"/jobs/{jid}/broker-park", account, json={
        "grant_id": f"g-{jid}", "challenge_id": "c", "sealed_grant_b64": base64.b64encode(b"x").decode(), "aad_json": json.dumps(aad)})


def _send(http: Any, account: str = "A") -> tuple[str, dict[str, Any]]:
    """Create, upload and park one update, as the Mac does."""
    r = _new(http, account)
    assert r.status_code == 201, r.text
    jid = r.json()["job_id"]
    up = _call(http, "PUT", f"/jobs/{jid}/bundles/b1", account, content=b"sealed")
    assert up.status_code == 200 and up.json()["sha256"] == hashlib.sha256(b"sealed").hexdigest()
    r = _park(http, jid, account)
    assert r.status_code == 200, r.text
    return jid, r.json()


def test_the_window_opens_before_each_run_and_closes_when_it_starts() -> None:
    s = Settings(**ON)
    assert window(Settings(), SUNDAY) == {"enabled": False}
    for now, run, accepting in ((SUNDAY - 21 * HOUR, SUNDAY, False), (SUNDAY - 20 * HOUR, SUNDAY, True), (SUNDAY - 1, SUNDAY, True),
                                (SUNDAY, SUNDAY + WEEK, False)):
        assert window(s, now) == {"enabled": True, "accepting": accepting, "opens_at": run - 20 * HOUR, "runs_at": run, "closes_at": run}
    nightly = replace(s, update_weekdays=frozenset(range(7)))
    assert window(nightly, SUNDAY)["runs_at"] == SUNDAY + 86400


def test_the_days_come_from_the_environment() -> None:
    s = settings_from_env({"TL_UPDATE_WEEKDAYS": "Sun, wed", "TL_UPDATE_HOUR_UTC": "4"})
    assert (s.update_weekdays, s.update_hour_utc) == (frozenset({2, 6}), 4)
    assert settings_from_env({}).update_weekdays == frozenset()
    for bad in ({"TL_UPDATE_WEEKDAYS": "sunday"}, {"TL_UPDATE_HOUR_UTC": "24"}):
        with pytest.raises(ValueError):
            settings_from_env(bad)


def test_an_update_is_refused_outside_the_window_and_when_the_feature_is_off(on, env) -> None:  # noqa: F811
    store, _, http, clock = on
    assert _call(env[2], "GET", "/updates").json() == {"enabled": False}
    assert (_new(env[2]).status_code, _new(env[2]).json()) == (409, {"detail": "updates_disabled"})
    body = {"client_request_id": "r1"}
    first = _new(http, **body)
    assert first.status_code == 201
    clock["now"] = SUNDAY + 60
    assert _new(http, **body).json()["job_id"] == first.json()["job_id"]  # a lost reply is still answered
    r = _new(http, "B")
    assert (r.status_code, r.json()) == (409, {"detail": "updates_closed", "opens_at": SUNDAY + WEEK - 20 * HOUR})
    assert store.get("accounts", "B") is None


def test_waiting_updates_start_no_gpu_until_the_run_and_then_share_one(on) -> None:
    store, broker, http, clock = on
    ctx = http.app.state.ctx
    sent = [_send(http, a) for a in ("A", "B")]
    for jid, reply in sent:
        assert (reply["status"], reply["held_until"]) == ("parked", SUNDAY)
    status = _call(http, "GET", f"/jobs/{sent[0][0]}/status").json()
    assert (status["status"], status["held_until"]) == ("parked", SUNDAY)
    clock["now"] = SUNDAY - 1
    reconcile(ctx)
    assert ctx.launcher.created == [] and {store.get("jobs", j)["status"] for j, _ in sent} == {"held"}
    clock["now"] = SUNDAY
    reconcile(ctx)
    reconcile(ctx)
    assert len(ctx.launcher.created) == 1 and {store.get("jobs", j)["status"] for j, _ in sent} == {"parked"}
    assert "held_until" not in _call(http, "GET", f"/jobs/{sent[0][0]}/status").json()


def test_a_waiting_worker_does_not_take_an_update_early(on) -> None:
    store, broker, http, clock = on
    _send(http)
    ready_worker(store, vm_deadline_unix=clock["now"] + 80000, idle_since=clock["now"])
    assert claim(http).json()["action"] == "wait"


def test_a_build_a_person_waits_for_goes_before_the_updates(on) -> None:
    store, broker, http, clock = on
    jid, _ = _send(http)
    clock["now"] = SUNDAY + 60
    reconcile(http.app.state.ctx)
    parked_job(store, "build", "N", parked_at=clock["now"])
    broker.parked_ids.append("build")
    ready_worker(store, capacity_slots=1, vm_deadline_unix=clock["now"] + 80000, idle_since=clock["now"])
    assert claim(http, free_slots=1).json()["job_ids"] == ["build"]
    assert store.get("jobs", jid)["status"] == "parked"


def test_waiting_updates_do_not_shut_new_people_out_and_the_other_way_round(on) -> None:
    _, _, http, _ = on  # the limit is two of each
    for a in ("A", "B"):
        _send(http, a)
    r = _new(http, "C")
    assert (r.status_code, r.json()["detail"]) == (429, "queue_full")
    assert [_create(http, a).status_code for a in ("D", "E", "F")] == [201, 201, 429]


def test_a_repeated_request_gets_the_waiting_update_back(on) -> None:
    """The reply to a create or a park can be lost: the Mac asks again and must learn the same thing, also from a full queue."""
    store, _, http, _ = on
    jid, first = _send(http)
    again = _park(http, jid)
    assert again.status_code == 200 and again.json() == first and first["held_until"] == store.get("jobs", jid)["held_until"]
    assert _call(http, "PUT", f"/jobs/{jid}/bundles/b1", content=b"sealed").status_code == 409
    made = _new(http, "B", client_request_id="r-1")
    assert _new(http, "C").status_code == 429
    assert (_new(http, "B", client_request_id="r-1").status_code, _new(http, "B", client_request_id="r-1").json()["job_id"]) == (201, made.json()["job_id"])


def test_update_now_starts_a_waiting_update_at_once(on) -> None:
    store, _, http, _ = on
    jid, _ = _send(http)
    assert _call(http, "POST", f"/jobs/{jid}/start", "B").status_code == 403
    r = _call(http, "POST", f"/jobs/{jid}/start")
    assert (r.status_code, r.json()) == (200, {"job_id": jid, "status": "parked"})
    assert len(http.app.state.ctx.launcher.created) == 1
    assert queue_order(store.get("jobs", jid))[0] is False  # its owner waits now, so it is not behind the builds
    assert _call(http, "POST", f"/jobs/{jid}/start").json() == {"detail": "not_waiting"}


def test_a_cancelled_update_frees_the_account_and_leaves_no_key_and_no_messages(on) -> None:
    store, broker, http, _ = on
    ctx = http.app.state.ctx
    jid, _ = _send(http)
    assert _create(http).json()["detail"] == "active_job_limit_reached"
    assert _call(http, "POST", f"/jobs/{jid}/cancel", "B").status_code == 403
    for _ in range(2):
        r = _call(http, "POST", f"/jobs/{jid}/cancel")
        assert (r.status_code, r.json()) == (200, {"job_id": jid, "status": "cancelled"})
    assert jid not in broker.parked_ids
    reconcile(ctx)
    assert store.get("jobs", jid)["bundles_purged"] and ctx.bundles.read(f"jobs/{jid}/bundles/b1.bin") is None
    assert _create(http).status_code == 201


def test_only_an_update_no_worker_has_can_be_cancelled(on) -> None:
    store, broker, http, _ = on
    build = _create(http).json()["job_id"]
    assert _call(http, "POST", f"/jobs/{build}/cancel").json() == {"detail": "not_an_update"}
    jid, _ = _send(http, "B")
    for status in ("batched", "running", "completed"):
        put(store, "jobs", jid, {**store.get("jobs", jid), "status": status})
        assert _call(http, "POST", f"/jobs/{jid}/cancel", "B").json() == {"detail": "already_started"}


def test_a_cancel_while_the_broker_is_away_still_wipes_the_key_later(on) -> None:
    _, broker, http, _ = on
    jid, _ = _send(http)
    real, broker.cancel_grant = broker.cancel_grant, lambda *_: (_ for _ in ()).throw(BrokerError(503, "broker_unavailable"))
    assert _call(http, "POST", f"/jobs/{jid}/cancel").status_code == 200
    broker.cancel_grant = real
    reconcile(http.app.state.ctx)
    assert jid not in broker.parked_ids


@pytest.mark.parametrize("lost, code", [("restart", "broker_rebooted"), ("wiped", "grant_expired")])
def test_an_update_whose_keys_are_gone_fails_soon_so_the_mac_can_send_it_again(on, lost: str, code: str) -> None:
    _, broker, http, clock = on
    jid, _ = _send(http)
    broker.parked_ids = []
    broker.boot = "b2" if lost == "restart" else broker.boot
    clock["now"] += 120
    reconcile(http.app.state.ctx)
    status = _call(http, "GET", f"/jobs/{jid}/status").json()
    assert (status["status"], status["failure_code"]) == ("failed", code)
    assert _send(http)[1]["held_until"] == SUNDAY


def test_a_broker_that_is_away_fails_no_waiting_update(on) -> None:
    store, broker, http, clock = on
    jid, _ = _send(http)
    broker.identity = lambda: (_ for _ in ()).throw(BrokerError(503, "broker_unavailable"))
    clock["now"] += 120
    reconcile(http.app.state.ctx)
    assert store.get("jobs", jid)["status"] == "held"


def test_an_update_parked_after_the_run_began_joins_it(on) -> None:
    store, _, http, clock = on
    jid = _new(http).json()["job_id"]
    _call(http, "PUT", f"/jobs/{jid}/bundles/b1", content=b"sealed")
    clock["now"] = SUNDAY + 300
    r = _park(http, jid).json()
    assert r["status"] == "parked" and "held_until" not in r and store.get("jobs", jid)["status"] == "parked"


def test_the_gpu_stops_as_soon_as_the_run_is_done_but_stays_warm_after_a_build(on) -> None:
    store, broker, http, clock = on
    jid, _ = _send(http)
    clock["now"] = SUNDAY
    reconcile(http.app.state.ctx)
    ready_worker(store, vm_deadline_unix=SUNDAY + 80000, idle_since=SUNDAY)
    first = claim(http).json()
    assert first["job_ids"] == [jid]
    put(store, "jobs", jid, {**store.get("jobs", jid), "status": "completed"})
    clock["now"] += 200
    r = claim(http, ack_claim_id=first["claim_id"]).json()
    assert (r["action"], r["drain_reason"]) == ("drain", "run_finished")

    parked_job(store, "build", "N", parked_at=clock["now"])
    broker.parked_ids = ["build"]
    ready_worker(store, vm_deadline_unix=SUNDAY + 80000, idle_since=clock["now"], in_run=True)
    first = claim(http).json()
    assert first["job_ids"] == ["build"]
    put(store, "jobs", "build", {**store.get("jobs", "build"), "status": "completed"})
    clock["now"] += 200
    assert claim(http, ack_claim_id=first["claim_id"]).json()["action"] == "wait"  # the next person may come


def test_a_run_too_large_for_the_hours_its_keys_have_left_starts_earlier() -> None:
    s, opened = Settings(**ON), SUNDAY - 20 * HOUR

    def start_of(people: int, **change: int) -> float:
        held = [{"parked_at": opened, "job_id": str(i), "park_ack": {}} for i in range(people)]
        now = opened
        while now < SUNDAY and not must_start(replace(s, **change), held, now):
            now += 60
        return (SUNDAY - now) / HOUR

    assert start_of(20) == start_of(60) == 0  # one night's run as planned
    early = start_of(500)
    assert 14 < early < 17 and early * HOUR >= 125 * 480 - 4 * HOUR  # all 125 groups fit before the first keys go
    assert start_of(500, max_workers=2) < early


def test_updates_that_arrive_during_a_run_join_it(on) -> None:
    store, broker, http, _ = on
    parked_job(store, "other", "Z", parked_at=SUNDAY - 6 * HOUR, kind="update", in_run=True)
    broker.parked_ids = ["other"]
    jid, _ = _send(http)
    reconcile(http.app.state.ctx)
    assert store.get("jobs", jid)["status"] == "parked"


def test_one_person_updating_now_does_not_start_the_run_for_everyone(on) -> None:
    store, _, http, _ = on
    now_id, wait_id = _send(http, "A")[0], _send(http, "B")[0]
    assert _call(http, "POST", f"/jobs/{now_id}/start").status_code == 200
    reconcile(http.app.state.ctx)
    assert store.get("jobs", wait_id)["status"] == "held"


def test_a_run_of_more_people_than_one_group_goes_on_with_the_next_group(on) -> None:
    store, broker, http, clock = on
    ids = ["a", "b", "c", "d", "e"]
    for n, jid in enumerate(ids):
        parked_job(store, jid, jid.upper(), parked_at=SUNDAY - 6 * HOUR + n, kind="update", in_run=True)
    broker.parked_ids, clock["now"] = list(ids), SUNDAY
    ready_worker(store, vm_deadline_unix=SUNDAY + 80000, idle_since=SUNDAY)
    first = claim(http).json()
    assert len(first["job_ids"]) == 4
    for jid in first["job_ids"]:
        put(store, "jobs", jid, {**store.get("jobs", jid), "status": "completed"})
    broker.parked_ids = [j for j in ids if j not in first["job_ids"]]
    clock["now"] += 200
    r = claim(http, ack_claim_id=first["claim_id"], gen_tenant_ids=["A", "B", "C", "D"]).json()
    assert r["action"] == "rollover"  # E still waits, and is a fifth person: a fresh model, no shutdown


def _uploaded(http: Any, account: str = "A") -> str:
    jid = _new(http, account).json()["job_id"]
    assert _call(http, "PUT", f"/jobs/{jid}/bundles/b1", account, content=b"sealed").status_code == 200
    return jid


def _keys_for(broker: Any, ttl: int | None) -> Any:
    """A broker whose park reply says it keeps the keys for ``ttl`` seconds."""
    def park(challenge_id: str, sealed: str, aad_json: str) -> dict[str, Any]:
        reply = _ack(broker, json.loads(aad_json))
        reply["ack"]["expires_in_seconds"] = ttl
        return reply
    return park


def _held(store: Any, jid: str, clock: dict[str, int], *, age: int = 60) -> None:
    """A waiting update whose keys the broker has had for ``age`` seconds (it keeps them for a day)."""
    parked_job(store, jid, jid.upper(), parked_at=clock["now"] - age, status="held", kind="update", in_run=True, held_until=SUNDAY)


@pytest.mark.parametrize("ttl", [HOUR, 22 * HOUR, None])
def test_an_update_whose_keys_would_not_last_is_refused_and_can_be_sent_again(on, ttl: int | None) -> None:
    store, broker, http, _ = on
    jid = _uploaded(http)
    good, broker.park = broker.park, _keys_for(broker, ttl)
    r = _park(http, jid)
    assert (r.status_code, r.json()) == (400, {"detail": "grant_ttl_too_short"})
    assert f"cancel_grant g-{jid} {jid}" in broker.calls and jid not in broker.parked_ids
    assert store.get("jobs", jid)["status"] == "queued"
    broker.park = good
    assert _park(http, jid).json()["held_until"] == SUNDAY


def test_the_keys_of_a_waiting_update_must_reach_past_the_run(env) -> None:  # noqa: F811
    store, broker, http, clock = _app(env, min_grant_remaining_seconds=3 * HOUR)
    clock["now"] = SUNDAY - 20 * HOUR
    jid = _uploaded(http)
    broker.park = _keys_for(broker, 24 * HOUR - 1)  # the run, the time a claim needs and the time a GPU takes add up to 24 hours
    assert _park(http, jid).json() == {"detail": "grant_ttl_too_short"}
    broker.park = _keys_for(broker, 24 * HOUR)
    assert _park(http, jid).json()["held_until"] == SUNDAY


@pytest.mark.parametrize("age", [23 * HOUR, 86400 - 1000])  # the broker lost it; its time is nearly over
def test_a_dead_waiting_update_does_not_start_the_run_for_the_others(on, age: int) -> None:
    store, broker, http, clock = on
    ctx = http.app.state.ctx
    _held(store, "ok", clock)
    _held(store, "old", clock, age=age)
    broker.parked_ids = ["ok"]
    reconcile(ctx)
    old = store.get("jobs", "old")
    assert (old["status"], old["failure_code"]) == ("failed", "grant_expired")
    assert store.get("jobs", "ok")["status"] == "held" and ctx.launcher.created == []


def test_an_ending_update_does_not_start_the_run_while_the_broker_is_away(on) -> None:
    store, broker, http, clock = on
    ctx = http.app.state.ctx
    _held(store, "ok", clock)
    _held(store, "old", clock, age=86400 - 1000)
    broker.identity = lambda: (_ for _ in ()).throw(BrokerError(503, "broker_unavailable"))
    assert release_due(ctx) == 0 and store.get("jobs", "ok")["status"] == "held"
    reconcile(ctx)  # it has too little time left for any worker, whatever the broker would say
    assert store.get("jobs", "old")["failure_code"] == "grant_expired" and store.get("jobs", "ok")["status"] == "held"
    assert ctx.launcher.created == []


def test_a_broker_without_a_policy_releases_no_update_but_dead_ones_still_fail(on) -> None:
    store, broker, http, clock = on
    clock["now"] = SUNDAY
    _held(store, "ok", clock)
    _held(store, "gone", clock, age=HOUR)
    broker.parked_ids = ["ok"]
    broker.identity = lambda: {"broker_epoch": "e1", "broker_boot_id": "b1", "policy_loaded": False}
    assert release_due(http.app.state.ctx) == 1
    assert store.get("jobs", "gone")["status"] == "failed" and store.get("jobs", "ok")["status"] == "held"


def test_a_tick_with_nothing_due_writes_nothing(on, monkeypatch: pytest.MonkeyPatch) -> None:
    store, broker, http, clock = on
    for n in range(10):
        _held(store, f"u{n}", clock)
    broker.parked_ids = [f"u{n}" for n in range(10)]
    monkeypatch.setattr(store, "run", lambda *_: pytest.fail("a transaction was opened"))
    assert release_due(http.app.state.ctx) == 0


def test_a_claim_that_is_taken_back_leaves_the_worker_as_it_was(on) -> None:
    store, broker, http, clock = on
    parked_job(store, "u", "A", parked_at=clock["now"] - 60, kind="update", in_run=True)
    broker.parked_ids = ["u"]
    broker.reserve_error = BrokerError(409, "conflict")
    ready_worker(store, vm_deadline_unix=clock["now"] + 80000, idle_since=clock["now"])
    assert claim(http).json()["action"] == "wait"
    assert store.get("workers", W)["in_run"] is False and store.get("jobs", "u")["status"] == "parked"


def test_a_build_claim_that_is_taken_back_puts_back_both_the_run_and_the_admission_time(on, monkeypatch) -> None:
    store, broker, http, clock = on
    before, at = clock["now"] - 600, clock["now"]
    parked_job(store, "u", "A", kind="update", in_run=True, status="running", batch_id="b0", worker_id=W)
    slot = {"tenant_id": "A", "batch_id": "b0", "claim_id": "c0"}
    ready_worker(store, vm_deadline_unix=clock["now"] + 80000, idle_since=None, in_run=True, slots={"u": slot}, members=["A"],
                 last_admission_at=before)
    parked_job(store, "build", "N", parked_at=clock["now"] - 60)
    broker.parked_ids = ["build"]
    broker.reserve_error = BrokerError(409, "conflict")
    during, reserve = [], broker.reserve
    seen = ("in_run", "last_admission_at")
    monkeypatch.setattr(broker, "reserve",
                        lambda *a, **kw: during.append(tuple(store.get("workers", W)[k] for k in seen)) or reserve(*a, **kw))
    assert claim(http, active_job_ids=["u"], free_slots=3).json()["action"] == "wait"
    [(_, batch)] = store.query("batches", [("status", "failed")])
    assert (during, batch["job_ids"]) == ([(False, at)], ["build"])  # the claim did change both
    assert (batch["prev_in_run"], batch["prev_last_admission_at"]) == (True, before)
    worker = store.get("workers", W)
    assert worker["slots"] == {"u": slot}
    assert worker["last_admission_at"] == before
    assert worker["in_run"] is True
    assert (store.get("jobs", "u")["status"], store.get("jobs", "build")["status"]) == ("running", "parked")


def test_a_worker_that_ends_with_the_run_before_any_reservation_is_not_a_failed_launch(on) -> None:
    store, _, http, clock = on
    ctx = http.app.state.ctx
    ready_worker(store, vm_deadline_unix=clock["now"] + 80000, idle_since=clock["now"], in_run=True)
    reconcile(ctx)
    assert store.get("workers", W)["drain_reason"] == "run_finished"
    r = http.post(f"/v1/teegen/workers/{W}/shutdown", headers={"Authorization": "Bearer w"}, json={"reason": "run_finished"})
    assert r.json() == {"ok": True, "vm_deleted": True}
    assert (store.get("fleet", "pool") or {}).get("failed_launches", 0) == 0


def test_update_now_reaches_an_update_the_run_has_already_released(on) -> None:
    store, _, http, clock = on
    jid, _ = _send(http)
    clock["now"] = SUNDAY
    reconcile(http.app.state.ctx)
    assert (store.get("jobs", jid)["status"], store.get("jobs", jid)["in_run"]) == ("parked", True)
    r = _call(http, "POST", f"/jobs/{jid}/start")
    assert (r.status_code, r.json()) == (200, {"job_id": jid, "status": "parked"})
    assert store.get("jobs", jid)["in_run"] is False


def test_the_limit_on_waiting_updates_comes_from_the_environment_and_builds_do_not_count_them(on, monkeypatch) -> None:
    assert settings_from_env({"TL_MAX_QUEUED_UPDATES": "7"}).max_queued_updates == 7
    assert settings_from_env({}).max_queued_updates == 500
    with pytest.raises(ValueError):
        settings_from_env({"TL_MAX_QUEUED_UPDATES": "-1"})
    store, _, http, _ = on
    seen, query = [], store.query
    monkeypatch.setattr(store, "query", lambda coll, filters: seen.extend(filters) or query(coll, filters))
    assert _create(http, "D").status_code == 201
    assert ("status", "parked") in seen and ("status", "held") not in seen
    assert _new(http, "B").status_code == 201
    assert ("status", "held") in seen


def test_a_worker_with_a_build_on_it_stays_warm_when_an_update_joins(on) -> None:
    store, broker, http, clock = on
    parked_job(store, "build", "N", parked_at=clock["now"] - 60)
    broker.parked_ids = ["build"]
    ready_worker(store, vm_deadline_unix=clock["now"] + 80000, idle_since=clock["now"])
    first = claim(http).json()
    assert first["job_ids"] == ["build"]
    parked_job(store, "u", "A", parked_at=clock["now"] - 60, kind="update", in_run=True)
    broker.parked_ids = ["u"]
    clock["now"] += 5
    assert claim(http, ack_claim_id=first["claim_id"], active_job_ids=["build"], free_slots=3).json()["job_ids"] == ["u"]
    assert store.get("workers", W)["in_run"] is False


def test_the_tick_ends_a_run_at_once_unless_work_waits(on) -> None:
    store, _, http, clock = on
    ctx = http.app.state.ctx
    ready_worker(store, idle_since=clock["now"], in_run=True)
    parked_job(store, "next", "N", parked_at=clock["now"])
    assert drain_unserved(ctx, W) is None and store.get("workers", W)["state"] == "ready"
    put(store, "jobs", "next", {**store.get("jobs", "next"), "status": "cancelled"})
    assert drain_unserved(ctx, W) == "run_finished" and store.get("workers", W)["state"] == "draining"


def test_a_gpu_started_by_update_now_counts_for_its_owner_even_after_a_cancel(on) -> None:
    store, _, http, _ = on
    jid, _ = _send(http)
    assert _call(http, "POST", f"/jobs/{jid}/start").status_code == 200
    ((_, worker),) = store.query("workers", [("state", "launching")])
    assert worker["launched_for"] == ["A", jid]
    assert _call(http, "POST", f"/jobs/{jid}/cancel").json() == {"job_id": jid, "status": "cancelled"}
    assert not store.get("accounts", "A").get("gpu_jobs")  # not before the GPU is up
    _register(on)
    acct = store.get("accounts", "A")
    assert list(acct["gpu_jobs"].values()) == [[jid]] and not acct["charged"]


@pytest.mark.parametrize("second_copy", ["comes later", "overtakes, broker acks", "overtakes, broker refuses"])
def test_a_repeated_park_of_a_waiting_update_gets_the_same_answer_and_starts_nothing(
        on, monkeypatch: pytest.MonkeyPatch, second_copy: str) -> None:
    store, broker, http, _ = on
    launches, parks, inner = [], [], []
    monkeypatch.setattr("scheduler.reconcile.reconcile_quietly", lambda *_, **kw: launches.append(kw))
    jid = _uploaded(http)
    park = broker.park

    def slow(challenge_id: str, sealed: str, aad_json: str) -> dict[str, Any]:
        parks.append(challenge_id)
        if second_copy != "comes later" and len(parks) == 1:  # the retry runs to the end while the first copy waits
            inner.append(_park(http, jid))
            if second_copy == "overtakes, broker refuses":
                raise BrokerError(409, "challenge_unknown_or_used")
        return park(challenge_id, sealed, aad_json)

    broker.park = slow
    outer = _park(http, jid)
    if second_copy == "comes later":
        inner.append(_park(http, jid))
    assert (outer.status_code, inner[0].status_code) == (200, 200)
    assert outer.json() == inner[0].json()
    assert (outer.json()["status"], outer.json()["held_until"]) == ("parked", SUNDAY)
    asked = len(parks)
    assert asked == (1 if second_copy == "comes later" else 2)
    assert _park(http, jid).json() == outer.json() and len(parks) == asked  # once parked, the broker is not asked again
    assert launches == [] and store.get("jobs", jid)["status"] == "held"


@pytest.mark.parametrize("act", [start, cancel])
def test_a_job_that_is_gone_is_not_found(on, act: Any) -> None:
    with pytest.raises(HTTPException) as gone:
        act(on[2].app.state.ctx, "job-gone")
    assert (gone.value.status_code, gone.value.detail) == (404, "job_not_found")


def test_an_account_creates_at_most_thirty_builds_a_day(on) -> None:
    """Each may upload 512 MB before it ends, so a cancelled or abandoned one counts too."""
    store, _, http, clock = on

    def drop(r: Any) -> None:
        assert _call(http, "POST", f"/jobs/{r.json()['job_id']}/cancel").json()["status"] == "cancelled"
    first = _new(http, client_request_id="r1")
    assert _new(http, client_request_id="r1").json()["job_id"] == first.json()["job_id"]  # a repeated create is one build
    drop(first)
    for _ in range(28):
        clock["now"] += 30  # as fast as BUILD_LIMIT lets one account go on
        drop(_new(http))
    clock["now"] += 90
    last = _new(http, kind="build", client_request_id="r30")
    assert last.status_code == 201
    put(store, "jobs", last.json()["job_id"], {**store.get("jobs", last.json()["job_id"]), "status": "failed"})
    for kind in ("update", "build"):
        r = _new(http, kind=kind)
        assert (r.status_code, r.json()) == (429, {"detail": "daily_job_limit_reached"})
    assert _new(http, kind="build", client_request_id="r30").json()["job_id"] == last.json()["job_id"]
    assert _new(http, "B").status_code == 201
    clock["now"] += 86400
    assert _new(http, kind="build").status_code == 201


def test_the_limit_on_created_builds_grows_with_the_daily_limit(env) -> None:  # noqa: F811
    """A deployment may sign several users in as one account, with a higher daily limit."""
    _, _, http, clock = _app(env, max_jobs_per_account_per_day=50)
    for _ in range(60):
        clock["now"] += 30
        r = _new(http)
        assert r.status_code == 201, r.text
        _call(http, "POST", f"/jobs/{r.json()['job_id']}/cancel")
