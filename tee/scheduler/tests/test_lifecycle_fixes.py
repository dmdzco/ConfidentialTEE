"""Claim, rollover, launch and result lifecycle behaviour."""

# ruff: noqa: F811  (a test that takes the imported ``env`` fixture names it again)
from __future__ import annotations

import logging
from dataclasses import replace
from typing import Any

import pytest
from fastapi.testclient import TestClient

from scheduler.app import create_app
from scheduler.blobs import MemoryBlobs
from scheduler.broker import BrokerError
from scheduler.config import STANDARD_GRANT_MODE, Settings
from scheduler.launcher import CapacityError
from scheduler.reconcile import (
    CREATE_GRACE_SECONDS,
    _cleanup_abandoned_zones,
    _create_vm,
    _delete_stopping,
    _next_zone,
    _record_cleanup_zone,
    _set_launch,
    _watch_workers,
    drain_worker,
    reconcile,
)
from scheduler.store import MemoryStore
from scheduler.tests.test_routes import (
    NOW,
    PUB,
    W,
    WORKER_AUTH,
    Accounts,
    FakeBroker,
    NoVMs,
    Workers,
    _creating,
    _launching,
    _release,
    _releases,
    _reserved_claim,
    claim,
    env,  # noqa: F401  (the fixture)
    heartbeat,
    parked_job,
    put,
    ready_worker,
    signed_slot_done,
)


def edit(store: MemoryStore, coll: str, doc_id: str, **fields: Any) -> None:
    put(store, coll, doc_id, {**store.get(coll, doc_id), **fields})


def consent(store: MemoryStore, jid: str, max_tenants: int) -> None:
    ack = store.get("jobs", jid)["park_ack"]["ack"]
    edit(store, "jobs", jid, park_ack={"ack": {**ack, "cobatch": {"mode": STANDARD_GRANT_MODE, "max_tenants": max_tenants}}})


def hand_back(http: TestClient, route: str, jid: str, claimed: dict[str, Any]) -> None:
    if route == "slot-done":
        r = http.post(f"/v1/teegen/workers/{W}/slot-done", headers=WORKER_AUTH,
                      json=signed_slot_done(jid, claimed["batch_id"], claimed["attempt_id"], "unreleased"))
    else:
        r = http.post(f"/v1/teegen/batches/{claimed['batch_id']}/worker/complete", headers=WORKER_AUTH,
                      json={"attempt_id": claimed["attempt_id"], "release_state": "unreleased"})
    assert r.status_code == 200, r.text


def before_next_txn(store: MemoryStore, change: Any) -> None:
    """Run ``change`` between what a handler read outside its transaction and the transaction itself."""
    run = store.run

    def first(fn: Any, **kw: Any) -> Any:
        store.run = run
        change()
        return run(fn, **kw)
    store.run = first


@pytest.mark.parametrize("route", ["slot-done", "complete"])
@pytest.mark.parametrize("later_claim", [False, True])
def test_a_claim_the_worker_acknowledged_and_handed_back_leaves_the_generation_as_it_was(env, route, later_claim) -> None:
    store, broker, http, clock = env
    ready_worker(store, pinned_cap=None)
    parked_job(store, "a", "A")
    broker.parked_ids = ["a"]
    a = claim(http).json()
    _releases(broker, "a")
    assert _release(http, a["batch_id"], a["attempt_id"]).status_code == 200
    parked_job(store, "b", "B")
    consent(store, "b", 2)
    parked_job(store, "d", "D", parked_at=NOW - 30)  # cannot join next to b: the generation closes
    broker.parked_ids = ["b", "d"]
    clock["now"] += 10
    b = claim(http, active_job_ids=["a"], free_slots=3, ack_claim_id=a["claim_id"]).json()
    w = store.get("workers", W)
    assert (w["closed"], w["cap"], w["last_admission_at"]) == (True, 2, NOW + 10)
    clock["now"] += 10
    claim(http, active_job_ids=["a", "b"], free_slots=2, ack_claim_id=b["claim_id"])
    assert store.get("workers", W)["pending"] is None
    if later_claim:  # an admission after b's own must keep its time
        edit(store, "workers", W, last_admission_at=NOW + 15)
    hand_back(http, route, "b", b)
    w = store.get("workers", W)
    assert (w["closed"], w["cap"], w["pinned_cap"]) == (False, 4, 4)
    assert w["last_admission_at"] == (NOW + 15 if later_claim else NOW)


def test_a_new_generation_keeps_the_cap_of_a_claim_that_is_still_pending(env) -> None:
    store, broker, http, _ = env
    ready_worker(store)
    parked_job(store, "b", "B")
    consent(store, "b", 2)
    broker.parked_ids, broker.reserve_error = ["b"], BrokerError(503, "broker_unavailable")
    claim(http)
    edit(store, "workers", W, closed=True, pinned_cap=2)
    claim(http, generation=1)
    w = store.get("workers", W)
    assert (w["generation"], w["closed"], w["pinned_cap"], w["cap"]) == (1, False, None, 2)
    broker.reserve_error = BrokerError(409, "requested job_id is not parked")
    claim(http, generation=1)
    w = store.get("workers", W)
    assert (w["pending"], w["slots"], w["cap"]) == (None, {}, None)


def test_a_rollover_with_a_stale_slot_is_not_asked_for_again(env) -> None:
    store, _, http, _ = env
    ready_worker(store, closed=True, cap=2, slots={"old": {"tenant_id": "A", "batch_id": "b", "claim_id": "c"}})
    parked_job(store, "e", "E")
    assert heartbeat(http, generation=1)["rollover_requested"] is False
    assert store.get("workers", W)["closed"] is False


def test_a_worker_of_an_older_scheduler_keeps_its_cap_until_a_new_generation(env) -> None:
    store, _, http, _ = env
    batch = _reserved_claim(store, {"j": "A"})  # its slots carry no cap
    assert "pinned_cap" not in store.get("workers", W)  # nor does the worker document have the newer field
    edit(store, "workers", W, cap=2)
    hand_back(http, "slot-done", "j", {"batch_id": batch, "attempt_id": "att-1"})
    assert store.get("workers", W)["cap"] == 2
    heartbeat(http, generation=1)
    assert store.get("workers", W)["cap"] is None


def test_a_pending_claim_is_retried_instead_of_rolled_over_and_does_not_hold_an_idle_worker(env) -> None:
    store, broker, http, clock = env
    ctx = http.app.state.ctx
    ctx.launcher.status = lambda *_: "RUNNING"
    ready_worker(store)
    parked_job(store, "j", "A")
    broker.parked_ids, broker.reserve_error = ["j"], BrokerError(503, "broker_unavailable")
    broker.cancel_result = BrokerError(503, "broker_unavailable")
    claim(http)
    parked_job(store, "k", "B")
    edit(store, "workers", W, closed=True)
    assert heartbeat(http)["rollover_requested"] is False
    reconcile(ctx)  # the idle time of the pending claim starts
    clock["now"] += ctx.settings.worker_idle_timeout_seconds  # and no model restart is added to it
    heartbeat(http)
    reconcile(ctx)
    assert store.get("workers", W)["drain_reason"] == "broker_unavailable"


def test_a_claim_past_its_lease_is_not_retried_and_goes_back_on_a_ready_worker(env) -> None:
    store, broker, http, clock = env
    ctx = http.app.state.ctx
    ctx.launcher.status = lambda *_: "RUNNING"
    parked_job(store, "busy", "B")  # it is building meanwhile, so the idle limit does not apply
    edit(store, "jobs", "busy", status="running", batch_id="b0", worker_id=W)
    ready_worker(store, slots={"busy": {"tenant_id": "B", "batch_id": "b0", "claim_id": "c0"}}, idle_since=None)
    parked_job(store, "j", "A")
    broker.parked_ids, broker.reserve_error = ["j"], BrokerError(503, "broker_unavailable")
    active = {"active_job_ids": ["busy"], "free_slots": 3}
    claim(http, **active)
    reserves = broker.calls.count("reserve")
    clock["now"] = NOW + 1859
    assert claim(http, ack_claim_id="claim-before", **active).json()["action"] == "wait"
    w = store.get("workers", W)
    assert broker.calls.count("reserve") == reserves
    assert (w["last_seen_at"], w["acks"][-1]) == (NOW + 1859, "claim-before")
    reconcile(ctx)
    assert store.get("jobs", "j")["status"] == "batched"
    clock["now"] += 1
    reconcile(ctx)
    assert store.get("jobs", "j")["status"] == "parked"
    assert (store.get("workers", W)["pending"], store.get("workers", W)["state"]) == (None, "ready")


def test_a_pending_claim_without_its_batch_is_dropped(env) -> None:
    store, _, http, _ = env
    ready_worker(store, slots={"j": {"tenant_id": "A", "batch_id": "gone", "claim_id": "c"}},
                 pending={"claim_id": "c", "batch_id": "gone", "job_ids": ["j"], "state": "reserving"})
    assert claim(http).json()["action"] == "wait"
    w = store.get("workers", W)
    assert (w["pending"], w["slots"], w["state"]) == (None, {}, "ready")


def test_a_release_pins_the_cap_of_what_it_released(env) -> None:
    store, broker, http, _ = env
    batch = _reserved_claim(store, {"j": "A"})
    consent(store, "j", 2)
    edit(store, "workers", W, cap=4)
    _releases(broker, "j")
    assert _release(http, batch).status_code == 200
    w = store.get("workers", W)
    assert (w["pinned_cap"], w["cap"], w["first_released_at"]) == (2, 2, NOW)


def test_a_claim_the_broker_had_released_keeps_the_generation_bound(env) -> None:
    store, broker, http, _ = env
    batch = _reserved_claim(store, {"j": "A"})
    w = store.get("workers", W)
    w["slots"]["j"]["cap"] = 2
    put(store, "workers", W, {**w, "cap": 2, "closed": True, "last_admission_at": NOW - 10})
    broker.cancel_result = BrokerError(409, "batch_already_released")
    hand_back(http, "slot-done", "j", {"batch_id": batch, "attempt_id": "att-1"})
    w = store.get("workers", W)
    assert (w["pinned_cap"], w["cap"], w["closed"], w["last_admission_at"], w["slots"]) == (2, 2, True, NOW - 10, {})


def _launch_until_done(env, ctx: Any, clock: dict[str, int], step: int) -> dict[str, Any]:
    store = env[0]
    for _ in range(8):
        clock["now"] += step
        reconcile(ctx)
    return store.get("workers", W)


@pytest.mark.parametrize(("z1", "z2", "reason", "counted"), [
    ("failed", "failed", "create_failed", 1), ("stockout", "failed", "zone_stockout", 0),
    ("failed", "stockout", "zone_stockout", 0), ("missing", "failed", "zone_stockout", 0)])
def test_only_launches_that_fail_everywhere_count_against_the_fleet(env, z1, z2, reason, counted) -> None:
    store, _, _, clock = env
    ctx, cloud = _creating(env, "z1", "z2")

    def create(name: str, zone: str, metadata: dict, labels: dict) -> str:
        cloud.creates.append(zone)
        return f"op-{zone}"
    cloud.create = create
    cloud.create_operation_error = lambda op, zone: {"z1": z1, "z2": z2}[zone].replace("missing", "") or None
    reconcile(ctx)  # the insert into z1 is accepted
    clock["now"] += CREATE_GRACE_SECONDS if z1 == "missing" else 0  # an accepted insert that never shows a VM
    w = _launch_until_done(env, ctx, clock, 60)
    assert cloud.creates == ["z1", "z2"]
    assert (w["state"], w["drain_reason"]) == ("terminated", reason)
    assert store.get("fleet", "pool").get("failed_launches", 0) == counted


def test_inserts_that_only_raise_end_as_a_failed_create(env) -> None:
    store, _, _, clock = env
    ctx, cloud = _creating(env, "z1", "z2")

    def broken(name: str, zone: str, metadata: dict, labels: dict) -> None:
        raise RuntimeError("403 permission denied")
    cloud.create = broken
    w = _launch_until_done(env, ctx, clock, CREATE_GRACE_SECONDS + 1)
    assert w["drain_reason"] == "create_failed" and store.get("fleet", "pool")["failed_launches"] == 1


def test_a_stockout_is_remembered_when_the_delete_after_it_fails(env) -> None:
    store, _, _, clock = env
    ctx, cloud = _creating(env, "z1")

    def full(name: str, zone: str, metadata: dict, labels: dict) -> None:
        raise CapacityError("z1")
    cloud.create, cloud.delete = full, lambda name, zone: False
    reconcile(ctx)
    assert store.get("workers", W)["stockout"] is True

    def broken(name: str, zone: str, metadata: dict, labels: dict) -> None:
        raise RuntimeError("503")
    cloud.create, cloud.delete = broken, lambda name, zone: True
    w = _launch_until_done(env, ctx, clock, CREATE_GRACE_SECONDS + 1)
    assert w["drain_reason"] == "zone_stockout"


def test_a_leaving_worker_gets_no_work_and_keeps_its_own_drain_reason(env) -> None:
    store, broker, http, _ = env
    ready_worker(store, leaving=True, idle_since=NOW - 2000)
    parked_job(store, "j", "A")
    broker.parked_ids = ["j"]
    assert claim(http).json()["action"] == "wait"
    w = store.get("workers", W)
    assert (w["state"], w.get("drain_reason")) == ("ready", None)


def test_a_claim_the_worker_has_moved_on_from_cannot_drain_it(env) -> None:
    store, broker, http, _ = env
    ready_worker(store, acks=[None, "c1", "c2"])
    broker.epoch = "e2"
    assert claim(http, ack_claim_id="c1").json()["action"] == "wait"
    assert store.get("workers", W)["state"] == "ready"
    assert claim(http, ack_claim_id="c2").json()["action"] == "drain"


def test_a_small_clock_difference_between_instances_does_not_drop_a_claim(env) -> None:
    store, broker, http, _ = env
    ready_worker(store, last_claim_at=NOW + 0.5)
    parked_job(store, "j", "A")
    broker.parked_ids = ["j"]
    assert claim(http).json()["action"] == "run_claim"
    assert store.get("workers", W)["last_claim_at"] == NOW + 0.5


def test_a_job_taken_while_the_launch_was_checking_grants_boots_nothing(env) -> None:
    store, broker, http, _ = env
    ctx = http.app.state.ctx
    parked_job(store, "j", "A")
    broker.parked_ids, listed = ["j"], broker.parked

    def taken() -> list[dict[str, str]]:
        edit(store, "jobs", "j", status="batched")
        return listed()
    broker.parked = taken
    reconcile(ctx)
    assert ctx.launcher.created == []


@pytest.mark.parametrize(("status", "code", "counted"), [
    ("cancelled", None, True), ("failed", "grant_expired", True), ("failed", "broker_rebooted", False)])
def test_a_gpu_boot_counts_even_if_its_build_ended_first(env, status, code, counted) -> None:
    store, _, http, _ = env
    parked_job(store, "j", "A")
    edit(store, "jobs", "j", status=status, failure_code=code)
    _launching(store, launch_at=NOW, launched_for=["A", "j"])
    r = http.post(f"/v1/teegen/workers/{W}/register", headers=WORKER_AUTH,
                  json={"worker_boot_pub_b64": PUB, "boot_nonce": "n" * 16, "capacity_slots": 4})
    assert r.status_code == 200, r.text
    assert bool(store.get("accounts", "A").get("gpu_jobs")) is counted


def test_two_passes_count_one_failed_launch_once(env, caplog) -> None:
    store, _, http, _ = env
    ctx = http.app.state.ctx
    ready_worker(store, state="terminating", drain_reason="vllm_unhealthy")
    put(store, "fleet", "pool", {"workers": [W], "failed_launches": 2})

    def delete(name: str, zone: str) -> bool:
        ctx.launcher.delete = lambda *_: True
        assert _delete_stopping(ctx) == 1  # another instance finishes first
        return True
    ctx.launcher.delete = delete
    with caplog.at_level(logging.ERROR, logger="scheduler"):
        assert _delete_stopping(ctx) == 0
    assert store.get("fleet", "pool")["failed_launches"] == 3
    assert caplog.text.count("launches_paused_after_failures") == 1


def test_a_lost_slot_drains_even_while_another_claim_is_pending(env) -> None:
    store, _, http, _ = env
    _reserved_claim(store, {"j": "A"})
    parked_job(store, "s", "S")
    edit(store, "jobs", "s", status="running", batch_id="b0")
    w = store.get("workers", W)
    w["slots"]["s"] = {"tenant_id": "S", "batch_id": "b0", "claim_id": "c0"}
    put(store, "workers", W, w)
    r = claim(http).json()
    assert (r["action"], r["drain_reason"]) == ("drain", "slot_state_lost")


@pytest.mark.parametrize(("moved", "detail"), [
    ({"batch_id": "b2", "attempt_id": "att-2"}, "batch_id_mismatch"), ({"attempt_id": "att-2"}, "stale_attempt"),
    ({"status": "completed", "committed_attempt_id": "att-1"}, "job_already_completed")])
def test_a_late_failure_report_does_not_end_a_job_that_moved_on(env, moved, detail) -> None:
    store, _, http, _ = env
    _reserved_claim(store, {"j": "A"})
    before_next_txn(store, lambda: edit(store, "jobs", "j", **moved))
    r = http.post("/v1/teegen/jobs/j/worker/fail", headers=WORKER_AUTH, json={})
    assert (r.status_code, r.json()["detail"]) == (409, detail)
    assert store.get("jobs", "j")["status"] != "failed"


def test_an_upload_that_resumed_while_the_tick_ran_is_kept(env) -> None:
    store, _, http, _ = env
    ctx = http.app.state.ctx
    put(store, "jobs", "q", {"job_id": "q", "account_id": "A", "tenant_id": "A", "status": "queued",
                             "created_at": NOW - 4000, "last_activity_at": NOW - 4000, "bundles_purged": False})
    before_next_txn(store, lambda: edit(store, "jobs", "q", last_activity_at=NOW))
    reconcile(ctx)
    assert store.get("jobs", "q")["status"] == "queued"


def test_a_grant_no_claim_can_take_fails_and_is_wiped_on_the_same_tick(env) -> None:
    store, broker, http, _ = env
    ctx = http.app.state.ctx
    ctx.settings = replace(ctx.settings, gpu_zones=())
    parked_job(store, "short", "A", parked_at=NOW - 86400 + 2000, grant_id="g-short")
    parked_job(store, "solo", "B", grant_id="g-solo")
    consent(store, "solo", 1)
    parked_job(store, "fine", "C", parked_at=NOW - 86400 + 2400)
    broker.parked_ids = ["short", "solo", "fine"]
    reconcile(ctx)
    assert [store.get("jobs", j)["status"] for j in ("short", "solo", "fine")] == ["failed", "failed", "parked"]
    assert broker.parked_ids == ["fine"]


def test_result_parts_are_bounded_and_listed_once() -> None:
    store, broker = MemoryStore(), FakeBroker()
    settings = Settings(base_url="https://s.test", max_result_bytes=4096, max_result_part_bytes=1024)
    app = create_app(settings, store=store, bundles=MemoryBlobs(), results=MemoryBlobs(), broker=broker, launcher=NoVMs(),
                     client_verifier=Accounts(), worker_verifier=Workers(), clock=lambda: NOW)
    http = TestClient(app, raise_server_exceptions=False)
    _reserved_claim(store, {"j": "A"}, prev_manifest_hash=None)
    edit(store, "jobs", "j", status="running")
    headers = {**WORKER_AUTH, "X-Attempt-Id": "att-1"}

    def part(member: str, index: int, size: int) -> Any:
        return http.put(f"/v1/teegen/jobs/j/worker/result-parts/{member}/{index}", headers=headers, content=b"x" * size)

    def commit(count: int = 1, size: int = 1, **body: Any) -> tuple[int, str]:
        one = {"part_count": count, "bytes": size, "sha256": "a" * 64}
        r = http.post("/v1/teegen/jobs/j/result", headers=WORKER_AUTH, json={
            "attempt_id": "att-1", "seq": 1, "wrapped_artifact_keys_b64": "k", "manifest_json_b64": "m",
            "manifest_signature_b64": "s", "sealed_members": {"manifest.json": "x"},
            "result_parts": {"graph.db": one, "graph-state.json": one}, **body})
        return r.status_code, r.json().get("detail", "")

    assert part("graph.db", 256, 1).status_code == 400
    assert part("graph.db", 0, 1000).status_code == 200
    assert commit() == (400, "missing result part graph-state.json/0")
    assert part("graph-state.json", 0, 1000).status_code == 200
    assert commit(count=257) == (400, "invalid result part")
    assert commit(manifest_json_b64="m" * 5000) == (413, "result_too_large")
    assert commit(manifest_json_b64="m" * 2500) == (413, "result_too_large")  # fits alone, not with the stored parts
    assert commit(unknown=1) == (422, "invalid result commit")
    assert commit(size=1025)[0] == 200  # the declared size, even over a part's limit, is not the stored ciphertext's


def test_a_late_create_reply_adds_its_operation_and_never_removes_one(env) -> None:
    store, _, http, _ = env
    ctx = http.app.state.ctx
    attempt = {"state": "creating", "zone_index": 0, "at": NOW}

    def reply(op: str | None) -> bool:
        return _set_launch(ctx, W, attempt, expect_state="creating",
                           launch={**attempt, "state": "created", "at": NOW + 50, "op": op})

    _launching(store, launch_at=NOW, launch={**attempt, "state": "created", "op": "op-123"})
    assert reply(None) is False and reply("op-456") is False
    assert store.get("workers", W)["launch"]["op"] == "op-123"
    _launching(store, launch_at=NOW, launch={**attempt, "state": "created", "op": None})
    assert reply("op-456") is True
    assert store.get("workers", W)["launch"] == {**attempt, "state": "created", "op": "op-456"}


@pytest.mark.parametrize("moved", [{"zone": "z2"}, {"state": "terminating"}, {"state": "terminated"}, {"state": "failed"}])
def test_an_insert_that_lands_after_the_launch_moved_on_is_noted_for_cleanup(env, moved) -> None:
    store, _, _, _ = env
    ctx, cloud = _creating(env, "z1", "z2")

    def meanwhile(n: int, zone: str) -> None:
        w = store.get("workers", W)
        if "zone" in moved:
            w["launch"] = {"state": "creating", "zone_index": 1, "at": NOW}
        put(store, "workers", W, {**w, **moved})
    cloud.hook = meanwhile
    _create_vm(ctx, W)
    w = store.get("workers", W)
    assert cloud.vms == set() and w["cleanup_zones"] == {"z1": NOW} and w["cleanup_pending"] is True


def test_a_left_zone_is_deleted_again_until_no_vm_can_appear_there(env) -> None:
    store, _, _, clock = env
    ctx, cloud = _creating(env, "z1", "z2")
    deletes, gone = [], {"z1": True}

    def delete(name: str, zone: str) -> bool:
        deletes.append(zone)
        return gone.get(zone, True)
    cloud.delete = delete
    _next_zone(ctx, W, {"zone_index": 0})
    assert store.get("workers", W)["cleanup_zones"] == {"z1": NOW}
    clock["now"] = NOW + CREATE_GRACE_SECONDS - 1
    assert _cleanup_abandoned_zones(ctx) == 0
    clock["now"] += 1
    gone["z1"] = False
    assert _cleanup_abandoned_zones(ctx) == 0
    gone["z1"] = True
    assert _cleanup_abandoned_zones(ctx) == 1
    w = store.get("workers", W)
    assert (w["cleanup_zones"], w["cleanup_pending"], deletes) == ({}, False, ["z1"] * 4)


def test_a_long_flex_start_wait_is_added_to_the_registration_time(env) -> None:
    store, _, http, clock = env
    ctx = http.app.state.ctx
    ctx.settings = replace(ctx.settings, flex_start_wait_seconds=3600)
    ctx.launcher.status = lambda *_: "PROVISIONING"
    _launching(store, launch_at=NOW)
    clock["now"] = NOW + ctx.settings.worker_registration_timeout_seconds + 3599
    reconcile(ctx)
    assert store.get("workers", W)["state"] == "launching"
    clock["now"] += 1
    reconcile(ctx)
    assert store.get("workers", W)["drain_reason"] == "worker_timeout"


def test_an_abandoned_zone_is_watched_for_the_whole_flex_start_wait(env) -> None:
    store, _, _, clock = env
    ctx, cloud = _creating(env, "z1", "z2")
    ctx.settings = replace(ctx.settings, flex_start_wait_seconds=1200)
    _next_zone(ctx, W, {"zone_index": 0})
    deletes: list[str] = []

    def delete(name: str, zone: str) -> bool:
        deletes.append(zone)
        cloud.vms.discard(zone)
        return True
    cloud.delete = delete
    clock["now"] = NOW + 1050
    cloud.vms.add("z1")  # the queued request is granted late
    assert _cleanup_abandoned_zones(ctx) == 0
    assert (deletes, cloud.vms, store.get("workers", W)["cleanup_zones"]) == (["z1"], set(), {"z1": NOW})
    clock["now"] = NOW + 1500
    assert _cleanup_abandoned_zones(ctx) == 1
    w = store.get("workers", W)
    assert (w["cleanup_zones"], w["cleanup_pending"]) == ({}, False)


def test_a_later_insert_into_a_left_zone_is_not_wiped_by_a_cleanup_already_running(env) -> None:
    store, _, _, clock = env
    ctx, _cloud = _creating(env, "z1", "z2")
    _next_zone(ctx, W, {"zone_index": 0})
    clock["now"] = NOW + CREATE_GRACE_SECONDS
    before_next_txn(store, lambda: _record_cleanup_zone(ctx, W, "z1", clock["now"]))
    _cleanup_abandoned_zones(ctx)
    _record_cleanup_zone(ctx, W, "z1", NOW)  # an older time never rewinds it
    w = store.get("workers", W)
    assert (w["cleanup_zones"], w["cleanup_pending"]) == ({"z1": clock["now"]}, True)


def test_draining_a_launching_worker_leaves_its_zone_to_be_cleaned_up(env) -> None:
    store, _, http, _ = env
    _launching(store, launch_at=NOW)
    assert drain_worker(http.app.state.ctx, W) == "terminating"
    w = store.get("workers", W)
    assert (w["cleanup_zones"], w["cleanup_pending"]) == ({"z1": NOW}, True)


@pytest.mark.parametrize(("waited", "reason"), [(299, "create_failed"), (300, "zone_stockout"), (301, "zone_stockout")])
def test_an_operation_that_fails_after_the_flex_start_wait_is_a_stockout(env, waited, reason) -> None:
    store, _, http, clock = env
    ctx = http.app.state.ctx
    ctx.settings = replace(ctx.settings, gpu_zones=("z1",), flex_start_wait_seconds=300)
    ctx.launcher.create_operation_error = lambda *_: "failed"
    _launching(store, launch_at=NOW, launch={"state": "created", "zone_index": 0, "at": NOW, "op": "op-1"})
    clock["now"] = NOW + waited
    reconcile(ctx)
    assert store.get("workers", W)["drain_reason"] == reason


# A VM that boots, crashes and stops before it registers (no /shutdown call): the tick must not wait out the registration timeout.

CREATED = {"state": "created", "zone_index": 0, "at": NOW, "op": "op-1"}


@pytest.mark.parametrize("stopped", ["TERMINATED", "STOPPED"])
def test_vms_that_stop_before_registering_are_replaced_at_once_until_launches_pause(env, stopped, caplog) -> None:
    store, broker, http, clock = env
    ctx, vms = http.app.state.ctx, http.app.state.ctx.launcher
    ctx.settings = replace(ctx.settings, flex_start_wait_seconds=1200)
    status, deleted, gone = {"now": "RUNNING"}, [], {"now": False}
    vms.status = lambda *_: status["now"]
    vms.delete = lambda name, zone: deleted.append((name, zone)) or gone["now"]
    parked_job(store, "j", "A")
    broker.parked_ids = ["j"]

    def tick() -> dict[str, Any]:
        clock["now"] += 60
        reconcile(ctx)
        return store.get("fleet", "pool")

    [first] = tick()["workers"]
    assert tick()["workers"] == [first] and deleted == []  # it is still booting
    status["now"] = stopped
    assert tick()["workers"] == [first]  # its delete is not confirmed yet, so nothing replaces it
    w = store.get("workers", first)
    assert (w["state"], w["drain_reason"], w["stopping_at"]) == ("terminating", "worker_vm_lost", clock["now"])
    assert deleted == [(vms.created[0], "z1")] and len(vms.created) == 1
    gone["now"] = True
    fleet = tick()
    assert store.get("workers", first)["state"] == "terminated"
    assert (fleet["failed_launches"], bool(fleet.get("launches_paused")), len(vms.created)) == (1, False, 2)
    for _ in range(4):
        fleet = tick()
    assert (fleet["failed_launches"], fleet["launches_paused"], fleet["workers"]) == (3, True, [])
    assert len(vms.created) == 3 and {name for name, _ in deleted} == set(vms.created)
    assert store.get("jobs", "j")["status"] == "parked"  # it waits for the operator to resume
    assert caplog.text.count("vm_stopped_before_registering") == 3


@pytest.mark.parametrize("status", ["PENDING", "PROVISIONING", "STAGING", "RUNNING", None, "UNKNOWN", "unreadable",
                                    "STOPPING"])  # STOPPING may be a failed insert being undone: its operation says which
def test_a_vm_that_may_still_come_up_is_left_alone(env, status) -> None:
    store, _, http, clock = env
    ctx = http.app.state.ctx
    ctx.settings = replace(ctx.settings, gpu_zones=("z1", "z2"), flex_start_wait_seconds=1200)

    def read(*_: Any) -> str | None:
        if status == "unreadable":
            raise RuntimeError("503")
        return status
    ctx.launcher.status, ctx.launcher.create_operation_error = read, lambda *_: None
    _launching(store, launch_at=NOW, launch=CREATED)
    before = store.get("workers", W)
    for waited in (0, 60, 1499):  # up to the end of the flex-start wait and its margin
        clock["now"] = NOW + waited
        reconcile(ctx)
        assert store.get("workers", W) == before


def test_a_stopped_vm_does_not_end_a_launch_whose_insert_is_not_confirmed(env) -> None:
    store, _, _, clock = env
    ctx, cloud = _creating(env, "z1", "z2")
    cloud.status = lambda *_: "TERMINATED"

    def lost_reply(n: int, zone: str) -> None:
        raise RuntimeError("timeout")
    cloud.hook = lost_reply
    before = store.get("workers", W)
    clock["now"] += 60
    reconcile(ctx)
    assert store.get("workers", W) == before and cloud.creates == ["z1"]  # the insert is sent again instead
    cloud.hook = lambda n, zone: None
    reconcile(ctx)
    assert store.get("workers", W)["launch"]["state"] == "created"
    reconcile(ctx)
    assert store.get("workers", W)["drain_reason"] == "worker_vm_lost"


def test_a_failed_insert_is_a_stockout_even_if_its_vm_shows_as_stopped(env) -> None:
    store, _, http, _ = env
    ctx = http.app.state.ctx
    ctx.settings = replace(ctx.settings, gpu_zones=("z1", "z2"))
    ctx.launcher.status, ctx.launcher.create_operation_error = lambda *_: "TERMINATED", lambda *_: "stockout"
    _launching(store, launch_at=NOW, launch=CREATED)
    reconcile(ctx)
    w = store.get("workers", W)
    assert (w["state"], w["zone"], store.get("fleet", "pool").get("failed_launches", 0)) == ("launching", "z2", 0)


@pytest.mark.parametrize("moved", [{"state": "ready"}, {"zone": "z2", "launch": {**CREATED, "zone_index": 1}}])
def test_a_stopped_vm_does_not_end_a_worker_that_moved_on_while_it_was_checked(env, moved) -> None:
    store, _, http, _ = env
    ctx = http.app.state.ctx
    ctx.launcher.create_operation_error = lambda *_: None
    _launching(store, launch_at=NOW, launch=CREATED)

    def meanwhile(*_: Any) -> str:
        edit(store, "workers", W, **moved)
        return "TERMINATED"
    ctx.launcher.status = meanwhile
    _watch_workers(ctx)
    assert store.get("workers", W)["state"] == moved.get("state", "launching")
