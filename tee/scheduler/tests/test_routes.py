"""In-process route tests for the branches the acceptance scenarios do not reach."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import inspect
import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from scheduler.app import create_app
from scheduler.auth import WorkerIdentity
from scheduler.blobs import MemoryBlobs
from scheduler.broker import BrokerError
from scheduler.config import REQUIRED_MEMBERS, STANDARD_GRANT_MODE, Settings, settings_from_env
from scheduler.core import RateLimit
from scheduler.launcher import CapacityError
from scheduler.reconcile import _create_vm, _purge_bundles, reconcile
from scheduler.store import MemoryStore
from scheduler.worker_api import _cancel_and_repark

NOW = 2_000_000_000
W = "w-0000000000000001"
VM = WorkerIdentity(instance_id="77", instance_name=f"tl-teegen-pool-{W}", zone="z1", project_id="p", email="", sub="")
KEY = Ed25519PrivateKey.generate()
PUB = base64.b64encode(KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()


class FakeBroker:
    def __init__(self) -> None:
        self.epoch, self.boot = "e1", "b1"
        self.parked_ids: list[str] | None = []
        self.reserve_error: BrokerError | None = None
        self.attestation_error: BrokerError | None = None
        self.cancel_result: Any = {"cancelled": True}
        self.calls: list[str] = []

    def identity(self) -> dict[str, str]:
        return {"broker_epoch": self.epoch, "broker_boot_id": self.boot}

    def attestation(self, client_nonce_b64: str, *, allocate_challenge: bool = True, timeout: Any = None) -> dict[str, Any]:
        self.calls.append(f"attestation challenge={allocate_challenge}")
        if self.attestation_error:
            raise self.attestation_error
        return {"identity_doc": {"boot_id": self.boot}, "oidc_jwt": f"jwt-for-{client_nonce_b64}"}

    def parked(self) -> list[dict[str, str]]:
        return [{"job_id": j, "grant_id": f"g-{j}"} for j in self.parked_ids or []]

    def cancel_grant(self, grant_id: str, job_id: str) -> dict[str, Any]:
        self.calls.append(f"cancel_grant {grant_id} {job_id}")
        self.parked_ids = [j for j in self.parked_ids or [] if j != job_id]
        return {"grant_id": grant_id, "cancelled": True}

    def reserve(self, batch_id: str, job_ids: list[str], *, max_jobs: int) -> dict[str, Any]:
        self.calls.append("reserve")
        if self.reserve_error:
            raise self.reserve_error
        return {"reservation": {"batch_id": batch_id, "job_ids": job_ids, "attempt_id": f"att-{batch_id}"},
                "signature_b64": "sig", "lease_expires_at": NOW + 1800}

    def cancel_batch(self, batch_id: str) -> dict[str, Any]:
        self.calls.append("cancel")
        if isinstance(self.cancel_result, BrokerError):
            raise self.cancel_result
        return self.cancel_result


class NoVMs:
    def __init__(self) -> None:
        self.created: list[str] = []

    def create(self, name: str, zone: str, metadata: dict, labels: dict) -> None:
        self.created.append(name)

    def status(self, name: str, zone: str) -> None:
        return None

    def delete(self, name: str, zone: str) -> bool:
        return True


class Accounts:
    def verify(self, token: str) -> str:
        return token


class Workers:
    def verify(self, token: str, **_: Any) -> WorkerIdentity:
        return VM


@pytest.fixture
def env():
    store, broker, clock = MemoryStore(), FakeBroker(), {"now": NOW}
    app = create_app(Settings(base_url="https://s.test", gpu_zones=("z1",), operator_token="op",
                              broker_release={"release": 1}, broker_release_rekor={"rekor": 1}), store=store, bundles=MemoryBlobs(),
                     results=MemoryBlobs(), broker=broker, launcher=NoVMs(), client_verifier=Accounts(),
                     worker_verifier=Workers(), clock=lambda: clock["now"])
    http = TestClient(app, raise_server_exceptions=False)
    return store, broker, http, clock


def put(store: MemoryStore, coll: str, doc_id: str, doc: dict[str, Any]) -> None:
    store.run(lambda t: t.set(coll, doc_id, doc))


def parked_job(store: MemoryStore, jid: str, tenant: str, *, boot: str = "b1", parked_at: int = NOW - 60,
               **extra: Any) -> None:
    ack = {"ack": {"cobatch": {"mode": STANDARD_GRANT_MODE, "max_tenants": 4}, "expires_in_seconds": 86400,
                   "broker_boot_id": boot}}
    put(store, "jobs", jid, {"job_id": jid, "account_id": tenant, "tenant_id": tenant, "status": "parked",
                             "parked_at": parked_at, "created_at": parked_at, "park_ack": ack, "seq": 1,
                             "bundle_ids": [], "uploaded": {}, "bundles_purged": False, **extra})
    put(store, "accounts", tenant, {"active": [jid], "charged": {}})


def ready_worker(store: MemoryStore, **extra: Any) -> None:
    put(store, "workers", W, {"worker_id": W, "state": "ready", "instance_name": VM.instance_name, "zone": "z1",
                              "project_id": "p", "instance_id": "77", "broker_epoch": "e1", "boot_pub_b64": PUB,
                              "capacity_slots": 4, "vm_deadline_unix": NOW + 80000, "generation": 0,
                              "members": [], "closed": False, "cap": None, "slots": {}, "pending": None,
                              "last_admission_at": None, "first_released_at": None, "idle_since": NOW,
                              "created_at": NOW - 100, **extra})


def claim(http: TestClient, **body: Any) -> Any:
    return http.post(f"/v1/teegen/workers/{W}/claim", headers={"Authorization": "Bearer w"},
                     json={"free_slots": 4, "generation": 0, **body})


def signed_slot_done(job_id: str, batch_id: str, attempt_id: str, outcome: str) -> dict[str, Any]:
    fields = {"worker_id": W, "job_id": job_id, "batch_id": batch_id, "attempt_id": attempt_id, "outcome": outcome}
    msg = b"threadline/worker-slot-done/v1\x00" + json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()
    return {k: v for k, v in fields.items() if k != "worker_id"} | {"sig_b64": base64.b64encode(KEY.sign(msg)).decode()}


def test_a_stale_parked_job_is_failed_while_a_good_one_is_claimed(env) -> None:
    store, broker, http, _ = env
    ready_worker(store)
    parked_job(store, "old", "A", boot="b0")  # parked with a broker that has since restarted
    parked_job(store, "new", "B")
    broker.parked_ids = ["old", "new"]
    r = claim(http)
    assert r.status_code == 200, r.text
    assert r.json()["action"] == "run_claim" and r.json()["job_ids"] == ["new"]
    old = store.get("jobs", "old")
    assert (old["status"], old["failure_code"]) == ("failed", "broker_rebooted")
    assert store.get("accounts", "A")["active"] == []


def test_an_empty_broker_list_still_drops_grants_the_broker_no_longer_holds(env) -> None:
    store, broker, http, _ = env
    ready_worker(store)
    parked_job(store, "gone", "A", parked_at=NOW - 600)
    broker.parked_ids = []
    r = claim(http)
    assert r.json()["action"] == "wait"
    assert "reserve" not in broker.calls
    assert store.get("jobs", "gone")["failure_code"] == "grant_expired"


def _reserved_claim(store: MemoryStore, jobs: dict[str, str], **job_extra: Any) -> str:
    batch = "batch-1"
    put(store, "batches", batch, {"batch_id": batch, "claim_id": "claim-1", "worker_id": W, "job_ids": list(jobs),
                                  "status": "reserved", "attempt_id": "att-1", "created_at": NOW - 10,
                                  "reservation": {"job_ids": list(jobs)}})
    for jid, tenant in jobs.items():
        parked_job(store, jid, tenant, **job_extra)
        doc = store.get("jobs", jid)
        doc.update(status="batched", batch_id=batch, worker_id=W, attempt_id="att-1")
        put(store, "jobs", jid, doc)
    ready_worker(store, slots={j: {"tenant_id": t, "batch_id": batch, "claim_id": "claim-1"} for j, t in jobs.items()},
                 pending={"claim_id": "claim-1", "batch_id": batch, "job_ids": list(jobs), "state": "delivered"})
    return batch


def test_the_third_unreleased_claim_fails_the_job_cleanly(env) -> None:
    store, broker, http, _ = env
    batch = _reserved_claim(store, {"j": "A"}, claim_failures=2)
    r = http.post(f"/v1/teegen/workers/{W}/slot-done", headers={"Authorization": "Bearer w"},
                  json=signed_slot_done("j", batch, "att-1", "unreleased"))
    assert r.status_code == 200, r.text
    job = store.get("jobs", "j")
    assert job["status"] == "failed"
    assert store.get("accounts", "A")["active"] == []


def test_complete_with_two_failure_codes_fails_each_job_with_its_own_code(env) -> None:
    store, broker, http, _ = env
    batch = _reserved_claim(store, {"a": "A", "b": "B"})
    for jid in ("a", "b"):
        doc = store.get("jobs", jid)
        doc["status"] = "running"
        put(store, "jobs", jid, doc)
    r = http.post(f"/v1/teegen/batches/{batch}/worker/complete", headers={"Authorization": "Bearer w"},
                  json={"attempt_id": "att-1", "release_state": "released",
                        "job_failures": {"a": "worker_decrypt_failed", "b": "input_too_large"}})
    assert r.status_code == 200, r.text
    assert store.get("jobs", "a")["failure_code"] == "worker_decrypt_failed"
    assert store.get("jobs", "b")["failure_code"] == "input_too_large"


def test_an_orphaned_claim_the_broker_already_released_is_failed_not_stuck(env) -> None:
    store, broker, http, clock = env
    batch = _reserved_claim(store, {"j": "A"})
    w = store.get("workers", W)
    w["state"] = "terminated"
    put(store, "workers", W, w)
    broker.cancel_result = BrokerError(409, "batch_already_released")
    clock["now"] += 60
    reconcile(http.app.state.ctx)
    job = store.get("jobs", "j")
    assert job["status"] == "failed" and store.get("batches", batch)["status"] == "failed"


def _create(http: TestClient, account: str = "A") -> Any:
    body = {"tenant_id": account, "seq": 1, "input_manifest_sha256": "a" * 64, "bundle_ids": ["b1"],
            "client_nonce_b64": "n", "cobatch_mode": STANDARD_GRANT_MODE}
    return http.post("/v1/teegen/jobs", headers={"Authorization": f"Bearer {account}"}, json=body)


def test_the_tick_does_not_expire_a_slow_upload_but_create_frees_a_lost_one(env) -> None:
    store, broker, http, clock = env
    put(store, "jobs", "slow", {"job_id": "slow", "account_id": "A", "tenant_id": "A", "status": "queued",
                                "created_at": NOW - 1200, "last_activity_at": NOW - 1200, "bundles_purged": False})
    put(store, "accounts", "A", {"active": ["slow"], "charged": {}})
    reconcile(http.app.state.ctx)
    assert store.get("jobs", "slow")["status"] == "queued"  # 20 minutes into an upload is not abandoned
    r = _create(http)
    assert r.status_code == 201, r.text  # a create after 10 idle minutes replaces the lost one
    assert store.get("jobs", "slow")["status"] == "failed"
    clock["now"] += 3600
    put(store, "jobs", "slow2", {"job_id": "slow2", "account_id": "B", "tenant_id": "B", "status": "queued",
                                 "created_at": NOW, "last_activity_at": NOW, "bundles_purged": False})
    reconcile(http.app.state.ctx)
    assert store.get("jobs", "slow2")["status"] == "failed"


def test_a_heartbeat_after_rollover_does_not_ask_for_another(env) -> None:
    store, broker, http, _ = env
    ready_worker(store, closed=True, members=list("ABCD"))
    parked_job(store, "e", "E")
    r = http.post(f"/v1/teegen/workers/{W}/heartbeat", headers={"Authorization": "Bearer w"},
                  json={"active_job_ids": [], "generation": 1, "vllm_healthy": True, "phase": "ready"})
    assert r.status_code == 200 and r.json()["rollover_requested"] is False
    assert store.get("workers", W)["closed"] is False


def test_solo_is_refused_at_park_as_well_as_create(env) -> None:
    store, broker, http, _ = env
    put(store, "jobs", "j", {"job_id": "j", "account_id": "A", "tenant_id": "A", "status": "queued",
                             "bundle_ids": [], "uploaded": {}, "created_at": NOW, "last_activity_at": NOW})
    aad = json.dumps({"aad_version": "tl.park-aad/v2", "job_id": "j", "grant_id": "g", "tenant_id": "A",
                      "cobatch": {"mode": "none", "max_tenants": 1}})
    r = http.post("/v1/teegen/jobs/j/broker-park", headers={"Authorization": "Bearer A"},
                  json={"grant_id": "g", "challenge_id": "c", "sealed_grant_b64": "s", "aad_json": aad})
    assert (r.status_code, r.json()["detail"]) == (403, "solo_mode_unavailable")


def _launching(store: MemoryStore, *, launch_at: int, zone_index: int = 0, **extra: Any) -> None:
    put(store, "workers", W, {"worker_id": W, "state": "launching", "instance_name": VM.instance_name,
                              "zone": f"z{zone_index + 1}", "slots": {}, "created_at": NOW,
                              "vm_deadline_unix": NOW + 86400, "capacity_slots": 4,
                              "launch": {"state": "created", "zone_index": zone_index, "at": launch_at}, **extra})
    put(store, "fleet", "pool", {"workers": [W]})


@pytest.mark.parametrize("flex_wait", [0, 300, 1200])
def test_a_queued_flex_start_request_is_not_mistaken_for_a_stockout(env, flex_wait) -> None:
    store, _, http, clock = env
    ctx = http.app.state.ctx
    ctx.settings = replace(ctx.settings, gpu_zones=("z1", "z2"), flex_start_wait_seconds=flex_wait)
    _launching(store, launch_at=NOW)
    clock["now"] = NOW + max(900, flex_wait + 300) - 1  # Compute Engine may still grant the VM in z1
    reconcile(ctx)
    assert store.get("workers", W)["zone"] == "z1"
    clock["now"] += 1
    reconcile(ctx)
    assert store.get("workers", W)["zone"] == "z2"


def test_a_later_zone_gets_the_full_registration_time(env) -> None:
    store, _, http, clock = env
    ctx = http.app.state.ctx
    ctx.settings = replace(ctx.settings, gpu_zones=("z1", "z2"))
    ctx.launcher.status = lambda name, zone: "RUNNING"
    ctx.launcher.delete = lambda name, zone: False  # keep the worker visible as terminating
    _launching(store, launch_at=NOW + 1500, zone_index=1)
    clock["now"] = NOW + 1500 + ctx.settings.worker_registration_timeout_seconds - 1
    reconcile(ctx)
    assert store.get("workers", W)["state"] == "launching"
    clock["now"] += 1
    reconcile(ctx)
    assert store.get("workers", W)["state"] == "terminating"


# Launch zones, overlapping requests, dead grants, purging and operator controls.

RELEASE = {"oidc_jwt": "j", "worker_x25519_pub_b64": "a", "worker_ed25519_pub_b64": "a",
           "runtime_manifest_hash_hex": "0" * 64, "image_digest": "d", "weights_hash": "0" * 64}
WORKER_AUTH = {"Authorization": "Bearer w"}


class Cloud:
    """VMs by zone, with a hook that runs while an insert is in flight."""

    def __init__(self) -> None:
        self.vms: set[str] = set()
        self.creates: list[str] = []
        self.hook: Any = lambda n, zone: None

    def create(self, name: str, zone: str, metadata: dict, labels: dict) -> None:
        self.creates.append(zone)
        self.hook(len(self.creates), zone)
        self.vms.add(zone)

    def status(self, name: str, zone: str) -> str | None:
        return "RUNNING" if zone in self.vms else None

    def delete(self, name: str, zone: str) -> bool:
        self.vms.discard(zone)
        return True


def _creating(env, *zones: str) -> tuple[Any, Cloud]:
    store, _, http, _ = env
    ctx, cloud = http.app.state.ctx, Cloud()
    ctx.settings, ctx.launcher = replace(ctx.settings, gpu_zones=zones), cloud
    _launching(store, launch_at=NOW, launch={"state": "creating", "zone_index": 0, "at": NOW})
    return ctx, cloud


def test_a_create_that_keeps_failing_moves_to_the_next_zone(env) -> None:
    store, _, _, clock = env
    ctx, cloud = _creating(env, "z1", "z2")

    def broken_z1(n: int, zone: str) -> None:
        if zone == "z1":
            raise RuntimeError("403 permission denied")
    cloud.hook = broken_z1
    for minute in range(20):
        clock["now"] = NOW + 60 * minute
        reconcile(ctx)
    assert cloud.vms == {"z2"} and store.get("workers", W)["zone"] == "z2"


def test_a_stockout_reported_by_the_operation_moves_on_at_the_next_tick(env) -> None:
    """The insert is accepted, then its operation fails; waiting out the grace period would cost 15 minutes a zone."""
    store, _, _, clock = env
    ctx, cloud = _creating(env, "z1", "z2")

    def create(name: str, zone: str, metadata: dict, labels: dict) -> str:
        if zone != "z1":
            cloud.vms.add(zone)
        return f"op-{zone}"
    cloud.create = create
    cloud.create_operation_error = lambda op, zone: "stockout" if op == "op-z1" else None
    for tick in range(3):
        clock["now"] = NOW + 60 * tick
        reconcile(ctx)
    assert cloud.vms == {"z2"}
    assert store.get("workers", W)["launch"] == {"state": "created", "zone_index": 1, "at": NOW + 120, "op": "op-z2"}


def test_an_unreadable_operation_leaves_the_launch_alone(env) -> None:
    store, _, _, clock = env
    ctx, cloud = _creating(env, "z1", "z2")
    cloud.create = lambda name, zone, metadata, labels: "op-1"

    def unknown(op: str, zone: str) -> str | None:
        raise RuntimeError("503")
    cloud.create_operation_error = unknown
    for tick in range(3):
        clock["now"] = NOW + 60 * tick
        reconcile(ctx)
    assert store.get("workers", W)["zone"] == "z1"


@pytest.mark.parametrize("late", ["stockout", "success"])
def test_an_overlapping_launch_leaves_one_vm_where_the_record_says(env, late) -> None:
    store, _, _, _ = env
    ctx, cloud = _creating(env, "z1", "z2", "z3")

    def hook(n: int, zone: str) -> None:
        if n == 1:  # while this insert is in flight, another instance finds z1 full and launches in z2
            _create_vm(ctx, W)
            _create_vm(ctx, W)
            if late == "stockout":
                raise CapacityError("late")
        elif n == 2:
            raise CapacityError("z1")
    cloud.hook = hook
    _create_vm(ctx, W)
    w = store.get("workers", W)
    assert (w["zone"], w["launch"]["state"]) == ("z2", "created")
    assert cloud.vms == {"z2"}


def test_a_fast_registration_does_not_delete_its_own_vm(env) -> None:
    store, _, _, _ = env
    ctx, cloud = _creating(env, "z1")

    def registered(n: int, zone: str) -> None:
        w = store.get("workers", W)
        w["state"] = "ready"
        put(store, "workers", W, w)
    cloud.hook = registered
    _create_vm(ctx, W)
    assert cloud.vms == {"z1"}


def test_an_overlapping_claim_retry_keeps_the_reservation(env) -> None:
    store, broker, http, _ = env
    ready_worker(store)
    parked_job(store, "j", "A")
    broker.parked_ids = ["j"]
    reserve, retries = broker.reserve, []

    def slow_reserve(*a: Any, **k: Any) -> dict[str, Any]:
        res = reserve(*a, **k)
        if not retries:
            retries.append(None)
            retries[0] = claim(http).json()
        return res
    broker.reserve = slow_reserve
    first = claim(http).json()
    assert first == retries[0] and first["action"] == "run_claim"
    assert "cancel" not in broker.calls
    assert store.get("jobs", "j")["status"] == "batched"


def test_a_late_reserve_refusal_does_not_roll_back_a_delivered_claim(env) -> None:
    store, broker, http, _ = env
    ready_worker(store)
    parked_job(store, "j", "A")
    broker.parked_ids = ["j"]
    reserve, retries = broker.reserve, []

    def refused_late(*a: Any, **k: Any) -> dict[str, Any]:
        if not retries:
            retries.append(None)
            retries[0] = claim(http).json()
            raise BrokerError(409, "batch_already_released")
        return reserve(*a, **k)
    broker.reserve = refused_late
    claim(http)
    assert retries[0]["action"] == "run_claim"
    assert store.get("jobs", "j")["status"] == "batched"


@pytest.mark.parametrize(("state", "asked"), [("ready", True), ("draining", True), ("terminating", False), ("terminated", False)])
def test_the_broker_is_not_asked_for_the_keys_of_a_worker_that_has_stopped(env, state, asked) -> None:
    store, broker, http, _ = env
    batch, calls = _reserved_claim(store, {"j": "A"}), []
    put(store, "workers", W, {**store.get("workers", W), "state": state})
    _releases(broker, "j")
    release = broker.release
    broker.release = lambda *a: (calls.append(a), release(*a))[1]
    r = _release(http, batch)
    assert (r.status_code, bool(calls)) == ((200, True) if asked else (409, False)), r.text
    assert asked or r.json()["detail"] == "batch not eligible for release"  # the words the shipped worker knows
    assert store.get("jobs", "j")["status"] == ("running" if asked else "batched")


@pytest.mark.parametrize(("state", "action"), [("draining", "run_claim"), ("terminating", "wait"), ("terminated", "wait")])
def test_a_worker_that_stops_during_the_reserve_gives_its_job_back(env, state, action) -> None:
    """A draining worker still finishes what it holds: sending the job back would cost its owner another VM start."""
    store, broker, http, _ = env
    ready_worker(store)
    parked_job(store, "j", "A")
    broker.parked_ids, reserve = ["j"], broker.reserve

    def stopped(*a: Any, **k: Any) -> dict[str, Any]:
        put(store, "workers", W, {**store.get("workers", W), "state": state})
        return reserve(*a, **k)
    broker.reserve = stopped
    assert claim(http).json()["action"] == action
    assert store.get("jobs", "j")["status"] == ("batched" if action == "run_claim" else "parked")
    assert ("cancel" in broker.calls) is (action == "wait")


def test_a_worker_that_stops_during_release_does_not_strand_the_job(env) -> None:
    store, broker, http, clock = env
    batch = _reserved_claim(store, {"j": "A"})
    broker.cancel_result = BrokerError(503, "broker_unavailable")

    def release(batch_id: str, body: dict) -> dict[str, Any]:
        http.post(f"/v1/teegen/workers/{W}/shutdown", headers=WORKER_AUTH, json={"reason": "poison"})
        return {"release_receipts": {"j": {}}, "batch_header": {}, "batch_header_signature_b64": "s", "job_envelopes": {}}
    broker.release = release
    r = http.post(f"/v1/teegen/batches/{batch}/worker/release", headers=WORKER_AUTH,
                  json={"attempt_id": "att-1", **RELEASE})
    assert r.status_code == 409, r.text
    broker.cancel_result = BrokerError(409, "batch_already_released")
    clock["now"] += 60
    reconcile(http.app.state.ctx)
    assert store.get("jobs", "j")["status"] == "failed"
    assert store.get("accounts", "A")["active"] == []


@pytest.mark.parametrize("worker_state", ["ready", "terminated"])
def test_the_tick_fails_a_running_job_no_worker_holds(env, worker_state) -> None:
    store, _, http, _ = env
    batch = _reserved_claim(store, {"lost": "A", "held": "B"})
    b = store.get("batches", batch)
    b["status"] = "released"
    put(store, "batches", batch, b)
    for jid in ("lost", "held"):
        put(store, "jobs", jid, {**store.get("jobs", jid), "status": "running"})
    w = store.get("workers", W)
    w["slots"].pop("lost")
    w.update(state=worker_state, pending=None, last_seen_at=NOW)
    put(store, "workers", W, w)
    reconcile(http.app.state.ctx)
    assert store.get("jobs", "lost")["failure_code"] == "worker_vm_lost"
    assert store.get("accounts", "A")["active"] == []
    assert store.get("jobs", "held")["status"] == ("running" if worker_state == "ready" else "failed")


def test_a_release_without_a_receipt_frees_the_account(env) -> None:
    store, broker, http, _ = env
    batch = _reserved_claim(store, {"j": "A"})
    broker.release = lambda *_: {"release_receipts": {}, "batch_header": {}, "batch_header_signature_b64": "s",
                                 "job_envelopes": {}}
    http.post(f"/v1/teegen/batches/{batch}/worker/release", headers=WORKER_AUTH, json={"attempt_id": "att-1", **RELEASE})
    assert store.get("jobs", "j")["status"] == "failed"
    assert store.get("accounts", "A")["active"] == []


def test_dead_grants_do_not_boot_a_gpu(env) -> None:
    store, broker, http, _ = env
    ctx = http.app.state.ctx
    parked_job(store, "old", "A", boot="b0")
    parked_job(store, "gone", "B", parked_at=NOW - 600)
    reconcile(ctx)
    assert ctx.launcher.created == []
    assert store.get("jobs", "old")["failure_code"] == "broker_rebooted"
    assert store.get("jobs", "gone")["failure_code"] == "grant_expired"
    parked_job(store, "good", "C")
    broker.parked_ids = ["good"]
    reconcile(ctx)
    assert len(ctx.launcher.created) == 1


def test_a_job_requeued_after_the_list_was_read_is_kept(env) -> None:
    store, broker, http, _ = env
    batch = _reserved_claim(store, {"j": "A"})
    doc = store.get("jobs", "j")
    put(store, "jobs", "j", {**doc, "parked_at": NOW - 3600})
    parked_job(store, "other", "B")

    def stale_list() -> list[dict[str, str]]:
        _cancel_and_repark(http.app.state.ctx, store.get("batches", batch))
        return [{"job_id": "other"}]
    broker.parked = stale_list
    claim(http, free_slots=0)
    assert store.get("jobs", "j")["status"] == "parked"


@pytest.mark.parametrize("route", ["slot-done", "complete"])
def test_an_unreleased_claim_survives_a_broker_that_cannot_confirm_the_cancel(env, route: str) -> None:
    """The grant is still live at the broker, so the job waits for the reconcile retry instead of failing."""
    store, broker, http, clock = env
    batch = _reserved_claim(store, {"j": "A"})
    broker.cancel_result = BrokerError(503, "broker_unavailable")
    r = http.post(f"/v1/teegen/workers/{W}/slot-done", headers={"Authorization": "Bearer w"},
                  json=signed_slot_done("j", batch, "att-1", "unreleased"))
    assert r.status_code == 200, r.text
    if route == "complete":  # the worker sends both, slot-done first
        r = http.post(f"/v1/teegen/batches/{batch}/worker/complete", headers={"Authorization": "Bearer w"},
                      json={"attempt_id": "att-1", "release_state": "unreleased"})
        assert r.status_code == 200, r.text
    assert store.get("jobs", "j")["status"] == "batched"
    assert store.get("workers", W)["slots"] == {}
    broker.cancel_result, broker.parked_ids = {"cancelled": True}, ["j"]
    clock["now"] += 60
    reconcile(http.app.state.ctx)
    assert store.get("jobs", "j")["status"] == "parked"
    assert store.get("accounts", "A")["active"] == ["j"]


def test_body_routes_never_block_the_event_loop(env, monkeypatch: pytest.MonkeyPatch) -> None:
    """Storage and broker calls are blocking; on the event loop one slow call would stall every other request."""
    store, broker, http, _ = env
    ctx, on_loop, seen = http.app.state.ctx, [], []

    def watch(obj: Any, name: str) -> None:
        real = getattr(obj, name)

        def call(*a: Any, **k: Any) -> Any:
            seen.append(name)
            try:
                asyncio.get_running_loop()
                on_loop.append(name)
            except RuntimeError:
                pass
            return real(*a, **k)
        monkeypatch.setattr(obj, name, call, raising=False)

    batch = _reserved_claim(store, {"j": "A"})
    doc = store.get("jobs", "j")
    doc["status"] = "running"
    put(store, "jobs", "j", doc)
    parked_job(store, "up", "B")
    doc = store.get("jobs", "up")
    doc.update(status="queued", bundle_ids=["b1"])
    put(store, "jobs", "up", doc)
    broker.policy = lambda body: {"ok": True}
    for obj, name in ((ctx.store, "get"), (ctx.store, "run"), (ctx.bundles, "create"), (ctx.results, "create"),
                      (broker, "policy")):
        watch(obj, name)
    worker = {"Authorization": "Bearer w", "X-Attempt-Id": "att-1"}
    member = sorted(REQUIRED_MEMBERS)[0]
    replies = [
        http.put("/v1/teegen/jobs/up/bundles/b1", headers={"Authorization": "Bearer B"}, content=b"sealed"),
        http.put(f"/v1/teegen/jobs/j/worker/result-parts/{member}/0", headers=worker, content=b"sealed"),
        http.post(f"/v1/teegen/batches/{batch}/worker/complete", headers=worker, json={"attempt_id": "att-1"}),
        http.post("/v1/teegen/broker/policy", headers={"Authorization": "Bearer op"}, json={}),
    ]
    assert [r.status_code for r in replies] == [200] * 4, [r.text for r in replies]
    assert {"get", "run", "create", "policy"} <= set(seen)
    assert on_loop == []


def test_an_oversized_body_is_refused_with_and_without_a_declared_length(env) -> None:
    store, _, http, _ = env
    ctx = http.app.state.ctx
    limit = ctx.settings.max_bundle_bytes
    assert limit <= 32 * 1024 * 1024  # Cloud Run refuses larger requests before they reach the service
    parked_job(store, "up", "B")
    doc = store.get("jobs", "up")
    doc.update(status="queued", bundle_ids=["b1"])
    put(store, "jobs", "up", doc)
    for content in (b"x" * (limit + 1), iter([b"x" * limit, b"x"])):
        r = http.put("/v1/teegen/jobs/up/bundles/b1", headers={"Authorization": "Bearer B"}, content=content)
        assert (r.status_code, r.json()["detail"]) == (413, "bundle_too_large")


def test_one_failing_purge_does_not_block_vm_cleanup_or_other_purges(env) -> None:
    """A storage outage must never leave an idle H100 billing. The tick still fails, so the failure is visible."""
    store, _, http, clock = env
    ctx = http.app.state.ctx
    ready_worker(store)
    for jid in ("bad", "good"):
        put(store, "jobs", jid, {"job_id": jid, "status": "completed", "bundles_purged": False})

    def delete_prefix(prefix: str) -> None:
        if "bad" in prefix:
            raise RuntimeError("storage unavailable")
    ctx.bundles.delete_prefix = delete_prefix
    clock["now"] = NOW + 80060  # past the worker's VM deadline
    r = http.post("/v1/teegen/tick", headers={"Authorization": "Bearer op"})
    assert r.status_code == 500
    assert store.get("workers", W)["state"] == "terminated"
    assert store.get("jobs", "good")["bundles_purged"] is True
    assert store.get("jobs", "bad")["bundles_purged"] is False


def test_a_long_purge_stops_after_half_a_minute_and_goes_on_at_the_next_tick(env) -> None:
    """One account with many ended builds must not use up the tick's 300 seconds, or keep a launch waiting."""
    store, _, http, clock = env
    ctx = http.app.state.ctx
    for n in range(10):
        put(store, "jobs", f"j{n}", {"job_id": f"j{n}", "status": ("completed", "failed")[n % 2], "bundles_purged": False})

    def slow(prefix: str) -> int:
        clock["now"] += 12
        return 1
    ctx.bundles.delete_prefix = slow
    assert [reconcile(ctx)["purged"] for _ in range(5)] == [3, 3, 3, 1, 0]
    ctx.bundles.delete_prefix = lambda prefix: clock.update(now=clock["now"] + 600)
    put(store, "jobs", "slowest", {"job_id": "slowest", "status": "failed", "bundles_purged": False})
    assert reconcile(ctx)["purged"] == 1  # every tick gets at least one done


def test_builds_that_cannot_be_purged_do_not_keep_the_others_waiting_for_ever(env) -> None:
    """Three that fail slowly use up a tick's time for the purge. The next tick must not start with the same three."""
    store, _, http, clock = env
    ctx = http.app.state.ctx
    for jid in ("a0", "a1", "a2", *(f"z{n}" for n in range(10))):
        put(store, "jobs", jid, {"job_id": jid, "status": "completed", "bundles_purged": False})

    def delete_prefix(prefix: str) -> None:
        if "/a" in prefix:
            clock["now"] += 11
            raise RuntimeError("storage unavailable")
    ctx.bundles.delete_prefix = delete_prefix
    for _ in range(20):
        with contextlib.suppress(RuntimeError):
            _purge_bundles(ctx)
    assert {jid for jid, _ in store.query("jobs", [("bundles_purged", False)])} == {"a0", "a1", "a2"}


@pytest.mark.parametrize("step", ["_expire_jobs", "_cancel_orphans", "_fail_stranded"])
def test_a_failing_step_does_not_stop_the_steps_after_it(env, monkeypatch: pytest.MonkeyPatch, step: str) -> None:
    store, broker, http, clock = env
    ready_worker(store)
    parked_job(store, "j", "A", parked_at=NOW + 80000)
    broker.parked_ids = ["j"]

    def broken(_: Any) -> int:
        raise RuntimeError("bad record")
    monkeypatch.setattr(f"scheduler.reconcile.{step}", broken)
    clock["now"] = NOW + 80060
    with pytest.raises(RuntimeError, match="bad record"):
        reconcile(http.app.state.ctx)
    assert store.get("workers", W)["state"] == "terminated"
    assert len(http.app.state.ctx.launcher.created) == 1  # the waiting job still got a new VM


OP = {"Authorization": "Bearer op"}


def test_operator_routes_refuse_everyone_else(env) -> None:
    _, _, http, _ = env
    for method, path in (("GET", "state"), ("POST", "launches"), ("POST", f"workers/{W}/drain")):
        r = http.request(method, f"/v1/teegen/operator/{path}", headers={"Authorization": "Bearer A"}, json={"paused": True})
        assert r.status_code == 401, path


def test_paused_launches_create_no_vm_until_resumed(env) -> None:
    store, broker, http, _ = env
    ctx = http.app.state.ctx
    parked_job(store, "j", "A")
    broker.parked_ids = ["j"]
    assert http.post("/v1/teegen/operator/launches", headers=OP, json={"paused": True}).json() == {"launches_paused": True}
    reconcile(ctx)
    state = http.get("/v1/teegen/operator/state", headers=OP).json()
    assert ctx.launcher.created == [] and state["workers"] == []
    assert state["launches_paused"] is True and state["jobs"]["parked"] == 1
    http.post("/v1/teegen/operator/launches", headers=OP, json={"paused": False})
    assert len(ctx.launcher.created) == 1  # resuming launches at once, without waiting for a tick


def test_a_pause_also_stops_a_launch_that_is_still_being_retried(env) -> None:
    store, _, http, _ = env
    ctx = http.app.state.ctx
    put(store, "workers", W, {"worker_id": W, "state": "launching", "instance_name": VM.instance_name, "zone": "z1", "slots": {},
                              "created_at": NOW, "vm_deadline_unix": NOW + 80000,
                              "launch": {"state": "creating", "zone_index": 0, "at": NOW}})
    http.post("/v1/teegen/operator/launches", headers=OP, json={"paused": True})
    reconcile(ctx)
    assert ctx.launcher.created == []


def test_an_operator_drain_lets_running_jobs_finish_and_takes_no_new_ones(env) -> None:
    store, broker, http, _ = env
    parked_job(store, "a", "A")
    put(store, "jobs", "a", {**store.get("jobs", "a"), "status": "running", "worker_id": W})
    ready_worker(store, slots={"a": {"tenant_id": "A", "batch_id": "b", "claim_id": "c"}})
    parked_job(store, "new", "B")
    broker.parked_ids = ["new"]
    r = http.post(f"/v1/teegen/operator/workers/{W}/drain", headers=OP)
    assert r.json() == {"worker_id": W, "state": "draining"}
    assert store.get("jobs", "a")["status"] == "running"
    assert claim(http).json()["action"] == "drain"
    assert store.get("jobs", "new")["status"] == "parked"
    assert http.post("/v1/teegen/operator/workers/nope/drain", headers=OP).status_code == 404


def test_draining_a_worker_that_never_registered_deletes_its_vm(env) -> None:
    store, _, http, _ = env
    put(store, "workers", W, {"worker_id": W, "state": "launching", "instance_name": VM.instance_name, "zone": "z1", "slots": {},
                              "created_at": NOW, "vm_deadline_unix": NOW + 80000,
                              "launch": {"state": "created", "zone_index": 0, "at": NOW}})
    http.post(f"/v1/teegen/operator/workers/{W}/drain", headers=OP)
    assert store.get("workers", W)["state"] == "terminated"


def test_the_worker_gets_the_brokers_proof_made_for_its_own_nonce(env, monkeypatch) -> None:
    store, broker, http, _ = env
    batch = _reserved_claim(store, {"j": "A"}, prev_manifest_hash=None, input_manifest_sha256="0" * 64, grant_id="g")
    url, nonce = f"/v1/teegen/batches/{batch}/worker/batch", base64.b64encode(b"n" * 32).decode()
    assert http.get(url, headers=WORKER_AUTH).status_code == 422  # no nonce, no batch
    r = http.get(url, headers=WORKER_AUTH, params={"client_nonce_b64": nonce})
    assert r.status_code == 200, r.text
    assert r.json()["broker_attestation"] == {
        "signed_broker_release": {"release": 1}, "rekor_bundle": {"rekor": 1}, "identity_doc": {"boot_id": broker.boot},
        "oidc_jwt": f"jwt-for-{nonce}", "client_nonce_b64": nonce}
    assert broker.calls[-1] == "attestation challenge=False"  # a worker must not use up a client's challenge
    broker.attestation_error = BrokerError(504, "broker_timeout")
    monkeypatch.setattr(time, "sleep", lambda _: None)  # between two tries
    r = http.get(url, headers=WORKER_AUTH, params={"client_nonce_b64": nonce})
    assert (r.status_code, r.json()["detail"]) == (503, "broker_timeout")


def test_the_broker_release_is_read_from_the_environment() -> None:
    s = settings_from_env({"TL_BROKER_RELEASE_JSON": '{"a": 1}', "TL_BROKER_RELEASE_REKOR_JSON": '{"b": 2}'})
    assert (s.broker_release, s.broker_release_rekor) == ({"a": 1}, {"b": 2})
    for bad in ({"TL_BROKER_RELEASE_JSON": "/opt/release.json"}, {"TL_BROKER_RELEASE_JSON": "[]"}, {"TL_BROKER_RELEASE_JSON": '{"a": 1}'}):
        with pytest.raises(ValueError):
            settings_from_env(bad).validate()


# Grants the broker refuses, and launches that never serve.


class PickyBroker(FakeBroker):
    """Refuses any reservation that contains a bad job, as the real broker does for the whole request."""

    def __init__(self, *bad: str) -> None:
        super().__init__()
        self.bad, self.cancelled_grants = set(bad), []

    def reserve(self, batch_id: str, job_ids: list[str], *, max_jobs: int) -> dict[str, Any]:
        if self.bad & set(job_ids):
            self.calls.append("reserve")
            raise BrokerError(409, "selected grants do not match active policy")
        return super().reserve(batch_id, job_ids, max_jobs=max_jobs)

    def cancel_grant(self, grant_id: str, job_id: str) -> dict[str, Any]:
        self.cancelled_grants.append((grant_id, job_id))
        raise BrokerError(503, "broker_unavailable")  # best effort: a failed cancel changes nothing


def test_a_grant_the_broker_always_refuses_fails_after_three_tries_and_alone(env) -> None:
    store, _, http, clock = env
    broker = http.app.state.ctx.broker = PickyBroker("bad")
    ready_worker(store)
    for i, jid in enumerate(("bad", "b", "c", "d")):
        parked_job(store, jid, f"T{jid}", parked_at=NOW - 60 + i, grant_id=f"g-{jid}")
    broker.parked_ids = ["bad", "b", "c", "d"]
    active: list[str] = []
    for _ in range(12):
        clock["now"] += 2
        r = claim(http, active_job_ids=active, free_slots=4 - len(active)).json()
        if r["action"] == "run_claim":
            active += r["job_ids"]
            broker.parked_ids = [j for j in broker.parked_ids if j not in r["job_ids"]]
    bad = store.get("jobs", "bad")
    assert (bad["status"], bad["failure_code"]) == ("failed", "grant_expired")
    assert store.get("accounts", "Tbad")["active"] == []
    assert broker.cancelled_grants == [("g-bad", "bad")]  # its key does not wait at the broker for a day
    assert sorted(active) == ["b", "c", "d"], "one person's bad grant must not fail the others"
    assert broker.calls.count("reserve") == 6  # together once, then each alone


def _raises(exc: Exception) -> Any:
    def call(*_: Any, **__: Any) -> Any:
        raise exc
    return call


def _park(http: TestClient, account: str = "A", sealed: str = "s") -> Any:
    aad = json.dumps({"aad_version": "tl.park-aad/v2", "job_id": "j", "grant_id": "g", "tenant_id": account,
                      "cobatch": {"mode": STANDARD_GRANT_MODE, "max_tenants": 4}})
    return http.post("/v1/teegen/jobs/j/broker-park", headers={"Authorization": f"Bearer {account}"},
                     json={"grant_id": "g", "challenge_id": "c", "sealed_grant_b64": sealed, "aad_json": aad})


def test_a_slow_park_is_not_mistaken_for_a_lost_grant(env) -> None:
    store, broker, http, clock = env
    ready_worker(store)
    put(store, "jobs", "j", {"job_id": "j", "account_id": "A", "tenant_id": "A", "status": "queued", "seq": 1,
                             "bundle_ids": [], "uploaded": {}, "created_at": NOW, "last_activity_at": NOW,
                             "bundles_purged": False})
    put(store, "accounts", "A", {"active": ["j"], "charged": {}})

    def slow_park(*_: Any) -> dict[str, Any]:
        clock["now"] += 40  # longer than the grace for a grant missing from the list
        return {"ack": {"grant_id": "g", "broker_boot_id": "b1", "expires_in_seconds": 86400,
                        "cobatch": {"mode": STANDARD_GRANT_MODE, "max_tenants": 4}}}

    broker.park = slow_park
    assert _park(http).status_code == 200
    broker.parked_ids = []  # a list the broker made just before this grant arrived
    clock["now"] += 1
    claim(http)
    job = store.get("jobs", "j")
    assert job["status"] == "parked"
    assert job["parked_at"] == NOW  # the grant's deadline still counts from before the broker call


def _silent_launch(store: MemoryStore, ctx: Any, clock: dict[str, int]) -> None:
    """One launch whose VM boots but never registers."""
    reconcile(ctx)
    clock["now"] += ctx.settings.worker_registration_timeout_seconds + 1
    reconcile(ctx)


def _launch_env(env) -> tuple[MemoryStore, FakeBroker, Any, dict[str, int], NoVMs]:
    store, broker, http, clock = env
    ctx = http.app.state.ctx
    ctx.launcher.status = lambda *_: "RUNNING"
    parked_job(store, "j", "A")
    broker.parked_ids = ["j"]
    return store, broker, ctx, clock, ctx.launcher


def test_three_launches_in_a_row_that_never_serve_pause_the_fleet(env) -> None:
    store, broker, ctx, clock, vms = _launch_env(env)
    for _ in range(6):
        _silent_launch(store, ctx, clock)
    assert len(vms.created) == 3
    fleet = store.get("fleet", "pool")
    assert fleet["launches_paused"] is True and fleet["failed_launches"] == 3
    client = env[2]
    op = {"Authorization": "Bearer op"}
    assert client.get("/v1/teegen/operator/state", headers=op).json()["failed_launches"] == 3
    client.post("/v1/teegen/operator/launches", headers=op, json={"paused": False})
    assert store.get("fleet", "pool")["failed_launches"] == 0
    reconcile(ctx)
    assert len(vms.created) == 4


@pytest.mark.parametrize(("reason", "reserved", "released", "counted"), [
    ("vllm_unhealthy", 0, 0, 1), ("worker_vm_lost", 0, 0, 1), ("worker_timeout", 0, 0, 1), ("vllm_unhealthy", 1, 1, 0),
    ("idle_timeout", 0, 0, 0), ("clean_exit", 0, 0, 0), ("idle_timeout", 1, 0, 1), ("clean_exit", 1, 0, 1), ("idle_timeout", 1, 1, 0),
    ("broker_unavailable", 0, 0, 1),  # a broker that answers but never reserves would otherwise get a new VM each time
    ("zone_stockout", 0, 0, 0), ("operator_drain", 1, 0, 0), ("stale_epoch", 1, 0, 0), ("vm_deadline_headroom", 1, 0, 0)])
def test_only_a_broken_worker_that_never_released_a_job_counts(env, reason, reserved, released, counted) -> None:
    store, _, http, _ = env
    ready_worker(store, last_admission_at=NOW if reserved else None, first_released_at=NOW if released else None,
                 **({"first_reserved_at": NOW} if reserved else {}))
    put(store, "workers", W, {**store.get("workers", W), "state": "terminating", "drain_reason": reason})
    put(store, "fleet", "pool", {"workers": [W]})
    reconcile(http.app.state.ctx)
    assert store.get("fleet", "pool").get("failed_launches", 0) == counted


def test_a_worker_whose_model_server_never_started_says_so_before_it_registers(env, caplog) -> None:
    """The VM is deleted at once and the reason is kept, instead of a silent wait for the registration timeout."""
    store, _, http, _ = env
    deleted: list[tuple[str, str]] = []
    http.app.state.ctx.launcher.delete = lambda name, zone: deleted.append((name, zone)) or True
    _launching(store, launch_at=NOW)
    with caplog.at_level("WARNING", logger="scheduler"):
        r = http.post(f"/v1/teegen/workers/{W}/shutdown", headers=WORKER_AUTH, json={"reason": "vllm_cuda_init_failed", "active_job_ids": []})
    assert (r.status_code, r.json()) == (200, {"ok": True, "vm_deleted": True})
    w = store.get("workers", W)
    assert (w["state"], w["drain_reason"]) == ("terminated", "vllm_cuda_init_failed")
    assert deleted == [(VM.instance_name, "z1")]
    assert store.get("fleet", "pool") == {"workers": [], "failed_launches": 1}
    assert f"worker_shutdown worker={W} state=launching reason=vllm_cuda_init_failed" in caplog.messages


def test_the_log_takes_only_a_plain_code_from_a_worker(env, caplog) -> None:
    store, _, http, _ = env
    _launching(store, launch_at=NOW)
    with caplog.at_level("WARNING", logger="scheduler"):
        assert http.post(f"/v1/teegen/workers/{W}/shutdown", headers=WORKER_AUTH, json={"reason": "a person's text\nline 2"}).status_code == 200
    assert f"worker_shutdown worker={W} state=launching reason=unrecognized" in caplog.messages
    assert store.get("workers", W)["drain_reason"] == "unrecognized"
    assert "person" not in caplog.text


def test_a_worker_that_took_jobs_under_an_older_scheduler_is_not_a_failed_launch(env) -> None:
    """Its document has no first_released_at at all, so whether it released a job is not known."""
    store, _, http, _ = env
    ready_worker(store, last_admission_at=NOW - 12600, state="terminating", drain_reason="admission_window_closed")
    w = store.get("workers", W)
    del w["first_released_at"]
    put(store, "workers", W, w)
    put(store, "fleet", "pool", {"workers": [W], "failed_launches": 2})
    reconcile(http.app.state.ctx)
    assert store.get("workers", W)["state"] == "terminated"
    assert store.get("fleet", "pool") == {"workers": [], "failed_launches": 2}


def _token(iat: Any) -> str:
    """A worker token as the scheduler sees it: only the issue time matters, and only once the broker accepted it."""
    return "h." + base64.urlsafe_b64encode(json.dumps({"iat": iat}).encode()).rstrip(b"=").decode() + ".s"


def _releases(broker: FakeBroker, *jobs: str) -> None:
    """The broker accepts every release and binds each receipt to the worker key in the request."""
    broker.release = lambda batch_id, body: {
        "release_receipts": {j: {"key": body["worker_ed25519_pub_b64"]} for j in jobs}, "batch_header": {},
        "batch_header_signature_b64": "s", "job_envelopes": []}


def _release(http: TestClient, batch: str, attempt: str = "att-1", **body: Any) -> Any:
    return http.post(f"/v1/teegen/batches/{batch}/worker/release", headers=WORKER_AUTH,
                     json={"attempt_id": attempt, **RELEASE, **body})


def test_a_released_job_resets_the_failed_launch_count_and_a_reservation_does_not(env) -> None:
    store, broker, http, _ = env
    ready_worker(store)
    put(store, "fleet", "pool", {"workers": [W], "failed_launches": 2})
    parked_job(store, "j", "A")
    broker.parked_ids = ["j"]
    r = claim(http).json()
    assert r["action"] == "run_claim"
    assert store.get("fleet", "pool")["failed_launches"] == 2
    _releases(broker, "j")
    assert _release(http, r["batch_id"], r["attempt_id"]).status_code == 200
    assert store.get("fleet", "pool")["failed_launches"] == 0
    w = store.get("workers", W)
    assert w["first_reserved_at"] == w["first_released_at"] == NOW


# Idle shutdown, broker outages, lost replies and attestation limits.


def heartbeat(http: TestClient, **body: Any) -> dict[str, Any]:
    r = http.post(f"/v1/teegen/workers/{W}/heartbeat", headers=WORKER_AUTH,
                  json={"generation": 0, "vllm_healthy": True, "phase": "ready", **body})
    assert r.status_code == 200, r.text
    return r.json()


def _minutes_until_told_to_stop(env, limit: int = 60) -> int:
    """What a worker with nothing to run does, next to the minute tick."""
    _, _, http, clock = env
    ctx = http.app.state.ctx
    ctx.launcher.status = lambda *_: "RUNNING"
    for minute in range(1, limit):
        clock["now"] += 60
        action = claim(http).json()["action"]
        told = heartbeat(http)["should_drain"]
        reconcile(ctx)
        if action == "drain" or told:
            return minute
    return limit


def _unreachable(*_: Any, **__: Any) -> Any:
    raise BrokerError(503, "broker_unavailable")


def test_an_idle_worker_stops_on_time_while_the_broker_is_down(env) -> None:
    store, broker, _, _ = env
    ready_worker(store)
    broker.identity = _unreachable
    assert _minutes_until_told_to_stop(env) == 17  # 15 idle, one of margin for the claim path, and the next heartbeat
    assert store.get("workers", W)["drain_reason"] == "idle_timeout"


def test_a_worker_whose_claim_was_rolled_back_just_before_an_outage_still_stops(env) -> None:
    store, broker, http, _ = env
    ready_worker(store)
    parked_job(store, "j", "A")
    broker.parked_ids, broker.reserve_error = ["j"], BrokerError(409, "requested job_id is not parked")
    claim(http)
    assert store.get("workers", W)["slots"] == {}
    broker.identity = _unreachable
    assert _minutes_until_told_to_stop(env) <= 18


def test_a_slot_whose_job_has_ended_does_not_keep_a_worker_up(env) -> None:
    """The slot-done was lost, and only a claim that reaches the broker would have noticed."""
    store, broker, _, _ = env
    parked_job(store, "j", "A")
    put(store, "jobs", "j", {**store.get("jobs", "j"), "status": "completed", "bundles_purged": True})
    ready_worker(store, slots={"j": {"tenant_id": "A", "batch_id": "b", "claim_id": "c"}}, idle_since=None)
    broker.identity = _unreachable
    assert _minutes_until_told_to_stop(env) <= 18


@pytest.mark.parametrize("outage", ["reserve", "all"])
def test_a_reservation_the_broker_never_makes_stops_the_worker_and_keeps_the_job(env, outage) -> None:
    store, broker, http, clock = env
    ready_worker(store)
    parked_job(store, "j", "A")
    broker.parked_ids, broker.reserve_error = ["j"], BrokerError(503, "broker_policy_not_loaded")
    claim(http)
    if outage == "all":
        broker.identity = _unreachable
    broker.cancel_result = BrokerError(503, "broker_unavailable")
    assert 14 <= _minutes_until_told_to_stop(env) <= 17
    assert store.get("workers", W)["drain_reason"] == "broker_unavailable"
    http.post(f"/v1/teegen/workers/{W}/shutdown", headers=WORKER_AUTH, json={"reason": "broker_unavailable"})
    assert store.get("workers", W)["state"] == "terminated"
    assert store.get("jobs", "j")["status"] == "batched"  # the grant may still be reserved: only a confirmed cancel requeues it
    broker.cancel_result = {"cancelled": True}
    http.app.state.ctx.settings = replace(http.app.state.ctx.settings, gpu_zones=())
    reconcile(http.app.state.ctx)
    assert store.get("jobs", "j")["status"] == "parked"


def test_a_failed_retry_of_an_old_reservation_answers_drain_without_waiting_for_the_tick(env) -> None:
    store, broker, http, clock = env
    ready_worker(store)
    parked_job(store, "j", "A")
    broker.parked_ids, broker.reserve_error = ["j"], BrokerError(503, "broker_unavailable")
    assert claim(http).json()["action"] == "wait"
    clock["now"] += 899
    assert claim(http).json()["action"] == "wait"
    clock["now"] += 1
    r = claim(http).json()
    assert (r["action"], r["drain_reason"]) == ("drain", "broker_unavailable")


def test_a_claim_handed_over_again_after_a_short_outage_does_not_cost_the_worker(env) -> None:
    """The reply was lost, the broker was away for 25 minutes and is back: the worker has only now begun with the job."""
    store, broker, http, clock = env
    ctx = http.app.state.ctx
    ctx.launcher.status = lambda *_: "RUNNING"
    ready_worker(store)
    parked_job(store, "j", "A")
    broker.parked_ids, up = ["j"], broker.identity
    first = claim(http).json()
    broker.identity = _unreachable
    for _ in range(25):
        clock["now"] += 60
        assert claim(http).json()["action"] == "wait"
        reconcile(ctx)
    broker.identity = up
    assert claim(http).json()["claim_id"] == first["claim_id"]
    for _ in range(10):  # it fetches and joins, and does not claim meanwhile
        clock["now"] += 60
        assert heartbeat(http)["should_drain"] is False
        reconcile(ctx)
    assert store.get("workers", W)["state"] == "ready"


def test_a_reservation_the_broker_never_makes_leaves_the_other_jobs_alone(env) -> None:
    store, broker, http, clock = env
    ready_worker(store)
    parked_job(store, "a", "A")
    broker.parked_ids = ["a"]
    r = claim(http).json()
    _releases(broker, "a")
    assert _release(http, r["batch_id"], r["attempt_id"]).status_code == 200
    parked_job(store, "b", "B")
    broker.parked_ids, broker.reserve_error = ["b"], BrokerError(503, "broker_unavailable")
    broker.cancel_result = BrokerError(503, "broker_unavailable")  # the orphan pass cannot give b back after its lease either
    ack = {"active_job_ids": ["a"], "free_slots": 3, "ack_claim_id": r["claim_id"]}
    for _ in range(30):
        clock["now"] += 60
        assert claim(http, **ack).json()["action"] == "wait"
        assert heartbeat(http)["should_drain"] is False
        reconcile(http.app.state.ctx)
    assert store.get("jobs", "a")["status"] == "running" and store.get("workers", W)["state"] == "ready"
    http.post(f"/v1/teegen/workers/{W}/slot-done", headers=WORKER_AUTH,
              json=signed_slot_done("a", r["batch_id"], r["attempt_id"], "completed"))
    reconcile(http.app.state.ctx)  # nothing else runs here now: the idle time starts
    clock["now"] += 899
    heartbeat(http)
    reconcile(http.app.state.ctx)
    assert store.get("workers", W)["state"] == "ready"
    clock["now"] += 1
    reconcile(http.app.state.ctx)
    assert store.get("workers", W)["drain_reason"] == "broker_unavailable"


def test_one_failed_reserve_does_not_cost_a_worker_that_was_busy_since(env) -> None:
    """A closed generation with a job waiting. A worker told to roll over stops claiming until its last job ends, so it is not
    told while a reserve is still to be retried."""
    store, broker, http, clock = env
    ctx = http.app.state.ctx
    ctx.launcher.status = lambda *_: "RUNNING"
    ready_worker(store)
    parked_job(store, "a", "A")
    broker.parked_ids = ["a"]
    r = claim(http).json()
    _releases(broker, "a")
    assert _release(http, r["batch_id"], r["attempt_id"]).status_code == 200
    parked_job(store, "c", "C", parked_at=NOW - 50)
    parked_job(store, "d", "D", parked_at=NOW - 40)
    broker.parked_ids, broker.reserve_error = ["c", "d"], BrokerError(504, "broker_timeout")
    ack = {"ack_claim_id": r["claim_id"], "gen_tenant_ids": ["A", "X", "Y"]}  # C fits into this generation, D does not
    assert claim(http, active_job_ids=["a"], free_slots=3, **ack).json()["action"] == "wait"
    assert heartbeat(http, active_job_ids=["a"])["rollover_requested"] is False
    broker.reserve_error = None
    clock["now"] += 5
    c = claim(http, active_job_ids=["a"], free_slots=3, **ack).json()
    assert (c["action"], c["job_ids"]) == ("run_claim", ["c"])
    _releases(broker, "c")
    assert _release(http, c["batch_id"], c["attempt_id"]).status_code == 200
    ack = {"ack_claim_id": c["claim_id"], "gen_tenant_ids": ["A", "C", "X", "Y"]}
    assert claim(http, active_job_ids=["a", "c"], free_slots=2, **ack).json()["action"] == "wait"
    for _ in range(60):
        clock["now"] += 60
        assert heartbeat(http, active_job_ids=["a", "c"])["rollover_requested"] is True
        reconcile(ctx)
    for jid, batch in (("a", r), ("c", c)):
        http.post(f"/v1/teegen/workers/{W}/slot-done", headers=WORKER_AUTH,
                  json=signed_slot_done(jid, batch["batch_id"], batch["attempt_id"], "completed"))
    for _ in range(16):  # a slow model start, longer than the idle limit
        reconcile(ctx)
        clock["now"] += 60
        assert heartbeat(http, phase="rollover")["should_drain"] is False
    after = claim(http, generation=1, ack_claim_id=c["claim_id"]).json()
    assert (after["action"], after["job_ids"]) == ("run_claim", ["d"])


def test_a_claim_whose_reply_was_lost_before_an_outage_does_not_keep_a_worker_up(env) -> None:
    """The reservation is recorded, but the worker never heard of it and no claim can tell it again. The worker may still be
    fetching the job until the broker's lease ends (30 min), so it is left alone that long."""
    store, broker, http, _ = env
    ready_worker(store)
    parked_job(store, "j", "A")
    broker.parked_ids = ["j"]
    assert claim(http).json()["action"] == "run_claim"
    broker.identity, broker.cancel_result = _unreachable, BrokerError(503, "broker_unavailable")
    assert 30 <= _minutes_until_told_to_stop(env) <= 32
    assert store.get("workers", W)["drain_reason"] == "broker_unavailable"
    assert store.get("jobs", "j")["status"] == "batched"


def test_the_orphan_pass_leaves_a_job_alone_that_was_released_while_it_ran(env) -> None:
    store, broker, http, _ = env
    ctx = http.app.state.ctx
    ctx.settings, ctx.launcher.status = replace(ctx.settings, gpu_zones=()), lambda *_: "RUNNING"
    _reserved_claim(store, {"orphan": "O"})
    ready_worker(store)
    parked_job(store, "x", "X")
    broker.parked_ids = ["x"]
    r = claim(http).json()
    _releases(broker, "x")

    def cancel_batch(batch_id: str) -> dict[str, Any]:
        if batch_id != "batch-1":
            raise BrokerError(409, "batch_already_released")
        assert _release(http, r["batch_id"], r["attempt_id"]).status_code == 200  # during this slow call the other batch starts
        claim(http, active_job_ids=["x"], free_slots=3, ack_claim_id=r["claim_id"])
        return {"cancelled": True}
    broker.cancel_batch = cancel_batch
    query = ctx.store.query
    ctx.store.query = lambda coll, where=(): sorted(query(coll, where), key=lambda row: row[0] != "batch-1")  # the orphan first
    reconcile(ctx)
    assert store.get("jobs", "orphan")["status"] == "parked"
    assert store.get("jobs", "x")["status"] == "running" and store.get("batches", r["batch_id"])["status"] == "released"


@pytest.mark.parametrize("finishes", [True, False])
def test_a_worker_restarting_its_model_for_a_waiting_job_is_not_idle(env, finishes) -> None:
    """The restart can end after the idle limit. Draining it then would throw away the model just loaded for that job."""
    store, broker, http, clock = env
    ctx = http.app.state.ctx
    ctx.launcher.status = lambda *_: "RUNNING"
    ready_worker(store, closed=True, members=list("ABCD"))
    clock["now"] = NOW + 840
    parked_job(store, "e", "E", parked_at=clock["now"])
    broker.parked_ids = ["e"]
    assert claim(http).json()["action"] == "rollover"
    for _ in range(8):
        clock["now"] += 60
        assert heartbeat(http, phase="rollover")["should_drain"] is False
        reconcile(ctx)
    if finishes:
        assert heartbeat(http, generation=1)["should_drain"] is False
        reconcile(ctx)
        assert claim(http, generation=1).json()["action"] == "run_claim"
    else:
        clock["now"] += 900
        reconcile(ctx)
        assert heartbeat(http, phase="rollover")["should_drain"] is True


@pytest.mark.parametrize("listed", [True, False])
def test_a_broker_without_a_policy_gets_no_vm_and_no_reservation(env, listed) -> None:
    store, broker, http, _ = env
    ctx, identity = http.app.state.ctx, broker.identity
    parked_job(store, "j", "A")
    broker.parked_ids = ["j"] if listed else []  # a newer broker lists nothing: these grants can never be released
    broker.identity = lambda: {**identity(), "policy_loaded": False}
    reconcile(ctx)
    ready_worker(store)
    assert claim(http).json()["action"] == "wait"
    assert ctx.launcher.created == [] and "reserve" not in broker.calls
    assert store.get("jobs", "j")["status"] == ("parked" if listed else "failed")
    if listed:
        broker.identity = lambda: {**identity(), "policy_loaded": True}
        assert claim(http).json()["action"] == "run_claim"


@pytest.mark.parametrize(("refusal", "launches"), [
    ("worker image_digest not approved for shared_pool batches", 3), ("weights_hash not approved by release policy", 3),
    ("worker image_digest rejected by Mac grant policy", 6), ("worker weights_hash rejected by Mac grant policy", 6)])
def test_a_worker_the_broker_refuses_pauses_launches_and_a_grant_that_refuses_the_worker_does_not(env, refusal, launches) -> None:
    """The broker reserves for any registered worker and checks the image only at release, so a reservation proves nothing. A
    grant also lists the images its owner accepts: that refusal is one person's doing and must not stop everybody's launches."""
    store, broker, http, clock = env
    ctx = http.app.state.ctx
    ctx.launcher.status = lambda *_: "RUNNING"
    broker.release = lambda *_: (_ for _ in ()).throw(BrokerError(403, refusal))
    for n in range(6):
        clock["now"] += 1200
        jid = f"j{n}"
        parked_job(store, jid, f"T{n}", parked_at=clock["now"] - 60)
        broker.parked_ids = [jid]
        reconcile(ctx)
        booted = store.query("workers", [("state", "launching")])
        if not booted:
            break
        wid, w = booted[0]
        url, nonce = f"/v1/teegen/workers/{wid}", "n" * 16
        put(store, "workers", wid, {**w, "instance_name": VM.instance_name, "project_id": "p"})
        assert http.post(f"{url}/register", headers=WORKER_AUTH,
                         json={"worker_boot_pub_b64": PUB, "boot_nonce": nonce, "capacity_slots": 4}).status_code == 200
        while store.get("jobs", jid)["status"] != "failed":
            clock["now"] += 5
            r = http.post(f"{url}/claim", headers=WORKER_AUTH, json={"free_slots": 4, "generation": 0}).json()
            assert _release(http, r["batch_id"], r["attempt_id"]).status_code == 403
            http.post(f"/v1/teegen/batches/{r['batch_id']}/worker/complete", headers=WORKER_AUTH,
                      json={"attempt_id": r["attempt_id"], "release_state": "unreleased"})
        http.post(f"{url}/shutdown", headers=WORKER_AUTH, json={"reason": "idle_timeout"})
    assert len(ctx.launcher.created) == launches
    assert bool(store.get("fleet", "pool").get("launches_paused")) is (launches == 3)


def _queued_job(store: MemoryStore, jid: str = "j", tenant: str = "A") -> None:
    put(store, "jobs", jid, {"job_id": jid, "account_id": tenant, "tenant_id": tenant, "status": "queued", "seq": 1, "bundle_ids": [],
                             "uploaded": {}, "created_at": NOW, "last_activity_at": NOW, "bundles_purged": False})
    put(store, "accounts", tenant, {"active": [jid], "charged": {}})


@pytest.mark.parametrize("refusal", ["broker_epoch_mismatch", "policy_mismatch"])
def test_a_grant_the_broker_can_never_take_does_not_keep_its_job_alive(env, refusal: str) -> None:
    """The broker restarted or got a new policy, and the Mac sends the same dead grant again at every start of the app."""
    store, broker, http, clock = env
    _queued_job(store)
    broker.park = _raises(BrokerError(409, refusal))
    for _ in range(4):
        assert (_park(http).status_code, store.get("jobs", "j")["status"]) == (409, "queued")
        clock["now"] += 900
        reconcile(http.app.state.ctx)
    assert store.get("jobs", "j")["status"] == "failed"  # an hour after the first refusal, not after the last replay


def test_a_refused_grant_lets_a_new_build_start_at_once(env) -> None:
    store, broker, http, _ = env
    _queued_job(store)
    broker.park = _raises(BrokerError(409, "broker_epoch_mismatch"))
    _park(http)
    assert _create(http).status_code == 201
    assert store.get("jobs", "j")["status"] == "failed"


def test_a_new_grant_after_a_refused_one_protects_the_job_again(env) -> None:
    store, broker, http, _ = env
    _queued_job(store)
    broker.park = _raises(BrokerError(409, "broker_epoch_mismatch"))
    _park(http)
    broker.park = _raises(BrokerError(504, "broker_timeout"))  # the broker may have taken this one
    _park(http, sealed="s2")
    assert _create(http).status_code == 409
    assert store.get("jobs", "j")["status"] == "queued"


def test_a_park_the_broker_could_not_answer_keeps_the_job_for_the_next_try(env) -> None:
    store, broker, http, clock = env
    _queued_job(store)
    broker.park = _raises(BrokerError(503, "broker_unavailable"))
    for _ in range(8):
        _park(http)
        clock["now"] += 900
        reconcile(http.app.state.ctx)
    assert store.get("jobs", "j")["status"] == "queued"


def _full_house(env) -> Any:
    """The only VM the settings allow builds for A."""
    store, _, http, _ = env
    http.app.state.ctx.launcher.status = lambda *_: "RUNNING"
    parked_job(store, "a", "A")
    put(store, "jobs", "a", {**store.get("jobs", "a"), "status": "running", "worker_id": W, "batch_id": "b"})
    put(store, "batches", "b", {"batch_id": "b", "worker_id": W, "job_ids": ["a"], "status": "released", "created_at": NOW})
    ready_worker(store, slots={"a": {"tenant_id": "A", "batch_id": "b", "claim_id": "c"}}, idle_since=None)
    put(store, "fleet", "pool", {"workers": [W]})
    return http.app.state.ctx


def _broker_restarts(broker) -> None:
    broker.epoch, broker.boot, broker.parked_ids = "e2", "b2", []


@pytest.mark.parametrize("fleet", ["full", "booting", "paused"])
def test_a_waiting_build_that_died_with_the_broker_frees_its_owner_when_no_vm_may_start(env, fleet) -> None:
    """Their Mac offers a new build at once. The dead one must not refuse it until someone else's build ends."""
    store, broker, http, clock = env
    ctx = http.app.state.ctx
    if fleet == "full":
        _full_house(env)
    parked_job(store, "x", "X")
    broker.parked_ids = ["x"]
    if fleet == "booting":
        reconcile(ctx)
        assert len(ctx.launcher.created) == 1
    if fleet == "paused":
        put(store, "fleet", "pool", {"workers": [], "launches_paused": True})
    reconcile(ctx)
    assert store.get("jobs", "x")["status"] == "parked"  # the broker still holds it
    _broker_restarts(broker)
    clock["now"] += 60
    if fleet == "full":
        assert claim(http, active_job_ids=["a"], free_slots=3).json()["action"] == "drain"
    reconcile(ctx)
    assert (store.get("jobs", "x")["status"], store.get("jobs", "x")["failure_code"]) == ("failed", "broker_rebooted")
    assert _create(http, "X").status_code == 201


@pytest.mark.parametrize("why", ["operator_drain", "stale_epoch"])
def test_a_claim_the_worker_never_got_goes_back_after_its_lease_when_the_worker_is_drained(env, why) -> None:
    """The worker stops asking once it is told to drain, and it still builds for A for hours."""
    from scheduler.reconcile import drain_worker

    store, broker, http, clock = env
    ctx = _full_house(env)
    parked_job(store, "x", "X")
    broker.parked_ids = ["x"]
    assert claim(http, active_job_ids=["a"], free_slots=3).json()["action"] == "run_claim"  # this reply is lost
    if why == "operator_drain":
        drain_worker(ctx, W)
    else:
        _broker_restarts(broker)
    assert claim(http, active_job_ids=["a"], free_slots=3).json()["action"] == "drain"
    clock["now"] = NOW + 1859
    heartbeat(http, active_job_ids=["a"], phase="draining")
    reconcile(ctx)
    assert store.get("jobs", "x")["status"] == "batched"  # a release made at the end of the lease may not be recorded yet
    clock["now"] = NOW + 1860
    heartbeat(http, active_job_ids=["a"], phase="draining")
    reconcile(ctx)
    assert store.get("jobs", "x")["status"] in ("parked", "failed")
    assert store.get("jobs", "a")["status"] == "running" and "x" not in store.get("workers", W)["slots"]


def test_a_worker_whose_release_an_older_scheduler_handled_is_not_a_failed_launch(env) -> None:
    """After a roll-back and forward: only the batch says that this worker got its keys."""
    store, _, http, _ = env
    ctx = http.app.state.ctx
    for released_at, failed in ((NOW, 0), (None, 1)):
        ready_worker(store, state="terminating", drain_reason="idle_timeout", first_reserved_at=NOW, last_admission_at=NOW)
        put(store, "batches", "b", {"batch_id": "b", "worker_id": W, "job_ids": [], "status": "completed", "created_at": NOW,
                                    "released_at": released_at})
        put(store, "fleet", "pool", {"workers": [W]})
        reconcile(ctx)
        assert store.get("workers", W)["state"] == "terminated"
        assert (store.get("fleet", "pool") or {}).get("failed_launches", 0) == failed


def test_a_worker_that_is_leaving_by_itself_has_no_free_slots(env) -> None:
    """It drained on its own and still builds for one person. The others get a new VM now, not when that build ends. The worker
    stays ready here, because its next claim still has to settle what it lost."""
    store, broker, http, _ = env
    ctx = http.app.state.ctx
    ctx.settings = replace(ctx.settings, max_workers=2)
    ctx.launcher.status = lambda *_: "RUNNING"
    parked_job(store, "a", "A")
    put(store, "jobs", "a", {**store.get("jobs", "a"), "status": "running", "worker_id": W, "batch_id": "b"})
    put(store, "batches", "b", {"batch_id": "b", "worker_id": W, "job_ids": ["a"], "status": "released", "created_at": NOW})
    ready_worker(store, slots={"a": {"tenant_id": "A", "batch_id": "b", "claim_id": "c"}}, idle_since=None)
    put(store, "fleet", "pool", {"workers": [W]})
    parked_job(store, "x", "X")
    broker.parked_ids = ["x"]
    heartbeat(http, active_job_ids=["a"], phase="ready")
    reconcile(ctx)
    assert len(ctx.launcher.created) == 0  # it has room for x
    heartbeat(http, active_job_ids=["a"], phase="draining")
    reconcile(ctx)
    assert len(ctx.launcher.created) == 1
    assert store.get("workers", W)["state"] == "ready"


def test_a_late_registration_does_not_bring_back_a_vm_that_is_being_deleted(env) -> None:
    store, broker, http, _ = env
    _launching(store, launch_at=NOW)
    put(store, "workers", W, {**store.get("workers", W), "instance_name": VM.instance_name, "zone": "z1", "project_id": "p"})
    up = broker.identity

    def slow() -> dict[str, str]:  # the tick gives up on the VM while the broker answers
        put(store, "workers", W, {**store.get("workers", W), "state": "terminating"})
        return up()
    broker.identity = slow
    r = http.post(f"/v1/teegen/workers/{W}/register", headers=WORKER_AUTH,
                  json={"worker_boot_pub_b64": PUB, "boot_nonce": "n" * 16, "capacity_slots": 4})
    assert (r.status_code, r.json()["detail"]) == (409, "worker_terminated")
    assert store.get("workers", W)["state"] == "terminating"


def test_a_grant_whose_park_reply_was_lost_is_cancelled_once_its_job_is_over(env) -> None:
    store, broker, http, clock = env
    _queued_job(store)

    def park(*_: Any) -> dict[str, Any]:
        broker.parked_ids = ["j"]
        raise BrokerError(504, "broker_timeout")
    broker.park = park
    assert _park(http).status_code == 504
    reconcile(http.app.state.ctx)
    assert broker.parked_ids == ["j"]  # the Mac may still retry this park
    clock["now"] += 3600
    reconcile(http.app.state.ctx)
    assert store.get("jobs", "j")["status"] == "failed"
    assert broker.calls == ["cancel_grant g-j j"] and broker.parked_ids == []


def test_a_job_that_failed_before_its_key_was_released_leaves_no_grant(env) -> None:
    store, broker, http, _ = env
    batch = _reserved_claim(store, {"j": "A"}, grant_id="g-j")

    def cancel_batch(batch_id: str) -> dict[str, Any]:
        broker.parked_ids = ["j"]  # the broker returns the reserved grant to its parked list
        return {"cancelled": True, "re_parked_grants": 1}
    broker.cancel_batch = cancel_batch
    http.post("/v1/teegen/jobs/j/worker/fail", headers=WORKER_AUTH, json={"failure_code": "worker_decrypt_failed"})
    http.post(f"/v1/teegen/batches/{batch}/worker/complete", headers=WORKER_AUTH,
              json={"attempt_id": "att-1", "release_state": "unreleased"})
    assert broker.parked_ids == ["j"]
    reconcile(http.app.state.ctx)
    assert broker.parked_ids == []


@pytest.mark.parametrize("cancel", ["confirmed", "released", "down"])
def test_a_batch_that_ends_with_an_unknown_release_frees_its_grant_at_once(env, cancel) -> None:
    """Every release call timed out. The grant would stay reserved at the broker, with its key, until the lease ends."""
    store, broker, http, _ = env
    batch = _reserved_claim(store, {"j": "A"}, grant_id="g-j")

    def cancel_batch(batch_id: str) -> dict[str, Any]:
        if cancel != "confirmed":
            raise BrokerError(409, "batch_already_released") if cancel == "released" else BrokerError(503, "broker_unavailable")
        broker.parked_ids = ["j"]
        return {"cancelled": True, "re_parked_grants": 1}
    broker.cancel_batch = cancel_batch
    r = http.post(f"/v1/teegen/batches/{batch}/worker/complete", headers=WORKER_AUTH,
                  json={"attempt_id": "att-1", "release_state": "unknown", "job_failures": {"j": "worker_timeout"}})
    assert (r.status_code, r.json()["status"]) == (200, "completed")
    reconcile(http.app.state.ctx)
    assert (store.get("jobs", "j")["status"], store.get("jobs", "j")["failure_code"]) == ("failed", "worker_timeout")
    assert broker.parked_ids == [] and ("cancel_grant g-j j" in broker.calls) is (cancel == "confirmed")


def test_only_ended_jobs_of_this_store_lose_their_grants(env) -> None:
    store, broker, http, _ = env
    ctx = http.app.state.ctx
    ctx.settings = replace(ctx.settings, gpu_zones=())
    live = {"q": "queued", "p": "parked", "b": "batched", "r": "running"}
    for jid, status in {**live, "done": "completed", "dead": "failed"}.items():
        parked_job(store, jid, jid)
        put(store, "jobs", jid, {**store.get("jobs", jid), "status": status, "last_activity_at": NOW, "bundles_purged": True,
                                 "batch_id": "batch-1", "worker_id": W})
    put(store, "batches", "batch-1", {"batch_id": "batch-1", "worker_id": W, "job_ids": ["b", "r"], "status": "released"})
    ready_worker(store, slots={j: {"tenant_id": j} for j in "br"})
    broker.parked_ids = [*live, "done", "dead", "another-deployment"]
    reads, get = [], ctx.store.get
    ctx.store.get = lambda coll, doc_id: (reads.append(doc_id), get(coll, doc_id))[1]
    reconcile(ctx)
    assert broker.parked_ids == [*live, "another-deployment"]
    assert not set(live) & set(reads)  # their statuses come from the queries, not from a read each


@pytest.mark.parametrize("call", ["parked", "cancel_grant"])
def test_a_broker_error_while_cancelling_grants_does_not_stop_the_tick(env, call) -> None:
    store, broker, http, _ = env
    parked_job(store, "done", "A")
    put(store, "jobs", "done", {**store.get("jobs", "done"), "status": "completed"})
    broker.parked_ids = ["done"]
    setattr(broker, call, _unreachable)
    r = http.post("/v1/teegen/tick", headers={"Authorization": "Bearer op"})
    assert r.status_code == 200, r.text
    assert store.get("jobs", "done")["bundles_purged"] is True  # a later step


def _attest(http: TestClient, account: str = "A", **params: Any) -> Any:
    return http.get("/v1/teegen/broker/attestation", headers={"Authorization": f"Bearer {account}"},
                    params={"client_nonce_b64": "n", **params})


@pytest.mark.parametrize(("params", "burst", "apart"), [({}, 10, 0.5), ({"allocate_challenge": "false"}, 20, 1)])
def test_one_account_cannot_use_up_the_brokers_attestations(env, params, burst, apart) -> None:
    store, broker, http, clock = env
    for _ in range(burst):  # as fast as one instance lets one account go on
        assert _attest(http, **params).status_code == 200
        clock["now"] += apart
    r = _attest(http, **params)
    assert (r.status_code, r.json(), r.headers["retry-after"]) == (
        429, {"detail": "attestation_rate_limited"}, str(30 - int(burst * apart)))
    assert len(broker.calls) == burst  # the refused call never reached the broker
    other = {} if params else {"allocate_challenge": "false"}
    assert _attest(http, "B", **params).status_code == _attest(http, **other).status_code == 200
    clock["now"] = NOW + 29
    assert _attest(http, **params).headers["retry-after"] == "1"
    clock["now"] = NOW + 30.5
    assert [_attest(http, **params).status_code for _ in range(2)] == [200, 429]


def test_one_account_does_not_keep_the_others_from_an_attestation(env) -> None:
    """It may make thirty calls in a row, and an instance passes on nine at once and two a second. A client that is refused gives the
    build up: the Mac after it has uploaded it, WhatsApp before that."""
    _, _, http, clock = env
    for n in range(60):
        while any(_attest(http, "evil", **params).status_code == 200 for params in (PLAIN, CHALLENGE)):
            pass
        assert _attest(http, f"person{n}").status_code == 200, n
        clock["now"] += 1


def test_all_accounts_together_leave_the_broker_room_for_the_workers(env) -> None:
    """The broker has one limiter for customers and workers, and every instance passes on its own share."""
    _, broker, http, clock = env
    answers = [_attest(http, f"a{n}", allocate_challenge=n % 2 == 0) for n in range(12)]
    assert [r.status_code for r in answers] == [200] * 9 + [429] * 3 and len(broker.calls) == 9
    assert (answers[-1].json(), answers[-1].headers["retry-after"]) == ({"detail": "attestation_rate_limited"}, "1")
    clock["now"] += 1
    assert [_attest(http, f"b{n}").status_code for n in range(3)] == [200, 200, 429]

    from key_broker.app import _TokenBucketLimiter

    from scheduler.client_api import INSTANCE_LIMIT

    stack = Path(__file__).parents[2] / "infra/gcp/stacks/tee_gen/scheduler.tf"
    instances = int(re.search(r"max_instance_count\s*=\s*(\d+)", stack.read_text())[1])
    broker_limit = {k: p.default for k, p in inspect.signature(_TokenBucketLimiter).parameters.items()}
    burst, period = INSTANCE_LIMIT
    assert instances * burst <= 0.9 * broker_limit["burst"]
    assert instances / period <= 0.8 * broker_limit["rate_per_sec"]


PLAIN, CHALLENGE = {"allocate_challenge": "false"}, {}


@pytest.mark.parametrize("calls", [
    # Mac: two checks before the upload, a challenge that is replaced twice, a look every ten minutes, two checks at the end.
    [(0, PLAIN), (0, PLAIN), (60, CHALLENGE), (61, CHALLENGE), (62, CHALLENGE), (662, PLAIN), (1262, PLAIN), (1262, PLAIN)],
    [(0, PLAIN)] * 6,  # Mac: it wakes with a build to collect, and refreshes its trusted releases
    # WhatsApp: five tries for one lost answer, and all of them again after the policy changed.
    [(t, CHALLENGE) for t in (0, 1, 4, 11, 26, 27, 28, 31, 38, 53)],
])
def test_no_normal_build_reaches_the_attestation_limits(env, calls) -> None:
    _, _, http, clock = env
    for at, params in calls:
        clock["now"] = NOW + at
        assert _attest(http, **params).status_code == 200, at


def test_a_refusal_because_of_other_people_does_not_use_up_a_persons_own_calls(env) -> None:
    from scheduler.client_api import INSTANCE_LIMIT

    _, _, http, clock = env
    for n in range(INSTANCE_LIMIT[0]):
        assert _attest(http, f"B{n}").status_code == 200
    assert [_attest(http).status_code for _ in range(15)] == [429] * 15  # more than the ten a person has at once
    clock["now"] += 3  # the instance has room for six again, and this person still has all of the six they may make at once
    assert [_attest(http).status_code for _ in range(6)] == [200] * 6


def test_calls_that_come_too_fast_do_not_use_up_a_persons_own(env) -> None:
    _, _, http, clock = env
    assert [_attest(http).status_code for _ in range(16)] == [200] * 6 + [429] * 10
    for _ in range(4):  # the rest of the ten challenges a person has
        clock["now"] += 1
        assert _attest(http).status_code == 200


def test_a_workers_own_attestation_call_is_not_limited(env) -> None:
    store, _, http, _ = env
    batch = _reserved_claim(store, {"j": "A"}, prev_manifest_hash=None, input_manifest_sha256="0" * 64, grant_id="g")
    nonce = base64.b64encode(b"n" * 32).decode()
    for _ in range(40):
        r = http.get(f"/v1/teegen/batches/{batch}/worker/batch", headers=WORKER_AUTH, params={"client_nonce_b64": nonce})
        assert r.status_code == 200, r.text


def test_the_rate_limit_is_exact_under_threads_and_bounded_in_size() -> None:
    class Slow(float):  # the subtraction happens while the bucket is taken out: no other thread may get in there
        def __sub__(self, other: float) -> float:
            time.sleep(0.002)
            return float(self) - float(other)

    limit = RateLimit(5, 30, lambda: Slow(0.0), max_keys=3)
    with ThreadPoolExecutor(8) as pool:
        waits = list(pool.map(lambda _: limit.wait("a"), range(40)))
    assert waits.count(0) == 5
    for key in "bcd":
        assert limit.wait(key) == 0
    assert len(limit._buckets) == 3 and "a" not in limit._buckets  # the one unused longest goes first


def test_a_late_first_release_does_not_replace_the_receipt_the_worker_uses(env) -> None:
    store, broker, http, _ = env
    batch = _reserved_claim(store, {"j": "A"})
    _releases(broker, "j")
    accept, second = broker.release, []

    def release(batch_id: str, body: dict[str, Any]) -> dict[str, Any]:
        if not second:  # the worker gives up on this call and asks again with new keys while it is still at the broker
            second.append(None)
            second[0] = _release(http, batch, oidc_jwt=_token(NOW + 20), worker_ed25519_pub_b64="KEY2")
        return accept(batch_id, body)
    broker.release = release
    late = _release(http, batch, oidc_jwt=_token(NOW), worker_ed25519_pub_b64="KEY1")
    assert second[0].status_code == 200
    assert (late.status_code, late.json()["detail"]) == (409, "release_superseded")
    job = store.get("jobs", "j")
    assert job["status"] == "running"
    assert job["release_receipt"]["key"] == job["worker_attestation"]["worker_ed25519_pub_b64"] == "KEY2"


@pytest.mark.parametrize(("first", "second", "status"), [
    (_token(NOW), _token(NOW + 10), 200), (_token(NOW), _token(NOW), 200), (_token(NOW), "not-a-jwt", 200),
    (_token("soon"), _token(NOW), 200), (_token(NOW), _token(NOW - 1), 409)])
def test_only_a_release_with_an_older_token_is_refused(env, first, second, status) -> None:
    store, broker, http, _ = env
    batch = _reserved_claim(store, {"j": "A"})
    _releases(broker, "j")
    assert _release(http, batch, oidc_jwt=first, worker_ed25519_pub_b64="KEY1").status_code == 200
    assert _release(http, batch, oidc_jwt=second, worker_ed25519_pub_b64="KEY2").status_code == status
    assert store.get("jobs", "j")["release_receipt"]["key"] == ("KEY2" if status == 200 else "KEY1")


@pytest.mark.parametrize("healthy", [True, False])
def test_a_claim_the_worker_gave_up_on_does_not_touch_its_running_jobs(env, healthy) -> None:
    store, broker, http, clock = env
    ready_worker(store)
    parked_job(store, "x", "A")
    broker.parked_ids = ["x"]
    _releases(broker, "x")
    parked, later = broker.parked, []

    def slow_list() -> list[dict[str, str]]:
        if not later:  # the worker's 30 s timeout passes here; it retries, gets the job and runs it
            later.append(None)
            clock["now"] += 31
            r = later[0] = claim(http).json()
            assert _release(http, r["batch_id"], r["attempt_id"]).status_code == 200
            clock["now"] += 5
            assert claim(http, active_job_ids=["x"], free_slots=3, ack_claim_id=r["claim_id"]).json()["action"] == "wait"
        return parked()
    broker.parked = slow_list
    before = claim(http, vllm_healthy=healthy).json()
    assert later[0]["action"] == "run_claim"
    assert before["action"] == "wait"
    w = store.get("workers", W)
    assert (w["state"], list(w["slots"])) == ("ready", ["x"])
    assert store.get("jobs", "x")["status"] == "running"
    clock["now"] += 5
    lost = claim(http, free_slots=4, ack_claim_id=later[0]["claim_id"]).json()
    assert lost["action"] == "drain"  # a current claim without the job still counts as a loss
    assert store.get("jobs", "x")["status"] == "failed"


def test_a_claim_that_a_newer_one_overtook_changes_nothing(env) -> None:
    store, broker, http, clock = env
    ready_worker(store)
    parked_job(store, "x", "A")
    broker.parked_ids = ["x"]
    parked, after_retry = broker.parked, []

    def slow_list() -> list[dict[str, str]]:
        broker.parked = parked
        clock["now"] += 31
        assert claim(http).json()["action"] == "run_claim"
        after_retry.append(store.get("workers", W))
        return parked()
    broker.parked = slow_list
    assert claim(http).json()["action"] == "wait"
    assert store.get("workers", W) == after_retry[0]


def test_a_claim_held_up_before_its_handler_does_not_touch_running_jobs(env, monkeypatch) -> None:
    """A cold start or the token check can hold a call for longer than the worker waits. Its start time then looks new, but it
    names an older claim as the last one the worker finished with."""
    store, broker, http, clock = env
    ready_worker(store)
    parked_job(store, "x", "A")
    broker.parked_ids = ["x"]
    _releases(broker, "x")
    checks = []

    def verify(self: Workers, token: str, **_: Any) -> WorkerIdentity:
        checks.append(token)
        if len(checks) == 1:
            clock["now"] += 31
            r = claim(http).json()
            assert _release(http, r["batch_id"], r["attempt_id"]).status_code == 200
            clock["now"] += 5
            assert claim(http, active_job_ids=["x"], free_slots=3, ack_claim_id=r["claim_id"]).json()["action"] == "wait"
            clock["now"] += 1
        return VM
    monkeypatch.setattr(Workers, "verify", verify)
    assert claim(http).json()["action"] == "wait"
    assert store.get("jobs", "x")["status"] == "running"
    w = store.get("workers", W)
    assert (w["state"], list(w["slots"])) == ("ready", ["x"])


@pytest.mark.parametrize("deleted", [True, False])
def test_a_late_claim_does_not_bring_back_a_worker_that_shut_down(env, deleted) -> None:
    store, broker, http, clock = env
    http.app.state.ctx.launcher.delete = lambda *_: deleted
    ready_worker(store)
    parked_job(store, "j", "A")
    broker.parked_ids = ["j"]
    parked = broker.parked

    def slow_list() -> list[dict[str, str]]:
        broker.parked = parked
        clock["now"] += 40
        http.post(f"/v1/teegen/workers/{W}/shutdown", headers=WORKER_AUTH, json={"reason": "operator_drain"})
        return parked()
    broker.parked = slow_list
    assert claim(http).json()["action"] == "drain"
    w = store.get("workers", W)
    assert (w["state"], w["drain_reason"]) == ("terminated" if deleted else "terminating", "operator_drain")


def test_a_late_slot_done_does_not_free_the_slot_of_a_newer_claim(env) -> None:
    """The worker gave up on the first call during the broker cancel. Its retry requeued the job, which now runs in a new batch."""
    store, broker, http, clock = env
    ctx = http.app.state.ctx
    ctx.launcher.status = lambda *_: "RUNNING"
    ready_worker(store)
    parked_job(store, "x", "A")
    broker.parked_ids = ["x"]
    _releases(broker, "x")
    first = claim(http).json()
    url, done = f"/v1/teegen/workers/{W}/slot-done", signed_slot_done("x", first["batch_id"], first["attempt_id"], "unreleased")
    retried = []

    def cancel_batch(batch_id: str) -> dict[str, Any]:
        if not retried:
            retried.append(None)
            clock["now"] += 31
            assert http.post(url, headers=WORKER_AUTH, json=done).status_code == 200
            r = retried[0] = claim(http, ack_claim_id=first["claim_id"]).json()
            assert _release(http, r["batch_id"], r["attempt_id"]).status_code == 200
        return {"cancelled": True}
    broker.cancel_batch = cancel_batch
    assert http.post(url, headers=WORKER_AUTH, json=done).status_code == 200
    assert store.get("workers", W)["slots"]["x"]["batch_id"] == retried[0]["batch_id"]
    reconcile(ctx)
    assert store.get("jobs", "x")["status"] == "running"


# A build is charged when its key is released. One that ends before that still used a GPU, and one account could run H100s all day
# that way without a charge, so it counts too, up to twice the daily limit.

def _build(env, *, ttl: int = 86400, account: str = "A") -> str | None:
    """Create a build and queue its grant, as the Mac does; None if the daily limit refuses it."""
    store, broker, http, clock = env
    r = _create(http, account)
    if r.status_code == 429:
        assert r.json()["detail"] == "daily_job_limit_reached"
        return None
    assert r.status_code == 201, r.text
    jid = r.json()["job_id"]
    ack = {"ack": {"cobatch": {"mode": STANDARD_GRANT_MODE, "max_tenants": 4}, "expires_in_seconds": ttl, "broker_boot_id": "b1"}}
    put(store, "jobs", jid, {**store.get("jobs", jid), "status": "parked", "grant_id": f"g-{jid}", "parked_at": clock["now"],
                             "park_confirmed_at": clock["now"], "park_ack": ack})
    broker.parked_ids = [*(broker.parked_ids or []), jid]
    return jid


def _tick(env) -> None:
    ctx = env[2].app.state.ctx
    ctx.launcher.status = lambda *_: "RUNNING"
    reconcile(ctx)


def _register(env) -> str:
    """The worker of the VM that is starting registers."""
    store, _, http, _ = env
    ((wid, w),) = store.query("workers", [("state", "launching")])
    put(store, "workers", wid, {**w, "instance_name": VM.instance_name, "project_id": "p"})
    r = http.post(f"/v1/teegen/workers/{wid}/register", headers=WORKER_AUTH,
                  json={"worker_boot_pub_b64": PUB, "boot_nonce": "n" * 16, "capacity_slots": 4})
    assert r.status_code == 200, r.text
    return wid


def _give_up(env, wid: str, jid: str, ack: str | None = None) -> str | None:
    """The worker claims the build and hands it back unreleased until the scheduler gives it up. Returns its last claim."""
    store, _, http, clock = env
    while store.get("jobs", jid)["status"] == "parked":
        clock["now"] += 5
        r = http.post(f"/v1/teegen/workers/{wid}/claim", headers=WORKER_AUTH,
                      json={"free_slots": 4, "generation": 0, "ack_claim_id": ack}).json()
        assert r["action"] == "run_claim", r
        ack = r["claim_id"]
        http.post(f"/v1/teegen/batches/{r['batch_id']}/worker/complete", headers=WORKER_AUTH,
                  json={"attempt_id": r["attempt_id"], "release_state": "unreleased"})
    assert store.get("jobs", jid)["status"] == "failed"
    return ack


def test_grants_that_are_too_old_once_the_gpu_is_up_do_not_start_gpus_all_day(env) -> None:
    store, broker, http, clock = env
    builds = 0
    while builds < 24 and (jid := _build(env, ttl=3600)):
        builds += 1
        _tick(env)
        clock["now"] += 1500  # after a boot of 25 minutes the grant has too little time left for a claim
        wid = _register(env)
        assert http.post(f"/v1/teegen/workers/{wid}/claim", headers=WORKER_AUTH,
                         json={"free_slots": 4, "generation": 0}).json()["action"] == "wait"
        http.post(f"/v1/teegen/workers/{wid}/shutdown", headers=WORKER_AUTH, json={"reason": "idle_timeout"})
        broker.parked_ids = []
        clock["now"] += 1500
        reconcile(http.app.state.ctx)
        assert store.get("jobs", jid)["status"] == "failed"
    assert builds == 6 and len(http.app.state.ctx.launcher.created) == 6


def test_builds_every_worker_hands_back_do_not_keep_a_gpu_busy_all_day(env) -> None:
    store, _, _, clock = env
    jid, builds, ack = _build(env), 0, None
    _tick(env)
    wid = _register(env)
    while jid and builds < 24:
        builds += 1
        ack = _give_up(env, wid, jid, ack)
        clock["now"] += 60
        jid = _build(env)
    assert builds == 6 and not store.get("accounts", "A")["charged"]
    assert _build(env, account="B")  # nobody else is held up
    clock["now"] += 86400
    assert _build(env)  # and the next day this account builds again


def test_a_person_whose_builds_we_failed_still_gets_the_three_they_are_owed(env) -> None:
    store, broker, http, clock = env
    wid, ack, done = None, None, []
    for n in range(6):
        jid = _build(env)
        assert jid, f"build {n + 1} was refused"
        if wid is None:
            _tick(env)
            wid = _register(env)
        if n < 3:
            ack = _give_up(env, wid, jid, ack)
            continue
        clock["now"] += 5
        r = http.post(f"/v1/teegen/workers/{wid}/claim", headers=WORKER_AUTH,
                      json={"free_slots": 4, "generation": n, "ack_claim_id": ack}).json()
        _releases(broker, jid)
        assert _release(http, r["batch_id"], r["attempt_id"]).status_code == 200
        ack = r["claim_id"]
        done.append(jid)
        put(store, "jobs", jid, {**store.get("jobs", jid), "status": "completed"})
        broker.parked_ids = []
    assert [x for ids in store.get("accounts", "A")["charged"].values() for x in ids] == done and len(done) == 3
    assert _build(env) is None


def test_a_gpu_that_never_came_up_counts_for_nobody(env) -> None:
    store, _, http, clock = env
    ctx = http.app.state.ctx

    def full(*_: Any) -> None:
        raise CapacityError("no H100 free")
    ctx.launcher.create = full
    assert _build(env)
    for _ in range(12):
        clock["now"] += 60
        reconcile(ctx)
    assert not store.get("accounts", "A").get("gpu_jobs")


def test_a_gpu_counts_for_the_build_that_had_no_place(env) -> None:
    store, _, http, clock = env
    ready_worker(store, capacity_slots=1)
    put(store, "fleet", "pool", {"workers": [W]})
    http.app.state.ctx.settings = replace(http.app.state.ctx.settings, max_workers=2)
    first = _build(env, account="Z")  # older, but the running worker has a slot for it
    clock["now"] += 5
    second = _build(env, account="A")
    _tick(env)
    _register(env)
    assert first and list(store.get("accounts", "A")["gpu_jobs"].values()) == [[second]]
    assert not store.get("accounts", "Z").get("gpu_jobs")


def test_a_build_that_was_charged_on_its_own_gpu_counts_once(env) -> None:
    store, _, http, _ = env
    today = time.strftime("%Y%m%d", time.gmtime(NOW))
    put(store, "accounts", "A", {"active": [], "charged": {today: ["a", "b"]}, "gpu_jobs": {today: ["a", "b", "c", "d", "e"]}})
    assert _create(http).status_code == 201  # five builds, not seven
    put(store, "accounts", "A", {"active": [], "charged": {today: ["a", "b"]}, "gpu_jobs": {today: ["b", "c", "d", "e", "f"]}})
    assert _create(http).status_code == 429


def test_a_build_the_broker_gives_no_receipt_for_counts_as_gpu_use(env) -> None:
    store, broker, http, _ = env
    ready_worker(store)
    jid = _build(env)
    r = claim(http).json()
    _releases(broker)  # released, but not for this build
    assert _release(http, r["batch_id"], r["attempt_id"]).status_code == 200
    acct = store.get("accounts", "A")
    assert store.get("jobs", jid)["status"] == "failed" and not acct["charged"]
    assert list(acct["gpu_jobs"].values()) == [[jid]]


def test_a_build_counts_when_its_worker_drops_it_or_its_grant_dies_after_a_claim(env) -> None:
    store, broker, http, clock = env
    ready_worker(store)
    dropped = _build(env)
    r = claim(http).json()
    clock["now"] += 5
    claim(http, ack_claim_id=r["claim_id"])  # the worker finished with the claim and no longer has the build
    assert store.get("jobs", dropped)["status"] == "failed"
    assert list(store.get("accounts", "A")["gpu_jobs"].values()) == [[dropped]]

    ready_worker(store)
    handed_back = _build(env, account="B")
    r = claim(http).json()
    http.post(f"/v1/teegen/batches/{r['batch_id']}/worker/complete", headers=WORKER_AUTH,
              json={"attempt_id": r["attempt_id"], "release_state": "unreleased"})
    assert store.get("jobs", handed_back)["status"] == "parked"
    broker.parked_ids = []
    clock["now"] += 3600
    reconcile(http.app.state.ctx)
    assert store.get("jobs", handed_back)["status"] == "failed"
    assert list(store.get("accounts", "B")["gpu_jobs"].values()) == [[handed_back]]


def test_a_grant_that_dies_before_any_gpu_was_involved_counts_for_nobody(env) -> None:
    store, broker, http, clock = env
    http.app.state.ctx.settings = replace(http.app.state.ctx.settings, gpu_zones=())
    jid = _build(env)
    broker.parked_ids = []
    clock["now"] += 3600
    reconcile(http.app.state.ctx)
    assert store.get("jobs", jid)["status"] == "failed" and not store.get("accounts", "A").get("gpu_jobs")


def test_a_build_charged_yesterday_takes_no_place_today_when_it_fails(env) -> None:
    store, broker, http, clock = env
    midnight = NOW - NOW % 86400 + 86400
    clock["now"] = midnight - 600
    ready_worker(store, vm_deadline_unix=midnight + 80000)
    jid = _build(env)
    r = claim(http).json()
    _releases(broker, jid)
    assert _release(http, r["batch_id"], r["attempt_id"]).status_code == 200
    clock["now"] = midnight + 600
    assert http.post(f"/v1/teegen/jobs/{jid}/worker/fail", headers=WORKER_AUTH,
                     json={"attempt_id": r["attempt_id"], "failure_code": "worker_extract_failed"}).status_code == 200
    acct = store.get("accounts", "A")
    assert store.get("jobs", jid)["status"] == "failed" and [jid] in acct["charged"].values()
    assert not acct.get("gpu_jobs")


def test_a_grant_that_only_accepts_another_worker_cannot_keep_a_gpu_busy_all_day(env) -> None:
    """The real way to use a GPU uncharged: a bad upload fails after the release and is charged, but a grant may name an older
    approved image, and then the broker refuses this worker before the release."""
    store, broker, http, clock = env
    refusal = BrokerError(403, "worker image_digest rejected by Mac grant policy")
    broker.release = lambda *_: (_ for _ in ()).throw(refusal)
    jid, builds, ack = _build(env), 0, None
    _tick(env)
    wid = _register(env)
    while jid and builds < 24:
        builds += 1
        while store.get("jobs", jid)["status"] == "parked":
            clock["now"] += 5
            r = http.post(f"/v1/teegen/workers/{wid}/claim", headers=WORKER_AUTH,
                          json={"free_slots": 4, "generation": 0, "ack_claim_id": ack}).json()
            ack = r["claim_id"]
            assert _release(http, r["batch_id"], r["attempt_id"]).status_code == 403
            http.post(f"/v1/teegen/batches/{r['batch_id']}/worker/complete", headers=WORKER_AUTH,
                      json={"attempt_id": r["attempt_id"], "release_state": "unreleased"})
        jid = _build(env)
    assert builds == 6 and not store.get("accounts", "A")["charged"]


@pytest.mark.parametrize("field,value", [("bundle_ids", ["b1\n"]), ("tenant_id", "A\n"), ("client_request_id", "r\n"), ("prev_manifest_hash", "a" * 64 + "\n")])
def test_an_id_that_ends_in_a_line_break_is_refused(env, field: str, value: Any) -> None:
    """The worker refuses such an id before the key release, so the build would use a GPU and could never finish."""
    body = {"tenant_id": "A", "seq": 1, "input_manifest_sha256": "a" * 64, "bundle_ids": ["b1"], "client_nonce_b64": "n",
            "cobatch_mode": STANDARD_GRANT_MODE, field: value}
    assert env[2].post("/v1/teegen/jobs", headers={"Authorization": "Bearer A"}, json=body).status_code == 400
