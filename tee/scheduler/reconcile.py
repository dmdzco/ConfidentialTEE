"""The reconcile pass: the only code that creates or deletes VMs, plus expiries, idle or lost workers and leftover grants.

Run by ``POST /v1/teegen/tick`` (Cloud Scheduler, every minute) and inline after a park or a worker
shutdown. Every step reads state, decides, and records the decision before any external call, so a pass
that dies half way is finished by the next one. VM names are fixed when the worker document is created,
so a repeated create cannot start a second VM.
"""

from __future__ import annotations

import logging
import random
import threading
from typing import Any

from .config import ABANDONED_UPLOAD_SECONDS
from .broker import BrokerError
from .core import ACTIVE, TERMINAL, Ctx, dead_grants, fail_jobs, new_id
from .launcher import CapacityError
from .planner import consent_cap, grant_deadline, lease_end
from .updates import queue_order, release_due

log = logging.getLogger("scheduler")
_LOCK = threading.Lock()
LIVE = ("launching", "ready", "draining", "terminating")
CREATE_GRACE_SECONDS = 900  # a created VM that is still not found after this is treated as a failed launch
LOST_AFTER_SECONDS = 1800
RELEASE_MARGIN_SECONDS = 60  # longer than a broker call: a release made just before the lease ended is recorded by then
IDLE_MARGIN_SECONDS = 60  # the claim path applies the idle limit first; the tick is for a broker that cannot serve claims
PURGE_SECONDS = 30  # a tick has 300 for all steps; what is left over is purged by the next one
MODEL_RESTART_SECONDS = 900  # a worker gives up on a model start before this
MAX_FAILED_LAUNCHES = 3  # this many workers in a row that never released a job pause launches: the fourth would fail too
NOT_ITS_FAULT = ("zone_stockout", "operator_drain", "stale_epoch", "vm_deadline_headroom")
NOT_BROKEN = NOT_ITS_FAULT + ("idle_timeout", "clean_exit", "run_finished")  # the last three only for a worker with no reservation


def reconcile_quietly(ctx: Ctx, *, launch_only: bool = False) -> None:
    if not _LOCK.acquire(blocking=False):
        return  # a pass is already running in this process; a job parked just now may wait for the next tick
    try:
        _launch(ctx) if launch_only else reconcile(ctx)
    except Exception:
        log.exception("reconcile_failed")
    finally:
        _LOCK.release()


def reconcile(ctx: Ctx) -> dict[str, int]:
    """Run every step even if one fails, so a bad record or a storage outage cannot leave a GPU running or stop
    launches. The first error is raised at the end: the tick fails visibly and the next one tries again."""
    steps = {"expired": _expire_jobs, "updates": release_due, "stopped": _watch_workers, "deleted": _delete_stopping,
             "cleanup": _cleanup_abandoned_zones, "orphans": _cancel_orphans, "stranded": _fail_stranded,
             "wiped": _cancel_ended_grants, "launched": _launch, "purged": _purge_bundles}
    summary, first = {}, None
    for name, step in steps.items():
        try:
            summary[name] = step(ctx)
        except Exception as exc:
            log.exception("reconcile_step_failed step=%s", name)
            first = first or exc
    if first is not None:
        raise first
    return summary


def _expire_jobs(ctx: Ctx) -> int:
    """Fail abandoned uploads, and parked or waiting jobs no claim can take any more, so the Mac can send a waiting update
    again before its run. ``_cancel_ended_grants`` wipes their keys."""
    s, count = ctx.settings, 0

    def overdue(job: dict[str, Any], status: str, now: int) -> bool:
        if job["status"] != status:
            return False
        if status == "queued":
            return now - job.get("last_activity_at", job["created_at"]) >= ABANDONED_UPLOAD_SECONDS
        return consent_cap(job, s) is None or now > grant_deadline(job) - s.min_grant_remaining_seconds

    for status, code in (("queued", "worker_timeout"), ("parked", "grant_expired"), ("held", "grant_expired")):
        for jid, job in ctx.store.query("jobs", [("status", status)]):
            if not overdue(job, status, ctx.now()):
                continue

            def body(txn: Any, jid: str = jid, status: str = status, code: str = code) -> int:
                now = ctx.now()
                cur = txn.get("jobs", jid)
                if cur is None or not overdue(cur, status, now):
                    return 0
                return len(fail_jobs(txn, {jid: (cur, code)}, now))
            count += ctx.store.run(body)
    return count


def _purge_bundles(ctx: Ctx) -> int:
    count, first = 0, None
    ended = [jid for status in TERMINAL for jid, _ in ctx.store.query("jobs", [("status", status), ("bundles_purged", False)])]
    stop = ctx.clock() + PURGE_SECONDS
    for jid in random.sample(ended, len(ended)):  # in any order, or a few that always fail slowly would keep the rest waiting
        if ctx.clock() >= stop:
            log.warning("purge_continues_next_tick purged=%s of=%s", count, len(ended))
            break
        try:
            ctx.bundles.delete_prefix(f"jobs/{jid}/bundles/")
            ctx.store.run(lambda txn, jid=jid: txn.set("jobs", jid, {**txn.get("jobs", jid), "bundles_purged": True}))
            count += 1
        except Exception as exc:
            log.exception("purge_failed job=%s", jid)
            first = first or exc
    if first is not None:
        raise first
    return count


def _workers(ctx: Ctx) -> list[tuple[str, dict[str, Any]]]:
    return [row for state in LIVE for row in ctx.store.query("workers", [("state", state)])]


def _set_state(ctx: Ctx, worker_id: str, expect: tuple[str, ...], **fields: Any) -> bool:
    def body(txn: Any) -> bool:
        w = txn.get("workers", worker_id)
        if w is None or w["state"] not in expect:
            return False
        w.update(fields)
        txn.set("workers", worker_id, w)
        return True
    return ctx.store.run(body)


def _watch_workers(ctx: Ctx) -> int:
    """Stop workers that never registered, outlived their VM, went silent, or run nothing; move failed launches on."""
    s, now, stopped = ctx.settings, ctx.now(), 0
    # A flex-start request may legitimately sit in the queue, with no VM visible, for its whole wait.
    grace = max(CREATE_GRACE_SECONDS, s.flex_start_wait_seconds + 300)
    for wid, w in _workers(ctx):
        if w["state"] == "terminating":
            continue
        if w["state"] == "launching":
            launch = w.get("launch") or {}
            if launch.get("state") == "creating":
                if now - launch.get("at", now) >= CREATE_GRACE_SECONDS:
                    _next_zone(ctx, wid, launch)  # the create keeps failing here; do not hold the fleet for it
                else:
                    _create_vm(ctx, wid)
                continue
            if launch.get("state") == "created":
                error = _create_error(ctx, w, launch)
                if error == "failed":
                    log.error("vm_create_op_failed worker=%s zone=%s", wid, w["zone"])
                if error or ((status := _vm_status(ctx, w)) is None and now - launch.get("at", now) >= grace):
                    # No VM from an accepted insert is a stockout, unless it failed before any flex-start wait ran out.
                    _next_zone(ctx, wid, launch, stockout=error != "failed" or 0 < s.flex_start_wait_seconds <= now - launch.get("at", now))
                    continue
                if status in ("TERMINATED", "STOPPED"):  # it never restarts; STOPPING may be a failed insert being undone
                    log.error("vm_stopped_before_registering worker=%s zone=%s", wid, w["zone"])
                    stopped += _set_launch(ctx, wid, launch, state="terminating", drain_reason="worker_vm_lost", stopping_at=now)
            if now - launch.get("at", w["created_at"]) >= s.worker_registration_timeout_seconds + s.flex_start_wait_seconds:
                stopped += _set_state(ctx, wid, ("launching",), state="terminating", drain_reason="worker_timeout")
            continue
        silent = now - w.get("last_seen_at", w.get("registered_at", now))
        if now >= w.get("vm_deadline_unix", now + 1):
            stopped += _stop(ctx, wid, "worker_timeout")
        elif silent >= LOST_AFTER_SECONDS or (
                silent >= s.worker_heartbeat_timeout_seconds and _vm_status(ctx, w) in (None, "TERMINATED")):
            stopped += _stop(ctx, wid, "worker_vm_lost")
        else:
            stopped += drain_unserved(ctx, wid) is not None
    return stopped


def drain_unserved(ctx: Ctx, worker_id: str) -> str | None:
    """Drain a ready worker that has had no job to run for the idle timeout, and return the reason. It never asks the
    broker: claims stop deciding this exactly when the broker cannot serve. The time counts from when nothing else was left
    to run, not from the claim: a worker about to restart its model does not claim, so a claim can be old on a good broker."""
    limit, now = ctx.settings.worker_idle_timeout_seconds, ctx.now()

    def body(txn: Any) -> str | None:
        w = txn.get("workers", worker_id)
        if w is None or w["state"] != "ready":
            return None
        pending = w.get("pending") or {}
        batch = (txn.get("batches", pending["batch_id"]) if pending else None) or {}
        # A slot whose job has ended is free: its slot-done was lost, and only a served claim would clear it.
        held = {j for j in w.get("slots") or {} if (txn.get("jobs", j) or {}).get("status") not in TERMINAL}
        if not held:
            if w.get("in_run") and not txn.query("jobs", [("status", "parked")]):
                w.update(state="draining", drain_reason="run_finished")  # as a claim would: nobody is expected
                txn.set("workers", worker_id, w)
                return "run_finished"
            timer, key, wait, reason = w, "idle_since", limit + IDLE_MARGIN_SECONDS, "idle_timeout"
        elif batch.get("status") in ("reserving", "reserved") and held <= set(pending["job_ids"]):
            timer, key, wait, reason = pending, "alone_since", limit, "broker_unavailable"
        else:
            return None
        if timer.get(key) is None:  # its other jobs just ended, or its last claim was rolled back
            timer[key] = now
            txn.set("workers", worker_id, w)
            return None
        if w.get("closed") and not pending and txn.query("jobs", [("status", "parked")]):
            wait += MODEL_RESTART_SECONDS  # it is restarting its model for them; the new generation opens it again
        end = timer[key] + wait
        if held and batch["status"] == "reserved":  # until then the worker may still be fetching the job
            end = max(end, lease_end(batch))
        if now < end:
            return None
        w.update(state="draining", drain_reason=reason)
        txn.set("workers", worker_id, w)
        return reason
    reason = ctx.store.run(body)
    if reason:
        log.warning("worker_drained worker=%s reason=%s", worker_id, reason)
    return reason


def _create_error(ctx: Ctx, w: dict[str, Any], launch: dict[str, Any]) -> str | None:
    """"stockout" or "failed" once the insert operation has ended with an error, else None."""
    op = launch.get("op")
    if not op:
        return None
    try:
        return ctx.launcher.create_operation_error(op, w["zone"])
    except Exception:
        log.exception("vm_operation_unknown worker=%s", w.get("worker_id"))
        return None  # the grace period still applies


def _vm_status(ctx: Ctx, w: dict[str, Any]) -> str | None:
    try:
        return ctx.launcher.status(w["instance_name"], w["zone"])
    except Exception:
        log.exception("vm_status_unknown worker=%s", w.get("worker_id"))
        return "UNKNOWN"


def _stop(ctx: Ctx, worker_id: str, code: str) -> int:
    now = ctx.now()

    def body(txn: Any) -> bool:
        w = txn.get("workers", worker_id)
        jobs = {jid: txn.get("jobs", jid) for jid in w.get("slots", {})}
        if w["state"] in ("terminating", "terminated", "failed"):
            return False
        fail_jobs(txn, {j: (d, code) for j, d in jobs.items() if d and d["status"] == "running"}, now)
        w.update(state="terminating", drain_reason=w.get("drain_reason") or code, stopping_at=now)
        txn.set("workers", worker_id, w)
        return True
    return int(ctx.store.run(body))


def _delete_stopping(ctx: Ctx) -> int:
    deleted = 0
    for wid, w in ctx.store.query("workers", [("state", "terminating")]):
        if not ctx.launcher.delete(w["instance_name"], w["zone"]):
            continue
        now = ctx.now()
        claims = [b for _, b in ctx.store.query("batches", [("worker_id", wid)]) if b.get("reservation") or b.get("released_at")]
        released = any(b.get("released_at") for b in claims)  # also by an older scheduler
        no_chance = bool(claims) and all(b.get("bad_input") for b in claims)  # as if it had no reservation: see the bundle route

        def body(txn: Any, wid: str = wid, now: int = now, released: bool = released, no_chance: bool = no_chance) -> int | None:
            cur = txn.get("workers", wid)
            if cur is None or cur["state"] != "terminating":
                return None  # another pass got here first, and counted it
            fleet = txn.get("fleet", "pool") or {"workers": []}
            was_paused = bool(fleet.get("launches_paused"))
            jobs = {jid: txn.get("jobs", jid) for jid in cur.get("slots", {})}
            fail_jobs(txn, {j: (d, "worker_vm_lost") for j, d in jobs.items() if d and d["status"] == "running"}, now)
            cur.update(state="terminated", terminated_at=now)
            txn.set("workers", wid, cur)
            fleet["workers"] = [x for x in fleet["workers"] if x != wid]
            proven = released or cur.get("first_released_at") or cur.get("grant_refused_at") or (
                "first_released_at" not in cur and cur.get("last_admission_at"))  # registered by an older scheduler, and took work
            excused = NOT_ITS_FAULT if cur.get("first_reserved_at") and not no_chance else NOT_BROKEN
            if not proven and cur.get("drain_reason") not in excused:
                fleet["failed_launches"] = fleet.get("failed_launches", 0) + 1
                if fleet["failed_launches"] >= MAX_FAILED_LAUNCHES:
                    fleet["launches_paused"] = True
            txn.set("fleet", "pool", fleet)
            return fleet["failed_launches"] if fleet.get("launches_paused") and not was_paused else 0
        failures = ctx.store.run(body)
        if failures:
            log.error("launches_paused_after_failures count=%s worker=%s", failures, wid)
        deleted += failures is not None
    return deleted


def _cancel_orphans(ctx: Ctx) -> int:
    """Unreleased reservations whose worker is gone go back to the queue once the broker confirms the cancel."""
    from .worker_api import _cancel_and_repark

    count = 0
    for status in ("reserving", "reserved"):
        for _, b in ctx.store.query("batches", [("status", status)]):
            w = ctx.store.get("workers", b["worker_id"]) or {}
            pending = w.get("pending") or {}
            # A drained worker may never ask again. After the lease it cannot get the keys either, so its claim is over.
            asks = w.get("state") in ("ready", "draining") and ctx.now() < lease_end(b) + RELEASE_MARGIN_SECONDS
            holds = pending.get("batch_id") == b["batch_id"] or any(
                (slot or {}).get("batch_id") == b["batch_id"] for slot in (w.get("slots") or {}).values())
            if asks and holds:
                continue
            # The list is old by now: a batch released since then runs, and must not be touched.
            count += int(_cancel_and_repark(ctx, b, only_from=("reserving", "reserved")))
    return count


def _fail_stranded(ctx: Ctx) -> int:
    """Fail claimed jobs that no live worker holds. ``_cancel_orphans`` settles unreleased reservations first."""
    now, count = ctx.now(), 0

    def body(txn: Any, jid: str) -> int:
        job = txn.get("jobs", jid)
        if job is None or job["status"] not in ("batched", "running"):
            return 0
        b = txn.get("batches", job["batch_id"]) or {}
        w = txn.get("workers", b.get("worker_id") or job["worker_id"]) or {}
        held = w.get("state") in ("ready", "draining", "terminating") and jid in w.get("slots", {})
        if held or b.get("status") in ("reserving", "reserved"):
            return 0
        return len(fail_jobs(txn, {jid: (job, "worker_vm_lost")}, now))

    for status in ("batched", "running"):
        for jid, _ in ctx.store.query("jobs", [("status", status)]):
            count += ctx.store.run(lambda txn, jid=jid: body(txn, jid))
    return count


def _cancel_ended_grants(ctx: Ctx) -> int:
    """Wipe keys the broker still holds for a job that is over, for example after a lost park reply. A job this store does
    not know may belong to another deployment, and a live one may have a park in flight: both are left alone."""
    count = 0
    try:
        parked = ctx.broker.parked()
        live = {jid for status in ACTIVE for jid, _ in ctx.store.query("jobs", [("status", status)])} if parked else set()
        for p in parked:
            job = None if p["job_id"] in live else ctx.store.get("jobs", p["job_id"])
            if job is not None and job["status"] in TERMINAL:
                ctx.broker.cancel_grant(p["grant_id"], p["job_id"])
                count += 1
    except BrokerError as exc:
        log.warning("ended_grants_not_cancelled detail=%s", exc.detail)  # the next tick tries again
    return count


def _drop_dead_grants(ctx: Ctx, waiting: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Fail queued jobs the broker no longer holds, so a dead grant never boots a GPU; return those it can release."""
    live = ctx.broker.identity()
    listed = {p["job_id"] for p in ctx.broker.parked()}
    now = ctx.now()
    dead = dead_grants(waiting, live.get("broker_boot_id"), listed, now)
    for jid in dead:
        def body(txn: Any, jid: str = jid) -> None:
            job = txn.get("jobs", jid)
            if job and job["status"] == "parked":
                fail_jobs(txn, dead_grants([job], live.get("broker_boot_id"), listed, now), now)
        ctx.store.run(body)
    if live.get("policy_loaded") is False:
        return []  # the broker releases nothing without a policy
    return [j for j in waiting if j["job_id"] not in dead]


def launches_paused(ctx: Ctx) -> bool:
    return bool((ctx.store.get("fleet", "pool") or {}).get("launches_paused"))


def pause_launches(ctx: Ctx, paused: bool) -> None:
    """While paused no VM is created. Running workers keep taking jobs, and VMs are still deleted. Resuming also
    clears the count of failed launches."""
    def body(txn: Any) -> None:
        fleet = txn.get("fleet", "pool") or {"workers": []}
        fleet["launches_paused"] = paused
        if not paused:
            fleet["failed_launches"] = 0
        txn.set("fleet", "pool", fleet)
    ctx.store.run(body)
    log.warning("launches_paused=%s", paused)


def drain_worker(ctx: Ctx, worker_id: str) -> str | None:
    """Let a ready worker finish its jobs and shut down; stop one that has not registered yet. Returns its state."""
    now = ctx.now()

    def body(txn: Any) -> str | None:
        w = txn.get("workers", worker_id)
        if w is None or w["state"] not in ("ready", "launching"):
            return w and w["state"]
        if w["state"] == "ready":
            w.update(state="draining", drain_reason="operator_drain")
        else:
            w.update(state="terminating", drain_reason="operator_drain", stopping_at=now)
            _abandon(w, w["zone"], now)  # a queued flex-start VM may still appear
        txn.set("workers", worker_id, w)
        return w["state"]
    state = ctx.store.run(body)
    log.warning("operator_drain worker=%s state=%s", worker_id, state)
    return state


def fleet_state(ctx: Ctx) -> dict[str, Any]:
    keys = ("worker_id", "state", "instance_name", "zone", "drain_reason", "generation", "created_at", "last_seen_at",
            "vm_deadline_unix")
    fleet = ctx.store.get("fleet", "pool") or {}
    return {"launches_paused": bool(fleet.get("launches_paused")), "failed_launches": fleet.get("failed_launches", 0),
            "workers": [{**{k: w.get(k) for k in keys}, "jobs": sorted(w.get("slots") or {})} for _, w in _workers(ctx)],
            "jobs": {status: len(ctx.store.query("jobs", [("status", status)]))
                     for status in ACTIVE}}


def _launch(ctx: Ctx) -> int:
    """Start a pool worker when eligible work has nowhere to go. At most ``max_workers`` VMs exist."""
    s, now = ctx.settings, ctx.now()
    waiting = [j for _, j in ctx.store.query("jobs", [("status", "parked")])]
    if not waiting:
        return 0
    try:
        waiting = _drop_dead_grants(ctx, waiting)  # also when no VM may start: the owner of a dead one can then build again
    except BrokerError:
        return 0  # a worker could not register without the broker either; the next tick tries again
    waiting = [j for j in waiting if consent_cap(j, s) is not None and grant_deadline(j) - now >= s.min_grant_remaining_seconds]
    if not waiting or not s.gpu_zones or launches_paused(ctx) or len(_workers(ctx)) >= s.max_workers:
        return 0
    allowed = {j["job_id"] for j in waiting}  # what passed the checks above; a job parked since then waits for a tick
    worker_id = new_id("w")[:18]
    name = f"{s.vm_name_prefix}{worker_id}"

    def decide(txn: Any) -> bool:
        fleet = txn.get("fleet", "pool") or {"workers": []}
        live = [txn.get("workers", wid) for wid in fleet["workers"]]
        live = [w for w in live if w and w["state"] in LIVE]
        if fleet.get("launches_paused") or len(live) >= s.max_workers:
            return False
        free = sum(w.get("capacity_slots", s.slots_per_worker) - len(w.get("slots") or {})
                   for w in live if w["state"] in ("launching", "ready") and not w.get("closed") and not w.get("leaving"))
        fresh_now = ctx.now()  # the broker calls above take time, and a waiting job may have been claimed meanwhile
        fresh = [j for _, j in txn.query("jobs", [("status", "parked")]) if j["job_id"] in allowed
                 and consent_cap(j, s) is not None and grant_deadline(j) - fresh_now >= s.min_grant_remaining_seconds]
        if len(fresh) <= free:
            return False
        first = sorted(fresh, key=queue_order)[free]  # the first without a place
        txn.create("workers", worker_id, {
            "launched_for": [first["account_id"], first["job_id"]],
            "worker_id": worker_id, "state": "launching", "instance_name": name, "zone": s.gpu_zones[0],
            "project_id": s.gcp_project, "instance_id": "", "created_at": fresh_now,
            "vm_deadline_unix": fresh_now + s.worker_max_run_seconds, "capacity_slots": s.slots_per_worker,
            "slots": {}, "launch": {"state": "creating", "zone_index": 0, "at": fresh_now}})
        fleet["workers"] = [w["worker_id"] for w in live] + [worker_id]
        txn.set("fleet", "pool", fleet)
        return True

    if not ctx.store.run(decide):
        return 0
    _create_vm(ctx, worker_id)
    return 1


def _create_vm(ctx: Ctx, worker_id: str) -> None:
    s = ctx.settings
    w = ctx.store.get("workers", worker_id)
    if w is None or w["state"] != "launching" or launches_paused(ctx):
        return
    metadata = {"tl-worker-id": worker_id, "tl-worker-mode": "shared_pool", "tl-scheduler-url": s.base_url,
                "tl-max-run-seconds": str(s.worker_max_run_seconds)}
    labels = {"tl-role": "tee-gen-pool", "tl-disposable": "false"}
    launch, zone = w["launch"], w["zone"]
    try:
        op = ctx.launcher.create(w["instance_name"], zone, metadata, labels)
    except CapacityError:
        _next_zone(ctx, worker_id, launch, stockout=True)
        return
    except Exception:
        log.exception("vm_create_unknown worker=%s", worker_id)  # the next pass checks the name and retries
        return
    created = {**launch, "state": "created", "at": ctx.now(), "op": op}
    if _set_launch(ctx, worker_id, launch, expect_state="creating", launch=created):
        return
    cur = ctx.store.get("workers", worker_id) or {}
    if cur.get("zone") != zone or cur.get("state") in ("terminating", "terminated", "failed"):
        # Another pass moved on while this insert was in flight. The VM may appear later, so the zone is also noted.
        _record_cleanup_zone(ctx, worker_id, zone, ctx.now())
        try:
            ctx.launcher.delete(w["instance_name"], zone)
        except Exception:
            log.warning("vm_delete_failed worker=%s zone=%s", worker_id, zone, exc_info=True)


def _set_launch(ctx: Ctx, worker_id: str, attempt: dict[str, Any], *, expect_state: str | None = None,
                abandon: str | None = None, **fields: Any) -> bool:
    """Update a launching worker only if it is still on this launch attempt. A worker tries each zone once, so the
    zone index names the attempt even when several scheduler instances reconcile at the same time. ``abandon``: a zone
    this update leaves, to be checked again later."""
    def body(txn: Any) -> bool:
        w = txn.get("workers", worker_id)
        if w is None or w["state"] != "launching" or w["launch"].get("zone_index", 0) != attempt.get("zone_index", 0):
            return False
        if expect_state == "creating" and w["launch"].get("state") != "creating":
            # An overlapping create got here first. If it found the VM already there it has no operation: add ours.
            op = (fields.get("launch") or {}).get("op")
            if w["launch"].get("state") != "created" or w["launch"].get("op") or not op:
                return False
            w["launch"]["op"] = op
        else:
            w.update(fields)
        if abandon:
            _abandon(w, abandon, ctx.now())
        txn.set("workers", worker_id, w)
        return True
    return ctx.store.run(body)


def _abandon(w: dict[str, Any], zone: str, now: int) -> None:
    zones = w.setdefault("cleanup_zones", {})
    zones[zone] = max(now, zones.get(zone, 0))  # a later accepted insert restarts the grace clock
    w["cleanup_pending"] = True


def _record_cleanup_zone(ctx: Ctx, worker_id: str, zone: str, now: int) -> None:
    def body(txn: Any) -> None:
        w = txn.get("workers", worker_id)
        if w is not None:
            _abandon(w, zone, now)
            txn.set("workers", worker_id, w)
    ctx.store.run(body)


def _cleanup_abandoned_zones(ctx: Ctx) -> int:
    """Delete in zones a launch left behind, until the VM is confirmed gone after it can no longer appear."""
    count, grace = 0, max(CREATE_GRACE_SECONDS, ctx.settings.flex_start_wait_seconds + 300)  # as in _watch_workers
    for wid, w in ctx.store.query("workers", [("cleanup_pending", True)]):
        gone: dict[str, int] = {}
        for zone, since in list((w.get("cleanup_zones") or {}).items()):
            if zone == w.get("zone") and w["state"] in ("launching", "ready", "draining"):
                continue  # never the VM in use, even if the zone list repeats or changes
            try:
                absent = bool(ctx.launcher.delete(w["instance_name"], zone))
            except Exception:
                log.exception("vm_cleanup_failed worker=%s zone=%s", wid, zone)
                absent = False
            if absent and ctx.now() >= since + grace:
                gone[zone] = since
        if not gone:
            continue

        def body(txn: Any, wid: str = wid, gone: dict[str, int] = gone) -> None:
            cur = txn.get("workers", wid)
            if cur is None:
                return
            left = {z: at for z, at in (cur.get("cleanup_zones") or {}).items() if z not in gone or at > gone[z]}
            cur.update(cleanup_zones=left, cleanup_pending=bool(left))
            txn.set("workers", wid, cur)
        ctx.store.run(body)
        count += len(gone)
    return count


def _next_zone(ctx: Ctx, worker_id: str, launch: dict[str, Any], *, stockout: bool = False) -> None:
    zones = ctx.settings.gpu_zones
    w = ctx.store.get("workers", worker_id)
    if w is None or w["state"] != "launching" or w["launch"].get("zone_index", 0) != launch.get("zone_index", 0):
        return  # another pass already moved on
    if stockout and not w.get("stockout"):
        _set_launch(ctx, worker_id, launch, stockout=True)  # saved first: a failed delete must not lose it
    try:
        deleted = bool(ctx.launcher.delete(w["instance_name"], w["zone"]))
    except Exception:
        log.warning("vm_delete_failed worker=%s zone=%s", worker_id, w["zone"], exc_info=True)
        deleted = False
    if not deleted:
        return  # never move on while a VM might still appear in the old zone
    now, nxt = ctx.now(), launch.get("zone_index", 0) + 1
    if nxt >= len(zones):  # one stockout in any zone excuses the worker; only errors everywhere count against the fleet
        reason = "zone_stockout" if stockout or w.get("stockout") else "create_failed"
        fields = {"state": "terminating", "drain_reason": reason, "stopping_at": now}
    else:
        fields = {"zone": zones[nxt], "launch": {"state": "creating", "zone_index": nxt, "at": now}}
    _set_launch(ctx, worker_id, launch, abandon=w["zone"], **fields)
