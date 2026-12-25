"""Background updates: jobs that wait for one scheduled run, so a single GPU start serves everyone's.

A waiting update has the status ``held`` and the time of its run in ``held_until``. Nothing that looks for ``parked`` work
sees it, so it never starts a VM. At its time the tick parks it, and from then on it is a build like any other, behind the
builds a person is waiting for (``queue_order``). To the Mac it is ``parked`` all along.

Its keys wait at the broker, which keeps them at most 24 hours. The window therefore opens ``UPDATE_OPEN_HOURS`` before the
run: the oldest keys still have hours left when it starts. With so many updates that those hours are too few, the run
starts earlier (``must_start``), and what arrives while a run is going on joins it.
"""

from __future__ import annotations

import time
from typing import Any

from .broker import BrokerError
from .config import UPDATE_GROUP_SECONDS, UPDATE_OPEN_HOURS, Settings
from .core import Ctx, dead_grants, fail_jobs, finish, http
from .planner import consent_cap, grant_deadline

DAY = 86400
START_MARGIN = 3600  # a GPU may take this long to come up
MIN_UPDATE_TTL_SECONDS = (UPDATE_OPEN_HOURS + 3) * 3600  # a waiting update's keys must last from any send to a late run


def next_run(s: Settings, now: int) -> int | None:
    midnight = now - now % DAY
    for days in range(8):
        at = midnight + days * DAY + s.update_hour_utc * 3600
        if at > now and time.gmtime(at).tm_wday in s.update_weekdays:
            return at
    return None


def window(s: Settings, now: int) -> dict[str, Any]:
    run = next_run(s, now)
    if run is None:
        return {"enabled": False}
    opens = run - UPDATE_OPEN_HOURS * 3600
    return {"enabled": True, "accepting": now >= opens, "opens_at": opens, "runs_at": run, "closes_at": run}


def must_start(s: Settings, held: list[dict[str, Any]], now: int) -> bool:
    """Whether the run must begin now for every waiting update to be taken while its keys are still held."""
    left = min(grant_deadline(j) for j in held) - now - s.min_grant_remaining_seconds - START_MARGIN
    groups = -(-len(held) // (s.slots_per_worker * s.max_workers))
    return groups * UPDATE_GROUP_SECONDS >= left


def queue_order(job: dict[str, Any]) -> tuple[bool, int, str]:
    """Builds a person waits for go first, then the updates; each oldest first."""
    return bool(job.get("in_run")), job.get("parked_at", 0), job["job_id"]


def shown(job: dict[str, Any]) -> dict[str, Any]:
    """The status fields a client sees."""
    return {"status": "parked", "held_until": job["held_until"]} if job["status"] == "held" else {"status": job["status"]}


def start(ctx: Ctx, job_id: str) -> dict[str, Any]:
    """Run a waiting update now: its owner is waiting for it."""
    def body(txn: Any) -> None:
        job = txn.get("jobs", job_id)
        if job is None:
            raise http(404, "job_not_found")
        if job["status"] == "held":
            job.update(status="parked", in_run=False)
        elif job["status"] == "parked" and job.get("in_run"):
            job["in_run"] = False  # the run has released it, but its owner waits now: it goes with the builds
        else:
            raise http(409, "not_waiting")
        txn.set("jobs", job_id, job)
    ctx.store.run(body)
    return {"job_id": job_id, "status": "parked"}


def cancel(ctx: Ctx, job_id: str) -> dict[str, Any]:
    """Drop an update no worker has taken. The next tick deletes its messages, and wipes its key if the broker is away now."""
    def body(txn: Any) -> tuple[dict[str, Any], bool]:
        job = txn.get("jobs", job_id)
        if job is None:
            raise http(404, "job_not_found")
        if job.get("kind") != "update":
            raise http(409, "not_an_update")
        if job["status"] in ("batched", "running", "completed"):
            raise http(409, "already_started")
        acct = txn.get("accounts", job["account_id"])
        if ended_now := finish(job, "cancelled", ctx.now()):
            txn.set("jobs", job_id, job)
            if acct and job_id in acct.get("active", []):
                acct["active"] = [x for x in acct["active"] if x != job_id]
                txn.set("accounts", job["account_id"], acct)
        return job, ended_now
    job, ended_now = ctx.store.run(body)
    if ended_now and job.get("grant_id"):  # never again: the broker goes by this id alone, and a newer build may use it by then
        try:
            ctx.broker.cancel_grant(job["grant_id"], job_id)
        except BrokerError:
            pass
    return {"job_id": job_id, "status": job["status"]}


def release_due(ctx: Ctx) -> int:
    """The tick: fail waiting updates whose keys are gone, so the Mac can send them again, and park those whose run has come."""
    held = [j for _, j in ctx.store.query("jobs", [("status", "held")])]
    if not held:
        return 0
    now, count = ctx.now(), 0  # read before the broker calls: a job queued during them is not taken for a dead one
    try:
        live = ctx.broker.identity()
        dead = dead_grants(held, live.get("broker_boot_id"), {p["job_id"] for p in ctx.broker.parked()}, now)
        policy_missing = live.get("policy_loaded") is False  # the broker releases nothing without a policy
    except BrokerError:
        dead, policy_missing = {}, False  # unknown for now; a job parked without its key is dropped before a VM starts
    # Only an update a worker could still take may start the run: a dead or ending grant must not start it for everyone.
    takeable = [] if policy_missing else [
        j for j in held if j["job_id"] not in dead and consent_cap(j, ctx.settings) is not None
        and grant_deadline(j) - now >= ctx.settings.min_grant_remaining_seconds]
    early = bool(takeable) and (
        any(j.get("in_run") for status in ("parked", "batched", "running") for _, j in ctx.store.query("jobs", [("status", status)]))
        or must_start(ctx.settings, takeable, now))
    due = [j["job_id"] for j in takeable if early or now >= j["held_until"]]  # so a tick with nothing due writes nothing

    for jid in [*dead, *due]:
        def body(txn: Any, jid: str = jid) -> int:
            job = txn.get("jobs", jid)
            if job is None or job["status"] != "held":
                return 0
            if jid in dead:
                return len(fail_jobs(txn, {jid: (job, dead[jid][1])}, now))
            if now < job["held_until"] and not early:
                return 0
            job["status"] = "parked"
            txn.set("jobs", jid, job)
            return 1
        count += ctx.store.run(body)
    return count
