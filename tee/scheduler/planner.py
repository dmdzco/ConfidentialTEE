"""Pure claim planner: which parked jobs a warm worker takes next. No I/O.

A worker serves one model generation at a time with up to ``slots_per_worker`` concurrent jobs. A
generation admits at most ``cap`` distinct people over its lifetime: four with standard sharing, sixteen
with signed rolling opt-in, and never more than any admitted person's signed consent allows. Admission is
in the queue's order (``updates.queue_order``). When the head of the queue cannot join, the generation closes (no further admissions, so the
waiting person is not starved) and the worker rolls its model over once its slots are empty.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .config import Settings


@dataclass(frozen=True)
class Plan:
    action: str  # claim | wait | rollover | drain
    reason: str = ""
    job_ids: tuple[str, ...] = ()
    tenant_ids: tuple[str, ...] = ()
    close: bool = False  # set worker.closed (in addition to any claim)
    cap: int | None = None  # the generation cap after this claim


def consent_cap(job: dict[str, Any], settings: Settings) -> int | None:
    """The membership ceiling this job's signed consent allows, or None if it is not a valid shared grant."""
    cobatch = (job.get("park_ack") or {}).get("ack", {}).get("cobatch") or {}
    mode, cap = cobatch.get("mode"), cobatch.get("max_tenants")
    if type(cap) is not int or cap < (1 if settings.generation_cap == 1 else 2) or mode != settings.grant_mode:
        return None
    return 16 if settings.rolling else min(cap, 4)


def grant_deadline(job: dict[str, Any]) -> int:
    ttl = (job.get("park_ack") or {}).get("ack", {}).get("expires_in_seconds")
    ttl = ttl if type(ttl) is int and 0 < ttl <= 86400 else 86400
    return int(job.get("parked_at") or job.get("created_at") or 0) + ttl


def lease_end(batch: dict[str, Any]) -> int:
    """When the broker drops an unreleased reservation: no release of this batch can succeed after that."""
    return (batch.get("reservation") or {}).get("lease_expires_at") or batch["created_at"] + 1800


def plan_claim(worker: dict[str, Any], queue: list[dict[str, Any]], *, now: int, free_slots: int,
               settings: Settings) -> Plan:
    """``queue`` holds parked, unclaimed jobs the broker still holds, in order."""
    if worker.get("state") != "ready":
        return Plan("drain", worker.get("drain_reason") or worker.get("state") or "not_ready")
    if worker.get("leaving"):  # it is stopping by itself: give it nothing, and leave its own drain reason to it
        return Plan("wait", "worker_leaving")
    if worker.get("vm_deadline_unix", 0) - now <= settings.worker_drain_headroom_seconds:
        return Plan("drain", "vm_deadline_headroom")
    last = worker.get("last_admission_at")
    if last is not None and now >= last + settings.worker_admission_window_seconds:
        return Plan("drain", "admission_window_closed")

    active = len(worker.get("slots") or {})
    eligible = [j for j in queue
                if consent_cap(j, settings) is not None
                and grant_deadline(j) - now >= settings.min_grant_remaining_seconds]
    if not eligible:
        if active == 0 and worker.get("in_run"):
            return Plan("drain", "run_finished")  # it last served background updates: nobody is expected, so it does not stay warm
        idle_since = worker.get("idle_since")
        if active == 0 and idle_since is not None and now - idle_since >= settings.worker_idle_timeout_seconds:
            return Plan("drain", "idle_timeout")
        return Plan("wait", "empty_queue")
    # The broker refuses a claim as a whole, so a job from a failed claim is retried alone and cannot fail the others.
    eligible = eligible[:1] if eligible[0].get("claim_failures") else [j for j in eligible if not j.get("claim_failures")]
    if worker.get("closed"):
        return Plan("rollover", "generation_closed") if active == 0 else Plan("wait", "generation_closed")

    room = min(free_slots, worker.get("capacity_slots", settings.slots_per_worker) - active)
    if room <= 0:
        return Plan("wait", "no_free_slots")
    members = set(worker.get("members") or [])
    cap = min(settings.generation_cap, worker.get("cap") or settings.generation_cap)
    picked: list[dict[str, Any]] = []
    blocked = False
    for job in eligible:
        tenant, job_cap = job["tenant_id"], consent_cap(job, settings) or 0
        joined = members | {tenant}
        if len(joined) > min(cap, job_cap):
            blocked = True
            break
        picked.append(job)
        members = joined
        cap = min(cap, job_cap)
        if len(picked) >= room:
            break
    if not picked:  # the head cannot join this generation: close it and roll over once empty
        if active == 0:
            return Plan("rollover", "generation_full", close=True)
        return Plan("wait", "generation_full", close=True)
    return Plan("claim", "claim", tuple(j["job_id"] for j in picked), tuple(j["tenant_id"] for j in picked),
                close=blocked, cap=cap)
