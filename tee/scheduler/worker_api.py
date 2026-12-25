"""Routes the pool workers call."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import math
import time
from typing import Any, Literal

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import APIRouter, Depends, Header, Query
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field

from .auth import WorkerIdentity, unverified_iat, verify_slot_done
from .blobs import BlobExists, put_once
from .broker import SHORT_TIMEOUT, BrokerError
from .config import FAILURE_CODES, OPTIONAL_MEMBERS, REQUIRED_MEMBERS, RESULT_TTL_SECONDS
from .core import HEX64, TERMINAL, Ctx, body_reader, bundle_name, check_id, count_gpu_use, day, dead_grants, fail_jobs, finish, http, new_id, \
    part_name, result_name
from .planner import consent_cap, grant_deadline, lease_end, plan_claim
from .updates import queue_order

log = logging.getLogger("scheduler")

MAX_CLAIM_FAILURES = 3
MAX_JSON_BYTES = 1024 * 1024
ACKS_KEPT = 16  # claims a worker has finished with, newest last; a request that names an older one was sent long ago
GRANT_REFUSED = "rejected by Mac grant policy"  # how the broker ends a 403 for a worker that one person's grant does not allow
ATTESTATION_RETRY_SECONDS = 30  # the last try starts by then and takes 20 at most; the worker waits 60 in all
CLAIM_CLOCK_SKEW_SECONDS = 2.0  # start times come from whichever scheduler instance took the call


class _M(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Register(_M):
    worker_boot_pub_b64: str = Field(min_length=1, max_length=256)
    boot_nonce: str = Field(min_length=16, max_length=256)
    capacity_slots: int = Field(ge=1, le=32)


class Claim(_M):
    active_job_ids: list[str] = Field(default_factory=list, max_length=64)
    free_slots: int = Field(ge=0, le=64)
    generation: int = Field(ge=0)
    gen_tenant_ids: list[str] = Field(default_factory=list, max_length=64)
    vllm_healthy: bool = True
    want_rollover: bool = False
    ack_claim_id: str | None = Field(default=None, min_length=1, max_length=128)


class SlotDone(_M):
    job_id: str = Field(min_length=1, max_length=128)
    batch_id: str = Field(min_length=1, max_length=128)
    attempt_id: str = Field(min_length=1, max_length=128)
    outcome: Literal["completed", "failed", "unreleased"]
    sig_b64: str = Field(min_length=1, max_length=256)


class Heartbeat(_M):
    active_job_ids: list[str] = Field(default_factory=list, max_length=64)
    generation: int = Field(ge=0)
    vllm_healthy: bool
    phase: str = Field(min_length=1, max_length=64)


class Shutdown(_M):
    reason: str = Field(min_length=1, max_length=128)
    active_job_ids: list[str] = Field(default_factory=list, max_length=64)


class Release(_M):
    attempt_id: str = Field(min_length=1, max_length=128)
    oidc_jwt: str = Field(min_length=1, max_length=65536)
    worker_x25519_pub_b64: str = Field(min_length=1, max_length=256)
    worker_ed25519_pub_b64: str = Field(min_length=1, max_length=256)
    runtime_manifest_hash_hex: str = Field(min_length=64, max_length=64)
    image_digest: str = Field(min_length=1, max_length=256)
    weights_hash: str = Field(min_length=64, max_length=256)
    worker_pool_state: dict[str, Any] | None = None
    worker_pool_state_sig_b64: str | None = Field(default=None, min_length=1, max_length=256)


class Fail(_M):
    attempt_id: str | None = None
    batch_id: str | None = None
    failure_code: str = Field(default="internal_error", min_length=1, max_length=64)


class Complete(_M):
    attempt_id: str | None = None
    release_state: Literal["unreleased", "released", "unknown"] = "unknown"
    grants_released: bool | None = None
    job_failures: dict[str, str] = Field(default_factory=dict)


class Part(_M):
    part_count: int = Field(ge=1, le=10000)
    bytes: int = Field(ge=0)
    sha256: str = Field(min_length=64, max_length=64)


class Commit(_M):
    attempt_id: str = Field(min_length=1, max_length=128)
    seq: int = Field(ge=1)
    prev_manifest_hash: str | None = None
    wrapped_artifact_keys_b64: str = Field(min_length=1, max_length=65536)
    manifest_json_b64: str = Field(min_length=1, max_length=1024 * 1024)
    manifest_signature_b64: str = Field(min_length=1, max_length=4096)
    sealed_members: dict[str, str] = Field(default_factory=dict)
    result_parts: dict[str, Part] = Field(default_factory=dict)


def _code(code: str | None) -> str:
    return code if code in FAILURE_CODES else "internal_error"


def _derive_cap(w: dict[str, Any]) -> int | None:
    """The member cap from what still binds this generation: released jobs (``pinned_cap``) and jobs in slots."""
    vals = [w["pinned_cap"]] if w.get("pinned_cap") is not None else []
    if "pinned_cap" not in w and w.get("cap") is not None:  # registered by an older scheduler: what it holds still binds
        vals.append(w["cap"])
    for slot in (w.get("slots") or {}).values():
        c = slot.get("cap") if slot.get("cap") is not None else w.get("cap")
        if c is not None:
            vals.append(c)
    return min(vals) if vals else None


def _superseded(w: dict[str, Any], started: float, ack_claim_id: str | None) -> bool:
    """The worker gave up on this call and asked again, so its job list is old. The start time misses a call that was held
    up before its handler; the claim it names as its last does not."""
    acks = w.get("acks") or [None]
    return started < w.get("last_claim_at", 0) - CLAIM_CLOCK_SKEW_SECONDS or ack_claim_id in acks[:-1]


def router(ctx: Ctx, worker: Any) -> APIRouter:
    r = APIRouter()
    s = ctx.settings
    max_parts = max(256, math.ceil(s.max_result_bytes / max(1, s.max_result_part_bytes)) * 4)

    def pinned(worker_id: str, ident: WorkerIdentity) -> dict[str, Any]:
        check_id(worker_id, "worker_id")
        w = ctx.store.get("workers", worker_id)
        if w is None:
            raise http(404, "worker_not_found")
        for field, detail in (("instance_name", "worker_instance_name_mismatch"), ("zone", "worker_zone_mismatch"),
                              ("project_id", "worker_project_mismatch")):
            if w.get(field) and getattr(ident, field) != w[field]:
                raise http(403, detail)
        if not ident.instance_id:
            raise http(403, "worker_instance_id_missing")
        if w.get("instance_id") and ident.instance_id != w["instance_id"]:
            raise http(403, "worker_instance_id_mismatch")
        return w

    def owned_batch(batch_id: str, ident: WorkerIdentity) -> tuple[dict[str, Any], dict[str, Any]]:
        check_id(batch_id, "batch_id")
        b = ctx.store.get("batches", batch_id)
        if b is None:
            raise http(404, "batch_not_found")
        return b, pinned(b["worker_id"], ident)

    def owned_job(job_id: str, ident: WorkerIdentity) -> tuple[dict[str, Any], dict[str, Any]]:
        check_id(job_id, "job_id")
        job = ctx.store.get("jobs", job_id)
        if job is None:
            raise http(404, "job_not_found")
        if not job.get("batch_id"):
            raise http(409, "job_not_claimed")
        b, _ = owned_batch(job["batch_id"], ident)
        return job, b

    def signals(w: dict[str, Any], now: int) -> dict[str, Any]:
        drain = w.get("state") != "ready" and (w.get("drain_reason") or w.get("state"))
        if not drain and w.get("vm_deadline_unix", 0) - now <= s.worker_drain_headroom_seconds:
            drain = "vm_deadline_headroom"
        waiting = bool(ctx.store.query("jobs", [("status", "parked")]))
        return {"should_drain": bool(drain), "drain_reason": drain or None,
                # not while a claim is pending: a worker asked to roll over stops claiming, and the claim is never retried
                "rollover_requested": bool(not drain and w.get("closed") and not w.get("pending") and waiting),
                "jobs_waiting": waiting}

    @r.post("/workers/{worker_id}/register")
    def register(worker_id: str, req: Register, ident: WorkerIdentity = Depends(worker)) -> dict[str, Any]:
        w = pinned(worker_id, ident)
        try:
            pub = base64.b64decode(req.worker_boot_pub_b64, validate=True)
            Ed25519PublicKey.from_public_bytes(pub)
        except Exception:
            raise http(400, "invalid worker_boot_pub_b64") from None
        if w["state"] in ("terminating", "terminated", "failed"):
            raise http(409, "worker_terminated")
        try:
            epoch = ctx.broker.identity().get("broker_epoch")
        except BrokerError:
            epoch = None
        if not epoch:
            raise http(503, "broker_unavailable")
        now = ctx.now()

        def body(txn: Any) -> dict[str, Any]:
            cur = txn.get("workers", worker_id)
            if cur["state"] in ("terminating", "terminated", "failed"):  # the tick gave up on it during the call above
                raise http(409, "worker_terminated")
            if cur.get("boot_nonce"):
                if (cur["boot_nonce"], cur["boot_pub_b64"]) != (req.boot_nonce, req.worker_boot_pub_b64):
                    raise http(409, "worker_boot_nonce_mismatch")
                return cur
            account, jid = cur.get("launched_for") or (None, None)
            acct = txn.get("accounts", account) if account else None
            job = txn.get("jobs", jid) if jid else None
            # A cancelled or expired build still booted this GPU; only a broker restart is not its owner's doing.
            if acct is not None and job is not None and job.get("failure_code") != "broker_rebooted":
                count_gpu_use(acct, jid, now)
                txn.set("accounts", account, acct)
            cur.update(state="ready", registered_at=now, last_seen_at=now, idle_since=now, instance_id=ident.instance_id,
                       boot_nonce=req.boot_nonce, boot_pub_b64=req.worker_boot_pub_b64, broker_epoch=epoch,
                       capacity_slots=min(req.capacity_slots, s.slots_per_worker), generation=0, members=[],
                       closed=False, cap=None, pinned_cap=None, slots={}, pending=None, last_admission_at=None,
                       first_released_at=None)
            txn.set("workers", worker_id, cur)
            return cur

        cur = ctx.store.run(body)
        return {"worker_id": worker_id, "instance_id": cur["instance_id"], "vm_deadline_unix": cur["vm_deadline_unix"],
                "broker_epoch": cur["broker_epoch"], "capacity_slots": cur["capacity_slots"],
                "drain_headroom_seconds": s.worker_drain_headroom_seconds,
                "idle_timeout_seconds": s.worker_idle_timeout_seconds, "generation_max_tenants": s.generation_cap}

    @r.post("/workers/{worker_id}/claim")
    def claim(worker_id: str, req: Claim, ident: WorkerIdentity = Depends(worker)) -> dict[str, Any]:
        started = ctx.clock()
        w = pinned(worker_id, ident)
        if w["state"] == "launching":
            raise http(409, "worker_not_registered")
        deadline = w.get("vm_deadline_unix", 0)

        def reply(action: str, **kw: Any) -> dict[str, Any]:
            if action == "wait":
                kw.setdefault("poll_after_seconds", 5)
            return {"action": action, **kw, "vm_deadline_unix": deadline}

        if w["state"] != "ready":
            return reply("drain", drain_reason=w.get("drain_reason") or "worker_terminating")
        try:
            live = ctx.broker.identity()
            parked = ({p["job_id"]: p for p in ctx.broker.parked()}
                      if ctx.store.query("jobs", [("status", "parked")]) else None)
        except BrokerError:
            return reply("wait")
        read_at = ctx.now()
        if live.get("broker_epoch") != w.get("broker_epoch") or not req.vllm_healthy:
            reason = "vllm_unhealthy" if not req.vllm_healthy else "stale_epoch"
            drained = _drain(ctx, worker_id, reason, started, req.ack_claim_id)
            return reply("drain", drain_reason=reason) if drained else reply("wait")

        def body(txn: Any) -> tuple[str, str, dict[str, Any] | None]:
            now = ctx.now()
            cur = txn.get("workers", worker_id)
            if cur["state"] != "ready":  # it stopped during this call; nothing may bring it back
                return "drain", cur.get("drain_reason") or "worker_terminating", None
            if _superseded(cur, started, req.ack_claim_id):
                return "wait", "superseded", None
            acks = cur.get("acks") or [None]
            if req.ack_claim_id != acks[-1]:
                cur["acks"] = [*acks, req.ack_claim_id][-ACKS_KEPT:]
            cur["last_claim_at"] = max(cur.get("last_claim_at", 0), started)
            waiting = sorted((d for _, d in txn.query("jobs", [("status", "parked")])), key=queue_order)
            held = {jid: txn.get("jobs", jid) for jid in cur.get("slots", {})}
            pending = cur.get("pending")
            pbatch = txn.get("batches", pending["batch_id"]) if pending else None
            # Sync with what the worker reports.
            if pending and (pbatch is None or pbatch["status"] in ("failed", "completed")
                            or req.ack_claim_id == pending["claim_id"] or set(pending["job_ids"]) & set(req.active_job_ids)
                            or all((held.get(j) or {}).get("status") in TERMINAL for j in pending["job_ids"])):
                pending = cur["pending"] = None
            fail: dict[str, tuple[dict[str, Any], str]] = {}
            for jid, job in held.items():
                if jid in req.active_job_ids or (pending and jid in pending["job_ids"]):
                    continue
                slot = cur["slots"].pop(jid, None) or {}  # the worker no longer has it; a lost slot-done must not strand it
                if job is not None and job.get("batch_id") == slot.get("batch_id") and job["status"] not in TERMINAL:
                    fail[jid] = (job, "worker_extract_failed")
            lost = bool(fail)
            if req.generation > cur.get("generation", 0):  # after the sync: only what is still held keeps a cap
                cur.update(generation=req.generation, closed=False, pinned_cap=None, idle_since=now)
                cur["cap"] = _derive_cap(cur)
            if req.generation >= cur.get("generation", 0):
                cur["members"] = sorted(set(req.gen_tenant_ids) | {v["tenant_id"] for v in cur["slots"].values()})
            cur["last_seen_at"] = now
            cur["idle_since"] = (cur.get("idle_since") or now) if not cur["slots"] else None
            # Drop queued work the broker no longer holds, so one dead grant cannot block the queue.
            dead = dead_grants(waiting, live.get("broker_boot_id"), parked, read_at)
            fail.update(dead)
            queue = []
            if live.get("policy_loaded") is not False:  # without a policy the broker releases nothing: take no work
                queue = [j for j in waiting if j["job_id"] not in dead and (parked is None or j["job_id"] in parked)]
            fail_jobs(txn, fail, now)  # before any other write: it reads the accounts
            # Decide.
            batch = None
            if lost:
                action, reason = "drain", "slot_state_lost"
            elif pending and pbatch["status"] in ("reserving", "reserved") and now >= lease_end(pbatch):
                action, reason = "wait", "reservation_expired"  # the broker dropped it; reconcile requeues its jobs
            elif pending:
                action, reason, batch = ("reserve" if pending["state"] == "reserving" else "redeliver"), "", pbatch
                if action == "redeliver":
                    pending.pop("alone_since", None)  # the broker is back, and the worker only now gets the job
            else:
                plan = plan_claim(cur, queue, now=now, free_slots=req.free_slots, settings=s)
                action, reason = plan.action, plan.reason
                if plan.close:
                    cur["closed"] = True
                if plan.action == "claim":
                    batch_id, claim_id = new_id("batch"), new_id("claim")
                    # in_run: only updates are on this worker, so it need not stay warm once they are done.
                    running = [held[j] for j in cur["slots"] if held.get(j) and held[j]["status"] not in TERMINAL]
                    batch = {"batch_id": batch_id, "claim_id": claim_id, "worker_id": worker_id,
                             "job_ids": list(plan.job_ids), "status": "reserving", "created_at": now,
                             "generation": cur["generation"], "prev_last_admission_at": cur.get("last_admission_at"),
                             "prev_in_run": bool(cur.get("in_run"))}
                    in_run = all(j.get("in_run") for j in [*running, *(j for j in queue if j["job_id"] in plan.job_ids)])
                    caps = {j["job_id"]: consent_cap(j, s) for j in queue}
                    for jid, tid in zip(plan.job_ids, plan.tenant_ids, strict=True):
                        cur["slots"][jid] = {"tenant_id": tid, "batch_id": batch_id, "claim_id": claim_id, "cap": caps[jid]}
                    cur.update(pending={"claim_id": claim_id, "batch_id": batch_id, "job_ids": list(plan.job_ids),
                                        "state": "reserving"}, last_admission_at=now, idle_since=None, cap=plan.cap,
                               in_run=in_run,
                               members=sorted(set(cur["members"]) | set(plan.tenant_ids)))
                    txn.create("batches", batch_id, batch)
                    for job in queue:
                        if job["job_id"] in plan.job_ids:
                            job.update(status="batched", batch_id=batch_id, worker_id=worker_id)
                            txn.set("jobs", job["job_id"], job)
                    action = "reserve"
            if action == "drain":
                cur.update(state="draining", drain_reason=reason)
            txn.set("workers", worker_id, cur)
            return action, reason, batch

        action, reason, batch = ctx.store.run(body)
        if action == "reserve":
            return _reserve(ctx, worker_id, batch, reply)
        if action == "redeliver":
            return reply("run_claim", claim_id=batch["claim_id"], batch_id=batch["batch_id"],
                         attempt_id=batch["attempt_id"], job_ids=batch["job_ids"], vm_mode="shared_pool")
        if action == "drain":
            return reply("drain", drain_reason=reason)
        if action == "rollover":
            return reply("rollover")
        return reply("wait")

    @r.post("/workers/{worker_id}/slot-done")
    def slot_done(worker_id: str, req: SlotDone, ident: WorkerIdentity = Depends(worker)) -> dict[str, Any]:
        for v, f in ((req.job_id, "job_id"), (req.batch_id, "batch_id"), (req.attempt_id, "attempt_id")):
            check_id(v, f)
        w = pinned(worker_id, ident)
        if not w.get("boot_pub_b64"):
            raise http(409, "worker_not_registered")
        fields = {"worker_id": worker_id, "job_id": req.job_id, "batch_id": req.batch_id,
                  "attempt_id": req.attempt_id, "outcome": req.outcome}
        if not verify_slot_done(w["boot_pub_b64"], req.sig_b64, fields):
            raise http(403, "invalid_slot_done_signature")
        b = ctx.store.get("batches", req.batch_id)
        if b is None:
            raise http(404, "batch_not_found")
        if b["worker_id"] != worker_id:
            raise http(409, "batch_worker_mismatch")
        if b.get("attempt_id") != req.attempt_id:
            raise http(409, "stale_attempt")
        if req.job_id not in b["job_ids"]:
            raise http(409, "job_binding_mismatch")
        # An unreleased grant is still live. If the broker cannot confirm the cancel, the job stays with its
        # batch and reconcile retries; failing it here would throw away a build that can still run.
        retry_later = (req.outcome == "unreleased" and b["status"] in ("reserving", "reserved")
                       and not _cancel_and_repark(ctx, b))
        now = ctx.now()

        def body(txn: Any) -> dict[str, Any]:
            cur = txn.get("workers", worker_id)
            job = txn.get("jobs", req.job_id)
            if req.outcome != "completed" and not retry_later and job and job.get("batch_id") == req.batch_id:
                fail_jobs(txn, {req.job_id: (job, "worker_extract_failed")}, now)
            if (cur["slots"].get(req.job_id) or {}).get("batch_id") == req.batch_id:  # a late call must not free a newer claim's slot
                del cur["slots"][req.job_id]
            pend = cur.get("pending")
            if pend and pend["batch_id"] == req.batch_id and not set(pend["job_ids"]) & set(cur["slots"]):
                cur["pending"] = None
            cur["last_seen_at"] = now
            if not cur["slots"]:
                cur["idle_since"] = now
            txn.set("workers", worker_id, cur)
            return cur

        cur = ctx.store.run(body)
        sig = signals(cur, now)
        return {"ok": True, "rollover_requested": sig["rollover_requested"], "should_drain": sig["should_drain"],
                "drain_reason": sig["drain_reason"]}

    @r.post("/workers/{worker_id}/heartbeat")
    def heartbeat(worker_id: str, req: Heartbeat, ident: WorkerIdentity = Depends(worker)) -> dict[str, Any]:
        pinned(worker_id, ident)
        now = ctx.now()

        def body(txn: Any) -> dict[str, Any]:
            cur = txn.get("workers", worker_id)
            cur["last_seen_at"] = now
            # Only noted: the worker stays ready, so that its next claim still settles the job it may have lost.
            cur["leaving"] = req.phase in ("draining", "shutdown")
            if req.generation > cur.get("generation", 0):
                cur.update(generation=req.generation, closed=False, pinned_cap=None, members=[], idle_since=now)
                cur["cap"] = _derive_cap(cur)
            if not req.vllm_healthy and cur["state"] == "ready":
                cur.update(state="draining", drain_reason="vllm_unhealthy")
            txn.set("workers", worker_id, cur)
            return cur

        cur = ctx.store.run(body)
        return {**signals(cur, now), "vm_deadline_unix": cur.get("vm_deadline_unix", 0)}

    @r.post("/workers/{worker_id}/shutdown")
    def shutdown(worker_id: str, req: Shutdown, ident: WorkerIdentity = Depends(worker)) -> dict[str, Any]:
        state, code = pinned(worker_id, ident).get("state"), req.reason if (req.reason.isascii() and req.reason.isidentifier()) else "unrecognized"  # no free text
        log.warning("worker_shutdown worker=%s state=%s reason=%s", worker_id, state, code)
        _stop_worker(ctx, worker_id, code)
        from .reconcile import reconcile_quietly

        reconcile_quietly(ctx)
        cur = ctx.store.get("workers", worker_id) or {}
        return {"ok": True, "vm_deleted": cur.get("state") == "terminated"}

    @r.get("/batches/{batch_id}/worker/batch")
    def batch(batch_id: str, client_nonce_b64: str = Query(min_length=1, max_length=256),
              ident: WorkerIdentity = Depends(worker)) -> dict[str, Any]:
        b, w = owned_batch(batch_id, ident)
        try:
            ok = len(base64.b64decode(client_nonce_b64, validate=True)) == 32
        except ValueError:
            ok = False
        if not ok:
            raise http(400, "client_nonce_b64 must decode to 32 bytes")
        if not b.get("reservation"):
            raise http(409, "batch_not_reserved")
        # The worker does not trust this service: it checks the broker's own attestation, made for its nonce, against the
        # roots in its image, and refuses a batch that comes without one.
        if not s.broker_release:
            raise http(503, "broker_release_not_configured")
        last_start = ctx.clock() + ATTESTATION_RETRY_SECONDS
        for wait in (1, 2, 4, 8, 12, 0):  # a broker that is busy or away for a moment must not cost a worker its claim
            try:
                att = ctx.broker.attestation(client_nonce_b64, allocate_challenge=False, timeout=SHORT_TIMEOUT)
                break
            except BrokerError as exc:
                if exc.status not in (429, 503, 504) or not wait or ctx.clock() + wait > last_start:
                    raise http(503, exc.detail) from None
                time.sleep(wait)
        proof = {"signed_broker_release": s.broker_release, "rekor_bundle": s.broker_release_rekor,
                 "identity_doc": att.get("identity_doc"), "oidc_jwt": att.get("oidc_jwt"), "client_nonce_b64": client_nonce_b64}
        jobs = [ctx.store.get("jobs", jid) for jid in b["job_ids"]]
        expires = min([lease_end(b)] + [grant_deadline(j) for j in jobs if j])
        return {"batch_id": batch_id, "attempt_id": b["attempt_id"],
                "status": {"reserved": "launching", "released": "running"}.get(b["status"], b["status"]),
                "vm_mode": "shared_pool", "reservation": b["reservation"], "reservation_expires_at": expires,
                "lease_expires_at": expires, "broker_epoch": w.get("broker_epoch"),
                "broker_attestation": proof,
                "jobs": [{"job_id": j["job_id"], "tenant_id": j["tenant_id"], "seq": j["seq"],
                          "prev_manifest_hash": j["prev_manifest_hash"], "input_manifest_sha256": j["input_manifest_sha256"],
                          "bundle_ids": j["bundle_ids"], "uploaded_bundles": j["uploaded"], "grant_id": j["grant_id"]}
                         for j in jobs if j]}

    @r.get("/jobs/{job_id}/worker/bundles/{bundle_id}")
    def bundle(job_id: str, bundle_id: str, ident: WorkerIdentity = Depends(worker)) -> Response:
        check_id(bundle_id, "bundle_id")
        job, b = owned_job(job_id, ident)
        data, kept = ctx.bundles.read(bundle_name(job_id, bundle_id)), job["uploaded"].get(bundle_id)
        if data is None or (kept and hashlib.sha256(data).hexdigest() != kept["sha256"]):
            if kept and job["status"] == "batched":  # no worker could build this, so the claim does not count against this one
                log.warning("stored_bundle_unusable job=%s batch=%s missing=%s", job_id, b["batch_id"], data is None)
                ctx.store.run(lambda t: t.set("batches", b["batch_id"], {**t.get("batches", b["batch_id"]), "bad_input": True}))
            raise http(404, "bundle_not_found")
        return Response(content=data, media_type="application/octet-stream")

    @r.post("/batches/{batch_id}/worker/release")
    def release(batch_id: str, req: Release, ident: WorkerIdentity = Depends(worker)) -> Any:
        b, w = owned_batch(batch_id, ident)
        if b.get("attempt_id") != req.attempt_id:
            raise http(409, "attempt_id_mismatch")
        if b["status"] not in ("reserved", "released") or w.get("state") not in ("ready", "draining"):
            raise http(409, "batch not eligible for release")  # before the broker hands the keys to a worker that has stopped
        try:
            rel = ctx.broker.release(batch_id, req.model_dump(exclude_none=True))
        except BrokerError as exc:
            if exc.status == 403 and exc.detail.endswith(GRANT_REFUSED):  # checked after the worker itself, so the worker is good
                from .reconcile import _set_state

                _set_state(ctx, b["worker_id"], ("ready", "draining"), grant_refused_at=ctx.now())
                log.warning("grant_refuses_worker batch=%s worker=%s detail=%s", batch_id, b["worker_id"], exc.detail)
            return JSONResponse({"detail": exc.detail}, status_code=exc.status)
        verified = dict(rel.get("verified_worker") or {})
        attestation = {**verified, "oidc_jwt": req.oidc_jwt, "worker_x25519_pub_b64": req.worker_x25519_pub_b64,
                       "worker_ed25519_pub_b64": req.worker_ed25519_pub_b64,
                       "runtime_manifest_hash_hex": req.runtime_manifest_hash_hex, "image_digest": req.image_digest,
                       "weights_hash": req.weights_hash}
        receipts = dict(rel.get("release_receipts") or rel.get("receipts") or {})
        addenda = rel.get("pool_addenda") if isinstance(rel.get("pool_addenda"), dict) else {}
        now, iat = ctx.now(), unverified_iat(req.oidc_jwt)

        def body(txn: Any) -> None:
            cur = txn.get("batches", batch_id)
            w = txn.get("workers", cur["worker_id"]) or {}
            if cur["status"] not in ("reserved", "released") or w.get("state") not in ("ready", "draining"):
                raise http(409, "batch not eligible for release")  # it ended during the call; reconcile settles its jobs
            # The worker makes a new token and new keys for every try, so the newest token names the keys it really uses.
            if iat is not None and iat < cur.get("release_iat", iat):
                raise http(409, "release_superseded")
            jobs = {jid: txn.get("jobs", jid) for jid in cur["job_ids"]}
            accounts = {j["account_id"]: txn.get("accounts", j["account_id"]) for j in jobs.values() if j}
            fleet = txn.get("fleet", "pool") or {}
            changes = {"first_released_at": now} if receipts and not w.get("first_released_at") else {}
            # The broker now holds this generation to these consents, whatever becomes of the claim.
            rec_cap = min((c for jid, job in jobs.items()
                           if job and job.get("batch_id") == batch_id and job["status"] in ("batched", "running")
                           and jid in receipts and (c := consent_cap(job, s)) is not None), default=None)
            if rec_cap is not None:
                pin = w.get("pinned_cap") if "pinned_cap" in w else w.get("cap")
                changes["pinned_cap"] = min(c for c in (pin, rec_cap) if c is not None)
                changes["cap"] = min(c for c in (w.get("cap"), rec_cap) if c is not None)
            if changes:
                txn.set("workers", cur["worker_id"], {**w, **changes})
            if receipts and fleet.get("failed_launches"):
                txn.set("fleet", "pool", {**fleet, "failed_launches": 0})  # the broker trusts this image: launches work
            for jid, job in jobs.items():
                if job is None or job.get("batch_id") != batch_id or job["status"] not in ("batched", "running"):
                    continue
                if jid not in receipts:
                    finish(job, "failed", now, "worker_extract_failed")
                    txn.set("jobs", jid, job)
                    acct = accounts.get(job["account_id"])
                    if acct is not None:
                        acct["active"] = [x for x in acct.get("active", []) if x != jid]
                        count_gpu_use(acct, jid, now)
                    continue
                job.update(status="running", attempt_id=req.attempt_id, release_receipt=receipts[jid],
                           worker_attestation=attestation, pool_addendum=addenda.get(jid))
                acct = accounts.get(job["account_id"])
                if acct is not None and not any(jid in ids for ids in acct.get("charged", {}).values()):
                    acct.setdefault("charged", {}).setdefault(day(now), []).append(jid)  # charged once, at release
                txn.set("jobs", jid, job)
            for aid, acct in accounts.items():
                if acct is not None:
                    txn.set("accounts", aid, acct)
            cur.update(status="released", released_at=cur.get("released_at") or now)
            if iat is not None:
                cur["release_iat"] = iat
            txn.set("batches", batch_id, cur)

        ctx.store.run(body)
        out = {"batch_header": rel["batch_header"], "batch_header_signature_b64": rel["batch_header_signature_b64"],
               "job_envelopes": rel["job_envelopes"], "verified_worker": verified}
        if receipts:
            out["release_receipts"] = out["receipts"] = receipts
        if "pool_addenda" in rel:
            out["pool_addenda"] = rel["pool_addenda"]
        return out

    @r.post("/jobs/{job_id}/worker/fail")
    def fail(job_id: str, req: Fail, ident: WorkerIdentity = Depends(worker)) -> dict[str, Any]:
        job, b = owned_job(job_id, ident)
        if req.batch_id and req.batch_id != job["batch_id"]:
            raise http(409, "batch_id_mismatch")
        if req.attempt_id and req.attempt_id != b.get("attempt_id"):
            raise http(409, "stale_attempt")

        def body(txn: Any) -> dict[str, Any]:
            cur = txn.get("jobs", job_id)  # it may have moved on to a newer claim, or completed, since the read above
            if cur is None:
                raise http(404, "job_not_found")
            if cur["status"] == "completed" or cur.get("committed_attempt_id"):
                raise http(409, "job_already_completed")
            if cur.get("batch_id") != b["batch_id"]:
                raise http(409, "batch_id_mismatch")
            if cur.get("attempt_id") != b.get("attempt_id"):
                raise http(409, "stale_attempt")
            fail_jobs(txn, {job_id: (cur, _code(req.failure_code))}, ctx.now())
            return cur

        cur = ctx.store.run(body)
        return {"job_id": job_id, "status": cur["status"], "failure_code": cur.get("failure_code")}

    @r.post("/batches/{batch_id}/worker/complete")
    def complete(batch_id: str, ident: WorkerIdentity = Depends(worker),
                 raw: bytes = Depends(body_reader(MAX_JSON_BYTES, "request_too_large"))) -> dict[str, Any]:
        try:
            req = Complete.model_validate_json(raw) if raw.strip() else Complete()
        except ValueError:
            raise http(422, "invalid complete request") from None
        b, _ = owned_batch(batch_id, ident)
        if req.attempt_id and req.attempt_id != b.get("attempt_id"):
            raise http(409, "stale_attempt")
        if req.release_state == "unreleased" and b["status"] in ("reserving", "reserved"):
            _cancel_and_repark(ctx, b)
            return {"batch_id": batch_id, "status": "failed", "rolled_back": True}
        now = ctx.now()

        def body(txn: Any) -> str:
            cur = txn.get("batches", batch_id)
            jobs = {jid: txn.get("jobs", jid) for jid in cur["job_ids"]}
            fail_jobs(txn, {jid: (j, _code(req.job_failures.get(jid, "worker_extract_failed")))
                            for jid, j in jobs.items()
                            if j and j.get("batch_id") == batch_id and j["status"] not in TERMINAL}, now)
            if cur["status"] not in ("failed", "completed"):
                cur["status"] = "completed"
                txn.set("batches", batch_id, cur)
            return cur["status"]

        status = ctx.store.run(body)
        if req.release_state != "released" and b["status"] in ("reserving", "reserved"):
            try:  # the worker does not know if it got the keys; if it did not, the next tick can now wipe them
                ctx.broker.cancel_batch(batch_id)
            except BrokerError as exc:
                log.warning("ended_batch_not_cancelled batch=%s detail=%s", batch_id, exc.detail)  # released, or the lease ends it
        return {"batch_id": batch_id, "status": status}

    @r.put("/jobs/{job_id}/worker/result-parts/{member}/{part_index}")
    def put_part(job_id: str, member: str, part_index: int, x_attempt_id: str = Header(),
                 x_part_sha256: str | None = Header(default=None), ident: WorkerIdentity = Depends(worker),
                 data: bytes = Depends(body_reader(s.max_result_part_bytes, "result_part_too_large"))) -> dict[str, Any]:
        job, _ = owned_job(job_id, ident)
        if member not in REQUIRED_MEMBERS | OPTIONAL_MEMBERS or not 0 <= part_index < max_parts:
            raise http(400, "invalid result part")
        digest = hashlib.sha256(data).hexdigest()
        if x_part_sha256 is not None and x_part_sha256.lower() != digest:
            raise http(400, "result part sha256 mismatch")
        if job.get("committed_attempt_id"):
            raise http(409, "result already committed")
        if job["status"] != "running":
            raise http(409, f"cannot upload result part in status {job['status']}")
        if x_attempt_id != job.get("attempt_id"):
            raise http(409, "stale_attempt")
        try:
            put_once(ctx.results, part_name(job_id, x_attempt_id, member, part_index), data)
        except BlobExists:
            raise http(409, "result part already exists with different content") from None
        return {"job_id": job_id, "attempt_id": x_attempt_id, "member": member, "part_index": part_index,
                "bytes": len(data), "sha256": digest}

    @r.post("/jobs/{job_id}/result")
    def commit(job_id: str, ident: WorkerIdentity = Depends(worker),
               raw: bytes = Depends(body_reader(min(s.max_result_bytes, 32 * 1024 * 1024), "result_too_large"))) -> dict[str, Any]:
        try:
            req = Commit.model_validate_json(raw)
        except ValueError:
            raise http(422, "invalid result commit") from None
        job, _ = owned_job(job_id, ident)
        members = set(req.sealed_members) | set(req.result_parts)
        if set(req.sealed_members) & set(req.result_parts) or "manifest.json" not in req.sealed_members:
            raise http(400, "invalid result members")
        if not REQUIRED_MEMBERS <= members <= REQUIRED_MEMBERS | OPTIONAL_MEMBERS:
            raise http(400, "invalid result members")
        if job.get("committed_attempt_id"):
            raise http(409, "result already committed")
        if job["status"] != "running":
            raise http(409, f"cannot commit result in status {job['status']}")
        if req.attempt_id != job.get("attempt_id"):
            raise http(409, "stale_attempt")
        if req.seq != job["seq"]:
            raise http(409, "seq mismatch")
        if (req.prev_manifest_hash or None) != job["prev_manifest_hash"]:
            raise http(409, "prev_manifest_hash mismatch")
        for p in req.result_parts.values():
            if p.part_count > max_parts:
                raise http(400, "invalid result part")
            if not HEX64.fullmatch(p.sha256):
                raise http(400, "invalid result part sha256")
        # One listing, not a call per part. ``p.bytes`` need not be what is stored (the parts are ciphertext).
        listed = ctx.results.list_prefix(f"jobs/{job_id}/attempts/{req.attempt_id}/parts/") if req.result_parts else {}
        for m, p in req.result_parts.items():
            for i in range(p.part_count):
                if part_name(job_id, req.attempt_id, m, i) not in listed:
                    raise http(400, f"missing result part {m}/{i}")
        payload = req.model_dump()
        if not payload["result_parts"]:
            payload.pop("result_parts")
        out_raw = json.dumps(payload, sort_keys=True).encode()
        if max(len(raw), len(out_raw)) + sum(listed.values()) > s.max_result_bytes:
            raise http(413, "result_too_large")
        try:
            put_once(ctx.results, result_name(job_id), out_raw)
        except BlobExists:
            raise http(409, "result already committed") from None
        now = ctx.now()

        def body(txn: Any) -> None:
            cur = txn.get("jobs", job_id)
            acct = txn.get("accounts", cur["account_id"])
            if cur.get("committed_attempt_id"):
                raise http(409, "result already committed")
            if cur["status"] != "running" or cur.get("attempt_id") != req.attempt_id:
                raise http(409, "stale_attempt")
            finish(cur, "completed", now)
            cur.update(committed_attempt_id=req.attempt_id, result_expires_at_unix=now + RESULT_TTL_SECONDS,
                       result_parts={k: v.model_dump() for k, v in req.result_parts.items()})
            txn.set("jobs", job_id, cur)
            if acct and job_id in acct.get("active", []):
                acct["active"] = [j for j in acct["active"] if j != job_id]
                txn.set("accounts", cur["account_id"], acct)

        ctx.store.run(body)
        return {"job_id": job_id, "status": "completed", "attempt_id": req.attempt_id}

    return r


def _drain(ctx: Ctx, worker_id: str, reason: str, started: float, ack_claim_id: str | None = None) -> bool:
    """Drain on what a claim says, unless the worker has moved on from that claim."""
    def body(txn: Any) -> bool:
        cur = txn.get("workers", worker_id)
        if _superseded(cur, started, ack_claim_id):
            return False
        if cur["state"] == "ready":
            cur.update(state="draining", drain_reason=reason)
            txn.set("workers", worker_id, cur)
        return True

    return ctx.store.run(body)


def _reserve(ctx: Ctx, worker_id: str, batch: dict[str, Any], reply: Any) -> dict[str, Any]:
    """Reserve at the broker with the batch id saved before the call; a retry after a lost reply is the same request."""
    try:
        res = ctx.broker.reserve(batch["batch_id"], batch["job_ids"], max_jobs=len(batch["job_ids"]))
    except BrokerError as exc:
        if exc.status == 409:
            _rollback_claim(ctx, batch, repark=True, count_failure=True, code="grant_expired", only_from=("reserving",))
            return reply("wait", poll_after_seconds=2)
        from .reconcile import drain_unserved

        # Unknown outcome: the pending claim stays and the next claim retries this reserve, up to the idle timeout.
        reason = drain_unserved(ctx, worker_id)
        return reply("drain", drain_reason=reason) if reason else reply("wait")
    body_ = res.get("reservation") or {}
    if sorted(body_.get("job_ids") or []) != sorted(batch["job_ids"]) or not body_.get("attempt_id"):
        _cancel_and_repark(ctx, batch)
        return reply("wait", poll_after_seconds=2)
    attempt = body_["attempt_id"]

    def body(txn: Any) -> bool:
        w = txn.get("workers", worker_id)
        b = txn.get("batches", batch["batch_id"])
        jobs = {jid: txn.get("jobs", jid) for jid in b["job_ids"]}
        if b.get("attempt_id") == attempt and b["status"] in ("reserved", "released", "completed"):
            return True  # an overlapping retry of this claim already recorded the same reservation
        if b["status"] != "reserving" or not w.get("pending") or w["pending"]["batch_id"] != b["batch_id"]:
            return False
        if w["state"] not in ("ready", "draining"):
            return False  # it stopped during the call; a draining one still finishes what it holds
        b.update(status="reserved", reservation=res, attempt_id=attempt)
        w["pending"]["state"] = "delivered"
        w.setdefault("first_reserved_at", ctx.now())
        for jid, job in jobs.items():
            job["attempt_id"] = attempt
            txn.set("jobs", jid, job)
        txn.set("batches", b["batch_id"], b)
        txn.set("workers", worker_id, w)
        return True

    if not ctx.store.run(body):
        _cancel_and_repark(ctx, batch)
        return reply("wait", poll_after_seconds=2)
    return reply("run_claim", claim_id=batch["claim_id"], batch_id=batch["batch_id"], attempt_id=attempt,
                 job_ids=batch["job_ids"], vm_mode="shared_pool")


def _cancel_and_repark(ctx: Ctx, batch: dict[str, Any], *, only_from: tuple[str, ...] = ()) -> bool:
    """Cancel an unreleased reservation; only a confirmed cancel returns its jobs to the queue. ``only_from``: do nothing if
    the stored batch has another status by then."""
    try:
        res = ctx.broker.cancel_batch(batch["batch_id"])
    except BrokerError as exc:
        if exc.status == 409:  # released, but this attempt is over: its jobs cannot finish, so fail them
            _rollback_claim(ctx, batch, repark=False, count_failure=False, code="worker_vm_lost", only_from=only_from)
            return True
        return False  # unknown: reconcile retries the cancel
    cancelled = res.get("cancelled") is True or res.get("re_parked_grants") is not None
    if cancelled or res.get("cancelled") is False:  # False: no reservation existed (lost reserve reply)
        _rollback_claim(ctx, batch, repark=True, count_failure=True, only_from=only_from)
        return True
    return False


def _rollback_claim(ctx: Ctx, batch: dict[str, Any], *, repark: bool, count_failure: bool,
                    code: str = "worker_vllm_failed", only_from: tuple[str, ...] = ()) -> None:
    now = ctx.now()

    def body(txn: Any) -> list[tuple[str, str]]:
        b = txn.get("batches", batch["batch_id"])
        w = txn.get("workers", b["worker_id"])
        jobs = {jid: txn.get("jobs", jid) for jid in b["job_ids"]}
        if b["status"] in ("completed", "failed") or (only_from and b["status"] not in only_from):
            return []
        mine = {jid: j for jid, j in jobs.items()
                if j and j.get("batch_id") == b["batch_id"] and j["status"] in ("batched", "running")}
        back, dead = {}, {}
        for jid, job in mine.items():
            failures = job.get("claim_failures", 0) + (1 if count_failure else 0)
            if repark and job["status"] == "batched" and failures < MAX_CLAIM_FAILURES:
                back[jid] = (job, failures)
            else:
                dead[jid] = (job, code)
        fail_jobs(txn, dead, now)  # before any other write: it reads the accounts
        for jid, (job, failures) in back.items():
            for k in ("batch_id", "worker_id", "attempt_id"):
                job.pop(k, None)
            job.update(status="parked", claim_failures=failures, requeued_at=now)
            txn.set("jobs", jid, job)
        b["status"] = "failed"
        txn.set("batches", b["batch_id"], b)
        if w is not None:
            # Already released: the broker counts these people in this generation, so its cap stays.
            if not repark and (pin := _derive_cap(w)) is not None:
                w["pinned_cap"] = pin
            for jid in b["job_ids"]:
                w["slots"].pop(jid, None)
            if w.get("pending") and w["pending"]["batch_id"] == b["batch_id"]:
                w["pending"] = None
            # The claim never happened only if it was released to nobody and no later claim has followed it. Read this once:
            # putting back the admission time below would change the answer.
            undo = repark and w.get("last_admission_at") == b.get("created_at")
            if undo and "prev_in_run" in b:
                w["in_run"] = b["prev_in_run"]
            elif not w["slots"]:
                w["in_run"] = False
            if repark:  # undo what the claim did to the generation
                w["closed"] = False
                w["cap"] = _derive_cap(w)
                if undo and "prev_last_admission_at" in b:
                    w["last_admission_at"] = b["prev_last_admission_at"]
                if not w["slots"]:
                    w["idle_since"] = w.get("idle_since") or now
            txn.set("workers", b["worker_id"], w)
        return [(job["grant_id"], jid) for jid, (job, _) in dead.items() if repark and job.get("grant_id")]

    for grant_id, jid in ctx.store.run(body):
        try:
            ctx.broker.cancel_grant(grant_id, jid)  # the job is over, so its key should not wait there for a day
        except BrokerError as exc:
            log.warning("grant_cancel_failed job=%s detail=%s", jid, exc.detail)  # the broker expires it by itself


def _stop_worker(ctx: Ctx, worker_id: str, reason: str) -> None:
    code = ("worker_vllm_failed" if any(k in reason for k in ("vllm", "oom", "poison", "unhealthy", "crash"))
            else "worker_timeout" if any(k in reason for k in ("timeout", "deadline")) else "worker_vm_lost")
    now = ctx.now()

    def body(txn: Any) -> None:
        w = txn.get("workers", worker_id)
        jobs = {jid: txn.get("jobs", jid) for jid in w.get("slots", {})}
        if w["state"] in ("terminating", "terminated"):
            return
        fail_jobs(txn, {j: (d, code) for j, d in jobs.items() if d and d["status"] == "running"}, now)
        w.update(state="terminating", drain_reason=w.get("drain_reason") or reason, stopping_at=now)
        txn.set("workers", worker_id, w)

    ctx.store.run(body)
