"""Routes the Mac client calls."""

from __future__ import annotations

import hashlib
import json
import logging
from typing import Any, Literal

from fastapi import APIRouter, Depends, Header, Query
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field

from .blobs import BlobExists, put_once
from .broker import BrokerError
from .config import ROLLING_GRANT_MODE, STANDARD_GRANT_MODE, UNPARKED_IDLE_SECONDS
from .core import ACTIVE, HEX64, TERMINAL, Ctx, RateLimit, body_reader, bundle_name, check_id, day, fingerprint, finish, http, new_id, \
    part_name, result_name
from .planner import grant_deadline
from .updates import MIN_UPDATE_TTL_SECONDS, START_MARGIN, cancel, shown, start, window

log = logging.getLogger("scheduler.client")

SHARING_MODES = (STANDARD_GRANT_MODE, ROLLING_GRANT_MODE)
DEAD_PARK = {"broker_epoch_mismatch", "policy_mismatch"}  # the grant is for a broker or policy that is gone for good
CLEARS_PARK = {"challenge_expired", *DEAD_PARK}
# Limits as (burst, seconds per further call), counted in each instance. Those per account are for each build it may have at once (the
# beta test is one account with eight). Attestations: a build uses at most three challenges and a few plain calls, WhatsApp up to ten
# challenges when answers get lost; a challenge also holds a slot in the broker's table.
CHALLENGE_LIMIT, ATTESTATION_LIMIT = (10, 30), (20, 30)  # per account
# For all accounts together. Ten instances may then use 90 of the 100 calls the broker takes at once, and 20 of its 25 a second:
# the rest is for the workers.
INSTANCE_LIMIT = (9, 0.5)
ATTESTATION_PACE = (6, 1)  # one account's part of that, so that others get through beside it; a Mac that wakes up sends six at once
# Creates, and parks: each has its own count, or a person who keeps pressing would use up the parks of the next build with creates that
# are refused. A create reads the whole queue; a park lists the build's files and takes up to 4 ms of the broker's one process, also if
# it is refused (D-726). A build takes one create and at most three parks, WhatsApp those three within two seconds, and then it fails:
# an account has room for four such builds in a row. The instance has room for twenty accounts that use up theirs, and sixty calls more.
BUILD_LIMIT, INSTANCE_BUILD_LIMIT = (12, 30), (300, 0.5)


class CreateJob(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tenant_id: str = Field(min_length=1, max_length=128)
    seq: int = Field(ge=1)
    prev_manifest_hash: str | None = None
    input_manifest_sha256: str = Field(min_length=64, max_length=64)
    bundle_ids: list[str] = Field(min_length=1, max_length=1024)
    client_nonce_b64: str = Field(min_length=1, max_length=256)
    mode: Literal["direct", "brokered"] = "brokered"
    cobatch_mode: Literal["none", "shared_tee_v1", "shared_tee_rolling_4x16_v1"] | None = None
    cobatch_max_tenants: int | None = Field(default=None, ge=1, le=16)
    declared_total_bytes: int | None = Field(default=None, ge=1)
    client_request_id: str | None = Field(default=None, min_length=1, max_length=128)
    kind: Literal["build", "update"] = "build"


class Park(BaseModel):
    model_config = ConfigDict(extra="forbid")
    grant_id: str = Field(min_length=1, max_length=128)
    challenge_id: str = Field(min_length=1, max_length=128)
    sealed_grant_b64: str = Field(min_length=1, max_length=131072)
    aad_json: str = Field(min_length=2, max_length=16384)


def _created(job: dict[str, Any]) -> JSONResponse:
    return JSONResponse({"job_id": job["job_id"], **shown(job), "key_release_timeout_seconds": 300,
                         "mode": "brokered"}, status_code=201)


def _check_mode(ctx: Ctx, mode: str | None) -> None:
    if mode == "none":
        raise http(403, "solo_mode_unavailable")
    if mode is not None and mode != ctx.settings.grant_mode:
        raise http(403, "sharing_policy_mismatch")


def _stale_unparked(job: dict[str, Any], now: int) -> bool:
    return job["status"] == "queued" and (bool(job.get("dead_park_sha256")) or
                                          now - job.get("last_activity_at", job["created_at"]) >= UNPARKED_IDLE_SECONDS)


def _owned(ctx: Ctx, job_id: str, account: str) -> dict[str, Any]:
    check_id(job_id, "job_id")
    job = ctx.store.get("jobs", job_id)
    if job is None:
        raise http(404, "job_not_found")
    if job["account_id"] != account:
        raise http(403, "forbidden")
    return job


def _parked_reply(job: dict[str, Any]) -> dict[str, Any]:
    """The answer to a park, first or repeated: always ``parked``, with ``held_until`` while an update waits for its run."""
    return {"job_id": job["job_id"], **shown(job), "status": "parked", "park_ack": job["park_ack"], "batch_id": job.get("batch_id")}


def _relay(exc: BrokerError) -> JSONResponse:
    body: dict[str, Any] = {"detail": exc.detail}
    if exc.detail == "challenge_expired" and isinstance(exc.payload, dict) and "expired_challenge_proof" in exc.payload:
        body["expired_challenge_proof"] = exc.payload["expired_challenge_proof"]
    headers = {"Retry-After": exc.retry_after} if exc.retry_after else None
    return JSONResponse(body, status_code=exc.status, headers=headers)


def _limited(detail: str, account: str, *own: RateLimit, everyone: RateLimit) -> JSONResponse | None:
    """Count a call: the 429 if this account, or all of them together, called too often."""
    for n, limit in enumerate((*own, everyone)):
        if wait := limit.wait("" if limit is everyone else account):
            for passed in own[:n]:
                passed.give_back(account)  # a refused call, because of other people for one, is not one of this person's
            return JSONResponse({"detail": detail}, status_code=429, headers={"Retry-After": str(wait)})
    return None


def router(ctx: Ctx, client: Any) -> APIRouter:
    r = APIRouter()
    s = ctx.settings
    each = s.max_active_jobs_per_account
    challenges, attestations, pace, creates, parks = (RateLimit(burst * each, period / each, ctx.clock) for burst, period in (
        CHALLENGE_LIMIT, ATTESTATION_LIMIT, ATTESTATION_PACE, BUILD_LIMIT, BUILD_LIMIT))
    everyone, all_creates, all_parks = (RateLimit(*x, ctx.clock) for x in (INSTANCE_LIMIT, INSTANCE_BUILD_LIMIT, INSTANCE_BUILD_LIMIT))

    @r.post("/jobs", status_code=201)
    def create_job(req: CreateJob, account: str = Depends(client)) -> JSONResponse:
        if req.mode == "direct":
            raise http(403, "direct_mode_disabled")
        _check_mode(ctx, req.cobatch_mode)
        if len(req.bundle_ids) > s.max_bundle_count:
            raise http(400, "too_many_bundles")
        if req.declared_total_bytes is not None and req.declared_total_bytes > s.max_total_input_bytes:
            raise http(413, "input_exceeds_max_bytes")
        if req.cobatch_max_tenants is not None and (
                (s.rolling and req.cobatch_max_tenants != 4) or (not s.rolling and not 2 <= req.cobatch_max_tenants <= 8)):
            raise http(422, "invalid_cobatch_max_tenants")
        check_id(req.tenant_id, "tenant_id")
        if len(set(req.bundle_ids)) != len(req.bundle_ids):
            raise http(400, "bundle_ids must be non-empty and unique")
        for bid in req.bundle_ids:
            check_id(bid, "bundle_id")
        if not HEX64.fullmatch(req.input_manifest_sha256):
            raise http(400, "invalid input_manifest_sha256")
        if req.prev_manifest_hash is not None and not HEX64.fullmatch(req.prev_manifest_hash):
            raise http(400, "invalid prev_manifest_hash")
        if req.client_request_id is not None:
            check_id(req.client_request_id, "client_request_id")
        if refused := _limited("build_rate_limited", account, creates, everyone=all_creates):
            return refused
        update = req.kind == "update"
        fp = fingerprint(req.model_dump(exclude=None if update else {"kind"}))
        job_id, now = new_id("job"), ctx.now()
        run = window(s, now)
        req_key = f"{account}:{req.client_request_id}" if req.client_request_id else None
        limit = s.max_queued_updates if update else s.max_queued_jobs  # each kind has its own
        if limit and (run.get("accepting") or not update):  # an update that comes too early is refused below
            # Jobs this create would replace do not count, and a retried create must get its job back from a full queue.
            statuses = ACTIVE if update else tuple(st for st in ACTIVE if st != "held")  # only updates wait
            queued = sum(1 for st in statuses for _, j in ctx.store.query("jobs", [("status", st)])
                         if (j.get("kind") == "update") == update
                         and not (j.get("account_id") == account and _stale_unparked(j, now)))
            if queued >= limit and not (req_key and ctx.store.get("requests", req_key)):
                return JSONResponse({"detail": "queue_full"}, status_code=429, headers={"Retry-After": "300"})

        def body(txn: Any) -> dict[str, Any]:
            if req_key:
                seen = txn.get("requests", req_key)
                if seen is not None:
                    if seen["fingerprint"] != fp:
                        raise http(409, "client_request_id_payload_mismatch")
                    prior = txn.get("jobs", seen["job_id"])
                    if prior is None:
                        raise http(409, "idempotency_job_missing")
                    return prior
            if update and not run.get("accepting"):
                raise _UpdatesClosed
            acct = txn.get("accounts", account) or {"active": [], "charged": {}}
            cutoff = day(now - 2 * 86400)  # older days no longer count against any limit: keep the document small
            for k in ("charged", "gpu_jobs", "created"):
                if k in acct:
                    acct[k] = {d: ids for d, ids in acct[k].items() if d >= cutoff}
            live, expired = [], []
            for jid in acct.get("active", []):
                other = txn.get("jobs", jid)
                if other is None or other["status"] in TERMINAL:
                    continue
                if _stale_unparked(other, now):  # a lost create reply must not lock the account out
                    finish(other, "failed", now, "worker_timeout")
                    expired.append(other)
                else:
                    live.append(jid)
            if len(live) >= s.max_active_jobs_per_account:
                raise _LimitReached(live[0])
            charged, on_gpu = (set(acct.get(k, {}).get(day(now), [])) for k in ("charged", "gpu_jobs"))
            # Builds we failed do not use up the daily limit, but uncharged ones must not run GPUs all day either.
            if len(charged) >= s.max_jobs_per_account_per_day or len(charged | on_gpu) >= 2 * s.max_jobs_per_account_per_day:
                raise http(429, "daily_job_limit_reached")
            # Each one may upload its full size before it ends, so a cancelled or abandoned one counts here too.
            created = acct.setdefault("created", {})
            if created.get(day(now), 0) >= 10 * s.max_jobs_per_account_per_day:
                raise http(429, "daily_job_limit_reached")
            created[day(now)] = created.get(day(now), 0) + 1
            for other in expired:
                txn.set("jobs", other["job_id"], other)
            job = {"job_id": job_id, "account_id": account, "tenant_id": req.tenant_id, "status": "queued",
                   "seq": req.seq, "prev_manifest_hash": req.prev_manifest_hash.lower() if req.prev_manifest_hash else None,
                   "input_manifest_sha256": req.input_manifest_sha256.lower(), "bundle_ids": req.bundle_ids,
                   "uploaded": {}, "client_nonce_b64": req.client_nonce_b64, "cobatch_mode": req.cobatch_mode,
                   "declared_total_bytes": req.declared_total_bytes, "created_at": now, "last_activity_at": now,
                   "bundles_purged": False, **({"kind": "update", "held_until": run["runs_at"], "in_run": True} if update else {})}
            txn.create("jobs", job_id, job)
            acct["active"] = live + [job_id]
            txn.set("accounts", account, acct)
            if req_key:
                txn.create("requests", req_key, {"job_id": job_id, "fingerprint": fp, "created_at": now})
            return job

        try:
            return _created(ctx.store.run(body))
        except _UpdatesClosed:
            return JSONResponse({"detail": "updates_closed", "opens_at": run["opens_at"]} if run["enabled"] else
                                {"detail": "updates_disabled"}, status_code=409)
        except _LimitReached as exc:
            return JSONResponse({"detail": "active_job_limit_reached", "active_job_id": exc.job_id}, status_code=409)

    @r.put("/jobs/{job_id}/bundles/{bundle_id}")
    def upload(job_id: str, bundle_id: str, account: str = Depends(client),
               data: bytes = Depends(body_reader(s.max_bundle_bytes, "bundle_too_large")),
               x_bundle_sha256: str | None = Header(default=None)) -> dict[str, Any]:
        check_id(bundle_id, "bundle_id")
        job = _owned(ctx, job_id, account)
        digest = hashlib.sha256(data).hexdigest()
        if x_bundle_sha256 is not None:
            if not HEX64.fullmatch(x_bundle_sha256):
                raise http(400, "invalid X-Bundle-SHA256")
            if x_bundle_sha256.lower() != digest:
                raise http(400, "bundle sha256 mismatch")
        if job["status"] != "queued":
            raise http(409, f"cannot upload bundle in status {job['status']}")
        if bundle_id not in job["bundle_ids"]:
            raise http(400, "undeclared bundle_id")
        stored = {"sha256": digest, "bytes": len(data)}
        reply = {"bundle_id": bundle_id, **stored}
        existing = job["uploaded"].get(bundle_id)
        if existing is not None:  # already recorded: storage need not be asked again
            if existing != stored:
                raise http(409, "bundle_conflict")
            return reply

        def over_budget(doc: dict[str, Any]) -> bool:
            others = sum(v["bytes"] for k, v in doc["uploaded"].items() if k != bundle_id)
            limit = min(s.max_total_input_bytes, doc.get("declared_total_bytes") or s.max_total_input_bytes)
            return others + len(data) > limit

        if over_budget(job):  # before the write: a refused object would block a smaller retry of this bundle
            raise http(413, "input_exceeds_max_bytes")
        name = bundle_name(job_id, bundle_id)
        try:
            put_once(ctx.bundles, name, data)
        except BlobExists:
            raise http(409, "bundle_conflict") from None

        def body(txn: Any) -> tuple[int, str, dict[str, Any] | None] | None:
            cur = txn.get("jobs", job_id)
            if cur is None or cur["status"] != "queued":
                return 409, f"cannot upload bundle in status {cur['status'] if cur else 'missing'}", cur
            if cur["uploaded"].get(bundle_id, stored) != stored:  # that object was deleted by a refused upload; this one took its place
                return 409, "bundle_conflict", cur
            if over_budget(cur):  # another bundle was recorded while this one was being written
                return 413, "input_exceeds_max_bytes", cur
            cur["uploaded"][bundle_id] = stored
            cur["last_activity_at"] = ctx.now()
            txn.set("jobs", job_id, cur)
            return None

        refused = ctx.store.run(body)
        if refused:
            code, detail, cur = refused
            # Delete what no job will read. A parked or later job keeps its object: another try of this upload recorded it.
            if cur and (cur["status"] in TERMINAL or (code == 413 and bundle_id not in cur["uploaded"])):
                _drop_bundle(ctx, job_id, name)
            raise http(code, detail)
        return reply

    @r.get("/broker/attestation")
    def attestation(client_nonce_b64: str = Query(min_length=1, max_length=256), allocate_challenge: bool = True,
                    account: str = Depends(client)) -> Any:
        own = challenges if allocate_challenge else attestations
        if refused := _limited("attestation_rate_limited", account, own, pace, everyone=everyone):  # the broker's own words
            return refused
        try:
            return ctx.broker.attestation(client_nonce_b64, allocate_challenge=allocate_challenge)
        except BrokerError as exc:
            return _relay(exc)

    @r.post("/jobs/{job_id}/broker-park")
    def park(job_id: str, req: Park, account: str = Depends(client)) -> Any:
        check_id(req.grant_id, "grant_id")
        job = _owned(ctx, job_id, account)
        min_tenants = 1 if ctx.settings.generation_cap == 1 else 2  # only a one-person deployment takes a solo grant
        mode = _aad_mode(job, req, min_tenants)
        _check_mode(ctx, mode)
        if job.get("cobatch_mode") and job["cobatch_mode"] != mode:
            raise http(409, "cobatch_mode_mismatch")
        fp = fingerprint({"job_id": job_id, "request": req.model_dump()})

        def replay(doc: dict[str, Any]) -> dict[str, Any] | None:
            """None while the job waits for its grant; the stored reply if this same request already parked it."""
            if doc["status"] == "queued":
                return None
            if doc.get("park_request_sha256") == fp and doc.get("park_ack"):
                return _parked_reply(doc)
            raise http(409, "park_request_conflict")

        if done := replay(job):
            return done
        if refused := _limited("build_rate_limited", account, parks, everyone=all_parks):
            return refused
        try:  # the record does not prove that the objects are there, and without them a GPU would start for nothing
            stored = ctx.bundles.list_prefix(f"jobs/{job_id}/bundles/")
        except Exception:  # noqa: BLE001 - an outage says nothing about the upload: the client asks again
            raise http(503, "storage_unavailable") from None
        if any(stored.get(bundle_name(job_id, bid), -1) != job["uploaded"].get(bid, {}).get("bytes") for bid in job["bundle_ids"]):
            raise http(409, "bundles_incomplete")
        now = ctx.now()

        def begin(txn: Any) -> tuple[dict[str, Any] | None, int]:
            cur = txn.get("jobs", job_id)
            if done := replay(cur):
                return done, 0
            if cur.get("park_request_sha256") not in (None, fp):
                raise http(409, "park request differs from pending request")
            cur["park_request_sha256"] = fp
            cur.setdefault("park_started_at", now)
            if cur.get("dead_park_sha256") != fp:  # sending a dead grant again must not keep its job alive
                cur.update(last_activity_at=now, dead_park_sha256=None)
            txn.set("jobs", job_id, cur)
            return None, cur["park_started_at"]

        done, started = ctx.store.run(begin)
        if done:
            return done
        try:
            reply = ctx.broker.park(req.challenge_id, req.sealed_grant_b64, req.aad_json)
        except BrokerError as exc:
            if exc.status in (400, 422) or (exc.status == 409 and exc.detail in CLEARS_PARK):
                _clear_park(ctx, job_id, fp, dead=exc.detail in DEAD_PARK)
            if exc.status == 409:  # the broker refuses a second copy of a request whose first copy just parked the job
                cur = ctx.store.get("jobs", job_id)
                if cur and cur.get("park_request_sha256") == fp and cur.get("park_ack"):
                    return _parked_reply(cur)
            return _relay(exc)
        ack = reply.get("ack") or {}
        if ack.get("grant_id", req.grant_id) != req.grant_id:
            _clear_park(ctx, job_id, fp)
            raise http(409, "grant_id_mismatch")
        cobatch = ack.get("cobatch") or {}
        tenants = cobatch.get("max_tenants")  # what the broker accepted, which the planner goes by
        if cobatch.get("mode", "none") != mode or (
                mode == STANDARD_GRANT_MODE and (type(tenants) is not int or tenants < min_tenants)):
            _clear_park(ctx, job_id, fp)
            raise http(409, "cobatch_mode_mismatch")
        held_until = job.get("held_until", 0)
        if held_until > ctx.now():  # it will wait: its keys must still be there when the run takes it
            ttl = ack.get("expires_in_seconds")
            deadline = grant_deadline({"parked_at": started, "park_ack": reply})
            if type(ttl) is not int or ttl < MIN_UPDATE_TTL_SECONDS or deadline < held_until + s.min_grant_remaining_seconds + START_MARGIN:
                try:
                    ctx.broker.cancel_grant(req.grant_id, job_id)
                except BrokerError:
                    pass
                _clear_park(ctx, job_id, fp)
                raise http(400, "grant_ttl_too_short")

        def commit(txn: Any) -> tuple[bool, dict[str, Any]]:
            """(whether another copy of this request had already parked the job, the job)."""
            cur = txn.get("jobs", job_id)
            if replay(cur):
                return True, cur
            if cur.get("park_request_sha256") not in (None, fp):  # None: a refused copy of this request cleared it
                raise http(409, "park_request_conflict")
            cur.update(status="held" if cur.get("held_until", 0) > ctx.now() else "parked", park_request_sha256=fp,
                       grant_id=req.grant_id, park_ack=reply, parked_at=started, park_confirmed_at=ctx.now(), cobatch_mode=mode,
                       last_activity_at=ctx.now())
            txn.set("jobs", job_id, cur)
            return False, cur

        replayed, parked = ctx.store.run(commit)
        if not replayed and parked["status"] == "parked":  # a waiting update must not start a VM
            from .reconcile import reconcile_quietly

            reconcile_quietly(ctx, launch_only=True)
        return _parked_reply(parked)

    @r.get("/updates")
    def updates(_: str = Depends(client)) -> dict[str, Any]:
        return window(s, ctx.now())

    @r.post("/jobs/{job_id}/start")
    def start_update(job_id: str, account: str = Depends(client)) -> dict[str, Any]:
        _owned(ctx, job_id, account)
        out = start(ctx, job_id)
        from .reconcile import reconcile_quietly

        reconcile_quietly(ctx, launch_only=True)
        return out

    @r.post("/jobs/{job_id}/cancel")
    def cancel_update(job_id: str, account: str = Depends(client)) -> dict[str, Any]:
        _owned(ctx, job_id, account)
        return cancel(ctx, job_id)

    @r.get("/jobs/{job_id}/status")
    def status(job_id: str, account: str = Depends(client)) -> dict[str, Any]:
        job = _owned(ctx, job_id, account)
        out = {"job_id": job_id, **shown(job), "mode": "brokered", "batch_id": job.get("batch_id"),
               "committed_attempt_id": job.get("committed_attempt_id"), "failure_code": job.get("failure_code")}
        if job["status"] == "completed" and job.get("result_expires_at_unix"):
            out["result_expires_at_unix"] = job["result_expires_at_unix"]
        return out

    def _completed(job: dict[str, Any]) -> None:
        if job["status"] != "completed":
            raise http(409, f"result unavailable in status {job['status']}")
        if ctx.now() >= job.get("result_expires_at_unix", 0):
            raise http(410, "result_expired")

    @r.get("/jobs/{job_id}/result")
    def result(job_id: str, account: str = Depends(client)) -> dict[str, Any]:
        job = _owned(ctx, job_id, account)
        _completed(job)
        raw = ctx.results.read(result_name(job_id))
        if raw is None:
            raise http(410, "result_expired")
        payload = json.loads(raw)
        for key in ("release_receipt", "worker_attestation", "pool_addendum"):
            if job.get(key) is not None:
                payload[key] = job[key]
        return payload

    @r.get("/jobs/{job_id}/result-parts/{member}/{part_index}")
    def result_part(job_id: str, member: str, part_index: int, account: str = Depends(client)) -> Response:
        check_id(member, "member")
        try:
            job = _owned(ctx, job_id, account)
        except Exception as exc:
            if getattr(exc, "status_code", None) == 404:
                raise http(404, "result_part_not_found") from None
            raise
        _completed(job)
        part = (job.get("result_parts") or {}).get(member)
        if part is None or not 0 <= part_index < part["part_count"]:
            raise http(404, "result_part_not_found")
        data = ctx.results.read(part_name(job_id, job["committed_attempt_id"], member, part_index))
        if data is None:
            raise http(410, "result_expired")
        return Response(content=data, media_type="application/octet-stream")

    return r


class _UpdatesClosed(Exception):
    pass


class _LimitReached(Exception):
    def __init__(self, job_id: str) -> None:
        self.job_id = job_id


def _aad_mode(job: dict[str, Any], req: Park, min_tenants: int) -> str:
    try:
        aad = json.loads(req.aad_json)
    except ValueError:
        raise http(400, "invalid_park_aad") from None
    if not isinstance(aad, dict) or (aad.get("aad_version") or aad.get("schema")) != "tl.park-aad/v2":
        raise http(400, "invalid_park_aad")
    if (aad.get("job_id"), aad.get("grant_id"), aad.get("tenant_id")) != (job["job_id"], req.grant_id, job["tenant_id"]):
        raise http(400, "invalid_park_aad")
    cobatch = aad.get("cobatch", {"mode": "none"})
    if not isinstance(cobatch, dict) or cobatch.get("mode") not in ("none",) + SHARING_MODES:
        raise http(400, "invalid_park_aad")
    if cobatch["mode"] == ROLLING_GRANT_MODE and (set(cobatch) != {"mode", "max_tenants"}
                                                  or type(cobatch["max_tenants"]) is not int or cobatch["max_tenants"] != 4):
        raise http(400, "invalid_park_aad")
    if cobatch["mode"] == STANDARD_GRANT_MODE:
        tenants = cobatch.get("max_tenants")
        if type(tenants) is not int or tenants > 16:
            raise http(400, "invalid_park_aad")
        if tenants < min_tenants:
            raise http(403, "solo_mode_unavailable")
    return cobatch["mode"]


def _drop_bundle(ctx: Ctx, job_id: str, name: str) -> None:
    """Delete an object written for an upload that was then refused. If that fails on an ended job, the tick purges it."""
    try:
        ctx.bundles.delete(name)  # not by prefix: that also takes a recorded bundle whose name starts the same way
    except Exception:  # noqa: BLE001 - the upload's own refusal is the answer
        log.exception("bundle_cleanup_failed job=%s", job_id)

        def body(txn: Any) -> None:
            cur = txn.get("jobs", job_id)
            if cur and cur["status"] in TERMINAL:
                cur["bundles_purged"] = False
                txn.set("jobs", job_id, cur)

        ctx.store.run(body)


def _clear_park(ctx: Ctx, job_id: str, fp: str, *, dead: bool = False) -> None:
    def body(txn: Any) -> None:
        cur = txn.get("jobs", job_id)
        if cur and cur["status"] == "queued" and cur.get("park_request_sha256") == fp:
            cur.update(park_request_sha256=None, dead_park_sha256=fp if dead else None)
            cur.pop("park_started_at", None)
            txn.set("jobs", job_id, cur)

    ctx.store.run(body)
