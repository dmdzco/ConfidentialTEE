"""Shared context and helpers for the routes and the reconcile loop."""

from __future__ import annotations

import hashlib
import json
import math
import re
import secrets
import threading
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from fastapi import HTTPException, Request

from .blobs import Blobs
from .config import Settings
from .store import Store

SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
ACTIVE = ("queued", "held", "parked", "batched", "running")
TERMINAL = frozenset({"completed", "failed", "cancelled"})


@dataclass
class Ctx:
    settings: Settings
    store: Store
    bundles: Blobs
    results: Blobs
    broker: Any
    launcher: Any
    client_verifier: Any
    worker_verifier: Any
    clock: Callable[[], float] = time.time

    def now(self) -> int:
        return int(self.clock())


class RateLimit:
    """A token bucket per key, in this process only: ``burst`` calls at once, then one more every ``period`` seconds.
    It keeps ``max_keys`` buckets and drops the one unused longest, which by then has normally filled up again."""

    def __init__(self, burst: int, period: float, clock: Callable[[], float], max_keys: int = 10_000) -> None:
        self._burst, self._period, self._clock, self._max_keys = float(burst), period, clock, max_keys
        self._buckets: dict[str, tuple[float, float]] = {}  # key -> (tokens, when counted), least recently used first
        self._lock = threading.Lock()

    def wait(self, key: str) -> int:
        """Take a token: 0 if there was one, else the whole seconds until the next."""
        with self._lock:
            now = self._clock()
            tokens, at = self._buckets.pop(key, (self._burst, now))
            tokens = min(self._burst, tokens + max(0.0, now - at) / self._period)
            self._buckets[key] = (tokens - 1 if tokens >= 1 else tokens, now)
            if len(self._buckets) > self._max_keys:
                del self._buckets[next(iter(self._buckets))]
        return 0 if tokens >= 1 else math.ceil((1 - tokens) * self._period)

    def give_back(self, key: str) -> None:
        """Return the token of a call that was not made after all."""
        with self._lock:
            if key in self._buckets:
                tokens, at = self._buckets[key]
                self._buckets[key] = (min(self._burst, tokens + 1), at)


PARKED_LIST_GRACE = 30  # seconds a job may be missing from the broker list before its grant counts as gone


def http(status: int, detail: str) -> HTTPException:
    return HTTPException(status_code=status, detail=detail)


def body_reader(limit: int, too_large: str) -> Callable[[Request], Awaitable[bytes]]:
    """A dependency that reads the raw body, up to ``limit`` bytes. Handlers that use it stay plain functions, which
    run in the thread pool: storage and broker calls block, so they must never run on the event loop."""
    async def read(request: Request) -> bytes:
        declared = request.headers.get("content-length")
        if declared is not None and not declared.isdigit():
            raise http(400, "invalid_content_length")
        if declared is not None and int(declared) > limit:
            raise http(413, too_large)
        data = bytearray()
        async for chunk in request.stream():
            data += chunk
            if len(data) > limit:
                raise http(413, too_large)
        return bytes(data)
    return read


def check_id(value: str, field: str) -> str:
    if not isinstance(value, str) or not SAFE_ID.fullmatch(value) or value in (".", ".."):
        raise http(400, f"invalid {field}")
    return value


def new_id(prefix: str) -> str:
    return f"{prefix}-{secrets.token_hex(12)}"


def fingerprint(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def day(now: int) -> str:
    return time.strftime("%Y%m%d", time.gmtime(now))


def count_gpu_use(acct: dict[str, Any], job_id: str, now: int) -> None:
    """A GPU came up or worked for this build. It counts once, even if no key is ever released; ``create_job`` has the limit."""
    if not any(job_id in ids for k in ("charged", "gpu_jobs") for ids in acct.get(k, {}).values()):
        acct.setdefault("gpu_jobs", {}).setdefault(day(now), []).append(job_id)


def bundle_name(job_id: str, bundle_id: str) -> str:
    return f"jobs/{job_id}/bundles/{bundle_id}.bin"


def result_name(job_id: str) -> str:
    return f"jobs/{job_id}/result.json"


def part_name(job_id: str, attempt_id: str, member: str, index: int) -> str:
    return f"jobs/{job_id}/attempts/{attempt_id}/parts/{member}/{index:04d}.bin"


def finish(job: dict[str, Any], status: str, now: int, code: str | None = None) -> bool:
    """Move a job to a terminal status in place. Returns False if it already was terminal."""
    if job.get("status") in TERMINAL:
        return False
    job["status"] = status
    job["ended_at"] = now
    if code is not None:
        job["failure_code"] = code
    return True


def dead_grants(jobs: list[dict[str, Any]], boot_id: str | None, listed: Any, read_at: int) -> dict[str, tuple[dict[str, Any], str]]:
    """Parked jobs whose grant the broker no longer holds, as ``fail_jobs`` input. ``listed`` is the broker's parked
    job ids read at ``read_at``, or None if not fetched; a job queued around or after that read is left alone."""
    dead = {}
    for job in jobs:
        ack = (job.get("park_ack") or {}).get("ack") or {}
        queued_at = max(job.get("park_confirmed_at", 0), job.get("parked_at", 0), job.get("requeued_at", 0))
        if ack.get("broker_boot_id") and ack["broker_boot_id"] != boot_id:
            dead[job["job_id"]] = (job, "broker_rebooted")
        elif listed is not None and job["job_id"] not in listed and queued_at < read_at - PARKED_LIST_GRACE:
            dead[job["job_id"]] = (job, "grant_expired")
    return dead


def fail_jobs(txn: Any, jobs: dict[str, tuple[dict[str, Any], str]], now: int) -> list[str]:
    """Fail jobs ``{job_id: (job, failure_code)}`` and free their account slots. It reads the accounts, so call it
    once per transaction, after the other reads and before any other write. Charges are never refunded."""
    if not jobs:
        return []
    accounts = {j["account_id"]: txn.get("accounts", j["account_id"]) for j, _ in jobs.values()}
    failed = []
    for jid, (job, code) in jobs.items():
        if finish(job, "failed", now, code):
            failed.append(jid)
            txn.set("jobs", jid, job)
            acct = accounts.get(job["account_id"])
            if acct and (job.get("batch_id") or job.get("claim_failures")):
                count_gpu_use(acct, jid, now)
            if acct and jid in acct.get("active", []):
                acct["active"] = [x for x in acct["active"] if x != jid]
    for aid, acct in accounts.items():
        if acct is not None:
            txn.set("accounts", aid, acct)
    return failed
