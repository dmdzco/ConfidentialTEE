"""The scheduler (``tee/scheduler``) as the HTTP peer of the worker tests.

Worker tests (batch supervisor, pool worker) need a scheduler to talk to, not to test. This builds the real scheduler app
in-process with an in-memory store and blobs, a key-broker app behind an in-process transport, and fake auth:

  - Mac routes: ``Authorization: Bearer <account>`` (the token IS the account id); use ``peer.mac(account)``.
  - Worker routes: ``Authorization: Bearer <peer.worker_token>`` maps to the worker VM the scheduler launched (a launcher
    that records VM creation and never starts one).

``one_shot=True`` makes the scheduler reserve at the broker with ``vm_mode="disposable"``, which is what the one-shot
``run_batch_supervisor`` / ``run_batch_phase1`` worker releases against; the default is the pool mode the scheduler ships.
``peer.claim_batch()`` registers the launched VM and claims the parked jobs, exactly as a pool worker would, and returns the
batch the one-shot worker then runs.
"""
from __future__ import annotations

import base64
from collections.abc import Callable
from dataclasses import replace
from typing import Any

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from scheduler.app import create_app
from scheduler.auth import AuthError, WorkerIdentity
from scheduler.blobs import MemoryBlobs
from scheduler.broker import BrokerClient
from scheduler.config import Settings
from scheduler.store import MemoryStore

PREFIX = "/v1/teegen"
WORKER_INSTANCE_ID = "1234567890123456789"


class TestClientTransport(httpx.BaseTransport):
    """An ``httpx`` transport that answers from an in-process ASGI app through a Starlette ``TestClient``."""

    __test__ = False

    def __init__(self, tc: TestClient) -> None:
        self._tc = tc

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        r = self._tc.request(request.method, request.url.raw_path.decode("ascii"), headers=dict(request.headers),
                             content=request.read())
        return httpx.Response(r.status_code, headers=list(r.headers.multi_items()), content=r.content)


class _OneShotBroker(BrokerClient):
    """Reserves for a disposable one-shot batch worker instead of a pool worker."""

    def reserve(self, batch_id: str, job_ids: list[str], *, max_jobs: int, vm_mode: str = "shared_pool") -> dict[str, Any]:
        return super().reserve(batch_id, job_ids, max_jobs=max_jobs, vm_mode="disposable")


class _NoVMs:
    """Launcher: remembers the VMs the scheduler asked for; there is no real machine."""

    def __init__(self) -> None:
        self.created: list[str] = []
        self.deleted: list[str] = []

    def create(self, name: str, zone: str, metadata: dict[str, str], labels: dict[str, str]) -> None:
        self.created.append(name)

    def status(self, name: str, zone: str) -> str | None:
        return "RUNNING" if name in self.created and name not in self.deleted else None

    def delete(self, name: str, zone: str) -> bool:
        self.deleted.append(name)
        return True


class _Accounts:
    def verify(self, token: str) -> str:
        return token


class SchedulerPeer:
    def __init__(
        self,
        broker_tc: TestClient | None,
        *,
        relay_token: str = "",
        clock: Callable[[], float] | None = None,
        now: int = 1_800_000_000,
        one_shot: bool = True,
        project_id: str = "example-project",
        zone: str = "us-central1-a",
        **settings: Any,
    ) -> None:
        self.worker_token = "worker-tok"
        self.worker_tokens: set[str] = {self.worker_token}
        self.launcher = _NoVMs()
        self.store = MemoryStore()
        self.bundles, self.results = MemoryBlobs(), MemoryBlobs()
        self.broker_tc = broker_tc
        self._relay_token = relay_token
        cls = _OneShotBroker if one_shot else BrokerClient
        # With no broker app the scheduler's broker client points nowhere: for tests that never reach the broker.
        self.broker = cls("http://broker.test", relay_token=relay_token,
                          transport=TestClientTransport(broker_tc) if broker_tc is not None else None)
        base = Settings(base_url="https://sched.local", gpu_zones=(zone,), gcp_project=project_id, max_workers=1,
                        broker_release={"stand": "in"}, broker_release_rekor={"stand": "in"})  # conftest stands in for the worker's check
        self.settings = replace(base, **settings)
        self.app = create_app(self.settings, store=self.store, bundles=self.bundles, results=self.results,
                              broker=self.broker, launcher=self.launcher, client_verifier=_Accounts(),
                              worker_verifier=self, clock=clock or (lambda: float(now)))
        self.http = TestClient(self.app)

    # ---- auth ------------------------------------------------------------------------------------------------------

    def verify(self, token: str, **_: Any) -> WorkerIdentity:
        """The scheduler's worker verifier: a known token is the VM the scheduler launched."""
        if token not in self.worker_tokens:
            raise AuthError(401, "unauthorized")
        w = self.worker_doc()
        return WorkerIdentity(instance_id=WORKER_INSTANCE_ID, instance_name=w["instance_name"], zone=w["zone"],
                              project_id=w["project_id"], email="", sub="")

    @staticmethod
    def mac(account: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {account}"}

    @property
    def worker_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.worker_token}"}

    # ---- the launched worker and the batch it claims -----------------------------------------------------------------

    def worker_ids(self) -> list[str]:
        return list((self.store.get("fleet", "pool") or {"workers": []})["workers"])

    def worker_id(self) -> str:
        ids = self.worker_ids()
        assert len(ids) == 1, f"expected the scheduler to have launched one worker VM, got {ids}"
        return ids[0]

    def worker_doc(self) -> dict[str, Any]:
        doc = self.store.get("workers", self.worker_id())
        assert doc is not None
        return doc

    def claim_batch(self, *, capacity_slots: int = 4) -> dict[str, Any]:
        """Register the launched VM as a worker and claim every parked job in one batch. Returns the ``run_claim`` reply."""
        wid = self.worker_id()
        pub = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        reg = self.http.post(f"{PREFIX}/workers/{wid}/register", headers=self.worker_headers, json={
            "worker_boot_pub_b64": base64.b64encode(pub).decode("ascii"), "boot_nonce": "n" * 24,
            "capacity_slots": capacity_slots})
        assert reg.status_code == 200, reg.text
        r = self.http.post(f"{PREFIX}/workers/{wid}/claim", headers=self.worker_headers,
                           json={"free_slots": capacity_slots, "generation": 0})
        assert r.status_code == 200, r.text
        doc = r.json()
        assert doc["action"] == "run_claim", doc
        return doc

    # ---- reading what the scheduler recorded -------------------------------------------------------------------------

    def job(self, job_id: str) -> dict[str, Any]:
        doc = self.store.get("jobs", job_id)
        assert doc is not None
        return doc

    def batch(self, batch_id: str) -> dict[str, Any]:
        doc = self.store.get("batches", batch_id)
        assert doc is not None
        return doc

    def cancel_member(self, job_id: str) -> None:
        """Cancel one parked member of an unreleased reservation: the broker drops it and re-signs the reservation for the
        others, and the scheduler's batch and job records follow (the broker's answer is authoritative)."""
        job = self.job(job_id)
        batch_id = job["batch_id"]
        assert self.broker_tc is not None
        resp = self.broker_tc.post(f"/v1/broker/grants/{job['grant_id']}/cancel", json={"job_id": job_id},
                                   headers={"Authorization": f"Bearer {self._relay_token}"} if self._relay_token else None)
        assert resp.status_code == 200, resp.text
        out = resp.json()

        def body(txn: Any) -> None:
            b, j = txn.get("batches", batch_id), txn.get("jobs", job_id)
            acct = txn.get("accounts", j["account_id"])  # reads first, then writes
            b["job_ids"] = list(out["remaining_job_ids"])
            b["reservation"] = out["updated_reservation"]
            j["status"] = "cancelled"
            txn.set("batches", batch_id, b)
            txn.set("jobs", job_id, j)
            if acct:
                acct["active"] = [x for x in acct["active"] if x != job_id]
                txn.set("accounts", j["account_id"], acct)

        self.store.run(body)
