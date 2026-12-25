"""Both store backends keep the same transaction contract (memory always; Firestore when its emulator runs)."""

from __future__ import annotations

import os
import threading
import uuid

import pytest

from scheduler.store import Busy, FirestoreStore, MemoryStore


def _backends() -> list[str]:
    return ["memory"] + (["firestore"] if os.environ.get("FIRESTORE_EMULATOR_HOST") else [])


@pytest.fixture(params=_backends())
def store(request: pytest.FixtureRequest):
    if request.param == "memory":
        return MemoryStore()
    from google.cloud import firestore

    return FirestoreStore(firestore.Client(project="rs-test"), prefix=f"t{uuid.uuid4().hex[:8]}_")


def test_writes_commit_together_and_reads_see_them(store) -> None:
    def body(txn):
        assert txn.get("jobs", "a") is None
        txn.set("jobs", "a", {"status": "queued", "parked_at": 2})
        txn.set("jobs", "b", {"status": "queued", "parked_at": 1})
        txn.set("jobs", "c", {"status": "done", "parked_at": 0})
        return "ok"

    assert store.run(body) == "ok"
    assert store.get("jobs", "a") == {"status": "queued", "parked_at": 2}
    rows = store.query("jobs", [("status", "queued")])
    assert [r[0] for r in rows] == ["a", "b"]


def test_an_exception_discards_every_write(store) -> None:
    def body(txn):
        txn.get("jobs", "x")
        txn.set("jobs", "x", {"n": 1})
        raise LookupError("domain error")

    with pytest.raises(LookupError):
        store.run(body)
    assert store.get("jobs", "x") is None


def test_read_after_write_is_refused_in_memory() -> None:
    store = MemoryStore()

    def body(txn):
        txn.set("jobs", "a", {})
        txn.get("jobs", "b")

    with pytest.raises(RuntimeError, match="read after write"):
        store.run(body)


def test_a_competing_commit_reruns_the_body_against_fresh_state() -> None:
    store = MemoryStore()
    store.run(lambda t: t.set("workers", "w", {"free": 1}))
    runs = []

    def take_slot(txn):
        w = txn.get("workers", "w")
        runs.append(w["free"])
        if w["free"] < 1:
            return False
        txn.set("workers", "w", {"free": w["free"] - 1})
        return True

    store.before_commit = lambda: store.run(lambda t: t.set("workers", "w", {"free": 0}))
    assert store.run(take_slot) is False
    assert runs == [1, 0]
    assert store.get("workers", "w") == {"free": 0}


def test_a_new_matching_document_invalidates_a_query_read() -> None:
    store = MemoryStore()
    store.run(lambda t: t.set("jobs", "a", {"status": "queued", "parked_at": 5}))
    seen = []

    def head_of_queue(txn):
        rows = sorted(txn.query("jobs", [("status", "queued")]), key=lambda r: r[1]["parked_at"])
        seen.append(rows[0][0])
        txn.set("workers", "w", {"claimed": rows[0][0]})

    store.before_commit = lambda: store.run(lambda t: t.set("jobs", "z", {"status": "queued", "parked_at": 1}))
    store.run(head_of_queue)
    assert seen == ["a", "z"]
    assert store.get("workers", "w") == {"claimed": "z"}


def test_create_refuses_an_existing_document() -> None:
    store = MemoryStore()
    store.run(lambda t: t.create("requests", "r", {"job_id": "j1"}))
    with pytest.raises(Busy):
        store.run(lambda t: t.create("requests", "r", {"job_id": "j2"}), attempts=2)
    assert store.get("requests", "r") == {"job_id": "j1"}


def test_parallel_increments_are_not_lost(store) -> None:
    store.run(lambda t: t.set("accounts", "acct", {"active": 0}))

    def incr(txn):
        doc = txn.get("accounts", "acct")
        txn.set("accounts", "acct", {"active": doc["active"] + 1})

    outcomes: list[str] = []

    def worker() -> None:
        try:
            store.run(incr, attempts=50)
            outcomes.append("ok")
        except Busy:
            outcomes.append("busy")  # gave up cleanly under contention; must not have written

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(outcomes) == 6 and outcomes.count("ok") >= 1
    assert store.get("accounts", "acct") == {"active": outcomes.count("ok")}


def test_unknown_collections_are_refused(store) -> None:
    with pytest.raises(ValueError):
        store.get("job", "a")


def test_only_scalar_equality_queries_are_allowed() -> None:
    store = MemoryStore()
    for bad in ([("status", "<", 3)], [("status", ["a", "b"])], [("status",)]):
        with pytest.raises(ValueError):
            store.query("jobs", bad)


def test_firestore_documents_carry_an_expiry_the_service_never_sees() -> None:
    from datetime import UTC, datetime, timedelta
    from types import SimpleNamespace

    from scheduler.store import KEEP_DAYS, TTL_FIELD, _plain, _stamped

    doc = {"status": "queued"}
    kept = _stamped("jobs", doc)
    assert timedelta(days=KEEP_DAYS - 1) < kept[TTL_FIELD] - datetime.now(UTC) <= timedelta(days=KEEP_DAYS)
    assert doc == {"status": "queued"} and _plain(SimpleNamespace(to_dict=lambda: dict(kept))) == doc
    assert _stamped("fleet", doc) == doc  # the operator's pause must not expire
