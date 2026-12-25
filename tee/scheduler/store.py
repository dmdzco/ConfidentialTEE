"""Small transactional document store: Firestore in production, an in-memory twin in tests.

Every scheduler handler is one ``Store.run(fn)`` call. ``fn`` receives a ``Txn``, does all its reads
first and then its writes (Firestore's rule, enforced here too), and must have no side effects: it may
run more than once when another writer commits first. External calls (broker, Compute Engine) happen
after ``run`` returns, never inside ``fn``.
"""

from __future__ import annotations

import copy
import threading
from collections.abc import Callable, Iterable
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol, TypeVar

T = TypeVar("T")
Doc = dict[str, Any]
Where = tuple[str, Any]  # (field, value): equality only, so Firestore needs no composite index

COLLECTIONS = ("jobs", "requests", "workers", "batches", "accounts", "fleet")
KEEP_DAYS = 45  # Firestore deletes a document this long after its last write; results live 30 days
TTL_FIELD = "ttl_at"  # the TTL policy's field (firestore.tf); written and removed here, never seen by the service


class Conflict(Exception):
    """Another writer committed first; ``Store.run`` retries."""


class Busy(Exception):
    """Retries ran out. Handlers map this to HTTP 503 with Retry-After."""


class Txn(Protocol):
    def get(self, coll: str, doc_id: str) -> Doc | None: ...
    def query(self, coll: str, where: Iterable[Where] = ()) -> list[tuple[str, Doc]]: ...
    def set(self, coll: str, doc_id: str, data: Doc) -> None: ...
    def create(self, coll: str, doc_id: str, data: Doc) -> None: ...
    def delete(self, coll: str, doc_id: str) -> None: ...


class Store(Protocol):
    def run(self, fn: Callable[[Txn], T], *, attempts: int = 8) -> T: ...
    def get(self, coll: str, doc_id: str) -> Doc | None: ...
    def query(self, coll: str, where: Iterable[Where] = ()) -> list[tuple[str, Doc]]: ...


def _check_coll(coll: str) -> None:
    if coll not in COLLECTIONS:
        raise ValueError(f"unknown collection {coll!r}")


def _check_where(where: Iterable[Where]) -> tuple[Where, ...]:
    out = tuple(where)
    for item in out:
        if len(item) != 2 or not isinstance(item[0], str) or isinstance(item[1], (list, dict, tuple, set)):
            raise ValueError(f"store queries take (field, scalar) equality pairs only, got {item!r}")
    return out


def _matches(doc: Doc, where: Iterable[Where]) -> bool:
    return all(field in doc and doc[field] == value for field, value in where)


class MemoryStore:
    """Optimistic transactions with the same visible semantics as Firestore, for tests."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._docs: dict[tuple[str, str], tuple[int, Doc]] = {}
        self._clock = 0
        self.commits = 0
        self.conflicts = 0
        self.before_commit: Callable[[], None] | None = None  # test hook: interleave a competing writer

    def run(self, fn: Callable[[Txn], T], *, attempts: int = 8) -> T:
        for _ in range(max(1, attempts)):
            txn = _MemoryTxn(self)
            result = fn(txn)
            hook, self.before_commit = self.before_commit, None
            if hook is not None:
                hook()
            try:
                self._commit(txn)
                return result
            except Conflict:
                self.conflicts += 1
        raise Busy("store contention")

    def _commit(self, txn: _MemoryTxn) -> None:
        with self._lock:
            for key, version in txn.read_versions.items():
                if self._version(key) != version:
                    raise Conflict(key)
            for (coll, where), seen in txn.queries:
                if self._query_versions(coll, where) != seen:
                    raise Conflict(coll)
            for key, (kind, _data) in txn.writes.items():
                if kind == "create" and key in self._docs:
                    raise Conflict(key)
            for key, (kind, data) in txn.writes.items():
                if kind == "delete":
                    self._docs.pop(key, None)
                else:
                    self._clock += 1
                    self._docs[key] = (self._clock, copy.deepcopy(data))
            self.commits += 1

    def _version(self, key: tuple[str, str]) -> int:
        entry = self._docs.get(key)
        return entry[0] if entry else 0

    def _query_versions(self, coll: str, where: tuple[Where, ...]) -> list[tuple[str, int]]:
        return [(doc_id, self._version((coll, doc_id))) for doc_id, _ in self._select(coll, where)]

    def _select(self, coll: str, where: Iterable[Where]) -> list[tuple[str, Doc]]:
        with self._lock:
            rows = [(k[1], v[1]) for k, v in self._docs.items() if k[0] == coll and _matches(v[1], where)]
        rows.sort(key=lambda r: r[0])
        return rows

    def get(self, coll: str, doc_id: str) -> Doc | None:
        _check_coll(coll)
        with self._lock:
            entry = self._docs.get((coll, doc_id))
            return copy.deepcopy(entry[1]) if entry else None

    def query(self, coll: str, where: Iterable[Where] = ()) -> list[tuple[str, Doc]]:
        _check_coll(coll)
        return [(i, copy.deepcopy(d)) for i, d in self._select(coll, _check_where(where))]


class _MemoryTxn:
    def __init__(self, store: MemoryStore) -> None:
        self._store = store
        self.read_versions: dict[tuple[str, str], int] = {}
        self.queries: list[tuple[tuple[str, tuple[Where, ...]], list[tuple[str, int]]]] = []
        self.writes: dict[tuple[str, str], tuple[str, Doc | None]] = {}

    def _before_read(self) -> None:
        if self.writes:
            raise RuntimeError("transaction read after write")

    def get(self, coll: str, doc_id: str) -> Doc | None:
        _check_coll(coll)
        self._before_read()
        key = (coll, doc_id)
        with self._store._lock:
            entry = self._store._docs.get(key)
            self.read_versions.setdefault(key, entry[0] if entry else 0)
            return copy.deepcopy(entry[1]) if entry else None

    def query(self, coll: str, where: Iterable[Where] = ()) -> list[tuple[str, Doc]]:
        _check_coll(coll)
        self._before_read()
        where_t = _check_where(where)
        with self._store._lock:
            rows = self._store._select(coll, where_t)
            self.queries.append(((coll, where_t), [(i, self._store._version((coll, i))) for i, _ in rows]))
            return [(i, copy.deepcopy(d)) for i, d in rows]

    def set(self, coll: str, doc_id: str, data: Doc) -> None:
        _check_coll(coll)
        self.writes[(coll, doc_id)] = ("set", copy.deepcopy(data))

    def create(self, coll: str, doc_id: str, data: Doc) -> None:
        _check_coll(coll)
        self.writes[(coll, doc_id)] = ("create", copy.deepcopy(data))

    def delete(self, coll: str, doc_id: str) -> None:
        _check_coll(coll)
        self.writes[(coll, doc_id)] = ("delete", None)


def _stamped(coll: str, data: Doc) -> Doc:
    if coll == "fleet":  # one document, and it holds the operator's pause: it must never expire
        return data
    return {**data, TTL_FIELD: datetime.now(UTC) + timedelta(days=KEEP_DAYS)}


def _plain(snap: Any) -> Doc:
    doc = snap.to_dict()
    doc.pop(TTL_FIELD, None)
    return doc


class FirestoreStore:
    """Production backend. Collections are prefixed so beta and production can share a project."""

    def __init__(self, client: Any, prefix: str = "rs_") -> None:
        self._db = client
        self._prefix = prefix

    def _ref(self, coll: str, doc_id: str) -> Any:
        _check_coll(coll)
        return self._db.collection(self._prefix + coll).document(doc_id)

    def _q(self, coll: str, where: Iterable[Where]) -> Any:
        from google.cloud.firestore_v1.base_query import FieldFilter

        _check_coll(coll)
        q = self._db.collection(self._prefix + coll)
        for field, value in _check_where(where):
            q = q.where(filter=FieldFilter(field, "==", value))
        return q

    def run(self, fn: Callable[[Txn], T], *, attempts: int = 8) -> T:
        from google.api_core import exceptions as gexc
        from google.cloud import firestore

        box: list[T] = []

        @firestore.transactional
        def body(transaction: Any) -> None:
            box.clear()
            box.append(fn(_FirestoreTxn(self, transaction)))

        try:
            body(self._db.transaction(max_attempts=max(1, attempts)))
        except (gexc.Aborted, gexc.Conflict, gexc.AlreadyExists, ValueError) as exc:
            if isinstance(exc, ValueError) and "attempts" not in str(exc).lower():
                raise
            raise Busy("store contention") from exc
        return box[0]

    def get(self, coll: str, doc_id: str) -> Doc | None:
        snap = self._ref(coll, doc_id).get()
        return _plain(snap) if snap.exists else None

    def query(self, coll: str, where: Iterable[Where] = ()) -> list[tuple[str, Doc]]:
        return sorted(((s.id, _plain(s)) for s in self._q(coll, where).stream()), key=lambda r: r[0])


class _FirestoreTxn:
    def __init__(self, store: FirestoreStore, transaction: Any) -> None:
        self._s = store
        self._t = transaction

    def get(self, coll: str, doc_id: str) -> Doc | None:
        snap = self._s._ref(coll, doc_id).get(transaction=self._t)
        return _plain(snap) if snap.exists else None

    def query(self, coll: str, where: Iterable[Where] = ()) -> list[tuple[str, Doc]]:
        rows = self._s._q(coll, where).get(transaction=self._t)
        return sorted(((s.id, _plain(s)) for s in rows), key=lambda r: r[0])

    def set(self, coll: str, doc_id: str, data: Doc) -> None:
        self._t.set(self._s._ref(coll, doc_id), _stamped(coll, data))

    def create(self, coll: str, doc_id: str, data: Doc) -> None:
        self._t.create(self._s._ref(coll, doc_id), _stamped(coll, data))

    def delete(self, coll: str, doc_id: str) -> None:
        self._t.delete(self._s._ref(coll, doc_id))
