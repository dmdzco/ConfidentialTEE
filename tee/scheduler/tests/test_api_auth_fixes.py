"""Client-route behaviour: solo grants, upload cleanup, concurrent park retries, the full queue,
account pruning, and the small config, storage and health changes."""

from __future__ import annotations

import base64
import hashlib
import inspect
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qsl, quote, unquote, urlsplit

import google_crc32c
import pytest
from fastapi.testclient import TestClient
from google.api_core.exceptions import NotFound, PreconditionFailed, ServiceUnavailable
from google.auth.credentials import AnonymousCredentials
from google.cloud import storage
from google.cloud.storage import Bucket

from scheduler.app import create_app
from scheduler.blobs import BlobExists, GcsBlobs, MemoryBlobs, put_once
from scheduler.broker import BrokerError
from scheduler.config import FAILURE_CODES, STANDARD_GRANT_MODE, Settings
from scheduler.core import day
from scheduler.store import MemoryStore

NOW = 2_000_000_000
DAY = 86_400
A = {"Authorization": "Bearer A"}


class Broker:
    """Accepts every grant. ``on_park`` runs first and may raise; ``tenants`` is the ack's ``max_tenants``."""

    def __init__(self) -> None:
        self.calls, self.tenants, self.on_park = 0, 4, None

    def park(self, challenge_id: str, sealed: str, aad_json: str) -> dict[str, Any]:
        self.calls += 1
        if self.on_park:
            self.on_park()
        aad = json.loads(aad_json)
        return {"ack": {"grant_id": aad["grant_id"], "cobatch": {"mode": STANDARD_GRANT_MODE, "max_tenants": self.tenants}},
                "signature_b64": "sig"}


class Blobs(MemoryBlobs):
    """Counts calls. ``after_create`` runs once, between an upload's write and its commit."""

    def __init__(self) -> None:
        super().__init__()
        self.calls: list[str] = []
        self.after_create = None
        self.delete_error: Exception | None = None

    def create(self, name: str, data: bytes) -> None:
        self.calls.append("create")
        super().create(name, data)
        hook, self.after_create = self.after_create, None
        if hook:
            hook()

    def same(self, name: str, data: bytes) -> bool:
        self.calls.append("same")
        return super().same(name, data)

    def delete(self, name: str) -> None:
        self.calls.append("delete")
        if self.delete_error:
            raise self.delete_error
        super().delete(name)


def make(**settings: Any) -> SimpleNamespace:
    store, broker, bundles = MemoryStore(), Broker(), Blobs()
    app = create_app(Settings(**settings), store=store, bundles=bundles, results=MemoryBlobs(), broker=broker,
                     launcher=None, client_verifier=SimpleNamespace(verify=lambda token: token), worker_verifier=None,
                     clock=lambda: NOW)
    return SimpleNamespace(app=app, store=store, broker=broker, bundles=bundles,
                           http=TestClient(app, raise_server_exceptions=False))


@pytest.fixture(autouse=True)
def no_launches(monkeypatch) -> list[bool]:
    seen: list[bool] = []
    monkeypatch.setattr("scheduler.reconcile.reconcile_quietly", lambda ctx, **kw: seen.append(True))
    return seen


def put(store: MemoryStore, coll: str, doc_id: str, doc: dict[str, Any]) -> None:
    store.run(lambda t: t.set(coll, doc_id, doc))


def patch(store: MemoryStore, jid: str, **changes: Any) -> None:
    put(store, "jobs", jid, {**store.get("jobs", jid), **changes})


def queued_job(store: MemoryStore, jid: str = "j", account: str = "A", **extra: Any) -> None:
    put(store, "jobs", jid, {"job_id": jid, "account_id": account, "tenant_id": account, "status": "queued",
                             "bundle_ids": ["b1", "b2"], "uploaded": {}, "created_at": NOW, "last_activity_at": NOW,
                             "bundles_purged": False, **extra})


def upload(env: SimpleNamespace, data: bytes, bundle: str = "b1") -> tuple[int, Any]:
    r = env.http.put(f"/v1/teegen/jobs/j/bundles/{bundle}", headers=A, content=data)
    return r.status_code, r.json().get("detail")


NAME = "jobs/j/bundles/b1.bin"
# Two inputs with one MD5 and one size (Wang and others, 2004). They differ in six bytes.
TWIN = bytes.fromhex(
    "d131dd02c5e6eec4693d9a0698aff95c2fcab58712467eab4004583eb8fb7f8955ad340609f4b30283e488832571415a085125e8f7cdc99fd91dbdf280373c5b"
    "d8823e3156348f5bae6dacd436c919c6dd53e2b487da03fd02396306d248cda0e99f33420f577ee8ce54b67080a80d1ec69821bcb6a8839396f9652b6ff72a70")
OTHER_TWIN = bytes(b ^ 0x80 if i in (19, 45, 59, 83, 109, 123) else b for i, b in enumerate(TWIN))


# ---- solo grants ------------------------------------------------------------------------------------


def park(env: SimpleNamespace, tenants: Any = 4) -> Any:
    cobatch = {"mode": STANDARD_GRANT_MODE} if tenants is None else {"mode": STANDARD_GRANT_MODE, "max_tenants": tenants}
    aad = json.dumps({"aad_version": "tl.park-aad/v2", "job_id": "j", "grant_id": "g", "tenant_id": "A", "cobatch": cobatch})
    return env.http.post("/v1/teegen/jobs/j/broker-park", headers=A,
                         json={"grant_id": "g", "challenge_id": "c", "sealed_grant_b64": "s", "aad_json": aad})


@pytest.mark.parametrize(("tenants", "status", "detail"), [
    (1, 403, "solo_mode_unavailable"), (0, 403, "solo_mode_unavailable"), (None, 400, "invalid_park_aad"),
    ("4", 400, "invalid_park_aad"), (True, 400, "invalid_park_aad"), (17, 400, "invalid_park_aad")])
def test_a_shared_grant_for_one_person_is_refused_before_the_broker(tenants, status, detail) -> None:
    env = make()
    queued_job(env.store, bundle_ids=[])
    r = park(env, tenants)
    assert (r.status_code, r.json()["detail"]) == (status, detail)
    assert env.broker.calls == 0


def test_a_one_person_deployment_takes_a_one_person_grant() -> None:
    env = make(members_per_generation=1, slots_per_worker=1)
    env.broker.tenants = 1
    queued_job(env.store, bundle_ids=[])
    assert park(env, 1).status_code == 200


def test_a_broker_ack_for_one_person_clears_the_park() -> None:
    env = make()
    env.broker.tenants = 1
    queued_job(env.store, bundle_ids=[])
    r = park(env)
    assert (r.status_code, r.json()["detail"]) == (409, "cobatch_mode_mismatch")
    job = env.store.get("jobs", "j")
    assert job["status"] == "queued" and job["park_request_sha256"] is None


# ---- concurrent identical park retries ----------------------------------------------------------------


@pytest.mark.parametrize("second_broker_answer", ["ack", "409"])
def test_a_park_retry_that_overtakes_the_first_gets_the_same_ack(no_launches, second_broker_answer) -> None:
    env = make()
    queued_job(env.store, bundle_ids=[])
    inner: list[Any] = []

    def overtake() -> None:  # while the first request waits for the broker, the retry runs to the end
        env.broker.on_park = None
        inner.append(park(env))
        if second_broker_answer == "409":
            raise BrokerError(409, "challenge_unknown_or_used")

    env.broker.on_park = overtake
    outer = park(env)
    assert outer.status_code == inner[0].status_code == 200
    assert outer.json() == inner[0].json()
    assert no_launches == [True]  # only the request that parked the job asks for a worker


def test_a_park_commits_after_a_refused_copy_cleared_the_pending_request() -> None:
    env = make()
    queued_job(env.store, bundle_ids=[])
    env.broker.on_park = lambda: patch(env.store, "j", park_request_sha256=None)
    r = park(env)
    assert r.status_code == 200, r.text
    assert env.store.get("jobs", "j")["park_request_sha256"]


# ---- uploads ----------------------------------------------------------------------------------------


def test_an_upload_over_the_declared_size_is_refused_before_storage_and_can_be_retried_smaller() -> None:
    env = make()
    queued_job(env.store, declared_total_bytes=4)
    assert upload(env, b"12345") == (413, "input_exceeds_max_bytes")
    assert env.bundles.calls == []
    assert upload(env, b"1234") == (200, None)


def test_an_identical_retry_of_a_recorded_bundle_needs_no_storage_call() -> None:
    env = make()
    queued_job(env.store)
    assert upload(env, b"data") == (200, None)
    env.bundles.calls.clear()
    assert upload(env, b"data") == (200, None)
    assert upload(env, b"else") == (409, "bundle_conflict")
    assert env.bundles.calls == []


def test_a_retry_after_a_lost_commit_compares_the_stored_object() -> None:
    env = make()
    queued_job(env.store)
    env.bundles.objects[NAME] = b"data"
    assert upload(env, b"else") == (409, "bundle_conflict")
    assert upload(env, b"data") == (200, None)


def test_an_object_whose_commit_overshoots_the_budget_is_deleted() -> None:
    env = make()
    queued_job(env.store, declared_total_bytes=6)
    env.bundles.after_create = lambda: patch(env.store, "j", uploaded={"b2": {"sha256": "x", "bytes": 4}})
    assert upload(env, b"1234") == (413, "input_exceeds_max_bytes")
    assert NAME not in env.bundles.objects
    assert upload(env, b"12") == (200, None)


@pytest.mark.parametrize("cloud", [False, True])
def test_a_refused_upload_does_not_delete_a_recorded_bundle_whose_name_starts_the_same_way(cloud) -> None:
    env = make()
    if cloud:
        env.bundles = env.app.state.ctx.bundles = GcsBlobs(CloudBucket())
    queued_job(env.store, bundle_ids=["b1", "b1.bin"], declared_total_bytes=6)
    real = env.bundles.create

    def create(name: str, data: bytes) -> None:  # the other bundle is recorded while this one is being written
        real(name, data)
        env.bundles.create = real
        assert upload(env, b"1234", "b1.bin") == (200, None)

    env.bundles.create = create
    assert upload(env, b"1234") == (413, "input_exceeds_max_bytes")
    assert env.bundles.list_prefix("jobs/j/") == {"jobs/j/bundles/b1.bin.bin": 4}
    assert upload(env, b"12") == (200, None)
    assert park(env).status_code == 200


# ---- the stored objects are checked before the park ---------------------------------------------------


@pytest.mark.parametrize("lost", [lambda o: o.pop(NAME), lambda o: o.update({NAME: b"dat"}), lambda o: o.clear()])
def test_a_build_whose_objects_are_not_all_there_is_not_parked(no_launches, lost) -> None:
    env = make()
    queued_job(env.store)
    assert upload(env, b"data") == upload(env, b"more", "b2") == (200, None)
    lost(env.bundles.objects)
    r = park(env)
    assert (r.status_code, r.json()["detail"]) == (409, "bundles_incomplete")
    assert env.broker.calls == 0 and no_launches == [] and env.store.get("jobs", "j")["status"] == "queued"


def test_a_bundle_that_was_never_sent_keeps_the_build_from_being_parked() -> None:
    env = make()
    queued_job(env.store)
    assert upload(env, b"data") == (200, None)
    env.bundles.create("jobs/j/bundles/b2.bin", b"")  # written, but its upload was never recorded
    r = park(env)
    assert (r.status_code, r.json()["detail"], env.broker.calls) == (409, "bundles_incomplete", 0)


def test_a_park_during_a_storage_outage_can_be_sent_again(monkeypatch) -> None:
    env = make()
    queued_job(env.store, bundle_ids=["b1"])
    assert upload(env, b"") == (200, None)  # an empty bundle is a bundle
    with monkeypatch.context() as m:
        m.setattr(env.bundles, "list_prefix", lambda prefix: (_ for _ in ()).throw(ServiceUnavailable("down")))
        r = park(env)
        assert (r.status_code, r.json()["detail"], env.broker.calls) == (503, "storage_unavailable", 0)
    first = park(env)
    assert first.status_code == 200
    monkeypatch.setattr(env.bundles, "list_prefix", None)
    assert park(env).json() == first.json()  # a parked build's repeated request needs no storage


@pytest.mark.parametrize("delete_fails", [False, True])
def test_an_upload_that_loses_to_the_end_of_its_job_leaves_no_object_behind_for_good(delete_fails) -> None:
    env = make()
    queued_job(env.store)

    def fail_and_purge() -> None:
        patch(env.store, "j", status="failed", bundles_purged=True)
        if delete_fails:
            env.bundles.delete_error = RuntimeError("storage down")

    env.bundles.after_create = fail_and_purge
    assert upload(env, b"data") == (409, "cannot upload bundle in status failed")
    assert (NAME in env.bundles.objects) is delete_fails
    assert env.store.get("jobs", "j")["bundles_purged"] is (not delete_fails)  # False: the tick purges it


@pytest.mark.parametrize(("first", "answer"), [(b"data", (200, None)), (b"date", (409, "bundle_conflict"))])
def test_an_upload_does_not_replace_what_was_recorded_while_it_was_written(first, answer) -> None:
    env = make()
    queued_job(env.store)
    recorded = {"b1": {"sha256": hashlib.sha256(first).hexdigest(), "bytes": 4}}
    env.bundles.after_create = lambda: patch(env.store, "j", uploaded=recorded)
    assert upload(env, b"data") == answer
    assert env.store.get("jobs", "j")["uploaded"] == recorded and NAME in env.bundles.objects


def test_an_upload_that_loses_to_park_keeps_the_object() -> None:
    env = make()
    queued_job(env.store)
    env.bundles.after_create = lambda: patch(env.store, "j", status="parked")
    assert upload(env, b"data") == (409, "cannot upload bundle in status parked")
    assert env.bundles.objects[NAME] == b"data"


class CloudBucket(Bucket):
    """Google's own bucket class over a dict: create-only writes, sizes, MD5s, metadata and prefix listings as in Cloud Storage.
    ``cloud`` checks that it behaves like the real client."""

    def __init__(self) -> None:
        super().__init__(client=None, name="bundles")
        self.objects: dict[str, bytes] = {}
        self.notes: dict[str, dict[str, str] | None] = {}  # each object's metadata
        self.downloads: list[str] = []

    def blob(self, name: str) -> CloudObject:
        return CloudObject(self, name)

    def list_blobs(self, prefix: str) -> list[CloudObject]:
        found = [CloudObject(self, name) for name in sorted(self.objects) if name.startswith(prefix)]
        for blob in found:
            blob.reload()
        return found

    def delete_blob(self, name: str, **_: Any) -> None:
        if self.objects.pop(name, None) is None:
            raise NotFound(name)
        self.notes.pop(name, None)


class CloudObject:
    """It knows nothing about the stored object before ``reload``."""

    generation = 1

    def __init__(self, bucket: CloudBucket, name: str) -> None:
        self.bucket, self.name, self.size, self.md5_hash, self.metadata = bucket, name, None, None, None

    def reload(self) -> None:
        if self.name not in self.bucket.objects:
            raise NotFound(self.name)
        data = self.bucket.objects[self.name]
        self.size, self.md5_hash = len(data), base64.b64encode(hashlib.md5(data).digest()).decode()
        self.metadata = self.bucket.notes[self.name]

    def upload_from_string(self, data: bytes, *, if_generation_match: int, **_: Any) -> None:
        if self.name in self.bucket.objects:
            raise PreconditionFailed(self.name)
        self.bucket.objects[self.name], self.bucket.notes[self.name] = data, self.metadata

    def download_as_bytes(self) -> bytes:
        self.reload()
        self.bucket.downloads.append(self.name)
        return self.bucket.objects[self.name]

    def delete(self) -> None:
        self.bucket.delete_blob(self.name)


class StorageServer(BaseHTTPRequestHandler):
    """The calls of Cloud Storage's JSON API that ``GcsBlobs`` makes. It answers from a ``CloudBucket``."""

    def _answer(self, status: int, body: bytes | dict[str, Any] = b"", **headers: str) -> None:
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        for key, value in {"Content-Type": "application/json", "Content-Length": str(len(raw)), **headers}.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(raw)

    def _call(self) -> None:
        cloud: CloudBucket = self.server.cloud  # type: ignore[attr-defined]
        url = urlsplit(self.path)
        query, (_, objects, name) = dict(parse_qsl(url.query)), url.path.partition("/b/bundles/o")
        name, sent = unquote(name.lstrip("/")), self.rfile.read(int(self.headers.get("Content-Length") or 0))

        def about(blob: CloudObject) -> dict[str, Any]:
            blob.reload()
            crc = base64.b64encode(google_crc32c.Checksum(cloud.objects[blob.name]).digest()).decode()  # the client checks it
            return {"name": blob.name, "bucket": "bundles", "generation": "1", "size": str(blob.size), "md5Hash": blob.md5_hash,
                    "crc32c": crc, **({"metadata": blob.metadata} if blob.metadata else {})}

        def store(doc: dict[str, Any], data: bytes) -> None:
            blob = cloud.blob(doc["name"])
            blob.metadata = doc.get("metadata")
            blob.upload_from_string(data, if_generation_match=int(query["ifGenerationMatch"]))
            self._answer(200, about(blob))

        try:
            if not objects:  # the client asks for the bucket itself, for its traces; the scheduler's account may not read that
                self._answer(403)
            elif query.get("uploadType") == "multipart":  # the description of the object, then its bytes, in one request
                mark = b"--" + self.headers.get_param("boundary").encode()
                doc, data = (part.split(b"\r\n\r\n", 1)[1][:-2] for part in sent.split(mark)[1:3])
                store(json.loads(doc), data)
            elif self.command == "POST":  # a file over 8 MB: the description first ...
                self._answer(200, Location=f"http://{self.headers['Host']}{self.path}&doc={quote(sent)}")
            elif self.command == "PUT":  # ... and then the bytes
                store(json.loads(query["doc"]), sent)
            elif self.command == "DELETE":
                cloud.delete_blob(name)
                self._answer(204)
            elif not name:
                self._answer(200, {"items": [about(b) for b in cloud.list_blobs(query.get("prefix", ""))]})
            elif query.get("alt") == "media":
                self._answer(200, cloud.blob(name).download_as_bytes(), **{"Content-Type": "application/octet-stream"})
            else:
                self._answer(200, about(cloud.blob(name)))
        except (NotFound, PreconditionFailed) as exc:
            self._answer(int(exc.code), {"error": {"message": "no"}})

    do_GET = do_POST = do_PUT = do_DELETE = _call

    def log_message(self, *_: Any) -> None:
        pass


@pytest.fixture(params=["the fake", "the real client"])
def cloud(request) -> Any:
    """(what is stored, a bucket to reach it): the fake itself, or Google's own client talking HTTP to a server over the fake."""
    stored = CloudBucket()
    if request.param == "the fake":
        yield stored, stored
        return
    server = ThreadingHTTPServer(("127.0.0.1", 0), StorageServer)
    server.cloud = stored  # type: ignore[attr-defined]
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    with storage.Client(project="p", credentials=AnonymousCredentials(),
                        client_options={"api_endpoint": f"http://127.0.0.1:{server.server_port}"}) as client:
        yield stored, client.bucket("bundles")
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize("make_blobs", [lambda cloud: MemoryBlobs(), lambda cloud: GcsBlobs(cloud[1])])
def test_delete_takes_one_object_and_delete_prefix_a_folder(cloud, make_blobs) -> None:
    blobs = make_blobs(cloud)
    for name in ("j/a.bin", "j/a.bin.bin", "j/b.bin", "k/a.bin"):
        blobs.create(name, b"x")
    blobs.delete("j/a.bin")
    blobs.delete("j/a.bin")  # already gone: no error
    assert blobs.list_prefix("") == {"j/a.bin.bin": 1, "j/b.bin": 1, "k/a.bin": 1}
    assert blobs.delete_prefix("j/") == 2 and blobs.delete_prefix("j/") == 0
    assert blobs.list_prefix("") == {"k/a.bin": 1}


def test_only_an_object_that_is_not_there_may_pass_a_delete(monkeypatch) -> None:
    """What an outage leaves behind must be deleted later."""
    monkeypatch.setattr(CloudBucket, "delete_blob", lambda *_, **__: (_ for _ in ()).throw(ServiceUnavailable("down")))
    blobs = GcsBlobs(CloudBucket())
    blobs.create("j/a.bin", b"x")
    for delete in (blobs.delete, blobs.delete_prefix):
        with pytest.raises(ServiceUnavailable):
            delete("j/a.bin")


@pytest.mark.parametrize("rest", [b"", b"x" * (9 << 20)])  # over 8 MB the client uploads in two steps; the MD5s stay the same
def test_gcs_compares_by_the_sha256_kept_with_the_object_without_downloading(cloud, rest) -> None:
    stored, bucket = cloud
    blobs, data, twin = GcsBlobs(bucket), TWIN + rest, OTHER_TWIN + rest
    assert hashlib.md5(data).digest() == hashlib.md5(twin).digest() and data != twin
    put_once(blobs, "n", data)
    assert stored.objects == {"n": data} and stored.notes == {"n": {"sha256": hashlib.sha256(data).hexdigest()}}
    put_once(blobs, "n", data)  # a retried upload
    for other in (twin, data[:-1] + b"!", data + b"!", b""):
        assert not blobs.same("n", other)
        with pytest.raises(BlobExists):
            put_once(blobs, "n", other)
    assert blobs.same("n", data) and not blobs.same("absent", data)
    assert stored.objects == {"n": data} and stored.downloads == []


def test_gcs_compares_an_object_of_the_version_before_by_its_bytes(cloud) -> None:
    """That version stored no SHA-256. Both may serve at once while a new one is rolled out."""
    stored, bucket = cloud
    bucket.blob("n").upload_from_string(TWIN, content_type="application/octet-stream", if_generation_match=0)
    assert stored.notes == {"n": None}
    blobs = GcsBlobs(bucket)
    put_once(blobs, "n", TWIN)
    with pytest.raises(BlobExists):
        put_once(blobs, "n", OTHER_TWIN)
    assert stored.downloads == ["n", "n"]
    assert not blobs.same("n", b"short") and len(stored.downloads) == 2  # another size needs no download


def test_list_prefix_gives_sizes_by_name() -> None:
    memory = MemoryBlobs()
    for name, data in (("a/1", b"x"), ("a/2", b"xyz"), ("b/1", b"")):
        memory.create(name, data)
    assert memory.list_prefix("a/") == {"a/1": 1, "a/2": 3}
    listed = [SimpleNamespace(name="a/1", size=1), SimpleNamespace(name="a/2", size=None)]
    gcs = GcsBlobs(SimpleNamespace(list_blobs=lambda prefix: listed if prefix == "a/" else []))
    assert gcs.list_prefix("a/") == {"a/1": 1, "a/2": 0}


# ---- create -----------------------------------------------------------------------------------------


def create(env: SimpleNamespace, request_id: str | None = None) -> Any:
    body = {"tenant_id": "A", "seq": 1, "input_manifest_sha256": "a" * 64, "bundle_ids": ["b1"], "client_nonce_b64": "n",
            "client_request_id": request_id}
    return env.http.post("/v1/teegen/jobs", headers=A, json=body)


def test_a_retried_create_gets_its_job_back_from_a_full_queue() -> None:
    env = make(max_queued_jobs=1)
    first = create(env, "req-1")
    assert first.status_code == 201, first.text
    again = create(env, "req-1")
    assert (again.status_code, again.json()["job_id"]) == (201, first.json()["job_id"])
    assert create(env, "req-2").json()["detail"] == "queue_full"
    assert create(env).json()["detail"] == "queue_full"


@pytest.mark.parametrize(("account", "status"), [("A", 201), ("B", 429)])
def test_only_this_accounts_own_stale_job_leaves_room_in_a_full_queue(account, status) -> None:
    env = make(max_queued_jobs=1)
    queued_job(env.store, "old", account, last_activity_at=NOW - 3600)
    put(env.store, "accounts", account, {"active": ["old"], "charged": {}})
    assert create(env).status_code == status


def test_create_prunes_account_days_older_than_two() -> None:
    env = make()
    days = {day(NOW - n * DAY): [f"j{n}"] for n in (0, 1, 2, 3, 30)}
    put(env.store, "accounts", "A", {"active": [], "charged": dict(days), "gpu_jobs": dict(days), "created": dict.fromkeys(days, 5)})
    assert create(env).status_code == 201
    kept = {day(NOW - n * DAY) for n in (0, 1, 2)}
    acct = env.store.get("accounts", "A")
    assert set(acct["charged"]) == set(acct["gpu_jobs"]) == set(acct["created"]) == kept


# ---- config and health ------------------------------------------------------------------------------


def test_upload_failure_is_a_known_failure_code() -> None:
    assert "worker_upload_failed" in FAILURE_CODES


def test_rolling_sharing_takes_the_whole_generation() -> None:
    for members in (0, 16):
        Settings(rolling=True, members_per_generation=members).validate()
    with pytest.raises(ValueError, match="members_per_generation"):
        Settings(rolling=True, members_per_generation=8).validate()


def test_health_runs_on_the_event_loop() -> None:
    env = make()
    endpoints = [r.endpoint for r in env.app.routes if getattr(r, "path", "") in ("/health", "/healthz")]
    assert len(endpoints) == 2 and all(inspect.iscoroutinefunction(e) for e in endpoints)
    assert env.http.get("/healthz").json() == {"status": "ok"}
