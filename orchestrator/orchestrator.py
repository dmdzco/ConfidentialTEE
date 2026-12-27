#!/usr/bin/python3 -I
"""Carries files and messages for one job between the cloud and PID 1 of the worker VM.

This program is NOT trusted. PID 1 starts it as its own user, in a sandbox that shows neither the job nor the model, and gives it one end of
the control channel (`control.rs`). It holds no key: every input and result that passes here is encrypted, and PID 1 checks every artifact,
document and answer itself. The worst it can do is make the job fail.

What it is told, it reads from the VM's own metadata, never from `tee-env-*`: attestation refuses a VM whose environment was overridden.

  tl-job          one JSON object, see `JobSpec`
  tl-relay-token  the token for the broker's routes

In the job's folder in the bucket it reads `trust/*` and `inputs/*` and writes `outputs/*`. `outputs/status.json` says what it is doing, and
`outputs/done.json` is always its last write, also when the job failed. Its output goes nowhere, so these two are the only way to learn why.
Both hold fixed codes, counts and names of files, and nothing else.

Python's standard library only. Not covered here: the scheduler, which has no part in a job of one VM.
"""
from __future__ import annotations

import base64
import ctypes
import hashlib
import http.client
import json
import os
import re
import socket
import struct
import sys
import tempfile
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, fields
from pathlib import Path
from typing import IO, Any, Callable, Iterable, TypeVar
from urllib.parse import quote, urlsplit

T = TypeVar("T")

METADATA = "http://169.254.169.254/computeMetadata/v1/instance"
STORAGE = "https://storage.googleapis.com"
PINS_FILE = Path(__file__).with_name("closed-pins.json")

WIRE_VERSION = b"\x04"
MAX_FDS = 128
MAX_FRAME_BODY = 1024 * 1024
DOWNLOADS_AT_ONCE = 8
CHUNK = 1024 * 1024
ATTEMPTS = 5
HTTP_TIMEOUT_SECS = 60
MAX_JOB_SECS = 86_100  # as in `job.rs`
PR_SET_DUMPABLE = 4

TRUST_DOCS = ("roots-v1.json", "worker-policy.json", "worker-policy.rekor.json", "broker-release.json", "broker-release.rekor.json")

_NAME = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}")
_CODE = re.compile(r"[A-Za-z0-9_.: -]{1,100}")


class Stop(Exception):
    """The job cannot go on. Holds a fixed code, never data."""


def need(ok: object, code: str) -> None:
    if not ok:
        raise Stop(code)


# ---- What to do ------------------------------------------------------------------------------


@dataclass(frozen=True)
class JobSpec:
    """The attribute `tl-job`. A field that is missing, unknown or of another type is an error."""

    job_id: str
    batch_id: str
    attempt_id: str
    broker_url: str
    job_gcs_prefix: str
    artifacts_gcs_prefix: str
    bundle_names: list
    deadline_secs: int
    min_policy_version: int
    min_broker_release_version: int

    @classmethod
    def parse(cls, raw: bytes) -> JobSpec:
        try:
            doc = json.loads(raw)
            spec = cls(**doc)
        except (ValueError, TypeError):
            raise Stop("bad_job_spec") from None
        kinds = {"str": str, "int": int, "list": list}
        need(all(type(getattr(spec, f.name)) is kinds[str(f.type)] for f in fields(cls)), "bad_job_spec")
        names = [spec.job_id, spec.batch_id, spec.attempt_id, *spec.bundle_names]
        need(all(isinstance(name, str) and _NAME.fullmatch(name) for name in names), "bad_job_spec")
        need(0 < len(spec.bundle_names) <= MAX_FDS and spec.broker_url.startswith("http"), "bad_job_spec")
        # PID 1 refuses these too, but only after the downloads and, for the deadline, after the broker released the job's only grant.
        need(1 <= spec.deadline_secs <= MAX_JOB_SECS, "bad_job_spec")
        need(all(0 <= floor < 2**64 for floor in (spec.min_policy_version, spec.min_broker_release_version)), "bad_job_spec")
        for prefix in (spec.job_gcs_prefix, spec.artifacts_gcs_prefix):
            need(re.fullmatch(r"gs://[a-z0-9._-]+(/[A-Za-z0-9._/-]*)?", prefix), "bad_job_spec")
        return spec


@dataclass(frozen=True)
class Pin:
    """A file that PID 1 was compiled to accept: its name there, its object in the bucket, its size and hash."""

    name: str
    object: str
    size: int
    sha256: str


def read_pins(raw: bytes) -> list[Pin]:
    """The same files under the same names as `build.rs` makes of the same document, but without the document itself."""
    doc = json.loads(raw)
    code = doc["closed_code"]
    pins = [Pin("closed-code.tar", f"closed-code/{code['sha256']}.tar", code["size"], code["sha256"])]
    pins += [Pin(f"weights/{f['path']}", f"weights/{f['sha256']}", f["size"], f["sha256"]) for f in doc["weights"]["files"]]
    return pins


# ---- HTTP ------------------------------------------------------------------------------------


def request(method: str, url: str, headers: dict[str, str], body: Any = None) -> http.client.HTTPResponse:
    return urllib.request.urlopen(urllib.request.Request(url, data=body, headers=headers, method=method), timeout=HTTP_TIMEOUT_SECS)


def refusal(error: urllib.error.HTTPError) -> str:
    """The status, and the broker's own fixed code if it sent one."""
    try:
        code = json.loads(error.read(4096))["error"]
        return f"{error.code}_{code}" if _CODE.fullmatch(code) else str(error.code)
    except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException):
        return str(error.code)


def persist(what: str, work: Callable[[], T]) -> T:
    """Does `work`, again if the network or the server failed. A refusal is final. Every caller's work may be repeated safely."""
    for attempt in range(ATTEMPTS):
        if attempt:
            time.sleep(min(2**attempt, 15))
        try:
            return work()
        except urllib.error.HTTPError as e:
            with e:
                code = f"{what}_{refusal(e)}"
            if e.code < 500 and e.code not in (408, 429):
                break
        except (OSError, http.client.HTTPException):
            code = f"{what}_unreachable"
    raise Stop(code)


def metadata(path: str) -> bytes:
    def ask() -> bytes:
        with request("GET", f"{METADATA}/{path}", {"Metadata-Flavor": "Google"}) as answer:
            return answer.read()

    return persist("metadata", ask)


class Folder:
    """A folder of a bucket, reached as the VM's service account."""

    def __init__(self, prefix: str) -> None:
        self.bucket, _, folder = prefix.removeprefix("gs://").partition("/")
        self.folder = folder.rstrip("/") + "/" if folder.strip("/") else ""

    @staticmethod
    def _auth() -> dict[str, str]:
        # The metadata server keeps the token and renews it in time, so this need not.
        token = json.loads(metadata("service-accounts/default/token"))["access_token"]
        return {"Authorization": f"Bearer {token}", "Accept-Encoding": "identity"}

    def _open(self, name: str) -> http.client.HTTPResponse:
        path = quote(self.folder + name, safe="")
        return request("GET", f"{STORAGE}/storage/v1/b/{self.bucket}/o/{path}?alt=media", self._auth())

    def read(self, name: str) -> bytes:
        def get() -> bytes:
            with self._open(name) as answer:
                return answer.read()

        return persist("download", get)

    def fetch(self, name: str, size: int | None = None, sha256: str | None = None) -> IO[bytes]:
        """Downloads to a file that has no name any more and is open for reading only. With a size and hash, a broken copy is fetched again."""

        def get() -> IO[bytes]:
            path = ""
            try:
                with self._open(name) as answer, tempfile.NamedTemporaryFile(delete=False) as out:
                    path, digest = out.name, hashlib.sha256()
                    while data := answer.read(CHUNK):
                        digest.update(data)
                        out.write(data)
                    whole = size in (None, out.tell()) and sha256 in (None, digest.hexdigest())
                if not whole:
                    raise OSError("broken copy")
                return open(path, "rb")
            finally:
                if path:
                    os.unlink(path)

        return persist("download", get)

    def write(self, name: str, content: bytes | IO[bytes]) -> None:
        url = f"{STORAGE}/upload/storage/v1/b/{self.bucket}/o?uploadType=media&name={quote(self.folder + name, safe='')}"

        def put() -> None:
            size = len(content) if isinstance(content, bytes) else os.fstat(content.fileno()).st_size
            if not isinstance(content, bytes):
                content.seek(0)
            headers = {"Content-Type": "application/octet-stream", "Content-Length": str(size)}
            request("POST", url, self._auth() | headers, content).close()

        persist("upload", put)


class Broker:
    def __init__(self, url: str, relay_token: str) -> None:
        need(urlsplit(url).hostname, "bad_job_spec")
        self.url, self.headers = url.rstrip("/"), {"x-broker-relay-token": relay_token}

    def ask(self, method: str, path: str, body: bytes | None = None) -> bytes:
        def ask() -> bytes:
            with request(method, self.url + path, self.headers, body) as answer:
                return answer.read()

        return persist("broker", ask)


# ---- The control channel, v4 binary ----------------------------------------------------------


def blob(value: bytes | str) -> bytes:
    raw = value.encode() if isinstance(value, str) else value
    return struct.pack(">I", len(raw)) + raw


def texts(items: Iterable[str]) -> bytes:
    items = list(items)
    return struct.pack(">I", len(items)) + b"".join(map(blob, items))


def number(value: int) -> bytes:
    return struct.pack(">Q", value)


class Reader:
    """Reads one message, field by field."""

    def __init__(self, raw: bytes) -> None:
        self.rest = raw
        need(self.take(1) == WIRE_VERSION, "bad_message")

    def take(self, count: int) -> bytes:
        need(len(self.rest) >= count, "bad_message")
        head, self.rest = self.rest[:count], self.rest[count:]
        return head

    def count(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def blob(self) -> bytes:
        return self.take(self.count())

    def text(self) -> str:
        return self.blob().decode()

    def texts(self) -> list[str]:
        return [self.text() for _ in range(self.count())]


class Kernel:
    """PID 1, at the other end of the channel. It needs no time limit: when it ends, so does this process."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock

    def ask(self, step: str, fields: bytes, files: Iterable[IO[bytes]] = ()) -> tuple[bytes, list[IO[bytes]]]:
        """Sends one request and waits for its answer. Closes `files`, so that PID 1 alone decides how long their memory is held."""
        files, body = list(files), WIRE_VERSION + fields
        need(len(files) <= MAX_FDS and len(body) <= MAX_FRAME_BODY, f"{step}_too_large")
        frame = struct.pack(">HI", len(files), len(body)) + body
        try:
            sent = socket.send_fds(self.sock, [frame], [f.fileno() for f in files]) if files else 0
            self.sock.sendall(frame[sent:])
            for file in files:
                file.close()
            head, fds, _, _ = socket.recv_fds(self.sock, 6, MAX_FDS)
            answers = [os.fdopen(fd, "rb") for fd in fds]
            count, size = struct.unpack(">HI", head + self._receive(6 - len(head)) if head else self._receive(6))
            answer = Reader(self._receive(size))
        except OSError:
            raise Stop(f"{step}_channel_broken") from None
        need(count == len(answers), f"{step}_channel_broken")
        code, result = answer.text(), answer.blob()
        need(not code, f"{step}_{code}")
        return result, answers

    def _receive(self, size: int) -> bytes:
        data = b""
        while len(data) < size:
            part = self.sock.recv(size - len(data))
            need(part, "channel_closed")
            data += part
        return data


# ---- The job ---------------------------------------------------------------------------------


class Job:
    def __init__(self, kernel: Kernel, spec: JobSpec, relay_token: str) -> None:
        self.kernel, self.spec = kernel, spec
        self.broker = Broker(spec.broker_url, relay_token)
        self.folder, self.artifacts = Folder(spec.job_gcs_prefix), Folder(spec.artifacts_gcs_prefix)
        self.start = time.monotonic()
        self.done: dict[str, Any] = {"job_id": spec.job_id, "code": "", "members": []}

    def stage(self, name: str) -> None:
        status = {"stage": name, "seconds": int(time.monotonic() - self.start)}
        self.folder.write("outputs/status.json", json.dumps(status).encode())

    def run(self) -> None:
        spec, ask = self.spec, self.kernel.ask

        self.stage("downloading")
        raw_pins = PINS_FILE.read_bytes()
        pins = read_pins(raw_pins)
        manifest = tempfile.TemporaryFile()
        manifest.write(raw_pins)
        manifest.seek(0)
        with ThreadPoolExecutor(DOWNLOADS_AT_ONCE) as pool:
            files = list(pool.map(lambda pin: self.artifacts.fetch(pin.object, pin.size, pin.sha256), pins))

        self.stage("loading")
        names = ["runtime-manifest.json", *(pin.name for pin in pins)]
        nonce, _ = ask("load", texts(names), [manifest, *files])

        self.stage("attesting")
        docs = [self.folder.read(f"trust/{name}") for name in TRUST_DOCS]
        evidence = self.broker.ask("GET", f"/attest?nonce={nonce.hex()}")
        floor = number(spec.min_policy_version) + number(spec.min_broker_release_version)
        claim, _ = ask("attest", blob(spec.job_id) + b"".join(map(blob, docs)) + floor + blob(evidence))
        release = self.broker.ask("POST", "/release", claim)

        self.stage("running")
        bundles = [self.folder.fetch(f"inputs/{name}.bin") for name in spec.bundle_names]
        ids = blob(spec.batch_id) + blob(spec.attempt_id)
        inputs = blob(release) + blob(self.folder.read("inputs/manifest.bin")) + texts(spec.bundle_names)
        raw_reply, members = ask("run", ids + inputs + number(spec.deadline_secs), bundles)

        reply = Reader(raw_reply)
        code, self.done["wiped"] = reply.text(), reply.take(1) == b"\x01"
        # The scheduler reads this signature as Base64.
        self.done["slot_done_sig_b64"] = base64.b64encode(reply.blob()).decode()
        result, wrapped_keys, member_names = reply.blob(), reply.blob(), reply.texts()
        need(not code, f"job_{code}")
        need(len(member_names) == len(members) and all(map(_NAME.fullmatch, member_names)), "bad_reply")

        self.stage("uploading")
        for name, file in zip(member_names, members):
            self.folder.write(f"outputs/members/{name}", file)
        # The client checks the receipt, which the broker signed, and the token that this VM was released on.
        self.folder.write("outputs/receipt.bin", Reader(release).blob())
        self.folder.write("outputs/worker.jwt", worker_jwt(claim).encode())
        self.folder.write("outputs/manifest.bin", result)
        self.folder.write("outputs/wrapped_keys.bin", wrapped_keys)
        self.done["members"] = member_names


def worker_jwt(claim: bytes) -> str:
    """The token in a `ReleaseRequest`: after the job, the challenge, two public keys and two hashes."""
    reader = Reader(claim)
    reader.text(), reader.text(), reader.take(64), reader.text(), reader.text()
    return reader.text()


def fixed_code(error: Exception) -> str:
    """What may leave the VM about a failure: our own codes, or the name of an unexpected error's type. Never its text."""
    if isinstance(error, Stop) and _CODE.fullmatch(str(error)):
        return str(error)
    return f"unexpected_{type(error).__name__}"


def harden() -> None:
    """PID 1 made this process undumpable, but `execve` undoes that: another program of the same user could then read its memory."""
    if sys.platform == "linux":
        need(ctypes.CDLL(None).prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0, "prctl_dumpable_failed")


def main(channel: int) -> int:
    harden()
    # PID 1 ends the VM once this end is closed, so that comes after the last upload.
    with socket.socket(fileno=channel) as sock:
        spec = JobSpec.parse(metadata("attributes/tl-job"))
        job = Job(Kernel(sock), spec, metadata("attributes/tl-relay-token").decode())
        try:
            job.run()
        except Exception as error:  # noqa: BLE001  whatever it is, the client must learn that the job is over
            job.done["code"] = fixed_code(error)
        job.done["seconds"] = int(time.monotonic() - job.start)
        job.folder.write("outputs/done.json", json.dumps(job.done).encode())
    return 1 if job.done["code"] else 0


if __name__ == "__main__":
    sys.exit(main(int(sys.argv[1])))
