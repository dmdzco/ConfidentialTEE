"""Tests of orchestrator.py against a local server that plays the metadata server, the bucket and the broker, and a thread that plays PID 1.

The same program also runs against the real `control.rs`, kernel and broker: see `the_real_orchestrator_*` in
`crates/tl-enclave-kernel/tests/e2e_four_crates.rs`. The frames here are written out byte by byte, so that both ends cannot drift together.
"""
from __future__ import annotations

import ast
import base64
import fcntl
import hashlib
import importlib.util
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, unquote, urlsplit

HERE = Path(__file__).resolve().parent
# By its path: `python3 -m unittest orchestrator/test_orchestrator.py` makes a package out of the folder, which has the same name.
_spec = importlib.util.spec_from_file_location("orchestrator_program", HERE / "orchestrator.py")
orchestrator = sys.modules[_spec.name] = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(orchestrator)

CODE, WEIGHTS = b"closed code", b"w" * 3_000_000
PINS = json.dumps({
    "closed_code": {"sha256": hashlib.sha256(CODE).hexdigest(), "size": len(CODE)},
    "weights": {"files": [{"path": "base/model.safetensors", "sha256": hashlib.sha256(WEIGHTS).hexdigest(), "size": len(WEIGHTS)}]},
}).encode()
SPEC = {
    "job_id": "job-1", "batch_id": "batch-1", "attempt_id": "attempt-1", "broker_url": "", "job_gcs_prefix": "gs://job-bucket/jobs/1",
    "artifacts_gcs_prefix": "gs://pinned", "bundle_names": ["upload-000", "upload-001"], "deadline_secs": 7200,
    "min_policy_version": 5, "min_broker_release_version": 6,
}
NONCE, EVIDENCE, SIGNATURE = bytes(range(32)), b"evidence", b"s" * 64


def u32(value: int) -> bytes:
    return struct.pack(">I", value)


def field(raw: bytes) -> bytes:
    return u32(len(raw)) + raw


CLAIM = b"\x04" + field(b"job-1") + field(b"challenge") + b"k" * 64 + field(b"sha256:ab") + field(b"cd") + field(b"a.worker.jwt")
RELEASE = b"\x04" + field(b"receipt") + field(b"sealed envelope")


def job_reply(code: bytes = b"") -> bytes:
    results = [field(b"manifest"), field(b"wrapped"), u32(2), field(b"graph.db"), field(b"answers.bin")]
    return b"".join([b"\x04", field(code), b"\x01", field(SIGNATURE), *([field(b""), field(b""), u32(0)] if code else results)])


class Cloud:
    """Objects by bucket and name, every request, and answers that a test puts in the way."""

    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {
            f"pinned/closed-code/{hashlib.sha256(CODE).hexdigest()}.tar": CODE,
            f"pinned/weights/{hashlib.sha256(WEIGHTS).hexdigest()}": WEIGHTS,
            "job-bucket/jobs/1/inputs/manifest.bin": b"input manifest",
            "job-bucket/jobs/1/inputs/upload-000.bin": b"sealed 0",
            "job-bucket/jobs/1/inputs/upload-001.bin": b"sealed 1",
        } | {f"job-bucket/jobs/1/trust/{name}": name.encode() for name in orchestrator.TRUST_DOCS}
        self.requests: list[tuple[str, str]] = []
        self.once: dict[str, tuple[int, bytes]] = {}       # by a part of the path; used up by the first request
        self.always: dict[str, tuple[int, bytes]] = {}
        self.metadata = {"attributes/tl-relay-token": b"relay", "service-accounts/default/token": b'{"access_token": "cloud-token"}'}
        cloud = self

        class Handler(BaseHTTPRequestHandler):
            def answer(self) -> None:
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                status, reply = cloud.answer(self.command, self.path, self.headers, body)
                self.send_response(status)
                self.send_header("Content-Length", str(len(reply)))
                self.end_headers()
                self.wfile.write(reply)

            do_GET = do_POST = answer

            def log_message(self, *_args: object) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self.metadata["attributes/tl-job"] = json.dumps(SPEC | {"broker_url": self.url}).encode()
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def answer(self, method: str, target: str, headers: object, body: bytes) -> tuple[int, bytes]:
        path = unquote(urlsplit(target).path)
        self.requests.append((method, path))
        for part in list(self.once):
            if part in target:
                return self.once.pop(part)
        for part, reply in self.always.items():
            if part in target:
                return reply
        if path.startswith("/meta/"):
            assert headers["Metadata-Flavor"] == "Google"
            found = self.metadata.get(path.removeprefix("/meta/"))
        elif path.startswith("/storage/v1/b/"):
            assert headers["Authorization"] == "Bearer cloud-token" and target.endswith("?alt=media")
            bucket, _, name = path.removeprefix("/storage/v1/b/").partition("/o/")
            found = self.objects.get(f"{bucket}/{name}")
        elif path.startswith("/upload/storage/v1/b/"):
            assert headers["Authorization"] == "Bearer cloud-token"
            query = parse_qs(urlsplit(target).query)
            assert query["uploadType"] == ["media"]
            self.objects[f"{path.split('/')[5]}/{query['name'][0]}"] = body
            found = b"{}"
        else:
            assert headers["x-broker-relay-token"] == "relay" and "Authorization" not in headers
            if (method, target) == ("GET", f"/attest?nonce={NONCE.hex()}"):
                found = EVIDENCE
            else:
                assert (method, target, body) == ("POST", "/release", CLAIM), target
                found = RELEASE
        return (200, found) if found is not None else (404, b"")

    def outputs(self) -> dict[str, bytes]:
        prefix = "job-bucket/jobs/1/outputs/"
        return {name.removeprefix(prefix): data for name, data in self.objects.items() if name.startswith(prefix)}


class Pid1:
    """Answers the three requests with prepared messages, and keeps what it was sent."""

    def __init__(self, sock: socket.socket, answers: list[tuple[bytes, list[bytes]]]) -> None:
        self.sock, self.answers = sock, answers
        self.got: list[tuple[bytes, list[tuple[bytes, int, int]]]] = []
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def receive(self, size: int) -> bytes:
        data = b""
        while len(data) < size and (part := self.sock.recv(size - len(data))):
            data += part
        return data

    def serve(self) -> None:
        for answer, files in self.answers:
            head, fds, _, _ = socket.recv_fds(self.sock, 6, 128)
            if not head:
                return
            head += self.receive(6 - len(head))
            count, size = struct.unpack(">HI", head)
            assert count == len(fds)
            passed = []
            for fd in fds:
                with os.fdopen(fd, "rb") as file:
                    links = os.fstat(fd).st_nlink
                    passed.append((file.read(), fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE, links))
            self.got.append((self.receive(size), passed))
            handles = []
            for content in files:
                handle = tempfile.TemporaryFile()
                handle.write(content)
                handle.flush()
                handles.append(handle)
            frame = struct.pack(">HI", len(files), len(answer)) + answer
            if handles:
                sent = socket.send_fds(self.sock, [frame], [h.fileno() for h in handles])
                self.sock.sendall(frame[sent:])
            else:
                self.sock.sendall(frame)
            for handle in handles:
                handle.close()


def said(body: bytes, files: list[bytes] | None = None) -> tuple[bytes, list[bytes]]:
    return b"\x04" + field(b"") + field(body), files or []


def refused(code: bytes) -> tuple[bytes, list[bytes]]:
    return b"\x04" + field(code) + field(b""), []


GOOD = [said(NONCE), said(CLAIM), said(job_reply(), [b"sealed graph", b"sealed answers"])]


class OrchestratorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.cloud = Cloud()
        self.addCleanup(self.cloud.server.server_close)
        self.addCleanup(self.cloud.server.shutdown)
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name)
        (self.scratch / "pins").mkdir()
        (self.scratch / "tmp").mkdir()
        pins = self.scratch / "pins/closed-pins.json"
        pins.write_bytes(PINS)
        self.pauses: list[float] = []
        for name, value in (("METADATA", f"{self.cloud.url}/meta"), ("STORAGE", self.cloud.url), ("PINS_FILE", pins)):
            patch = mock.patch.object(orchestrator, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        for patch in (mock.patch.object(orchestrator.time, "sleep", self.pauses.append),
                      mock.patch.object(tempfile, "tempdir", str(self.scratch / "tmp"))):
            patch.start()
            self.addCleanup(patch.stop)

    def run_job(self, answers: list[tuple[bytes, list[bytes]]]) -> tuple[int, Pid1]:
        ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(ours.close)
        pid1 = Pid1(ours, answers)
        code = orchestrator.main(theirs.detach())
        return code, pid1

    def done(self) -> dict:
        return json.loads(self.cloud.outputs()["done.json"])

    def test_a_job_goes_through_and_only_sealed_results_and_signed_papers_leave(self) -> None:
        code, pid1 = self.run_job(GOOD)
        self.assertEqual(code, 0)
        load, attest, run = pid1.got

        self.assertEqual(load[0], b"\x04" + u32(3) + field(b"runtime-manifest.json") + field(b"closed-code.tar")
                         + field(b"weights/base/model.safetensors"))
        self.assertEqual([content for content, _, _ in load[1]], [PINS, CODE, WEIGHTS])
        # Open for reading only, and without a name, so that the memory is free as soon as PID 1 closes them.
        self.assertEqual({flags for _, flags, _ in load[1][1:]}, {os.O_RDONLY})
        self.assertEqual({links for _, _, links in load[1]}, {0})
        self.assertEqual(list((self.scratch / "tmp").iterdir()), [])

        docs = b"".join(field(name.encode()) for name in orchestrator.TRUST_DOCS)
        floor = struct.pack(">QQ", 5, 6)
        self.assertEqual(attest, (b"\x04" + field(b"job-1") + docs + floor + field(EVIDENCE), []))

        names = u32(2) + field(b"upload-000") + field(b"upload-001")
        ids = field(b"batch-1") + field(b"attempt-1")
        self.assertEqual(run[0], b"\x04" + ids + field(RELEASE) + field(b"input manifest") + names + struct.pack(">Q", 7200))
        self.assertEqual([content for content, _, _ in run[1]], [b"sealed 0", b"sealed 1"])

        outputs = self.cloud.outputs()
        done, status = json.loads(outputs.pop("done.json")), json.loads(outputs.pop("status.json"))
        self.assertEqual(outputs, {
            "members/graph.db": b"sealed graph", "members/answers.bin": b"sealed answers", "receipt.bin": b"receipt",
            "worker.jwt": b"a.worker.jwt", "manifest.bin": b"manifest", "wrapped_keys.bin": b"wrapped",
        })
        self.assertEqual((done["code"], done["wiped"], done["members"]), ("", True, ["graph.db", "answers.bin"]))
        self.assertEqual(base64.b64decode(done["slot_done_sig_b64"]), SIGNATURE)
        self.assertEqual(status["stage"], "uploading")
        self.assertEqual(self.cloud.requests[-1][1].rsplit("/", 1)[-1], "o")   # `done.json` is the last write
        self.assertEqual(set(done), {"job_id", "code", "wiped", "members", "slot_done_sig_b64", "seconds"})

    def test_each_refusal_ends_the_job_with_a_fixed_code_and_no_result(self) -> None:
        cases = [
            ([refused(b"artifact_sha256_mismatch")], "load_artifact_sha256_mismatch"),
            ([GOOD[0], refused(b"broker_not_trusted")], "attest_broker_not_trusted"),
            ([*GOOD[:2], refused(b"fd_count_mismatch")], "run_fd_count_mismatch"),
            ([*GOOD[:2], said(job_reply(b"program_failed"))], "job_program_failed"),
            ([*GOOD[:2], said(job_reply(), [b"one file for two names"])], "bad_reply"),
            ([(b"\x05", [])], "bad_message"),
        ]
        for answers, want in cases:
            with self.subTest(want):
                code, _ = self.run_job(answers)
                self.assertEqual((code, self.done()["code"]), (1, want))
                self.assertEqual(set(self.cloud.outputs()), {"done.json", "status.json"})
        # A failed job still frees its slot.
        self.run_job(cases[3][0])
        self.assertEqual(base64.b64decode(self.done()["slot_done_sig_b64"]), SIGNATURE)

    def test_a_refusal_of_the_broker_is_final_and_named(self) -> None:
        self.cloud.always["/release"] = (403, b'{"error": "worker_image_not_allowed"}')
        self.run_job(GOOD)
        self.assertEqual(self.done()["code"], "broker_403_worker_image_not_allowed")
        self.assertEqual(self.cloud.requests.count(("POST", "/release")), 1)
        # Nothing of an answer that is no fixed code is passed on.
        self.cloud.always["/release"] = (403, json.dumps({"error": "x" * 500}).encode())
        self.run_job(GOOD)
        self.assertEqual(self.done()["code"], "broker_403")

    def test_what_may_pass_is_tried_again(self) -> None:
        self.cloud.once = {
            "closed-code": (503, b""),
            hashlib.sha256(WEIGHTS).hexdigest(): (200, b"w" * 2_999_999 + b"x"),       # a broken copy
            "/attest": (429, b""),
            "members%2Fgraph.db": (500, b""),
        }
        code, pid1 = self.run_job(GOOD)
        self.assertEqual((code, self.cloud.once), (0, {}))
        self.assertEqual(pid1.got[0][1][2][0], WEIGHTS)
        self.assertEqual(self.cloud.outputs()["members/graph.db"], b"sealed graph")
        self.assertEqual(len(self.pauses), 4)

        self.cloud.always["closed-code"] = (500, b"")
        code, _ = self.run_job(GOOD)
        self.assertEqual((code, self.done()["code"]), (1, "download_500"))

    def test_a_job_description_that_is_not_exactly_right_is_refused(self) -> None:
        good = SPEC | {"broker_url": "http://10.0.0.2:8443"}
        self.assertEqual(orchestrator.JobSpec.parse(json.dumps(good).encode()).bundle_names, SPEC["bundle_names"])
        for change in ({"extra": 1}, {"deadline_secs": "60"}, {"deadline_secs": True}, {"deadline_secs": 1.5}, {"bundle_names": []}, {"bundle_names": ["../x"]},
                       {"bundle_names": ["b"] * 129}, {"job_id": ".hidden"}, {"job_gcs_prefix": "https://elsewhere"}, {"broker_url": "file:///x"}):
            with self.subTest(change), self.assertRaisesRegex(orchestrator.Stop, "bad_job_spec"):
                orchestrator.JobSpec.parse(json.dumps(good | change).encode())
        for raw in (b"", b"[]", b"{}", b"\xff"):
            with self.assertRaisesRegex(orchestrator.Stop, "bad_job_spec"):
                orchestrator.JobSpec.parse(raw)

    def test_numbers_out_of_range_are_refused_before_anything_is_fetched(self) -> None:
        good = SPEC | {"broker_url": self.cloud.url}
        versions = ("min_policy_version", "min_broker_release_version")
        bad = [{"deadline_secs": secs} for secs in (-1, 0, 86_101, 2**64)] + [{name: value} for name in versions for value in (-1, 2**64)]
        for change in bad:
            with self.subTest(change):
                self.cloud.requests.clear()
                self.cloud.metadata["attributes/tl-job"] = json.dumps(good | change).encode()
                with self.assertRaisesRegex(orchestrator.Stop, "bad_job_spec"):
                    self.run_job(GOOD)
                self.assertEqual(self.cloud.requests, [("GET", "/meta/attributes/tl-job")])
        for change in [{"deadline_secs": secs} for secs in (1, 86_100)] + [{name: value} for name in versions for value in (0, 2**64 - 1)]:
            orchestrator.JobSpec.parse(json.dumps(good | change).encode())

    def test_the_process_is_undumpable_before_it_does_anything_else(self) -> None:
        library = mock.Mock()
        with mock.patch.object(orchestrator.sys, "platform", "linux"), mock.patch.object(orchestrator.ctypes, "CDLL", return_value=library) as load:
            library.prctl.return_value = 0
            orchestrator.harden()
            load.assert_called_once_with(None)
            library.prctl.assert_called_once_with(4, 0, 0, 0, 0)
            # If that fails, the job does not start: not even its description is asked for.
            library.prctl.return_value = -1
            with self.assertRaisesRegex(orchestrator.Stop, "prctl_dumpable_failed"):
                self.run_job(GOOD)
            self.assertEqual(self.cloud.requests, [])

    def test_an_unexpected_error_leaves_only_its_type(self) -> None:
        self.assertEqual(orchestrator.fixed_code(ValueError("text of a message")), "unexpected_ValueError")
        self.assertEqual(orchestrator.fixed_code(orchestrator.Stop("a\nb")), "unexpected_Stop")

    def test_the_repositorys_pins_fit_in_one_frame_and_have_the_names_that_the_kernel_compiles(self) -> None:
        raw = (HERE.parent / "crates/tl-enclave-kernel/tests/closed-pins.example.json").read_bytes()
        pins = orchestrator.read_pins(raw)
        self.assertLess(len(pins), orchestrator.MAX_FDS)
        self.assertEqual(pins[0].name, "closed-code.tar")
        listing = "".join(f"{pin.name.removeprefix('weights/')}\0{pin.sha256}\n" for pin in pins[1:])
        self.assertEqual("sha256:" + hashlib.sha256(listing.encode()).hexdigest(), json.loads(raw)["weights_hash"])

    def test_the_program_is_ready_to_be_started_by_pid_1(self) -> None:
        path = HERE / "orchestrator.py"
        self.assertTrue(path.read_bytes().startswith(b"#!/usr/bin/python3 -I\n"))
        self.assertTrue(os.access(path, os.X_OK))
        imported = {name.split(".")[0] for name in _imports(path)}
        self.assertLessEqual(imported, set(sys.stdlib_module_names))
        self.assertFalse("os.environ" in path.read_text() or "getenv" in path.read_text())


def _imports(path: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.Import):
            found |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            found.add(node.module or "")
    return found


if __name__ == "__main__":
    unittest.main()
