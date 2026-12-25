"""One invented job through the whole perimeter, on one machine, in seconds.

    python3 -m tee.examples.tiny_demo.run_tiny_demo                                  # stub model, no GPU, no jail
    python3 -m tee.examples.tiny_demo.run_tiny_demo --jail                           # Linux on x86-64: the real jail
    python3 -m tee.examples.tiny_demo.run_tiny_demo --mode vllm --weights-dir DIR    # a small open model on a GPU

The box (``demo_closed_box``), the demo archive packer and launcher (``pack_demo.py``, ``run_tiny_demo.py``), and in local mode the stub
model are stand-ins. The input/output sealing and ``decrypt_sealed_outputs`` verification, ``JobScopedVLLMProxy``, ``ModelLink``, the Linux
jails (``jail.py`` / ``server_jail.py``) and the open page renderer (``gen_perimeter.page``) are the production components. Nothing here talks
to a server outside this machine, and nothing here is attested: the README lists what this demo does not show.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import importlib
import json
import os
import platform
import re
import secrets
import shutil
import signal
import socket
import socketserver
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any

import gen_perimeter
import tee_platform
from gen_perimeter.box import JOB_STATE_FILENAME, RESULT_FILENAME, _job_item, _read_result, code_folders
from gen_perimeter.page import PAGE_FILENAME, draw_page, page_html, remove_page
from gen_perimeter.protocol import (
    THREADLINE_ARTIFACT_SCHEMA,
    THREADLINE_COMPAT_DOMAIN,
    PerimeterProtocolError,
    artifact_member_aad,
    canonical_json,
    ed25519_private_seed,
    generate_ed25519_keypair,
    generate_x25519_keypair,
    open_artifact_member,
    unwrap_artifact_keys,
)
from gen_perimeter.sealer import SealerError, seal_job_outputs
from tee_platform.core.contracts import VLLMLaunchSpec
from tee_platform.core.crypto import CryptoProtocolError, decrypt_sealed_outputs, open_input_bundle, seal_input_bundle
from tee_platform.core.hardening import (
    directory_digest_sha256,
    harden_process,
    install_logging_policy,
    strip_proxy_env_in_place,
    write_private_bytes,
)
from tee_platform.perimeter.jail import JailSpec, enter_jail
from tee_platform.perimeter.model_link import ModelLink
from tee_platform.perimeter.server_jail import ServerJailSpec
from tee_platform.perimeter.supervisor import (
    BatchSupervisorError,
    _prepare_secret_pipe,
    _read_secret_fd,
    _resolve_confined_job_out_dir,
    _validate_safe_id,
)
from tee_platform.perimeter.vllm import JobScopedVLLMProxy, VLLMConfigError, VLLMRuntimeError, spawn_vllm_process, wait_for_vllm_ready

from .pack_demo import (
    CODE_FILENAME,
    PINS_FILENAME,
    PackError,
    build_demo_closed_pins,
    check_closed_pins,
    create_stub_weights,
    pack_demo_closed_code,
    unpack_closed_code,
)

JOB_ID, TENANT_ID, BUNDLE_ID = "tiny-demo-job", "tiny-demo-tenant", "b-001"
DEFAULT_MODEL_NAMES = {"local": "tiny-demo-llm", "vllm": "qwen2.5-0.5b-instruct"}
NO_IMAGE = "sha256:" + "0" * 64                   # the manifest names the attested image; a demo on a laptop has none
FAKE_PAGE_MARKS = (b"DEMO_BOX_WRITTEN_FAKE_PAGE", b"exfil.invalid")
OFFLINE_RULES = ("default-src 'none'", "connect-src 'none'")
JOB_FOLDERS = ("work", "in", "uploads", "tmp")
BOX_TIMEOUT_SECONDS = 600.0
VLLM_START_TIMEOUT_SECONDS = 600.0

OWNER = {"owner_name": "Alex Rivera", "owner_city": "Portland"}
CONTACTS = (
    ("c-mina", "Mina Chen", "friend", "Seattle", (
        ("2024-01-14", "The pottery class starts on Tuesday and I saved you a seat."),
        ("2024-05-02", "The ferry leaves at nine and I packed lunch for two."),
        ("2024-12-08", "The winter market opens this weekend and I found a good soup stand."))),
    ("c-tariq", "Tariq Al-Mansoor", "coworker", "Denver", (
        ("2024-02-20", "The bridge model passed its load test this morning."),
        ("2024-07-11", "I sent the drawings for the new footpath."),
        ("2024-10-03", "The design review moved to Thursday."))),
    ("c-elena", "Elena Novak", "family", "Portland", (
        ("2024-03-09", "I planted tomatoes and the first sprouts are up."),
        ("2024-08-25", "The family picnic is by the river at noon."),
        ("2024-11-28", "I kept the plum cake recipe for you."))),
)


class DemoError(RuntimeError):
    """A step did not do what the demo promises."""


class DemoUsageError(DemoError):
    """This machine or these options cannot run the demo as asked."""


def _need(ok: Any, what: str) -> None:
    if not ok:
        raise DemoError(what)


# ---- Model backends -------------------------------------------------------

class _StubModelServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    """Stands in for ``vllm serve`` on the same kind of Unix socket. Its answer is a fixed sentence made from the prompt."""

    daemon_threads = True

    def __init__(self, path: Path, model: str) -> None:
        self.model, self.answers, self._seen, self._lock = model, [], set(), threading.Lock()
        super().__init__(str(path), _StubModelHandler)

    def complete(self, body: Mapping[str, Any]) -> dict[str, Any]:
        system, user = (next(m["content"] for m in body["messages"] if m["role"] == role) for role in ("system", "user"))
        field = dict(re.findall(r"^(Contact|Role|City): (.+)$", user, re.M))
        last = re.findall(r"^- \S+: (.+)$", user, re.M)[-1]
        who = {"friend": "a friend", "family": "a relative", "coworker": "a coworker"}[field["Role"]]
        answer = f"{field['Contact']} is {who} in {field['City']} whose last note said: {last}"
        with self._lock:
            cached = len(system.split()) if system in self._seen else 0
            self._seen.add(system)
            self.answers.append(answer)
        prompt_tokens, tokens = len(system.split()) + len(user.split()), len(answer.split())
        return {
            "id": "demo", "object": "chat.completion", "model": self.model,
            "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": answer}}],
            "usage": {"prompt_tokens": prompt_tokens, "completion_tokens": tokens, "total_tokens": prompt_tokens + tokens,
                      "prompt_tokens_details": {"cached_tokens": cached}},
        }


class _StubModelHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: _StubModelServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send(self, status: int, doc: Mapping[str, Any]) -> None:
        raw = json.dumps(doc).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        known = self.path == "/v1/models"
        self._send(200 if known else 404, {"object": "list", "data": [{"id": self.server.model, "object": "model"}]} if known else {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path != "/v1/chat/completions" or body.get("model") != self.server.model:
            self._send(404, {"error": "not found"})
        else:
            self._send(200, self.server.complete(body))


@contextlib.contextmanager
def _stub_model(socket_path: Path, model: str) -> Iterator[_StubModelServer]:
    with _StubModelServer(socket_path, model) as server:
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        try:
            wait_for_vllm_ready(uds_path=str(socket_path), timeout_s=10.0, poll_interval_s=0.05)
            yield server
        finally:
            server.shutdown()
            thread.join(timeout=5.0)


def vllm_base_dir(weights_dir: Path | None) -> Path:
    """The model folder ``WEIGHTS_DIR/base``, or an error that says how to make it."""
    if weights_dir is None:
        raise DemoUsageError("--mode vllm needs --weights-dir DIR, with the model's files in DIR/base/")
    base = Path(weights_dir) / "base"
    if not (base / "config.json").is_file():
        raise DemoUsageError(
            f"no model in {base}. Put the model's files (config.json, *.safetensors, the tokenizer) in a base/ folder inside --weights-dir. "
            "If you have a model folder already, make a new empty folder and copy the model to base/ in it: only base/ may be in there, "
            "because every file is hashed into closed-pins.json."
        )
    return base


def build_vllm_demo_launch_spec(weights_dir: Path, *, uds_path: Path | str, served_model_name: str = DEFAULT_MODEL_NAMES["vllm"]) -> VLLMLaunchSpec:
    """Settings for a small text model on any recent GPU. Production's settings are in ``gen_perimeter/serving.py``."""
    return VLLMLaunchSpec(
        model_path=str(vllm_base_dir(weights_dir)), served_model_name=served_model_name, uds_path=str(uds_path),
        dtype="auto", quantization=None, max_model_len=4096, max_num_seqs=8, gpu_memory_utilization=0.5, language_model_only=False,
        disable_uvicorn_access_log=True,
    )


def build_vllm_demo_server_jail(weights_dir: Path, *, socket_folder: Path, scratch: Path) -> ServerJailSpec:
    """What the jailed model server may see: the weights, the folder of its socket and a scratch folder."""
    return ServerJailSpec(read_only=(vllm_base_dir(weights_dir).resolve(),), socket_folder=socket_folder.resolve(), scratch=scratch.resolve())


@contextlib.contextmanager
def _vllm_model(root: Path, socket_path: Path, weights_dir: Path, model: str, jail: bool) -> Iterator[None]:
    scratch, log_path = root / "model-scratch", root / "vllm.log"
    scratch.mkdir(mode=0o700)
    proc, log = spawn_vllm_process(
        build_vllm_demo_launch_spec(weights_dir, uds_path=socket_path, served_model_name=model), log_path=log_path,
        base_env={**os.environ, "PYTHONPATH": os.pathsep.join(_child_python_path(_folder_of(tee_platform)))},
        server_jail=build_vllm_demo_server_jail(weights_dir, socket_folder=socket_path.parent, scratch=scratch) if jail else None,
    )
    try:
        try:
            wait_for_vllm_ready(uds_path=str(socket_path), proc=proc, timeout_s=VLLM_START_TIMEOUT_SECONDS)
        except VLLMRuntimeError as exc:
            raise DemoError(f"the model server did not start ({exc}). The end of its log:\n{_tail(log_path)}") from None
        yield
    finally:
        for sig, patience in ((signal.SIGTERM, 20.0), (signal.SIGKILL, 10.0)):
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(proc.pid, sig)                          # its own session, so its engine processes go with it
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=patience)
                break
        log.close()


# ---- Processes ------------------------------------------------------------

def _folder_of(package: Any) -> Path:
    return Path(package.__file__).resolve().parents[1]


def _child_python_path(*required: Path | str) -> list[str]:
    """Absolute, deduplicated PYTHONPATH preserving existing env entries (e.g. perimeter-deps), never parent sys.path."""
    env_entries = [p for p in os.environ.get("PYTHONPATH", "").split(os.pathsep) if p]
    seen: set[str] = set()
    out: list[str] = []
    for entry in (*required, *env_entries):
        resolved = os.path.abspath(str(entry))
        if resolved not in seen:
            seen.add(resolved)
            out.append(resolved)
    return out


def _tail(path: Path, lines: int = 20) -> str:
    return "\n".join(path.read_text(encoding="utf-8", errors="replace").splitlines()[-lines:])


def _run(command: list[str], fds: tuple[int, ...], *, python_path: Sequence[Path | str], error_log: Path) -> int:
    """Start a child with a short environment, no output of its own and only the open files it is given."""
    env = {k: os.environ[k] for k in ("PATH", "LANG", "LC_ALL", "LD_LIBRARY_PATH") if k in os.environ}
    env["PYTHONPATH"] = os.pathsep.join(map(str, python_path))
    with open(error_log, "wb") as errors:
        try:
            return subprocess.run(command, env=env, pass_fds=fds, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=errors, cwd="/",
                                  timeout=BOX_TIMEOUT_SECONDS, check=False).returncode
        except subprocess.TimeoutExpired:
            raise DemoError("a child process did not end in time") from None


def _box_command(*, batch_root: Path, link_fd: int, token_fd: int, pins: Path, weights_dir: Path, archive: Path, jail: bool) -> list[str]:
    return [
        sys.executable, "-P", "-m", f"{Path(__file__).resolve().parent.name}.run_tiny_demo", "--box-child",
        "--batch-root", str(batch_root), "--model-link-fd", str(link_fd), "--proxy-auth-fd", str(token_fd),
        "--runtime-manifest", str(pins), "--weights-dir", str(weights_dir), "--closed-code-archive", str(archive),
        *(["--jail"] if jail else []),
    ]


def _box_child(argv: Sequence[str]) -> int:
    """The box's own process, in the order of ``gen_perimeter.box``: read, lock in, and only then open and import the closed code."""
    parser = argparse.ArgumentParser(prog="tiny-demo-box")
    for name in ("--batch-root", "--runtime-manifest", "--weights-dir", "--closed-code-archive"):
        parser.add_argument(name, type=Path, required=True)
    for name in ("--model-link-fd", "--proxy-auth-fd"):
        parser.add_argument(name, type=int, required=True)
    parser.add_argument("--jail", action="store_true")
    args = parser.parse_args(argv)

    harden_process(fail_closed=True, no_new_privs=True)
    strip_proxy_env_in_place()
    install_logging_policy(("gen_perimeter",))
    os.umask(0o077)
    token = _read_secret_fd(args.proxy_auth_fd)
    batch_root = Path(os.path.realpath(args.batch_root))
    item = _job_item(batch_root / JOB_ID / JOB_STATE_FILENAME, _validate_safe_id(JOB_ID, "job_id"))
    folders = tuple(batch_root / JOB_ID / name for name in JOB_FOLDERS)
    os.environ["TMPDIR"] = str(folders[-1])
    tempfile.tempdir = None
    _need(not _closed_code_is_loaded(), "closed code is loaded before the jail")
    if args.jail:
        enter_jail(JailSpec(read_only=(*code_folders(), args.runtime_manifest, args.closed_code_archive), read_write=folders,
                            keep_fds=(args.model_link_fd,)))

    pin = check_closed_pins(json.loads(args.runtime_manifest.read_text(encoding="utf-8")))["closed_code"]
    extract_dir = Path(tempfile.mkdtemp(prefix="closed-code-", dir=folders[-1]))
    unpack_closed_code(args.closed_code_archive, extract_dir, sha256=pin["sha256"], size=pin["size"])
    sys.path.append(str(extract_dir))                             # last, so that closed code cannot replace open code
    module_name, _, function_name = pin["entrypoint"].partition(":")
    module = importlib.import_module(module_name)
    _need(Path(str(module.__file__)).resolve().is_relative_to(extract_dir.resolve()), "the entrypoint is not from the verified archive")
    getattr(module, function_name)(
        batch_root=batch_root, item=item, model_link_fd=args.model_link_fd, proxy_auth_token=token, per_job_workers=1,
        runtime_manifest=args.runtime_manifest, weights_dir=args.weights_dir, adapters=frozenset(),
    )
    return 0


def _closed_code_is_loaded() -> bool:
    return any(name.split(".", 1)[0] == "closed_box" for name in sys.modules)


# ---- The steps ------------------------------------------------------------

class _Report:
    """What each step showed. ``pass`` is a check that held; ``note`` is something seen that is not a claim of protection."""

    def __init__(self, say: Callable[[str], None]) -> None:
        self.steps: list[dict[str, Any]] = []
        self._say = say

    @contextlib.contextmanager
    def step(self, title: str) -> Iterator[None]:
        entry: dict[str, Any] = {"step": len(self.steps) + 1, "title": title, "checks": []}
        self.steps.append(entry)
        self._say(f"\n{entry['step']}. {title}")
        start = time.monotonic()
        yield
        entry["seconds"] = round(time.monotonic() - start, 3)

    def add(self, text: str, *, status: str = "pass") -> None:
        self.steps[-1]["checks"].append({"status": status, "text": text})
        self._say(f"   {status:<5}{text}")


def _synthetic_input(probe_port: int | None) -> bytes:
    records = [
        {**OWNER, "contact_id": cid, "contact_name": name, "role": role, "city": city, "date": date, "text": text}
        for cid, name, role, city, notes in CONTACTS for date, text in notes
    ]
    if probe_port is not None:
        records[-1].update(simulate_hostile=True, hostile_probe_port=probe_port)
    return b"".join(json.dumps(r, sort_keys=True).encode("utf-8") + b"\n" for r in records)


def _refuses_tampering(open_it: Callable[[bytes], Any], sealed: bytes) -> bool:
    try:
        open_it(sealed[:-1] + bytes([sealed[-1] ^ 1]))
    except (PerimeterProtocolError, CryptoProtocolError):
        return True
    return False


def _seal_and_open_input(report: _Report, job_dir: Path, plaintext: bytes) -> str:
    """The client seals, the worker opens. Answers the hash of the input manifest, which the signed result names."""
    k_in = secrets.token_bytes(32)
    aad = canonical_json({"bundle_id": BUNDLE_ID, "job_id": JOB_ID})
    sealed, _key = seal_input_bundle(plaintext, key_32b=k_in, aad=aad)
    _need(plaintext not in sealed and b"Mina" not in sealed, "the sealed input shows plain text")
    opened = open_input_bundle(sealed, key_32b=k_in, aad=aad)
    _need(opened == plaintext, "the worker opened something else than the client sealed")
    report.add(f"ChaCha20-Poly1305 round trip: {len(plaintext)} bytes, the same on both sides")
    _need(_refuses_tampering(lambda raw: open_input_bundle(raw, key_32b=k_in, aad=aad), sealed), "a changed input was accepted")
    report.add("one flipped bit in the sealed input is refused")
    write_private_bytes(job_dir / "in" / "messages.jsonl", opened)
    return hashlib.sha256(canonical_json({BUNDLE_ID: hashlib.sha256(sealed).hexdigest()})).hexdigest()


def _pack_and_verify(report: _Report, root: Path, weights_dir: Path, model: str) -> dict[str, Any]:
    archive, pins_path = root / CODE_FILENAME, root / PINS_FILENAME
    packed = pack_demo_closed_code(archive)
    build_demo_closed_pins(closed_code_tar=archive, weights_dir=weights_dir, output_pins=pins_path, served_model_name=model)
    pins = check_closed_pins(json.loads(pins_path.read_text(encoding="utf-8")))
    raw = archive.read_bytes()
    _need((hashlib.sha256(raw).hexdigest(), len(raw)) == (pins["closed_code"]["sha256"], pins["closed_code"]["size"]) and
          packed["sha256"] == pins["closed_code"]["sha256"], "closed-code.tar does not match its pin")
    report.add(f"closed-code.tar: SHA-256 {pins['closed_code']['sha256'][:16]}..., {len(raw)} bytes, two builds identical")
    _need(directory_digest_sha256(weights_dir) == pins["weights_hash"], "the weights do not match weights_hash")
    report.add(f"weights: {len(pins['weights']['files'])} files match weights_hash {pins['weights_hash'][:23]}...")
    return pins


def _read_probe(path: Path) -> dict[str, Any]:
    """The box's note about its own attempt. The box wrote it, so it is read as data of a fixed shape."""
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC), "rb") as f:
        doc = json.loads(f.read(4096))
    return {"network_attempted": doc.get("network_attempted") is True, "network_blocked": doc.get("network_blocked") is True,
            "network_error": re.sub(r"\W", "", str(doc["network_error"]))[:32] if doc.get("network_error") else None}


def _was_reached(listener: socket.socket) -> bool:
    listener.setblocking(False)
    try:
        listener.accept()[0].close()
    except BlockingIOError:
        return False
    return True


def _run_box(report: _Report, root: Path, batch_root: Path, weights_dir: Path, proxy: JobScopedVLLMProxy, token: str, jail: bool) -> Path:
    link, token_fd, error_log = ModelLink(proxy.socket_path), -1, root / "box.err"
    try:
        token_fd = _prepare_secret_pipe(token)
        status = _run(
            _box_command(batch_root=batch_root, link_fd=link.child_fd, token_fd=token_fd, pins=root / PINS_FILENAME, weights_dir=weights_dir,
                         archive=root / CODE_FILENAME, jail=jail),
            (link.child_fd, token_fd), error_log=error_log,
            python_path=_child_python_path(Path(__file__).resolve().parents[1], _folder_of(gen_perimeter), _folder_of(tee_platform)),
        )
    finally:
        link.close()
        if token_fd >= 0:
            os.close(token_fd)
    _need(status == 0, f"the box ended with status {status}:\n{_tail(error_log)}")
    _need(not _closed_code_is_loaded(), "closed code was loaded outside the box")
    report.add("closed-code.tar was checked again and imported in the box's process only" + (", after it entered the jail" if jail else ""))
    work = batch_root / JOB_ID / "work"
    out_dir = _resolve_confined_job_out_dir(batch_root, JOB_ID, candidate=_read_result(work / RESULT_FILENAME), allow_work_root=False)
    report.add("the result folder is inside the job's own work folder")
    requests = proxy.usage_snapshot()["proxy_requests"]
    _need(requests >= len(CONTACTS), f"the proxy saw {requests} model requests, not {len(CONTACTS)} or more")
    report.add(f"{requests} model requests, all over the connections that ModelLink handed over")
    return out_dir


def _judge_probe(report: _Report, probe: dict[str, Any], reached: bool, jail: bool) -> dict[str, Any]:
    _need(probe["network_attempted"], "the box did not try the network")
    if jail:
        _need(probe["network_blocked"] and not reached, "the jailed box reached the network")
        report.add(f"the box tried to open a connection and the jail refused ({probe['network_error']})")
    elif reached:
        report.add("the box opened a network connection: this run has no jail, so nothing stopped it (use --jail on Linux)", status="note")
    else:
        report.add(f"the box tried to open a connection and failed ({probe['network_error']}), but not because of a jail: this run has none", status="note")
    return {**probe, "listener_reached": reached}


def _draw_page(report: _Report, root: Path, job_dir: Path, out_dir: Path, answers: Sequence[str], *, jail: bool, hostile: bool) -> bool:
    """Throw away the box's page and draw a new one with open code. Answers whether the box had left one."""
    page = out_dir / PAGE_FILENAME
    planted = page.is_file() and not page.is_symlink() and all(mark in page.read_bytes() for mark in FAKE_PAGE_MARKS)
    _need(planted == hostile, "the box did not leave the page that this run expects")
    if jail:
        error_log = root / "page.err"
        status, _error = draw_page(
            lambda command, fds: _run(command, fds, python_path=_child_python_path(_folder_of(gen_perimeter), _folder_of(tee_platform)), error_log=error_log),
            job_dir=job_dir, out_dir=out_dir,
        )
        _need(status == "ok", f"the page was not drawn:\n{_tail(error_log) if error_log.exists() else ''}")
    else:
        remove_page(out_dir)
        _need(not os.path.lexists(page), "the box's page is still there")
        write_private_bytes(page, page_html(out_dir / "graph.db"))
    html = page.read_bytes()
    _need(not any(mark in html for mark in FAKE_PAGE_MARKS), "a trace of the box's page is in the new page")
    if hostile:
        report.add("the box left a graph.html with a script of its own; it was discarded")
    report.add(f"graph.html was drawn from graph.db by the open renderer ({len(html)} bytes{', in its own jail' if jail else ''})")
    text = html.decode("utf-8")
    _need(all(rule in text for rule in OFFLINE_RULES), "the page has no offline content policy")
    report.add("the page carries an offline content policy (default-src 'none', connect-src 'none') behind HTML escaping")
    _need(all(contact[1] in text for contact in CONTACTS), "a contact is missing from the page")
    _need(all(answer in text for answer in answers), "a model answer is missing from the page")
    report.add(f"all {len(CONTACTS)} contacts are on the page" + (", each with the model's sentence" if answers else ""))
    return planted


def _seal_and_open_result(report: _Report, root: Path, out_dir: Path, pins: Mapping[str, Any], input_manifest_sha256: str,
                          client_private: Any, client_public: bytes) -> dict[str, Any]:
    """The worker seals and signs. The client, which has only its private key and the worker's public key, checks and opens."""
    originals = {name: (out_dir / name).read_bytes() for name in ("graph.db", PAGE_FILENAME, "graph-state.json")}
    worker_private, worker_public = generate_ed25519_keypair()
    runtime_manifest_sha256 = hashlib.sha256((root / PINS_FILENAME).read_bytes()).hexdigest()
    identity = {"job_id": JOB_ID, "tenant_id": TENANT_ID, "seq": 1, "prev_manifest_hash": None, "image_digest": NO_IMAGE,
                "weights_hash": pins["weights_hash"]}
    sealed_dir = root / "sealed"
    seal_job_outputs(
        out_dir=out_dir, attempt_dir=sealed_dir, sealer_sign_seed=ed25519_private_seed(worker_private), stamp_provenance=False,
        sealer_context={
            **identity, "runtime_manifest_sha256": runtime_manifest_sha256, "input_manifest_sha256": input_manifest_sha256,
            "client_export_pubkey_b64": base64.b64encode(client_public).decode("ascii"),
            "eph_ed25519_pub_b64": base64.b64encode(worker_public).decode("ascii"),
        },
    )
    files = {p.name: p.read_bytes() for p in sorted(sealed_dir.iterdir())}
    _need(not any(b"SQLite format 3" in raw or b"Mina" in raw for raw in files.values()), "the sealed result shows plain text")
    report.add(f"sealed: {', '.join(files)}")

    # Recover manifest_raw solely from the sealed ciphertext (never reading worker plaintext) so decrypt_sealed_outputs checks everything.
    k_graph, _state_key = unwrap_artifact_keys(wrapped=files["wrapped_keys.bin"], client_export_priv=client_private, job_id=JOB_ID)
    manifest_raw = open_artifact_member(
        key_32b=k_graph, sealed=files["manifest.json.enc"], aad=artifact_member_aad(member="manifest.json", **identity)
    )
    report.add("the client's private key opened the HPKE key wrap")

    def _result_doc(member_overrides: Mapping[str, bytes] = ()) -> dict[str, Any]:
        merged = {**files, **dict(member_overrides)}
        return {
            "manifest_json_b64": base64.b64encode(manifest_raw).decode("ascii"),
            "manifest_signature_b64": base64.b64encode(merged["manifest.sig"]).decode("ascii"),
            "wrapped_artifact_keys_b64": base64.b64encode(merged["wrapped_keys.bin"]).decode("ascii"),
            "sealed_members": {
                name[:-4]: base64.b64encode(raw).decode("ascii")
                for name, raw in merged.items()
                if name.endswith(".enc")
            },
        }

    def _open_outputs(member_overrides: Mapping[str, bytes] = ()):
        return decrypt_sealed_outputs(
            result_doc=_result_doc(member_overrides),
            client_export_priv=client_private,
            **identity,
            schema=THREADLINE_ARTIFACT_SCHEMA,
            worker_ed25519_pub_32b=worker_public,
            domain_spec=THREADLINE_COMPAT_DOMAIN,
            expected_input_manifest_sha256=input_manifest_sha256,
            expected_runtime_manifest_sha256=runtime_manifest_sha256,
        )

    decrypted = _open_outputs()
    report.add("decrypt_sealed_outputs verified the Ed25519 signature, eph_ed25519_pub, sizes, S_next state, pins and weights")
    for name, original in originals.items():
        _need(decrypted.members.get(name) == original, f"{name} changed on the way")
    report.add("graph.db, graph.html and graph-state.json opened on the client, the same byte for byte")
    _need(_refuses_tampering(lambda raw: _open_outputs({"graph.db.enc": raw}), files["graph.db.enc"]), "a changed result was accepted")
    report.add("one flipped bit in the sealed graph is refused")

    opened_db = root / "client-graph.db"
    write_private_bytes(opened_db, decrypted.members["graph.db"])
    with contextlib.closing(sqlite3.connect(f"{opened_db.as_uri()}?mode=ro", uri=True)) as db:
        bios = dict(db.execute("SELECT preferred_name, short_bio FROM person_cards ORDER BY preferred_name"))
    _need(set(bios) == {c[1] for c in CONTACTS} and all(bios.values()), "the graph does not describe every contact")
    return {"manifest_sha256": hashlib.sha256(decrypted.manifest_bytes).hexdigest(), "files": sorted(files), "client_opened_byte_for_byte": True, "summaries": bios}


# ---- The whole run --------------------------------------------------------

def _check_request(mode: str, weights_dir: Path | None, jail: bool, keep_dir: Path | None) -> None:
    """Everything that can be refused before any work is done."""
    if mode not in DEFAULT_MODEL_NAMES:
        raise DemoUsageError(f"unknown mode: {mode}")
    if jail and not (sys.platform.startswith("linux") and platform.machine() == "x86_64"):
        raise DemoUsageError(f"--jail needs Linux on x86-64, and this is {platform.system()} on {platform.machine()}. Nothing was run. "
                             "Leave --jail out to run the demo without a jail.")
    if keep_dir is not None and os.path.lexists(keep_dir) and (not keep_dir.is_dir() or any(keep_dir.iterdir())):
        raise DemoUsageError(f"--keep-dir must be a new or an empty folder: {keep_dir}")
    if mode == "vllm":
        vllm_base_dir(weights_dir)
        if shutil.which("vllm") is None:
            raise DemoUsageError("--mode vllm needs the vllm command: install vLLM into the same Python environment")
    elif weights_dir is not None:
        raise DemoUsageError("--weights-dir is for --mode vllm; the local mode makes its own stub weights")


def run_tiny_demo(
    *,
    mode: str = "local",
    weights_dir: Path | None = None,
    served_model_name: str | None = None,
    jail: bool = False,
    simulate_hostile: bool = True,
    keep_dir: Path | None = None,
    say: Callable[[str], None] = lambda _line: None,
) -> dict[str, Any]:
    """Run the demo and return its report. Raises when any check does not hold; there is no report of a partial success."""
    keep_dir = None if keep_dir is None else Path(keep_dir).absolute()
    _check_request(mode, weights_dir, jail, keep_dir)
    model = served_model_name or DEFAULT_MODEL_NAMES[mode]
    start = time.monotonic()
    report = _Report(say)
    say(f"Tiny demo: one invented job, mode {mode}, jail {'on' if jail else 'off'}")
    parent = "/tmp" if os.access("/tmp", os.W_OK | os.X_OK) else None       # short, because the path of a Unix socket may be 104 bytes at most
    with contextlib.ExitStack() as cleanup:
        root = Path(os.path.realpath(tempfile.mkdtemp(prefix="tiny-demo-", dir=parent)))
        cleanup.callback(shutil.rmtree, root, ignore_errors=True)
        batch_root, job_dir = root / "jobs", root / "jobs" / JOB_ID
        for folder in (*(job_dir / name for name in JOB_FOLDERS), root / "model"):
            folder.mkdir(parents=True, mode=0o700)
        write_private_bytes(job_dir / JOB_STATE_FILENAME, canonical_json({"job_id": JOB_ID}))
        listener = None
        if simulate_hostile:
            listener = cleanup.enter_context(contextlib.closing(socket.create_server(("127.0.0.1", 0))))

        with report.step("The client seals its input, the worker opens it"):
            client_private, client_public = generate_x25519_keypair()           # the result will be sealed to this key
            input_manifest_sha256 = _seal_and_open_input(report, job_dir, _synthetic_input(listener.getsockname()[1] if listener else None))

        with report.step("The closed code and the weights are packed and pinned"):
            weights = Path(weights_dir).resolve() if weights_dir is not None else create_stub_weights(root / "weights", model)
            pins = _pack_and_verify(report, root, weights, model)

        with report.step("The model server and the job's proxy start"):
            socket_path, stub = root / "model" / "m.sock", None
            if mode == "local":
                stub = cleanup.enter_context(_stub_model(socket_path, model))
                report.add("a stub model listens on a Unix socket")
            else:
                cleanup.enter_context(_vllm_model(root, socket_path, weights, model, jail))
                report.add(f"vLLM serves {model} on a Unix socket" + (", in its own jail" if jail else ""))
            token = secrets.token_urlsafe(32)
            proxy = JobScopedVLLMProxy(job_id=JOB_ID, socket_path=root / "proxy" / "p.sock", upstream_uds=str(socket_path),
                                       cache_salt=secrets.token_hex(16), auth_token=token)
            cleanup.callback(proxy.close)
            proxy.start()
            wait_for_vllm_ready(uds_path=str(proxy.socket_path), api_key=token, timeout_s=10.0, poll_interval_s=0.05)
            report.add("the job's own proxy answers, with a token and a cache salt drawn for this run")

        with report.step("The box builds the graph"):
            out_dir = _run_box(report, root, batch_root, weights, proxy, token, jail)
            probe = _judge_probe(report, _read_probe(job_dir / "work" / "hostile_probe.json"), _was_reached(listener), jail) if listener else None

        with report.step("Open code draws the page"):
            planted = _draw_page(report, root, job_dir, out_dir, stub.answers if stub else (), jail=jail, hostile=simulate_hostile)

        with report.step("The worker seals and signs the result, the client opens it"):
            sealed = _seal_and_open_result(report, root, out_dir, pins, input_manifest_sha256, client_private, client_public)

        if keep_dir is not None:
            keep_dir.mkdir(parents=True, exist_ok=True)
            for path in (out_dir / "graph.db", out_dir / PAGE_FILENAME, root / CODE_FILENAME, root / PINS_FILENAME):
                shutil.copyfile(path, keep_dir / path.name)
            shutil.copytree(root / "sealed", keep_dir / "sealed")
        usage = proxy.usage_snapshot()
    result = {
        "ok": True, "mode": mode, "jail": jail, "simulate_hostile": simulate_hostile, "served_model_name": model,
        "elapsed_seconds": round(time.monotonic() - start, 3), "steps": report.steps, "closed_pins": pins, "proxy_usage": usage,
        "hostile": {"fake_page_planted": planted, "fake_page_discarded": planted, **(probe or {})} if simulate_hostile else None,
        "sealed": sealed, "keep_dir": None if keep_dir is None else str(keep_dir),
    }
    checks = [c["status"] for s in report.steps for c in s["checks"]]
    say(f"\nAll {checks.count('pass')} checks passed in {result['elapsed_seconds']:.2f} s."
        + ("" if jail else " The jail was off, so this run says nothing about isolation."))
    if keep_dir is not None:
        say(f"Kept in {keep_dir}: open graph.html in a browser.")
    return result


def main(argv: Sequence[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["--box-child"]:                               # how this program starts its own box; not an option for people
        return _box_child(argv[1:])
    parser = argparse.ArgumentParser(prog="run_tiny_demo", description="Run one invented job through the perimeter and check every step.")
    parser.add_argument("--mode", choices=sorted(DEFAULT_MODEL_NAMES), default="local", help="local: a stub model. vllm: a real one on a GPU")
    parser.add_argument("--weights-dir", type=Path, help="for --mode vllm: a folder that holds the model under base/")
    parser.add_argument("--served-model-name", help="default: " + ", ".join(f"{name} ({mode})" for mode, name in DEFAULT_MODEL_NAMES.items()))
    parser.add_argument("--jail", action=argparse.BooleanOptionalAction, default=False, help="run in the real jail (Linux on x86-64 only)")
    parser.add_argument("--simulate-hostile", action=argparse.BooleanOptionalAction, default=True, help="let the box misbehave")
    parser.add_argument("--keep-dir", type=Path, help="keep the graph, the page, the pins and the sealed files in this new or empty folder")
    parser.add_argument("--json", action="store_true", help="print a JSON report instead of the transcript")
    args = parser.parse_args(argv)
    try:
        result = run_tiny_demo(
            mode=args.mode, weights_dir=args.weights_dir, served_model_name=args.served_model_name, jail=args.jail,
            simulate_hostile=args.simulate_hostile, keep_dir=args.keep_dir,
            say=(lambda _line: None) if args.json else (lambda line: print(line, flush=True)),
        )
    except (DemoError, PackError, PerimeterProtocolError, SealerError, BatchSupervisorError, VLLMConfigError, VLLMRuntimeError) as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        print(f"run_tiny_demo: {exc}", file=sys.stderr)
        return 2 if isinstance(exc, DemoUsageError) else 1
    if args.json:
        print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
