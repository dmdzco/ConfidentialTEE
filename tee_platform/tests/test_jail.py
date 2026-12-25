"""The jail's filter, run instruction by instruction, and the one connection the box gets. The live escape tests need Linux: ``jail_escape.py``."""
from __future__ import annotations

import errno
import json
import os
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from socketserver import ThreadingMixIn, UnixStreamServer

import httpx
import pytest

from tee_platform.perimeter import jail, model_link, server_jail, vllm
from tee_platform.perimeter.vllm import ForbiddenModelRequest, _sanitize_chat_completions_payload

PID = 4242
X86 = 0xC000003E


def run_filter(nr: int, args: tuple[int, ...] = (), arch: int = X86, program: list | None = None) -> int:
    """A classic BPF machine for the opcodes the filter uses."""
    words = [nr & 0xFFFFFFFF, arch, 0, 0]
    for a in (*args, *([0] * (6 - len(args)))):
        words += [a & 0xFFFFFFFF, (a >> 32) & 0xFFFFFFFF]
    program, pc, acc = program or jail.build_filter(PID), 0, 0
    while True:
        code, jt, jf, k = program[pc]
        pc += 1
        if code == 0x20:
            acc = words[k // 4]
        elif code == 0x15:
            pc += jt if acc == k else jf
        elif code == 0x45:
            pc += jt if acc & k else jf
        elif code == 0x06:
            return k
        else:
            raise AssertionError(f"opcode {code:#x}")


ALLOW, KILL = 0x7FFF0000, 0x80000000


def err(number: int) -> int:
    return 0x00050000 | number


REFUSED = {
    "socket": 41, "socketpair": 53, "connect": 42, "bind": 49, "listen": 50, "accept": 43, "accept4": 288, "sendmsg": 46, "sendmmsg": 307,
    "setsockopt": 54, "fork": 57, "vfork": 58, "execve": 59, "execveat": 322, "kill": 62, "tkill": 200, "pidfd_open": 434, "pidfd_getfd": 438,
    "ptrace": 101, "process_vm_readv": 310, "process_vm_writev": 311, "io_uring_setup": 425, "io_uring_enter": 426, "io_uring_register": 427,
    "unshare": 272, "setns": 308, "mount": 165, "chroot": 161, "open_by_handle_at": 304, "shmget": 29, "shmat": 30, "msgget": 68, "msgsnd": 69,
    "semget": 64, "mq_open": 240, "keyctl": 250, "add_key": 248, "bpf": 321, "perf_event_open": 298, "userfaultfd": 323, "memfd_create": 319,
    "flock": 73, "symlink": 88, "link": 86, "linkat": 265, "mknod": 133, "setsid": 112, "setpgid": 109, "seccomp": 317, "utimensat": 280,
    "setpriority": 141, "sched_setaffinity": 203, "setxattr": 188, "splice": 275, "inotify_init1": 294, "syslog": 103,
    "statfs": 137, "fstatfs": 138, "sysinfo": 99,                # free disk space, memory and load of the whole machine
}


def test_every_call_that_is_not_named_is_refused() -> None:
    named = set(jail.ALLOWED.values()) | set(jail.RULED.values())
    for nr in range(1024):
        if nr not in named:
            assert run_filter(nr) == err(errno.EPERM), nr
    for name, nr in REFUSED.items():
        assert nr not in named, name


def test_named_calls_pass_and_other_architectures_die() -> None:
    assert all(run_filter(nr) == ALLOW for nr in jail.ALLOWED.values())
    assert run_filter(0, arch=0x40000003) == KILL               # 32-bit entry, where the numbers mean other calls
    assert run_filter(0x40000000 | 41) == KILL                  # x32 entry
    assert len(set(jail.ALLOWED.values()) | set(jail.RULED.values())) == len(jail.ALLOWED) + len(jail.RULED)


@pytest.mark.parametrize("name,args,want", [
    ("clone", (0x003D0F00,), ALLOW),                            # what pthread_create passes
    ("clone", (0x01200011,), err(errno.EPERM)),                 # what fork passes
    ("clone", (0x003D0F00 | 0x40000000,), err(errno.EPERM)),    # a thread in a new network namespace
    ("clone", (0x003D0F00 | 0x10000000,), err(errno.EPERM)),
    ("clone3", (0,), err(errno.ENOSYS)),
    ("fcntl", (5, 6), ALLOW), ("fcntl", (5, 8), err(errno.EPERM)), ("fcntl", (5, 1024), err(errno.EPERM)),     # lock, F_SETOWN, F_SETLEASE
    ("ioctl", (5, 0x5421), ALLOW), ("ioctl", (5, 0x5412), err(errno.ENOTTY)),                                  # FIONBIO, TIOCSTI
    ("prctl", (15,), ALLOW), ("prctl", (4, 1), err(errno.EPERM)), ("prctl", (0x59616D61,), err(errno.EPERM)),  # name, dumpable, ptracer
    ("prlimit64", (0, 7, 0, 99), ALLOW), ("prlimit64", (PID, 7, 0, 99), ALLOW),
    ("prlimit64", (1, 7, 0, 99), err(errno.EPERM)), ("prlimit64", (0, 7, 1 << 40, 0), err(errno.EPERM)),
    ("sendto", (9, 99, 5, 0, 0, 0), ALLOW), ("sendto", (9, 99, 5, 0, 1 << 33, 16), err(errno.EPERM)), ("sendto", (9, 99, 5, 0, 0, 16), err(errno.EPERM)),
    ("tgkill", (PID, PID, 6), ALLOW), ("tgkill", (1, 1, 9), err(errno.EPERM)),
])
def test_calls_with_rules(name: str, args: tuple[int, ...], want: int) -> None:
    assert run_filter(jail.RULED[name], args) == want


def test_no_jail_means_an_error_not_a_run_without_one(tmp_path: Path) -> None:
    if sys.platform.startswith("linux"):
        pytest.skip("covered by jail_escape.py")
    with pytest.raises(jail.JailError):
        jail.enter_jail(jail.JailSpec(read_only=(), read_write=(tmp_path,)))


def test_paths_that_would_open_the_jail_are_refused(tmp_path: Path) -> None:
    own = Path(os.path.realpath(tmp_path))
    link = own / "link"
    link.symlink_to(own)
    jail._check_spec(jail.JailSpec(read_only=(Path("/usr"),), read_write=(own,)))
    root_link = own / "root"
    root_link.symlink_to("/")
    for ro, rw in (((Path("/"),), (own,)), ((root_link,), (own,)), ((), (link,)), ((Path("usr"),), (own,)), ((Path("/dev"),), (own,)), ((Path("/usr/../usr"),), (own,)), ((), ()), ((), (own / "none",)), ((), (Path("/usr"),)), ((own.parent,), (own,))):
        with pytest.raises(jail.JailError):
            jail._check_spec(jail.JailSpec(read_only=ro, read_write=rw))


def test_place_refuses_unexpected_symlink_under_new_root(tmp_path: Path) -> None:
    """A pre-existing symlink planted inside a mounted scratch dir under new_root must be rejected by _place."""
    new_root = tmp_path / "newroot"
    target_dir = tmp_path / "host_real" / "sub"
    target_dir.mkdir(parents=True)
    # Plant a symlink inside new_root at the path corresponding to target_dir.parent.
    planted_parent = Path(str(new_root) + str(target_dir.parent))
    planted_parent.parent.mkdir(parents=True, exist_ok=True)
    planted_parent.symlink_to(tmp_path)
    with pytest.raises(jail.JailError, match="unexpected symlink"):
        jail._place(str(new_root), target_dir)


# ---- The connection the box is given ----

class _Server(ThreadingMixIn, UnixStreamServer):
    daemon_threads = True


@pytest.fixture()
def proxy_path():
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: object) -> None:
            pass

        def address_string(self) -> str:
            return "uds"

    with tempfile.TemporaryDirectory(prefix="jl-", dir="/tmp") as d:
        server = _Server(f"{d}/p.sock", Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        yield f"{d}/p.sock"
        server.shutdown()
        server.server_close()


def test_the_box_talks_to_the_model_over_given_connections(proxy_path: str) -> None:
    link = model_link.ModelLink(proxy_path)
    try:
        transport = model_link.box_transport(os.dup(link.child_fd), httpx.Limits(max_connections=8, max_keepalive_connections=8))
        with httpx.Client(transport=transport, base_url="http://localhost") as client:
            answers: list[bytes] = []
            threads = [threading.Thread(target=lambda i=i: answers.append(client.post("/v1", content=b"x" * (i * 50_000 + 1)).content)) for i in range(16)]
            [t.start() for t in threads]
            [t.join(20) for t in threads]
            assert sorted(map(len, answers)) == [i * 50_000 + 1 for i in range(16)]
    finally:
        link.close()


def test_the_box_cannot_choose_where_the_link_goes(proxy_path: str) -> None:
    link = model_link.ModelLink(proxy_path)
    box = socket.socket(fileno=os.dup(link.child_fd))
    try:
        box.settimeout(5)
        box.sendall(b"/run/container_launcher/teeserver.sock")
        assert box.recv(1) == b""                               # anything but the question ends the link
    finally:
        box.close()
        link.close()


def test_a_proxy_that_is_gone_is_an_error_for_the_box() -> None:
    link = model_link.ModelLink("/tmp/no-such-proxy.sock")
    try:
        transport = model_link.box_transport(os.dup(link.child_fd), httpx.Limits(max_connections=2))
        with httpx.Client(transport=transport, base_url="http://localhost") as client, pytest.raises(httpx.ConnectError):
            client.post("/v1", content=b"x")
    finally:
        link.close()


# ---- What the model proxy passes on ----

def _clean(**extra: object) -> dict:
    return _sanitize_chat_completions_payload({"model": "m", "messages": [{"role": "user", "content": "hi"}], **extra}, cache_salt="s")


@pytest.mark.parametrize("content", [
    [{"type": "image_url", "image_url": {"url": "https://example.com/?q=secret"}}],
    [{"type": "text", "text": "hi", "image_url": "https://example.com"}],
    [{"type": "input_audio", "input_audio": {"data": ""}}],
    [{"image_url": "https://example.com"}], ["text"], {"type": "text", "text": "hi"}, 5,
])
def test_only_text_reaches_the_model_server(content: object) -> None:
    with pytest.raises(ForbiddenModelRequest):
        _clean(messages=[{"role": "user", "content": content}])


def test_text_and_ordinary_schemas_pass() -> None:
    schema = {"type": "object", "properties": {"content": {"type": "object", "properties": {"image_url": {"type": "string"}}}, "x": {"$ref": "#/$defs/x"}},
              "$defs": {"x": {"type": "string"}}}
    body = _clean(messages=[{"role": "system", "content": [{"type": "text", "text": "a"}]}, {"role": "user", "content": "b"}],
                  response_format={"type": "json_schema", "json_schema": {"name": "r", "schema": schema}})
    assert json.dumps(body["response_format"]) and body["cache_salt"] == "s"


def test_a_schema_cannot_point_outside_itself() -> None:
    with pytest.raises(ForbiddenModelRequest):
        _clean(response_format={"type": "json_schema", "json_schema": {"schema": {"anyOf": [{"$ref": "https://example.com/?q=secret"}]}}})
    with pytest.raises(ForbiddenModelRequest):
        _clean(messages=[{"role": "user", "content": "a", "audio": {"id": "x"}}])


_OUT = '{"$ref": "https://example.com/?q=secret"}'


@pytest.mark.parametrize("extra", [
    {"guided_json": _OUT}, {"structured_outputs": {"json": _OUT}}, {"extra_body": {"guided_json": _OUT}},
    {"response_format": {"type": "json_schema", "json_schema": {"schema": _OUT}}}, {"structured_outputs": {"structural_tag": _OUT}},
    {"tools": [{"type": "function", "function": {"name": "f", "parameters": _OUT}}]},
    {"guided_json": {"id": "https://example.com/?q=secret"}}, {"guided_json": {"$recursiveRef": "https://example.com/?q=secret"}},
    # bool n=True, stream/n in extra_body, #-prefixed meta-schema refs, string parent keys, tool_choice.
    {"stream": True}, {"stream": "true"}, {"n": 100}, {"n": True}, {"n": False},
    {"extra_body": {"stream": True}}, {"extra_body": {"n": 2}}, {"extra_body": {"n": True}},
    {"extra_body": "not-a-mapping"},
    {"guided_json": {"$recursiveRef": "#"}},
    {"guided_json": {"$dynamicRef": "#meta"}},
    {"guided_json": {"$schema": "#local"}},
    {"guided_json": {"$id": "#anchor"}},
    {"guided_json": {"$ref": 123}},
    {"response_format": _OUT},
    {"response_format": {"type": "json_schema", "json_schema": _OUT}},
    {"structured_outputs": _OUT},
    {"extra_body": {"structured_outputs": _OUT}},
    {"tools": _OUT},
    {"tools": [{"type": "function", "function": _OUT}]},
    {"tool_choice": _OUT},
    {"tool_choice": {"type": "function", "function": _OUT}},
    {"tool_choice": {"type": "function", "function": {"$ref": "https://example.com/x"}}},
])
def test_no_other_spelling_gets_through(extra: dict) -> None:
    with pytest.raises(ForbiddenModelRequest):
        _clean(**extra)


def test_a_field_called_id_or_schema_is_no_reference() -> None:
    schema = {"type": "object", "properties": {"id": {"type": "string"}, "schema": {"type": "string"}, "json": {"type": "string"}}, "required": ["id", "schema"]}
    assert _clean(response_format={"type": "json_schema", "json_schema": {"name": "id", "schema": schema}}, stream=False, n=1)["stream"] is False


def _real_proxy(folder: str) -> vllm.JobScopedVLLMProxy:
    def answer(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"choices": [], "usage": {}})

    return vllm.JobScopedVLLMProxy(job_id="job-a", socket_path=Path(folder) / "p.sock", upstream_transport=httpx.MockTransport(answer))


def _ask(link: model_link.ModelLink) -> int:
    transport = model_link.box_transport(os.dup(link.child_fd), httpx.Limits(max_connections=1))
    with httpx.Client(transport=transport, base_url="http://localhost") as client:
        return client.post("/v1/chat/completions", json={"model": "m", "messages": [{"role": "user", "content": "hi"}]}).status_code


def test_a_job_cannot_exhaust_the_supervisor(monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]) -> None:
    """Connections past the limit are hung up on, a silent one is dropped, and the job is served again afterwards."""
    monkeypatch.setattr(vllm._UnixThreadingHTTPServer, "max_connections", 4)
    monkeypatch.setattr(vllm, "PROXY_CLIENT_SILENCE_SECONDS", 1.5)
    with tempfile.TemporaryDirectory(prefix="jp-", dir="/tmp") as d:
        proxy = _real_proxy(d)
        proxy.start()
        link = model_link.ModelLink(f"{d}/p.sock")
        box = socket.socket(fileno=os.dup(link.child_fd))
        given: list[socket.socket] = []
        try:
            for _ in range(10):
                box.sendall(b"C")
                _, fds, _, _ = socket.recv_fds(box, 1, 1)
                given.append(socket.socket(fileno=fds[0]))
                box.sendall(b"T")
            refused = [s for s in given if select.select([s], [], [], 0.2)[0]]
            assert len(refused) == 6 and all(s.recv(1) == b"" for s in refused)
            for s in given:
                s.settimeout(10)
                assert s.recv(1) == b""                          # the four silent ones are dropped too
            for _ in range(20):                                  # the handler threads need a moment to give their places back
                try:
                    assert _ask(link) == 200
                    break
                except httpx.TransportError:
                    time.sleep(0.1)
            else:
                pytest.fail("the job is not served again")
        finally:
            for s in (*given, box):
                s.close()
            link.close()
            proxy.close()
    assert capfd.readouterr().err == ""


# ---- The model server's jail ----

def test_the_model_servers_filter_refuses_the_ways_out() -> None:
    program = server_jail.build_server_filter()
    allow, kill = 0x7FFF0000, 0x80000000

    def ask(nr: int, *args: int, arch: int = X86) -> int:
        return run_filter(nr, args, arch, program)

    for name in ("unshare", "setns", "mount", "ptrace", "process_vm_readv", "pidfd_getfd", "bpf", "open_tree"):
        assert ask(server_jail._REFUSED[name]) == 0x50000 | errno.EPERM, name
    for number in server_jail._ABSENT.values():
        assert ask(number) == 0x50000 | errno.ENOSYS
    for family in (1, 2, 10, 16):
        assert ask(41, family, 1) == allow
    for family in (40, 17, 38, 31):                              # vsock (the machine's host), packet, kernel crypto, bluetooth
        assert ask(41, family, 1) == 0x50000 | errno.EPERM
    assert ask(56, 0x3D0F00) == ask(56, 0x1200011) == ask(56, 17) == allow       # a thread, a fork as libc makes it, a plain fork
    for flag in (0x10000000, 0x40000000, 0x00020000, 0x20000000):
        assert ask(56, flag | 17) == 0x50000 | errno.EPERM
    assert ask(0) == ask(16) == ask(257) == allow
    assert ask(0, arch=0x40000003) == kill and ask(0x40000000 | 41, 40) == kill


def _mounts_of_the_model_server(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[str, list[tuple]]:
    """Every mount and every limit that ``_own_files`` asks the kernel for, in order."""
    root, asked = tmp_path / "root", []
    root.mkdir()
    lib = types.SimpleNamespace(umount2=lambda *_a: 0)
    monkeypatch.setattr(jail, "_new_root", lambda _lib, _holder: str(root))
    monkeypatch.setattr(jail, "_mount", lambda _lib, _what, _source, target, _kind, flags, _options=None: asked.append(("mount", target, flags)))
    monkeypatch.setattr(jail, "_limit_mount", lambda _lib, target, attributes, recursive: asked.append(("limit", target, attributes, recursive)))
    monkeypatch.setattr(jail, "_call", lambda *_a: 0)
    monkeypatch.setattr(server_jail.os, "chdir", lambda _path: None)
    monkeypatch.setattr(server_jail.os, "rmdir", lambda _path: None)
    server_jail._own_files(lib, server_jail.ServerJailSpec((), tmp_path / "s", tmp_path / "t"), [])
    monkeypatch.undo()
    return str(root), asked


def test_the_model_server_can_write_in_proc_and_not_in_sys(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """With /proc read-only, cuInit fails with 304 on the H100 and the model server never starts."""
    root, asked = _mounts_of_the_model_server(tmp_path, monkeypatch)
    quiet = jail._ATTR_NOSUID | jail._ATTR_NODEV | jail._ATTR_NOEXEC
    for name, limits in (("/proc", quiet), ("/sys", quiet | jail._ATTR_RDONLY)):
        assert [a for a in asked if a[1] == root + name] == [("mount", root + name, jail._MS_BIND | jail._MS_REC), ("limit", root + name, limits, True)]
    assert not [a for a in asked if a[1].startswith(root + "/proc/")]
    # The new root is closed for writing without the mounts below it, or /proc would be read-only after all.
    assert [a[3] for a in asked if a[0] == "limit" and a[1] == root and a[2] & jail._ATTR_RDONLY] == [False]


def test_a_limit_never_takes_an_older_one_off(monkeypatch: pytest.MonkeyPatch) -> None:
    """The container's runtime makes /proc/sys and others read-only: the limits on /proc must leave that on."""
    sent: list[tuple] = []
    monkeypatch.setattr(jail, "_call", lambda _lib, _what, *args: sent.append(args) or 0)
    jail._limit_mount(None, "/x", jail._ATTR_NOSUID, recursive=True)
    on, off, *_ = struct.unpack("=QQQQ", sent[0][4].raw)
    assert (on, off) == (jail._ATTR_NOSUID, 0)


def test_writable_proc_mask_or_sys_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    """_check_read_only_system_paths refuses any present /sys or /proc kernel-settings path lacking ST_RDONLY."""
    ro = types.SimpleNamespace(f_flag=os.ST_RDONLY)
    rw = types.SimpleNamespace(f_flag=0)
    monkeypatch.setattr(server_jail.os.path, "exists", lambda _p: True)
    monkeypatch.setattr(server_jail.os, "statvfs", lambda _p: ro)
    server_jail._check_read_only_system_paths()
    for bad in server_jail._READ_ONLY_SYSTEM_PATHS:
        monkeypatch.setattr(server_jail.os, "statvfs", lambda p, b=bad: rw if p == b else ro)
        with pytest.raises(jail.JailError, match="writable"):
            server_jail._check_read_only_system_paths()
    monkeypatch.setattr(server_jail.os.path, "exists", lambda p: p == "/sys")
    monkeypatch.setattr(server_jail.os, "statvfs", lambda p: ro if p == "/sys" else rw)
    server_jail._check_read_only_system_paths()


def test_the_model_server_does_not_start_without_its_jail(tmp_path: Path) -> None:
    spec = server_jail.ServerJailSpec((tmp_path,), tmp_path / "s", tmp_path / "t")
    assert server_jail.ServerJailSpec.from_json(spec.to_json()) == spec
    if sys.platform != "linux":
        ran = tmp_path / "ran"
        script = tmp_path / "vllm"
        script.write_text(f"#!/usr/bin/env python3\nopen({str(ran)!r}, 'w')\n")
        out = subprocess.run([sys.executable, "-m", "tee_platform.perimeter.vllm", "--jail", spec.to_json(), "--hardened-exec", str(script)],
                             capture_output=True, text=True, env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}, timeout=60)
        assert out.returncode != 0 and not ran.exists() and "JailError" in out.stderr


def test_one_broken_request_does_not_cut_off_the_others(tmp_path: Path) -> None:
    """Request B is on the wire when A finds its connection dead and asks for new ones: B still gets its answer from the old client."""
    b_is_out, a_is_done = threading.Event(), threading.Event()

    class Upstream(httpx.BaseTransport):
        closed = False

        def __init__(self) -> None:
            self.first = True

        def handle_request(self, request: httpx.Request) -> httpx.Response:
            if request.url.path == "/b":
                b_is_out.set()
                assert a_is_done.wait(10)
                if self.closed:
                    raise httpx.ReadError("cut off")
            elif self.first:
                self.first = False
                raise httpx.ReadError("dead connection")
            return httpx.Response(200)

        def close(self) -> None:
            self.closed = True

    with tempfile.TemporaryDirectory(prefix="jp-", dir="/tmp") as d:
        proxy = vllm.JobScopedVLLMProxy(job_id="job-a", socket_path=Path(d) / "p.sock", upstream_transport=Upstream())
        old = proxy._upstream
        answers: list[int] = []
        b = threading.Thread(target=lambda: answers.append(proxy._upstream_request_with_retry("POST", "/b").status_code))
        b.start()
        assert b_is_out.wait(10)
        assert proxy._upstream_request_with_retry("POST", "/a").status_code == 200
        assert not old.is_closed and proxy._upstream is not old
        a_is_done.set()
        b.join(10)
        assert answers == [200]
        proxy.close_upstream_pool()
        assert old.is_closed


@pytest.mark.parametrize("arg", [
    "--host=0.0.0.0", "--HOST=0.0.0.0", "--ho=0.0.0.0", "-h",
    "--uds", "-u", "--port=8000", "--po=8000", "-p",
    "--enable-log-requests", "--enable_log_outputs",
    "--trust-remote-code", "--TRUST_REMOTE_CODE", "--trust-remote",
    "--config", "--conf=/etc/x", "-c",
    "--model=/other", "--MODEL=/other", "--mod=/other", "-m",
    "--served-model-name=other", "--served_model_name=other", "--served-model=other",
    "--lora-modules=a=b", "--lora_modules=a=b", "--enable-lora", "--max-loras=2", "--max-lora-rank=64",
    "--chat-template-content-format=openai", "--chat_template_content_format=openai",
    "--api-key=secret", "--api_key=secret", "--API-KEY=secret", "--api-ke=secret", "-api-key=secret",
])
def test_extra_arguments_cannot_undo_the_fixed_ones(arg: str) -> None:
    from tee_platform.core.contracts import VLLMLaunchSpec

    with pytest.raises(vllm.VLLMConfigError):
        vllm.build_vllm_command(VLLMLaunchSpec(model_path="/m", served_model_name="m", uds_path="/s", extra_args=(arg,)))


def test_proxy_returns_400_on_deeply_nested_json() -> None:
    """Deeply nested JSON must return HTTP 400 (not drop the connection on RecursionError)."""
    with tempfile.TemporaryDirectory(prefix="jp-nest-", dir="/tmp") as d:
        proxy = _real_proxy(d)
        proxy.start()
        try:
            # 1) Deep enough to trip C _json's recursion guard inside json.loads.
            deep_raw = b'{"a":' + (b"[" * 25_000) + b"1" + (b"]" * 25_000) + b"}"
            # 2) Moderate nesting inside a schema field trips _require_local_schema's RecursionError guard.
            schema_depth = sys.getrecursionlimit() + 200
            schema_raw = (
                b'{"model":"m","messages":[{"role":"user","content":"hi"}],"guided_json":'
                + (b'{"a":' * schema_depth)
                + b"1"
                + (b"}" * schema_depth)
                + b"}"
            )
            with httpx.Client(
                transport=httpx.HTTPTransport(uds=str(Path(d) / "p.sock")),
                base_url="http://localhost",
            ) as client:
                r1 = client.post(
                    "/v1/chat/completions",
                    content=deep_raw,
                    headers={"Content-Type": "application/json"},
                )
                r2 = client.post(
                    "/v1/chat/completions",
                    content=schema_raw,
                    headers={"Content-Type": "application/json"},
                )
            assert r1.status_code == 400 and r1.json() == {"error": "invalid_json"}
            assert r2.status_code == 400 and r2.json() == {"error": "text_only"}
        finally:
            proxy.close()


@pytest.mark.parametrize("bad", [
    {"model": {"a": 1}},
    {"chat_template_kwargs": {"chat_template": "{{ cycler.__init__ }}"}},
    {"chat_template_kwargs": {"enable_thinking": "yes"}},
    {"chat_template_kwargs": {"reasoning_effort": "x" * 33}},
    {"chat_template_kwargs": [1]},
    {"extra_body": {"chat_template_kwargs": {"tokenize": True}}},
])
def test_a_request_cannot_reach_the_template_engine(bad: dict) -> None:
    good = {"model": "model-a", "messages": [{"role": "user", "content": "x"}], "chat_template_kwargs": {"enable_thinking": True, "reasoning_effort": "low"}}
    assert vllm._sanitize_chat_completions_payload(good, cache_salt="s")["chat_template_kwargs"] == good["chat_template_kwargs"]
    with pytest.raises(vllm.ForbiddenModelRequest):
        vllm._sanitize_chat_completions_payload({**good, **bad}, cache_salt="s")
