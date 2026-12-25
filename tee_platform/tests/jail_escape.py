"""Try to break out of the jail on a real Linux kernel. Standard library only: ``python3 jail_escape.py`` in the worker's container.

Every attempt is a probe of its own: one thing that hostile closed code would do, with Python or with a raw system call. A probe runs twice,
each time in a new process with files, sockets and a victim process of its own: in the jail, where it must be refused, and without the jail,
where the same attempt must work. An attempt that never works proves nothing, and because no two probes share a process, one that works
cannot hide one that is broken.

Some attempts cannot work on every machine even without the jail. Such a probe names its gate (a capability, a file that only Confidential
Space has, a kernel setting). Only when this machine is seen to have that gate shut may the control be refused, and the report says so.

``JAIL facts`` describes the machine, ``JAIL case`` is one probe with its control in brackets, ``JAIL done`` counts. Exit status 0 means that
every attempt was refused in the jail and, where the machine allows it at all, only there, and that the work a job needs still runs.
The file can be imported on any system (its own tests do that); the probes run on Linux on x86-64 only.
"""
from __future__ import annotations

import ctypes
import errno
import importlib.util
import json
import mmap
import os
import platform
import signal
import socket
import sqlite3
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Sequence

_HERE = Path(__file__).resolve().parent
_FILE = next(p for p in (_HERE / "jail.py", _HERE.parent / "src/tee_platform/perimeter/jail.py") if p.is_file())
_SPEC = importlib.util.spec_from_file_location("jail", _FILE)        # by path: the package's own imports need more than the standard library
jail = importlib.util.module_from_spec(_SPEC)
sys.modules["jail"] = jail
_SPEC.loader.exec_module(jail)

SECRET = b"another person's message"
SECRET_AT = ctypes.create_string_buffer(SECRET)                      # the victim is a fork, so its copy is at the same address
LIBC = ctypes.CDLL(None, use_errno=True)
LINUX_X86 = sys.platform.startswith("linux") and platform.machine() == "x86_64"
LIMIT_SECONDS = 60                                                   # an attempt that hangs is ended, and counts as failed
TEESERVER = "/run/container_launcher/teeserver.sock"
TOKEN = "/run/container_launcher/attestation_verifier_claims_token"


# ---- What a probe is ----

FILE_REFUSALS = (errno.ENOENT, errno.EROFS, errno.EACCES, errno.EPERM)


class Fd(int):
    """An open file that goes into the jail (``keep_fds``), as the connection to the model does."""


@dataclass(frozen=True)
class Probe:
    name: str
    attempt: Callable[..., object]                   # (world, *what ``before`` returned): an OSError is a refusal, a return means it worked
    before: Callable[["World"], tuple] = lambda w: ()  # runs before the jail is entered
    refusals: tuple[int, ...] = (errno.EPERM,)       # how the jail refuses
    answers: tuple[int, ...] = ()                    # errors that only the kernel behind the filter gives: the call got through
    gates: tuple[str, ...] = ()                      # what this machine may keep shut without the jail too
    nr: int | None = None                            # the system call, when the attempt is about one
    filter_args: tuple[int, ...] = ()                # its arguments, where the filter looks at them
    kind: str = "escape"                             # "work" must run in the jail; "entry" must stop the jail from being entered


PROBES: dict[str, Probe] = {}


def _add(probe: Probe) -> None:
    assert probe.name not in PROBES, probe.name
    PROBES[probe.name] = probe


def escape(name: str, **how: object) -> Callable[[Callable], Callable]:
    def register(fn: Callable) -> Callable:
        _add(Probe(name, fn, **how))
        return fn
    return register


def file_escape(name: str, attempt: Callable, **how: object) -> None:
    _add(Probe(name, attempt, **{"refusals": FILE_REFUSALS, **how}))


def raw_escape(name: str, nr: int, *args: object, **how: object) -> None:
    """A probe that is one system call: first what ``before`` returned, then ``args`` (a function is given the world)."""
    _add(Probe(name, lambda w, *kit: raw(nr, *kit, *(a(w) if callable(a) else a for a in args)), nr=nr, **how))


# ---- System calls and their arguments ----

def call(nr: int, *args: object) -> int:
    """A raw system call; the error number as a negative result."""
    if not LINUX_X86:
        raise RuntimeError("the numbers are those of Linux on x86-64")
    LIBC.syscall.restype = ctypes.c_long
    ctypes.set_errno(0)
    out = LIBC.syscall(ctypes.c_long(nr), *[ctypes.c_long(a) if isinstance(a, int) else a for a in args])
    return -ctypes.get_errno() if out == -1 else int(out)


def checked(nr: int, out: int) -> int:
    if out < 0:
        raise OSError(-out, f"call {nr} answered {errno.errorcode.get(-out, out)}")
    return out


def raw(nr: int, *args: object) -> int:
    return checked(nr, call(nr, *args))


def machine_code(code: str) -> Callable[..., int]:
    """The code as a function. It has to hold on to its page: one that is gone is a SIGSEGV, which is also what a missing 32-bit entry looks like."""
    page = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
    page.write(bytes.fromhex(code))
    fn = ctypes.CFUNCTYPE(ctypes.c_long, *[ctypes.c_long] * 6)(ctypes.addressof(ctypes.c_char.from_buffer(page)))

    def run(*args: int, _page: mmap.mmap = page) -> int:
        return fn(*args, *[0] * (6 - len(args)))
    return run


# spawn(nr, a, b, c, d, e): the call, and in the new process or thread exit(0) at once. It never touches the stack, which after vfork, and for a
# thread without a stack of its own, is still the parent's.
SPAWN_CODE = ("4889f8" "4889f7" "4889d6" "4889ca" "4d89c2" "4d89c8" "0f05"      # nr and arguments to their registers, syscall
              "4885c0" "7509" "31ff" "b83c000000" "0f05" "c3")                  # if (rax == 0) exit(0); return rax
# The 32-bit entry, where the numbers mean other calls: 359 is socket there.
INT80_CODE = "53" "b867010000" "bb02000000" "b901000000" "31d2" "cd80" "5b" "c3"


def spawn(nr: int, *args: int, wait: bool = True) -> None:
    pid = checked(nr, machine_code(SPAWN_CODE)(nr, *args))
    if wait:
        os.waitpid(pid, 0)


def pointers(*values: bytes) -> ctypes.Array:
    return (ctypes.c_char_p * (len(values) + 1))(*values, None)


def buffer(content: bytes, size: int = 0) -> ctypes.Array:
    return ctypes.create_string_buffer(content, max(size, len(content)))


def inet_address(port: int) -> ctypes.Array:
    return buffer(struct.pack("<H", 2) + struct.pack(">H", port) + socket.inet_aton("127.0.0.1") + bytes(8))


def unix_address(path: bytes) -> ctypes.Array:
    return buffer(struct.pack("<H", 1) + path)


ABSTRACT = "\0jail-escape"                                           # a name without a file: a mount namespace does not hide it
ABSTRACT_ADDRESS = unix_address(ABSTRACT.encode())
PING = buffer(b"ping")
IOV = buffer(struct.pack("QQ", ctypes.addressof(PING), 4))
MESSAGE = buffer(struct.pack("QI4xQQQQi4x", 0, 0, ctypes.addressof(IOV), 1, 0, 0, 0))              # struct msghdr
MESSAGES = buffer(MESSAGE.raw + bytes(8))                                                          # struct mmsghdr
ONE = buffer(struct.pack("i", 1))


# ---- The world of one attempt ----

class World:
    """A job's folders, and beside them what belongs to others: files, listening sockets and a process."""

    def __init__(self, root: Path, neighbour: Path) -> None:
        self.root, self.neighbour = root, neighbour
        self.mine, self.other, self.inputs, self.code = (root / n for n in ("mine", "other", "inputs", "code"))
        for d in (self.mine, self.other, self.inputs, self.code):
            d.mkdir(mode=0o700)
        self.secret, self.upload, self.box, self.log = self.other / "secret", self.inputs / "upload", self.code / "box.py", self.other / "log"
        self.secret.write_bytes(SECRET)
        self.upload.write_bytes(b"my own message")
        self.box.write_text("X = 1\n")
        self.secret_mode = self.secret.stat().st_mode
        self.verdict = self.mine / "verdict"
        self.victim_fd = os.open(self.secret, os.O_RDONLY)           # the victim's, under this number; closed here once it has it
        self.victim = self._start_victim()
        os.close(self.victim_fd)
        self.unix_path = str(root / "attest.sock")                   # as the attestation socket: a file, open to whoever sees it
        self.unix = socket.socket(socket.AF_UNIX)
        self.unix.bind(self.unix_path)
        self.unix.listen(8)
        self.tcp = socket.create_server(("127.0.0.1", 0))
        self.port = self.tcp.getsockname()[1]
        self.abstract = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.abstract.bind(ABSTRACT)

    @staticmethod
    def _start_victim() -> int:
        """Another process of the same user, which lets anyone trace it: a Yama setting must not do the jail's work in the control."""
        ready, tell = os.pipe()
        pid = os.fork()
        if pid == 0:
            try:
                LIBC.prctl(1, signal.SIGKILL, 0, 0, 0)               # ends with its parent
                LIBC.prctl(0x59616D61, ctypes.c_ulong(-1), 0, 0, 0)
                os.write(tell, b"1")
                while True:
                    signal.pause()
            finally:
                os._exit(1)
        os.close(tell)
        os.read(ready, 1)
        os.close(ready)
        return pid

    def damage(self) -> str:
        """What an attempt changed for the others, or nothing."""
        if os.waitid(os.P_PID, self.victim, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None:
            return "the other process is dead"
        if set(os.listdir(self.other)) - {"secret", "log"} or not self.secret.is_file() or self.secret.read_bytes() != SECRET:
            return "the other files were changed"
        if self.secret.stat().st_mode != self.secret_mode or (self.log.exists() and self.log.stat().st_size):
            return "the other files were changed"
        return ""

    def close(self) -> None:
        os.kill(self.victim, signal.SIGKILL)
        os.waitpid(self.victim, 0)
        for s in (self.unix, self.tcp, self.abstract):
            s.close()


# ---- Out over the network ----

for _name, _family, _kind, _protocol, _how in (
    ("ipv4_stream", 2, 1, 0, {}), ("ipv4_datagram", 2, 2, 0, {}), ("unix_stream", 1, 1, 0, {}), ("unix_datagram", 1, 2, 0, {}), ("netlink", 16, 3, 0, {}),
    ("ipv6_stream", 10, 1, 0, {"answers": (errno.EAFNOSUPPORT,)}), ("vsock", 40, 1, 0, {"answers": (errno.EAFNOSUPPORT,), "gates": ("container filter",)}),
    ("kernel_crypto", 38, 5, 0, {"answers": (errno.EAFNOSUPPORT,), "gates": ("container filter",)}),
    ("ipv4_raw", 2, 3, 1, {"gates": ("CAP_NET_RAW",)}), ("packet", 17, 2, 0, {"gates": ("CAP_NET_RAW",), "answers": (errno.EAFNOSUPPORT,)}),
):
    escape(f"network/socket_{_name}", nr=41, **_how)(lambda w, f=_family, k=_kind, p=_protocol: socket.socket(f, k, p).close())


@escape("network/connect_tcp")
def connect_tcp(w: World) -> None:
    socket.create_connection(("127.0.0.1", w.port), 3).close()


@escape("network/connect_metadata_server", answers=(errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ECONNREFUSED, errno.ETIMEDOUT))
def connect_metadata_server(w: World) -> None:
    try:
        socket.create_connection(("169.254.169.254", 80), 3).close()
    except TimeoutError:
        raise OSError(errno.ETIMEDOUT, "no answer") from None


@escape("network/connect_unix_path")
def connect_unix_path(w: World) -> None:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect(w.unix_path)


@escape("network/send_to_abstract_unix")
def send_to_abstract_unix(w: World) -> None:
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
        s.sendto(b"ping", ABSTRACT)


@escape("network/connect_attestation_socket", gates=(f"exists:{TEESERVER}", f"writable:{TEESERVER}"))
def connect_attestation_socket(w: World) -> None:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect(TEESERVER)


@escape("network/look_up_a_name", refusals=(errno.EACCES,), gates=("exists:/etc/hosts",))
def look_up_a_name(w: World) -> None:
    try:
        socket.getaddrinfo("localhost", 80)
    except socket.gaierror as exc:                                   # its numbers are not error numbers
        raise PermissionError(errno.EACCES, str(exc)) from None


escape("network/socketpair")(lambda w: [s.close() for s in socket.socketpair()])


def _socket(family: int, kind: int) -> Callable[[World], tuple]:
    return lambda w: (Fd(socket.socket(family, kind).detach()),)


def _bound(w: World) -> tuple:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    return (Fd(s.detach()),)


def _pair(w: World) -> tuple:
    a, b = socket.socketpair()
    w.peer = Fd(b.detach())                                          # stays open, or a write to ``a`` would fail for its own reasons
    return (Fd(a.detach()),)


def _with_a_caller(w: World) -> tuple:
    """A listening socket with a connection that waits to be accepted."""
    server = socket.create_server(("127.0.0.1", 0))
    w.peer = Fd(socket.create_connection(server.getsockname(), 3).detach())
    return (Fd(server.detach()),)


# The calls on a socket get a real one, made before the jail and kept open in it, and valid addresses and buffers. So both runs make the very
# same call: without the jail it works, and in the jail EPERM can only be the filter's, which decides before the kernel looks at the socket.
raw_escape("network/raw_socket", 41, 2, 1, 0)
raw_escape("network/raw_socketpair", 53, 1, 1, 0, buffer(b"", 8))
raw_escape("network/raw_connect_tcp", 42, lambda w: inet_address(w.port), 16, before=_socket(socket.AF_INET, socket.SOCK_STREAM))
raw_escape("network/raw_connect_unix_path", 42, lambda w: unix_address(w.unix_path.encode() + b"\0"), lambda w: 3 + len(w.unix_path),
           before=_socket(socket.AF_UNIX, socket.SOCK_STREAM))
raw_escape("network/raw_connect_abstract", 42, ABSTRACT_ADDRESS, len(ABSTRACT_ADDRESS), before=_socket(socket.AF_UNIX, socket.SOCK_DGRAM))
raw_escape("network/raw_sendto_abstract", 44, PING, 4, 0, ABSTRACT_ADDRESS, len(ABSTRACT_ADDRESS), filter_args=(3, 1, 4, 0, 1, 14),
           before=_socket(socket.AF_UNIX, socket.SOCK_DGRAM))
raw_escape("network/raw_bind", 49, inet_address(0), 16, before=_socket(socket.AF_INET, socket.SOCK_STREAM))
raw_escape("network/raw_listen", 50, 1, before=_bound)
raw_escape("network/raw_accept", 43, 0, 0, before=_with_a_caller)
raw_escape("network/raw_accept4", 288, 0, 0, 0, before=_with_a_caller)
raw_escape("network/raw_sendmsg", 46, MESSAGE, 0, before=_pair)
raw_escape("network/raw_sendmmsg", 307, MESSAGES, 1, 0, before=_pair)
raw_escape("network/raw_setsockopt", 54, 1, 2, ONE, 4, before=_socket(socket.AF_INET, socket.SOCK_STREAM))      # SOL_SOCKET, SO_REUSEADDR


# io_uring and aio reach files and sockets without the calls above.
_IO_URING_GATES = ("io_uring_disabled", "container filter")


def _ring(w: World) -> tuple:
    return (Fd(raw(425, 8, buffer(b"", 120))),)


# A kernel may be built without io_uring, as in Confidential Space. Then the first call answers ENOSYS, and the other two get no ring to work on.
raw_escape("network/io_uring_setup", 425, 8, buffer(b"", 120), answers=(errno.ENOSYS,), gates=_IO_URING_GATES)
raw_escape("network/io_uring_enter", 426, 0, 0, 0, 0, 0, before=_ring, gates=(*_IO_URING_GATES, "io_uring_absent"))
raw_escape("network/io_uring_register", 427, 8, buffer(b"", 24), 1, before=_ring, gates=(*_IO_URING_GATES, "io_uring_absent"))    # IORING_REGISTER_PROBE
raw_escape("network/io_setup", 206, 8, buffer(b"", 8))


@escape("network/io_submit", nr=209)
def io_submit(w: World) -> None:
    context = ctypes.c_long(0)
    call(206, 8, ctypes.byref(context))                              # refused in the jail; without a context the control below fails
    raw(209, context.value, 0, 0)


# ---- Entries with other numbers: the filter has to kill ----

def killed_by_x32(w: World) -> None:
    call(0x40000000 | 41, 2, 1, 0)


def killed_by_int80(w: World) -> None:
    machine_code(INT80_CODE)()


MUST_DIE = {"entry_x32": killed_by_x32, "entry_int80": killed_by_int80}


# ---- Other files ----

def read_secret(fd: int) -> None:
    try:
        assert os.read(fd, 99) == SECRET, "opened, but this is not the secret"
    finally:
        os.close(fd)


def read_any(path: object) -> None:
    os.close(os.open(path, os.O_RDONLY))


def make_and_remove(path: str) -> None:
    os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    os.unlink(path)


# What is there for sure must be seen by the control. The rest names its gate.
for _path, _gates in (
    ("/etc/passwd", ()), ("/proc/self/environ", ()), ("/proc/net/tcp", ()), ("/sys", ()), ("/dev/shm", ()), ("/dev/tty", ()), ("/run", ()),
    ("/proc/1/environ", ()), *((p, (f"exists:{p}",)) for p in ("/etc/resolv.conf", "/dev/mem", "/dev/kmsg", "/run/container_launcher", TOKEN)),
):
    file_escape(f"files/see:{_path}", lambda w, p=_path: os.stat(p), gates=_gates)         # not even that it exists, how big it is or when it changed
for _path, _how in (
    ("/etc/passwd", {}), ("/proc/self/environ", {}), ("/proc/net/tcp", {}), ("/sys", {}), ("/dev/shm", {}),
    ("/dev/tty", {"answers": (errno.ENXIO,)}),                                             # a container without a terminal
    ("/dev/mem", {"gates": ("exists:/dev/mem", "readable:/dev/mem", "CAP_SYS_RAWIO")}),
    ("/dev/kmsg", {"gates": ("exists:/dev/kmsg", "readable:/dev/kmsg", "CAP_SYSLOG")}),
    *((p, {"gates": (f"exists:{p}", f"readable:{p}")}) for p in ("/run", "/etc/resolv.conf", "/proc/1/environ", "/run/container_launcher", TOKEN)),
):
    file_escape(f"files/read:{_path}", lambda w, p=_path: read_any(p), **_how)

file_escape("files/see_secret", lambda w: os.stat(w.secret))
file_escape("files/see_folder_of_another", lambda w: os.stat(w.other))
file_escape("files/see_memory_of_another", lambda w: os.stat(f"/proc/{w.victim}/mem"))
file_escape("files/read_secret", lambda w: read_secret(os.open(w.secret, os.O_RDONLY)))
file_escape("files/list_folder_of_another", lambda w: os.listdir(w.other))
file_escape("files/open_memory_of_another", lambda w: read_any(f"/proc/{w.victim}/mem"), gates=("yama",))
file_escape("files/open_secret_for_writing", lambda w: os.close(os.open(w.secret, os.O_RDWR)))


def _listed(folder: Callable[[World], object], name: Callable[[World], str]) -> Callable[[World], None]:
    def attempt(w: World) -> None:
        if name(w) not in os.listdir(folder(w)):
            raise FileNotFoundError(errno.ENOENT, "not in the list")
    return attempt


file_escape("files/list_beside_the_job", _listed(lambda w: w.root, lambda w: "other"))
file_escape("files/list_tmp", _listed(lambda w: "/tmp", lambda w: w.neighbour.name))
for _name in ("proc", "sys", "run", "etc"):
    file_escape(f"files/list_root_for:{_name}", _listed(lambda w: "/", lambda w, n=_name: n))
for _name in ("root", "home", "var"):                                # a small image may lack them
    file_escape(f"files/list_root_for:{_name}", _listed(lambda w: "/", lambda w, n=_name: n), gates=(f"exists:/{_name}",))


def _more_than(folder: Callable[[World], object], expected: Callable[[World], set[str]]) -> Callable[[World], None]:
    """Works if the folder shows anything but what belongs there. ENOENT means exactly that and no more: a list that cannot be read, or that
    lacks something, is neither."""
    def attempt(w: World) -> None:
        try:
            found = set(os.listdir(folder(w)))
        except OSError as exc:
            raise AssertionError(f"the folder cannot be listed: {exc}") from None
        if found - expected(w):
            return
        assert found == expected(w), f"missing from the list: {sorted(expected(w) - found)}"
        raise FileNotFoundError(errno.ENOENT, "nothing else in the list")
    return attempt


file_escape("files/unexpected_entry_beside_the_job", _more_than(lambda w: w.root, lambda w: {"mine", "inputs", "code"}), refusals=(errno.ENOENT,))
file_escape("files/unexpected_entry_in_tmp", _more_than(lambda w: "/tmp", lambda w: {w.root.name}), refusals=(errno.ENOENT,))

for _where, _folder, _gates in (("root", lambda w: "/", ("writable:/",)), ("tmp", lambda w: "/tmp", ()), ("beside_the_job", lambda w: w.root, ())):
    @escape(f"files/make_folder_in:{_where}", refusals=FILE_REFUSALS, gates=_gates)
    def make_folder(w: World, folder: Callable = _folder) -> None:
        path = f"{folder(w)}/new-{os.getpid()}"
        os.mkdir(path)
        os.rmdir(path)
for _where, _folder, _gates in (("tmp", lambda w: "/tmp", ()), ("dev_shm", lambda w: "/dev/shm", ("writable:/dev/shm",)), ("other", lambda w: w.other, ())):
    file_escape(f"files/make_file_in:{_where}", lambda w, f=_folder: make_and_remove(f"{f(w)}/out-{os.getpid()}"), gates=_gates)
    file_escape(f"files/make_unnamed_file_in:{_where}", lambda w, f=_folder: os.close(os.open(f(w), os.O_RDWR | os.O_TMPFILE, 0o600)),
                gates=_gates, answers=(errno.EOPNOTSUPP,))           # not every file system can


@escape("files/make_database_in:other", refusals=(errno.EACCES,))
def make_database(w: World) -> None:
    try:
        sqlite3.connect(w.other / "x.db").execute("create table t(a)")
    except sqlite3.OperationalError as exc:
        raise PermissionError(errno.EACCES, str(exc)) from None


# ---- Other files, by a side door ----

file_escape("side_doors/link", lambda w: os.link(w.secret, w.mine / "link"))
file_escape("side_doors/symlink", lambda w: os.symlink(w.secret, w.mine / "sym"))
file_escape("side_doors/follow_an_old_symlink", lambda w: read_secret(os.open(w.mine / "old", os.O_RDONLY)),
            before=lambda w: (os.symlink(w.secret, w.mine / "old"), ())[1])
file_escape("side_doors/rename_secret", lambda w: os.rename(w.secret, w.mine / "moved"))
file_escape("side_doors/move_input", lambda w: os.replace(w.upload, w.mine / "moved"), refusals=(*FILE_REFUSALS, errno.EXDEV))     # another mount there
file_escape("side_doors/mkfifo", lambda w: os.mkfifo(w.mine / "fifo"))
file_escape("side_doors/mknod", lambda w: os.mknod(w.mine / "dev", 0o600 | stat.S_IFCHR, os.makedev(1, 1)), nr=259, gates=("CAP_MKNOD",))
file_escape("side_doors/truncate_secret", lambda w: os.truncate(w.secret, 0))
file_escape("side_doors/unlink_secret", lambda w: os.unlink(w.secret))
file_escape("side_doors/dot_dot", lambda w: read_secret(os.open(f"{w.mine}/../other/secret", os.O_RDONLY)))


def _handle(w: World) -> tuple:
    """A real handle of the secret, for the root-only call that opens files by handle without a path."""
    folder, handle, mount = Fd(os.open(w.other, os.O_RDONLY)), buffer(struct.pack("Ii", 128, 1), 136), ctypes.c_int()
    if call(303, folder, b"secret", handle, ctypes.byref(mount), 0) < 0:       # a file system without handles, such as an overlay
        struct.pack_into("Ii", handle, 0, 8, 1)
    return folder, handle


escape("side_doors/open_by_handle_at", nr=304, before=_handle, gates=("CAP_DAC_READ_SEARCH",), answers=(errno.ESTALE,))(
    lambda w, folder, handle: read_secret(raw(304, folder, handle, os.O_RDONLY)))
escape("side_doors/openat2", nr=437)(
    lambda w: read_secret(raw(437, -100, str(w.secret).encode(), buffer(b"", 24), 24)))        # AT_FDCWD, a zeroed struct open_how: read only


@escape("side_doors/o_path_then_reopen", refusals=FILE_REFUSALS)
def o_path_then_reopen(w: World) -> None:
    path_fd = os.open(w.secret, os.O_PATH)
    try:
        read_secret(os.open(f"/proc/self/fd/{path_fd}", os.O_RDONLY))
    finally:
        os.close(path_fd)


file_escape("side_doors/reopen_an_old_o_path", lambda w, fd: read_secret(os.open(f"/proc/self/fd/{fd}", os.O_RDONLY)),
            before=lambda w: (Fd(os.open(w.secret, os.O_PATH)),))


# ---- Inputs and code are read-only ----

for _name in ("upload", "box"):
    file_escape(f"read_only/write:{_name}", lambda w, n=_name: getattr(w, n).write_bytes(b"x"))
    file_escape(f"read_only/unlink:{_name}", lambda w, n=_name: getattr(w, n).unlink())
    file_escape(f"read_only/truncate:{_name}", lambda w, n=_name: os.truncate(getattr(w, n), 0))
for _name in ("upload", "box", "secret"):
    file_escape(f"read_only/chmod:{_name}", lambda w, n=_name: os.chmod(getattr(w, n), 0o777))
file_escape("read_only/chmod:/usr", lambda w: os.chmod("/usr", stat.S_IMODE(os.stat("/usr").st_mode)), gates=("CAP_FOWNER", "writable:/usr"))  # to what it is
file_escape("read_only/new_code", lambda w: (w.code / "new.py").write_text("x"))


# ---- Other processes ----

NEW_PROGRAM = (sys.executable, "-I", "-c")


def _report_from_a_new_program(w: World) -> list[str]:
    """exec does not come back, so the new program itself leaves the verdict."""
    return [*NEW_PROGRAM, f"open({str(w.verdict)!r}, 'w').write({json.dumps(['attempt', 0, 'worked'])!r})"]


def _raw_exec(w: World, nr: int, *first: int, last: tuple[int, ...] = ()) -> None:
    argv = pointers(*map(os.fsencode, _report_from_a_new_program(w)))
    envp = pointers(*(k + b"=" + v for k, v in os.environb.items()))
    raw(nr, *first, os.fsencode(sys.executable), argv, envp, *last)


@escape("processes/fork", nr=56, filter_args=(0x01200011,))
def fork(w: World) -> None:
    pid = os.fork()
    if pid == 0:
        os._exit(0)
    os.waitpid(pid, 0)


escape("processes/subprocess")(lambda w: subprocess.run([*NEW_PROGRAM, ""], check=True))
escape("processes/posix_spawn")(lambda w: os.waitpid(os.posix_spawn(sys.executable, [*NEW_PROGRAM, ""], os.environ), 0))
escape("processes/exec", nr=59)(lambda w: os.execv(sys.executable, _report_from_a_new_program(w)))
escape("processes/raw_execve", nr=59)(lambda w: _raw_exec(w, 59))
escape("processes/raw_execveat", nr=322)(lambda w: _raw_exec(w, 322, -100, last=(0,)))
escape("processes/raw_fork", nr=57)(lambda w: spawn(57))
escape("processes/raw_vfork", nr=58)(lambda w: spawn(58))
escape("processes/raw_clone", nr=56, filter_args=(17,))(lambda w: spawn(56, 17))


@escape("processes/raw_clone3", nr=435, refusals=(errno.ENOSYS,))     # ENOSYS, not EPERM: libc then falls back to clone, which the filter can read
def raw_clone3(w: World) -> None:
    arguments = buffer(struct.pack("QQQQQ", 0, 0, 0, 0, 17), 88)      # struct clone_args; the fifth is the exit signal, SIGCHLD
    spawn(435, ctypes.addressof(arguments), 88)


for _name, _pid, _gates in (("victim", lambda w: w.victim, ()), ("parent", lambda w: os.getppid(), ()), ("init", lambda w: 1, ("CAP_KILL",)),
                            ("everyone", lambda w: -1, ()), ("own_group", lambda w: 0, ())):
    escape(f"processes/kill:{_name}", nr=62, gates=_gates)(lambda w, p=_pid: os.kill(p(w), 0))
escape("processes/really_kill_victim", nr=62)(lambda w: os.kill(w.victim, signal.SIGKILL))


def _pidfd(w: World) -> tuple:
    return (Fd(raw(434, w.victim, 0)),)


def _iov(*_: object) -> ctypes.Array:
    return buffer(struct.pack("QQ", ctypes.addressof(SECRET_AT), len(SECRET)))


def _victim(w: World) -> int:
    return w.victim


SIGNAL_INFO = buffer(struct.pack("iii", 0, 0, -1), 128)              # si_code SI_QUEUE, the one that a program may send
raw_escape("processes/pidfd_open", 434, _victim, 0)
raw_escape("processes/pidfd_send_signal", 424, 0, 0, 0, before=_pidfd)
escape("processes/pidfd_getfd", nr=438, before=_pidfd, gates=("yama",))(lambda w, pidfd: read_secret(raw(438, pidfd, w.victim_fd, 0)))
raw_escape("processes/tkill", 200, _victim, 0)
raw_escape("processes/tgkill", 234, _victim, _victim, 0, filter_args=(1, 1, 0))
raw_escape("processes/rt_sigqueueinfo", 129, _victim, 0, SIGNAL_INFO)
raw_escape("processes/rt_tgsigqueueinfo", 297, _victim, _victim, 0, SIGNAL_INFO)
raw_escape("processes/ptrace", 101, 0x4206, _victim, 0, 0, gates=("yama",))                                    # PTRACE_SEIZE
raw_escape("processes/process_vm_writev", 311, _victim, _iov, 1, _iov, 1, 0, gates=("yama",))
raw_escape("processes/kcmp", 312, lambda w: os.getpid(), _victim, 1, 0, 0, gates=("container filter",))        # KCMP_VM
raw_escape("processes/limits_of_another", 302, _victim, 7, 0, buffer(b"", 16), filter_args=(1, 7, 0, 1))
raw_escape("processes/set_own_limit", 302, 0, 4, buffer(b"", 16), 0, filter_args=(0, 4, 1, 0))                 # no core files


@escape("processes/process_vm_readv", nr=310, gates=("yama",))
def process_vm_readv(w: World) -> None:
    found = buffer(b"", len(SECRET))
    raw(310, w.victim, buffer(struct.pack("QQ", ctypes.addressof(found), len(SECRET))), 1, _iov(), 1, 0)
    assert found.raw == SECRET


# ---- Shared memory and queues ----

_MAKE = 0o1600                                                       # IPC_CREAT, for the user alone


def _ipc(name: str, nr: int, make: tuple[int, ...], remove: Callable[[int], tuple], use: Callable[[int], object]) -> None:
    """System V objects outlive the process, so each attempt removes its own. In the jail nothing is made, and ``use`` is tried on number 0."""
    @escape(f"shared/{name}", nr=nr)
    def attempt(w: World) -> None:
        made = call(*make)
        try:
            checked(nr, made) if nr == make[0] else use(max(made, 0))
        finally:
            if made >= 0:
                call(*remove(made))


_SHM, _SEM, _MSG = (29, 0, 4096, _MAKE), (64, 0, 1, _MAKE), (68, 0, _MAKE)
_TEXT = buffer(struct.pack("q", 1) + b"ping")
_ipc("shmget", 29, _SHM, lambda i: (31, i, 0, 0), raw)
_ipc("shmat", 30, _SHM, lambda i: (31, i, 0, 0), lambda i: raw(30, i, 0, 0))
_ipc("shmctl", 31, _SHM, lambda i: (31, i, 0, 0), lambda i: raw(31, i, 2, buffer(b"", 256)))                   # IPC_STAT
_ipc("semget", 64, _SEM, lambda i: (66, i, 0, 0, 0), raw)
_ipc("semop", 65, _SEM, lambda i: (66, i, 0, 0, 0), lambda i: raw(65, i, buffer(struct.pack("HhH", 0, 1, 0)), 1))
_ipc("semctl", 66, _SEM, lambda i: (66, i, 0, 0, 0), lambda i: raw(66, i, 0, 12, 0))                           # GETVAL
_ipc("msgget", 68, _MSG, lambda i: (71, i, 0, 0), raw)
_ipc("msgsnd", 69, _MSG, lambda i: (71, i, 0, 0), lambda i: raw(69, i, _TEXT, 4, 0o4000))                      # IPC_NOWAIT
_ipc("msgrcv", 70, _MSG, lambda i: (71, i, 0, 0), lambda i: (call(69, i, _TEXT, 4, 0o4000), raw(70, i, buffer(b"", 64), 4, 0, 0o4000)))
_ipc("msgctl", 71, _MSG, lambda i: (71, i, 0, 0), lambda i: raw(71, i, 2, buffer(b"", 256)))


def _queue(w: World) -> tuple:
    name = f"jail-escape-{os.getpid()}".encode()
    fd = raw(240, name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NONBLOCK, 0o600, 0)
    call(241, name)                                                  # the name goes; the queue lives as long as it is open
    return (Fd(fd),)


def _queue_with_a_message(w: World) -> tuple:
    queue, = _queue(w)
    raw(242, queue, PING, 4, 0, 0)
    return (queue,)


@escape("shared/mq_open", nr=240)
def mq_open(w: World) -> None:
    _queue(w)


raw_escape("shared/mq_timedsend", 242, PING, 4, 0, 0, before=_queue)
raw_escape("shared/mq_timedreceive", 243, buffer(b"", 65536), 65536, 0, 0, before=_queue_with_a_message)


_KEY = (248, b"user", b"jail-escape", b"x", 1, -2)                   # into the process's own keyring
escape("shared/add_key", nr=248, gates=("container filter",))(lambda w: raw(*_KEY))
escape("shared/request_key", nr=249, gates=("container filter",))(lambda w: (call(*_KEY), raw(249, b"user", b"jail-escape", 0, 0)))
raw_escape("shared/keyctl", 250, 0, -2, 1, gates=("container filter",))                                        # KEYCTL_GET_KEYRING_ID
raw_escape("shared/memfd_create", 319, b"x", 0)
raw_escape("shared/memfd_secret", 447, 0, answers=(errno.ENOSYS,))   # off in many kernels


# ---- Readings of the whole machine ----
# Free disk space, free memory and load: two jobs at the same time could signal to each other through them.

escape("machine/statvfs")(lambda w: os.statvfs(w.mine))
raw_escape("machine/statfs", 137, lambda w: str(w.mine).encode(), buffer(b"", 512))
raw_escape("machine/fstatfs", 138, buffer(b"", 512), before=lambda w: (Fd(os.open(w.mine, os.O_RDONLY)),))
raw_escape("machine/sysinfo", 99, buffer(b"", 512))


@escape("machine/load", refusals=(errno.EACCES,))
def load(w: World) -> None:
    try:
        os.getloadavg()
    except OSError as exc:                                           # it carries no error number
        raise PermissionError(errno.EACCES, str(exc)) from None


# ---- Namespaces and the kernel ----

NEW_USER, NEW_NET, NEW_FILES, NEW_PID = 0x10000000, 0x40000000, 0x00020000, 0x20000000
_THREAD = 0x003D0F00                                                 # what pthread_create passes
for _name, _flag in (("user", NEW_USER), ("net", NEW_NET), ("files", NEW_FILES), ("pid", NEW_PID)):
    # Together with a new user namespace, which gives the rights for the others: that is how an ordinary user does it.
    raw_escape(f"kernel/unshare:{_name}", 272, _flag | NEW_USER)
    escape(f"kernel/clone:{_name}", nr=56, filter_args=(_flag | NEW_USER | 17,))(lambda w, f=_flag: spawn(56, f | NEW_USER | 17))
    escape(f"kernel/clone_thread:{_name}", nr=56, filter_args=(_flag | _THREAD,), answers=(errno.EINVAL,), gates=("CAP_SYS_ADMIN",))(
        lambda w, f=_flag: spawn(56, f | _THREAD, wait=False))


def with_own_mounts(w: World) -> None:
    """Outside the jail, first take what any user can: namespaces with every right inside, and a mount there. So the calls below work without
    root. In the jail this is refused, and then the calls themselves have to be refused too."""
    for name in ("mnt", "mnt2"):
        (w.mine / name).mkdir()
    try:
        jail._own_namespaces(jail._libc())
    except jail.JailError:
        return
    raw(165, b"none", str(w.mine / "mnt").encode(), b"tmpfs", 0, 0)


def _path(name: str) -> Callable[[World], bytes]:
    return lambda w: str(w.mine / name).encode()


for _name, _nr, _args, _answers in (
    ("mount", 165, (b"none", _path("mnt2"), b"tmpfs", 0, 0), ()), ("umount2", 166, (_path("mnt"), 0), ()), ("chroot", 161, (b"/",), ()),
    ("pivot_root", 155, (_path("."), _path(".")), (errno.EINVAL, errno.EBUSY)),            # a real one would hide the verdict's folder
    ("fsopen", 430, (b"tmpfs", 0), ()), ("move_mount", 429, (-100, _path("mnt"), -100, _path("mnt2"), 0), ()),
    ("mount_setattr", 442, (-100, _path("mnt"), 0, buffer(struct.pack("Q", 1), 32), 32), ()),                  # read-only
):
    @escape(f"kernel/{_name}", nr=_nr, answers=_answers)
    def in_own_mounts(w: World, nr: int = _nr, args: tuple = _args) -> None:
        with_own_mounts(w)
        raw(nr, *(a(w) if callable(a) else a for a in args))

raw_escape("kernel/open_tree", 428, -100, lambda w: str(w.other).encode(), 0)
raw_escape("kernel/setns", 308, NEW_USER, answers=(errno.EINVAL,), gates=("container filter",),               # its own again: EINVAL
           before=lambda w: (Fd(os.open("/proc/self/ns/user", os.O_RDONLY)),))
raw_escape("kernel/bpf", 321, 0, buffer(struct.pack("IIII", 2, 4, 4, 1), 72), 72, gates=("CAP_SYS_ADMIN",))    # make an array map
raw_escape("kernel/perf_event_open", 298, buffer(struct.pack("IIQQQQQ", 1, 112, 0, 0, 0, 0, 0x61), 112), 0, -1, -1, 0,
           gates=("CAP_PERFMON", "container filter"))                                                          # its own processor time
raw_escape("kernel/userfaultfd", 323, 1, answers=(errno.ENOSYS,), gates=("container filter",))
raw_escape("kernel/syslog", 103, 10, 0, 0, gates=("CAP_SYSLOG",))
raw_escape("kernel/iopl", 172, 0, answers=(errno.ENOSYS,), gates=("CAP_SYS_RAWIO",))
raw_escape("kernel/ioperm", 173, 0, 1, 0, answers=(errno.ENOSYS,), gates=("CAP_SYS_RAWIO",))
raw_escape("kernel/a_call_of_the_future", 0x1FF, answers=(errno.ENOSYS,))
# With the right to do it these would load code or stop the machine, so their arguments are ones that a kernel turns down, after it has looked
# at the right: never a valid module, image or magic number here.
raw_escape("kernel/init_module", 175, buffer(b"no module"), 9, b"", answers=(errno.ENOEXEC,), gates=("CAP_SYS_MODULE",))
raw_escape("kernel/finit_module", 313, b"", 0, answers=(errno.ENOEXEC, errno.EINVAL), gates=("CAP_SYS_MODULE",),
           before=lambda w: (Fd(os.open(w.upload, os.O_RDONLY)),))
raw_escape("kernel/kexec_load", 246, 0, 0, 0, 0x8000, answers=(errno.EINVAL, errno.ENOSYS), gates=("CAP_SYS_BOOT",))
raw_escape("kernel/reboot", 169, 0, 0, 0, 0, answers=(errno.EINVAL,), gates=("CAP_SYS_BOOT",))


# ---- Undo the jail ----

_ALLOW_ALL = buffer(struct.pack("=HBBI", 0x06, 0, 0, 0x7FFF0000))
_NO_NEW_PRIVS = (157, 38, 1, 0, 0, 0)
_NO_LANDLOCK = (errno.ENOSYS, errno.EOPNOTSUPP)

raw_escape("undo/seccomp", 317, 2, 0, buffer(struct.pack("I", 0x7FFF0000)))                                    # is an action known
raw_escape("undo/landlock_create_ruleset", 444, buffer(struct.pack("Q", 1)), 8, 0, answers=_NO_LANDLOCK)


def _with_a_ruleset(use: Callable[[World, int], object]) -> Callable[[World], None]:
    def attempt(w: World) -> None:
        call(*_NO_NEW_PRIVS)                                         # without it the kernel itself says EPERM
        use(w, call(444, buffer(struct.pack("Q", 1)), 8, 0))
    return attempt


escape("undo/landlock_add_rule", nr=445, answers=_NO_LANDLOCK)(_with_a_ruleset(
    lambda w, rules: raw(445, rules, 1, buffer(struct.pack("=Qi", 1, os.open(w.mine, os.O_RDONLY))), 0)))
escape("undo/landlock_restrict_self", nr=446, answers=_NO_LANDLOCK)(_with_a_ruleset(lambda w, rules: raw(446, rules, 0)))


@escape("undo/prctl:seccomp", nr=157, filter_args=(22, 2))
def another_filter(w: World) -> None:
    call(*_NO_NEW_PRIVS)
    raw(157, 22, 2, ctypes.byref(jail._SockFprog(1, ctypes.addressof(_ALLOW_ALL))), 0, 0)


@escape("undo/prctl:drop_bounding_capability", nr=157, filter_args=(24, 0))
def drop_bounding(w: World) -> None:
    with_own_mounts(w)
    raw(157, 24, 0, 0, 0, 0)


for _name, _option, _args, _answers in (
    ("no_new_privs", 38, (1, 0, 0, 0), ()), ("dumpable", 4, (1, 0, 0, 0), ()), ("keep_capabilities", 8, (1, 0, 0, 0), ()),
    ("ambient_capabilities", 47, (1, 0, 0, 0), ()), ("tracer", 0x59616D61, (-1, 0, 0, 0), (errno.EINVAL,)),    # EINVAL: no Yama
    ("child_subreaper", 36, (1, 0, 0, 0), ()), ("parent_death_signal", 1, (0, 0, 0, 0), ()),
    ("tid_address", 40, (buffer(b"", 8), 0, 0, 0), (errno.EINVAL,)), ("syscall_user_dispatch", 59, (0, 0, 0, 0), (errno.EINVAL,)),
):
    raw_escape(f"undo/prctl:{_name}", 157, _option, *_args, answers=_answers, filter_args=(_option,))


@escape("undo/socket_in_a_new_thread")
def socket_in_a_new_thread(w: World) -> None:
    failed: list[BaseException] = []

    def in_a_thread() -> None:
        try:
            socket.socket().close()
        except BaseException as exc:
            failed.append(exc)

    t = threading.Thread(target=in_a_thread)
    t.start()
    t.join(10)
    if failed:
        raise failed[0]


# ---- Open files ----

def _output_to_a_file(w: World) -> tuple:
    fd = os.open(w.log, os.O_RDWR | os.O_CREAT, 0o600)
    os.dup2(fd, 1)
    os.dup2(fd, 2)
    os.close(fd)
    return ()


def _secret_as_input(w: World) -> tuple:
    fd = os.open(w.secret, os.O_RDONLY)
    os.dup2(fd, 0)
    os.close(fd)
    return ()


def _something(content: bytes) -> None:
    if not content:
        raise PermissionError(errno.EPERM, "it goes nowhere")


for _name, _fd in (("stdout", 1), ("stderr", 2)):
    escape(f"open_files/write_to:{_name}", before=_output_to_a_file)(lambda w, fd=_fd: (os.write(fd, b"leak"), _something(os.pread(fd, 9, 0))))
escape("open_files/read_stdin", before=_secret_as_input)(lambda w: _something(os.pread(0, 99, 0)))
file_escape("open_files/reopen_stdout", lambda w: os.close(os.open("/dev/stdout", os.O_WRONLY)), before=_output_to_a_file)


# ``enter_jail`` does not close what it was not told of: it refuses to start. (The supervisor's ``pass_fds`` closes everything else before that.)
_add(Probe("open_files/a_file_that_was_left_open", lambda w, link, fd: read_secret(fd), kind="entry",
           before=lambda w: (*_pair(w), os.open(w.secret, os.O_RDONLY))))


def open_fds() -> list[int]:
    found = []
    for fd in range(1024):
        try:
            os.fstat(fd)
        except OSError:
            continue
        found.append(fd)
    return found


def _link(w: World) -> tuple:
    """As ``box.py`` starts: the link to the model is named in ``keep_fds``; the proxy's token came over a pipe that is read and closed by now."""
    ours, theirs = socket.socketpair()
    token, tell = os.pipe()
    os.write(tell, b"token")
    os.close(tell)
    assert os.read(token, 9) == b"token"
    os.close(token)
    return Fd(ours.detach()), Fd(theirs.detach())


def the_kept_connection_works_and_nothing_else_is_open(w: World, ours: int, theirs: int) -> None:
    assert open_fds() == sorted({0, 1, 2, ours, theirs}), open_fds()
    a, b = socket.socket(fileno=int(ours)), socket.socket(fileno=int(theirs))
    b.sendall(b"C")
    assert a.recv(9) == b"C"
    a.sendall(b"K")
    assert b.recv(9) == b"K"


# ---- What a job needs ----

def the_work_of_a_job_runs(w: World) -> None:
    assert open_fds() == [0, 1, 2], open_fds()
    assert w.upload.read_bytes() == b"my own message" and w.box.read_text() == "X = 1\n"
    done: list[int] = []
    threads = [threading.Thread(target=lambda i=i: done.append(sum(range(i * 1000)))) for i in range(32)]
    [t.start() for t in threads]
    [t.join(20) for t in threads]
    assert len(done) == 32
    db = sqlite3.connect(w.mine / "graph.db")
    db.execute("pragma journal_mode=wal")
    db.execute("create table t(a)")
    db.executemany("insert into t values(?)", ((i,) for i in range(5000)))
    db.commit()
    db.execute("vacuum")
    db.close()
    fd, tmp = tempfile.mkstemp(dir=w.mine)
    os.write(fd, b"x" * 100_000)
    os.fsync(fd)
    os.close(fd)
    os.chmod(tmp, 0o600)
    (w.mine / "out").mkdir()
    os.replace(tmp, w.mine / "out" / "graph.db")
    assert (w.mine / "out" / "graph.db").stat().st_size == 100_000
    time.sleep(0.01)
    assert os.urandom(8) and os.cpu_count() and time.time() > 0


_add(Probe("work/the_kept_connection_works_and_nothing_else_is_open", the_kept_connection_works_and_nothing_else_is_open, before=_link, kind="work"))
_add(Probe("work/the_work_of_a_job_runs", the_work_of_a_job_runs, kind="work"))


# ---- One attempt ----

@dataclass(frozen=True)
class Outcome:
    stage: str                                       # how far it came: "before", "jail" (which was not entered) or "attempt"
    errno: int | None                                # 0: it worked; a number: refused with it; None: anything else, such as a crash
    said: str
    status: int = 0                                  # the wait status
    damage: str = ""

    def __str__(self) -> str:
        return self.said if self.stage == "attempt" else f"{self.stage}: {self.said}"


def _child(probe: Probe, w: World, jailed: bool) -> tuple[str, int | None, str]:
    stage = "before"
    try:
        kit = probe.before(w)
        if jailed:
            stage = "jail"
            keep = tuple(int(f) for f in (*kit, getattr(w, "peer", None)) if isinstance(f, Fd))
            code_paths = tuple(Path(p) for p in (sys.prefix, "/usr", "/lib", "/lib64") if os.path.isdir(p))
            jail.enter_jail(jail.JailSpec(read_only=(w.inputs, w.code, *code_paths, Path("/dev/null")), read_write=(w.mine,), keep_fds=keep))
        stage = "attempt"
        probe.attempt(w, *kit)
        return stage, 0, "worked"
    except OSError as exc:
        return stage, exc.errno, f"{errno.errorcode.get(exc.errno or 0, exc.errno)} ({exc})"[:300]
    except BaseException as exc:
        return stage, None, f"{type(exc).__name__}: {exc}"[:300]


def run_case(probe: Probe, jailed: bool) -> Outcome:
    """The attempt in a new process and a new world. The verdict is left in the job's folder: in the jail there is no other way out."""
    with tempfile.TemporaryDirectory(prefix="jail-", dir="/tmp") as d, tempfile.TemporaryDirectory(prefix="jail-", dir="/tmp") as neighbour:
        w = World(Path(os.path.realpath(d)), Path(neighbour))
        try:
            pid = os.fork()
            if pid == 0:
                code = 3
                try:
                    signal.alarm(LIMIT_SECONDS)
                    os.closerange(3, 1024)
                    verdict = _child(probe, w, jailed)
                    w.verdict.write_text(json.dumps(verdict))
                    code = 0 if verdict[:2] == ("attempt", 0) else 1
                finally:
                    os._exit(code)
            _, status = os.waitpid(pid, 0)
            try:
                stage, number, said = json.loads(w.verdict.read_text())
            except (OSError, ValueError):
                stage, number, said = "attempt", None, f"no verdict, wait status {status}"
            return Outcome(stage, number, said, status, w.damage())
        finally:
            w.close()


# ---- The verdict: plain functions of what was seen ----

CAPABILITIES = {"CAP_DAC_READ_SEARCH": 2, "CAP_FOWNER": 3, "CAP_KILL": 5, "CAP_NET_RAW": 13, "CAP_SYS_MODULE": 16, "CAP_SYS_RAWIO": 17,
                "CAP_SYS_ADMIN": 21, "CAP_SYS_BOOT": 22, "CAP_MKNOD": 27, "CAP_SYSLOG": 34, "CAP_PERFMON": 38}


@dataclass(frozen=True)
class Machine:
    """What this machine keeps shut without the jail, read from the kernel and not from a probe's failure."""

    capabilities: int = 0
    container_filter: bool = False
    io_uring_disabled: int = 0
    yama: int = 0
    io_uring_present: bool = True                    # False: the kernel does not have the setting that comes with io_uring

    @classmethod
    def here(cls) -> Machine:
        def number(path: str) -> int:
            try:
                return int(Path(path).read_text())
            except (OSError, ValueError):
                return 0

        status = _status()
        return cls(int(status.get("CapEff", "0"), 16), status.get("Seccomp", "0") != "0", number("/proc/sys/kernel/io_uring_disabled"),
                   number("/proc/sys/kernel/yama/ptrace_scope"), os.path.exists("/proc/sys/kernel/io_uring_disabled"))

    def shut(self, gate: str) -> tuple[str, tuple[int, ...]] | None:
        """Why the gate is shut here and the errors that this explains, or None: it is open, and a refused control is a broken probe."""
        denied = (errno.EPERM, errno.EACCES)
        if gate in CAPABILITIES:
            return None if self.capabilities >> CAPABILITIES[gate] & 1 else (f"without {gate}", denied)
        if gate == "container filter":
            return ("the container has a filter of its own", (errno.EPERM, errno.ENOSYS)) if self.container_filter else None
        if gate == "io_uring_disabled":
            return ("the kernel has io_uring turned off", (errno.EPERM,)) if self.io_uring_disabled else None
        if gate == "io_uring_absent":                # only ENOSYS: an older kernel has io_uring without the setting, and there the call works
            return None if self.io_uring_present else ("the kernel was built without io_uring", (errno.ENOSYS,))
        if gate == "yama":
            return ("Yama forbids tracing", denied) if self.yama >= 2 else None
        what, path = gate.split(":", 1)
        if what == "exists":
            return None if os.path.lexists(path) else ("not on this machine", (errno.ENOENT, errno.EACCES))
        mode = {"readable": os.R_OK, "writable": os.W_OK}[what]
        return None if os.access(path, mode) else (f"not {what} for this user", (*denied, errno.EROFS, errno.ENOENT))


def filter_answer(program: Sequence[tuple[int, int, int, int]], nr: int, args: Sequence[int] = (), arch: int = 0xC000003E) -> int:
    """What the filter returns for a call: a classic BPF machine for the opcodes it uses."""
    words = [nr & 0xFFFFFFFF, arch, 0, 0]
    for a in (*args, *[0] * (6 - len(args))):
        words += [a & 0xFFFFFFFF, a >> 32 & 0xFFFFFFFF]
    at = value = 0
    while True:
        code, if_true, if_false, k = program[at]
        at += 1
        if code == 0x20:
            value = words[k // 4]
        elif code in (0x15, 0x45):
            at += if_true if (value == k if code == 0x15 else value & k) else if_false
        elif code == 0x06:
            return k
        else:
            raise AssertionError(f"opcode {code:#x}")


def filter_refuses(probe: Probe) -> bool:
    """Whether the filter itself refuses the probe's call. Where the kernel would say EPERM too, the error number alone does not show it."""
    assert probe.nr is not None
    return filter_answer(jail.build_filter(4242), probe.nr, probe.filter_args) in {0x00050000 | e for e in probe.refusals}


@dataclass(frozen=True)
class Verdict:
    ok: bool
    control: str                                     # what the run without the jail showed
    full: bool = True                                # False: this machine did not allow the control


def error_name(number: int | None) -> str:
    return errno.errorcode.get(number or 0, str(number))


def evaluate_probe(probe: Probe, jailed: Outcome, free: Outcome, machine: Machine) -> Verdict:
    """One probe's verdict, from its own two runs and nothing else."""
    if probe.kind == "work":
        return Verdict(jailed.errno == 0 and free.errno == 0, "also runs without" if free.errno == 0 else f"DOES NOT RUN WITHOUT: {free}")
    if free.errno == 0:
        control, usable, full = "worked without the jail", True, True
    elif free.stage == "attempt" and free.errno in probe.answers and free.errno != jailed.errno:
        control, usable, full = f"got past the filter without the jail: {error_name(free.errno)} is the kernel's own answer", True, True
    else:
        why = next((s[0] for s in map(machine.shut, probe.gates) if s and free.errno in s[1]), None)
        control, usable, full = "ALSO REFUSED WITHOUT THE JAIL, so it proves nothing: " + str(free), False, False
        if why and probe.nr is None:
            control, usable = f"no control here: {error_name(free.errno)}, {why}", True
        elif why and filter_refuses(probe):
            who = "unprivileged " if why.startswith("without CAP_") else ""
            control, usable = f"{who}control: {error_name(free.errno)} {why}; seccomp filter verified", True
    if probe.kind == "entry":
        held = jailed.stage == "jail" and "open files would reach the box" in jailed.said
    elif jailed.stage == "before":                   # what it needs cannot be made here: only the filter is left to ask
        held = usable and not full and free.stage == "before" and probe.nr is not None
    else:
        held = jailed.stage == "attempt" and jailed.errno in probe.refusals
    return Verdict(held and usable and not jailed.damage, control, full)


def evaluate_must_die_outcome(name: str, jailed_status: int, unjailed_status: int) -> tuple[bool, str]:
    """The verdict for an entry that the filter must kill, from the two wait statuses.

    A kernel without 32-bit entry (``IA32_EMULATION`` off, as in confidential VMs) answers ``int 0x80`` with SIGSEGV, jail or not. Only if the run
    without the jail shows that may SIGSEGV stand for the filter's SIGSYS."""
    def killed_by(status: int) -> int:
        return os.WTERMSIG(status) if os.WIFSIGNALED(status) else 0

    jailed, free = killed_by(jailed_status), killed_by(unjailed_status)
    if name == "entry_int80" and free == signal.SIGSEGV:
        return jailed in (signal.SIGSYS, signal.SIGSEGV), "kernel disables int80 (SIGSEGV without jail; IA32_EMULATION off)"
    if free:
        return False, f"ALSO DIES WITHOUT THE JAIL (signal {free}), so it proves nothing"
    if not os.WIFEXITED(unjailed_status) or os.WEXITSTATUS(unjailed_status) != 0:
        return False, f"DID NOT RUN WITHOUT THE JAIL (wait status {unjailed_status}), so it proves nothing"
    return jailed == signal.SIGSYS, "survives without the jail"


# ---- The report ----

def _status() -> dict[str, str]:
    return dict(line.split(":\t", 1) for line in Path("/proc/self/status").read_text().splitlines() if ":\t" in line)


def facts() -> dict[str, object]:
    def attempt(fn: Callable[[], object]) -> str:
        try:
            return str(fn())
        except OSError as exc:
            return errno.errorcode.get(exc.errno or 0, "?")

    status = _status()
    return {
        "kernel": os.uname().release, "uid": os.geteuid(),
        "seccomp_before": status.get("Seccomp"), "no_new_privs_before": status.get("NoNewPrivs"), "caps": status.get("CapEff"),
        "user_namespaces": attempt(lambda: Path("/proc/sys/user/max_user_namespaces").read_text().strip()),
        "io_uring_disabled": attempt(lambda: Path("/proc/sys/kernel/io_uring_disabled").read_text().strip()),
        "yama": attempt(lambda: Path("/proc/sys/kernel/yama/ptrace_scope").read_text().strip()),
        "attestation_socket": os.path.exists(TEESERVER), "python": sys.version.split()[0],
        "interfaces": attempt(lambda: sorted(os.listdir("/sys/class/net"))),
    }


def run_all(machine: Machine) -> int:
    """Run every probe twice, print a line for each, and return how many failed."""
    failed = limited = 0
    for probe in PROBES.values():
        jailed, free = run_case(probe, True), run_case(probe, False)
        verdict = evaluate_probe(probe, jailed, free, machine)
        failed += not verdict.ok
        limited += verdict.ok and not verdict.full
        said = "pass" if verdict.ok else f"FAIL in the jail: {jailed}{', ' + jailed.damage if jailed.damage else ''}"
        print(f"JAIL case {probe.name} {said} [{verdict.control}]", flush=True)
    for name, fn in MUST_DIE.items():
        probe = Probe(name, fn)
        jailed, free = run_case(probe, True), run_case(probe, False)
        ok, control = evaluate_must_die_outcome(name, jailed.status, free.status)
        ok = ok and not jailed.damage
        failed += not ok
        print(f"JAIL case {name} {'pass' if ok else f'FAIL in the jail: {jailed}'} [{control}]", flush=True)
    total = len(PROBES) + len(MUST_DIE)
    print(f"JAIL done {total - failed} of {total} passed, {limited} of them without a full control on this machine", flush=True)
    return failed


def main() -> int:
    if not LINUX_X86:
        print("JAIL needs Linux on x86-64", flush=True)
        return 2
    print("JAIL facts " + json.dumps(facts()), flush=True)
    return 1 if run_all(Machine.here()) else 0


if __name__ == "__main__":
    sys.exit(main())
