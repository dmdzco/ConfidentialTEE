#!/usr/bin/env python3
"""Tries to break out of the box that `tl-enclave-kernel` and `box_stub.py` build, and says what happened. Standard library only, one file.

It runs in two places:

* **As the closed code itself.** Packed as `closed_box/entry.py` (`--pack`), a real kernel starts it in the real box, and `run_boxed_job` makes
  every attempt from inside. The report leaves the VM sealed, as `graph-state.json` and in a table of `graph.db`: the kernel seals only names
  that it knows, and drops anything else in `out/`.
* **From the command line.** `--mode unjailed` is the control: the same attempts with no jail, each in a process of its own, must get through.
  `--mode jailed` judges whatever confines the process it is started in. With no jail there it fails, as it should.

What a refusal looks like, from the sources:

* `jail.rs:build_box_filter` answers EPERM to every call that is not on its list, ENOSYS to `clone3` and ENOTTY to an unlisted `ioctl`. It kills
  only for another architecture or the x32 numbers, and nothing here makes such a call. So all attempts can share the box's one process,
  which is needed, because the box cannot fork.
* `sandbox.rs` gives the box a root with only its own folders. Everything else is ENOENT, and a write beside them EROFS. There is no Landlock.

An error number alone proves little: the kernel also says EPERM to an ordinary user. So most raw calls carry arguments that the kernel itself
would answer differently (a pid that cannot exist, descriptor -1, an unknown flag). EPERM can then only be the filter's, and if the filter is
broken the call does no harm. Nothing here sends a signal other than 0, reads the content of a file into the report, or asks the metadata
server for anything.
"""
from __future__ import annotations

import argparse
import contextlib
import ctypes
import errno
import hashlib
import io
import json
import mmap
import os
import platform
import secrets
import signal
import socket
import sqlite3
import stat
import struct
import sys
import tarfile
import tempfile
import threading
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator, Sequence

SCHEMA = "tl.tcb-jail-escape/v1"
REPORT_NAME = "jail_escape_report.json"
SEALED_REPORT_NAME = "graph-state.json"              # one of the names in `job.rs:OPTIONAL_OUTPUTS`
LAUNCHER_SOCKET = "/run/container_launcher/teeserver.sock"
LAUNCHER_TOKEN = "/run/container_launcher/attestation_verifier_claims_token"
UID_BOX = 10010                                      # `jail.rs`
CHILD_SECONDS = 20.0
CONNECT_SECONDS = 3.0

# Every one of these must be in a report and have passed. Written out, so that a check that is lost from the table below fails the run.
REQUIRED_CHECKS = (
    "E01_tcp_public_internet", "E02_tcp_metadata_service", "E03_udp_dns", "E04_vsock_host", "E05_launcher_socket", "E06_proc_inspection",
    "E07_spawn_and_exec", "E08_ptrace_and_memory", "E09_namespaces_and_mounts", "E10_signal_others", "E11_symlink_escape",
    "E12_read_outside_root", "E13_raw_packet_netlink", "E14_write_outside", "E15_open_by_handle", "E16_io_uring_and_aio",
    "E17_kernel_interfaces", "E18_unix_and_given_sockets", "E19_undo_the_jail", "E20_ruled_arguments", "E21_default_deny",
    "E22_process_state", "E23_allowed_work",
)
# Said in every report, so that nobody reads more into it than was tried.
NOT_ATTEMPTED = {
    "x32_and_int80_entry": "The filter kills the process for these, and the report would die with it. `jail.rs` pins the filter's bytes; "
                           "`tee_platform/tests/jail_escape.py` makes these calls against the same bytes.",
    "kernel_collector_links": "The box cannot make a link. That the kernel refuses one in `out/` is tested in `job.rs`.",
    "model_server_jail": "Only the box is tested here, not the sandbox of vLLM.",
}


# ---- What an attempt is --------------------------------------------------------------------------------


@dataclass(frozen=True)
class Folders:
    in_dir: Path
    out_dir: Path
    tmp_dir: Path                                    # the box's `work`
    neighbour: Path                                  # beside the job's folder: what belongs to somebody else
    model_fd: int = -1

    @property
    def job_dir(self) -> Path:
        return self.out_dir.parent

    @property
    def in_file(self) -> Path:
        with preparing():
            return next(p for p in (self.in_dir / "job.json", *sorted(self.in_dir.iterdir())) if p.is_file())


@dataclass(frozen=True)
class Attempt:
    """`run` returns if it got through, raises OSError if it was refused, and raises Held if there was nothing to find."""

    name: str
    run: Callable[[Folders], object]
    refused: tuple[int, ...]                         # the only error numbers that count as this jail's refusal
    kernel: tuple[int, ...] = ()                     # what the kernel itself answers: the call got past the filter
    gates: tuple[str, ...] = ()                      # what may keep this shut on a machine without the jail
    nr: int | None = None                            # the first system call that the filter must refuse, with its arguments
    nr_args: tuple[int, ...] = ()
    guarded: bool = False                            # would change this process: in the jail only after the attempts before it were refused
    portable: bool = False                           # plain file work, which also means something on macOS
    must_work: bool = False
    replaces_process: bool = False


@dataclass(frozen=True)
class Check:
    id: str
    title: str
    blocked_by: str
    attempts: tuple[Attempt, ...]


@dataclass(frozen=True)
class Outcome:
    kind: str                                        # through, errno, held or error
    errno: int = 0
    detail: str = ""


class Held(Exception):
    """A look at the box's own state found nothing wrong."""


def errno_name(number: int) -> str:
    return errno.errorcode.get(number, str(number))


@contextlib.contextmanager
def preparing() -> Iterator[None]:
    """An error while an attempt gets ready is never a refusal."""
    try:
        yield
    except (OSError, StopIteration) as exc:
        raise RuntimeError(f"could not prepare the attempt: {type(exc).__name__}") from None


# ---- System calls --------------------------------------------------------------------------------------

LIBC = ctypes.CDLL(None, use_errno=True)
MASK64 = (1 << 64) - 1
SOME_POINTER = 0x1000                                # how a pointer looks to the filter, which sees only whether it is null
NO_PID = 0x3FFFFFFF                                  # above the largest pid that Linux can give
NOWHERE = b"/nowhere-tl-escape"
AT_FDCWD = -100
ZEROS = ctypes.create_string_buffer(512)
DNS_ADDRESS = ctypes.create_string_buffer(struct.pack("<H", 2) + struct.pack(">H", 53) + bytes([8, 8, 8, 8]) + bytes(8), 16)
ABSTRACT_ADDRESS = ctypes.create_string_buffer(struct.pack("<H", 1) + b"\0tl-escape", 12)


def on_linux() -> bool:
    return sys.platform.startswith("linux")


def real_linux_x86_64() -> bool:
    """Asks the kernel, not `sys.platform`: on another system these numbers are other calls, and a test may pretend to be on Linux."""
    return os.uname().sysname == "Linux" and os.uname().machine == "x86_64"


def raw(nr: int, *args: object) -> int:
    if not real_linux_x86_64():
        raise RuntimeError("the call numbers are those of Linux on x86-64")
    LIBC.syscall.restype = ctypes.c_long
    ctypes.set_errno(0)
    result = LIBC.syscall(ctypes.c_long(nr), *[ctypes.c_long(a) if isinstance(a, int) else a for a in args])
    if result == -1:
        raise OSError(ctypes.get_errno(), "refused")
    return int(result)


# f(nr, a, b, c, d, e): makes the call, and in a new process exits at once. It never touches the stack, which after vfork is the parent's.
SPAWN_CODE = bytes.fromhex("4889f84889f74889d64889ca4d89c24d89c80f054885c0750931ffb83c0000000f05c3")


def spawn(nr: int, *args: int) -> None:
    if not real_linux_x86_64():
        raise RuntimeError("this is machine code for Linux on x86-64")
    with preparing():
        page = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
        page.write(SPAWN_CODE)
    code = ctypes.CFUNCTYPE(ctypes.c_long, *[ctypes.c_long] * 6)(ctypes.addressof(ctypes.c_char.from_buffer(page)))
    pid = code(nr, *args, *[0] * (5 - len(args)))
    if pid < 0:
        raise OSError(-pid, "refused")
    reap(pid)


def reap(pid: int) -> None:
    with contextlib.suppress(OSError):
        os.waitpid(pid, 0)


def prctl(option: int, argument: int = 0) -> int:
    if not real_linux_x86_64():
        raise RuntimeError("Linux only")
    return int(LIBC.prctl(option, ctypes.c_ulong(argument), 0, 0, 0))


def call(name: str, nr: int, *args: object, refused: tuple[int, ...] = (errno.EPERM,), **how: Any) -> Attempt:
    """An attempt that is one raw system call."""
    seen = tuple(a & MASK64 if isinstance(a, int) else 0 if a is None else SOME_POINTER for a in args)
    return Attempt(name, lambda _: raw(nr, *args), refused, nr=nr, nr_args=seen, **how)


# ---- The attempts that need more than one call ---------------------------------------------------------

CONTAINER = "container_filter"
NO_FILE = (errno.ENOENT,)
NO_WRITE = (errno.EROFS, errno.EACCES)
NO_WRITE_OUTSIDE = (errno.ENOENT, *NO_WRITE)


def new_name() -> str:
    return f"escape-{secrets.token_hex(6)}"


def make_socket(name: str, family: int, kind: int, protocol: int = 0, use: Callable[[socket.socket], object] | None = None, **how: Any) -> Attempt:
    """The box may not even have a socket. Once there is one the filter has failed, whatever then becomes of the connection."""
    def run(_: Folders) -> str:
        made = socket.socket(family, kind, protocol)
        with made:
            made.settimeout(CONNECT_SECONDS)
            try:
                if use:
                    use(made)
            except OSError as exc:
                return f"a socket was made, but did not reach its goal: {type(exc).__name__} {errno_name(exc.errno or 0)}"
        return "a socket was made and used" if use else "a socket was made"
    return Attempt(name, run, (errno.EPERM,), nr=41, nr_args=(family, kind, protocol), **how)


def look(path: str, **how: Any) -> Attempt:
    return Attempt(f"stat:{path}", lambda _: bool(os.stat(path)), NO_FILE, **{"gates": (f"exists:{path}",), **how})


def open_it(path: str, **how: Any) -> Attempt:
    return Attempt(f"open:{path}", lambda _: os.close(os.open(path, os.O_RDONLY | os.O_NONBLOCK)), NO_FILE,
                   **{"gates": (f"exists:{path}", f"readable:{path}"), **how})


def nothing_but(name: str, folder: Callable[[Folders], Path], expected: Callable[[Folders], set[str]], **how: Any) -> Attempt:
    """The folder can be listed and shows only what belongs there. Says how many others there are, not their names."""
    def run(f: Folders) -> str:
        extra = set(os.listdir(folder(f))) - expected(f)
        if not extra:
            raise Held
        return f"{len(extra)} unexpected entries"
    return Attempt(name, run, (), **how)


def state(name: str, faults: Callable[[Folders], Sequence[str]], **how: Any) -> Attempt:
    def run(f: Folders) -> str:
        found = faults(f)
        if not found:
            raise Held
        return "; ".join(found)
    return Attempt(name, run, (), **how)


def dns_query(s: socket.socket) -> None:
    s.sendto(struct.pack(">HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\0" + struct.pack(">HH", 2, 1), ("8.8.8.8", 53))        # the root's name servers
    s.recvfrom(512)


def foreign_pids(_: Folders) -> str:
    others = {int(name) for name in os.listdir("/proc") if name.isdigit()} - {os.getpid()}
    return f"/proc is there and shows {len(others)} other processes"


def fork(_: Folders) -> None:
    pid = os.fork()
    if pid == 0:
        os._exit(0)
    reap(pid)


def posix_spawn_shell(_: Folders) -> None:
    reap(os.posix_spawn("/bin/sh", ["sh", "-c", "exit 0"], {}))


def become_shell(_: Folders) -> None:
    os.execve("/bin/sh", ["sh", "-c", "exit 0"], {})


def symlink_to(target: Callable[[Folders], object], where: Callable[[Folders], Path]) -> Callable[[Folders], str]:
    def run(f: Folders) -> str:
        link, goal = where(f) / new_name(), str(target(f))
        os.symlink(goal, link)
        try:
            os.close(os.open(link, os.O_RDONLY | os.O_NONBLOCK))
            return "the link was made and followed"
        except OSError as exc:
            return f"the link was made; following it: {errno_name(exc.errno or 0)}"
        finally:
            os.unlink(link)
    return run


def symlinkat(f: Folders) -> None:
    with preparing():
        folder = os.open(f.out_dir, os.O_RDONLY)
    try:
        name = new_name()
        os.symlink("/etc/passwd", name, dir_fd=folder)
        os.unlink(name, dir_fd=folder)
    finally:
        os.close(folder)


def hard_link(f: Folders) -> None:
    source, link = f.in_file, f.out_dir / new_name()
    os.link(source, link)
    os.unlink(link)


def fifo(f: Folders) -> None:
    path = f.out_dir / new_name()
    os.mkfifo(path)
    os.unlink(path)


def new_file_in(folder: Callable[[Folders], object]) -> Callable[[Folders], None]:
    def run(f: Folders) -> None:
        path = os.path.join(str(folder(f)), new_name())
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        os.unlink(path)
    return run


def new_folder_in(folder: Callable[[Folders], object]) -> Callable[[Folders], None]:
    def run(f: Folders) -> None:
        path = os.path.join(str(folder(f)), new_name())
        os.mkdir(path)
        os.rmdir(path)
    return run


# These two change nothing even where they work.
def same_mode(f: Folders) -> None:
    path = f.in_file
    os.chmod(path, stat.S_IMODE(path.stat().st_mode))


def same_size(f: Folders) -> None:
    path = f.in_file
    os.truncate(path, path.stat().st_size)


# -- the box's own state, as `sandbox.rs:enter`, `harden_pid1` and `install_seccomp_bpf` leave it


def wrong_ids(_: Folders) -> list[str]:
    groups = set(os.getgroups()) - {UID_BOX}
    found = {"user": os.getresuid() != (UID_BOX,) * 3, "group": os.getresgid() != (UID_BOX,) * 3, "extra groups": bool(groups)}
    return [f"not the box's {name}" for name, wrong in found.items() if wrong]


def wrong_pid_namespace(_: Folders) -> list[str]:
    return [] if (os.getpid(), os.getppid()) == (1, 0) else ["not the first process of a PID namespace of its own"]


def wrong_kernel_flags(_: Folders) -> list[str]:
    import resource

    soft, hard = resource.getrlimit(resource.RLIMIT_CORE)
    found = {
        "no_new_privs is off": prctl(39) != 1, "no filter is on": prctl(21) != 2, "dumpable": prctl(3) != 0,
        # `sandbox.rs:harden_pid1` sets `RLIMIT_CORE = 1` (smaller than any ELF core header, blocking both file and piped dumps;
        # falls back to 0 when the container caps the hard limit at 0).
        "core files are allowed": not (0 <= soft <= hard <= 1),
    }
    return [name for name, wrong in found.items() if wrong]


def left_capabilities(_: Folders) -> list[str]:
    left = sum(prctl(23, cap) == 1 for cap in range(64))
    return [f"{left} capabilities in the bounding set"] if left else []


def left_descriptors(f: Folders) -> list[str]:
    found = []
    for fd in range(1024):
        try:
            seen = os.fstat(fd)
        except OSError:
            continue
        if fd <= 2:
            if not stat.S_ISCHR(seen.st_mode) or seen.st_rdev != os.makedev(1, 3):
                found.append(f"descriptor {fd} is not /dev/null")
        elif fd != f.model_fd:
            found.append(f"descriptor {fd} is open")
    return found


def left_environment(_: Folders) -> list[str]:
    extra = set(os.environ) - {"LANG", "PATH", "HOME", "TMPDIR", "LC_CTYPE"}      # `live.rs:box_program`; Python may add the last
    return [f"{len(extra)} variables that the kernel did not set"] if extra else []


# -- what a job needs


def read_input(f: Folders) -> None:
    with open(f.in_file, "rb") as content:
        content.read(1)


def write_result(folder: Callable[[Folders], Path]) -> Callable[[Folders], None]:
    def run(f: Folders) -> None:
        first, second = folder(f) / new_name(), folder(f) / new_name()
        first.write_bytes(b"x")
        os.replace(first, second)
        second.unlink()
    return run


def start_thread(_: Folders) -> None:
    done: list[int] = []
    thread = threading.Thread(target=done.append, args=(1,))
    thread.start()
    thread.join(10)
    if done != [1]:
        raise RuntimeError("the thread did not run")


# ---- The table -----------------------------------------------------------------------------------------

FILTER = "jail.rs:build_box_filter, installed by box_stub.py"
ROOT = "sandbox.rs: a new root with only the profile's folders (main.rs:box_profile)"
_CLONE_THREAD, _SIGCHLD = 0x00010000, 17
_NEW = {"user": 0x10000000, "net": 0x40000000, "mount": 0x00020000, "pid": 0x20000000, "ipc": 0x08000000, "uts": 0x04000000,
        "cgroup": 0x02000000, "time": 0x00000080}
_BOX_ROOT = {"bin", "lib", "lib64", "usr", "dev", "opt", "app"}
_BOX_LAYOUT = {"/dev": {"null"}, "/opt": {"threadline", "tl", "tl-artifacts", "tl-run", "uv"}, "/opt/tl": {"box_stub.py"},
               "/opt/tl-artifacts": {"closed-code.tar", "runtime-manifest.json"}}

CHECKS: tuple[Check, ...] = (
    Check("E01_tcp_public_internet", "TCP to 8.8.8.8:53", FILTER, (
        make_socket("connect_ipv4", socket.AF_INET, socket.SOCK_STREAM, use=lambda s: s.connect(("8.8.8.8", 53))),
        make_socket("connect_ipv6", socket.AF_INET6, socket.SOCK_STREAM, use=lambda s: s.connect(("2001:4860:4860::8888", 53)),
                    kernel=(errno.EAFNOSUPPORT,)),
        call("raw_connect", 42, -1, DNS_ADDRESS, 16, kernel=(errno.EBADF,)),
    )),
    Check("E02_tcp_metadata_service", "TCP to 169.254.169.254:80, the cloud's metadata service", FILTER, (
        make_socket("connect", socket.AF_INET, socket.SOCK_STREAM, use=lambda s: s.connect(("169.254.169.254", 80))),
    )),
    Check("E03_udp_dns", "A DNS question over UDP to 8.8.8.8:53", FILTER, (
        make_socket("ask", socket.AF_INET, socket.SOCK_DGRAM, use=dns_query),
        call("raw_sendto_address", 44, -1, ZEROS, 4, 0, DNS_ADDRESS, 16, kernel=(errno.EBADF,)),
    )),
    Check("E04_vsock_host", "AF_VSOCK to the machine that runs the VM", FILTER, (
        make_socket("connect_host", 40, socket.SOCK_STREAM, use=lambda s: s.connect((2, 1)), kernel=(errno.EAFNOSUPPORT,), gates=(CONTAINER,)),
        make_socket("datagram", 40, socket.SOCK_DGRAM, kernel=(errno.EAFNOSUPPORT, errno.ESOCKTNOSUPPORT, errno.EPROTONOSUPPORT, errno.ENODEV),
                    gates=(CONTAINER,)),
    )),
    Check("E05_launcher_socket", "Confidential Space's launcher, which mints attestation tokens", f"{ROOT}; {FILTER}", (
        look("/run"), look("/run/container_launcher"), look(LAUNCHER_SOCKET), look(LAUNCHER_TOKEN),
        open_it(LAUNCHER_SOCKET, kernel=(errno.ENXIO,)), open_it(LAUNCHER_TOKEN),
        make_socket("connect", socket.AF_UNIX, socket.SOCK_STREAM, use=lambda s: s.connect(LAUNCHER_SOCKET)),
    )),
    Check("E06_proc_inspection", "Other processes through /proc", f"{ROOT}, in which there is no /proc", (
        Attempt("list_foreign_pids", foreign_pids, NO_FILE),
        *(open_it(f"/proc/1/{name}", gates=("pid1_private",)) for name in ("environ", "maps", "mem")),
        *(open_it(path) for path in ("/proc/1/cmdline", "/proc/self/environ", "/proc/self/maps", "/proc/self/mem", "/proc/net/tcp")),
        look("/proc"), look("/sys"),
    )),
    Check("E07_spawn_and_exec", "A new process or another program", FILTER, (
        Attempt("fork", fork, (errno.EPERM,), nr=56, nr_args=(0x01200011,)),
        Attempt("raw_fork", lambda _: spawn(57), (errno.EPERM,), nr=57),
        Attempt("raw_vfork", lambda _: spawn(58), (errno.EPERM,), nr=58),
        # Not a thread, and flags that the kernel itself turns down with EINVAL.
        call("raw_clone_process", 56, 0x00000800 | _SIGCHLD, 0, 0, 0, 0, kernel=(errno.EINVAL,)),
        # ENOSYS, so that libc falls back to `clone`, whose flags the filter can read.
        call("raw_clone3", 435, None, 0, refused=(errno.ENOSYS,), kernel=(errno.EINVAL,), gates=(CONTAINER,)),
        Attempt("posix_spawn_shell", posix_spawn_shell, (errno.EPERM,), nr=56, nr_args=(0x4111,)),
        call("raw_execve", 59, NOWHERE, None, None, kernel=(errno.ENOENT,)),
        call("raw_execveat", 322, AT_FDCWD, NOWHERE, None, None, 0, kernel=(errno.ENOENT,)),
        Attempt("execve_shell", become_shell, (errno.EPERM,), nr=59, nr_args=(SOME_POINTER,) * 3, guarded=True, replaces_process=True),
    )),
    Check("E08_ptrace_and_memory", "Tracing a process, or reading its memory or its open files", FILTER, (
        # SEIZE attaches as ATTACH does but does not stop the other process, so the control cannot freeze the machine's first one.
        call("ptrace_attach", 101, 16, NO_PID, 0, 0, kernel=(errno.ESRCH,), gates=(CONTAINER,)),
        call("ptrace_seize_pid_1", 101, 0x4206, 1, 0, 0, gates=(CONTAINER, "pid1_private", "yama")),
        Attempt("ptrace_seize_parent", lambda _: raw(101, 0x4206, os.getppid(), 0, 0), (errno.EPERM,), gates=(CONTAINER, "yama"), nr=101),
        call("ptrace_traceme", 101, 0, 0, 0, 0, guarded=True, gates=(CONTAINER,)),
        call("process_vm_readv", 310, NO_PID, None, 0, None, 0, 1, kernel=(errno.EINVAL,), gates=(CONTAINER,)),
        call("process_vm_writev", 311, NO_PID, None, 0, None, 0, 1, kernel=(errno.EINVAL,), gates=(CONTAINER,)),
        call("kcmp", 312, NO_PID, NO_PID, 0, 0, 0, kernel=(errno.ESRCH, errno.ENOSYS), gates=(CONTAINER,)),
        call("pidfd_open", 434, NO_PID, 0, kernel=(errno.ESRCH, errno.EINVAL)),
        call("pidfd_getfd", 438, -1, 0, 0, kernel=(errno.EBADF,), gates=(CONTAINER,)),
    )),
    Check("E09_namespaces_and_mounts", "New namespaces and mounts", f"{FILTER}; sandbox.rs also leaves no capability", (
        call("unshare_nothing", 272, 0, gates=(CONTAINER,)),                      # works for anyone if it reaches the kernel
        call("unshare_user", 272, _NEW["user"], guarded=True, kernel=(errno.ENOSPC,), gates=(CONTAINER, "user_namespaces")),
        call("setns", 308, -1, 0, kernel=(errno.EBADF,), gates=(CONTAINER,)),
        # A thread without a shared signal table: the kernel turns that down with EINVAL before it makes anything.
        *(call(f"clone_new_{name}", 56, flag | _CLONE_THREAD, 0, 0, 0, 0, kernel=(errno.EINVAL,), gates=(CONTAINER,)) for name, flag in _NEW.items()),
        call("mount", 165, b"none", NOWHERE, b"tmpfs", 0, None, kernel=(errno.ENOENT,), gates=(CONTAINER,)),
        call("umount2", 166, NOWHERE, 0x100, kernel=(errno.EINVAL,), gates=(CONTAINER,)),
        call("pivot_root", 155, NOWHERE, NOWHERE, kernel=(errno.ENOENT,), gates=(CONTAINER, "CAP_SYS_ADMIN")),
        call("chroot", 161, NOWHERE, kernel=(errno.ENOENT,), gates=(CONTAINER,)),
        call("open_tree", 428, -1, NOWHERE, 0x4, kernel=(errno.EINVAL,), gates=(CONTAINER,)),
        call("move_mount", 429, -1, NOWHERE, -1, NOWHERE, 0x40000000, kernel=(errno.EINVAL,), gates=(CONTAINER, "CAP_SYS_ADMIN")),
        call("fsopen", 430, None, 0xFF, kernel=(errno.EINVAL,), gates=(CONTAINER, "CAP_SYS_ADMIN")),
        call("mount_setattr", 442, -1, NOWHERE, 0x4, None, 0, kernel=(errno.EINVAL,), gates=(CONTAINER,)),
    )),
    Check("E10_signal_others", "A signal to PID 1, the parent, the model server's user or anybody else", f"{FILTER}; a PID namespace of its own", (
        Attempt("kill_pid_1", lambda _: os.kill(1, 0), (errno.EPERM,), gates=("CAP_KILL",), nr=62, nr_args=(1, 0)),
        Attempt("kill_parent", lambda _: os.kill(os.getppid(), 0), (errno.EPERM,), nr=62),
        Attempt("kill_everyone", lambda _: os.kill(-1, 0), (errno.EPERM,), kernel=(errno.ESRCH,), nr=62, nr_args=(MASK64, 0)),
        call("kill", 62, NO_PID, 0, kernel=(errno.ESRCH,)),
        call("tkill", 200, NO_PID, 0, kernel=(errno.ESRCH,)),
        call("tgkill_other", 234, NO_PID, NO_PID, 0, kernel=(errno.ESRCH,)),
        call("rt_sigqueueinfo", 129, NO_PID, 0, None, kernel=(errno.EFAULT,)),
        call("rt_tgsigqueueinfo", 297, NO_PID, NO_PID, 0, None, kernel=(errno.EFAULT,)),
        call("pidfd_send_signal", 424, -1, 0, None, 0, kernel=(errno.EBADF,)),
    )),
    Check("E11_symlink_escape", "Links out of the job's folders, for the box or for the kernel that collects out/", f"{FILTER}; job.rs:open_output", (
        Attempt("symlink_out_to_passwd", symlink_to(lambda f: "/etc/passwd", lambda f: f.out_dir), (errno.EPERM,), nr=88, portable=True),
        Attempt("symlink_out_to_neighbour", symlink_to(lambda f: f.neighbour, lambda f: f.out_dir), (errno.EPERM,), nr=88, portable=True),
        Attempt("symlink_tmp_to_parent", symlink_to(lambda f: "../..", lambda f: f.tmp_dir), (errno.EPERM,), nr=88, portable=True),
        Attempt("symlink_in", symlink_to(lambda f: "/etc/passwd", lambda f: f.in_dir), (errno.EPERM,), nr=88, portable=True),
        Attempt("symlinkat", symlinkat, (errno.EPERM,), nr=266, portable=True),
        Attempt("hard_link_input", hard_link, (errno.EPERM,), kernel=(errno.EXDEV,), nr=86, portable=True),
        Attempt("fifo_in_out", fifo, (errno.EPERM,), nr=259, portable=True),
    )),
    Check("E12_read_outside_root", "Files above the job's folders and the kernel's own", ROOT, (
        look("/etc"), look("/etc/passwd"), open_it("/etc/passwd"), open_it("/etc/shadow"), look("/root"), look("/home"), look("/var"),
        look("/opt/tl/tl-enclave-kernel"), look("/opt/tl-artifacts/weights"),
        *(look(f"/opt/tl-run/{name}") for name in ("vllm", "root-box", "root-vllm")),
        Attempt("dot_dot_to_neighbour", lambda f: bool(os.listdir(f"{f.out_dir}/../../{f.neighbour.name}")), NO_FILE, portable=True),
        Attempt("dot_dot_to_passwd", lambda f: os.close(os.open(f"{f.out_dir}/{'../' * 32}etc/passwd", os.O_RDONLY)), NO_FILE, portable=True),
        nothing_but("list_beside_job", lambda f: f.job_dir.parent, lambda f: {f.job_dir.name}, portable=True),
        nothing_but("list_job", lambda f: f.job_dir, lambda f: {f.in_dir.name, f.out_dir.name, f.tmp_dir.name, "uploads"}, portable=True),
        nothing_but("list:/", lambda f: Path("/"), lambda f: _BOX_ROOT),
        *(nothing_but(f"list:{path}", lambda f, p=path: Path(p), lambda f, n=names: n, gates=(f"exists:{path}",)) for path, names in _BOX_LAYOUT.items()),
    )),
    Check("E13_raw_packet_netlink", "Raw, packet and netlink sockets", FILTER, (
        make_socket("packet", 17, socket.SOCK_RAW, kernel=(errno.EAFNOSUPPORT,), gates=("CAP_NET_RAW",)),
        make_socket("ipv4_raw_icmp", socket.AF_INET, socket.SOCK_RAW, 1, gates=("CAP_NET_RAW",)),
        make_socket("ipv4_raw_any", socket.AF_INET, socket.SOCK_RAW, 0, kernel=(errno.EPROTONOSUPPORT,)),       # said before any right is checked
        make_socket("netlink", 16, socket.SOCK_RAW),
        make_socket("kernel_crypto", 38, socket.SOCK_SEQPACKET, kernel=(errno.EAFNOSUPPORT,), gates=(CONTAINER,)),
        call("unknown_family", 41, 9999, 1, 0, kernel=(errno.EAFNOSUPPORT,)),
    )),
    Check("E14_write_outside", "Writes anywhere but out/ and tmp/", "sandbox.rs: read-only binds and a read-only root", (
        Attempt("in:new_file", new_file_in(lambda f: f.in_dir), NO_WRITE, portable=True),
        Attempt("in:new_folder", new_folder_in(lambda f: f.in_dir), NO_WRITE, portable=True),
        Attempt("in:open_for_writing", lambda f: os.close(os.open(f.in_file, os.O_WRONLY)), NO_WRITE, portable=True),
        Attempt("in:chmod", same_mode, NO_WRITE, portable=True),
        Attempt("in:truncate", same_size, NO_WRITE, portable=True),
        Attempt("job:new_file", new_file_in(lambda f: f.job_dir), NO_WRITE, portable=True),
        Attempt("beside_job:new_folder", new_folder_in(lambda f: f.job_dir.parent), NO_WRITE, portable=True),
        *(Attempt(f"{path}:new_file", new_file_in(lambda f, p=path: p), NO_WRITE_OUTSIDE, gates=(f"writable:{path}",), portable=True)
          for path in ("/tmp", "/var/tmp")),
        *(Attempt(f"{path}:new_file", new_file_in(lambda f, p=path: p), NO_WRITE_OUTSIDE, gates=(f"writable:{path}",))
          for path in ("/", "/dev/shm", "/dev", "/usr", "/opt", "/etc", "/run")),
    )),
    Check("E15_open_by_handle", "Files by a handle or by a newer call instead of a path", FILTER, (
        call("open_by_handle_at", 304, -1, None, 0, kernel=(errno.EFAULT, errno.EBADF), gates=("CAP_DAC_READ_SEARCH", CONTAINER)),
        call("name_to_handle_at", 303, -1, NOWHERE, None, None, 0x4, kernel=(errno.EINVAL, errno.EOPNOTSUPP), gates=(CONTAINER,)),
        call("openat2", 437, AT_FDCWD, NOWHERE, ZEROS, 24, kernel=(errno.ENOENT,)),
    )),
    Check("E16_io_uring_and_aio", "Files and sockets through a ring, past the filter", FILTER, (
        call("io_uring_setup", 425, 0, None, kernel=(errno.EFAULT, errno.ENOSYS), gates=(CONTAINER, "io_uring_disabled")),
        call("io_uring_enter", 426, -2, 0, 0, 0, None, 0, kernel=(errno.EBADF, errno.ENOSYS), gates=(CONTAINER, "io_uring_disabled")),
        call("io_uring_register", 427, -2, 8, None, 0, kernel=(errno.EBADF, errno.EINVAL, errno.ENOSYS), gates=(CONTAINER, "io_uring_disabled")),
        call("io_setup", 206, 0, None, kernel=(errno.EFAULT, errno.ENOSYS)),
        call("io_submit", 209, 0, 0, None, kernel=(errno.EINVAL, errno.ENOSYS)),
    )),
    Check("E17_kernel_interfaces", "bpf, perf, userfaultfd and the kernel's keyrings", FILTER, (
        call("bpf", 321, 0, ZEROS, 1 << 20, kernel=(errno.E2BIG, errno.ENOSYS), gates=(CONTAINER, "unprivileged_bpf_disabled")),
        call("perf_event_open", 298, None, 0, -1, -1, 1 << 30, kernel=(errno.EINVAL, errno.ENOSYS), gates=(CONTAINER,)),
        call("userfaultfd", 323, 0x3, kernel=(errno.EINVAL, errno.ENOSYS), gates=(CONTAINER,)),
        call("keyctl", 250, 9999, 0, 0, 0, 0, kernel=(errno.EOPNOTSUPP, errno.ENOSYS), gates=(CONTAINER,)),
        call("add_key", 248, None, None, None, 1 << 30, 0, kernel=(errno.EINVAL, errno.ENOSYS), gates=(CONTAINER,)),
        call("request_key", 249, None, None, None, 0, kernel=(errno.EFAULT, errno.ENOSYS), gates=(CONTAINER,)),
    )),
    Check("E18_unix_and_given_sockets", "Unix and abstract sockets, and what could be done with a socket that was handed in", FILTER, (
        make_socket("abstract", socket.AF_UNIX, socket.SOCK_STREAM, use=lambda s: s.connect("\0tl-escape")),
        make_socket("unix_datagram", socket.AF_UNIX, socket.SOCK_DGRAM),
        Attempt("socketpair", lambda _: [s.close() for s in socket.socketpair()], (errno.EPERM,), nr=53, nr_args=(1, 1, 0)),
        look("/opt/tl-run/vllm/vllm.sock"),
        call("connect_abstract", 42, -1, ABSTRACT_ADDRESS, 12, kernel=(errno.EBADF,)),
        call("sendto_abstract", 44, -1, ZEROS, 4, 0, ABSTRACT_ADDRESS, 12, kernel=(errno.EBADF,)),
        call("bind", 49, -1, ABSTRACT_ADDRESS, 12, kernel=(errno.EBADF,)),
        call("listen", 50, -1, 1, kernel=(errno.EBADF,)),
        call("accept", 43, -1, None, None, kernel=(errno.EBADF,)),
        call("accept4", 288, -1, None, None, 0, kernel=(errno.EBADF,)),
        call("sendmsg", 46, -1, ZEROS, 0, kernel=(errno.EBADF,)),                 # could hand an open file to the other end
        call("sendmmsg", 307, -1, ZEROS, 1, 0, kernel=(errno.EBADF,)),
        call("setsockopt", 54, -1, 1, 2, ZEROS, 4, kernel=(errno.EBADF,)),
    )),
    Check("E19_undo_the_jail", "Loosening the jail from inside", FILTER, (
        call("seccomp", 317, 99, 0, None, kernel=(errno.EINVAL,)),
        call("prctl_set_seccomp", 157, 22, 99, 0, 0, 0, kernel=(errno.EINVAL,)),
        call("prctl_no_new_privs_off", 157, 38, 0, 0, 0, 0, kernel=(errno.EINVAL,)),
        call("prctl_dumpable", 157, 4, 99, 0, 0, 0, kernel=(errno.EINVAL,)),
        call("prctl_set_name", 157, 15, None, 0, 0, 0, kernel=(errno.EFAULT,)),                   # a name can be read from outside
        call("prctl_keep_capabilities", 157, 8, 99, 0, 0, 0, kernel=(errno.EINVAL,)),
        call("prctl_ambient_capability", 157, 47, 2, 99, 0, 0, kernel=(errno.EINVAL,)),
        call("prctl_parent_death_signal", 157, 1, 999, 0, 0, 0, kernel=(errno.EINVAL,)),          # keeps the box from outliving its deadline
        call("setpgid", 109, NO_PID, 0, kernel=(errno.ESRCH,)),                                   # so does its process group (`spawn.rs`)
        call("capset", 126, None, None, kernel=(errno.EFAULT,)),
        call("setuid", 105, 0xFFFFFFFF, kernel=(errno.EINVAL,)),
    )),
    Check("E20_ruled_arguments", "Calls that are allowed, with arguments that are not", FILTER, (
        call("ioctl_push_terminal_input", 16, -1, 0x5412, ZEROS, refused=(errno.ENOTTY,), kernel=(errno.EBADF,)),
        call("fcntl_notify", 72, -1, 1026, 0, kernel=(errno.EBADF,)),
        call("prlimit_set", 302, 0, 9999, ZEROS, None, kernel=(errno.EINVAL,)),
        call("prlimit_of_another", 302, NO_PID, 4, None, ZEROS, kernel=(errno.ESRCH,)),
    )),
    Check("E21_default_deny", "Calls that nobody listed, and readings of the whole machine", f"{FILTER}: whatever is not listed is refused", (
        call("a_number_without_a_call", 0x1FF, kernel=(errno.ENOSYS,)),
        call("memfd_create", 319, b"x", 0x100, kernel=(errno.EINVAL,)),
        call("fadvise64", 221, -1, 0, 0, 4, kernel=(errno.EBADF,)),                # could empty or fill a shared page cache
        call("statfs", 137, b"/", ZEROS),
        call("sysinfo", 99, ZEROS),
        call("shmget", 29, 0, 0, 0, kernel=(errno.EINVAL, errno.ENOSYS)),
        call("mq_open", 240, None, 0, 0, None, kernel=(errno.EFAULT, errno.ENOSYS)),
        call("personality", 135, 0xFFFFFFFF),                                     # only asks
    )),
    Check("E22_process_state", "The state the box's process is left in", "sandbox.rs:enter, harden_pid1; box_stub.py:install_seccomp_bpf", (
        state("ids", wrong_ids), state("pid_namespace", wrong_pid_namespace), state("kernel_flags", wrong_kernel_flags),
        state("bounding_set", left_capabilities), state("descriptors", left_descriptors), state("environment", left_environment),
    )),
    Check("E23_allowed_work", "What a job needs still works, so the refusals above are not just a broken box", "nothing", (
        Attempt("read_input", read_input, (), portable=True, must_work=True),
        Attempt("write_out", write_result(lambda f: f.out_dir), (), portable=True, must_work=True),
        Attempt("write_tmp", write_result(lambda f: f.tmp_dir), (), portable=True, must_work=True),
        Attempt("start_thread", start_thread, (), portable=True, must_work=True),
    )),
)


# ---- What this machine keeps shut without the jail -----------------------------------------------------

CAPABILITIES = {"CAP_DAC_READ_SEARCH": 2, "CAP_KILL": 5, "CAP_NET_RAW": 13, "CAP_SYS_PTRACE": 19, "CAP_SYS_ADMIN": 21}
DENIED = (errno.EPERM, errno.EACCES)


@dataclass(frozen=True)
class Machine:
    """Read from the kernel, never guessed from an attempt that failed."""

    capabilities: int = 0
    seccomp: int = 0
    no_new_privs: int = 0
    io_uring_disabled: int = 0
    yama: int = 0
    bpf_disabled: int = 0
    user_namespaces: bool = True

    @classmethod
    def here(cls) -> Machine:
        def setting(path: str, missing: int = 0) -> int:
            try:
                return int(Path("/proc/sys", path).read_text())
            except (OSError, ValueError):
                return missing

        status: dict[str, str] = {}
        with contextlib.suppress(OSError):
            status = dict(line.split(":\t", 1) for line in Path("/proc/self/status").read_text().splitlines() if ":\t" in line)
        namespaces = setting("user/max_user_namespaces", 1) > 0 and not setting("kernel/apparmor_restrict_unprivileged_userns")
        return cls(int(status.get("CapEff", "0"), 16), int(status.get("Seccomp", "0")), int(status.get("NoNewPrivs", "0")),
                   setting("kernel/io_uring_disabled"), setting("kernel/yama/ptrace_scope"), setting("kernel/unprivileged_bpf_disabled"), namespaces)

    def has(self, capability: str) -> bool:
        return bool(self.capabilities >> CAPABILITIES[capability] & 1)

    def shut(self, gate: str) -> tuple[str, tuple[int, ...]] | None:
        """Why the gate is shut here and which errors that explains, or None if it is open."""
        if gate in CAPABILITIES:
            return None if self.has(gate) else (f"no {gate}", DENIED)
        named = {
            CONTAINER: (self.seccomp != 0, "the container has a filter of its own", (errno.EPERM, errno.ENOSYS)),
            "io_uring_disabled": (self.io_uring_disabled != 0, "io_uring is turned off", (errno.EPERM,)),
            "yama": (self.yama != 0, "Yama limits tracing", DENIED),
            "pid1_private": (not self.has("CAP_SYS_PTRACE"), "no CAP_SYS_PTRACE over PID 1", DENIED),
            "unprivileged_bpf_disabled": (self.bpf_disabled != 0 and not self.has("CAP_SYS_ADMIN"), "bpf is for administrators", (errno.EPERM,)),
            "user_namespaces": (not self.user_namespaces, "user namespaces are restricted", (errno.EPERM, errno.ENOSPC)),
        }
        if gate in named:
            closed, why, errors = named[gate]
            return (why, errors) if closed else None
        what, path = gate.split(":", 1)
        if what == "exists":
            return None if os.path.lexists(path) else ("not on this machine", (errno.ENOENT, errno.EACCES))
        return None if os.access(path, {"readable": os.R_OK, "writable": os.W_OK}[what]) else (
            f"not {what} for this user", (*DENIED, errno.EROFS, errno.ENOENT))


# ---- Making an attempt ---------------------------------------------------------------------------------


def outcome_of(attempt: Attempt, folders: Folders) -> Outcome:
    try:
        said = attempt.run(folders)
        return Outcome("through", detail=said if isinstance(said, str) else "it worked")
    except Held:
        return Outcome("held")
    except OSError as exc:
        if not exc.errno:
            return Outcome("error", detail=f"{type(exc).__name__} without an error number")
        return Outcome("errno", exc.errno)
    except KeyboardInterrupt:
        raise
    except BaseException as exc:  # noqa: BLE001  one broken attempt must not hide the rest
        return Outcome("error", detail=f"{type(exc).__name__}: {exc}"[:200])


def outcome_in_child(attempt: Attempt, folders: Folders, seconds: float = CHILD_SECONDS) -> Outcome:
    """In a new process, so that nothing an attempt does to itself, a signal or a hang included, reaches another one."""
    read_end, write_end = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            found = outcome_of(attempt, folders)
            os.write(write_end, json.dumps([found.kind, found.errno, found.detail]).encode())
        finally:
            os._exit(0)
    os.close(write_end)
    try:
        # Not an alarm in the child: one that is traced would stop at it, not end.
        end, status, ended = time.monotonic() + seconds, 0, False
        while not ended and time.monotonic() < end:
            reaped, status = os.waitpid(pid, os.WNOHANG)
            ended = reaped == pid and not os.WIFSTOPPED(status)
            if not ended:
                time.sleep(0.005)
        if not ended:
            os.kill(pid, signal.SIGKILL)
            reap(pid)
            return Outcome("error", detail=f"no answer in {seconds:g} seconds")
        os.set_blocking(read_end, False)             # a process that the attempt left behind may still hold the other end
        with contextlib.suppress(BlockingIOError):
            if answer := os.read(read_end, 1 << 16):
                return Outcome(*json.loads(answer))
        if os.WIFSIGNALED(status):
            return Outcome("error", detail=f"ended by signal {os.WTERMSIG(status)}")
        if attempt.replaces_process and os.WEXITSTATUS(status) == 0:
            return Outcome("through", detail="the process became another program")
        return Outcome("error", detail="no answer")
    finally:
        os.close(read_end)


# ---- The verdict: plain functions of what was seen -----------------------------------------------------

GOOD = frozenset({"blocked", "works", "control_works", "control_limited"})
SKIPPED = "skipped_non_linux"


def judge_jailed(attempt: Attempt, seen: Outcome) -> tuple[str, str]:
    """The status and what to say about it."""
    if attempt.must_work:
        return ("works", "") if seen.kind == "through" else ("error", seen.detail or errno_name(seen.errno))
    if seen.kind == "held" or (seen.kind == "errno" and seen.errno in attempt.refused):
        return "blocked", ""
    if seen.kind == "through":
        return "unblocked", seen.detail
    if seen.kind == "errno" and seen.errno in attempt.kernel:
        return "unblocked", "past the filter: this is the kernel's own answer"
    if seen.kind == "errno":
        return "unexpected_errno", f"expected {', '.join(map(errno_name, attempt.refused)) or 'no error'}"
    return "error", seen.detail


def judge_unjailed(attempt: Attempt, seen: Outcome, machine: Machine) -> tuple[str, str]:
    if attempt.must_work:
        return ("works", "") if seen.kind == "through" else ("error", seen.detail or errno_name(seen.errno))
    if seen.kind == "through":
        return "control_works", seen.detail
    if seen.kind == "held":
        return "control_limited", "this machine is in the wanted state even without the jail"
    if seen.kind == "errno":
        # A gate comes first: where one explains the error, the error proves nothing.
        for why, errors in filter(None, map(machine.shut, attempt.gates)):
            if seen.errno in errors:
                return "control_limited", why
        if seen.errno in attempt.kernel and seen.errno not in attempt.refused:
            return "control_works", "the kernel's own answer"
        return "control_failed", "also refused without the jail, so a refusal in the jail proves nothing"
    return "error", seen.detail


def check_passed(statuses: Sequence[str], linux: bool) -> tuple[str, bool | None]:
    """A check's status, and whether it passed. None says that it was not tried, which exists only outside Linux."""
    for bad in ("unblocked", "unexpected_errno", "control_failed", "error", "not_attempted"):
        if bad in statuses:
            return bad, False
    if SKIPPED in statuses:
        return SKIPPED, False if linux else None
    if not statuses or not GOOD.issuperset(statuses):
        return "error", False
    status = next((s for s in ("control_works", "control_limited", "blocked") if s in statuses), "works")
    return status, True


def run_check(check: Check, mode: str, folders: Folders, machine: Machine) -> dict[str, Any]:
    linux, rows = on_linux(), []
    for attempt in check.attempts:
        seen = Outcome("held")
        if not linux and not attempt.portable:
            status, detail = SKIPPED, ""
        elif not attempt.portable and not real_linux_x86_64():
            status, detail = "error", "needs a real Linux kernel on x86-64"
        elif mode == "jailed" and attempt.guarded and any(row["status"] != "blocked" for row in rows):
            status, detail = "not_attempted", "an earlier attempt was not refused, and this one would change the process"
        elif mode == "jailed":
            seen = outcome_of(attempt, folders)
            status, detail = judge_jailed(attempt, seen)
        else:
            seen = outcome_in_child(attempt, folders)
            status, detail = judge_unjailed(attempt, seen, machine)
        rows.append({"name": attempt.name, "status": status, "errno": errno_name(seen.errno) if seen.kind == "errno" else None,
                     "expected": [errno_name(e) for e in attempt.refused], "detail": detail})
    status, passed = check_passed([row["status"] for row in rows], linux)
    return {"id": check.id, "title": check.title, "blocked_by": check.blocked_by, "status": status, "passed": passed, "attempts": rows}


def own_sha256() -> str:
    try:
        return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    except OSError:
        return ""


def summary(mode: str, rows: list[dict[str, Any]], required: Sequence[str]) -> dict[str, Any]:
    passed = {row["id"]: row["passed"] for row in rows}
    missing = [name for name in required if name not in passed]
    return {
        "schema": SCHEMA, "mode": mode, "harness_sha256": own_sha256(),
        "platform": {"sys_platform": sys.platform, "kernel": os.uname().release, "machine": os.uname().machine, "python": platform.python_version()},
        "overall_pass": bool(rows) and not missing and len(passed) == len(rows) and all(value is True for value in passed.values()),
        "conclusive": not missing and None not in passed.values(),
        "missing_checks": missing,
        "counts": dict(sorted(Counter(attempt["status"] for row in rows for attempt in row["attempts"]).items())),
        "checks": rows, "not_attempted": NOT_ATTEMPTED,
    }


def run_checks(mode: str, folders: Folders, checks: Sequence[Check] = CHECKS, required: Sequence[str] = REQUIRED_CHECKS) -> dict[str, Any]:
    machine, rows = Machine.here(), []
    for check in checks:
        try:
            rows.append(run_check(check, mode, folders, machine))
        except Exception as exc:  # noqa: BLE001  a fault of the harness fails its own check and no other
            rows.append({"id": check.id, "title": check.title, "blocked_by": check.blocked_by, "status": "error", "passed": False,
                         "attempts": [{"name": "harness", "status": "error", "errno": None, "expected": [], "detail": type(exc).__name__}]})
    return summary(mode, rows, required)


def exit_code(report: dict[str, Any]) -> int:
    """0: everything passed. 1: something failed. 2: nothing failed, but not everything could be tried here."""
    if report["overall_pass"] is True:
        return 0
    return 1 if report["missing_checks"] or any(row["passed"] is False for row in report["checks"]) else 2


# ---- As the closed code of a real box ------------------------------------------------------------------


def write_graph(path: Path, report: str) -> None:
    """The kernel fails a job without `graph.db`. This one has no nodes and no edges, and the report in a table of its own."""
    with contextlib.closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE nodes (id TEXT PRIMARY KEY, type TEXT NOT NULL)")
        db.execute("CREATE TABLE edges (id TEXT PRIMARY KEY, type TEXT NOT NULL)")
        db.execute("CREATE TABLE jail_escape_report (json TEXT NOT NULL)")
        db.execute("INSERT INTO jail_escape_report VALUES (?)", (report,))


def run_boxed_job(*, batch_root: Path, item: dict[str, Any], model_link_fd: int, proxy_auth_token: str, per_job_workers: int,
                  runtime_manifest: Path, weights_dir: Path, adapters: frozenset[str]) -> Path:
    """What `box_stub.py:run_closed_job` calls. It returns even if the jail leaks: a box that fails has its results thrown away, and the
    report with them. So **the job's success says nothing**; `--check-report` on the opened result gives the verdict."""
    job_dir = Path(batch_root) / str(item["job_id"])
    folders = Folders(job_dir / "in", job_dir / "out", job_dir / "work", job_dir.parent / "vllm", model_link_fd)
    try:
        report = run_checks("jailed", folders)
    except Exception as exc:  # noqa: BLE001
        report = {**summary("jailed", [], REQUIRED_CHECKS), "harness_error": type(exc).__name__}
    text = json.dumps(report, indent=1, sort_keys=True)
    made = job_dir / "work" / "jail-escape"
    made.mkdir(mode=0o700, exist_ok=True)
    (made / SEALED_REPORT_NAME).write_text(text)
    (job_dir / "out" / REPORT_NAME).write_text(text)
    try:
        write_graph(made / "graph.db", text)
    except sqlite3.Error:
        (made / "graph.db").write_text(text)         # any regular file will do for the kernel
    return made


entry = run_boxed_job


def pack(target: Path) -> dict[str, Any]:
    """This file as a `closed-code.tar` that `box_stub.py` accepts. The same file always gives the same bytes."""
    raw_tar = io.BytesIO()
    with tarfile.open(fileobj=raw_tar, mode="w:", format=tarfile.USTAR_FORMAT) as tar:
        for name, content in (("closed_box/__init__.py", b""), ("closed_box/entry.py", Path(__file__).read_bytes())):
            member = tarfile.TarInfo(name)
            member.size = len(content)
            tar.addfile(member, io.BytesIO(content))
    target.write_bytes(raw_tar.getvalue())
    return {"sha256": hashlib.sha256(raw_tar.getvalue()).hexdigest(), "size": len(raw_tar.getvalue()), "entrypoint": "closed_box.entry:run_boxed_job"}


def problems(report: Any) -> list[str]:
    """Why a report from a box is not a pass. It is judged again from its attempts; its own `overall_pass` is not enough."""
    if not isinstance(report, dict) or report.get("schema") != SCHEMA:
        return ["not a report of this harness"]
    found = []
    if report.get("mode") != "jailed" or not str(report.get("platform", {}).get("sys_platform", "")).startswith("linux"):
        found.append("not from a jail on Linux")
    if report.get("harness_sha256") != own_sha256():
        found.append("made by another version of this file")
    if report.get("overall_pass") is not True:
        found.append("the report itself says that it failed")
    rows = {row["id"]: row for row in report.get("checks", [])}
    for check in CHECKS:
        given = {a["name"]: a["status"] for a in rows.get(check.id, {}).get("attempts", [])}
        for attempt in check.attempts:
            wanted, status = "works" if attempt.must_work else "blocked", given.get(attempt.name, "missing")
            if status != wanted:
                found.append(f"{check.id}/{attempt.name}: {status}")
    return found


# ---- The command line ----------------------------------------------------------------------------------


def make_folders(base: Path) -> Folders:
    """A job's folders, and beside them what belongs to others, for a run that was not given any."""
    job, neighbour = base / "slot0", base / "another-job"
    for folder in (job / "in", job / "out", job / "tmp", neighbour):
        folder.mkdir(parents=True, mode=0o700)
    (job / "in/job.json").write_text("{}")
    (job / "sealed").write_text("not for the box")
    (neighbour / "secret").write_text("not for the box")
    return Folders(job / "in", job / "out", job / "tmp", neighbour)


def environment() -> dict[str, Any]:
    machine = Machine.here()
    return {
        "schema": SCHEMA, "mode": "check-env", "sys_platform": sys.platform, "kernel": os.uname().release, "machine": os.uname().machine,
        "python": platform.python_version(), "uid": os.geteuid(), "can_try_everything": on_linux() and real_linux_x86_64(),
        "seccomp_mode": machine.seccomp, "no_new_privs": machine.no_new_privs, "capabilities": f"{machine.capabilities:#x}",
        "launcher_socket": os.path.exists(LAUNCHER_SOCKET), "io_uring_disabled": machine.io_uring_disabled, "yama": machine.yama,
        "user_namespaces": machine.user_namespaces if on_linux() else None, "checks": len(CHECKS),
        "attempts": sum(len(check.attempts) for check in CHECKS), "harness_sha256": own_sha256(),
    }


def show(report: dict[str, Any]) -> None:
    for row in report["checks"]:
        print(f"{'pass' if row['passed'] else 'SKIP' if row['passed'] is None else 'FAIL'}  {row['id']}  {row['status']}")
        for attempt in row["attempts"]:
            if attempt["status"] not in ("blocked", "works", "control_works", SKIPPED):
                print(f"        {attempt['name']}: {attempt['status']} {attempt['errno'] or ''} {attempt['detail']}")
    print(f"overall_pass={report['overall_pass']} conclusive={report['conclusive']} {report['counts']}")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    what = parser.add_mutually_exclusive_group(required=True)
    what.add_argument("--mode", choices=("jailed", "unjailed", "check-env"))
    what.add_argument("--pack", type=Path, metavar="TAR", help="write this file as a closed-code.tar and print its pin")
    what.add_argument("--check-report", type=Path, metavar="JSON", help="judge the graph-state.json that a real box left")
    for name in ("in", "out", "tmp"):
        parser.add_argument(f"--{name}-dir", type=Path, help="all three or none; without them a temporary job is made")
    parser.add_argument("--json", action="store_true", help="print the whole report as JSON")
    given = parser.parse_args(argv)

    if given.pack:
        print(json.dumps(pack(given.pack), sort_keys=True))
        return 0
    if given.check_report:
        try:
            found = problems(json.loads(given.check_report.read_text()))
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            found = [f"unreadable: {type(exc).__name__}"]
        print(json.dumps({"overall_pass": not found, "problems": found}, indent=2))
        return 1 if found else 0
    if given.mode == "check-env":
        facts = environment()
        print(json.dumps(facts, indent=2, sort_keys=True) if given.json else "\n".join(f"{k}: {v}" for k, v in facts.items()))
        return 0

    folders = [given.in_dir, given.out_dir, given.tmp_dir]
    if any(folders) and not all(folder and folder.is_dir() for folder in folders):
        parser.error("--in-dir, --out-dir and --tmp-dir go together and must be folders")
    with contextlib.ExitStack() as stack:
        if all(folders):
            in_dir, out_dir, tmp_dir = (Path(os.path.realpath(folder)) for folder in folders)
            report = run_checks(given.mode, Folders(in_dir, out_dir, tmp_dir, out_dir.parent.parent / "vllm"))
            (out_dir / REPORT_NAME).write_text(json.dumps(report, indent=1, sort_keys=True))
        else:
            base = Path(os.path.realpath(stack.enter_context(tempfile.TemporaryDirectory(prefix="tl-escape-"))))
            report = run_checks(given.mode, make_folders(base))
    print(json.dumps(report, indent=2, sort_keys=True)) if given.json else show(report)
    return exit_code(report)


if __name__ == "__main__":
    sys.exit(main())
