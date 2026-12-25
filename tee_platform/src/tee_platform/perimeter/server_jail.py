"""The model server's jail: it sees every prompt in plain text, so it gets no way out either.

The server is public code (vLLM, the runtime image) and the weights are read as data, but it is a large program that parses what the closed box
sends it. It runs in namespaces of its own: a network with nothing but loopback, and a file tree with the code, the weights, the GPU, a scratch
folder seen as ``/tmp``, the one folder its socket is in, read-only ``/sys``, and ``/proc`` (mounted ``nosuid,nodev,noexec`` without ``ro``
because ``libcuda`` writes under ``/proc`` during ``cuInit``; the container's read-only masks on ``/proc/sys``, ``/proc/bus``, ``/proc/fs``,
``/proc/irq``, and ``/proc/sysrq-trigger`` stay read-only and are verified fail-closed before returning). No job folder, no attestation socket
and no metadata server exist for it.

It needs processes, threads and loopback sockets, so its system-call filter is a list of refusals, not the box's allowlist: new namespaces,
mounts, tracing, and every socket family but Unix, IP and netlink. A socket to the machine's host (vsock) would pass a network namespace.
What it can still do: signal the worker's other processes, which runs under the same user, and so stop a job.
"""
from __future__ import annotations

import ctypes
import errno
import glob
import json
import os
import socket
import struct
import sys
from dataclasses import dataclass
from pathlib import Path

from . import jail
from .jail import JailError

_REFUSED = {
    "unshare": 272, "setns": 308, "mount": 165, "umount2": 166, "pivot_root": 155, "chroot": 161, "mount_setattr": 442, "open_tree": 428,
    "move_mount": 429, "fsopen": 430, "fsconfig": 431, "fsmount": 432, "fspick": 433, "ptrace": 101, "process_vm_readv": 310,
    "process_vm_writev": 311, "pidfd_getfd": 438, "bpf": 321, "perf_event_open": 298, "open_by_handle_at": 304, "add_key": 248,
    "request_key": 249, "keyctl": 250, "init_module": 175, "finit_module": 313, "kexec_load": 246, "kexec_file_load": 320,
}
_ABSENT = {"io_uring_setup": 425, "io_uring_enter": 426, "io_uring_register": 427, "clone3": 435}   # they hide their arguments from a filter
_CLONE, _SOCKET = 56, 41
_SOCKET_FAMILIES = (1, 2, 10, 16)                 # Unix, IPv4, IPv6, netlink
_DEVICES = ("/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom")
_READ_ONLY_SYSTEM_PATHS = ("/sys", "/proc/sys", "/proc/bus", "/proc/fs", "/proc/irq", "/proc/sysrq-trigger")
_IFF_UP, _SIOCGIFFLAGS, _SIOCSIFFLAGS = 0x1, 0x8913, 0x8914


@dataclass(frozen=True)
class ServerJailSpec:
    read_only: tuple[Path, ...]                   # the weights; the code is found here
    socket_folder: Path                           # holds the server's socket and nothing else
    scratch: Path                                 # seen as /tmp

    def to_json(self) -> str:
        return json.dumps({"read_only": [str(p) for p in self.read_only], "socket_folder": str(self.socket_folder), "scratch": str(self.scratch)})

    @classmethod
    def from_json(cls, text: str) -> ServerJailSpec:
        doc = json.loads(text)
        return cls(tuple(map(Path, doc["read_only"])), Path(doc["socket_folder"]), Path(doc["scratch"]))


def build_server_filter() -> list[jail.Instruction]:
    program: list[jail.Instruction] = [
        (jail._LD, 0, 0, jail._ARCH), (jail._JEQ, 1, 0, jail._AUDIT_ARCH_X86_64), (jail._RET, 0, 0, jail._RET_KILL),
        (jail._LD, 0, 0, jail._NR), (jail._JSET, 0, 1, jail._X32_BIT), (jail._RET, 0, 0, jail._RET_KILL),
    ]
    for number in _REFUSED.values():
        program += [(jail._JEQ, 0, 1, number), jail._EPERM]
    for number in _ABSENT.values():
        program += [(jail._JEQ, 0, 1, number), jail._ret_errno(errno.ENOSYS)]
    for number, block in (
        (_CLONE, [jail._low(0), (jail._JSET, 0, 1, jail._CLONE_NEW_ANY & ~0xFF), jail._EPERM, jail._ALLOW]),      # the low byte is the exit signal
        (_SOCKET, jail._one_of(0, _SOCKET_FAMILIES, jail._EPERM)),
    ):
        program += [(jail._JEQ, 0, len(block), number), *block]
    return [*program, jail._ALLOW]


def _code_folders() -> list[Path]:
    """The system, Python, its import path and wherever the machine put the GPU's libraries."""
    listed = [p for name in ("PATH", "LD_LIBRARY_PATH", "PYTHONPATH") for p in os.environ.get(name, "").split(os.pathsep) if p]
    wanted = ["/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc", sys.prefix, sys.base_prefix, sys.exec_prefix, *filter(None, sys.path), *listed]
    return sorted({Path(os.path.abspath(p)) for p in wanted if os.path.exists(p)})


def _check(spec: ServerJailSpec, folders: list[Path]) -> None:
    for own in (spec.socket_folder, spec.scratch):
        if own != Path(os.path.realpath(own)) or not own.is_dir() or own.stat().st_uid != os.geteuid():
            raise JailError("a folder of the model server is missing, is a link or belongs to someone else")
    if any(spec.socket_folder.iterdir()):
        raise JailError("the folder of the model server's socket is not empty")
    shared = [Path("/"), Path("/tmp"), Path("/dev"), Path("/dev/shm"), Path("/run"), Path("/proc"), Path("/sys"), Path("/var")]
    for path in folders:
        real = Path(os.path.realpath(path))
        if real in shared or any(real == own or real in own.parents for own in (spec.socket_folder, spec.scratch)):
            raise JailError("a read-only folder of the model server is a shared one")


def _own_files(lib: ctypes.CDLL, spec: ServerJailSpec, folders: list[Path]) -> None:
    root = jail._new_root(lib, spec.scratch / ".jail-root")
    for name in ("/tmp", "/proc", "/sys", "/dev", "/dev/shm"):
        os.mkdir(root + name, 0o755)
    jail._mount(lib, "scratch folder", str(spec.scratch), root + "/tmp", None, jail._MS_BIND)
    jail._limit_mount(lib, root + "/tmp", jail._ATTR_NOSUID | jail._ATTR_NODEV, recursive=False)
    jail._mount(lib, "shared memory", "tmpfs", root + "/dev/shm", "tmpfs", jail._MS_NOSUID | jail._MS_NODEV, "mode=1777")
    # /proc cannot be read-only: libcuda writes to /proc during cuInit (while containerd's ro masks on /proc/sys, /proc/bus, etc. stay ro via MS_REC).
    jail._mount(lib, "/proc folder", "/proc", root + "/proc", None, jail._MS_BIND | jail._MS_REC)
    jail._limit_mount(lib, root + "/proc", jail._ATTR_NOSUID | jail._ATTR_NODEV | jail._ATTR_NOEXEC, recursive=True)
    jail._mount(lib, "/sys folder", "/sys", root + "/sys", None, jail._MS_BIND | jail._MS_REC)
    jail._limit_mount(lib, root + "/sys", jail._ATTR_RDONLY | jail._ATTR_NOSUID | jail._ATTR_NODEV | jail._ATTR_NOEXEC, recursive=True)
    for device in (*_DEVICES, *sorted(glob.glob("/dev/nvidia*"))):
        at = jail._place(root, Path(device))
        jail._mount(lib, "device", at, root + at, None, jail._MS_BIND | jail._MS_REC)
    jail._place_read_only(lib, root, folders)
    at = jail._place(root, spec.socket_folder)
    jail._mount(lib, "socket folder", at, root + at, None, jail._MS_BIND)
    jail._limit_mount(lib, root + at, jail._ATTR_NOSUID | jail._ATTR_NODEV | jail._ATTR_NOEXEC, recursive=False)
    jail._take_root(lib, root)
    os.rmdir("/tmp/.jail-root")
    os.chdir("/tmp")


def _loopback_up() -> None:
    import fcntl

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        name = struct.pack("16sH14x", b"lo", 0)
        flags = struct.unpack_from("16xH", fcntl.ioctl(s, _SIOCGIFFLAGS, name))[0]
        fcntl.ioctl(s, _SIOCSIFFLAGS, struct.pack("16sH14x", b"lo", flags | _IFF_UP))


def _reach(address: tuple[str, int]) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(3)
        s.connect(address)


def _check_read_only_system_paths() -> None:
    """Fail closed if /sys or any present kernel-settings mask under /proc is not on a read-only mount."""
    for path in _READ_ONLY_SYSTEM_PATHS:
        if os.path.exists(path) and not (os.statvfs(path).f_flag & os.ST_RDONLY):
            raise JailError(f"{path} is writable")


def _try_the_doors(lib: ctypes.CDLL, spec: ServerJailSpec, folders: list[Path]) -> None:
    with socket.create_server(("127.0.0.1", 0)) as here:
        _reach(here.getsockname())                # loopback works: the server's own processes talk over it
    if [name for _i, name in socket.if_nameindex()] != ["lo"]:
        raise JailError("the model server has a network")
    for host in ("169.254.169.254", "8.8.8.8"):
        jail._refused(f"reaching {host}", lambda h=host: _reach((h, 80)), errno.ENETUNREACH)
    jail._refused("a socket to the host", lambda: socket.socket(40, socket.SOCK_STREAM), errno.EPERM)
    jail._refused("seeing /run", lambda: os.stat("/run"), errno.ENOENT)
    jail._refused("writing outside its folders", lambda: os.mkdir("/x"), errno.EROFS)
    _check_read_only_system_paths()
    shm = Path("/dev/shm")
    named = {q.relative_to(shm).parts[0] for p in (spec.socket_folder, *folders) for q in (p, Path(os.path.realpath(p))) if shm in q.parents}
    if set(os.listdir(shm)) - named or os.listdir(spec.socket_folder):
        raise JailError("the model server sees another's files")
    ctypes.set_errno(0)
    if lib.unshare(ctypes.c_int(0x10000000)) == 0 or ctypes.get_errno() != errno.EPERM:
        raise JailError("a new namespace is still possible")
    if lib.prctl(jail._PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1 or lib.prctl(jail._PR_GET_SECCOMP, 0, 0, 0, 0) != 2:
        raise JailError("the kernel does not report the restrictions")


def enter_server_jail(spec: ServerJailSpec) -> None:
    """Lock this process and all it starts in for good, or raise ``JailError``. Its output stays: the supervisor reads it."""
    jail._check_machine()
    folders = [*_code_folders(), *spec.read_only]
    _check(spec, folders)
    jail._check_fds(())
    lib = jail._libc()
    if lib.prctl(jail._PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise JailError("no_new_privs could not be set")
    jail._own_namespaces(lib)
    _loopback_up()
    _own_files(lib, spec, folders)
    jail._drop_capabilities(lib)
    jail._restrict_calls(lib, build_server_filter())
    os.environ["VLLM_HOST_IP"] = os.environ["VLLM_LOOPBACK_IP"] = "127.0.0.1"      # there is no other address to find
    _try_the_doors(lib, spec, folders)
