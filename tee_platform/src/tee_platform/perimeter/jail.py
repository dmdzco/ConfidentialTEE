"""The jail around the closed workload box: what it can reach is decided here, in open code, before any closed code is imported.

A job's workload (the box) reads one person's decrypted input. The box is not published, so nothing about it is assumed: it may be
any Python or native code, with its own credentials. ``enter_jail`` takes the rights away from the process that will run it:

  no network        a network namespace of its own with nothing in it, and no socket can be made, connected, bound or passed on. The one
                    way to the model server is a connection that the supervisor makes and hands over (``model_link``).
  no other files    a file system of its own that holds the job's folders and, read-only, the code folders the caller names. The
                    attestation socket, /proc, the devices and the other jobs' folders do not exist in it, not even by name.
  no other process  no program is started, no process is made, read, traced or signalled. Threads are allowed.
  no output         stdin, stdout and stderr are /dev/null, and no other open file is left but the ones the caller names.

The system-call filter is an allowlist: a call that is not named below is refused, so a call that a later kernel adds is refused too.
There is no way back: the process has no capability left, not even in its own namespaces, and the calls that mount or change a namespace
are refused. ``enter_jail`` raises unless every part is on, and tries the closed doors itself before it returns. There is no switch that
turns a part off.

Not covered, by design: how long the box runs, how big its result is and whether it fails stay visible to whoever runs the scheduler.

Linux 5.12 or newer on x86-64 where an ordinary user may make a user namespace, as in Confidential Space. (Landlock would do for the
files, but the Confidential Space kernels do not have it on.) Standard library only, so that the whole jail can be read in one file.
"""
from __future__ import annotations

import ctypes
import errno
import os
import platform
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence

# ---- System calls (x86-64) ------------------------------------------------

# Calls that act on the process itself, on files it could open, and on connections it was given. Not here: statfs, fstatfs and sysinfo. They read
# the free disk space, free memory and load of the whole machine, which two jobs that run at the same time could use to signal to each other.
ALLOWED: dict[str, int] = {
    "read": 0, "write": 1, "close": 3, "lseek": 8, "pread64": 17, "pwrite64": 18, "readv": 19, "writev": 20, "preadv": 295,
    "pwritev": 296, "open": 2, "openat": 257, "stat": 4, "fstat": 5, "lstat": 6, "newfstatat": 262, "statx": 332, "access": 21,
    "faccessat": 269, "faccessat2": 439, "readlink": 89, "readlinkat": 267, "getdents64": 217, "getcwd": 79, "chdir": 80, "umask": 95,
    "mkdir": 83, "mkdirat": 258, "rmdir": 84, "unlink": 87, "unlinkat": 263, "rename": 82, "renameat": 264, "renameat2": 316,
    "truncate": 76, "ftruncate": 77, "fallocate": 285, "fsync": 74, "fdatasync": 75, "fadvise64": 221,
    "fchmod": 91, "copy_file_range": 326, "sendfile": 40, "dup": 32, "dup2": 33, "dup3": 292, "pipe": 22, "pipe2": 293, "poll": 7,
    "ppoll": 271, "select": 23, "pselect6": 270, "epoll_create1": 291, "epoll_ctl": 233, "epoll_wait": 232, "epoll_pwait": 281,
    "eventfd2": 290, "mmap": 9, "munmap": 11, "mremap": 25, "mprotect": 10, "madvise": 28, "brk": 12, "membarrier": 324, "futex": 202,
    "set_robust_list": 273, "rseq": 334, "set_tid_address": 218, "recvfrom": 45, "recvmsg": 47, "shutdown": 48, "getsockopt": 55,
    "getsockname": 51, "getpeername": 52, "nanosleep": 35, "clock_nanosleep": 230, "clock_gettime": 228, "clock_getres": 229,
    "gettimeofday": 96, "time": 201, "getrandom": 318, "getcpu": 309, "sched_yield": 24, "sched_getaffinity": 204,
    "sched_getparam": 143, "sched_getscheduler": 145, "sched_get_priority_max": 146, "sched_get_priority_min": 147, "getpid": 39,
    "getppid": 110, "gettid": 186, "getuid": 102, "geteuid": 107, "getgid": 104, "getegid": 108, "getgroups": 115, "getpgrp": 111,
    "getresuid": 118, "getresgid": 120, "uname": 63, "getrlimit": 97, "getrusage": 98, "times": 100, "rt_sigaction": 13,
    "rt_sigprocmask": 14, "rt_sigreturn": 15, "sigaltstack": 131, "restart_syscall": 219, "exit": 60, "exit_group": 231, "chmod": 90,
    "fchmodat": 268,
}

# Calls allowed only with the arguments that ``_ruled_blocks`` checks.
RULED: dict[str, int] = {
    "clone": 56, "clone3": 435, "fcntl": 72, "ioctl": 16, "prctl": 157, "prlimit64": 302, "sendto": 44, "tgkill": 234,
}

_CLONE_THREAD = 0x00010000
_CLONE_NEW_ANY = 0x7E020000 | 0x00000080      # every CLONE_NEW* namespace flag
_FCNTL_ALLOWED = (0, 1, 2, 3, 4, 5, 6, 7, 1030, 1032)   # dup, fd flags, status flags, record locks (SQLite), dup_cloexec, pipe size
_IOCTL_ALLOWED = (0x5401, 0x5413, 0x5421, 0x541B, 0x5450, 0x5451)   # TCGETS, TIOCGWINSZ, FIONBIO, FIONREAD, FIONCLEX, FIOCLEX
_PRCTL_ALLOWED = (3, 15, 16, 21, 23, 39, 0x53564D41)   # get dumpable, set/get name, get seccomp, get cap, get no_new_privs, name memory

_PR_SET_DUMPABLE = 4
_PR_SET_NO_NEW_PRIVS = 38
_PR_GET_NO_NEW_PRIVS = 39
_PR_GET_SECCOMP = 21
_SYS_SECCOMP = 317
_SYS_PIVOT_ROOT, _SYS_CAPGET, _SYS_CAPSET, _SYS_UNSHARE, _SYS_MOUNT_SETATTR = 155, 125, 126, 272, 442
_SECCOMP_SET_MODE_FILTER = 1
_SECCOMP_FILTER_FLAG_TSYNC = 1

_AUDIT_ARCH_X86_64 = 0xC000003E
_X32_BIT = 0x40000000
_RET_KILL = 0x80000000
_RET_ALLOW = 0x7FFF0000
_RET_ERRNO = 0x00050000

# Classic BPF opcodes: load a 32-bit word of seccomp_data, compare, and, return.
_LD, _JEQ, _JSET, _RET = 0x20, 0x15, 0x45, 0x06
_NR, _ARCH = 0, 4

Instruction = tuple[int, int, int, int]       # code, jump if true, jump if false, constant


class JailError(RuntimeError):
    """The jail is not on. No closed code may run."""


@dataclass(frozen=True)
class JailSpec:
    """What the box may still reach. ``read_write`` are the job's own folders; anything that is not named does not exist for it."""

    read_only: tuple[Path, ...]
    read_write: tuple[Path, ...]
    keep_fds: tuple[int, ...] = ()


def _ret_errno(number: int) -> Instruction:
    return (_RET, 0, 0, _RET_ERRNO | number)


def _low(arg: int) -> Instruction:
    return (_LD, 0, 0, 16 + 8 * arg)


def _high(arg: int) -> Instruction:
    return (_LD, 0, 0, 20 + 8 * arg)


_ALLOW: Instruction = (_RET, 0, 0, _RET_ALLOW)
_EPERM = _ret_errno(errno.EPERM)


def _one_of(arg: int, values: Sequence[int], refusal: Instruction) -> list[Instruction]:
    """Allow when the low word of ``arg`` (an int in the kernel) is one of ``values``."""
    block = [_low(arg)]
    for v in values:
        block += [(_JEQ, 0, 1, v), _ALLOW]
    return [*block, refusal]


def _null_pointers(args: Sequence[int]) -> list[Instruction]:
    """Refuse unless every named pointer or length argument is zero (falls through when it is)."""
    block: list[Instruction] = []
    for a in args:
        for load in (_low(a), _high(a)):
            block += [load, (_JEQ, 1, 0, 0), _EPERM]
    return block


def _ruled_blocks(own_pid: int) -> dict[str, list[Instruction]]:
    return {
        # A thread, never a process, and no new namespace. clone3 hides its flags in memory, so it does not exist here and libc uses clone.
        "clone": [_low(0), (_JSET, 0, 1, _CLONE_NEW_ANY), _EPERM, (_JSET, 0, 1, _CLONE_THREAD), _ALLOW, _EPERM],
        "clone3": [_ret_errno(errno.ENOSYS)],
        "fcntl": _one_of(1, _FCNTL_ALLOWED, _EPERM),
        "ioctl": _one_of(1, _IOCTL_ALLOWED, _ret_errno(errno.ENOTTY)),
        "prctl": _one_of(0, _PRCTL_ALLOWED, _EPERM),
        # Read a limit of its own; set none, and none of another process.
        "prlimit64": [*_null_pointers((2,)), *_one_of(0, (0, own_pid), _EPERM)],
        # Send on a connection it was given; never to an address.
        "sendto": [*_null_pointers((4, 5)), _ALLOW],
        # raise() and abort() signal the process itself.
        "tgkill": _one_of(0, (own_pid,), _EPERM),
    }


def build_filter(own_pid: int) -> list[Instruction]:
    """The system-call filter as classic BPF. Every block ends in a return, so a comparison that fails jumps to the next call."""
    program: list[Instruction] = [
        (_LD, 0, 0, _ARCH), (_JEQ, 1, 0, _AUDIT_ARCH_X86_64), (_RET, 0, 0, _RET_KILL),
        (_LD, 0, 0, _NR), (_JSET, 0, 1, _X32_BIT), (_RET, 0, 0, _RET_KILL),
    ]
    for number in ALLOWED.values():
        program += [(_JEQ, 0, 1, number), _ALLOW]
    for name, block in _ruled_blocks(own_pid).items():
        program += [(_JEQ, 0, len(block), RULED[name]), *block]
    program.append(_EPERM)
    if len(program) > 4096 or any(not 0 <= j <= 255 for ins in program for j in ins[1:3]):
        raise JailError("the filter does not fit the kernel's limits")
    return program


# ---- Kernel interface -----------------------------------------------------

class _SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]


_NEW_USER_FILES_NETWORK_IPC = 0x10000000 | 0x00020000 | 0x40000000 | 0x08000000
_MS_NOSUID, _MS_NODEV, _MS_BIND, _MS_REC, _MS_PRIVATE = 0x2, 0x4, 0x1000, 0x4000, 0x40000
_MNT_DETACH = 2
_AT_FDCWD, _AT_RECURSIVE = -100, 0x8000
_ATTR_RDONLY, _ATTR_NOSUID, _ATTR_NODEV, _ATTR_NOEXEC = 1, 2, 4, 8
_CAP_VERSION_3 = 0x20080522


def _libc() -> ctypes.CDLL:
    lib = ctypes.CDLL(None, use_errno=True)
    lib.syscall.restype = ctypes.c_long
    return lib


def _call(lib: ctypes.CDLL, what: str, *args: object) -> int:
    ctypes.set_errno(0)
    result = lib.syscall(*args)
    if result < 0:
        code = ctypes.get_errno()
        raise JailError(f"{what} failed ({errno.errorcode.get(code, code)})")
    return int(result)


def _own_namespaces(lib: ctypes.CDLL) -> None:
    """New user, mount, network and IPC namespaces. The user keeps its number, so the files it writes belong to the worker as before."""
    uid, gid = os.geteuid(), os.getegid()
    _call(lib, "new namespaces", ctypes.c_long(_SYS_UNSHARE), ctypes.c_int(_NEW_USER_FILES_NETWORK_IPC))
    lib.prctl(_PR_SET_DUMPABLE, 1, 0, 0, 0)       # a process that is not dumpable cannot write its own map; off again below
    try:
        for name, text in (("setgroups", "deny"), ("uid_map", f"{uid} {uid} 1"), ("gid_map", f"{gid} {gid} 1")):
            fd = os.open(f"/proc/self/{name}", os.O_WRONLY | os.O_CLOEXEC)
            try:
                os.write(fd, text.encode())
            finally:
                os.close(fd)
    except OSError as exc:
        raise JailError(f"the user map could not be written ({errno.errorcode.get(exc.errno or 0, exc.errno)})") from None
    finally:
        if lib.prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
            raise JailError("the process stayed dumpable")


def _mount(lib: ctypes.CDLL, what: str, source: str | None, target: str, kind: str | None, flags: int, options: str | None = None) -> None:
    encoded = [None if v is None else os.fsencode(v) for v in (source, target, kind, options)]
    ctypes.set_errno(0)
    if lib.mount(encoded[0], encoded[1], encoded[2], ctypes.c_ulong(flags), encoded[3]) != 0:
        code = ctypes.get_errno()
        raise JailError(f"{what} failed ({errno.errorcode.get(code, code)})")


def _limit_mount(lib: ctypes.CDLL, target: str, attributes: int, recursive: bool) -> None:
    attr = ctypes.create_string_buffer(struct.pack("=QQQQ", attributes, 0, 0, 0), 32)
    _call(lib, "mount limits", ctypes.c_long(_SYS_MOUNT_SETATTR), ctypes.c_int(_AT_FDCWD), ctypes.c_char_p(os.fsencode(target)),
          ctypes.c_uint(_AT_RECURSIVE if recursive else 0), attr, ctypes.c_size_t(32))


def _place(root: str, path: Path) -> str:
    """Make ``path`` exist under the new root, with the links on the way to it, and return the real path behind it."""
    at, todo, links = "/", list(path.parts[1:]), 0
    while todo:
        source = os.path.join(at, todo.pop(0))
        if os.path.islink(source):
            links += 1
            if links > 40:
                raise JailError("a jail path has too many links")
            target = os.readlink(source)
            if os.path.lexists(root + source):
                if not os.path.islink(root + source) or os.readlink(root + source) != target:
                    raise JailError("a jail symlink target disagrees with host")
            else:
                os.symlink(target, root + source)
            todo, at = [*Path(os.path.normpath(os.path.join(at, target))).parts[1:], *todo], "/"
            continue
        at = source
        if os.path.lexists(root + at):
            if os.path.islink(root + at):
                raise JailError("a jail mount target already holds an unexpected symlink")
            continue
        if todo or os.path.isdir(at):
            os.mkdir(root + at, 0o755)
        else:
            os.close(os.open(root + at, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_CLOEXEC, 0o444))
    return at


def _new_root(lib: ctypes.CDLL, holder: Path) -> str:
    """An empty root, held for the moment at ``holder``."""
    _mount(lib, "private mounts", None, "/", None, _MS_REC | _MS_PRIVATE)
    try:
        os.mkdir(holder, 0o700)
    except OSError as exc:
        raise JailError(f"no place for the new root ({errno.errorcode.get(exc.errno or 0, exc.errno)})") from None
    _mount(lib, "new root", "tmpfs", str(holder), "tmpfs", _MS_NOSUID | _MS_NODEV, "size=4m,mode=755")
    return str(holder)


def _place_read_only(lib: ctypes.CDLL, root: str, paths: Iterable[Path]) -> None:
    there: list[Path] = []
    for path in sorted(paths, key=lambda p: len(os.path.realpath(p))):
        real = Path(_place(root, path))
        if any(real == t or t in real.parents for t in there):
            continue
        # With the mounts below it (a GPU driver folder under /usr): the kernel does not let a user namespace leave them out.
        _mount(lib, "read-only folder", str(real), root + str(real), None, _MS_BIND | _MS_REC)
        _limit_mount(lib, root + str(real), _ATTR_RDONLY | _ATTR_NOSUID | (0 if str(real) == "/dev/null" else _ATTR_NODEV), recursive=True)
        there.append(real)


def _take_root(lib: ctypes.CDLL, root: str) -> None:
    """Make ``root`` the only root and close it for writing."""
    _limit_mount(lib, root, _ATTR_RDONLY | _ATTR_NOSUID | _ATTR_NODEV | _ATTR_NOEXEC, recursive=False)
    os.chdir(root)
    dot = ctypes.c_char_p(b".")
    _call(lib, "change of root", ctypes.c_long(_SYS_PIVOT_ROOT), dot, dot)
    if lib.umount2(dot, ctypes.c_int(_MNT_DETACH)) != 0:      # the old root, which now lies over the new one
        raise JailError("the old root is still there")
    os.chdir("/")


def _own_files(lib: ctypes.CDLL, spec: JailSpec) -> None:
    """A new root that holds only what ``spec`` names; the old one is taken away."""
    holder = spec.read_write[0] / ".jail-root"
    root = _new_root(lib, holder)
    _place_read_only(lib, root, spec.read_only)
    for path in spec.read_write:
        real_path = _place(root, path)
        _mount(lib, "job folder", real_path, root + real_path, None, _MS_BIND)
        _limit_mount(lib, root + real_path, _ATTR_NOSUID | _ATTR_NODEV | _ATTR_NOEXEC, recursive=False)
    _take_root(lib, root)
    os.rmdir(holder)
    os.chdir(spec.read_write[0])


def _drop_capabilities(lib: ctypes.CDLL) -> None:
    """The new user namespace gave the process every capability inside it. Take them all."""
    header = ctypes.create_string_buffer(struct.pack("=Ii", _CAP_VERSION_3, 0), 8)
    _call(lib, "capability drop", ctypes.c_long(_SYS_CAPSET), header, ctypes.create_string_buffer(24))
    left = ctypes.create_string_buffer(b"\xff" * 24, 24)
    _call(lib, "capability check", ctypes.c_long(_SYS_CAPGET), header, left)
    if left.raw != bytes(24):
        raise JailError("a capability is left")


def _restrict_calls(lib: ctypes.CDLL, program: Sequence[Instruction]) -> None:
    code = ctypes.create_string_buffer(b"".join(struct.pack("=HBBI", *ins) for ins in program))
    prog = _SockFprog(len(program), ctypes.cast(code, ctypes.c_void_p).value)
    if _call(lib, "system-call filter", ctypes.c_long(_SYS_SECCOMP), ctypes.c_uint(_SECCOMP_SET_MODE_FILTER),
             ctypes.c_uint(_SECCOMP_FILTER_FLAG_TSYNC), ctypes.byref(prog)) != 0:
        raise JailError("a thread could not take the filter")     # the kernel answers with that thread's number


# ---- Entry ----------------------------------------------------------------

def _check_spec(spec: JailSpec) -> None:
    if not spec.read_write:
        raise JailError("the job has no folder of its own")
    real = {path: Path(os.path.realpath(path)) for path in (*spec.read_only, *spec.read_write)}
    for path, target in real.items():
        if not path.is_absolute() or ".." in path.parts or target == Path("/"):
            raise JailError("a jail path must be absolute and not the root")
        if target != Path("/dev/null") and any(target == bad or bad in target.parents for bad in map(Path, ("/proc", "/sys", "/run", "/dev"))):
            raise JailError("a jail path is a system folder")
    for own in spec.read_write:
        if own != real[own] or not own.is_dir() or own.stat().st_uid != os.geteuid():
            raise JailError("a job folder is missing, is a link or belongs to someone else")
        if any(real[path] == own or real[path] in own.parents for path in spec.read_only):
            raise JailError("a read-only path holds the job folders, and with them other jobs")


def _open_fds() -> set[int]:
    found = set()
    for name in os.listdir("/proc/self/fd"):
        try:
            os.fstat(int(name))
        except OSError:
            continue                              # the descriptor that listed the folder
        found.add(int(name))
    return found


def _check_fds(keep: Iterable[int]) -> None:
    if any(fd <= 2 for fd in keep):
        raise JailError("a connection of the box is in the place of its output")
    extra = _open_fds() - {0, 1, 2} - set(keep)
    if extra:
        raise JailError(f"{len(extra)} open files would reach the box")


def _silence() -> None:
    null = os.open("/dev/null", os.O_RDWR | os.O_CLOEXEC)
    for fd in (0, 1, 2):
        os.dup2(null, fd)
    if null > 2:
        os.close(null)


def _refused(what: str, attempt: object, *codes: int) -> None:
    try:
        attempt()                                 # type: ignore[operator]
    except OSError as exc:
        if exc.errno in codes:
            return
        raise JailError(f"{what}: unexpected refusal ({errno.errorcode.get(exc.errno or 0, exc.errno)})") from None
    raise JailError(f"{what} is still possible")


def _try_the_doors(lib: ctypes.CDLL, spec: JailSpec) -> None:
    """Try what the jail forbids. An answer other than a refusal means that it is not on."""
    import socket

    def fork() -> None:
        pid = os.fork()
        if pid == 0:
            os._exit(0)
        os.waitpid(pid, 0)

    for family in (socket.AF_INET, socket.AF_INET6, socket.AF_UNIX, 40):     # 40: AF_VSOCK
        _refused(f"a socket of family {int(family)}", lambda f=family: socket.socket(f, socket.SOCK_STREAM), errno.EPERM)
    for path in ("/proc", "/sys", "/run", "/dev/shm", "/etc/passwd"):
        _refused(f"seeing {path}", lambda p=path: os.stat(p), errno.ENOENT)
    _refused("writing outside the job", lambda: os.mkdir("/x"), errno.EROFS)
    paths = [p for q in (*spec.read_only, *spec.read_write) for p in {q, Path(os.path.realpath(q))}]
    for own in spec.read_write:
        named = {p.relative_to(own.parent).parts[0] for p in paths if own.parent in p.parents}
        if set(os.listdir(own.parent)) - named:
            raise JailError("the folder above the job shows more than the job")
    _refused("a new process", fork, errno.EPERM)
    _refused("the machine's free disk space", lambda: os.statvfs("/"), errno.EPERM)
    _refused("a signal", lambda: os.kill(os.getppid(), 0), errno.EPERM)
    if lib.prctl(_PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1 or lib.prctl(_PR_GET_SECCOMP, 0, 0, 0, 0) != 2:
        raise JailError("the kernel does not report the restrictions")


def _check_machine() -> None:
    if not sys.platform.startswith("linux") or platform.machine() != "x86_64" or sys.byteorder != "little":
        raise JailError("the jail needs Linux on x86-64")
    if len(os.listdir("/proc/self/task")) != 1:
        raise JailError("another thread is already running")


def enter_jail(spec: JailSpec) -> None:
    """Lock this process in for good, or raise ``JailError``. Call it once, before any thread is started or closed code is imported."""
    _check_machine()
    spec = JailSpec(read_only=tuple({*spec.read_only, Path("/dev/null")}), read_write=spec.read_write, keep_fds=spec.keep_fds)
    _check_spec(spec)
    _check_fds(spec.keep_fds)
    os.umask(0o077)
    lib = _libc()
    if lib.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise JailError("no_new_privs could not be set")
    _own_namespaces(lib)
    _own_files(lib, spec)
    _silence()
    _drop_capabilities(lib)
    _restrict_calls(lib, build_filter(os.getpid()))
    _try_the_doors(lib, spec)
