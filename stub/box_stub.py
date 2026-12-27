"""Pre-jail Python entry stub for closed extraction code (Option D, stdlib only).

Runs inside the pre-exec namespaces & pivot_root established by `tl-enclave-kernel`.
Requires `python3 -I` (`sys.flags.isolated`), re-asserts PR_SET_DUMPABLE=0, installs
Rust-compiled classic BPF seccomp allowlist via ctypes, runs fail-closed door checks
(matching jail.py:382-406), verifies closed-code.tar SHA-256 in RAM once, extracts strictly
regular .py files via fdopen, appends code dir to sys.path, and verifies `entry.__file__`
is confined inside the extracted directory before calling `entry.run_boxed_job`.
"""
from __future__ import annotations

import ctypes
import errno
import hashlib
import hmac
import importlib
import importlib.util
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import socket
import stat
import sys
import tarfile

_PR_SET_DUMPABLE, _PR_SET_NO_NEW_PRIVS, _PR_GET_NO_NEW_PRIVS, _PR_GET_SECCOMP = 4, 38, 39, 21
_SYS_SECCOMP, _SECCOMP_SET_MODE_FILTER, _SECCOMP_FILTER_FLAG_TSYNC = 317, 1, 1
_MAX_PIPE_BYTES, _MAX_ARCHIVE_BYTES = 128 * 1024, 64 * 1024 * 1024
_PY_RELPATH_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*/)+[A-Za-z_][A-Za-z0-9_]*\.py$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_RESERVED_PACKAGES = frozenset({"gen_perimeter", "tee_platform", "threadline_tee", "dial_pkg"}) | sys.stdlib_module_names

_RESULTS, _STAGE_TELEMETRY = ("graph.db", "graph-state.json", "answers.bin"), "stage_telemetry.json"


class StubError(RuntimeError):
    """Fail-closed pre-jail or closed-code archive error."""


class _SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]


def _refused(what: str, fn: object, *codes: int) -> None:
    try:
        fn()  # type: ignore[operator]
    except OSError as exc:
        if exc.errno in codes:
            return
        raise StubError(f"{what}: unexpected errno {exc.errno}") from None
    raise StubError(f"{what}: unexpectedly succeeded")


def _try_box_doors(lib: ctypes.CDLL) -> None:
    """Fail-closed post-seccomp door probes matching `jail.py:382-406`."""
    for fam in (socket.AF_INET, socket.AF_INET6, socket.AF_UNIX, 40):
        _refused(f"socket({int(fam)})", lambda f=fam: socket.socket(f, socket.SOCK_STREAM), errno.EPERM)
    for path in ("/proc", "/sys", "/run", "/dev/shm", "/etc/passwd"):
        _refused(f"stat({path})", lambda p=path: os.stat(p), errno.ENOENT)
    _refused("mkdir(/x)", lambda: os.mkdir("/x"), errno.EROFS)
    _refused("fork", lambda: os.fork(), errno.EPERM)
    _refused("statvfs(/)", lambda: os.statvfs("/"), errno.EPERM)
    _refused("kill(ppid)", lambda: os.kill(os.getppid(), 0), errno.EPERM)
    if lib.prctl(_PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1 or lib.prctl(_PR_GET_SECCOMP, 0, 0, 0, 0) != 2:
        raise StubError("seccomp state check failed")


def install_seccomp_bpf(bpf_bytes: bytes) -> None:
    """Re-set non-dumpable, install prebuilt classic BPF via ctypes, and verify doors."""
    if not bpf_bytes or len(bpf_bytes) % 8 != 0 or len(bpf_bytes) // 8 > 4096:
        raise StubError("invalid seccomp bpf bytecode")
    lib = ctypes.CDLL(None, use_errno=True)
    lib.syscall.restype = ctypes.c_long
    if lib.prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 or lib.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise StubError("prctl hardening failed")
    buf = ctypes.create_string_buffer(bpf_bytes, len(bpf_bytes))
    prog = _SockFprog(len(bpf_bytes) // 8, ctypes.cast(buf, ctypes.c_void_p).value)
    ctypes.set_errno(0)
    if lib.syscall(ctypes.c_long(_SYS_SECCOMP), ctypes.c_uint(_SECCOMP_SET_MODE_FILTER), ctypes.c_uint(_SECCOMP_FILTER_FLAG_TSYNC), ctypes.byref(prog)) != 0:
        raise StubError(f"seccomp install failed ({ctypes.get_errno()})")
    _try_box_doors(lib)


def verify_and_extract_ustar(archive_path: str, dest_dir: str, expected_sha256: str, expected_size: int) -> str:
    """Read closed-code.tar once into RAM, verify SHA-256/size, and extract strict .py tree."""
    if not _HEX64_RE.fullmatch(expected_sha256) or not (0 < expected_size <= _MAX_ARCHIVE_BYTES):
        raise StubError("invalid closed-code pin")
    fd = os.open(archive_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size != expected_size:
            raise StubError("closed-code archive size or type invalid")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(expected_size + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw) != expected_size or not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), expected_sha256):
        raise StubError("closed-code archive sha256 mismatch")
    if os.path.islink(dest_dir):
        raise StubError("dest_dir must not be a symlink")
    os.makedirs(dest_dir, mode=0o700, exist_ok=True)
    seen: set[str] = set()
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tf:
            for m in tf:
                # An extension record before the member (GNU long name, pax) moves its data past the one 512-byte header.
                plain = m.type == tarfile.REGTYPE and m.offset_data - m.offset == tarfile.BLOCKSIZE
                if not plain or m.pax_headers or m.issparse():
                    raise StubError("disallowed tar member type or header")
                if len(m.name.encode("utf-8")) > 255 or not _PY_RELPATH_RE.fullmatch(m.name):
                    raise StubError("disallowed tar member path")
                parts = PurePosixPath(m.name).parts
                if len(parts) > 16 or parts[0] in _RESERVED_PACKAGES or m.name in seen:
                    raise StubError("disallowed tar package or duplicate")
                seen.add(m.name)
                src = tf.extractfile(m)
                if src is None or len(data := src.read(m.size + 1)) != m.size:
                    raise StubError("tar member size mismatch")
                cur = dest_dir
                for part in parts[:-1]:
                    cur = os.path.join(cur, part)
                    if os.path.islink(cur):
                        raise StubError("symlink in extract path")
                    os.makedirs(cur, mode=0o700, exist_ok=True)
                out_fd = os.open(
                    os.path.join(cur, parts[-1]),
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                    0o600,
                )
                with os.fdopen(out_fd, "wb") as out_fh:
                    out_fh.write(data)
    except tarfile.TarError as exc:
        raise StubError("corrupt closed-code archive") from exc
    if not seen:
        raise StubError("empty closed-code archive")
    return dest_dir


def read_pipe_config(pipe_fd: int) -> tuple[dict, bytes]:
    with os.fdopen(pipe_fd, "rb") as fh:
        payload = fh.read(_MAX_PIPE_BYTES + 1)
    if len(payload) > _MAX_PIPE_BYTES or b"\n" not in payload:
        raise StubError("invalid config pipe payload")
    header, bpf = payload.split(b"\n", 1)
    cfg = json.loads(header.decode("utf-8"))
    if not isinstance(cfg, dict):
        raise StubError("config must be a JSON object")
    return cfg, bpf


def run_closed_job(entry: object, cfg: dict) -> None:
    """Call the closed code as `gen_perimeter.box` does, on the kernel's folders, and hand over what it made.

    The closed code expects a batch folder that holds one folder per job, and leaves its files somewhere under `work`. The kernel's job
    folder is that one folder, so its parent stands in for the batch and its name for the job id. The kernel collects only from `out`.
    The box never mounts model weights, so `weights_dir` is optional/ignored in `cfg` and passed as `/nonexistent/weights`.
    """
    job_dir = Path(cfg["job_dir"])
    item = {**json.loads((job_dir / "in" / "job.json").read_bytes()), "job_id": job_dir.name}
    made = entry.run_boxed_job(  # type: ignore[attr-defined]
        batch_root=job_dir.parent, item=item, model_link_fd=cfg["model_fd"], proxy_auth_token="", per_job_workers=cfg["per_job_workers"],
        runtime_manifest=Path(cfg["runtime_manifest"]), weights_dir=Path("/nonexistent/weights"), adapters=frozenset(),
    )
    results = {name: Path(made) / name for name in _RESULTS}
    for name, path in {**results, "box_telemetry.json": job_dir / "work" / _STAGE_TELEMETRY}.items():
        if path.is_file():
            shutil.copyfile(path, job_dir / "out" / name)


def main() -> int:
    if not sys.flags.isolated:
        raise StubError("python must be invoked with -I (isolated mode)")
    if len(sys.argv) != 2 or not sys.argv[1].isdigit():
        raise StubError("usage: box_stub.py <config_pipe_fd>")
    cfg, bpf_bytes = read_pipe_config(int(sys.argv[1]))
    # Looked for with the image's own packages already on the path, since they come before the verified folder.
    sys.path += cfg["import_paths"]
    if "closed_box" in sys.modules or importlib.util.find_spec("closed_box") is not None:
        raise StubError("closed_box already resolvable before jail")
    install_seccomp_bpf(bpf_bytes)
    code_dir = os.path.realpath(
        verify_and_extract_ustar(
            cfg["archive_path"], cfg["extract_dir"], cfg["archive_sha256"], int(cfg["archive_size"])
        )
    )
    sys.path.append(code_dir)
    entry = importlib.import_module("closed_box.entry")
    entry_file = os.path.realpath(getattr(entry, "__file__", "") or "")
    if not entry_file.startswith(code_dir + os.sep):
        raise StubError("closed_box.entry resolved outside verified extract_dir")
    run_closed_job(entry, cfg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
