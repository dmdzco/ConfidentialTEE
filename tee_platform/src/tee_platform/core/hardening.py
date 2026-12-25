"""Post-exec process hardening, redacted logging, digests, and Confidential Space UDS helpers.

Self-contained security perimeter primitives for TEE Batch Platform services
(Key-Broker, Batch Supervisor, and local vLLM launcher):
  - ``harden_process()`` disables core dumps (``RLIMIT_CORE=0``) and sets
    ``PR_SET_DUMPABLE=0`` on Linux so ``/proc/<pid>/mem`` and ``environ`` are
    unreadable to same-UID processes.
  - ``strip_proxy_env()`` removes proxy and cloud API key env vars so local UDS
    and Private Google Access traffic cannot be hijacked.
  - ``RedactedLogFilter`` / ``install_logging_policy()`` scrub exceptions and
    drop long log records so PII, keys, or tokens never reach logs.
  - ``request_launcher_oidc_token()`` talks to Confidential Space's local
    ``/run/container_launcher/teeserver.sock`` over UDS with bounded reads.
"""
from __future__ import annotations

import ctypes
import hashlib
import logging
import os
import re
import resource
import shutil
import sys
from pathlib import Path
from typing import Iterable, Mapping, Sequence

PR_GET_DUMPABLE = 3
PR_SET_DUMPABLE = 4
PR_SET_NO_NEW_PRIVS = 38
PR_GET_NO_NEW_PRIVS = 39

LAUNCHER_SOCKET = "/run/container_launcher/teeserver.sock"
MAX_LAUNCHER_NONCES = 6
LAUNCHER_NONCE_BYTES = (10, 74)
MAX_OIDC_TOKEN_BYTES = 64 * 1024

STRIPPED_PROXY_ENV_KEYS: tuple[str, ...] = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "HF_TOKEN",
    "HUGGING_FACE_HUB_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "OPENROUTER_API_KEY",
)


class ProcessHardeningError(RuntimeError):
    """Raised when mandatory post-exec process hardening fails on Linux."""


class LauncherError(RuntimeError):
    """Fixed-text failure communicating with Confidential Space launcher UDS."""


def _prctl_call(libc: object, option: int, arg2: int = 0) -> int:
    fn = getattr(libc, "prctl")
    if hasattr(fn, "argtypes"):
        fn.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
        fn.restype = ctypes.c_int
    return int(fn(option, arg2, 0, 0, 0))


def harden_process(
    *,
    fail_closed: bool = True,
    no_new_privs: bool = False,
    platform: str | None = None,
    libc: object | None = None,
) -> bool:
    """Disable core dumps (``RLIMIT_CORE=0``), set ``PR_SET_DUMPABLE=0``, and optionally ``PR_SET_NO_NEW_PRIVS=1`` on Linux.

    Returns ``True`` if ``PR_SET_DUMPABLE=0`` was applied on Linux, ``False`` on
    non-Linux platforms or when ``fail_closed=False`` and ``prctl`` fails.
    Raises ``ProcessHardeningError`` when ``fail_closed=True`` on Linux and
    ``prctl`` fails or does not report dumpable == 0.
    """
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ValueError, OSError):
        pass

    plat = sys.platform if platform is None else platform
    if not plat.startswith("linux"):
        return False

    try:
        lib = ctypes.CDLL(None, use_errno=True) if libc is None else libc
        rc = _prctl_call(lib, PR_SET_DUMPABLE, 0)
        if rc != 0:
            err = ctypes.get_errno() if libc is None else rc
            raise OSError(err, f"prctl(PR_SET_DUMPABLE, 0) returned {rc}")
        got = _prctl_call(lib, PR_GET_DUMPABLE, 0)
        if got != 0:
            raise OSError(f"prctl(PR_GET_DUMPABLE) returned {got}, expected 0")
        if no_new_privs:
            nnp_rc = _prctl_call(lib, PR_SET_NO_NEW_PRIVS, 1)
            if nnp_rc != 0:
                err = ctypes.get_errno() if libc is None else nnp_rc
                raise OSError(err, f"prctl(PR_SET_NO_NEW_PRIVS, 1) returned {nnp_rc}")
        return True
    except Exception as exc:  # noqa: BLE001
        if fail_closed:
            raise ProcessHardeningError(f"post-exec PR_SET_DUMPABLE=0 failed ({type(exc).__name__})") from exc
        return False


def strip_proxy_env(base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return a copy of ``base_env`` (or ``os.environ``) with proxy & API key vars removed."""
    env = dict(os.environ if base_env is None else base_env)
    for key in STRIPPED_PROXY_ENV_KEYS:
        env.pop(key, None)
    return env


def strip_proxy_env_in_place() -> None:
    """Remove proxy and cloud API key variables from ``os.environ``."""
    for key in STRIPPED_PROXY_ENV_KEYS:
        os.environ.pop(key, None)


_ENTITLEMENT_HEADER_RE = re.compile(
    r"(?i)(x-[a-z0-9-]+-entitlement\s*[:=]\s*)([^\s,;'\"]+)"
)
_ENTITLEMENT_TYP_RE = re.compile(r"(?i)tl\.[a-z0-9-]+-pass\+jwt")
_JWT_TOKEN_RE = re.compile(r"\beyJ[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]*){0,2}")


def redact_sensitive_log_text(text: str) -> str:
    """Redact entitlement headers, pass token types, and compact JWTs from log text."""
    out = _ENTITLEMENT_HEADER_RE.sub(r"\1[REDACTED]", text)
    out = _ENTITLEMENT_TYP_RE.sub("[REDACTED]", out)
    out = _JWT_TOKEN_RE.sub("[REDACTED_JWT]", out)
    return out


class RedactedLogFilter(logging.Filter):
    """Tripwire log filter: strips exceptions/tracebacks, redacts tokens, and drops long records."""

    MAX = 400

    def filter(self, record: logging.LogRecord) -> bool:
        record.exc_info = None
        record.exc_text = None
        record.stack_info = None
        try:
            msg = record.getMessage()
        except Exception:
            return False
        if not isinstance(msg, str) or len(msg) > self.MAX:
            return False
        redacted = redact_sensitive_log_text(msg)
        if redacted != msg:
            record.msg = redacted
            record.args = ()
        return True


_BASE_FILTERED_LOGGERS = ("tee_platform", "uvicorn", "uvicorn.error", "fastapi", "starlette")
_DISABLED_LOGGERS = ("uvicorn.access", "httpx", "httpcore")


def _attach(target: logging.Logger | logging.Handler) -> None:
    if not any(isinstance(f, RedactedLogFilter) for f in target.filters):
        target.addFilter(RedactedLogFilter())


def install_logging_policy(extra_loggers: Iterable[str] = ()) -> None:
    """Attach ``RedactedLogFilter`` to root, framework, and service loggers/handlers."""
    root = logging.getLogger()
    _attach(root)
    for handler in root.handlers:
        _attach(handler)
    for name in (*_BASE_FILTERED_LOGGERS, *extra_loggers):
        logger = logging.getLogger(name)
        _attach(logger)
        for handler in logger.handlers:
            _attach(handler)
    for obj in list(logging.Logger.manager.loggerDict.values()):
        if isinstance(obj, logging.Logger):
            _attach(obj)
            for handler in obj.handlers:
                _attach(handler)
    for name in _DISABLED_LOGGERS:
        lg = logging.getLogger(name)
        lg.disabled = True
        lg.propagate = False


def reattach_logging_policy(extra_loggers: Iterable[str] = ()) -> None:
    """Re-attach filters after uvicorn configures its own handlers."""
    install_logging_policy(extra_loggers)


def check_launcher_nonces(nonces: Sequence[str]) -> None:
    """Validate Confidential Space launcher nonces against GCP length/count bounds."""
    if (
        not isinstance(nonces, (list, tuple))
        or not 1 <= len(nonces) <= MAX_LAUNCHER_NONCES
        or any(
            not isinstance(n, str)
            or not n.isascii()
            or not LAUNCHER_NONCE_BYTES[0] <= len(n) <= LAUNCHER_NONCE_BYTES[1]
            for n in nonces
        )
    ):
        raise LauncherError("launcher nonces outside documented limits")


def request_launcher_oidc_token(
    *,
    audience: str,
    nonces: Sequence[str],
    socket_path: str = LAUNCHER_SOCKET,
    timeout: float = 15.0,
) -> bytes:
    """Request a Confidential Space OIDC JWT from ``/run/container_launcher/teeserver.sock``."""
    import httpx

    if not isinstance(audience, str) or not audience:
        raise LauncherError("attestation audience must be non-empty")
    check_launcher_nonces(nonces)
    body = {"audience": audience, "token_type": "OIDC", "nonces": list(nonces)}
    try:
        with httpx.Client(
            transport=httpx.HTTPTransport(uds=socket_path),
            timeout=timeout,
            trust_env=False,
            follow_redirects=False,
        ) as client:
            with client.stream("POST", "http://localhost/v1/token", json=body) as resp:
                if resp.status_code != 200:
                    raise LauncherError("Confidential Space launcher refused attestation")
                buf = bytearray()
                for chunk in resp.iter_bytes():
                    buf.extend(chunk)
                    if len(buf) > MAX_OIDC_TOKEN_BYTES:
                        raise LauncherError("attestation token exceeds size limit")
        token = bytes(buf).strip()
        if token.count(b".") != 2:
            raise LauncherError("launcher did not return a compact OIDC token")
        return token
    except LauncherError:
        raise
    except httpx.HTTPError as exc:
        raise LauncherError("Confidential Space launcher unavailable") from exc


def zeroize_bytearray(buf: bytearray) -> None:
    """Best-effort in-place zeroization of a mutable ``bytearray`` buffer."""
    if not isinstance(buf, bytearray) or len(buf) == 0:
        return
    try:
        arr = (ctypes.c_char * len(buf)).from_buffer(buf)
        ctypes.memset(ctypes.addressof(arr), 0, len(buf))
    except (TypeError, ValueError):
        for i in range(len(buf)):
            buf[i] = 0


def hash_file_sha256(path: Path) -> str:
    """Stream SHA-256 hex digest of a regular file (refuses symlinks)."""
    if path.is_symlink() or not path.is_file():
        raise ValueError("expected regular file for digest verification")
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def directory_digest_sha256(root: Path) -> str:
    """Compute deterministic ``sha256:<hex>`` digest over a baked directory tree."""
    if not root.is_dir() or root.is_symlink():
        raise ValueError("directory missing or invalid")
    entries: list[tuple[str, str]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        base = Path(dirpath)
        for name in filenames:
            p = base / name
            if p.is_symlink() or not p.is_file():
                raise ValueError("directory contains non-regular file or symlink")
            rel = p.relative_to(root).as_posix()
            entries.append((rel, hash_file_sha256(p)))
    if not entries:
        raise ValueError("directory is empty")
    h = hashlib.sha256()
    for rel, file_hex in entries:
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        h.update(file_hex.encode("ascii"))
        h.update(b"\n")
    return "sha256:" + h.hexdigest()


def write_private_bytes(path: Path, data: bytes) -> None:
    """Write ``data`` to a regular file with mode ``0o600`` (refuses symlinks)."""
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    if path.is_symlink():
        raise ValueError("refusing to write symlink path")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
    except BaseException:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise


def write_immutable_file(path: Path, data: bytes) -> None:
    """Create a read-only ``0o444`` file atomically (fails if target exists)."""
    if path.exists():
        raise FileExistsError("immutable target already exists")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(path, 0o444)
    except BaseException:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise


def secure_unlink(path: Path) -> None:
    """Zeroize a regular file's bytes on disk before unlinking."""
    try:
        if path.is_file() and not path.is_symlink():
            size = path.stat().st_size
            with path.open("r+b") as f:
                remaining = size
                zero_chunk = b"\x00" * min(65536, max(1, size))
                while remaining > 0:
                    step = min(remaining, len(zero_chunk))
                    f.write(zero_chunk[:step])
                    remaining -= step
                f.flush()
        os.unlink(path)
    except OSError:
        pass


def secure_scrub_tree(root: Path) -> None:
    """Securely wipe and remove a directory tree or file."""
    if not root.exists() and not root.is_symlink():
        return
    if root.is_file() or root.is_symlink():
        secure_unlink(root)
        return
    for dirpath, _dirnames, filenames in os.walk(root, topdown=False, followlinks=False):
        base = Path(dirpath)
        for name in filenames:
            secure_unlink(base / name)
    shutil.rmtree(root, ignore_errors=True)
