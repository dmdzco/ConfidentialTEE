"""Generic hardened vLLM launcher and job-scoped UDS proxy.

Provides:
  - ``build_vllm_command(VLLMLaunchSpec)`` / ``build_vllm_env()`` / ``launch_vllm()``
  - ``wait_for_vllm_ready()`` and ``run_vllm_structured_smoke()``
  - ``JobScopedVLLMProxy``: per-job UDS HTTP proxy enforcing route allowlisting
    (``GET /v1/models`` and ``POST /v1/chat/completions`` ONLY, 403 on ``/metrics``),
    unconditional ``cache_salt`` injection (one random value per model-server start), request/byte
    budgets, and zero-PII token/prefix-cache accounting.
  - ``scrape_vllm_prefix_cache_metrics()``: supervisor-only ``/metrics`` counter reader.
"""
from __future__ import annotations

from collections import deque
from contextlib import contextmanager
import ctypes
import hmac
import json
import os
import re
import runpy
import secrets
import select
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping

import httpx

from ..core.contracts import ModelSpec, VLLMLaunchSpec
from ..core.hardening import harden_process, strip_proxy_env
from .server_jail import ServerJailSpec, enter_server_jail

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_PROXY_AUTH_TLS = threading.local()


@contextmanager
def proxy_auth_token_context(token: str | None) -> Iterator[None]:
    """Bind a per-job proxy Bearer token to the current thread/process without altering JobExecutionContext."""
    prev = getattr(_PROXY_AUTH_TLS, "token", None)
    _PROXY_AUTH_TLS.token = token if (isinstance(token, str) and token) else None
    try:
        yield
    finally:
        _PROXY_AUTH_TLS.token = prev


def get_proxy_auth_headers() -> dict[str, str]:
    """Return Authorization Bearer header for the active per-job vLLM proxy, or empty dict if unset."""
    tok = getattr(_PROXY_AUTH_TLS, "token", None)
    if isinstance(tok, str) and tok:
        return {"Authorization": f"Bearer {tok}"}
    return {}


MANDATORY_VLLM_ENV: dict[str, str] = {
    "VLLM_NO_USAGE_STATS": "1",
    "HF_HUB_OFFLINE": "1",
    "TRANSFORMERS_OFFLINE": "1",
    "DO_NOT_TRACK": "1",
    "PYTHONDONTWRITEBYTECODE": "1",
    "PYTHONNOUSERSITE": "1",
    "PYTHONUNBUFFERED": "1",
    "TMPDIR": "/tmp",
    "HOME": "/tmp",
    "XDG_CACHE_HOME": "/tmp/xdg_cache",
    "VLLM_CACHE_ROOT": "/tmp/vllm_cache",
    "TORCHINDUCTOR_CACHE_DIR": "/tmp/torchinductor",
    # The one runtime's HTTP frontend: vLLM d85892a64 picks its Rust frontend by default ("auto"). The job proxy, the unix socket,
    # the API key, the /metrics scrape, cache_salt and the access-log switch were built and tested on the Python frontend, and the Rust
    # one logs a line per request and runs as a second process that inherits VLLM_API_KEY. A test pins this equal to the runtime pin file's environment.
    "VLLM_USE_RUST_FRONTEND": "0",
    # This vLLM logs every API response (generated text) when the first is true, whatever --no-enable-log-requests says, and the second
    # turns on the dev endpoints and error stacks. A parent environment must not be able to switch either on.
    "VLLM_DEBUG_LOG_API_SERVER_RESPONSE": "false",
    "VLLM_SERVER_DEV_MODE": "0",
    # FlashInfer's autotuner would first try to JIT-compile a CC-mode timer on a confidential-computing GPU, fail on a missing cusparse.h and fall back to
    # cudaEvent timing anyway; naming the cudaEvent timer removes the failed compile and changes no tuning result.
    "FLASHINFER_AUTOTUNE_TIMER": "cuda_event",
}

# The hash-locked perimeter packages (the worker Dockerfile PYTHONPATH). The launcher itself needs them (httpx, cryptography); the
# model server must not see them: the lock holds fastapi 0.161.1 and starlette 1.9.0, and the one runtime's vLLM requires fastapi < 0.137.
PERIMETER_DEPS_DIR = "/opt/threadline/perimeter-deps"


# Seconds the job proxy waits for the model server on one request. A client's own transport timeout must never be longer than this.
# Job-level and VM-level time limits are separate.
PROXY_UPSTREAM_TIMEOUT_SECONDS = 900.0
PROXY_CLIENT_SILENCE_SECONDS = 120.0      # a job that opens a connection and says nothing loses it; its own client drops idle ones after 5 s

# Seconds a request waits for a fair-queue slot before it is failed with 503. It is the time its client waits for the model
# server (the proxy's own upstream timeout), so a request that is queued behind other people is never failed before its client
# would have given up. Not restated: it is the constant above.
FAIR_QUEUE_SLOT_TIMEOUT_SECONDS = PROXY_UPSTREAM_TIMEOUT_SECONDS

# Seconds a cold model server has to answer its first readiness probe.
# The solo runner, the batch, the pool, the scheduler's registration budget and `wait_for_vllm_ready` use the same number (tests pin them).
DEFAULT_VLLM_STARTUP_TIMEOUT_SECONDS = 720.0


class VLLMConfigError(ValueError):
    """Invalid or unsafe vLLM launcher configuration."""


class VLLMRuntimeError(RuntimeError):
    """Fixed-text vLLM startup or smoke-check failure."""


def validate_vllm_launch_spec(spec: VLLMLaunchSpec) -> None:
    """Validate a ``VLLMLaunchSpec`` fail-closed before building CLI arguments."""
    if not spec.model_path or "\x00" in spec.model_path:
        raise VLLMConfigError("model_path must be non-empty")
    if not spec.served_model_name or "\x00" in spec.served_model_name:
        raise VLLMConfigError("served_model_name must be non-empty")
    if spec.uds_path is None and spec.loopback_host is None:
        raise VLLMConfigError("either uds_path or loopback_host must be set")
    if spec.uds_path is not None and spec.loopback_host is not None:
        raise VLLMConfigError("specify uds_path OR loopback_host, not both")
    if spec.uds_path is not None and (not spec.uds_path or "\x00" in spec.uds_path):
        raise VLLMConfigError("uds_path must be non-empty")
    if spec.loopback_host is not None:
        if spec.loopback_host not in _LOOPBACK_HOSTS:
            raise VLLMConfigError("loopback_host must be 127.0.0.1, localhost, or ::1")
        if not (1 <= spec.loopback_port <= 65535):
            raise VLLMConfigError("loopback_port must be in 1..65535")
    if spec.dtype is not None and (not spec.dtype or "\x00" in spec.dtype):
        raise VLLMConfigError("dtype must be non-empty when set")
    if spec.quantization is not None and (not spec.quantization or "\x00" in spec.quantization):
        raise VLLMConfigError("quantization must be non-empty when set")
    if not spec.kv_cache_dtype or "\x00" in spec.kv_cache_dtype:
        raise VLLMConfigError("kv_cache_dtype must be non-empty")
    if not spec.structured_outputs_config or "\x00" in spec.structured_outputs_config:
        raise VLLMConfigError("structured_outputs_config must be non-empty")
    if spec.generation_config is not None and (not spec.generation_config or "\x00" in spec.generation_config):
        raise VLLMConfigError("generation_config must be non-empty when set")
    if spec.attention_indexer_kv_dtype is not None and (
        not spec.attention_indexer_kv_dtype or "\x00" in spec.attention_indexer_kv_dtype
    ):
        raise VLLMConfigError("attention_indexer_kv_dtype must be non-empty when set")
    if spec.speculative_config is not None and (
        not spec.speculative_config or "\x00" in spec.speculative_config
    ):
        raise VLLMConfigError("speculative_config must be non-empty when set")
    if spec.reasoning_parser is not None and (
        not spec.reasoning_parser or "\x00" in spec.reasoning_parser
    ):
        raise VLLMConfigError("reasoning_parser must be non-empty when set")
    if spec.lora_modules:
        if spec.max_lora_rank < 1:
            raise VLLMConfigError("max_lora_rank must be >= 1")
        seen_names: set[str] = set()
        for name, path in spec.lora_modules:
            if not name or "\x00" in name or any(ch.isspace() for ch in name) or "=" in name:
                raise VLLMConfigError("invalid lora module name")
            if not path or "\x00" in path or any(ch.isspace() for ch in path):
                raise VLLMConfigError("invalid lora module path")
            if name in seen_names:
                raise VLLMConfigError("duplicate lora module name")
            seen_names.add(name)
    if spec.max_model_len < 128:
        raise VLLMConfigError("max_model_len must be >= 128")
    if spec.max_num_seqs < 1:
        raise VLLMConfigError("max_num_seqs must be >= 1")
    if spec.max_num_batched_tokens is not None and spec.max_num_batched_tokens < 1:
        raise VLLMConfigError("max_num_batched_tokens must be >= 1")
    if not (0.1 <= spec.gpu_memory_utilization <= 0.98):
        raise VLLMConfigError("gpu_memory_utilization must be in [0.1, 0.98]")
    if spec.enable_prefix_caching and (
        not spec.prefix_caching_hash_algo or "\x00" in spec.prefix_caching_hash_algo
    ):
        raise VLLMConfigError("prefix_caching_hash_algo must be non-empty when prefix caching is enabled")
    api_key = getattr(spec, "api_key", None)
    if api_key is not None:
        _validate_vllm_api_key(api_key)
    for arg in spec.extra_args:
        flag_token = arg.split("=", 1)[0]
        if flag_token.startswith("-"):
            norm = flag_token.lstrip("-").lower().replace("_", "-")
            is_long = flag_token.startswith("--")
            if norm == "api-key" or (
                norm
                and (is_long or len(norm) >= 2)
                and "api-key".startswith(norm)
            ):
                raise VLLMConfigError("api_key must be passed via VLLM_API_KEY env, never argv")
            if (
                norm in _FIXED_VLLM_FLAGS
                or (
                    norm
                    and (is_long or len(norm) >= 2)
                    and any(fixed.startswith(norm) for fixed in _FIXED_VLLM_FLAGS)
                )
                or (not is_long and norm in _FIXED_VLLM_SHORT_FLAGS)
            ):
                raise VLLMConfigError(
                    "extra_args may not change where the server listens, what it logs or whether it runs code"
                )


_FIXED_VLLM_FLAGS = frozenset({
    "host", "port", "uds", "enable-log-requests", "enable-log-outputs", "trust-remote-code", "allowed-local-media-path",
    "allowed-media-domains", "middleware", "config", "chat-template", "chat-template-content-format",
    "tool-parser-plugin", "reasoning-parser-plugin", "load-format",
    "model", "served-model-name", "lora-modules", "enable-lora", "max-loras", "max-lora-rank",
})
_FIXED_VLLM_SHORT_FLAGS = frozenset({"c", "h", "m", "p", "u"})


def _validate_vllm_api_key(api_key: Any) -> str:
    if (
        not isinstance(api_key, str)
        or not api_key
        or "\x00" in api_key
        or any(ch.isspace() for ch in api_key)
    ):
        raise VLLMConfigError("invalid vllm api_key")
    return api_key


def build_vllm_command(
    spec: VLLMLaunchSpec,
    *,
    disable_uvicorn_access_log: bool | None = None,
) -> list[str]:
    """Build hardened offline CLI argv for ``vllm serve`` from a ``VLLMLaunchSpec``."""
    validate_vllm_launch_spec(spec)
    eff_disable_access = (
        bool(disable_uvicorn_access_log)
        if disable_uvicorn_access_log is not None
        else bool(getattr(spec, "disable_uvicorn_access_log", False))
    )
    cmd = [
        spec.vllm_executable,
        "serve",
        spec.model_path,
        "--served-model-name",
        spec.served_model_name,
    ]
    if spec.trust_remote_code:
        cmd.append("--trust-remote-code")
    if spec.dtype is not None:
        cmd.extend(["--dtype", spec.dtype])
    if spec.quantization is not None:
        cmd.extend(["--quantization", spec.quantization])
    cmd.extend(["--kv-cache-dtype", spec.kv_cache_dtype])
    if spec.attention_indexer_kv_dtype is not None:
        cmd.extend(["--attention-config.indexer_kv_dtype", spec.attention_indexer_kv_dtype])
    # Request and output logging stay off. vLLM d85892a64 has no --disable-log-requests (it exits with "unrecognized arguments"):
    # logging is the BooleanOptionalAction --enable-log-requests, and --enable-log-outputs needs it on, so neither is ever passed.
    cmd.append("--no-enable-log-requests")
    if eff_disable_access and "--disable-uvicorn-access-log" not in spec.extra_args:
        cmd.append("--disable-uvicorn-access-log")
    cmd.extend([
        "--structured-outputs-config",
        spec.structured_outputs_config,
        "--max-model-len",
        str(spec.max_model_len),
        "--max-num-seqs",
        str(spec.max_num_seqs),
        *(
            ["--max-num-batched-tokens", str(spec.max_num_batched_tokens)]
            if spec.max_num_batched_tokens is not None
            else []
        ),
        *(["--enable-chunked-prefill"] if spec.enable_chunked_prefill else []),
        "--gpu-memory-utilization",
        f"{spec.gpu_memory_utilization:.2f}",
    ])
    if spec.generation_config is not None:
        cmd.extend(["--generation-config", spec.generation_config])
    if spec.reasoning_parser is not None:
        cmd.extend(["--reasoning-parser", spec.reasoning_parser])
    if spec.language_model_only:
        cmd.append("--language-model-only")
    if spec.enable_prefix_caching:
        cmd.extend([
            "--enable-prefix-caching",
            "--prefix-caching-hash-algo",
            spec.prefix_caching_hash_algo,
        ])
    else:
        cmd.append("--no-enable-prefix-caching")
    if spec.speculative_config is not None:
        cmd.extend(["--speculative-config", spec.speculative_config])
    if spec.lora_modules:
        cmd.extend([
            "--enable-lora",
            "--max-loras",
            str(len(spec.lora_modules)),
            "--max-lora-rank",
            str(spec.max_lora_rank),
            "--lora-modules",
            *(f"{name}={path}" for name, path in spec.lora_modules),
        ])
    if spec.uds_path is not None:
        cmd.extend(["--uds", spec.uds_path])
    else:
        assert spec.loopback_host is not None
        cmd.extend(["--host", spec.loopback_host, "--port", str(spec.loopback_port)])
    cmd.extend(spec.extra_args)
    return cmd


_EXTRA_STRIPPED_VLLM_ENV_KEYS: tuple[str, ...] = (
    "TL_VLLM_PROXY_TOKEN",
    "TEE_VLLM_PROXY_TOKEN",
    "TL_SCHEDULER_BEARER_TOKEN",
    "TEE_SCHEDULER_BEARER_TOKEN",
    "TL_SCHEDULER_OPERATOR_TOKEN",
    "TEE_SCHEDULER_OPERATOR_TOKEN",
    "TL_KEY_BROKER_RELAY_TOKEN",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "VLLM_API_KEY",
)


def _without_perimeter_deps(pythonpath: str | None) -> str:
    return os.pathsep.join(p for p in (pythonpath or "").split(os.pathsep) if p and p.rstrip("/") != PERIMETER_DEPS_DIR)


def build_vllm_env(
    base_env: Mapping[str, str] | None = None,
    *,
    api_key: str | None = None,
    keep_perimeter_deps: bool = False,
) -> dict[str, str]:
    """Build sanitized offline environment for vLLM (strips proxies, cloud keys & service tokens).

    When ``api_key`` is supplied, passes it strictly via ``VLLM_API_KEY`` in the child
    environment (NEVER in CLI argv). The perimeter-deps lock is taken off ``PYTHONPATH`` so the model
    server resolves its own packages; ``keep_perimeter_deps`` is only for the ``--hardened-exec`` shim,
    which imports this module first and removes the lock itself before it runs the vLLM script.
    """
    env = strip_proxy_env(base_env)
    for key in _EXTRA_STRIPPED_VLLM_ENV_KEYS:
        env.pop(key, None)
    for key in list(env):
        if key.startswith("THREADLINE_"):
            env.pop(key, None)
    env.update(MANDATORY_VLLM_ENV)
    if not keep_perimeter_deps and "PYTHONPATH" in env:
        kept = _without_perimeter_deps(env["PYTHONPATH"])
        if kept:
            env["PYTHONPATH"] = kept
        else:
            del env["PYTHONPATH"]
    if api_key is not None:
        env["VLLM_API_KEY"] = _validate_vllm_api_key(api_key)
    return env


class BoundedRingLogWriter:
    """Thread-safe bounded 0o600 ring-buffered log pipe drainer.

    Reads bytes from a subprocess stdout/stderr pipe and writes them to ``log_path``
    while keeping the file size strictly ``<= max_bytes`` via tail-preserving rollover.
    """

    def __init__(self, log_path: Path, *, max_bytes: int = 4 * 1024 * 1024) -> None:
        if max_bytes < 1024:
            raise VLLMConfigError("max_log_bytes must be >= 1024")
        self.log_path = Path(log_path)
        self.max_bytes = int(max_bytes)
        self._lock = threading.Lock()
        self._file = _open_private_log_file(self.log_path)
        self._ring = bytearray()
        self._pipe: Any = None
        self._thread: threading.Thread | None = None
        self._closed = False

    def attach_pipe(self, pipe: Any) -> None:
        self._pipe = pipe
        self._thread = threading.Thread(
            target=self._drain_loop,
            name="tl-vllm-ring-log",
            daemon=True,
        )
        self._thread.start()

    def write(self, data: bytes) -> int:
        if not data:
            return 0
        with self._lock:
            if self._closed:
                return 0
            if len(data) >= self.max_bytes:
                self._ring = bytearray(data[-self.max_bytes :])
                self._rewrite_locked()
            elif len(self._ring) + len(data) > self.max_bytes:
                keep = min(self.max_bytes - len(data), self.max_bytes * 3 // 4)       # some room, or every later chunk rewrites the file
                self._ring = bytearray(self._ring[-keep:]) if keep > 0 else bytearray()
                self._ring.extend(data)
                self._rewrite_locked()
            else:
                self._ring.extend(data)
                try:
                    self._file.write(data)
                    self._file.flush()
                except OSError:
                    pass
        return len(data)

    def _rewrite_locked(self) -> None:
        try:
            self._file.seek(0)
            self._file.truncate(0)
            if self._ring:
                self._file.write(self._ring)
            self._file.flush()
        except OSError:
            pass

    def truncate(self) -> None:
        """Truncate the log file and in-memory ring to 0 bytes (e.g. at generation rollover)."""
        with self._lock:
            self._ring.clear()
            if not self._closed:
                self._rewrite_locked()

    def _drain_loop(self) -> None:
        pipe = self._pipe
        if pipe is None:
            return
        try:
            while True:
                chunk = pipe.read(4096)
                if not chunk:
                    break
                self.write(chunk)
        except Exception:
            pass
        finally:
            try:
                pipe.close()
            except Exception:
                pass

    def close(self) -> None:
        pipe = self._pipe
        if pipe is not None:
            try:
                pipe.close()
            except Exception:
                pass
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)
        self._thread = None
        with self._lock:
            if not self._closed:
                self._closed = True
                try:
                    self._file.close()
                except Exception:
                    pass
                self._ring.clear()


def _resolve_python_shebang_script(executable: str) -> str | None:
    """Return resolved path if ``executable`` is a Python console script (not python itself)."""
    if not executable:
        return None
    resolved = executable if os.path.sep in executable else shutil.which(executable)
    if not resolved or not os.path.isfile(resolved):
        return None
    try:
        if os.path.samefile(resolved, sys.executable):
            return None
    except OSError:
        pass
    try:
        with open(resolved, "rb") as fh:
            first_line = fh.readline(256)
    except OSError:
        return None
    if first_line.startswith(b"#!") and b"python" in first_line.lower():
        return resolved
    return None


def _open_private_log_file(log_path: Path) -> Any:
    """Open a regular 0o600 log file refusing symlinks."""
    log_path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    if log_path.is_symlink():
        raise VLLMConfigError("vllm log_path must not be a symlink")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(log_path, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        return os.fdopen(fd, "wb")
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def spawn_vllm_process(
    spec: VLLMLaunchSpec,
    *,
    log_path: Path,
    base_env: Mapping[str, str] | None = None,
    api_key: str | None = None,
    disable_uvicorn_access_log: bool | None = None,
    max_log_bytes: int | None = None,
    fail_closed_hardening: bool = True,
    harden_child: bool = True,
    server_jail: ServerJailSpec | None = None,
) -> tuple[subprocess.Popen[bytes], Any]:
    """Spawn vLLM in a hardened, isolated session with 0o600 non-symlink log and closed FDs.

    Applies ``harden_process(fail_closed=..., no_new_privs=True)`` (core dumps disabled,
    ``PR_SET_DUMPABLE=0``, ``PR_SET_NO_NEW_PRIVS=1``) in the child process. When ``api_key``
    is set and the resolved executable is a Python console script (e.g. ``/usr/local/bin/vllm``),
    invokes it through ``python -m tee_platform.perimeter.vllm --hardened-exec`` so
    ``PR_SET_DUMPABLE=0`` is also applied AFTER ``execve``, keeping ``/proc/<vllm_pid>/environ``
    unreadable to sibling same-UID processes on Linux.

    With ``server_jail`` the same shim locks the process in (``server_jail``) before any vLLM code runs, or it does not start.
    """
    eff_api_key = api_key if api_key is not None else getattr(spec, "api_key", None)
    eff_disable_access = (
        disable_uvicorn_access_log
        if disable_uvicorn_access_log is not None
        else bool(getattr(spec, "disable_uvicorn_access_log", False))
    )
    cmd = build_vllm_command(spec, disable_uvicorn_access_log=eff_disable_access)
    env = build_vllm_env(base_env, api_key=eff_api_key)
    spawn_cmd = cmd
    if server_jail is not None and not harden_child:
        raise VLLMConfigError("the jail needs the hardened start")
    if harden_child and (eff_api_key is not None or server_jail is not None):
        py_script = _resolve_python_shebang_script(cmd[0])
        if py_script is not None:
            # The shim imports this module (httpx, cryptography) from the perimeter lock, then drops the lock before vLLM runs.
            env = build_vllm_env(base_env, api_key=eff_api_key, keep_perimeter_deps=True)
            spawn_cmd = [
                sys.executable,
                "-m",
                "tee_platform.perimeter.vllm",
                *(("--jail", server_jail.to_json()) if server_jail is not None else ()),
                "--hardened-exec",
                py_script,
                *cmd[1:],
            ]
        elif server_jail is not None:
            raise VLLMConfigError("the jail needs a Python vllm script")
    if spec.uds_path and os.path.lexists(spec.uds_path):
        try:
            os.unlink(spec.uds_path)
        except OSError:
            pass

    preexec_fn: Callable[[], None] | None = None
    if harden_child and spawn_cmd is cmd:         # the shim hardens itself; Python code between fork and exec can hang when threads run
        _libc = ctypes.CDLL(None, use_errno=True) if sys.platform.startswith("linux") else None

        def _harden_child() -> None:
            harden_process(
                fail_closed=fail_closed_hardening,
                no_new_privs=True,
                libc=_libc,
            )

        preexec_fn = _harden_child

    ring_writer: BoundedRingLogWriter | None = None
    log_handle: Any
    if max_log_bytes is not None:
        ring_writer = BoundedRingLogWriter(Path(log_path), max_bytes=max_log_bytes)
        log_handle = ring_writer
        stdout_target: Any = subprocess.PIPE
    else:
        log_handle = _open_private_log_file(Path(log_path))
        stdout_target = log_handle
    try:
        popen_kwargs: dict[str, Any] = {
            "env": env,
            "stdin": subprocess.DEVNULL,
            "stdout": stdout_target,
            "stderr": subprocess.STDOUT,
            "start_new_session": True,
            "close_fds": True,
            "umask": 0o077,
        }
        if preexec_fn is not None:
            popen_kwargs["preexec_fn"] = preexec_fn
        proc = subprocess.Popen(spawn_cmd, **popen_kwargs)
        if ring_writer is not None:
            assert proc.stdout is not None
            ring_writer.attach_pipe(proc.stdout)
    except BaseException:
        try:
            log_handle.close()
        except Exception:
            pass
        raise
    return proc, log_handle


def launch_vllm(
    spec: VLLMLaunchSpec,
    *,
    fail_closed_hardening: bool = True,
    exec_fn: Callable[[str, list[str], Mapping[str, str]], None] = os.execvpe,
) -> None:
    """Apply post-exec hardening and replace the process with ``vllm serve``."""
    os.umask(0o077)
    harden_process(fail_closed=fail_closed_hardening, no_new_privs=True)
    cmd = build_vllm_command(spec)
    env = build_vllm_env(api_key=getattr(spec, "api_key", None))
    if spec.uds_path and os.path.lexists(spec.uds_path):
        try:
            os.unlink(spec.uds_path)
        except OSError:
            pass
    exec_fn(cmd[0], cmd, env)


def _make_vllm_client(
    *,
    uds_path: str | None = None,
    loopback_url: str | None = None,
    http_transport: httpx.BaseTransport | None = None,
    timeout: float = 30.0,
    api_key: str | None = None,
) -> httpx.Client:
    kwargs: dict[str, Any] = {
        "timeout": timeout,
        "trust_env": False,
        "follow_redirects": False,
    }
    if isinstance(api_key, str) and api_key:
        kwargs["headers"] = {"Authorization": f"Bearer {api_key}"}
    if http_transport is not None:
        kwargs["transport"] = http_transport
        kwargs["base_url"] = loopback_url or "http://localhost"
    elif uds_path is not None:
        kwargs["transport"] = httpx.HTTPTransport(uds=uds_path)
        kwargs["base_url"] = "http://localhost"
    elif loopback_url is not None:
        kwargs["base_url"] = loopback_url.rstrip("/")
    else:
        raise VLLMConfigError("either uds_path, loopback_url, or http_transport is required")
    return httpx.Client(**kwargs)


def wait_for_vllm_ready(
    *,
    uds_path: str | None = None,
    loopback_url: str | None = None,
    proc: subprocess.Popen[bytes] | None = None,
    http_transport: httpx.BaseTransport | None = None,
    timeout_s: float = DEFAULT_VLLM_STARTUP_TIMEOUT_SECONDS,
    poll_interval_s: float = 1.0,
    api_key: str | None = None,
) -> None:
    """Poll ``GET /v1/models`` until vLLM is ready or fail closed on exit/timeout."""
    deadline = time.monotonic() + timeout_s
    with _make_vllm_client(
        uds_path=uds_path,
        loopback_url=loopback_url,
        http_transport=http_transport,
        timeout=5.0,
        api_key=api_key,
    ) as probe:
        while time.monotonic() < deadline:
            if proc is not None:
                rc = proc.poll()
                if rc is not None:
                    raise VLLMRuntimeError(f"vllm exited prematurely rc={rc}")
            try:
                resp = probe.get("/v1/models")
                if resp.status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            time.sleep(poll_interval_s)
    raise VLLMRuntimeError("vllm readiness probe timed out")


def run_vllm_structured_smoke(
    model_spec: ModelSpec,
    weights_dir: Path,
    *,
    uds_path: str | None = None,
    loopback_url: str | None = None,
    http_transport: httpx.BaseTransport | None = None,
    timeout_s: float = 120.0,
    api_key: str | None = None,
) -> None:
    """Verify every model/adapter in ``model_spec.smoke_model_names()`` passes structured JSON smoke."""
    model_names = model_spec.smoke_model_names(weights_dir) or (model_spec.served_model_name,)
    smoke_schema = {
        "type": "object",
        "properties": {"ok": {"type": "boolean"}},
        "required": ["ok"],
        "additionalProperties": False,
    }
    with _make_vllm_client(
        uds_path=uds_path,
        loopback_url=loopback_url,
        http_transport=http_transport,
        timeout=timeout_s,
        api_key=api_key,
    ) as client:
        models_resp = client.get("/v1/models")
        if models_resp.status_code != 200:
            raise VLLMRuntimeError(f"vllm /v1/models failed status={models_resp.status_code}")

        for target_name in model_names:
            req = {
                "system": "Reply with valid JSON matching the schema.",
                "messages": [{"role": "user", "content": "Respond with ok=true."}],
                "max_tokens": 256,
                "temperature": 0.0,
                "json_schema": smoke_schema,
                "schema_name": "health_smoke",
                "model_override": target_name,
                "extra": {"model_override": target_name},
            }
            body = model_spec.build_chat_body(req, max_tokens_override=256)
            body["model"] = target_name
            resp = client.post("/v1/chat/completions", json=body)
            if resp.status_code != 200:
                raise VLLMRuntimeError("vllm structured smoke check failed")
            try:
                doc = resp.json()
                choices = doc.get("choices") or []
                content = (choices[0].get("message") or {}).get("content", "")
                parsed = json.loads(content) if isinstance(content, str) else content
            except Exception as exc:
                raise VLLMRuntimeError("vllm structured smoke returned invalid JSON") from exc
            if not (isinstance(parsed, dict) and set(parsed) == {"ok"} and isinstance(parsed["ok"], bool)):
                raise VLLMRuntimeError("vllm structured smoke missing expected field")


class _UnixThreadingHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    """One thread per connection, up to ``max_connections``: the client is a job, and a job must not be able to exhaust the supervisor."""

    daemon_threads = True
    request_queue_size = 128
    max_connections = 256                 # a job's own client opens at most 128

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self._free = threading.BoundedSemaphore(self.max_connections)
        super().__init__(*args, **kwargs)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._free.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._free.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._free.release()

    def handle_error(self, request: Any, client_address: Any) -> None:
        """Nothing: the default prints a traceback, which a job could provoke at will."""


class FairQueueUnavailableError(RuntimeError):
    """Raised when a job is unregistered while waiting for a fair-queue slot."""


class FairQueueTimeoutError(TimeoutError):
    """Raised when waiting for a fair-queue slot exceeds timeout_seconds."""


class GlobalFairQueue:
    """Work-conserving Deficit Round-Robin concurrency controller across active TEE jobs.

    Guarantees each active job a fair-share floor (`max(4, max_global // n_active)`)
    while letting active jobs elastically burst up to `max_global` as peers finish,
    preventing heavy-straggler collapse without reading any tenant prompt/stage data.

    Supports lock-safe stop-the-world ``quiesce()`` / ``resume()`` under the exact same
    ``self._cond`` lock as ``_floor_locked()``, crediting paused time to ``slot()``
    deadlines so sibling waiters never suffer spurious timeouts while dispatch is paused,
    and prunes ``_unregistered`` once a job's ``in_flight`` reaches 0.
    """

    def __init__(self, *, max_global_in_flight: int = 56, min_floor: int = 4) -> None:
        self._max_global = max(1, int(max_global_in_flight))
        self._min_floor = max(1, int(min_floor))
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._active_jobs: list[str] = []
        self._unregistered: set[str] = set()
        self._cancelled_events: set[int] = set()
        self._in_flight: dict[str, int] = {}
        self._total_in_flight = 0
        self._waiters: dict[str, deque[threading.Event]] = {}
        self._rr_idx = 0
        self._quiescing = False
        self._quiesced = False
        self._quiesce_started_mono: float | None = None
        self._paused_total_s = 0.0
        self._resume_waiters: set[threading.Event] | None = None

    @property
    def is_quiesced(self) -> bool:
        with self._cond:
            return self._quiesced

    @property
    def is_quiescing_or_quiesced(self) -> bool:
        with self._cond:
            return self._quiescing or self._quiesced

    @property
    def total_in_flight(self) -> int:
        with self._cond:
            return self._total_in_flight

    def _paused_seconds_locked(self, now: float) -> float:
        paused = self._paused_total_s
        if (self._quiescing or self._quiesced) and self._quiesce_started_mono is not None:
            paused += max(0.0, now - self._quiesce_started_mono)
        return paused

    def _finish_pause_locked(self) -> None:
        if self._quiesce_started_mono is not None:
            self._paused_total_s += max(0.0, time.monotonic() - self._quiesce_started_mono)
            self._quiesce_started_mono = None
        self._quiescing = False
        self._quiesced = False

    def wait_for_resumed_requests(self, timeout_seconds: float) -> bool:
        """Require completion or cancellation of the requests waiting at resume."""
        with self._cond:
            if self._resume_waiters is None or self._quiescing or self._quiesced:
                return False
            pending = self._resume_waiters
            self._cond.wait_for(
                lambda: not pending or pending is not self._resume_waiters,
                timeout=max(0.0, timeout_seconds),
            )
            return pending is self._resume_waiters and not pending

    def _retire_waiter_locked(self, ev: threading.Event | None) -> None:
        if ev is not None and self._resume_waiters and ev in self._resume_waiters:
            self._resume_waiters.remove(ev)
            if not self._resume_waiters:
                self._cond.notify_all()

    def quiesce(self, timeout_seconds: float = 30.0) -> bool:
        """Pause new dispatches and wait until ``_total_in_flight == 0``.

        Uses the exact same ``self._cond`` lock as ``_floor_locked()``. If in-flight
        requests do not drain within ``timeout_seconds``, cleanly reverts quiesce,
        dispatches waiting siblings, calls ``notify_all()``, and returns ``False``.
        """
        deadline = time.monotonic() + max(0.0, float(timeout_seconds))
        with self._cond:
            if self._quiesced:
                return True
            if self._quiescing:
                return False
            self._quiescing = True
            self._resume_waiters = None
            self._quiesce_started_mono = time.monotonic()
            self._cond.notify_all()
            while self._total_in_flight > 0:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    self._finish_pause_locked()
                    self._dispatch_locked()
                    self._cond.notify_all()
                    return False
                self._cond.wait(timeout=rem)
            self._quiescing = False
            self._quiesced = True
            return True

    def resume(self) -> None:
        """Exit quiesce, dispatch queued waiters, and wake all paused threads."""
        with self._cond:
            if not self._quiescing and not self._quiesced:
                return
            # Take the snapshot *before* dispatch pops waiters. A set event
            # alone means a slot was granted, not that inference completed.
            self._resume_waiters = {ev for q in self._waiters.values() for ev in q}
            self._finish_pause_locked()
            self._dispatch_locked()
            self._cond.notify_all()

    def register(self, job_id: str) -> None:
        with self._cond:
            self._unregistered.discard(job_id)
            if job_id not in self._active_jobs:
                self._active_jobs.append(job_id)
            self._in_flight.setdefault(job_id, 0)
            self._waiters.setdefault(job_id, deque())

    def unregister(self, job_id: str) -> None:
        with self._cond:
            if job_id in self._active_jobs:
                self._active_jobs.remove(job_id)
            # Cancel any queued waiters of the stopped job immediately instead of dispatching them upstream.
            q = self._waiters.get(job_id)
            if q:
                while q:
                    ev = q.popleft()
                    self._cancelled_events.add(id(ev))
                    self._retire_waiter_locked(ev)
                    ev.set()
            if self._in_flight.get(job_id, 0) == 0:
                self._in_flight.pop(job_id, None)
                self._waiters.pop(job_id, None)
                self._unregistered.discard(job_id)
            else:
                self._unregistered.add(job_id)
            self._dispatch_locked()
            self._cond.notify_all()

    def _floor_locked(self) -> int:
        n_active = max(1, len(self._active_jobs))
        return max(self._min_floor, self._max_global // n_active)

    def _pick_next_waiter_locked(self) -> str | None:
        floor = self._floor_locked()
        jobs = list(self._active_jobs)
        if not jobs:
            return None
        n = len(jobs)
        start = self._rr_idx % n
        for offset in range(n):
            jid = jobs[(start + offset) % n]
            if self._waiters.get(jid) and self._in_flight.get(jid, 0) < floor:
                self._rr_idx = (start + offset + 1) % n
                return jid
        for offset in range(n):
            jid = jobs[(start + offset) % n]
            if self._waiters.get(jid):
                self._rr_idx = (start + offset + 1) % n
                return jid
        return None

    def _dispatch_locked(self) -> None:
        if self._quiescing or self._quiesced:
            return
        while self._total_in_flight < self._max_global:
            jid = self._pick_next_waiter_locked()
            if jid is None:
                break
            ev = self._waiters[jid].popleft()
            self._total_in_flight += 1
            self._in_flight[jid] = self._in_flight.get(jid, 0) + 1
            ev.set()

    def _release_slot_locked(self, job_id: str) -> None:
        self._total_in_flight = max(0, self._total_in_flight - 1)
        cur = max(0, self._in_flight.get(job_id, 1) - 1)
        if job_id in self._in_flight:
            self._in_flight[job_id] = cur
        if (job_id in self._unregistered or job_id not in self._active_jobs) and cur == 0 and not self._waiters.get(job_id):
            self._in_flight.pop(job_id, None)
            self._waiters.pop(job_id, None)
            self._unregistered.discard(job_id)
        if self._quiescing and self._total_in_flight == 0:
            self._cond.notify_all()
        else:
            self._dispatch_locked()

    @contextmanager
    def slot(self, job_id: str, *, timeout_seconds: float | None = FAIR_QUEUE_SLOT_TIMEOUT_SECONDS) -> Iterator[None]:
        ev: threading.Event | None = None
        start_mono = 0.0
        start_paused = 0.0
        with self._cond:
            if job_id in self._unregistered or job_id not in self._active_jobs:
                raise FairQueueUnavailableError("fair_queue_job_unregistered")
            if job_id not in self._in_flight:
                self._in_flight[job_id] = 0
                self._waiters[job_id] = deque()
            floor = self._floor_locked()
            any_under_floor_waiting = any(
                self._waiters.get(j) and self._in_flight.get(j, 0) < floor
                for j in self._active_jobs
                if j != job_id
            )
            if (
                not self._quiescing
                and not self._quiesced
                and self._total_in_flight < self._max_global
                and not self._waiters[job_id]
                and (self._in_flight[job_id] < floor or not any_under_floor_waiting)
            ):
                self._total_in_flight += 1
                self._in_flight[job_id] += 1
            else:
                ev = threading.Event()
                self._waiters[job_id].append(ev)
                start_mono = time.monotonic()
                start_paused = self._paused_seconds_locked(start_mono)
        if ev is not None:
            woke = False
            try:
                while True:
                    with self._cond:
                        if ev.is_set():
                            woke = True
                            break
                        if self._quiescing or self._quiesced:
                            # Sleep free while paused: zero timeout budget consumed!
                            self._cond.wait()
                            continue
                        if timeout_seconds is None:
                            wait_slice: float | None = None
                        else:
                            now = time.monotonic()
                            paused_delta = self._paused_seconds_locked(now) - start_paused
                            active_elapsed = max(0.0, (now - start_mono) - paused_delta)
                            rem = float(timeout_seconds) - active_elapsed
                            if rem <= 0.0:
                                woke = False
                                break
                            wait_slice = rem
                    if ev.wait(timeout=wait_slice):
                        woke = True
                        break
            except BaseException:
                with self._cond:
                    self._retire_waiter_locked(ev)
                    was_cancelled = id(ev) in self._cancelled_events
                    self._cancelled_events.discard(id(ev))
                    q = self._waiters.get(job_id)
                    if not was_cancelled:
                        if q is not None and ev in q:
                            q.remove(ev)
                        else:
                            self._release_slot_locked(job_id)
                raise
            with self._cond:
                if id(ev) in self._cancelled_events:
                    self._cancelled_events.discard(id(ev))
                    raise FairQueueUnavailableError("fair_queue_job_unregistered")
                if not woke:
                    self._retire_waiter_locked(ev)
                    q = self._waiters.get(job_id)
                    if q is not None and ev in q:
                        q.remove(ev)
                        raise FairQueueTimeoutError("fair_queue_wait_expired")
                    # Dispatched right as timeout fired: return the slot cleanly before raising.
                    self._release_slot_locked(job_id)
                    raise FairQueueTimeoutError("fair_queue_wait_expired")
                if job_id in self._unregistered or job_id not in self._active_jobs:
                    # Dispatched right before unregister(): return the slot cleanly before raising.
                    self._retire_waiter_locked(ev)
                    self._release_slot_locked(job_id)
                    raise FairQueueUnavailableError("fair_queue_job_unregistered")
        try:
            yield
        finally:
            with self._cond:
                self._retire_waiter_locked(ev)
                self._release_slot_locked(job_id)


_ALLOWED_CHAT_BODY_FIELDS: frozenset[str] = frozenset({
    "model",
    "messages",
    "temperature",
    "max_tokens",
    "max_completion_tokens",
    "top_p",
    "top_k",
    "min_p",
    "stop",
    "seed",
    "response_format",
    "structured_outputs",
    "guided_json",
    "guided_regex",
    "guided_choice",
    "guided_grammar",
    "extra_body",
    "chat_template_kwargs",
    "repetition_penalty",
    "presence_penalty",
    "frequency_penalty",
    "stream",
    "stream_options",
    "logprobs",
    "top_logprobs",
    "n",
    "logit_bias",
    "tools",
    "tool_choice",
})

_ALLOWED_EXTRA_BODY_FIELDS: frozenset[str] = frozenset({
    "chat_template_kwargs",
    "repetition_penalty",
    "top_k",
    "min_p",
    "structured_outputs",
    "guided_json",
    "guided_regex",
    "guided_choice",
    "guided_grammar",
})

_ALLOWED_MESSAGE_FIELDS: frozenset[str] = frozenset({"role", "content", "name", "reasoning_content", "reasoning", "tool_calls", "tool_call_id"})

_RETRYABLE_UPSTREAM_ERRORS = (
    httpx.ConnectError,
    httpx.RemoteProtocolError,
    httpx.ReadError,
    httpx.WriteError,
)


class ForbiddenModelRequest(ValueError):
    """A job's model request that could make the model server fetch something."""


def _require_text_messages(messages: Any) -> None:
    """Refuse a message that holds anything but text.

    The model server can open connections and the job cannot. A part with an address in it, such as ``image_url``, would make the server
    fetch that address, and the address can carry what the job read.
    """
    if not isinstance(messages, list):
        raise ForbiddenModelRequest("messages is not a list")
    for message in messages:
        if not isinstance(message, Mapping) or set(message) - _ALLOWED_MESSAGE_FIELDS:
            raise ForbiddenModelRequest("message field")
        content = message.get("content")
        if content is None or isinstance(content, str):
            continue
        if not isinstance(content, list):
            raise ForbiddenModelRequest("message content")
        for part in content:
            if not isinstance(part, Mapping) or set(part) != {"type", "text"} or part["type"] != "text" or not isinstance(part["text"], str):
                raise ForbiddenModelRequest("content part is not text")


_SCHEMA_FIELDS = (
    "json",
    "guided_json",
    "schema",
    "parameters",
    "structural_tag",
    "json_schema",
    "response_format",
    "structured_outputs",
    "tools",
    "function",
)
_FORBIDDEN_SCHEMA_META_KEYS = ("$dynamicRef", "$recursiveRef", "$schema", "$id")
_ALLOWED_TOOL_CHOICE_STRINGS = frozenset({"none", "auto", "required"})
_TEMPLATE_OPTIONS = {"enable_thinking": bool, "reasoning_effort": str}        # any other name could reach the template engine itself


def _check_single_whole_answer(holder: Mapping[str, Any]) -> None:
    """Refuse streaming or multi-choice generation (including bool ``n=True``)."""
    stream_val = holder.get("stream")
    if stream_val is not None and stream_val is not False:
        raise ForbiddenModelRequest("one whole answer per request")
    n_val = holder.get("n")
    if n_val is not None and (type(n_val) is not int or n_val != 1):
        raise ForbiddenModelRequest("one whole answer per request")


def _require_plain_options(body: Mapping[str, Any]) -> None:
    """The model's name is a name, and the only options of the chat template are the two allowed ones."""
    if not isinstance(body.get("model", ""), str):
        raise ForbiddenModelRequest("model name")
    for holder in (body, body.get("extra_body") or {}):
        options = holder.get("chat_template_kwargs")
        if options is None:
            continue
        if not isinstance(options, Mapping) or any(type(v) is not _TEMPLATE_OPTIONS.get(k) or len(str(v)) > 32 for k, v in options.items()):
            raise ForbiddenModelRequest("chat template option")


def _require_local_schema(node: Any) -> None:
    """Refuse a JSON schema that refers to anything outside itself: a schema reader may fetch a remote reference.

    A schema written as a string is refused, not parsed: the model server's parser might read the same string differently."""
    if isinstance(node, Mapping):
        if "$ref" in node:
            ref_val = node["$ref"]
            if not isinstance(ref_val, str) or not ref_val.startswith("#"):
                raise ForbiddenModelRequest("schema reference to somewhere else")
        for key in _FORBIDDEN_SCHEMA_META_KEYS:
            if key in node:
                raise ForbiddenModelRequest("schema reference to somewhere else")
        if isinstance(node.get("id"), str) and any(c in node["id"] for c in ":/"):       # the older spelling of $id
            raise ForbiddenModelRequest("schema reference to somewhere else")
        if any(isinstance(node.get(key), str) for key in _SCHEMA_FIELDS):
            raise ForbiddenModelRequest("schema written as a string")
        node = list(node.values())
    if isinstance(node, (list, tuple)):
        for value in node:
            _require_local_schema(value)


def _sanitize_chat_completions_payload(
    payload: Mapping[str, Any],
    *,
    cache_salt: str,
) -> dict[str, Any]:
    """Allowlist chat-completions body fields, strip request_id/priority/unknowns, overwrite cache_salt."""
    sanitized: dict[str, Any] = {}
    for key, val in payload.items():
        if key not in _ALLOWED_CHAT_BODY_FIELDS:
            continue
        if key == "extra_body":
            if val is None:
                continue
            if not isinstance(val, Mapping):
                raise ForbiddenModelRequest("extra_body must be a mapping")
            _check_single_whole_answer(val)
            filtered_extra = {
                ek: ev
                for ek, ev in val.items()
                if ek in _ALLOWED_EXTRA_BODY_FIELDS
            }
            for schema_key in ("structured_outputs", "guided_json"):
                if (
                    schema_key in filtered_extra
                    and filtered_extra[schema_key] is not None
                    and not isinstance(filtered_extra[schema_key], Mapping)
                ):
                    raise ForbiddenModelRequest("schema written as a string")
            if filtered_extra:
                sanitized["extra_body"] = filtered_extra
            continue
        sanitized[key] = val
    if "messages" in sanitized:
        _require_text_messages(sanitized["messages"])
    _check_single_whole_answer(sanitized)      # the answer is held in memory and its tokens are counted from it
    _require_plain_options(sanitized)
    for schema_key in ("response_format", "structured_outputs", "guided_json"):
        if (
            schema_key in sanitized
            and sanitized[schema_key] is not None
            and not isinstance(sanitized[schema_key], Mapping)
        ):
            raise ForbiddenModelRequest("schema written as a string")
    if "tools" in sanitized and sanitized["tools"] is not None:
        if not isinstance(sanitized["tools"], list) or any(
            not isinstance(tool, Mapping) for tool in sanitized["tools"]
        ):
            raise ForbiddenModelRequest("tools must be a list of mappings")
    if "tool_choice" in sanitized and sanitized["tool_choice"] is not None:
        tc = sanitized["tool_choice"]
        if isinstance(tc, str):
            if tc not in _ALLOWED_TOOL_CHOICE_STRINGS:
                raise ForbiddenModelRequest("invalid tool_choice")
        elif not isinstance(tc, Mapping):
            raise ForbiddenModelRequest("invalid tool_choice")
    for key in ("tools", "tool_choice", "response_format", "structured_outputs", "guided_json", "extra_body"):
        _require_local_schema(sanitized.get(key))
    sanitized["cache_salt"] = cache_salt
    return sanitized


class JobScopedVLLMProxy:
    """Per-job allowlisted HTTP-over-UDS proxy isolating concurrent tenants on shared vLLM.

    Security invariants:
      - Allows ONLY ``GET /v1/models`` and ``POST /v1/chat/completions`` (403 on
        ``/metrics`` and all other routes).
      - Strictly allowlists ``/v1/chat/completions`` JSON body fields, stripping
        caller ``request_id``, ``priority``, and unknown extra fields, and
        unconditionally overwriting ``cache_salt`` with the ``cache_salt`` it was
        given: the supervisor draws one random 128-bit value per model-server start
        and gives it to every job's proxy, so the people on one machine share the
        cached prompts and a job cannot choose its own value.
        A proxy given none draws its own random value (generic callers).
      - Attaches parent-only ``Authorization: Bearer <upstream_api_key>`` to upstream
        UDS calls when configured so tenant processes cannot bypass the proxy.
      - Supports ``close_upstream_pool()`` at quiesce and retries ONCE on post-resume
        keep-alive connection resets before failing a request.
      - Injects a per-request ``X-Request-Id`` header and enforces per-job byte,
        concurrency, and request-count budgets.
      - Exposes only zero-PII aggregate token counters via ``usage_snapshot()``.
    """

    def __init__(
        self,
        *,
        job_id: str,
        socket_path: Path,
        upstream_uds: str | None = None,
        upstream_transport: httpx.BaseTransport | None = None,
        cache_salt: str | None = None,
        max_request_bytes: int = 8 * 1024 * 1024,
        max_in_flight: int = 8,
        max_total_requests: int = 50_000,
        request_id_prefix: str = "tee",
        temp_sock_prefix: str = "tee-uds-",
        global_fair_queue: GlobalFairQueue | None = None,
        auth_token: str | None = None,
        upstream_api_key: str | None = None,
    ) -> None:
        self.job_id = job_id
        self.cache_salt = cache_salt or secrets.token_hex(16)
        self._auth_token: str | None = (
            auth_token if (isinstance(auth_token, str) and auth_token) else None
        )
        self._upstream_api_key: str | None = (
            _validate_vllm_api_key(upstream_api_key)
            if upstream_api_key is not None
            else None
        )
        self._request_id_prefix = request_id_prefix.strip("-") or "tee"
        self._temp_sock_dir: Path | None = None
        candidate_sock = Path(socket_path)
        # macOS AF_UNIX sun_path is capped at 104 bytes; fall back to /tmp if long.
        if len(str(candidate_sock)) > 96:
            sock_parent = Path("/tmp") if Path("/tmp").is_dir() else None
            tmp_dir = Path(
                tempfile.mkdtemp(
                    prefix=temp_sock_prefix,
                    dir=str(sock_parent) if sock_parent is not None else None,
                )
            )
            os.chmod(tmp_dir, 0o700)
            self._temp_sock_dir = tmp_dir
            self.socket_path = tmp_dir / "p.sock"
        else:
            self.socket_path = candidate_sock
        self._max_request_bytes = max_request_bytes
        self._sem = threading.Semaphore(max(1, max_in_flight))
        self._global_fair_queue = global_fair_queue
        self._req_lock = threading.Lock()
        self._remaining_requests = max_total_requests
        self._usage_lock = threading.Lock()
        self._proxy_requests = 0
        self._proxy_429_errors = 0
        self._proxy_upstream_errors = 0
        self._dropped_gone_clients = 0     # requests dropped at the queue's door because the client had hung up (not part of usage_snapshot)
        self._prompt_tokens = 0
        self._cached_tokens = 0
        self._completion_tokens = 0

        if upstream_transport is None and upstream_uds is None:
            raise ValueError("either upstream_uds or upstream_transport is required")
        self._upstream_uds = upstream_uds
        self._upstream_transport = upstream_transport
        self._upstream_limits = httpx.Limits(max_connections=128, max_keepalive_connections=96)
        self._upstream_lock = threading.Lock()
        self._pool_reset_count = 0
        self._retired: list[httpx.Client] = []
        self._upstream = self._build_upstream_client()
        self._server: _UnixThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._handler_lock = threading.Lock()
        self._handler_cv = threading.Condition(self._handler_lock)
        self._active_handlers = 0
        self._closed = False

    def _build_upstream_client(self) -> httpx.Client:
        kwargs: dict[str, Any] = {
            "base_url": "http://localhost",
            "timeout": PROXY_UPSTREAM_TIMEOUT_SECONDS,
            "trust_env": False,
            "follow_redirects": False,
            "limits": self._upstream_limits,
        }
        if self._upstream_api_key is not None:
            kwargs["headers"] = {"Authorization": f"Bearer {self._upstream_api_key}"}
        if self._upstream_transport is not None:
            kwargs["transport"] = self._upstream_transport
        else:
            assert self._upstream_uds is not None
            kwargs["transport"] = httpx.HTTPTransport(
                uds=self._upstream_uds,
                limits=self._upstream_limits,
            )
        return httpx.Client(**kwargs)

    def close_upstream_pool(self) -> None:
        """Close idle upstream keep-alive connections (called at quiesce before SIGSTOP)."""
        with self._upstream_lock:
            old, self._retired = [self._upstream, *self._retired], []
            self._upstream = self._build_upstream_client()
            self._pool_reset_count += 1
        for client in old:
            try:
                client.close()
            except Exception:
                pass

    def _replace_upstream(self, failed: httpx.Client) -> None:
        """New connections after ``failed`` broke. The old client is closed later, at the next quiesce: other requests may still be on it."""
        close_now = False
        with self._upstream_lock:
            if self._closed:
                close_now = True
            elif self._upstream is failed:
                self._retired.append(failed)
                self._upstream = self._build_upstream_client()
                self._pool_reset_count += 1
        if close_now:
            try:
                failed.close()
            except Exception:
                pass

    def _upstream_request_with_retry(
        self,
        method: str,
        path: str,
        *,
        content: bytes | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> httpx.Response:
        for attempt in range(2):
            with self._upstream_lock:
                client = self._upstream
            try:
                return client.request(method, path, content=content, headers=headers)
            except _RETRYABLE_UPSTREAM_ERRORS:
                if attempt == 0 and not self._closed:
                    self._replace_upstream(client)
                    continue
                raise
        raise httpx.ConnectError("upstream_retry_exhausted")

    @property
    def auth_token(self) -> str | None:
        return self._auth_token

    def start(self) -> None:
        try:
            self._start_impl()
        except BaseException:
            self.close()
            raise

    def _start_impl(self) -> None:
        self.socket_path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        if os.path.lexists(self.socket_path):
            self.socket_path.unlink()

        outer = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = PROXY_CLIENT_SILENCE_SECONDS

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send(self, code: int, body: bytes, content_type: str = "application/json") -> None:
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                if code >= 400:
                    self.send_header("Connection", "close")
                    self.close_connection = True
                self.end_headers()
                self.wfile.write(body)

            def _client_gone(self) -> bool:
                """True if the client has closed its end: an HTTP/1.1 client that sent one request sends nothing more while it waits, so a
                readable socket that peeks end-of-file is a client that hung up (its timer ran out). Pipelined bytes mean it is still there."""
                try:
                    sock = self.connection
                    readable, _w, _x = select.select([sock], [], [], 0)
                    if not readable:
                        return False
                    return sock.recv(1, socket.MSG_PEEK) == b""
                except (OSError, ValueError):
                    return True

            def _check_auth(self) -> bool:
                expected = outer._auth_token
                if expected is None:
                    return True
                auth = self.headers.get("Authorization") or ""
                if not auth.startswith("Bearer ") or not hmac.compare_digest(auth[7:], expected):
                    self._send(401, b'{"error":"unauthorized"}')
                    return False
                return True

            def do_GET(self) -> None:  # noqa: N802
                with outer._handler_cv:
                    outer._active_handlers += 1
                try:
                    if not self._check_auth():
                        return
                    if self.path != "/v1/models":
                        self._send(403, b'{"error":"forbidden_path"}')
                        return
                    err_502 = False
                    with outer._sem:
                        try:
                            resp = outer._upstream_request_with_retry("GET", "/v1/models")
                        except httpx.HTTPError:
                            with outer._usage_lock:
                                outer._proxy_upstream_errors += 1
                            err_502 = True
                    if err_502:
                        self._send(502, b'{"error":"upstream_vllm_error"}')
                        return
                    self._send(
                        resp.status_code,
                        resp.content,
                        resp.headers.get("content-type", "application/json"),
                    )
                finally:
                    with outer._handler_cv:
                        outer._active_handlers = max(0, outer._active_handlers - 1)
                        if outer._active_handlers == 0:
                            outer._handler_cv.notify_all()

            def do_POST(self) -> None:  # noqa: N802
                with outer._handler_cv:
                    outer._active_handlers += 1
                try:
                    self._handle_post()
                finally:
                    with outer._handler_cv:
                        outer._active_handlers = max(0, outer._active_handlers - 1)
                        if outer._active_handlers == 0:
                            outer._handler_cv.notify_all()

            def _handle_post(self) -> None:
                if not self._check_auth():
                    return
                if self.path != "/v1/chat/completions":
                    self._send(403, b'{"error":"forbidden_path"}')
                    return

                with outer._req_lock:
                    if outer._remaining_requests <= 0:
                        with outer._usage_lock:
                            outer._proxy_429_errors += 1
                        self._send(429, b'{"error":"job_request_budget_exhausted"}')
                        return
                    outer._remaining_requests -= 1

                raw_len = self.headers.get("Content-Length")
                if raw_len is None:
                    self._send(411, b'{"error":"content_length_required"}')
                    return
                try:
                    content_len = int(raw_len)
                except ValueError:
                    self._send(400, b'{"error":"invalid_content_length"}')
                    return
                if content_len <= 0 or content_len > outer._max_request_bytes:
                    self._send(413, b'{"error":"request_too_large"}')
                    return
                raw_body = self.rfile.read(content_len)
                try:
                    payload = json.loads(raw_body)
                except (ValueError, RecursionError):
                    self._send(400, b'{"error":"invalid_json"}')
                    return
                if not isinstance(payload, dict):
                    self._send(400, b'{"error":"invalid_json"}')
                    return
                # Allowlist body fields, strip request_id/priority/extras, and unconditionally overwrite cache_salt.
                try:
                    sanitized = _sanitize_chat_completions_payload(payload, cache_salt=outer.cache_salt)
                except (ForbiddenModelRequest, RecursionError):
                    self._send(400, b'{"error":"text_only"}')
                    return
                try:
                    body = json.dumps(sanitized, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                except (TypeError, ValueError, RecursionError):
                    self._send(400, b'{"error":"invalid_json"}')
                    return
                req_id = f"{outer._request_id_prefix}-{outer.job_id}-{secrets.token_hex(8)}"
                req_headers = {
                    "Content-Type": "application/json",
                    "X-Request-Id": req_id,
                }
                client_gone = False
                with outer._sem:
                    if outer._global_fair_queue is not None:
                        try:
                            with outer._global_fair_queue.slot(outer.job_id):
                                # A pause of the pool (a join) holds queued requests while their clients' own timers run: one whose client
                                # has hung up is dropped here instead of costing the model server a whole generation nobody reads.
                                client_gone = self._client_gone()
                                if not client_gone:
                                    resp = outer._upstream_request_with_retry(
                                        "POST",
                                        "/v1/chat/completions",
                                        content=body,
                                        headers=req_headers,
                                    )
                        except (FairQueueTimeoutError, FairQueueUnavailableError):
                            with outer._usage_lock:
                                outer._proxy_upstream_errors += 1
                            self._send(503, b'{"error":"fair_queue_unavailable"}')
                            return
                        except httpx.HTTPError:
                            with outer._usage_lock:
                                outer._proxy_upstream_errors += 1
                            self._send(502, b'{"error":"upstream_error"}')
                            return
                    else:
                        try:
                            resp = outer._upstream_request_with_retry(
                                "POST",
                                "/v1/chat/completions",
                                content=body,
                                headers=req_headers,
                            )
                        except httpx.HTTPError:
                            with outer._usage_lock:
                                outer._proxy_upstream_errors += 1
                            self._send(502, b'{"error":"upstream_error"}')
                            return
                if client_gone:
                    with outer._usage_lock:
                        outer._dropped_gone_clients += 1
                    self.close_connection = True
                    return
                if resp.status_code >= 500:
                    with outer._usage_lock:
                        outer._proxy_upstream_errors += 1
                resp_body = resp.content
                if resp.status_code == 200:
                    try:
                        parsed_resp = json.loads(resp.content)
                    except (ValueError, TypeError, RecursionError):
                        with outer._usage_lock:
                            outer._proxy_upstream_errors += 1
                        self._send(502, b'{"error":"invalid_upstream_json"}')
                        return
                    if isinstance(parsed_resp, Mapping):
                        usage = parsed_resp.get("usage")
                        if isinstance(usage, Mapping):
                            p_tok = usage.get("prompt_tokens")
                            c_tok = usage.get("completion_tokens")
                            details = usage.get("prompt_tokens_details")
                            cached_raw = (
                                details.get("cached_tokens")
                                if isinstance(details, Mapping) and details.get("cached_tokens") is not None
                                else usage.get("cached_tokens")
                            )
                            with outer._usage_lock:
                                outer._proxy_requests += 1
                                if type(p_tok) is int and p_tok >= 0:
                                    outer._prompt_tokens += p_tok
                                if type(c_tok) is int and c_tok >= 0:
                                    outer._completion_tokens += c_tok
                                if type(cached_raw) is int and cached_raw >= 0:
                                    outer._cached_tokens += cached_raw
                            # Strip cache-hit fields from the response sent back to the box so the shared
                            # prefix cache cannot serve as a noiseless cross-tenant bit oracle; the proxy
                            # already recorded cached_tokens above for encrypted telemetry.json.
                            if isinstance(usage, dict) and (
                                "prompt_tokens_details" in usage or "cached_tokens" in usage
                            ):
                                usage.pop("prompt_tokens_details", None)
                                usage.pop("cached_tokens", None)
                                resp_body = json.dumps(parsed_resp, separators=(",", ":")).encode("utf-8")
                        else:
                            with outer._usage_lock:
                                outer._proxy_requests += 1
                self._send(
                    resp.status_code,
                    resp_body,
                    resp.headers.get("content-type", "application/json"),
                )

        self._server = _UnixThreadingHTTPServer(str(self.socket_path), _Handler)
        os.chmod(self.socket_path, 0o600)
        if self._global_fair_queue is not None:
            self._global_fair_queue.register(self.job_id)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def close(self, *, require_idle: bool = False) -> bool:
        """Unregister and report whether the server and its socket are gone, so no new request can arrive.

        A request already sent to the model may outlive this call (a build stopped at its time limit): its reply goes to a
        closed connection. With ``require_idle`` such a request also makes the result False.
        """
        retired = True
        self._closed = True
        if self._global_fair_queue is not None:
            self._global_fair_queue.unregister(self.job_id)
        if self._server is not None:
            try:
                self._server.shutdown()
                self._server.server_close()
            except OSError:
                retired = False
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            retired = retired and not self._thread.is_alive()
            self._thread = None
        deadline = time.monotonic() + 2.0
        with self._handler_cv:
            while self._active_handlers > 0:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    retired = retired and not require_idle
                    break
                self._handler_cv.wait(timeout=rem)
        if os.path.lexists(self.socket_path):
            try:
                self.socket_path.unlink()
            except OSError:
                retired = False
        if self._temp_sock_dir is not None:
            shutil.rmtree(self._temp_sock_dir, ignore_errors=True)
            retired = retired and not os.path.lexists(self._temp_sock_dir)
            self._temp_sock_dir = None
        with self._upstream_lock:
            clients, self._retired = [self._upstream, *self._retired], []
        for client in clients:
            try:
                client.close()
            except Exception:
                pass
        return retired and not os.path.lexists(self.socket_path)

    @property
    def dropped_gone_clients(self) -> int:
        """Requests this proxy dropped before dispatch because their client had already hung up."""
        with self._usage_lock:
            return self._dropped_gone_clients

    def usage_snapshot(self) -> dict[str, int | float | None]:
        """Return zero-PII aggregate token & prefix-cache hit counts observed for this job."""
        with self._usage_lock:
            p_tok = self._prompt_tokens
            cached_tok = self._cached_tokens
            c_tok = self._completion_tokens
            reqs = self._proxy_requests
            err_429 = self._proxy_429_errors
            err_up = self._proxy_upstream_errors
        hit_rate = round(cached_tok / p_tok, 4) if p_tok > 0 else None
        return {
            "proxy_requests": reqs,
            "proxy_429_errors": err_429,
            "proxy_upstream_errors": err_up,
            "prompt_tokens": p_tok,
            "cached_tokens": cached_tok,
            "completion_tokens": c_tok,
            "prompt_cache_hit_rate": hit_rate,
        }


_PREFIX_CACHE_METRIC_RE = re.compile(r"^(?:vllm[:_])?prefix_cache_(hits|queries)(?:_total)?$")
_ENGINE_REQ_METRIC_RE = re.compile(r"^(?:vllm[:_])?num_requests_(running|waiting)$")


def scrape_vllm_prefix_cache_metrics(
    vllm_uds: str | None,
    *,
    upstream_transport: httpx.BaseTransport | None = None,
    include_all: bool = False,
    api_key: str | None = None,
) -> dict[str, Any] | None:
    """Best-effort supervisor-only scrape of vLLM ``GET /metrics`` prefix-cache counters.

    Uses only the exact local-engine counters ``vllm:prefix_cache_{hits,queries}[_total]``;
    ``external_prefix_cache_*`` (KV-connector, always 0 without a connector) is excluded because
    it sorts first alphabetically and previously produced ``queries=0.0``. With ``include_all``
    every ``*prefix_cache*`` series (names + numeric values only) is returned under ``"all"``.
    """
    kwargs: dict[str, Any] = {
        "base_url": "http://localhost",
        "timeout": 5.0,
        "trust_env": False,
        "follow_redirects": False,
    }
    if isinstance(api_key, str) and api_key:
        kwargs["headers"] = {"Authorization": f"Bearer {api_key}"}
    if upstream_transport is not None:
        kwargs["transport"] = upstream_transport
    elif vllm_uds is not None:
        kwargs["transport"] = httpx.HTTPTransport(uds=vllm_uds)
    else:
        return None
    try:
        with httpx.Client(**kwargs) as client:
            resp = client.get("/metrics")
        if resp.status_code != 200:
            return None
        local: dict[str, float] = {"hits": 0.0, "queries": 0.0}
        seen = {"hits": False, "queries": False}
        everything: dict[str, float] = {}
        for raw_line in resp.text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            metric_tok = line.split("{", 1)[0].split(None, 1)[0]
            if metric_tok.endswith("_created") or "prefix_cache" not in metric_tok:
                continue
            val_part = line.rsplit(" #", 1)[0].rsplit(None, 1)[-1]
            try:
                val = float(val_part)
            except ValueError:
                continue
            everything[metric_tok] = everything.get(metric_tok, 0.0) + val
            m = _PREFIX_CACHE_METRIC_RE.match(metric_tok)
            if m is not None:
                local[m.group(1)] += val
                seen[m.group(1)] = True
        if not (seen["hits"] and seen["queries"]):
            return None
        hit_rate = round(local["hits"] / local["queries"], 4) if local["queries"] > 0 else 0.0
        out: dict[str, Any] = {"hits": local["hits"], "queries": local["queries"], "hit_rate": hit_rate}
        if include_all:
            out["all"] = dict(sorted(everything.items()))
        return out
    except Exception:
        return None


# ---- start-up prefix-cache proof -----------------------------------------------------------------------------------------

# One fixed synthetic prompt of public filler text, sent twice before any key exists. About 3,000 tokens at four characters a
# token, so it is past one cache block and the second request has a block to hit.
PREFIX_CACHE_PROBE_APPROX_TOKENS = 3000
_PROBE_WORDS = (
    "amber", "birch", "cedar", "delta", "ember", "fjord", "grove", "haven", "island", "juniper", "kelp", "lagoon",
    "meadow", "nectar", "orchard", "pebble", "quarry", "river", "summit", "thicket", "upland", "valley", "willow", "zephyr",
)


def build_prefix_cache_probe_text() -> str:
    """The probe's system prompt: 150 numbered lines of public filler (no names, places or other personal data)."""
    n = len(_PROBE_WORDS)
    lines = []
    for i in range(150):
        a, b, c = _PROBE_WORDS[i % n], _PROBE_WORDS[(i * 7 + 3) % n], _PROBE_WORDS[(i * 11 + 5) % n]
        lines.append(f"Passage {i:03d}: the {a} {b} lantern kept watch over the {c} harbour at first light.")
    return "\n".join(lines)


PREFIX_CACHE_PROBE_TEXT = build_prefix_cache_probe_text()


def run_prefix_cache_probe(
    vllm_uds: str | None,
    *,
    cache_salt: str,
    model: str,
    upstream_transport: httpx.BaseTransport | None = None,
    api_key: str | None = None,
    request_timeout_seconds: float = 120.0,
) -> dict[str, Any]:
    """Send the fixed synthetic probe prompt twice, one after the other, and read the prefix-cache counters around them.

    Both requests go to the served model or adapter named ``model`` with ``cache_salt`` (the model-start salt) and ``max_tokens`` 1. Returns
    ``{"queries_delta", "hits_delta", "hit", "ok"}``: ``hit`` is true when the hits counter rose; ``ok`` is false when a counter
    could not be read or a request failed. A miss is a measurement, never an error: this never raises. Synthetic text only, so run
    it before any tenant job: the counters are the model server's own, for everyone on the machine.
    """
    unread: dict[str, Any] = {"queries_delta": 0.0, "hits_delta": 0.0, "hit": False, "ok": False}
    kwargs: dict[str, Any] = {
        "base_url": "http://localhost",
        "timeout": max(1.0, float(request_timeout_seconds)),
        "trust_env": False,
        "follow_redirects": False,
    }
    if isinstance(api_key, str) and api_key:
        kwargs["headers"] = {"Authorization": f"Bearer {api_key}"}
    if upstream_transport is not None:
        kwargs["transport"] = upstream_transport
    elif vllm_uds is not None:
        kwargs["transport"] = httpx.HTTPTransport(uds=vllm_uds)
    else:
        return unread
    body = {
        "model": model,
        "messages": [
            {"role": "system", "content": PREFIX_CACHE_PROBE_TEXT},
            {"role": "user", "content": "Reply with one word."},
        ],
        "max_tokens": 1,
        "temperature": 0,
        "cache_salt": str(cache_salt),
    }
    try:
        before = scrape_vllm_prefix_cache_metrics(
            vllm_uds, upstream_transport=upstream_transport, api_key=api_key
        )
        answered = 0
        with httpx.Client(**kwargs) as client:
            for _ in range(2):  # the second request only after the first has finished: concurrent first requests cannot hit
                if client.post("/v1/chat/completions", json=body).status_code == 200:
                    answered += 1
        after = scrape_vllm_prefix_cache_metrics(
            vllm_uds, upstream_transport=upstream_transport, api_key=api_key
        )
    except Exception:
        return unread
    if before is None or after is None:
        return unread
    hits_delta = max(0.0, float(after["hits"]) - float(before["hits"]))
    queries_delta = max(0.0, float(after["queries"]) - float(before["queries"]))
    return {
        "queries_delta": queries_delta,
        "hits_delta": hits_delta,
        "hit": hits_delta > 0.0,
        "ok": answered == 2,
    }


def scrape_vllm_engine_state(
    upstream_uds: str | None,
    *,
    upstream_transport: httpx.BaseTransport | None = None,
    api_key: str | None = None,
    timeout_seconds: float = 5.0,
) -> dict[str, Any]:
    """Scrape vLLM ``GET /metrics`` over UDS for engine-idle & prefix-cache invariants.

    Returns ``{"num_requests_running": int, "num_requests_waiting": int,
    "prefix_cache_queries": float, "ok": bool}``. Fails closed (``ok=False``) when
    ``/metrics`` is unreachable, returns non-200, or omits running/waiting gauges.
    """
    failed: dict[str, Any] = {
        "num_requests_running": -1,
        "num_requests_waiting": -1,
        "prefix_cache_queries": 0.0,
        "ok": False,
    }
    kwargs: dict[str, Any] = {
        "base_url": "http://localhost",
        "timeout": max(0.1, float(timeout_seconds)),
        "trust_env": False,
        "follow_redirects": False,
    }
    if isinstance(api_key, str) and api_key:
        kwargs["headers"] = {"Authorization": f"Bearer {api_key}"}
    if upstream_transport is not None:
        kwargs["transport"] = upstream_transport
    elif upstream_uds is not None:
        kwargs["transport"] = httpx.HTTPTransport(uds=upstream_uds)
    else:
        return failed
    try:
        with httpx.Client(**kwargs) as client:
            resp = client.get("/metrics")
        if resp.status_code != 200:
            return failed
        running = 0.0
        waiting = 0.0
        prefix_queries = 0.0
        seen_running = False
        seen_waiting = False
        for raw_line in resp.text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            metric_tok = line.split("{", 1)[0].split(None, 1)[0]
            if metric_tok.endswith("_created"):
                continue
            val_part = line.rsplit(" #", 1)[0].rsplit(None, 1)[-1]
            try:
                val = float(val_part)
            except ValueError:
                continue
            m_req = _ENGINE_REQ_METRIC_RE.match(metric_tok)
            if m_req is not None:
                if m_req.group(1) == "running":
                    running += val
                    seen_running = True
                else:
                    waiting += val
                    seen_waiting = True
                continue
            m_pc = _PREFIX_CACHE_METRIC_RE.match(metric_tok)
            if m_pc is not None and m_pc.group(1) == "queries":
                prefix_queries += val
        if not (seen_running and seen_waiting):
            return failed
        return {
            "num_requests_running": int(round(running)),
            "num_requests_waiting": int(round(waiting)),
            "prefix_cache_queries": float(prefix_queries),
            "ok": True,
        }
    except Exception:
        return failed


def _hardened_exec_main(argv: list[str] | None = None) -> int:
    """Post-exec hardening shim: sets ``PR_SET_DUMPABLE=0`` AFTER ``execve`` then runs target Python script."""
    args = list(sys.argv[1:] if argv is None else argv)
    jailed = None
    if len(args) >= 2 and args[0] == "--jail":
        jailed, args = ServerJailSpec.from_json(args[1]), args[2:]
    if len(args) < 2 or args[0] != "--hardened-exec":
        raise VLLMConfigError("usage: python -m tee_platform.perimeter.vllm --hardened-exec <script> [args...]")
    script_path = args[1]
    script_args = args[2:]
    os.umask(0o077)
    harden_process(fail_closed=True, no_new_privs=True)
    if jailed is not None:
        enter_server_jail(jailed)
    _drop_perimeter_deps()
    sys.argv = [script_path, *script_args]
    runpy.run_path(script_path, run_name="__main__")
    return 0


def _drop_perimeter_deps() -> None:
    """Take the perimeter lock off ``sys.path`` and ``PYTHONPATH`` (so the engine processes vLLM starts do not see it either).

    Modules this shim already imported stay as they are; what vLLM imports from here on (fastapi, starlette, pydantic, uvicorn) comes
    from the runtime's own site-packages, whose versions the vLLM wheel pins.
    """
    sys.path[:] = [p for p in sys.path if p.rstrip("/") != PERIMETER_DEPS_DIR]
    if "PYTHONPATH" in os.environ:
        kept = _without_perimeter_deps(os.environ["PYTHONPATH"])
        if kept:
            os.environ["PYTHONPATH"] = kept
        else:
            del os.environ["PYTHONPATH"]


if __name__ == "__main__":
    raise SystemExit(_hardened_exec_main())
