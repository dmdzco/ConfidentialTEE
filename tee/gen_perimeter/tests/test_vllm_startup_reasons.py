"""Why the model server did not start: one word of a fixed list reaches the log and the scheduler, and nothing the server wrote does.

The server's log can hold anything (paths, keys, one day a prompt), so it is only searched for fixed text. The spawn tests start a real script
through the real ``spawn_vllm_process`` and its ``--hardened-exec`` shim. What the jail does to a real GPU is ``server_jail_escape.py``'s to say.
"""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

import httpx
import pytest

from gen_perimeter import batch_supervisor as bs
from gen_perimeter.model_files import ModelFolderError
from gen_perimeter.serving import SmokeError
from gen_perimeter.vllm_launcher import LauncherConfigError
from tee_platform.perimeter.jail import JailError
from tee_platform.perimeter.vllm import VLLMConfigError, VLLMRuntimeError
from test_pool_worker_errors import LivePool

SECRET = "sentinel-the-messages-of-another-person"
EXITED = VLLMRuntimeError("vllm exited prematurely rc=1")
CUDA_304 = "RuntimeError: Unexpected error from cudaGetDeviceCount(). Error 304: OS call failed or operation not supported on this OS"


# ---- the fixed list ---------------------------------------------------------------------------------------------------------

def test_the_list_of_reasons_is_closed() -> None:
    assert bs.VLLM_STARTUP_FAILURE_REASONS == (
        "worker_artifacts_failed", "vllm_model_files_invalid", "vllm_config_invalid", "vllm_jail_failed",
        "vllm_cuda_init_failed", "vllm_oom", "vllm_ready_timeout",
        "vllm_exited_early", "vllm_smoke_failed", "vllm_start_failed")
    assert {reason for _marker, reason in bs._VLLM_LOG_MARKERS} <= set(bs.VLLM_STARTUP_FAILURE_REASONS)
    assert all(marker == marker.lower() for marker, _reason in bs._VLLM_LOG_MARKERS)       # the log is compared in lower case


@pytest.mark.parametrize("reason", bs.VLLM_STARTUP_FAILURE_REASONS)
def test_an_error_carries_its_reason(reason: str) -> None:
    exc = bs.VLLMStartupError(reason)
    assert isinstance(exc, bs.BatchSupervisorError) and exc.reason == reason
    assert str(exc) == f"vllm startup/smoke failed ({reason})"


@pytest.mark.parametrize("other", [SECRET, "", None, "VLLM_OOM"])
def test_an_error_cannot_carry_anything_else(other: Any) -> None:
    exc = bs.VLLMStartupError(other)
    assert exc.reason == "vllm_start_failed" and SECRET not in repr(exc)


# ---- from an exception and a log to a reason --------------------------------------------------------------------------------

@pytest.mark.parametrize(("exc", "want"), [
    (ModelFolderError(SECRET), "vllm_model_files_invalid"),
    (VLLMConfigError(SECRET), "vllm_config_invalid"),
    (LauncherConfigError(SECRET), "vllm_config_invalid"),
    (JailError(SECRET), "vllm_jail_failed"),
    (SmokeError(SECRET), "vllm_smoke_failed"),
    (VLLMRuntimeError("vllm readiness probe timed out"), "vllm_ready_timeout"),
    (EXITED, "vllm_exited_early"),
    (VLLMRuntimeError(SECRET), "vllm_start_failed"),
    (OSError(SECRET), "vllm_start_failed"),
    (bs.VLLMStartupError("vllm_oom"), "vllm_oom"),
])
def test_each_kind_of_error_has_its_reason(tmp_path: Path, exc: Exception, want: str) -> None:
    assert bs._classify_vllm_startup_failure(exc, tmp_path / "no-log") == want


@pytest.mark.parametrize(("text", "want"), [
    ("tee_platform.perimeter.jail.JailError: mount limits failed (EPERM)", "vllm_jail_failed"),
    (CUDA_304, "vllm_cuda_init_failed"),
    ("cuInit(0) = CUDA_ERROR_OPERATING_SYSTEM", "vllm_cuda_init_failed"),
    ("OSError: libcuda.so.1: cannot open shared object file", "vllm_cuda_init_failed"),
    ("torch.OutOfMemoryError: CUDA out of memory. Tried to allocate 2 GiB", "vllm_oom"),
    ("torch.OutOfMemoryError\nframe #4: <unknown function> (/usr/lib/libcuda.so.1)", "vllm_oom"),       # the library is only on the stack
    ("JailError\nCUDA out of memory", "vllm_jail_failed"),
    ("ValueError: something else", "vllm_exited_early"),
    ("", "vllm_exited_early"),
])
def test_the_log_of_a_server_that_exited_gives_the_reason(tmp_path: Path, text: str, want: str) -> None:
    log = tmp_path / "log"
    log.write_text(f"{SECRET}\n{text}\n{SECRET}\n", encoding="utf-8")
    assert bs._classify_vllm_startup_failure(EXITED, log) == want


def test_only_an_exit_is_explained_by_the_log(tmp_path: Path) -> None:
    log = tmp_path / "log"
    log.write_text(CUDA_304, encoding="utf-8")
    assert bs._classify_vllm_startup_failure(VLLMRuntimeError("vllm readiness probe timed out"), log) == "vllm_ready_timeout"
    assert bs._classify_vllm_startup_failure(SmokeError("x"), log) == "vllm_smoke_failed"


def test_only_the_last_64_kib_are_read(tmp_path: Path) -> None:
    log = tmp_path / "log"
    log.write_bytes(b"JailError" + b"\n" * (64 * 1024))
    assert bs._classify_vllm_startup_failure(EXITED, log) == "vllm_exited_early"
    log.write_bytes(b"\xff\x00" * (1024 * 1024) + b"JailError" + b"\n" * (64 * 1024 - 9))
    assert bs._classify_vllm_startup_failure(EXITED, log) == "vllm_jail_failed"


def test_a_log_that_is_not_an_ordinary_file_is_not_read(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.write_text("JailError", encoding="utf-8")
    link, pipe = tmp_path / "link", tmp_path / "pipe"
    link.symlink_to(real)
    os.mkfifo(pipe)                                                   # an ordinary open would wait here for ever
    for path in (link, pipe, tmp_path, tmp_path / "none"):
        assert bs._classify_vllm_startup_failure(EXITED, path) == "vllm_exited_early"


# ---- a real server script that exits ----------------------------------------------------------------------------------------

@pytest.fixture()
def server(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """``start(body)`` runs ``_start_and_smoke_vllm`` on a real ``vllm`` script with that body."""
    weights = tmp_path / "w"
    weights.mkdir()
    exe = tmp_path / "vllm"
    monkeypatch.setattr(bs, "_resolve_model_family", lambda _paths: "other")
    monkeypatch.setattr(bs.shutil, "which", lambda _name: str(exe))
    monkeypatch.setattr(bs, "MODEL_SERVER_SCRATCH", tmp_path / "scratch")

    with tempfile.TemporaryDirectory(prefix="vs-", dir="/tmp") as sockets:           # a socket's path must be short
        def start(body: str, **kw: Any) -> Any:
            exe.write_text(f"#!/usr/bin/env python3\nimport os, sys\n{body}\n", encoding="utf-8")
            return bs._start_and_smoke_vllm(**{
                "paths": bs.RunnerPaths(runtime_manifest_path=tmp_path / "rm.json", weights_dir=weights),
                "supervisor_uds": str(Path(os.path.realpath(sockets)) / "s" / "v.sock"), "vllm_log_path": tmp_path / "vllm.log",
                "vllm_startup_timeout_s": 60.0, "api_key": "k" * 32, "max_attempts": 1, **kw})

        start.sockets = Path(os.path.realpath(sockets)) / "s"
        start.log = tmp_path / "vllm.log"
        yield start


def _nothing_leaked(exc: BaseException, caplog: pytest.LogCaptureFixture) -> None:
    assert SECRET not in repr(exc) and SECRET not in caplog.text
    assert exc.__cause__ is None and exc.__context__ is None           # a traceback would print the first error's own message


@pytest.mark.parametrize("max_log_bytes", [None, 256 * 1024])          # the batch's plain log, and the pool's bounded one behind a pipe
def test_a_server_that_dies_of_cuda_is_named_and_not_quoted(server, monkeypatch, caplog, max_log_bytes) -> None:
    monkeypatch.setattr(bs, "_model_server_jail", lambda *_a: None)    # the jail needs Linux: here the shim runs the script without it
    body = f"print({SECRET!r} * 20000)\nprint({CUDA_304!r}, {SECRET!r}, file=sys.stderr)\nsys.exit(1)"
    with caplog.at_level("INFO"), pytest.raises(bs.VLLMStartupError) as err:
        server(body, max_log_bytes=max_log_bytes)
    said = server.log.read_text(encoding="utf-8")
    assert SECRET in said and "Error 304" in said                      # it is in the log, so it could have leaked
    assert err.value.reason == "vllm_cuda_init_failed"
    assert "vllm_startup_or_smoke_failed attempt=1 reason=vllm_cuda_init_failed exc=VLLMRuntimeError" in caplog.messages
    _nothing_leaked(err.value, caplog)


@pytest.mark.parametrize("max_log_bytes", [None, 256 * 1024])
def test_a_server_whose_jail_fails_is_named_and_never_ran(server, tmp_path, caplog, max_log_bytes) -> None:
    """The real ``--jail`` shim. The jail refuses a socket folder that is not empty (and, before that, any machine but Linux on x86-64)."""
    server.sockets.mkdir()
    (server.sockets / SECRET).write_text("x", encoding="utf-8")
    ran = tmp_path / "ran"
    with caplog.at_level("INFO"), pytest.raises(bs.VLLMStartupError) as err:
        server(f"open({str(ran)!r}, 'w')", max_log_bytes=max_log_bytes)
    assert "JailError" in server.log.read_text(encoding="utf-8") and not ran.exists()
    assert err.value.reason == "vllm_jail_failed"
    _nothing_leaked(err.value, caplog)


def test_the_last_attempt_gives_the_reason(server, tmp_path, monkeypatch, caplog) -> None:
    monkeypatch.setattr(bs, "_model_server_jail", lambda *_a: None)
    been = tmp_path / "been"
    body = f"if os.path.exists({str(been)!r}):\n    sys.exit('CUDA out of memory')\nopen({str(been)!r}, 'w')\nsys.exit({CUDA_304!r})"
    with caplog.at_level("INFO"), pytest.raises(bs.VLLMStartupError) as err:
        server(body, max_attempts=2)
    assert err.value.reason == "vllm_oom"
    assert [m.split("reason=")[1].split()[0] for m in caplog.messages if m.startswith("vllm_startup_or_smoke_failed")] == [
        "vllm_cuda_init_failed", "vllm_oom"]


def test_a_program_that_cannot_be_locked_in_is_a_configuration_error(server, monkeypatch) -> None:
    monkeypatch.setattr(bs.shutil, "which", lambda _name: "/bin/sh")
    with pytest.raises(bs.VLLMStartupError) as err:
        server("")
    assert err.value.reason == "vllm_config_invalid"


@pytest.mark.parametrize(("step", "exc", "want"), [
    ("wait_for_vllm_ready", VLLMRuntimeError("vllm readiness probe timed out"), "vllm_ready_timeout"),
    ("run_structured_smoke", SmokeError(SECRET), "vllm_smoke_failed"),
    ("run_structured_smoke", ValueError(SECRET), "vllm_start_failed"),
])
def test_a_server_that_runs_and_does_not_serve(server, monkeypatch, caplog, step, exc, want) -> None:
    def fail(**_kw: Any) -> None:
        raise exc

    monkeypatch.setattr(bs, "_platform_spawn_vllm_process", lambda *_a, **_k: (None, None))
    monkeypatch.setattr(bs, "wait_for_vllm_ready", lambda **_k: None)
    monkeypatch.setattr(bs, step, fail)
    with caplog.at_level("INFO"), pytest.raises(bs.VLLMStartupError) as err:
        server("")
    assert err.value.reason == want
    _nothing_leaked(err.value, caplog)


# ---- the pool worker tells the scheduler ------------------------------------------------------------------------------------

def _worker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, answer: Any = None, **kw: Any) -> tuple[bs.PoolWorker, list[tuple[str, Any]]]:
    calls: list[tuple[str, Any]] = []

    def scheduler(request: httpx.Request) -> httpx.Response:
        calls.append((request.url.path, json.loads(request.content)))
        return httpx.Response(200, json={"ok": True}) if answer is None else answer(request)

    import hashlib

    weights = tmp_path / "w"
    weights.mkdir(exist_ok=True)
    rm_path = tmp_path / "rm.json"
    rm_path.write_text("{}", encoding="utf-8")
    rm_sha = hashlib.sha256(rm_path.read_bytes()).hexdigest()
    paths = bs.RunnerPaths(runtime_manifest_path=rm_path, weights_dir=weights)
    fake_archive = tmp_path / "closed.tar"
    fake_archive.write_bytes(b"tar")
    monkeypatch.setattr(
        bs,
        "_load_runtime_once",
        lambda *_a, **_kw: bs._CachedRuntimeDigest(
            paths, rm_sha, "0" * 64, "sha256:x", rm_path, closed_code_archive=fake_archive
        ),
    )
    worker = bs.PoolWorker(
        worker_id="w-start", scheduler_url="https://sched.local", pool_root_dir=tmp_path / "pool", fail_closed_hardening=False,
        supervisor_uds=str(tmp_path / "s" / "v.sock"), metadata_transport=httpx.MockTransport(lambda _r: httpx.Response(200, text="tok")),
        scheduler_transport=httpx.MockTransport(scheduler), sleep_fn=lambda _s: None, **kw)
    return worker, calls


def _shutdown(reason: str) -> tuple[str, Any]:
    return ("/v1/teegen/workers/w-start/shutdown", {"reason": reason, "active_job_ids": []})


def test_a_worker_whose_real_server_dies_reports_it_without_registering(tmp_path, monkeypatch, caplog) -> None:
    exe = tmp_path / "vllm"
    exe.write_text(f"#!/usr/bin/env python3\nimport sys\nprint({SECRET!r})\nsys.exit({CUDA_304!r})\n", encoding="utf-8")
    monkeypatch.setattr(bs, "_resolve_model_family", lambda _paths: "other")
    monkeypatch.setattr(bs.shutil, "which", lambda _name: str(exe))
    monkeypatch.setattr(bs, "_model_server_jail", lambda *_a: None)
    worker, calls = _worker(tmp_path, monkeypatch)
    with caplog.at_level("INFO"), pytest.raises(bs.VLLMStartupError) as err:
        worker.run()
    assert err.value.reason == "vllm_cuda_init_failed"
    assert calls == [_shutdown("vllm_cuda_init_failed")]
    assert not worker.pool_root.exists() and worker._vllm_proc is None        # cleaned up as at any other exit
    assert SECRET not in caplog.text


def test_a_worker_with_a_wrong_model_folder_reports_it(tmp_path, monkeypatch, caplog) -> None:
    """The start raises ``ModelFolderError`` itself, whose message names a file: the scheduler gets the fixed word."""
    monkeypatch.setattr(bs, "_resolve_model_family", lambda _paths: "qwen4_multilora")
    (tmp_path / "w" / "base").mkdir(parents=True)
    (tmp_path / "w" / "base" / f"{SECRET}.py").write_text("import os", encoding="utf-8")
    worker, calls = _worker(tmp_path, monkeypatch)
    with caplog.at_level("INFO"), pytest.raises(ModelFolderError):
        worker.run()
    assert calls == [_shutdown("vllm_model_files_invalid")]
    assert SECRET not in caplog.text and SECRET not in json.dumps(calls)


def test_a_scheduler_that_does_not_answer_does_not_hide_the_error(tmp_path, monkeypatch) -> None:
    def starter(**_kw: Any) -> Any:
        raise OSError(SECRET)

    worker, calls = _worker(tmp_path, monkeypatch, lambda _r: httpx.Response(503), vllm_starter=starter)
    with pytest.raises(OSError):
        worker.run()
    assert calls == [_shutdown("vllm_start_failed")] * 5


def test_the_real_scheduler_deletes_the_vm_and_counts_the_launch(tmp_path) -> None:
    """The real worker, scheduler and broker: the worker is still "launching" when it says why it stops."""
    def starter(**_kw: Any) -> Any:
        raise bs.VLLMStartupError("vllm_cuda_init_failed")

    pool = LivePool(tmp_path, vllm_starter=starter)
    pool.park("alice")
    wid = pool.peer.worker_id()
    name = pool.peer.worker_doc()["instance_name"]
    assert pool.peer.worker_doc()["state"] == "launching"
    pool.start()
    pool.thread.join(30)
    assert len(pool.outcome) == 1 and isinstance(pool.outcome[0], bs.VLLMStartupError)
    assert [route for route, _request in pool.calls] == ["shutdown"]
    doc = pool.peer.store.get("workers", wid)
    assert (doc["state"], doc["drain_reason"]) == ("terminated", "vllm_cuda_init_failed")
    assert pool.peer.launcher.deleted == [name]
    assert pool.peer.store.get("fleet", "pool")["failed_launches"] == 1
    assert pool.job("alice")["status"] == "parked"                     # nothing was released: she waits for the next VM


def test_a_worker_whose_artifacts_fail_reports_it_without_registering(tmp_path, monkeypatch, caplog) -> None:
    """Artifact fetch/verification failure before registration notifies /shutdown with worker_artifacts_failed."""
    from gen_perimeter.artifact_loader import ArtifactLoaderError

    worker, calls = _worker(tmp_path, monkeypatch)

    def _boom(*_a: Any, **_kw: Any) -> Any:
        raise ArtifactLoaderError(f"bad pin {SECRET}")

    monkeypatch.setattr(bs, "_load_runtime_once", _boom)
    with caplog.at_level("INFO"), pytest.raises(ArtifactLoaderError):
        worker.run()
    assert calls == [_shutdown("worker_artifacts_failed")]
    assert SECRET not in caplog.text and SECRET not in json.dumps(calls)
