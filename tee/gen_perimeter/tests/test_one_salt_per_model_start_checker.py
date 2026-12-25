"""One cache salt per model-server START in the disposable batch, not one per process.

In the real disposable batch the model server is started by ``orchestrate_batch`` (before any key is released) and Phase 2 reuses it
(``reuse_vllm_uds``). The salt the supervisor draws "when it starts the model server" has to be the one the start-up proof used and
the one every job's proxy later carries; otherwise one server start has two salts and the start-up proof warms a cache that no job
uses. This test drives the real ``orchestrate_batch`` with the model-server start faked and reads what the start was given.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import httpx

import gen_perimeter.batch_supervisor as bs


def test_orchestrate_batch_hands_its_start_salt_to_the_model_server_start(
    tmp_path: Path, monkeypatch: Any
) -> None:
    start_kwargs: list[dict[str, Any]] = []
    batch_dir = tmp_path / "b_salt"

    class _FakeVllm:
        pid = 717171

    class _SlowPhase1:
        def __init__(self, cmd: list[str], pass_fds: tuple[int, ...] = ()) -> None:
            self._held = os.dup(int(cmd[cmd.index("--seed-out-fd") + 1]))

        def terminate(self) -> None:
            if self._held is not None:
                try:
                    os.close(self._held)
                except OSError:
                    pass
                self._held = None

        def wait(self, timeout: float | None = None) -> int:
            del timeout
            return -15

    def _sched_call(method: str, path: str, **kw: Any) -> httpx.Response:
        if method == "GET" and path.endswith("/worker/batch"):
            return httpx.Response(200, json={"attempt_id": "att-salt", "jobs": [{"job_id": "job-x"}]})
        return httpx.Response(200, json={"ok": True})

    def _fake_start(**kw: Any) -> tuple[Any, None, dict[str, Any]]:
        start_kwargs.append(dict(kw))
        return _FakeVllm(), None, {"prefix_cache_probe": {"queries_delta": 0.0, "hits_delta": 0.0, "hit": False, "ok": True}}

    monkeypatch.setattr(bs, "discover_batch_target", lambda **_: ("b-salt", "https://sched.local"))
    monkeypatch.setattr(bs, "harden_process", lambda **_: True)
    monkeypatch.setattr(bs, "install_logging_policy", lambda *_: None)
    monkeypatch.setattr(bs, "_make_scheduler_call", lambda *a, **kw: _sched_call)
    monkeypatch.setattr(bs, "_start_and_smoke_vllm", _fake_start)
    monkeypatch.setattr(bs, "_suspend_process_group", lambda _p: None)
    monkeypatch.setattr(bs, "_terminate_vllm_proc", lambda *_a, **_kw: None)
    monkeypatch.setattr(bs.subprocess, "Popen", lambda cmd, *a, pass_fds=(), **kw: _SlowPhase1(list(cmd), pass_fds))
    monkeypatch.setattr(bs.subprocess, "call", lambda *a, **kw: 0)

    try:
        bs.orchestrate_batch(
            prewarm_vllm=True,
            batch_root_dir=batch_dir,
            phase1_ipc_timeout_s=0.15,
            heartbeat_interval_s=3600.0,
        )
    except Exception:
        pass  # what happens after the model-server start is not the point here

    assert len(start_kwargs) == 1, "the pre-release model-server start did not happen"
    salt = start_kwargs[0].get("cache_salt")
    assert isinstance(salt, str) and len(salt) >= 32, (
        "orchestrate_batch must draw the batch's one cache salt when it starts the model server and pass it to the start "
        f"(got {salt!r}); otherwise the start-up proof and the jobs' proxies carry different salts for one server start"
    )


def test_start_salt_file_round_trips_to_phase2(tmp_path: Path) -> None:
    """Phase 2 is a separate process: it must read the very salt the start (and its proof) used, and refuse junk."""
    root = tmp_path / "b_salt_file"
    assert bs._read_startup_salt_file(root) is None
    salt = bs._new_cache_salt()
    bs._write_startup_salt_file(root, salt)
    assert bs._read_startup_salt_file(root) == salt
    (root / bs.STARTUP_SALT_FILENAME).write_bytes(b"short")
    assert bs._read_startup_salt_file(root) is None
