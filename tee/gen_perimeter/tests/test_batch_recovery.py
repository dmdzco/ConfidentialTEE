import concurrent.futures
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

from tee_platform.perimeter import supervisor as platform
from gen_perimeter import batch_supervisor as threadline


def _synchronize_child_setup(monkeypatch):
    """Start the timeout after each synthetic hanging child is ready."""
    import os
    import signal

    original_popen = subprocess.Popen

    def popen_ready(cmd, **kwargs):
        proc = original_popen(cmd, **kwargs)
        if len(cmd) < 5 or cmd[-1] != "hang":
            return proc
        ready = Path(cmd[-2])
        try:
            deadline = time.monotonic() + 2
            while not ready.exists():
                if time.monotonic() >= deadline:
                    raise AssertionError("synthetic child did not become ready")
                time.sleep(0.005)
            return proc
        except BaseException:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            finally:
                proc.wait(timeout=2)
            raise

    monkeypatch.setattr(platform.subprocess, "Popen", popen_ready)


def test_hung_child_does_not_block_successful_peer(tmp_path, monkeypatch):
    _synchronize_child_setup(monkeypatch)
    marker = tmp_path / "descendant"
    partial = tmp_path / "partial"
    ready = tmp_path / "ready"
    descendant = "import time; open(%r,'w').write('ready'); time.sleep(0.7); open(%r,'w').write('alive')" % (str(ready), str(marker))
    hanging = "import subprocess,sys,time; open(%r,'w').write('partial'); subprocess.Popen([sys.executable,'-c',%r]); time.sleep(10)" % (str(partial), descendant)
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        bad = pool.submit(platform._run_bounded_job, [sys.executable, '-c', hanging, str(ready), 'hang'], 0.2)
        good = pool.submit(platform._run_bounded_job, [sys.executable, '-c', 'pass'], 2)
        assert good.result() == 0
        with pytest.raises(platform.BatchSupervisorError):
            bad.result()
    time.sleep(0.8)
    assert ready.exists()
    assert partial.read_text() == "partial"
    assert not marker.exists()


def test_wave_budget():
    assert platform._job_timeout_for_batch(1, 1) == 6 * 3600
    assert platform._job_timeout_for_batch(16, 4) == 1.5 * 3600


@pytest.mark.parametrize('module', [platform, threadline])
@pytest.mark.parametrize('responses,expected', [([503, 429, 200], 3), ([400, 200], 1), ([302, 200], 1), (['transport', 200], 2)])
def test_phase3_retries_callback_after_cleanup(module, responses, expected, tmp_path, monkeypatch):
    batch = tmp_path / 'batch'
    batch.mkdir()
    (batch / 'sensitive').write_text('fake')
    seen = []
    def call(method, path, **kwargs):
        assert not batch.exists()
        seen.append(path)
        code = responses[len(seen)-1]
        if code == 'transport':
            raise httpx.ConnectError('offline')
        return httpx.Response(code)
    monkeypatch.setattr(module, '_make_scheduler_call', lambda *a, **kw: call)
    monkeypatch.setattr(platform.time, 'sleep', lambda _: None)
    module.run_batch_phase3(batch_id='batch', scheduler_url='https://example.com', batch_root_dir=batch)
    assert len(seen) == expected


@pytest.mark.parametrize('module', [platform, threadline])
def test_callback_retry_is_bounded(module, tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(module, '_make_scheduler_call', lambda *a, **kw: lambda *a, **kw: calls.append(1) or httpx.Response(503))
    monkeypatch.setattr(platform.time, 'sleep', lambda _: None)
    module.run_batch_phase3(batch_id='batch', scheduler_url='https://example.com', batch_root_dir=tmp_path / 'missing')
    assert len(calls) == 10


def test_many_hung_jobs_allow_queued_peers_to_run(tmp_path, monkeypatch):
    import shutil
    _synchronize_child_setup(monkeypatch)
    true = shutil.which('true')
    assert true is not None
    script = "import pathlib,sys,time; pathlib.Path(sys.argv[1]).write_text('ready'); time.sleep(2)"
    def run(i):
        cmd = ([sys.executable, '-c', script, str(tmp_path / str(i)), 'hang']
               if i % 2 == 0 else [true])
        try:
            return platform._run_bounded_job(cmd, 0.25)
        except platform.ExtractionTimeoutError:
            return 'timed out'
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(run, range(16)))
    assert results.count('timed out') == 8
    assert results.count(0) == 8


@pytest.mark.parametrize('module', [platform, threadline])
def test_callback_runs_after_phase3_failure_and_scrub(module, tmp_path, monkeypatch):
    from types import SimpleNamespace
    batch = tmp_path / 'batch'
    batch.mkdir()
    (batch / 'sensitive').write_text('fake')
    state = {'attempt_id': 'a', 'jobs': [{'job_id': 'job'}], 'phase2_outcomes': {'job': {'status': 'extracted'}}}
    monkeypatch.setattr(module, '_read_batch_state', lambda _: state)
    if module is platform:
        monkeypatch.setattr(platform, 'resolve_workload_plugin', lambda **kw: SimpleNamespace(artifact_schema=None))
    seen = []
    def call(*args, **kwargs):
        assert not batch.exists()
        seen.append(args[1])
        return httpx.Response(200)
    monkeypatch.setattr(module, '_make_scheduler_call', lambda *a, **kw: call)
    with pytest.raises(platform.BatchSupervisorError, match='seed'):
        module.run_batch_phase3(batch_id='batch', scheduler_url='https://example.com', batch_root_dir=batch)
    assert len(seen) == 1


def test_failed_job_partial_output_is_not_sealed(tmp_path, monkeypatch):
    batch = tmp_path / 'batch'
    for jid in ('failed', 'good'):
        (batch / jid / 'work').mkdir(parents=True)
        (batch / jid / 'work' / 'partial').write_text('fake')
    state = {'attempt_id': 'a', 'jobs': [{'job_id': 'failed'}, {'job_id': 'good'}],
             'phase2_outcomes': {'failed': {'status': 'failed', 'error': 'BatchSupervisorError'},
                                 'good': {'status': 'extracted', 'out_dir': str(batch / 'good' / 'work')}}}
    monkeypatch.setattr(threadline, '_read_batch_state', lambda _: state)
    monkeypatch.setattr(threadline, '_make_scheduler_call', lambda *a, **kw: lambda *a, **kw: httpx.Response(200))
    sealed = []
    def seal(**kwargs):
        sealed.append(kwargs['item']['job_id'])
        return {'job_id': kwargs['item']['job_id'], 'status': 'completed'}
    monkeypatch.setattr(threadline, '_seal_and_commit_job', seal)
    result = threadline.run_batch_phase3(batch_id='batch', scheduler_url='https://example.com', batch_root_dir=batch, sealer_sign_seed=b'x' * 32)
    assert sealed == ['good']
    assert result['jobs']['failed']['status'] == 'failed'
    assert result['jobs']['good']['status'] == 'completed'
    assert not batch.exists()


@pytest.mark.parametrize('exit_code', [0, 1])
def test_exited_child_cannot_leave_descendant(tmp_path, exit_code):
    ready = tmp_path / 'ready'
    marker = tmp_path / 'orphan'
    descendant = "import time; open(%r,'w').write('ready'); time.sleep(0.6); open(%r,'w').write('alive')" % (str(ready), str(marker))
    child = "import subprocess,sys,time,os; subprocess.Popen([sys.executable,'-c',%r]);\nwhile not os.path.exists(%r): time.sleep(0.005)\nsys.exit(%d)" % (descendant, str(ready), exit_code)
    assert platform._run_bounded_job([sys.executable, '-c', child], 2) == exit_code
    assert ready.exists()
    time.sleep(0.8)
    assert not marker.exists()


def test_wait_interruption_kills_and_reaps_child(tmp_path, monkeypatch):
    import os
    ready = tmp_path / 'ready'
    marker = tmp_path / 'alive'
    original_popen = subprocess.Popen
    children = []
    def popen_ready(*args, **kwargs):
        proc = original_popen(*args, **kwargs)
        children.append(proc)
        deadline = time.monotonic() + 2
        while not ready.exists() and time.monotonic() < deadline:
            time.sleep(0.005)
        assert ready.exists()
        return proc
    monkeypatch.setattr(platform.subprocess, 'Popen', popen_ready)
    def interrupted(*args, **kwargs):
        raise KeyboardInterrupt()
    if hasattr(os, 'waitid'):
        monkeypatch.setattr(platform.os, 'waitid', interrupted)
    else:
        class InterruptedQueue:
            def control(self, *args):
                interrupted()
            def close(self, **_kw):
                pass
        monkeypatch.setattr(platform.select, 'kqueue', InterruptedQueue)
    script = "import time; open(%r,'w').write('ready'); time.sleep(0.5); open(%r,'w').write('alive')" % (str(ready), str(marker))
    with pytest.raises(KeyboardInterrupt):
        platform._run_bounded_job([sys.executable, '-c', script], 2)
    assert children[0].returncode is not None
    time.sleep(0.6)
    assert not marker.exists()
