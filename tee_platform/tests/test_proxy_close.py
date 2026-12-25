"""JobScopedVLLMProxy.close() while a request is still at the model (a build stopped at its time limit)."""

from __future__ import annotations

import socket
import threading
import time
from pathlib import Path

import httpx
import pytest

from tee_platform.perimeter.vllm import GlobalFairQueue, JobScopedVLLMProxy


@pytest.fixture
def busy_proxy(tmp_path_factory):
    """A proxy whose only request waits at the model after its client went away."""
    sent, release, calls = threading.Event(), threading.Event(), []

    def upstream(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        sent.set()
        release.wait(30)
        raise httpx.ReadError("connection closed")  # a retryable error: a closed proxy must not send the request again

    sock = Path(tmp_path_factory.mktemp("p", numbered=True)) / "a.sock"
    proxy = JobScopedVLLMProxy(job_id="job-a", socket_path=sock, upstream_transport=httpx.MockTransport(upstream),
                               global_fair_queue=GlobalFairQueue(max_global_in_flight=4, min_floor=1))
    proxy.start()
    body = b'{"model":"model-a","messages":[{"role":"user","content":"hi"}]}'
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.connect(str(proxy.socket_path))
    client.sendall(b"POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: "
                   + str(len(body)).encode() + b"\r\n\r\n" + body)
    assert sent.wait(10)
    client.close()
    yield proxy, release, calls
    release.set()


def test_a_request_still_at_the_model_does_not_fail_the_close(busy_proxy) -> None:
    proxy, release, calls = busy_proxy
    assert proxy.close() is True  # no new request can arrive, so the other people on the VM keep their worker
    assert not proxy.socket_path.exists()
    release.set()
    deadline = time.monotonic() + 5
    while proxy._active_handlers and time.monotonic() < deadline:
        time.sleep(0.01)
    assert proxy._active_handlers == 0 and len(calls) == 1


def test_require_idle_reports_a_request_still_at_the_model(busy_proxy) -> None:
    proxy, _, _ = busy_proxy
    assert proxy.close(require_idle=True) is False
