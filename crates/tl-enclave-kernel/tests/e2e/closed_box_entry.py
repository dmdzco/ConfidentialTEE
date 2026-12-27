"""Stands in for the closed extraction code: reads the input, asks the model through the inherited link, leaves results under `work`."""
import json
import os
import socket
import time


def dial(link):
    """One connection to the model proxy, handed over as a descriptor (see model_link.rs)."""
    link.sendall(b"C")
    tag, fds, _flags, _addr = socket.recv_fds(link, 1, 1)
    assert tag == b"K", tag
    link.sendall(b"T")
    return socket.socket(fileno=fds[0])


def ask(link, method, path, body=None):
    raw = b"" if body is None else json.dumps(body).encode()
    with dial(link) as conn:
        conn.sendall(f"{method} {path} HTTP/1.1\r\nContent-Length: {len(raw)}\r\n\r\n".encode() + raw)
        reply = b"".join(iter(lambda: conn.recv(65536), b""))
    head, _, body = reply.partition(b"\r\n\r\n")
    return int(head.split()[1]), body


def run_boxed_job(*, batch_root, item, model_link_fd, proxy_auth_token, per_job_workers, runtime_manifest, weights_dir, adapters):
    """The signature of `gen_perimeter.box_work.run_boxed_job`, which `test_box_stub.py` compares with what the stub passes."""
    from image_package import CHAT   # the image's own code, found only through the kernel's import paths

    assert set(os.environ) - {"__CF_USER_TEXT_ENCODING"} == {"HOME", "LANG", "PATH", "TMPDIR"}   # macOS adds the first one
    assert set(item) == {"job_id", "tenant_id", "seq", "prev_manifest_hash"} and (item["seq"] == 1) == (item["prev_manifest_hash"] is None)
    assert per_job_workers == 96 and adapters == frozenset() and "closed_code" in json.loads(runtime_manifest.read_bytes()) and weights_dir.name == "weights"
    job = batch_root / item["job_id"]
    messages = (job / "in" / "b0.bin").read_bytes()
    (job / "uploads" / "upload-0000-b0.jsonl").write_bytes(messages)
    if messages == b"wait":                       # for the test that cancels it
        (job / "work" / "new").write_text(str(os.getpid()))
        (job / "work" / "new").rename(job / "work" / "pid")
        time.sleep(60)
    with socket.socket(fileno=model_link_fd) as link:
        assert ask(link, "GET", "/metrics")[0] == 403
        assert ask(link, "POST", "/v1/chat/completions", {**CHAT, "stream": True})[0] == 403
        image = {"role": "user", "content": [{"type": "image_url", "image_url": {"url": "http://169.254.169.254/"}}]}
        assert ask(link, "POST", "/v1/chat/completions", {**CHAT, "messages": [image]})[0] == 403
        status, reply = ask(link, "POST", "/v1/chat/completions", {**CHAT, "not_allowed": "dropped"})
    assert status == 200, status
    answer = json.loads(reply)["choices"][0]["message"]["content"]
    out = job / "work" / "out"
    out.mkdir()
    (out / "graph.db").write_bytes(messages + answer.encode())
    (out / "graph-state.json").write_text(json.dumps({"answer": answer}))
    (out / "private.txt").write_text("not a result")
    (job / "work" / "stage_telemetry.json").write_text("{}")
    return out
