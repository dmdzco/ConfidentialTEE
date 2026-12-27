"""A minimal workload for the jail: counts the words of every input and asks the model one question. Standard library only.

`pack_workload.py` puts this folder into `closed-code.tar` as the package `closed_box`. `stub/box_stub.py` checks that archive against its
pinned hash inside the jail and calls `run_boxed_job`. There is no network here: the only way out is `model_link_fd`.
"""
import json
import socket

MODEL = "qwen4-r1-fp8"      # the name under which `live.rs` starts the model server


def connect(link):
    """One connection to the model. The jail forbids opening a socket, so PID 1 hands one over (`model_link.rs`)."""
    link.sendall(b"C")
    tag, fds, _flags, _address = socket.recv_fds(link, 1, 1)
    if tag != b"K":
        raise RuntimeError("PID 1 gave no connection")
    link.sendall(b"T")
    return socket.socket(fileno=fds[0])


def ask_model(link, question):
    """One `/v1/chat/completions` request. The proxy in PID 1 drops every field that is not on its list."""
    body = json.dumps({"model": MODEL, "messages": [{"role": "user", "content": question}], "temperature": 0}).encode()
    with connect(link) as conn:
        conn.sendall(b"POST /v1/chat/completions HTTP/1.1\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
        reply = b"".join(iter(lambda: conn.recv(65536), b""))
    head, _, answer = reply.partition(b"\r\n\r\n")
    if head.split()[1] != b"200":
        raise RuntimeError("the model refused")
    return json.loads(answer)["choices"][0]["message"]["content"]


def run_boxed_job(*, batch_root, item, model_link_fd, proxy_auth_token, per_job_workers, runtime_manifest, weights_dir, adapters):
    """Reads `in/*.bin`, may write under `work/`, and returns the folder with its results."""
    job = batch_root / item["job_id"]
    texts = {path.stem: path.read_text(encoding="utf-8") for path in sorted((job / "in").glob("*.bin"))}
    words = {name: len(text.split()) for name, text in texts.items()}
    with socket.socket(fileno=model_link_fd) as link:
        answer = ask_model(link, f"Say hello. I counted {sum(words.values())} words.")
    out = job / "work" / "out"
    out.mkdir()
    # `graph.db` is the name of the one result that the kernel requires. It never looks inside, so any bytes will do.
    (out / "graph.db").write_text(json.dumps({"echo": texts, "words": words, "model_said": answer}, sort_keys=True), encoding="utf-8")
    return out
