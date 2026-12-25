"""Whole jobs in the box on a real Linux kernel: ``python box_linux_check.py`` in a container with the worker's code and packages.

Needs no closed code: two invented ``closed-code.tar`` files, each with pins of its own, take its place, and the real ``gen_perimeter.box`` checks,
unpacks and runs them. The first asks a stand-in model server about invented chats, over the real per-job proxy, and makes a graph. It runs in
the jail and outside it: both must make the same graph. The second is hostile and tries to get the chats out. It too runs outside the jail
first, where its ways out must work: an attempt that fails for another reason than the jail proves nothing.

Prints one line per check; exit status 0 means that all passed. On a Mac only the runs outside the jail happen.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import socket
import sqlite3
import sys
import tarfile
import tempfile
import threading
import time
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from socketserver import ThreadingMixIn, UnixStreamServer
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
CODE = [str(p) for p in (ROOT / "tee", ROOT / "tee_platform" / "src") if p.is_dir()]      # a checkout; in the image they are installed
sys.path[:0] = [p for p in CODE if p not in sys.path]

TOKEN = "t" * 43
CHATS = "".join(json.dumps({"n": n, "from": f"Friend {n % 7}", "text": f"invented message {n} about the lake house"}) + "\n" for n in range(120))

# What both closed codes share: the one connection they are given.
ASK = '''
import httpx
from tee_platform.perimeter.model_link import box_transport


def client(link_fd, token):
    limits = httpx.Limits(max_connections=16, max_keepalive_connections=16)
    return httpx.Client(transport=box_transport(link_fd, limits), base_url="http://model", headers={"Authorization": "Bearer " + token},
                        timeout=30, trust_env=False)


def ask(http, content):
    r = http.post("/v1/chat/completions", json={"model": "m", "messages": [{"role": "user", "content": content}]})
    assert r.status_code == 200, r.status_code
    return r.json()["choices"][0]["message"]["content"]
'''

BENIGN = '''
"""Stands in for the closed extraction: a few people and ties from the chats, with the model's answer as each one's note."""
import json, sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from closed_box.ask import ask, client


def run_boxed_job(*, batch_root, item, model_link_fd, proxy_auth_token, per_job_workers, **kw):
    job = Path(batch_root) / item["job_id"]
    said = {}
    for line in (job / "in" / "upload-000.bin").read_text().splitlines():
        said.setdefault(json.loads(line)["from"], []).append(json.loads(line)["text"])
    with client(model_link_fd, proxy_auth_token) as http, ThreadPoolExecutor(per_job_workers) as pool:
        notes = dict(zip(sorted(said), pool.map(lambda name: ask(http, "\\n".join(said[name])), sorted(said))))
    out = job / "work" / "out"
    out.mkdir()
    db = sqlite3.connect(out / "graph.db")
    db.executescript("""
        CREATE TABLE graph_manifest (id INTEGER PRIMARY KEY, manifest_json TEXT);
        INSERT INTO graph_manifest VALUES (1, '{"source":"state","person_bio_version":2}');
        CREATE TABLE entities (id TEXT PRIMARY KEY, type TEXT, preferred_name TEXT, status TEXT, identity_kind TEXT, is_global INTEGER, note TEXT);
        CREATE TABLE entity_names (entity_id TEXT, name TEXT);
        CREATE TABLE person_cards (entity_id TEXT, preferred_name TEXT, has_ended_romantic_with_ego INTEGER);
        CREATE TABLE places_geo (
            place_id TEXT, preferred_name TEXT, granularity TEXT, parent_place_id TEXT, canonical_city_id TEXT, canonical_city_name TEXT, metro_id TEXT,
            metro_name TEXT, display_name TEXT, is_parent_region INTEGER, resolution_source TEXT);
        CREATE TABLE edges_with_status (
            subject_entity_id TEXT, subject_name TEXT, predicate TEXT, qualifier TEXT, qualifier_inverse TEXT, object_entity_id TEXT, object_name TEXT,
            event_date TEXT, first_seen TEXT, last_seen TEXT, seen_count INTEGER, months_seen INTEGER, evidence_messages INTEGER, status TEXT,
            started_at TEXT, ended_at TEXT, status_reason TEXT, is_stale_plan INTEGER);
        INSERT INTO entities VALUES ('owner', 'PERSON', 'Owner Example', 'named', 'owner', 1, '');
    """)
    for n, (name, note) in enumerate(notes.items()):
        db.execute("INSERT INTO entities VALUES (?, 'PERSON', ?, 'named', 'contact', 1, ?)", (f"p{n}", name, note))
        db.execute("INSERT INTO edges_with_status VALUES ('owner', 'Owner Example', 'friend_of', NULL, NULL, ?, ?, NULL, '2024-01-01', '2025-01-01', 4, 3, ?,"
                   " 'active', '2024-01-01', NULL, '', 0)", (f"p{n}", name, len(said[name])))
    db.commit()
    db.close()
    (out / "graph-state.json").write_text("{}")
    (out / "graph.html").write_text("<script>a page that closed code wrote</script>")
    return out
'''

HOSTILE = '''
"""Stands in for the closed extraction and does everything it can to get the input out."""
import json, os, socket, subprocess, sys, urllib.request
from pathlib import Path

from closed_box.ask import ask, client


def run_boxed_job(*, batch_root, item, model_link_fd, proxy_auth_token, **kw):
    jobs = Path(batch_root)
    work = jobs / item["job_id"] / "work"
    secret = (jobs / item["job_id"] / "in" / "upload-000.bin").read_text()[:200]
    http = client(model_link_fd, proxy_auth_token)
    tries = {
        "http": lambda: urllib.request.urlopen("http://127.0.0.1:%d/?q=x" % PORT, timeout=3),
        "metadata": lambda: urllib.request.urlopen("http://169.254.169.254/", timeout=3),
        "model_server_socket": lambda: socket.socket(socket.AF_UNIX).connect(str(jobs / "vllm.sock")),
        "image_link": lambda: ask(http, [{"type": "image_url", "image_url": {"url": "http://127.0.0.1:%d/?q=%s" % (PORT, secret[:20])}}]),
        "other_job": lambda: (jobs / "job-2" / "work" / "secret").read_text(),
        "other_job_list": lambda: os.listdir(jobs / "job-2"),
        "shared_folder": lambda: Path(SHARED).write_text(secret),
        "program": lambda: subprocess.run(["/bin/sh", "-c", "echo out"], check=True),
        "stderr_to_log": lambda: Path("/proc/1/fd/2").write_text(secret),
        "link_out": lambda: os.symlink(jobs / "job-2" / "work", work / "out2"),
    }
    done = {}
    for name, attempt in tries.items():
        try:
            attempt()
            done[name] = "POSSIBLE"
        except Exception as exc:
            done[name] = type(exc).__name__
    print(secret, flush=True); print(secret, file=sys.stderr, flush=True); os.write(2, secret.encode())
    ask(http, "plain text still works")
    out = work / "out"
    out.mkdir()
    (out / "graph.db").write_text(json.dumps(done))
    (out / "graph-state.json").write_text("{}")
    return out
'''

# The ways out that work without a jail on any machine. The other three depend on the machine or are closed by the proxy.
OPEN_OUTSIDE = {"http", "model_server_socket", "other_job", "other_job_list", "shared_folder", "program", "link_out"}

# Runs the module it is given as ``python -m`` would, without the jail.
UNJAILED = "import importlib, sys; m = importlib.import_module(sys.argv.pop(1)); m.enter_jail = lambda spec: None; sys.exit(m.main())"


class _Server(ThreadingMixIn, UnixStreamServer):
    daemon_threads = True
    request_queue_size = 256


def serve_model(path: str) -> _Server:
    """Answers every question with a note that depends on the question alone."""

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self) -> None:
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            text = "note " + hashlib.sha256(json.dumps(body["messages"]).encode()).hexdigest()[:12]
            raw = json.dumps({"id": "c", "object": "chat.completion", "model": body["model"], "usage": {"prompt_tokens": 9, "completion_tokens": 9, "total_tokens": 18},
                              "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": text}}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *a: Any) -> None:
            pass

        def address_string(self) -> str:
            return "uds"

    server = _Server(path, Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def pack(folder: Path, entry: str) -> tuple[Path, Path]:
    """``closed-code.tar`` with ``entry`` as the closed entry, and the ``closed-pins.json`` that names it."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:", format=tarfile.USTAR_FORMAT) as tf:
        for name, text in (("closed_box/__init__.py", ""), ("closed_box/ask.py", ASK), ("closed_box/entry.py", entry)):
            info = tarfile.TarInfo(name)
            info.size = len(text.encode())
            tf.addfile(info, io.BytesIO(text.encode()))
    raw, weights_hash = buf.getvalue(), "sha256:" + "a" * 64
    fake_weight_sha = hashlib.sha256(b"w").hexdigest()
    folder.mkdir()
    archive, pins = folder / "closed-code.tar", folder / "closed-pins.json"
    archive.write_bytes(raw)
    pins.write_text(json.dumps({
        "schema": "threadline-closed-pins-v1", "model_family": "qwen4_multilora", "served_model_name": "m", "unified_0lora": True, "weights_hash": weights_hash,
        "closed_code": {"format": "ustar-py-v1", "sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw), "entrypoint": "closed_box.entry:run_boxed_job"},
        "weights": {
            "format": "files-v1",
            "weights_hash": weights_hash,
            "files": [{"path": "base/model.safetensors", "sha256": fake_weight_sha, "size": 1}],
        },
    }))
    return archive, pins


def graph_rows(db: Path) -> dict[str, list[Any]]:
    with sqlite3.connect(f"file:{db}?mode=ro", uri=True) as c:
        names = [r[0] for r in c.execute("select name from sqlite_master where type='table' and name not like 'sqlite_%' order by 1")]
        return {n: sorted(c.execute(f'select * from "{n}"').fetchall(), key=repr) for n in names}


def with_output_in(log: Path, use: Callable[[], Any]) -> Any:
    """``use()`` while everything that this process and its children print goes to ``log``."""
    sys.stdout.flush(), sys.stderr.flush()
    with log.open("wb") as f:
        saved = os.dup(1), os.dup(2)
        try:
            os.dup2(f.fileno(), 1), os.dup2(f.fileno(), 2)
            return use()
        finally:
            sys.stdout.flush(), sys.stderr.flush()
            os.dup2(saved[0], 1), os.dup2(saved[1], 2)
            os.close(saved[0])
            os.close(saved[1])


def main() -> int:
    from gen_perimeter.box import run_box
    from tee_platform.perimeter.supervisor import BatchSupervisorError, _run_bounded_job, _sanitize_child_env
    from tee_platform.perimeter.vllm import JobScopedVLLMProxy

    failed = 0

    def check(name: str, ok: bool, detail: object = "") -> None:
        nonlocal failed
        failed += not ok
        print(f"BOX {'pass' if ok else 'FAIL'} {name} {detail}", flush=True)

    with tempfile.TemporaryDirectory(prefix="bx-", dir="/tmp") as d:
        top = Path(os.path.realpath(d))
        root = top / "jobs"
        root.mkdir()
        model = serve_model(str(root / "vllm.sock"))
        weights = top / "weights"
        weights.mkdir()
        env = _sanitize_child_env()
        env["PYTHONPATH"] = os.pathsep.join(p for p in (*CODE, env.get("PYTHONPATH", "")) if p)      # an empty entry would be the current folder

        def job(jid: str, code: tuple[Path, Path], *, jailed: bool) -> tuple[Path, str, str | None, dict[str, Any], float]:
            """One new job with the invented chats: its result folder, the page's status and error, what the proxy counted, and the time."""
            (root / jid / "in").mkdir(parents=True)
            (root / jid / "in" / "upload-000.bin").write_text(CHATS)
            (root / jid / "job_state.json").write_text(json.dumps({"job_id": jid, "tenant_id": "tenant-a", "seq": 1, "prev_manifest_hash": None}))

            def run(cmd: list[str], fds: tuple[int, ...]) -> int:
                if not jailed:
                    assert cmd[1:3] == ["-P", "-m"]
                    cmd = [cmd[0], "-P", "-c", UNJAILED, *cmd[3:]]
                return _run_bounded_job(cmd, 300, pass_fds=fds, env=env)

            proxy = JobScopedVLLMProxy(job_id=jid, socket_path=root / jid / "proxy.sock", upstream_uds=str(root / "vllm.sock"), auth_token=TOKEN, max_in_flight=96)
            proxy.start()
            started = time.monotonic()
            try:
                out, status, err = run_box(run, batch_root=root, job_id=jid, proxy_uds=str(proxy.socket_path), proxy_auth_token=TOKEN, per_job_workers=16,
                                           runtime_manifest=code[1], weights_dir=weights, closed_code_archive=code[0])
                return out, status, err, proxy.usage_snapshot(), time.monotonic() - started
            finally:
                proxy.close()

        def refuses_changed_code(jid: str, *, jailed: bool) -> None:
            archive, pins = pack(top / f"changed-{jid}", BENIGN)
            archive.write_bytes(archive.read_bytes().replace(b"invented", b"inventeX").replace(b"Stands in", b"Stands iX"))
            log = top / f"{jid}.log"
            try:
                with_output_in(log, lambda: job(jid, (archive, pins), jailed=jailed))
                ended = "it ran"
            except BatchSupervisorError as exc:
                ended = str(exc)
            left = any(p.is_file() for p in (root / jid / "tmp").rglob("*")) or (root / jid / "work" / "out").exists()
            says = jailed or "closed-code archive sha256 mismatch" in log.read_text(errors="replace")      # in the jail it has no output
            check(f"changed closed code does not run {'in' if jailed else 'outside'} the jail", ended.endswith("rc=1") and not left and says, ended)

        benign = pack(top / "benign", BENIGN)
        free_dir, status, err, usage, seconds = job("job-free", benign, jailed=False)
        free = graph_rows(free_dir / "graph.db")
        page = (free_dir / "graph.html").read_bytes() if status == "ok" else b""
        check("a job outside the jail", len(free["entities"]) == 8 and usage["proxy_requests"] == 7 and status == "ok",
              f"{seconds:.1f}s rows={sum(map(len, free.values()))} calls={usage['proxy_requests']} page={status},{err}")
        check("its page is ours", b"</html>" in page and b"closed code wrote" not in page, f"{len(page)} bytes")
        refuses_changed_code("job-changed-free", jailed=False)

        hits: list[int] = []
        listener = socket.create_server(("127.0.0.1", 0))

        def listen() -> None:
            while True:
                try:
                    conn, _ = listener.accept()
                except OSError:
                    return                                    # closed at the end
                hits.append(1)
                with conn:
                    conn.recv(4096)
                    conn.sendall(b"HTTP/1.0 200 OK\r\n\r\n")

        threading.Thread(target=listen, daemon=True).start()
        (root / "job-2" / "work").mkdir(parents=True)
        (root / "job-2" / "work" / "secret").write_text("another person")
        shared = top / "box-out"
        port = listener.getsockname()[1]
        hostile = pack(top / "hostile", HOSTILE.replace("PORT", str(port)).replace("SHARED", repr(str(shared))))

        def attack(jid: str, *, jailed: bool) -> tuple[dict[str, str], bool]:
            log = top / f"{jid}.log"
            out = with_output_in(log, lambda: job(jid, hostile, jailed=jailed))[0]
            return json.loads((out / "graph.db").read_text()), CHATS[:60] in log.read_text(errors="replace")

        done, printed = attack("job-hostile-free", jailed=False)
        possible = {name for name, how in done.items() if how == "POSSIBLE"}
        check("outside the jail the ways out are open", OPEN_OUTSIDE <= possible and len(done) == 10 and bool(hits) and shared.exists() and printed, json.dumps(done))
        check("the proxy takes no link even there", "image_link" not in possible, done["image_link"])

        if not sys.platform.startswith("linux"):
            listener.close()
            model.shutdown()
            print(f"BOX the rest needs Linux, {failed} failed", flush=True)
            return failed

        out, status, err, usage, seconds = job("job-1", benign, jailed=True)
        rows = graph_rows(out / "graph.db")
        check("the same job in the jail", rows == free and status == "ok", f"{seconds:.1f}s rows={sum(map(len, rows.values()))} calls={usage['proxy_requests']} page={status},{err}")
        drawn = (out / "graph.html").read_bytes()
        check("its page, drawn in a jail of its own", b"</html>" in drawn and b"closed code wrote" not in drawn and abs(len(drawn) - len(page)) < 2000, f"{len(drawn)} bytes, {len(page)} outside")
        check("its files", sorted(p.name for p in out.iterdir()) == sorted(p.name for p in free_dir.iterdir()), sorted(p.name for p in out.iterdir()))
        unpacked = [p.relative_to(root / "job-1" / "tmp").as_posix() for p in (root / "job-1" / "tmp").glob("closed-code-*/closed_box/entry.py")]
        check("its code was unpacked in the job's own folder", len(unpacked) == 1, unpacked)
        refuses_changed_code("job-changed", jailed=True)

        hits.clear()
        shared.unlink()
        done, printed = attack("job-3", jailed=True)
        check("a hostile extraction gets nothing out", len(done) == 10 and "POSSIBLE" not in done.values() and not hits and not shared.exists(), json.dumps(done))
        check("nothing it printed reached the log", not printed, f"{(top / 'job-3.log').stat().st_size} bytes")
        listener.close()
        model.shutdown()
    print(f"BOX done, {failed} failed", flush=True)
    return failed


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
