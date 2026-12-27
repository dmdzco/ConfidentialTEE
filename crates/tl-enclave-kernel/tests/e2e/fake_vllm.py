#!/usr/bin/env python3
"""Stands in for `vllm serve`: checks how it was started and what reaches it, answers, and ends after the box's one request, or when the test's folder is gone."""
import contextlib
import json
import os
import signal
import socket
import socketserver
import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path

signal.alarm(120)                                 # a test that fails must not leave it running
KEY, ARGS = os.environ["VLLM_API_KEY"], sys.argv[1:]
MODEL, UDS = ARGS[ARGS.index("--served-model-name") + 1], ARGS[ARGS.index("--uds") + 1]
assert ARGS[0] == "serve" and (Path(ARGS[1]) / "model.safetensors").read_bytes() == b"weights"
assert KEY and not any(KEY in arg for arg in sys.argv), "every process can read a command line"
assert os.environ["HF_HUB_OFFLINE"] == "1" and os.environ["VLLM_HOST_IP"] == "127.0.0.1" and "HOME" in os.environ


class Handler(BaseHTTPRequestHandler):
    def reply(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()
        self.connection.shutdown(socket.SHUT_WR)
        self.connection.settimeout(1)             # as `end_answer` in tl-tee-core/tests/testkit does, and for the same two reasons
        with contextlib.suppress(OSError):
            self.connection.recv(1)

    def do_GET(self) -> None:
        ok = self.path == "/health" and self.headers["Authorization"] == f"Bearer {KEY}"
        self.reply(200 if ok else 400, b"ok")

    def do_POST(self) -> None:
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        smoke = "max_tokens" in body
        ok = self.path == "/v1/chat/completions" and self.headers["Authorization"] == f"Bearer {KEY}" and body["model"] == MODEL
        # The proxy must drop what the box invented and add the job's cache salt.
        ok = ok and (smoke or (set(body) == {"model", "messages", "temperature", "cache_salt"} and body["cache_salt"] == "salt"))
        self.reply(200 if ok else 400, json.dumps({"choices": [{"message": {"content": "from the model"}}]}).encode())
        self.server.done = not smoke

    def log_message(self, *_args: object) -> None:
        pass


with socketserver.UnixStreamServer(UDS, Handler) as server:
    server.done, server.timeout = False, 0.5
    while not server.done and os.path.exists(UDS):
        server.handle_request()
