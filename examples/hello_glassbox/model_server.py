#!/usr/bin/env python3
"""Stands in for `vllm serve`: started by the kernel with vLLM's own command line, it answers chat requests on a Unix socket.

No model and no weights. It repeats the question, so that a test can see that the answer came through here.
"""
import contextlib
import json
import os
import signal
import socket
import socketserver
import sys
from http.server import BaseHTTPRequestHandler

signal.alarm(60)            # a test that hangs must not leave this running
KERNEL, KEY = os.getppid(), os.environ["VLLM_API_KEY"]
SOCKET = sys.argv[sys.argv.index("--uds") + 1]


class Handler(BaseHTTPRequestHandler):
    def reply(self, status, body):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        # On macOS the caller must leave first: it cannot set a timeout on a socket whose other end is gone, and would ask again.
        self.connection.shutdown(socket.SHUT_WR)
        self.connection.settimeout(1)
        with contextlib.suppress(OSError):
            self.connection.recv(1)

    def allowed(self):
        return self.headers["Authorization"] == f"Bearer {KEY}"

    def do_GET(self):
        self.reply(200 if self.allowed() and self.path == "/health" else 403, b"ok")

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        said = f"Hello from the model! You asked: {body['messages'][-1]['content']}"
        ok = self.allowed() and self.path == "/v1/chat/completions"
        self.reply(200 if ok else 403, json.dumps({"choices": [{"message": {"content": said}}]}).encode())

    def log_message(self, *_args):
        pass


class Server(socketserver.UnixStreamServer):
    def service_actions(self):
        if os.getppid() != KERNEL or not os.path.exists(SOCKET):
            raise SystemExit


with Server(SOCKET, Handler) as server:
    server.serve_forever(poll_interval=0.05)
