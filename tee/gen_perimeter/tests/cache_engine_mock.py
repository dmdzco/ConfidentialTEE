"""A mock model server whose prefix-cache counters behave like a real one (shared by the prompt-caching tests)."""
from __future__ import annotations

import json
import threading
from typing import Any

import httpx


class CacheEngine:
    """/metrics counters that rise per chat request; a repeated prompt under the same salt hits (when ``cache_on``)."""

    def __init__(self, *, cache_on: bool = True, block_tokens: float = 2176.0, metrics_ok: bool = True, served_models: set[str] | None = None) -> None:
        self.served_models = served_models   # a real server answers 404 for a model it does not serve (an adapter that is not loaded)
        self.cache_on = cache_on
        self.block_tokens = block_tokens
        self.metrics_ok = metrics_ok
        self.queries = 0.0
        self.hits = 0.0
        self.seen_prompts: set[tuple[str, str]] = set()
        self.chat_bodies: list[dict[str, Any]] = []
        self.events: list[str] = []
        self.chat_active = 0
        self.max_chat_active = 0
        self.auth: list[str] = []
        self._lock = threading.Lock()

    def transport(self) -> httpx.MockTransport:
        def handler(request: httpx.Request) -> httpx.Response:
            self.auth.append(request.headers.get("authorization", ""))
            if request.url.path == "/metrics":
                self.events.append("metrics")
                if not self.metrics_ok:
                    return httpx.Response(500, text="boom")
                return httpx.Response(
                    200,
                    text=(
                        'vllm:external_prefix_cache_queries_total{engine="0"} 0.0\n'
                        'vllm:external_prefix_cache_hits_total{engine="0"} 0.0\n'
                        f'vllm:prefix_cache_queries_total{{engine="0"}} {self.queries}\n'
                        f'vllm:prefix_cache_hits_total{{engine="0"}} {self.hits}\n'
                    ),
                )
            if request.url.path == "/v1/chat/completions":
                body = json.loads(request.content.decode("utf-8"))
                if self.served_models is not None and body.get("model") not in self.served_models:
                    self.events.append("chat_404")
                    return httpx.Response(404, json={"error": {"message": "model not found"}})
                with self._lock:
                    self.chat_active += 1
                    self.max_chat_active = max(self.max_chat_active, self.chat_active)
                    self.events.append("chat")
                    self.chat_bodies.append(body)
                    system = str(body["messages"][0]["content"])
                    key = (str(body.get("cache_salt")), system)
                    self.queries += 3000.0
                    if self.cache_on and key in self.seen_prompts:
                        self.hits += self.block_tokens
                    self.seen_prompts.add(key)
                    self.chat_active -= 1
                return httpx.Response(200, json={"choices": [{"message": {"content": "x"}}], "usage": {"prompt_tokens": 3000}})
            return httpx.Response(200, json={"data": [{"id": "qwen4-r1-fp8"}]})

        return httpx.MockTransport(handler)
