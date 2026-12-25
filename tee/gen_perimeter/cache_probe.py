"""The start-up prefix-cache proof and the per-start cache salt, shared by the batch supervisor and the pool.

Prompt caching is on in every worker mode. Two small things belong to every model-server start:

  - one random cache salt (``new_cache_salt``), drawn when the model server starts and given to every job's proxy on it, so the
    people on one machine share the cached extraction prompts and a job cannot choose its own value;
  - the start-up proof (``run_startup_cache_probe``): before any key exists, a fixed synthetic public prompt of about 3,000 tokens is
    sent twice, one after the other, to the model ``probe_model`` names with that salt and one output token, and the prefix-cache counters
    are read before and after. The result ``{queries_delta, hits_delta, hit, ok}`` goes to the start-up log line and to the worker's
    telemetry. A miss, an unreadable counter or an error is recorded and never raised: it is a measurement, not a gate.
"""
from __future__ import annotations

import logging
import secrets
from collections.abc import Sequence
from typing import Any

import httpx

from tee_platform.perimeter.vllm import run_prefix_cache_probe as _platform_run_prefix_cache_probe

log = logging.getLogger("gen_perimeter.cache_probe")

def probe_model(*, adapters: Sequence[str], served_model_name: str) -> str:
    """The model the proof asks: the first adapter by name, or under merged weights (no adapters) the served model by its name, because that
    server has no adapter and would answer 404 (the proof would read as a miss in every start)."""
    return min(adapters) if adapters else served_model_name


_UNMEASURED: dict[str, Any] = {"queries_delta": 0.0, "hits_delta": 0.0, "hit": False, "ok": False}


def new_cache_salt() -> str:
    """One random 128-bit cache salt, drawn when a model server starts (per disposable batch and per pool generation)."""
    return secrets.token_hex(16)


def run_startup_cache_probe(
    *,
    supervisor_uds: str | None,
    transport: httpx.BaseTransport | None,
    api_key: str | None,
    cache_salt: str,
    model: str,
) -> dict[str, Any]:
    """Run the start-up cache proof and log one line; never raises."""
    try:
        res = _platform_run_prefix_cache_probe(
            supervisor_uds,
            cache_salt=cache_salt,
            model=model,
            upstream_transport=transport,
            api_key=api_key,
        )
        result = {
            "queries_delta": float(res["queries_delta"]),
            "hits_delta": float(res["hits_delta"]),
            "hit": bool(res["hit"]),
            "ok": bool(res.get("ok", True)),
        }
    except Exception as exc:
        log.warning("vllm_prefix_cache_probe_failed exc=%s", type(exc).__name__)
        result = dict(_UNMEASURED)
    log.info(
        "vllm_prefix_cache_probe hit=%s queries_delta=%s hits_delta=%s ok=%s",
        result["hit"],
        result["queries_delta"],
        result["hits_delta"],
        result["ok"],
    )
    return result
