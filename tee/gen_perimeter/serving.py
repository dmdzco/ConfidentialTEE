"""How the model server is started for the Qwen4 model, and the first question it must answer: public, because the supervisor starts it and the supervisor is public.

The closed recipe states the same values and is not published. The supervisor holds
keys, so it must not import it: these are the supervisor's own, and a test in the closed repository fails when the two differ in any value.
"""
from __future__ import annotations

import json
from typing import Any

import httpx

QWEN4_SERVING: dict[str, object] = {
    "served_model_name": "qwen4-r1-fp8",
    "max_model_len": 65536,
    "gpu_memory_utilization": 0.92,
    "max_num_seqs": 128,
    "max_num_batched_tokens": 16384,
    "enable_chunked_prefill": True,
    "kv_cache_dtype": "fp8",
    "attention_indexer_kv_dtype": "fp8",
    "speculative_config": '{"method":"mtp","num_speculative_tokens":2,"index_share_for_mtp_iteration":true}',
    "language_model_only": True,
    "structured_outputs_config": '{"backend":"xgrammar","disable_any_whitespace":false}',
    "enable_prefix_caching": True,
    "reasoning_parser": "qwen4",
    "max_lora_rank": 16,
    "trust_remote_code": True,
}

SMOKE_TIMEOUT_SECONDS = 900.0


class SmokeError(RuntimeError):
    """The model server started but does not answer as it must."""


def run_structured_smoke(
    *,
    model: str,
    uds_path: str,
    api_key: str | None = None,
    is_qwen4: bool = True,
    http_transport: httpx.BaseTransport | None = None,
) -> None:
    """Fail fast before any key exists if the model server rejects a strict JSON schema request for ``model``."""
    body: dict[str, Any] = {
        "model": model,
        "messages": [
            {"role": "system", "content": "Reply with JSON matching the schema."},
            {"role": "user", "content": "Respond with ok=true."},
        ],
        "max_tokens": 512,
        "temperature": 0.0,
        "repetition_penalty": 1.0,
        "stream": False,
        "chat_template_kwargs": {"enable_thinking": False},
        "response_format": {
            "type": "json_schema",
            "json_schema": {
                "name": "health_smoke",
                "strict": True,
                "schema": {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"], "additionalProperties": False},
            },
        },
    }
    if not is_qwen4:
        body["frequency_penalty"] = 0.0
    try:
        with httpx.Client(
            base_url="http://localhost",
            transport=http_transport or httpx.HTTPTransport(uds=uds_path),
            timeout=SMOKE_TIMEOUT_SECONDS,
            trust_env=False,
            headers={"Authorization": f"Bearer {api_key}"} if api_key else None,
        ) as client:
            reply = client.post("/v1/chat/completions", json=body)
            reply.raise_for_status()
            parsed = json.loads(reply.json()["choices"][0]["message"]["content"])
    except Exception:
        raise SmokeError("vllm structured output smoke test failed") from None
    if not (isinstance(parsed, dict) and set(parsed) == {"ok"} and isinstance(parsed["ok"], bool)):         # the shape is the test, not the value
        raise SmokeError("vllm structured output smoke test failed")
