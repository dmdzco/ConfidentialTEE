"""Stable contracts separating the TEE platform from model specs and workload plugins."""
from __future__ import annotations

import importlib
import importlib.metadata
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Protocol, runtime_checkable

PROTOCOL_VERSION = "tee-batch-platform/v1"

# An explicit policy in both the tenant signature and the broker identity.
# The broker ships independently, so the two wire codecs are tested together.
ROLLING_GRANT_MODE = "shared_tee_rolling_4x16_v1"
ROLLING_BROKER_MODE = "opt_in_shared_tee_rolling_4x16_v1"
ROLLING_SLOTS = 4
ROLLING_MEMBERS = 16


@dataclass(frozen=True)
class VLLMLaunchSpec:
    """Declarative vLLM server configuration produced by any ``ModelSpec``."""

    model_path: str
    served_model_name: str
    uds_path: str | None = "/dev/shm/vllm.sock"
    loopback_host: str | None = None
    loopback_port: int = 8000
    dtype: str | None = "bfloat16"
    quantization: str | None = "fp8"
    kv_cache_dtype: str = "auto"
    attention_indexer_kv_dtype: str | None = None
    speculative_config: str | None = None
    structured_outputs_config: str = '{"backend":"xgrammar","disable_any_whitespace":true}'
    generation_config: str | None = "vllm"
    trust_remote_code: bool = False
    lora_modules: tuple[tuple[str, str], ...] = ()
    max_lora_rank: int = 16
    max_model_len: int = 40960
    max_num_seqs: int = 64
    max_num_batched_tokens: int | None = None
    enable_chunked_prefill: bool = False
    gpu_memory_utilization: float = 0.90
    enable_prefix_caching: bool = True
    prefix_caching_hash_algo: str = "sha256"
    reasoning_parser: str | None = None
    language_model_only: bool = True
    vllm_executable: str = "vllm"
    extra_args: tuple[str, ...] = ()
    disable_uvicorn_access_log: bool = False
    api_key: str | None = field(default=None, repr=False)


@runtime_checkable
class ModelSpec(Protocol):
    """Contract of a model package: a ``tee_platform.models`` entry point, or a ``module:Attr`` reference."""

    model_family: str
    served_model_name: str
    weights_hash: str | None

    def launch_spec(
        self,
        weights_dir: Path,
        *,
        uds_path: str | None,
        loopback_host: str | None = None,
        loopback_port: int = 8000,
        enable_prefix_caching: bool = True,
        max_num_seqs: int = 64,
    ) -> VLLMLaunchSpec:
        """Return vLLM CLI launch specification for the baked weights at ``weights_dir``."""

    def smoke_model_names(self, weights_dir: Path) -> tuple[str, ...]:
        """Return model/adapter names that must pass pre-flight structured JSON smoke checks."""

    def build_chat_body(
        self,
        request: Mapping[str, Any],
        *,
        max_tokens_override: int | None = None,
    ) -> dict[str, Any]:
        """Build an OpenAI ``/v1/chat/completions`` JSON request body from a stage request."""

    def post_process_response(
        self,
        request: Mapping[str, Any],
        response: dict[str, Any],
        *,
        transport_post: Callable[[dict[str, Any]], dict[str, Any]],
    ) -> dict[str, Any]:
        """Optionally audit or refine ``response`` (e.g. a verification pass with an optional extra adapter)."""


@dataclass(frozen=True)
class ArtifactSchema:
    """Declares which encrypted output members a workload plugin emits."""

    required_members: tuple[str, ...]
    optional_members: tuple[str, ...] = ("telemetry.json",)
    state_member: str | None = None
    manifest_schema_version: str = "tee-platform-manifest-v1"
    telemetry_schema_version: str = "tee-platform-telemetry-v1"

    def all_allowed_members(self) -> tuple[str, ...]:
        """Return deduplicated required + manifest + optional member names."""
        ordered: list[str] = []
        for name in (*self.required_members, "manifest.json", *self.optional_members):
            if name not in ordered:
                ordered.append(name)
        return tuple(ordered)


@dataclass(frozen=True)
class JobExecutionContext:
    """Isolated runtime context passed to a ``WorkloadPlugin`` per decrypted job."""

    job_id: str
    tenant_id: str
    seq: int
    prev_manifest_hash: str | None
    workers: int
    in_dir: Path
    work_dir: Path
    out_dir: Path
    vllm_uds_path: str
    model_spec: ModelSpec
    weights_dir: Path


@runtime_checkable
class WorkloadPlugin(Protocol):
    """Contract of a workload package: a ``tee_platform.workloads`` entry point, or a ``module:Attr`` reference."""

    name: str
    artifact_schema: ArtifactSchema

    def run_job(self, ctx: JobExecutionContext) -> Path:
        """Execute isolated workload and return output directory containing sealed members."""


def _load_object_from_ref(ref: str, *, extra_kwargs: Mapping[str, Any] | None = None) -> Any:
    module_name, sep, attr_name = ref.partition(":")
    if not sep or not module_name or not attr_name:
        raise ValueError(f"Expected 'module.path:ClassName' plugin reference, got {ref!r}")
    mod = importlib.import_module(module_name)
    obj = getattr(mod, attr_name)
    if callable(obj):
        return obj(**(extra_kwargs or {}))
    return obj


def _load_via_entry_point(group: str, name: str, *, extra_kwargs: Mapping[str, Any] | None = None) -> Any:
    eps = importlib.metadata.entry_points()
    matched = eps.select(group=group, name=name)
    for ep in matched:
        loaded = ep.load()
        if callable(loaded):
            return loaded(**(extra_kwargs or {}))
        return loaded
    raise LookupError(f"No entry point {name!r} registered in group {group!r}")


def load_workload_plugin(spec: str) -> WorkloadPlugin:
    """Resolve a ``WorkloadPlugin`` by ``tee_platform.workloads`` entry point or ``mod:Attr``."""
    raw = spec.strip()
    if not raw:
        raise ValueError("workload plugin spec must be non-empty")
    plugin = _load_object_from_ref(raw) if ":" in raw else _load_via_entry_point("tee_platform.workloads", raw)
    if not isinstance(plugin, WorkloadPlugin):
        raise TypeError(f"Loaded object {plugin!r} does not satisfy WorkloadPlugin")
    return plugin


def load_model_spec(spec: str, *, config_path: Path | None = None) -> ModelSpec:
    """Resolve a ``ModelSpec`` by entry point, ``mod:Attr``, or JSON config file path."""
    raw = spec.strip()
    if config_path is not None:
        cfg_doc = json.loads(Path(config_path).read_text(encoding="utf-8"))
        if not raw and isinstance(cfg_doc, dict):
            raw = str(cfg_doc.get("model_spec") or "generic-vllm")
        kwargs = {"config": cfg_doc}
    elif raw.endswith(".json") and Path(raw).is_file():
        cfg_doc = json.loads(Path(raw).read_text(encoding="utf-8"))
        raw = str(cfg_doc.get("model_spec") or "generic-vllm")
        kwargs = {"config": cfg_doc}
    else:
        kwargs = {}

    if not raw:
        raise ValueError("model spec must be non-empty")
    model = (
        _load_object_from_ref(raw, extra_kwargs=kwargs)
        if ":" in raw
        else _load_via_entry_point("tee_platform.models", raw, extra_kwargs=kwargs)
    )
    if not isinstance(model, ModelSpec):
        raise TypeError(f"Loaded object {model!r} does not satisfy ModelSpec")
    return model
