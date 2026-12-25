"""Phase 2a: the hardened local vLLM launcher.

Thin Threadline wrapper delegating vLLM command construction, offline environment
sanitization, process hardening, and ``execvpe`` launch to
``tee_platform.perimeter.vllm`` and ``tee_platform.core.contracts.VLLMLaunchSpec``.
"""
from __future__ import annotations

import argparse
import os
import sys
from dataclasses import dataclass, field
from typing import Mapping, Sequence

from tee_platform.core.contracts import VLLMLaunchSpec
from tee_platform.perimeter.vllm import (
    MANDATORY_VLLM_ENV as MANDATORY_ENV,
    VLLMConfigError,
    build_vllm_command as _platform_build_vllm_command,
    build_vllm_env,
    launch_vllm as _platform_launch_vllm,
    spawn_vllm_process as _platform_spawn_vllm_process,
    validate_vllm_launch_spec,
)

from .serving import QWEN4_SERVING

DEFAULT_UDS_PATH = "/dev/shm/vllm.sock"
DEFAULT_MODEL_PATH = "/opt/threadline/models/google/gemma-4-26b-a4b-it-fp8"
DEFAULT_SERVED_MODEL_NAME = "google/gemma-4-26b-a4b-it"
DEFAULT_DTYPE = "bfloat16"
DEFAULT_MAX_MODEL_LEN = 40960
DEFAULT_MAX_NUM_SEQS = 32
DEFAULT_GPU_MEMORY_UTILIZATION = 0.90
DEFAULT_PREFIX_CACHING_HASH_ALGO = "sha256"
DEFAULT_REASONING_PARSER = "gemma4"
DEFAULT_STRUCTURED_OUTPUTS_CONFIG = '{"backend":"xgrammar","disable_any_whitespace":true}'
DEFAULT_QWEN4_MODEL_PATH = "/opt/threadline/models/qwen4-35b-a3b-fp8"
class LauncherConfigError(VLLMConfigError):
    """Invalid or unsafe vLLM launcher configuration."""


@dataclass(frozen=True)
class VLLMLaunchConfig:
    model_path: str = DEFAULT_MODEL_PATH
    served_model_name: str = DEFAULT_SERVED_MODEL_NAME
    uds_path: str | None = DEFAULT_UDS_PATH
    loopback_host: str | None = None
    loopback_port: int = 8000
    dtype: str | None = DEFAULT_DTYPE
    quantization: str | None = "fp8"
    kv_cache_dtype: str = "fp8"
    structured_outputs_config: str = DEFAULT_STRUCTURED_OUTPUTS_CONFIG
    generation_config: str | None = "vllm"
    trust_remote_code: bool = False
    attention_indexer_kv_dtype: str | None = None
    speculative_config: str | None = None
    lora_modules: tuple[tuple[str, str], ...] = ()
    max_lora_rank: int = 16
    max_model_len: int = DEFAULT_MAX_MODEL_LEN
    max_num_seqs: int = DEFAULT_MAX_NUM_SEQS
    max_num_batched_tokens: int | None = None
    enable_chunked_prefill: bool = False
    gpu_memory_utilization: float = DEFAULT_GPU_MEMORY_UTILIZATION
    enable_prefix_caching: bool = True
    prefix_caching_hash_algo: str = DEFAULT_PREFIX_CACHING_HASH_ALGO
    reasoning_parser: str = DEFAULT_REASONING_PARSER
    language_model_only: bool = True
    vllm_executable: str = "vllm"
    extra_args: tuple[str, ...] = ()
    disable_uvicorn_access_log: bool = False
    api_key: str | None = field(default=None, repr=False)

    @classmethod
    def for_qwen4_multilora(
        cls,
        *,
        base_model_path: str,
        adapters: Mapping[str, str] | None = None,
        uds_path: str | None = DEFAULT_UDS_PATH,
        loopback_host: str | None = None,
        loopback_port: int = 8000,
        vllm_executable: str = "vllm",
        enable_prefix_caching: bool | None = None,
        max_num_seqs: int | None = None,
        max_model_len: int | None = None,
        disable_uvicorn_access_log: bool = False,
        api_key: str | None = None,
    ) -> "VLLMLaunchConfig":
        """Build the hardened Qwen4 launch config, with ``adapters`` (name to folder) or none for merged weights.

        Without adapters vLLM gets no ``--enable-lora``. Every server value is from ``gen_perimeter.serving``, which a test in the
        closed repository holds to the recipe."""
        serving = QWEN4_SERVING
        eff_max_len = int(serving["max_model_len"] if max_model_len is None else max_model_len)
        return cls(
            model_path=base_model_path,
            served_model_name=str(serving["served_model_name"]),
            uds_path=uds_path,
            loopback_host=loopback_host,
            loopback_port=loopback_port,
            dtype=None,
            quantization=None,
            kv_cache_dtype=str(serving["kv_cache_dtype"]),
            structured_outputs_config=str(serving["structured_outputs_config"]),
            generation_config=None,
            trust_remote_code=bool(serving["trust_remote_code"]),
            attention_indexer_kv_dtype=str(serving["attention_indexer_kv_dtype"]),
            speculative_config=str(serving["speculative_config"]),
            lora_modules=tuple((adapters or {}).items()),
            max_lora_rank=int(serving["max_lora_rank"]),
            max_model_len=eff_max_len,
            max_num_seqs=int(max_num_seqs if max_num_seqs is not None else serving["max_num_seqs"]),
            max_num_batched_tokens=int(serving["max_num_batched_tokens"]) if serving.get("max_num_batched_tokens") is not None else None,
            enable_chunked_prefill=bool(serving.get("enable_chunked_prefill", False)),
            gpu_memory_utilization=float(serving["gpu_memory_utilization"]),
            enable_prefix_caching=bool(serving["enable_prefix_caching"] if enable_prefix_caching is None else enable_prefix_caching),
            prefix_caching_hash_algo=DEFAULT_PREFIX_CACHING_HASH_ALGO,
            reasoning_parser=str(serving["reasoning_parser"]),
            language_model_only=bool(serving["language_model_only"]),
            vllm_executable=vllm_executable,
            disable_uvicorn_access_log=disable_uvicorn_access_log,
            api_key=api_key,
        )

    def to_launch_spec(self) -> VLLMLaunchSpec:
        """Convert to a platform ``VLLMLaunchSpec``."""
        return VLLMLaunchSpec(
            model_path=self.model_path,
            served_model_name=self.served_model_name,
            uds_path=self.uds_path,
            loopback_host=self.loopback_host,
            loopback_port=self.loopback_port,
            dtype=self.dtype,
            quantization=self.quantization,
            kv_cache_dtype=self.kv_cache_dtype,
            attention_indexer_kv_dtype=self.attention_indexer_kv_dtype,
            speculative_config=self.speculative_config,
            structured_outputs_config=self.structured_outputs_config,
            generation_config=self.generation_config,
            trust_remote_code=self.trust_remote_code,
            lora_modules=self.lora_modules,
            max_lora_rank=self.max_lora_rank,
            max_model_len=self.max_model_len,
            max_num_seqs=self.max_num_seqs,
            max_num_batched_tokens=self.max_num_batched_tokens,
            enable_chunked_prefill=self.enable_chunked_prefill,
            gpu_memory_utilization=self.gpu_memory_utilization,
            enable_prefix_caching=self.enable_prefix_caching,
            prefix_caching_hash_algo=self.prefix_caching_hash_algo,
            reasoning_parser=self.reasoning_parser,
            language_model_only=self.language_model_only,
            vllm_executable=self.vllm_executable,
            extra_args=self.extra_args,
            disable_uvicorn_access_log=self.disable_uvicorn_access_log,
            api_key=self.api_key,
        )

    def validate(self) -> None:
        if self.max_model_len < 1024:
            raise LauncherConfigError("max_model_len must be >= 1024")
        if not (0.1 <= self.gpu_memory_utilization <= 0.95):
            raise LauncherConfigError("gpu_memory_utilization must be in [0.1, 0.95]")
        if not self.reasoning_parser or "\x00" in self.reasoning_parser:
            raise LauncherConfigError("reasoning_parser must be non-empty")
        try:
            validate_vllm_launch_spec(self.to_launch_spec())
        except VLLMConfigError as exc:
            raise LauncherConfigError(str(exc)) from None


def build_vllm_command(cfg: VLLMLaunchConfig) -> list[str]:
    """Build the argv list for hardened local vLLM serving."""
    cfg.validate()
    try:
        return _platform_build_vllm_command(cfg.to_launch_spec())
    except VLLMConfigError as exc:
        raise LauncherConfigError(str(exc)) from None


def spawn_vllm_process(
    cfg: VLLMLaunchConfig,
    *,
    log_path,
    base_env: Mapping[str, str] | None = None,
    api_key: str | None = None,
    disable_uvicorn_access_log: bool | None = None,
    max_log_bytes: int | None = None,
):
    """Validate config and spawn vLLM in an isolated hardened session."""
    cfg.validate()
    try:
        return _platform_spawn_vllm_process(
            cfg.to_launch_spec(),
            log_path=log_path,
            base_env=base_env,
            api_key=api_key,
            disable_uvicorn_access_log=disable_uvicorn_access_log,
            max_log_bytes=max_log_bytes,
        )
    except VLLMConfigError as exc:
        raise LauncherConfigError(str(exc)) from None


def launch_vllm(
    cfg: VLLMLaunchConfig,
    *,
    fail_closed_hardening: bool = True,
    exec_fn=os.execvpe,
) -> None:
    """Harden the process and replace it with ``vllm`` via ``execvpe``."""
    cfg.validate()
    _platform_launch_vllm(
        cfg.to_launch_spec(),
        fail_closed_hardening=fail_closed_hardening,
        exec_fn=exec_fn,
    )


def _parse_args(argv: Sequence[str] | None = None) -> VLLMLaunchConfig:
    parser = argparse.ArgumentParser(description="Hardened local vLLM launcher")
    parser.add_argument("--model-path", default=os.environ.get("TEEGEN_MODEL_PATH", DEFAULT_MODEL_PATH))
    parser.add_argument("--served-model-name", default=os.environ.get("TEEGEN_MODEL_NAME", DEFAULT_SERVED_MODEL_NAME))
    parser.add_argument("--uds", default=os.environ.get("TEEGEN_VLLM_UDS", DEFAULT_UDS_PATH))
    parser.add_argument("--loopback-host", default=None, help="Local-dev only: 127.0.0.1")
    parser.add_argument("--loopback-port", type=int, default=8000)
    parser.add_argument("--dtype", default=DEFAULT_DTYPE)
    parser.add_argument("--max-model-len", type=int, default=DEFAULT_MAX_MODEL_LEN)
    parser.add_argument("--max-num-seqs", type=int, default=DEFAULT_MAX_NUM_SEQS)
    parser.add_argument("--gpu-memory-utilization", type=float, default=DEFAULT_GPU_MEMORY_UTILIZATION)
    parser.add_argument(
        "--enable-prefix-caching",
        action=argparse.BooleanOptionalAction,
        default=True,
    )
    parser.add_argument("--prefix-caching-hash-algo", default=DEFAULT_PREFIX_CACHING_HASH_ALGO)
    parser.add_argument("--reasoning-parser", default=DEFAULT_REASONING_PARSER)
    parser.add_argument(
        "--language-model-only",
        action=argparse.BooleanOptionalAction,
        default=True,
    )
    parser.add_argument("--vllm-bin", default="vllm")
    args = parser.parse_args(argv)
    uds = None if args.loopback_host else args.uds
    return VLLMLaunchConfig(
        model_path=args.model_path,
        served_model_name=args.served_model_name,
        uds_path=uds,
        loopback_host=args.loopback_host,
        loopback_port=args.loopback_port,
        dtype=args.dtype,
        max_model_len=args.max_model_len,
        max_num_seqs=args.max_num_seqs,
        gpu_memory_utilization=args.gpu_memory_utilization,
        enable_prefix_caching=args.enable_prefix_caching,
        prefix_caching_hash_algo=args.prefix_caching_hash_algo,
        reasoning_parser=args.reasoning_parser,
        language_model_only=args.language_model_only,
        vllm_executable=args.vllm_bin,
    )


def main(argv: Sequence[str] | None = None) -> None:
    _parse_args(argv)
    raise LauncherConfigError("unjailed vllm_launcher CLI removed; launch via jailed batch_supervisor")


if __name__ == "__main__":
    main(sys.argv[1:])
