"""More checks of the one-runtime image: the accepted server flags and the runtime's own self-check."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from tee_platform.perimeter import vllm as plat_vllm

TEE_DIR = Path(__file__).resolve().parents[2]
IMAGES = TEE_DIR / "infra" / "gcp" / "images"
FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _runtime():
    import importlib.util

    spec = importlib.util.spec_from_file_location("qwen4_runtime_extra", IMAGES / "qwen4_runtime.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["qwen4_runtime_extra"] = module
    spec.loader.exec_module(module)
    return module


def _norm(name: str) -> str:
    return name.lower().replace("_", "-")


def test_the_flashinfer_jit_cache_shim_that_flashinfer_and_vllm_read_is_installed_and_not_removed():
    """FlashInfer 0.7.7 reads `flashinfer_jit_cache.__version__` and `get_jit_cache_providers()`, and vLLM reads the version of the distribution
    `flashinfer-jit-cache`; both live in the 4 KB SHIM wheel. The sm90a wheel is a data-only provider with no `flashinfer_jit_cache/__init__.py`.
    The runtime removes the shim and installs the provider alone, so `import flashinfer_jit_cache` finds a bare namespace package, flashinfer's
    import dies on `__version__` (not a RuntimeError, so not caught) or silently loses the AOT kernels, and the egress-blocked VM compiles or
    downloads them. The shim must be pinned (sha256 in the fixture), it must not be uninstalled afterwards, and the smoke must not demand its absence."""
    rt = _runtime()
    facts = json.loads((FIXTURES / "flashinfer_0_7_7_jit_cache_wheels.json").read_text(encoding="utf-8"))
    shipped = {facts["shim"]["distribution"]: set(facts["shim"]["python_files"]),
               facts["provider_sm90a"]["distribution"]: set(facts["provider_sm90a"]["python_files"])}
    installed_by_pins = {_norm(pin.name) for pin in rt.PINS}
    assert _norm("flashinfer-jit-cache-sm90a") in installed_by_pins, "the H100 provider is no longer pinned"
    providers_of_init = [d for d in installed_by_pins if "flashinfer_jit_cache/__init__.py" in shipped.get(d, set())]
    assert providers_of_init, (
        "no pinned distribution ships flashinfer_jit_cache/__init__.py: pin the shim `flashinfer-jit-cache` at "
        f"{facts['shim']['version']} (sha256 {facts['shim']['sha256_x86_64']}), which flashinfer and vLLM read")
    # What remains installed after the layer's uninstall step and the lock: the shim must be among it, at the flashinfer version.
    assert _norm("flashinfer-jit-cache") not in {_norm(p) for p in rt.REMOVED_PACKAGES} or _norm("flashinfer-jit-cache") in installed_by_pins
    versions = rt.installed_versions()
    assert versions.get("flashinfer-jit-cache", "").split("+")[0] == rt.FLASHINFER_VERSION, versions
    smoke = "\n".join(rt.smoke_lines())
    assert "'flashinfer-jit-cache'," not in smoke.split("for _gone in", 1)[1], "the smoke step demands that the shim is absent"


@pytest.mark.parametrize("name,value", [("VLLM_DEBUG_LOG_API_SERVER_RESPONSE", "true"), ("VLLM_SERVER_DEV_MODE", "1")])
def test_a_parent_environment_cannot_turn_on_response_logging_or_the_dev_server_of_the_pinned_vllm(name, value):
    """vLLM d85892a64 logs every API response (generated text) when VLLM_DEBUG_LOG_API_SERVER_RESPONSE=true, independent of
    --no-enable-log-requests, and VLLM_SERVER_DEV_MODE=1 turns on log_error_stack and the dev endpoints. The child env is the parent's plus
    MANDATORY_VLLM_ENV, so either must be pinned off or removed."""
    for api_key in (None, "k" * 24):
        child = plat_vllm.build_vllm_env({name: value, "PATH": "/usr/bin"}, api_key=api_key)
        assert child.get(name, "0").lower() in {"", "0", "false", "no"}, f"{name} reaches the model server as {child.get(name)!r}"


def test_the_hardened_exec_shim_imports_nothing_the_vllm_wheel_pins_from_the_perimeter_lock():
    """The shim imports tee_platform.perimeter.vllm from the perimeter lock and only then drops the lock. Anything the vLLM wheel pins
    (fastapi < 0.137, starlette, pydantic, uvicorn, anyio) that was imported before the drop stays at the lock's version for the whole server."""
    code = (
        "import sys; import tee_platform.perimeter.vllm; "
        "bad = sorted(m for m in ('fastapi', 'starlette', 'pydantic', 'pydantic_core', 'uvicorn', 'anyio', 'typing_extensions') if m in sys.modules); "
        "print(bad)"
    )
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True, env={**__import__("os").environ}).stdout.strip()
    assert out == "[]", out
