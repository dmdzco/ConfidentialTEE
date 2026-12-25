"""The ONE Qwen 4 model-server runtime: the single place its version, pins and image digest are written.

* `Dockerfile.qwen4-runtime` is the runtime layer. It builds FROM the public upstream vLLM image pinned by
  `BASE_IMAGE_DIGEST` and installs `PINS` from `requirements.qwen4-runtime.lock`, which is generated from this file
  (`python3 qwen4_runtime.py --write-lock`) and compared with it by tests. Every wheel carries its sha256, so the build
  installs nothing that is not named here.
* `Dockerfile.tee-gen-qwen4` is built FROM this runtime image by digest (`RUNTIME_IMAGE_DIGEST`) or from a locally
  reproduced OCI layout (`repro_build.py --role worker`).
* The environment the model server runs with (`RUNTIME_ENV`) is pinned both in the image ENV and in
  `tee_platform.perimeter.vllm.MANDATORY_VLLM_ENV`.

Standard library only: release tooling and reproducible builders run as `python3 -I` without installing anything.
"""
from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass
from pathlib import Path

# A label for this set of pins. Bump it when any pin below changes; the image carries it (ENV TL_QWEN4_RUNTIME_ID) and the smoke
# step of every image built on the runtime checks it.
RUNTIME_ID = "qwen4-runtime-2026-12-19"

# The public upstream vLLM image the runtime layer starts from: Python 3.14, torch 2.14.0+cu132, CUDA 13.2 with nvcc, xgrammar 0.2.9.
# The runtime layer replaces vLLM and everything that has to move with it (see PINS); it does not replace the CUDA stack.
BASE_IMAGE_DIGEST = "sha256:63a160daa7b2c7eac713d2097c6d84d52d4ccf9a935788acdd610a563d39d286"
BASE_IMAGE = f"docker.io/vllm/vllm-openai@{BASE_IMAGE_DIGEST}"
BASE_TORCH_VERSION = "2.14.0"          # what the wheel below requires and the base image ships (as 2.14.0+cu132)

# The pinned public upstream vLLM, transformers, and FlashInfer builds.
VLLM_COMMIT = "d85892a64f90a9df1c03af975ee7010fee535c6d"
VLLM_VERSION = "0.36.0rc1.dev154+gd85892a64"
VLLM_WHEEL_INDEX = f"https://wheels.vllm.ai/{VLLM_COMMIT}/"
VLLM_WHEEL_URL = f"{VLLM_WHEEL_INDEX}vllm-0.36.0rc1.dev154%2Bgd85892a64-cp311-abi3-manylinux_2_28_x86_64.whl"
TRANSFORMERS_VERSION = "5.27.1"        # vLLM d85892a64 imports Qwen4ExpConfig, which the base image's 5.24.1 does not have
FLASHINFER_VERSION = "0.7.7"           # python, cubin and jit-cache must be the same version or vLLM compiles kernels at boot

# The environment the model server runs with, in the worker (tee_platform MANDATORY_VLLM_ENV) and in the image (ENV of the runtime
# layer). VLLM_USE_RUST_FRONTEND=0 keeps vLLM's Python HTTP frontend: the job proxy, the unix socket, the API key, the /metrics
# scrape, cache_salt and the access-log switch were built and tested on it, and the Rust frontend logs every request line and is a
# second process that inherits the API key. VLLM_DEBUG_LOG_API_SERVER_RESPONSE=false and VLLM_SERVER_DEV_MODE=0 keep response logging
# and dev endpoints off. FLASHINFER_AUTOTUNE_TIMER=cuda_event avoids CC-mode JIT autotuner compilation on egress-blocked H100 CC VMs.
RUNTIME_ENV: dict[str, str] = {
    "VLLM_USE_RUST_FRONTEND": "0",
    "VLLM_DEBUG_LOG_API_SERVER_RESPONSE": "false",
    "VLLM_SERVER_DEV_MODE": "0",
    "FLASHINFER_AUTOTUNE_TIMER": "cuda_event",
}


@dataclass(frozen=True)
class Pin:
    name: str
    version: str
    sha256: str
    url: str = ""                       # a direct wheel URL when the wheel is not on PyPI; empty: PyPI by name and version

    def requirement(self) -> str:
        head = f"{self.name} @ {self.url}" if self.url else f"{self.name}=={self.version}"
        return f"{head} \\\n    --hash=sha256:{self.sha256}"


FLASHINFER_RELEASE = f"https://github.com/flashinfer-ai/flashinfer/releases/download/v{FLASHINFER_VERSION}"

# Everything the runtime layer installs, `pip install --require-hashes --no-deps` in this order.
PINS: tuple[Pin, ...] = (
    Pin("vllm", VLLM_VERSION, "34be6eb8ebe6c0d7bcdc06c835fee87b3380e31f5fc751c236341e4add162570", VLLM_WHEEL_URL),
    Pin("transformers", TRANSFORMERS_VERSION, "fa82934c056b7cbec8f5db14b2a9ed6ea80ca9e61594f35e434ce208ed5f3ca8"),
    Pin("kernels", "0.19.3", "fbb43c7fb8a0592b744111844b8396f923ceb2883b498e336efcad0d6b6e4ad1"),
    Pin("tomlkit", "0.15.3", "a83ce6de3b648e68dd9b50aabadad749ba823eb58b1d026f3c0a283c4767a9c1"),
    Pin("huggingface_hub", "2.8.0", "e70940e7dda7b2c49d5bfe521d380501322ba9b96c33745318ffd902793c5ad6"),
    Pin("meteorjson", "3.13.0", "c8e024b2f490f69eae8cdcf7c1c6132bf832f091ff749b63e401daa60ae3312a"),
    Pin("PyNvVideoCodec", "3.0.0", "e258d25e95e5bd2ee6379ff725b7f878e79f14055d4153964a7b7b42716fe5d0"),
    Pin("flashinfer-python", FLASHINFER_VERSION, "9ff70a41185f5840157d26898638d60fd4173b960b47c43f3e6f6c4ebfc10531"),
    Pin("flashinfer-cubin", FLASHINFER_VERSION, "713a28645f6ca3a46fd7b78311a1a432aef63e80b59caf71a4c7166443be4a33",
        f"{FLASHINFER_RELEASE}/flashinfer_cubin-{FLASHINFER_VERSION}-py3-none-any.whl"),
    # The shim: 4 KB of Python (`flashinfer_jit_cache/__init__.py`). flashinfer-python reads `flashinfer_jit_cache.__version__` and
    # `get_jit_cache_providers()` when it is imported, and vLLM reads the version of this distribution; the provider wheel below is data
    # only, so without the shim the import finds a bare namespace package.
    Pin("flashinfer-jit-cache", f"{FLASHINFER_VERSION}+cu130", "7dc8f5fef8f61542f12314684107b61909dcf271e749879133d1ccd135736e9c",
        f"{FLASHINFER_RELEASE}/flashinfer_jit_cache-{FLASHINFER_VERSION}+cu130-cp39-abi3-manylinux_2_28_x86_64.whl"),
    # sm90a is the H100: its kernels are baked, so the egress-blocked VM downloads and compiles nothing.
    Pin("flashinfer-jit-cache-sm90a", f"{FLASHINFER_VERSION}+cu130", "2d484adbca8c7cc55dcffc116fca89cfc8eb02899125bad63d59dd4343b67896",
        f"{FLASHINFER_RELEASE}/flashinfer_jit_cache_sm90a-{FLASHINFER_VERSION}+cu130-cp39-abi3-manylinux_2_28_x86_64.whl"),
)

# The base image ships FlashInfer 0.7.6 kernel packs for every architecture. Remove them before installing the pinned 0.7.7 sm90a pack.
REMOVED_PACKAGES: tuple[str, ...] = (
    "flashinfer-jit-cache-sm80", "flashinfer-jit-cache-sm89", "flashinfer-jit-cache-sm90a",
    "flashinfer-jit-cache-sm100a", "flashinfer-jit-cache-sm103a", "flashinfer-jit-cache-sm120f",
)

# Production runtime image digest. Asking for the reference of an unbuilt image raises RuntimeNotBuilt.
RUNTIME_IMAGE_REPOSITORY = "us-central1-docker.pkg.dev/byblios-security-lab-261120/threadline-teegen/qwen4-runtime"
RUNTIME_IMAGE_DIGEST = "sha256:bef0110ce836d77d6904723ce7df76be5fac6ff5586477bdb203074d20f08a5e"

RUNTIME_DOCKERFILE = "tee/infra/gcp/images/Dockerfile.qwen4-runtime"
RUNTIME_LOCK = "tee/infra/gcp/images/requirements.qwen4-runtime.lock"


class RuntimeNotBuilt(RuntimeError):
    """The image has no digest in this file yet."""


def _ref(repository: str, digest: str, what: str) -> str:
    if not (digest.startswith("sha256:") and len(digest) == 71 and all(c in "0123456789abcdef" for c in digest[7:])):
        raise RuntimeNotBuilt(
            f"the {what} has no digest in qwen4_runtime.py yet: build it (release/stage_runtime.py), then write its digest there"
        )
    return f"{repository}@{digest}"


def runtime_image_ref() -> str:
    return _ref(RUNTIME_IMAGE_REPOSITORY, RUNTIME_IMAGE_DIGEST, "Qwen 4 runtime image")


def render_lock(pins: tuple[Pin, ...] = PINS, title: str = "the Qwen 4 runtime layer") -> str:
    lines = [
        f"# Generated from tee/infra/gcp/images/qwen4_runtime.py for {title}. Do not edit by hand:",
        "#   python3 tee/infra/gcp/images/qwen4_runtime.py --write-lock",
        "# Installed with: pip install --require-hashes --no-deps --only-binary=:all: -r <this file>",
    ]
    lines += [pin.requirement() for pin in pins]
    return "\n".join(lines) + "\n"


def installed_versions() -> dict[str, str]:
    """{distribution: version} an image built on the runtime must report (importlib.metadata names, normalised with '-')."""
    out = {pin.name.lower().replace("_", "-"): pin.version for pin in PINS}
    out["torch"] = BASE_TORCH_VERSION                    # the base image reports it as 2.14.0+cu132
    return out


def smoke_lines() -> list[str]:
    """Python source lines (no import of vllm or torch: that needs the GPU stack) that fail unless the image carries this runtime."""
    versions = installed_versions()
    kept = [name for name in REMOVED_PACKAGES if name.lower().replace("_", "-") not in versions]
    return [
        "import importlib.metadata as _m, os as _os",
        f"_RUNTIME = {versions!r}",
        "for _name, _want in sorted(_RUNTIME.items()):",
        "    _have = _m.version(_name)",
        "    assert _have == _want or (_name == 'torch' and _have.startswith(_want + '+')), (_name, _have, _want)",
        f"assert _os.environ.get('TL_QWEN4_RUNTIME_ID') == {RUNTIME_ID!r}, _os.environ.get('TL_QWEN4_RUNTIME_ID')",
        *(f"assert _os.environ.get({k!r}) == {v!r}, ({k!r}, _os.environ.get({k!r}))" for k, v in sorted(RUNTIME_ENV.items())),
        # flashinfer and vLLM read the shim; a namespace package from the data-only provider wheel is not enough.
        "import flashinfer_jit_cache as _fjc",
        "assert [_p.provider_id for _p in _fjc.get_jit_cache_providers()] == ['sm90a'], _fjc.get_jit_cache_providers()",
        f"for _gone in {tuple(kept)!r}:",
        "    try:",
        "        _m.version(_gone)",
        "    except _m.PackageNotFoundError:",
        "        continue",
        "    raise AssertionError('a base-image FlashInfer pack is still installed: ' + _gone)",
    ]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--write-lock", action="store_true", help="rewrite requirements.qwen4-runtime.lock from the pins above")
    args = ap.parse_args(argv)
    if not args.write_lock:
        ap.print_help()
        return 0
    root = Path(__file__).resolve().parents[4]          # consumer/threadline
    (root / RUNTIME_LOCK).write_text(render_lock(PINS), encoding="utf-8")
    print(f"wrote {RUNTIME_LOCK}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
