"""What the model folder may hold besides weights: the files Qwen publishes with the model, by content.

The model server runs the tokenizer's Python files (``trust_remote_code``), so they are part of the open code: they are public, and the hashes below
are those of the release in ``MODEL``. The weights themselves are ours and closed; a safetensors file holds numbers and no code. Anything else in
the folder (another Python file, a pickled checkpoint) stops the start.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

MODEL = "Qwen/Qwen4-35B-A3B-FP8@96ea0a8503cae69ab63ba4710bce595e50d2998e"
PUBLIC_FILES = {
    "config.json": "fd8c8182b75563f52bec557fabaa54b451dbb2a34ae80e2d641cf1c3ea51e70f",
    "configuration.json": "8fa209ef18ac53dea0c47cf8d6f4e92c907565a4971bee413c1772e314a251fa",
    "encoding_qwen4.py": "65b904c1196040fce39387469b9c94a80d005a031eef441fdcdc282f2ee50ad7",
    "generation_config.json": "fd7aeda4b1c5c23c80381ab32a06bde66a1da9a0266a3ae75eff7395c83a09fc",
    "model.safetensors.index.json": "2b2c439ee21216b63d9fb49fe214c37f527077f4b40454a34c6e87ced12c0d28",
    "preprocessor_config.json": "87f21cf5bc2c54d3932ae6f9c1a7a7bae4fa08f622a78b92242ff291f1aaad3b",
    "processing_qwen4.py": "8dc71255f89c3011b1b5ff58fc273b924c758a7cc08b80655a319d41b582bef8",
    "processor_config.json": "7d9a7834fe6f1b1510142f99002d51cef1654761976925642f08997b4dc276af",
    "qwen4_detector.py": "c2d6667ed07497bda43030ad7e5b971d5248dd36a1e95f85fa2d80c8f42c3e05",
    "tiktoken.model": "8dde380a6405e935f5de16a99eb61c824f3f814dd1ed298784c72babb7a03cdd",
    "tokenization_qwen4.py": "ce4252e2cbc736892abbb28b20270c3aa72246c42699367d926de1128e6eaa18",
    "tokenizer_config.json": "905ca410d792e6ac350c8b3047f49ea51ab5e9a2e83f054226a68cf458112d15",
    "video_preprocessor_config.json": "c84e9c5e79d3d05b7cdd19362a03d9b41cc1cc1af4c41b7ddabe399c1628a85a",
}


class ModelFolderError(RuntimeError):
    """The model folder holds something that is neither weights nor a known public file."""


def check_model_folder(folder: Path) -> None:
    for path in sorted(folder.rglob("*")):
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ModelFolderError("the model folder holds a link or a special file")
        name = path.relative_to(folder).as_posix()
        if path.is_dir() or name.endswith(".safetensors"):
            continue
        if name not in PUBLIC_FILES or hashlib.sha256(path.read_bytes()).hexdigest() != PUBLIC_FILES[name]:
            raise ModelFolderError(f"the model folder holds an unknown or changed file: {name}")
