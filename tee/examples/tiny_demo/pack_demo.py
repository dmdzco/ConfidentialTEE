"""Pack the demo box into ``closed-code.tar`` and pin it, with the weights, in ``closed-pins.json``.

    python3 -m tee.examples.tiny_demo.pack_demo --out-dir DIR [--weights-dir DIR | --stub-weights]

The formats are those of a production release: a deterministic uncompressed USTAR archive of ``.py`` files (``ustar-py-v1``) and a list of
weight files, each with its SHA-256 and size (``files-v1``). The same input gives the same bytes on every machine.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import io
import json
import os
import re
import stat
import struct
import sys
import tarfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from tee_platform.core.hardening import directory_digest_sha256, hash_file_sha256

DEFAULT_DEMO_BOX_DIR = Path(__file__).resolve().parent / "demo_closed_box"
PINS_SCHEMA = "threadline-closed-pins-v1"
CODE_FORMAT, WEIGHTS_FORMAT = "ustar-py-v1", "files-v1"
PACKAGE = "closed_box"
ENTRYPOINT = f"{PACKAGE}.entry:run_boxed_job"
CODE_FILENAME, PINS_FILENAME = "closed-code.tar", "closed-pins.json"
MAX_CODE_BYTES = 32 * 1024 * 1024
MAX_WEIGHT_FILES = 256
STUB_MODEL_NAME = "tiny-demo-llm"

_HEX64 = re.compile(r"[0-9a-f]{64}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_CODE_PATH = re.compile(rf"{PACKAGE}/([A-Za-z_][A-Za-z0-9_]*/)*[A-Za-z_][A-Za-z0-9_]*\.py")
_WEIGHT_PATH = re.compile(r"base(/(?!\.{1,2}(/|$))[A-Za-z0-9._-]+){1,7}")


class PackError(RuntimeError):
    """The demo artifacts cannot be packed, or do not match their pins."""


# ---- Closed code ----------------------------------------------------------

def _code_files(source_dir: Path) -> dict[str, bytes]:
    files = {}
    for path in sorted(source_dir.rglob("*.py")):
        if path.is_symlink() or not path.is_file():
            raise PackError(f"not a regular file: {path.name}")
        name = f"{PACKAGE}/{path.relative_to(source_dir).as_posix()}"
        if not _CODE_PATH.fullmatch(name):
            raise PackError(f"not a plain module path: {name}")
        files[name] = path.read_bytes()
    if not {f"{PACKAGE}/__init__.py", f"{PACKAGE}/entry.py"} <= set(files):
        raise PackError("the box needs __init__.py and entry.py")
    return files


def _tar_bytes(files: Mapping[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name in sorted(files):
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(files[name]), 0o644, 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            tar.addfile(info, io.BytesIO(files[name]))
    return buffer.getvalue()


def pack_demo_closed_code(output_tar: Path, source_dir: Path = DEFAULT_DEMO_BOX_DIR) -> dict[str, Any]:
    """Write the archive and describe it. The source is read and packed twice, and both archives must be the same bytes."""
    files = _code_files(Path(source_dir))
    raw = _tar_bytes(files)
    if raw != _tar_bytes(_code_files(Path(source_dir))):
        raise PackError("two builds of the archive differ")
    if len(raw) > MAX_CODE_BYTES:
        raise PackError("the archive is too large")
    output_tar = Path(output_tar)
    output_tar.parent.mkdir(parents=True, exist_ok=True)
    output_tar.write_bytes(raw)
    return {
        "format": CODE_FORMAT, "sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw), "entrypoint": ENTRYPOINT,
        "files": [{"path": name, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)} for name, data in sorted(files.items())],
    }


def unpack_closed_code(archive: Path, dest: Path, *, sha256: str, size: int) -> list[Path]:
    """Read the archive once, check those bytes against the pin, and only then parse them. Takes plain ``.py`` files of the box only."""
    with os.fdopen(os.open(archive, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC), "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise PackError("closed-code.tar is not a regular file")
        raw = f.read(size + 1)
    if len(raw) != size or not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), sha256):
        raise PackError("closed-code.tar does not match its pin")
    written: list[Path] = []
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tar:
        for member in tar:
            if member.type != tarfile.REGTYPE or member.pax_headers or not _CODE_PATH.fullmatch(member.name):
                raise PackError("closed-code.tar holds something other than the box's .py files")
            source = tar.extractfile(member)
            assert source is not None
            target = dest / member.name
            target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            with open(target, "xb") as out:                       # x: a name that comes twice is refused
                out.write(source.read())
            written.append(target)
    return written


# ---- Weights and pins -----------------------------------------------------

def create_stub_weights(weights_dir: Path, served_model_name: str = STUB_MODEL_NAME) -> Path:
    """A few fixed bytes in the shape of a model folder, so that the local demo has something to hash. No model can run from them."""
    base = Path(weights_dir) / "base"
    base.mkdir(parents=True, exist_ok=True)
    config = {"architectures": ["TinyDemoStub"], "model_type": "tiny_demo_stub", "served_model_name": served_model_name}
    (base / "config.json").write_text(json.dumps(config, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    header = json.dumps({"stub": {"dtype": "U8", "shape": [16], "data_offsets": [0, 16]}}, separators=(",", ":")).encode("ascii")
    (base / "model.safetensors").write_bytes(struct.pack("<Q", len(header)) + header + bytes(range(16)))
    return Path(weights_dir)


def _weight_files(weights_dir: Path) -> list[dict[str, Any]]:
    """Every file of the folder. ``weights_hash`` covers the whole folder, so a file that the list could not name is refused."""
    if not (weights_dir / "base").is_dir():
        raise PackError("the weights folder has no base/ folder")
    files = []
    for path in weights_dir.rglob("*"):
        name = path.relative_to(weights_dir).as_posix()
        if path.is_symlink():
            raise PackError(f"the weights folder holds a symlink: {name}")
        if path.is_dir():
            continue
        if not path.is_file() or not _WEIGHT_PATH.fullmatch(name):
            raise PackError(f"not a weights file under base/: {name}")
        if path.stat().st_size == 0:
            raise PackError(f"empty file: {name} (a download tool may have left a .cache folder: remove it)")
        files.append({"path": name, "sha256": hash_file_sha256(path), "size": path.stat().st_size})
    if not 0 < len(files) <= MAX_WEIGHT_FILES:
        raise PackError(f"the weights folder must hold 1 to {MAX_WEIGHT_FILES} files")
    return sorted(files, key=lambda f: f["path"])


def _refuse_forbidden(node: Any) -> None:
    if isinstance(node, Mapping):
        if "image_digest" in node:
            raise PackError("closed-pins.json must not name an image digest")
        node = [*node.keys(), *node.values()]
    if isinstance(node, str) and "gs://" in node.lower():
        raise PackError("closed-pins.json must not hold a storage address")
    if isinstance(node, list):
        for value in node:
            _refuse_forbidden(value)


def check_closed_pins(doc: Any) -> dict[str, Any]:
    """Refuse a manifest that does not have the shape this demo writes."""
    def need(ok: Any, what: str) -> None:
        if not ok:
            raise PackError(f"closed-pins.json: {what}")

    def pinned(entry: Any) -> bool:
        return isinstance(entry, dict) and bool(_HEX64.fullmatch(str(entry.get("sha256")))) and type(entry.get("size")) is int and entry["size"] > 0

    _refuse_forbidden(doc)
    need(isinstance(doc, dict) and doc.get("schema") == PINS_SCHEMA, "unknown schema")
    need(all(isinstance(doc.get(k), str) and doc[k].strip() for k in ("model_family", "served_model_name")), "the model has no name")
    need(type(doc.get("unified_0lora")) is bool, "unified_0lora is not true or false")
    need(_DIGEST.fullmatch(str(doc.get("weights_hash"))), "weights_hash is not a digest")
    code, weights = doc.get("closed_code"), doc.get("weights")
    need(pinned(code) and code.get("format") == CODE_FORMAT and code["size"] <= MAX_CODE_BYTES, "closed_code is not valid")
    need(code.get("entrypoint") == ENTRYPOINT, "unknown entrypoint")
    need(isinstance(weights, dict) and weights.get("format") == WEIGHTS_FORMAT, "unknown weights format")
    need(weights.get("weights_hash") == doc["weights_hash"], "the two weights hashes differ")
    files = weights.get("files")
    need(isinstance(files, list) and files and all(pinned(f) and _WEIGHT_PATH.fullmatch(str(f.get("path"))) for f in files), "a weights file is not valid")
    need(len({f["path"] for f in files}) == len(files), "a weights file is listed twice")
    return doc


def build_demo_closed_pins(
    *,
    closed_code_tar: Path,
    weights_dir: Path,
    output_pins: Path,
    model_family: str = "demo_tiny_llm",
    served_model_name: str = STUB_MODEL_NAME,
    unified_0lora: bool = True,
) -> dict[str, Any]:
    """Hash the archive and every weights file, and write ``closed-pins.json``."""
    code = Path(closed_code_tar).read_bytes()
    files = _weight_files(Path(weights_dir))
    weights_hash = directory_digest_sha256(Path(weights_dir))
    pins = check_closed_pins({
        "schema": PINS_SCHEMA,
        "model_family": model_family,
        "served_model_name": served_model_name,
        "unified_0lora": unified_0lora,
        "weights_hash": weights_hash,
        "closed_code": {"format": CODE_FORMAT, "sha256": hashlib.sha256(code).hexdigest(), "size": len(code), "entrypoint": ENTRYPOINT},
        "weights": {"format": WEIGHTS_FORMAT, "weights_hash": weights_hash, "files": files},
    })
    output_pins = Path(output_pins)
    output_pins.parent.mkdir(parents=True, exist_ok=True)
    output_pins.write_text(json.dumps(pins, indent=2) + "\n", encoding="utf-8")
    return pins


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pack_demo", description="Pack the demo box and write its closed-pins.json.")
    parser.add_argument("--out-dir", type=Path, required=True, help=f"receives {CODE_FILENAME} and {PINS_FILENAME}")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--weights-dir", type=Path, help="a folder that holds the model under base/")
    source.add_argument("--stub-weights", action="store_true", help="write stub weights to OUT_DIR/weights and pin those (the default)")
    parser.add_argument("--served-model-name", default=STUB_MODEL_NAME)
    args = parser.parse_args(argv)
    try:
        code = pack_demo_closed_code(args.out_dir / CODE_FILENAME)
        weights_dir = args.weights_dir or create_stub_weights(args.out_dir / "weights", args.served_model_name)
        pins = build_demo_closed_pins(closed_code_tar=args.out_dir / CODE_FILENAME, weights_dir=weights_dir,
                                      output_pins=args.out_dir / PINS_FILENAME, served_model_name=args.served_model_name)
    except (PackError, OSError) as exc:
        print(f"pack_demo: {exc}", file=sys.stderr)
        return 1
    print(f"{args.out_dir / CODE_FILENAME}  sha256 {code['sha256']}  {code['size']} bytes")
    print(f"{args.out_dir / PINS_FILENAME}  weights {pins['weights_hash']}  {len(pins['weights']['files'])} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
