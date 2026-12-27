#!/usr/bin/env python3
"""Packs a workload into the archive that the kernel is built to accept, and writes the pins for it. Standard library only.

    python3 pack_workload.py hello_workload closed-code.tar
    python3 pack_workload.py my_workload closed-code.tar --weights <folder> --pins closed-pins.json

The same files always give the same archive. `build.rs` compiles the pins into the kernel when `TL_CLOSED_PINS_JSON` names their file, so a
changed workload is a changed kernel image, with another attested digest.
"""
import argparse
import hashlib
import io
import json
import sys
import tarfile
from pathlib import Path

PACKAGE = "closed_box"      # the package that box_stub.py imports


def pack(folder: Path) -> bytes:
    """A plain USTAR archive with the folder's Python files as the package `closed_box`. The stub accepts nothing else."""
    files = {path.relative_to(folder).as_posix(): path.read_bytes() for path in folder.rglob("*.py")}
    if "entry.py" not in files:
        raise SystemExit(f"{folder} has no entry.py")
    for package in {"", *(f"{parent.as_posix()}/" for name in files for parent in Path(name).parents if parent.as_posix() != ".")}:
        files.setdefault(f"{package}__init__.py", b"")
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:", format=tarfile.USTAR_FORMAT) as tar:
        for name, data in sorted(files.items()):
            member = tarfile.TarInfo(f"{PACKAGE}/{name}")
            member.size, member.mode, member.mtime = len(data), 0o644, 0
            tar.addfile(member, io.BytesIO(data))
    return out.getvalue()


def file_sha256(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def pins(archive: bytes, weights: Path) -> dict:
    """What `build.rs` and the orchestrator read. The model server is given the folder `base` inside `weights`."""
    names = sorted(path.relative_to(weights).as_posix() for path in weights.rglob("*") if path.is_file())
    if not any(name.startswith("base/") for name in names):
        raise SystemExit(f"{weights} has no files under base/")
    files = [{"path": name, "sha256": file_sha256(weights / name), "size": (weights / name).stat().st_size} for name in names]
    listing = "".join(f"{file['path']}\0{file['sha256']}\n" for file in files)
    return {
        "closed_code": {"sha256": hashlib.sha256(archive).hexdigest(), "size": len(archive)},
        "weights": {"files": files},
        "weights_hash": "sha256:" + hashlib.sha256(listing.encode()).hexdigest(),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Packs a workload for the jail.")
    parser.add_argument("folder", type=Path, help="a folder with entry.py")
    parser.add_argument("archive", type=Path, help="the archive to write")
    parser.add_argument("--weights", type=Path, help="the folder with the model's files, under base/")
    parser.add_argument("--pins", type=Path, help="the closed-pins.json to write")
    args = parser.parse_args()
    if bool(args.weights) != bool(args.pins):
        parser.error("--weights and --pins go together")
    archive = pack(args.folder)
    args.archive.write_bytes(archive)
    if args.pins:
        args.pins.write_text(json.dumps(pins(archive, args.weights), indent=2) + "\n")
    print(hashlib.sha256(archive).hexdigest(), len(archive))
    return 0


if __name__ == "__main__":
    sys.exit(main())
