#!/usr/bin/env python3
"""Hello, GlassBoxTEE: packs a dummy workload, runs one confidential job through the real stack, then attacks it.

    python3 examples/hello_glassbox/run_hello.py ["your text"]

Python's standard library and the compiled workspace, nothing else. The first run compiles; later runs take about a second.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import docker_context  # noqa: E402
import pack_workload  # noqa: E402


@dataclass
class Outcome:
    archive_sha256: str
    results: dict[str, bytes]
    refused: dict[str, str]          # each attack, and the code it was refused with


def build() -> Path:
    """Compiles the example into the workspace's own `target/`. Its Cargo.lock is separate from the workspace's."""
    subprocess.run(["cargo", "build", "--quiet", "--locked", "--manifest-path", str(HERE / "Cargo.toml"), "--target-dir", str(ROOT / "target")], check=True)
    return ROOT / "target/debug/hello-glassbox"


def run(program: Path, text: str, workload: Path = HERE / "hello_workload") -> Outcome:
    with tempfile.TemporaryDirectory(prefix="hello-glassbox-") as folder:
        archive, given, out = (Path(folder) / name for name in ("closed-code.tar", "input.txt", "out"))
        archive.write_bytes(pack_workload.pack(workload))
        given.write_text(text, encoding="utf-8")
        out.mkdir()
        done = subprocess.run([str(program), str(archive), str(HERE / "model_server.py"), str(given), str(out)], capture_output=True, text=True, timeout=60)
        if done.returncode:
            raise RuntimeError(f"the example failed:\n{done.stdout}{done.stderr}")
        lines = [line.split("\t") for line in done.stdout.splitlines()]
        return Outcome(
            archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
            results={name: (out / name).read_bytes() for kind, name, _ in lines if kind == "RESULT"},
            refused={attack: code for kind, attack, code in lines if kind == "REFUSED"},
        )


def main() -> int:
    text = sys.argv[1] if len(sys.argv) > 1 else "hello from inside the glass box"
    started = time.monotonic()
    program = build()
    built = time.monotonic()
    outcome = run(program, text)
    done = time.monotonic()
    answer = json.loads(outcome.results["graph.db"])
    print(f"workload      closed-code.tar sha256 {outcome.archive_sha256}")
    print("job           sealed, attested, released once, run, sealed again, verified, opened")
    print(f"echo          {answer['echo']['hello']!r}")
    print(f"word count    {answer['words']['hello']}")
    print(f"model said    {answer['model_said']!r}")
    print("attacks")
    for attack, code in outcome.refused.items():
        print(f"  refused     {attack} ({code})")
    images = docker_context.report(docker_context.read_folder(ROOT))["dockerfiles"]
    for name, image in images.items():
        print(f"attested      {name}: {image['examples_bytes']} bytes from examples/")
    print(f"time          build {built - started:.2f} s, run {done - built:.2f} s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
