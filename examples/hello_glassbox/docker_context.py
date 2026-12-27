"""Works out what `docker build` could put into the two attested images, from `.dockerignore` and the Dockerfiles alone.

    python3 docker_context.py [repository root]

It reads the ignore file as Docker does: the last pattern that matches a path or one of its parent folders decides. It then follows every
COPY that takes files from the build context. Anything it does not understand is an error, never a guess.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import sys
from pathlib import Path

DOCKERFILES = ("Dockerfile.broker", "Dockerfile.kernel")
KEPT_OUT = "examples/"


class ContextError(RuntimeError):
    """The build context cannot be worked out, or has something in it that must not be there."""


def _pattern(text: str) -> re.Pattern[str]:
    out, i = "", 0
    while i < len(text):
        if text.startswith("**/", i):
            out, i = out + "(?:.*/)?", i + 3
        elif text.startswith("**", i):
            out, i = out + ".*", i + 2
        elif text[i] in "[]\\":
            raise ContextError(f"unsupported .dockerignore pattern {text!r}")
        else:
            out, i = out + {"*": "[^/]*", "?": "[^/]"}.get(text[i], re.escape(text[i])), i + 1
    return re.compile(out)


def read_ignore(raw: str) -> list[tuple[bool, re.Pattern[str]]]:
    """Each pattern, and whether it keeps files out (`True`) or lets them back in."""
    rules = []
    for line in raw.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            rules.append((not line.startswith("!"), _pattern(line.removeprefix("!").strip().strip("/"))))
    return rules


def in_context(path: str, rules: list[tuple[bool, re.Pattern[str]]]) -> bool:
    parts = path.split("/")
    names = ["/".join(parts[:n]) for n in range(1, len(parts) + 1)]
    ignored = False
    for keeps_out, pattern in rules:
        if any(pattern.fullmatch(name) for name in names):
            ignored = keeps_out
    return not ignored


def copied(dockerfile: str, context: list[str]) -> set[str]:
    """The files of the build context that some COPY takes."""
    # A comment line may stand between the lines of one instruction.
    text = "\n".join(line for line in dockerfile.splitlines() if not line.lstrip().startswith("#"))
    found: set[str] = set()
    for line in text.replace("\\\n", " ").splitlines():
        words = shlex.split(line) if re.match(r"\s*(COPY|ADD|ONBUILD)\b", line, re.IGNORECASE) else []
        if not words:
            if re.search(r"--mount=\S*type=bind", line) and not re.search(r"--mount=\S*from=", line):
                raise ContextError("a RUN step mounts the build context")
            continue
        if words[0].upper() != "COPY" or "<<" in line:
            raise ContextError(f"unsupported instruction {words[0]!r}")
        flags = [word for word in words[1:] if word.startswith("--")]
        sources = [word for word in words[1:] if not word.startswith("--")][:-1]
        if any(flag.startswith("--from=") for flag in flags):
            continue
        for source in sources:
            name = source.removeprefix("./").rstrip("/")
            if not re.fullmatch(r"[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*", name) or name in (".", "..") or ".." in name.split("/"):
                raise ContextError(f"unsupported COPY source {source!r}")
            taken = {path for path in context if path == name or path.startswith(name + "/")}
            if not taken:
                raise ContextError(f"COPY source {source!r} is not in the build context")
            found |= taken
    return found


def report(files: dict[str, bytes]) -> dict[str, object]:
    """Checks a repository given as its files. Raises if one byte of `examples/` could get into an image."""
    for name in files:
        if name.endswith(".dockerignore") and name != ".dockerignore" and "/" not in name:
            raise ContextError(f"{name} would replace .dockerignore")
    rules = read_ignore(files[".dockerignore"].decode())
    context = sorted(path for path in files if in_context(path, rules))
    leaked = [path for path in context if path.startswith(KEPT_OUT)]
    if leaked:
        raise ContextError(f"{len(leaked)} files of {KEPT_OUT} are in the build context, such as {leaked[0]}")
    images = {}
    for name in DOCKERFILES:
        taken = sorted(copied(files[name].decode(), context))
        images[name] = {"files": len(taken), "bytes": sum(len(files[path]) for path in taken), "sources": taken,
                        "examples_bytes": sum(len(files[path]) for path in taken if path.startswith(KEPT_OUT))}
    return {"files": len(context), "bytes": sum(len(files[path]) for path in context), "examples_files": len(leaked), "dockerfiles": images}


def read_folder(root: Path) -> dict[str, bytes]:
    """The repository's files, without what builds leave behind."""
    files = {}
    for folder, inside, names in os.walk(root):
        inside[:] = [name for name in inside if name not in ("target", ".build", ".git", "__pycache__")]
        for path in (Path(folder, name) for name in names):
            if path.is_file():
                files[path.relative_to(root).as_posix()] = path.read_bytes()
    return files


if __name__ == "__main__":
    where = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
    print(json.dumps(report(read_folder(where)), indent=2))
