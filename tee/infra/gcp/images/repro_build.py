#!/usr/bin/env python3
"""Single-command reproducible OCI image builder and verifier for Threadline TEE images.

    python3 tee/infra/gcp/images/repro_build.py --role worker --verify-against macapp/Resources/TEE/signed-policy.json
    python3 tee/infra/gcp/images/repro_build.py --role key-broker --verify-against macapp/Resources/TEE/signed-broker-release.json
    python3 tee/infra/gcp/images/repro_build.py --role runtime
    python3 tee/infra/gcp/images/repro_build.py --role scheduler

Builds byte-for-byte reproducible linux/amd64 OCI images using the pinned BuildKit image, pinned Dockerfile
syntax frontend, and fixed SOURCE_DATE_EPOCH recorded in `tee/infra/gcp/images/release-manifest.json`.

Works identically from the public repository root or from a checkout that holds the same tree in a subfolder:
  - Reads ONLY the public COPY-selected files (via git objects by default, or --source-dir) and seals them into
    a deterministic USTAR archive (sorted paths, mtime=SOURCE_DATE_EPOCH, uid=gid=0, canonical 0644/0755 modes).
  - For `--role worker` without `--runtime-image` or `--runtime-oci-layout`, automatically builds `--role runtime`
    first into a local OCI layout and chains it via `--build-context qwen4-runtime-local=oci-layout://...` so
    independent auditors need ZERO access to any private Artifact Registry.

Standard library only.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

RELEASE_MANIFEST_RELPATH = "tee/infra/gcp/images/release-manifest.json"
DOCKERIGNORE_RELPATH = ".dockerignore"
DEFAULT_ROOTS_RELPATH = "macapp/Resources/TEE/roots-v1.json"
CLOSED_PINS_RELPATH = "tee/gen_perimeter/closed-pins.json"
LOCAL_RUNTIME_CONTEXT_NAME = "qwen4-runtime-local"
PRODUCTION_ROOTS_SHA256 = "6ac959979d10b82979eef1da25fee81072001695612e76c4af46dac5966f8691"
WEIGHTS_HASH_PLACEHOLDER = "sha256:0000000000000000000000000000000000000000000000000000000000000001"

ROLES = ("runtime", "worker", "key-broker", "scheduler")
OCI_MANIFEST_MEDIA_TYPE = "application/vnd.oci.image.manifest.v1+json"
OCI_INDEX_MEDIA_TYPE = "application/vnd.oci.image.index.v1+json"

SHA256_REF = re.compile(r"^sha256:[0-9a-f]{64}$")
HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
ENTRYPOINT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*:[A-Za-z_][A-Za-z0-9_]*$")
FORBIDDEN_CONTEXT_RE = re.compile(
    r"(^|/)(tests?|__pycache__)/"
    r"|(^|/)(test_[^/]*|conftest\.py|README\.md)$"
    r"|\.(pyc|whl|safetensors)$"
)
# The only Python files of tee/gen_perimeter that may enter a build context.
GEN_PERIMETER_DIR = "tee/gen_perimeter/"
PUBLIC_GEN_PERIMETER_FILES = frozenset({
    "__init__.py", "artifact_loader.py", "batch_supervisor.py", "box.py", "c7_canary_harness.py", "cache_probe.py",
    "decryptor.py", "model_files.py", "page.py", "protocol.py", "provenance.py", "recipe_env.py", "runner.py", "sealer.py",
    "serving.py", "vllm_launcher.py",
})


def forbidden_context_member(path: str) -> bool:
    if FORBIDDEN_CONTEXT_RE.search(path):
        return True
    if path.startswith(GEN_PERIMETER_DIR) and path != CLOSED_PINS_RELPATH:
        return path[len(GEN_PERIMETER_DIR):] not in PUBLIC_GEN_PERIMETER_FILES
    return False


class ReproBuildError(RuntimeError):
    """A fail-closed build or verification refusal."""


@dataclass(frozen=True)
class RunResult:
    returncode: int
    stdout: str
    stderr: str


RunnerFn = Callable[..., RunResult]


def default_runner(argv: list[str], *, stdin: bytes | None = None, env: dict[str, str] | None = None) -> RunResult:
    proc = subprocess.run(argv, input=stdin, capture_output=True, env=env, check=False)
    return RunResult(
        returncode=proc.returncode,
        stdout=proc.stdout.decode("utf-8", "replace"),
        stderr=proc.stderr.decode("utf-8", "replace"),
    )


def _clean_git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["LC_ALL"] = "C"
    env["GIT_OPTIONAL_LOCKS"] = "0"
    return env


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --- source trees (git objects or plain exported directory) -----------------------------------------------

class SourceTree:
    """Read-only view of files relative to the Threadline tree root."""

    def list_files(self) -> dict[str, int]:
        """Return {relpath: canonical_mode (0o644 or 0o755)} for regular files."""
        raise NotImplementedError

    def read_bytes(self, relpath: str) -> bytes:
        raise NotImplementedError

    def read_many(self, relpaths: Iterable[str]) -> dict[str, bytes]:
        return {p: self.read_bytes(p) for p in sorted(set(relpaths))}


class GitTree(SourceTree):
    """Reads ONLY committed git objects (`git ls-tree` + `git cat-file`), never the working tree."""

    def __init__(self, repo_path: Path, commit_rev: str = "HEAD", prefix: str | None = None) -> None:
        self.repo_path = Path(repo_path).resolve()
        self.commit = self._resolve_commit(commit_rev)
        self.prefix = self._detect_prefix() if prefix is None else prefix.strip("/")
        self._entries: dict[str, tuple[int, str]] | None = None

    def _git(self, *args: str, stdin: bytes | None = None) -> bytes:
        proc = subprocess.run(
            ["git", "-C", str(self.repo_path), "-c", "core.quotepath=off", *args],
            input=stdin,
            capture_output=True,
            env=_clean_git_env(),
            check=False,
        )
        if proc.returncode != 0:
            raise ReproBuildError(f"git {' '.join(args[:3])} failed: {proc.stderr.decode('utf-8', 'replace').strip()}")
        return proc.stdout

    def _resolve_commit(self, rev: str) -> str:
        if not rev or rev.startswith("-"):
            raise ReproBuildError(f"invalid commit revision: {rev!r}")
        out = self._git("rev-parse", "--verify", "--end-of-options", f"{rev}^{{commit}}").decode("utf-8").strip()
        if not HEX40.match(out):
            raise ReproBuildError(f"revision {rev!r} did not resolve to a 40-hex commit")
        return out

    def _has_blob(self, tree_path: str) -> bool:
        proc = subprocess.run(
            ["git", "-C", str(self.repo_path), "cat-file", "-e", f"{self.commit}:{tree_path}"],
            capture_output=True,
            env=_clean_git_env(),
            check=False,
        )
        return proc.returncode == 0

    def _detect_prefix(self) -> str:
        if self._has_blob(RELEASE_MANIFEST_RELPATH):
            return ""
        if self._has_blob(f"consumer/threadline/{RELEASE_MANIFEST_RELPATH}"):
            return "consumer/threadline"
        raise ReproBuildError(
            f"commit {self.commit[:8]} has no {RELEASE_MANIFEST_RELPATH} at repo root or consumer/threadline/"
        )

    def _load_entries(self) -> dict[str, tuple[int, str]]:
        if self._entries is not None:
            return self._entries
        tree_ref = f"{self.commit}:{self.prefix}" if self.prefix else self.commit
        raw = self._git("ls-tree", "-r", "-z", tree_ref)
        entries: dict[str, tuple[int, str]] = {}
        for item in raw.split(b"\0"):
            if not item:
                continue
            meta, _, name = item.partition(b"\t")
            git_mode, kind, oid = meta.decode("utf-8").split()
            if kind != "blob":
                continue
            if git_mode not in ("100644", "100755"):
                continue
            entries[name.decode("utf-8")] = (0o755 if git_mode == "100755" else 0o644, oid)
        self._entries = entries
        return entries

    def list_files(self) -> dict[str, int]:
        return {path: mode for path, (mode, _) in self._load_entries().items()}

    def read_bytes(self, relpath: str) -> bytes:
        entries = self._load_entries()
        if relpath not in entries:
            raise ReproBuildError(f"{relpath} is not in commit {self.commit[:8]}")
        return self._git("cat-file", "blob", entries[relpath][1])

    def read_many(self, relpaths: Iterable[str]) -> dict[str, bytes]:
        entries = self._load_entries()
        paths = sorted(set(relpaths))
        missing = [p for p in paths if p not in entries]
        if missing:
            raise ReproBuildError(f"missing files in commit {self.commit[:8]}: {', '.join(missing[:5])}")
        oids = sorted({entries[p][1] for p in paths})
        if not oids:
            return {}
        raw = self._git("cat-file", "--batch", stdin=("\n".join(oids) + "\n").encode("utf-8"))
        by_oid: dict[str, bytes] = {}
        pos = 0
        for oid in oids:
            nl = raw.index(b"\n", pos)
            header = raw[pos:nl].decode("utf-8").split()
            if len(header) != 3 or header[1] != "blob" or header[0] != oid:
                raise ReproBuildError(f"unexpected git cat-file header for {oid}: {raw[pos:nl]!r}")
            size = int(header[2])
            by_oid[oid] = raw[nl + 1 : nl + 1 + size]
            pos = nl + 1 + size + 1
        return {p: by_oid[entries[p][1]] for p in paths}


class DirTree(SourceTree):
    """Reads regular files from a plain directory tree (e.g., an exported public repo snapshot)."""

    def __init__(self, root_dir: Path) -> None:
        self.root_dir = Path(root_dir).resolve()
        if not self.root_dir.is_dir():
            raise ReproBuildError(f"source directory does not exist: {self.root_dir}")
        self._files: dict[str, int] | None = None

    def list_files(self) -> dict[str, int]:
        if self._files is not None:
            return self._files
        out: dict[str, int] = {}
        for dirpath, dirnames, filenames in os.walk(self.root_dir, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d != ".git")
            base = Path(dirpath)
            for fname in sorted(filenames):
                full = base / fname
                st = os.lstat(full)
                if not stat.S_ISREG(st.st_mode):
                    continue
                rel = full.relative_to(self.root_dir).as_posix()
                out[rel] = 0o755 if (st.st_mode & 0o111) else 0o644
        self._files = out
        return out

    def read_bytes(self, relpath: str) -> bytes:
        full = (self.root_dir / relpath).resolve()
        if self.root_dir not in full.parents or not full.is_file() or full.is_symlink():
            raise ReproBuildError(f"unreadable regular file in source dir: {relpath}")
        return full.read_bytes()


# --- .dockerignore & Dockerfile COPY resolution -----------------------------------------------------------

def _glob_to_regex(pattern: str) -> str:
    out: list[str] = []
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "*":
            if i + 1 < n and pattern[i + 1] == "*":
                i += 1
                if i + 1 < n and pattern[i + 1] == "/":
                    i += 1
                out.append(".*" if i + 1 == n else "(.*/)?")
            else:
                out.append("[^/]*")
        elif ch == "?":
            out.append("[^/]")
        elif ch == "[":
            j = pattern.find("]", i + 1)
            if j == -1:
                out.append(re.escape(ch))
            else:
                body = pattern[i + 1 : j]
                if body.startswith("!"):
                    body = "^" + body[1:]
                out.append("[" + body.replace("\\", "\\\\") + "]")
                i = j
        elif ch == "\\" and i + 1 < n:
            i += 1
            out.append(re.escape(pattern[i]))
        else:
            out.append(re.escape(ch))
        i += 1
    return "^" + "".join(out) + "$"


@dataclass
class IgnoreRule:
    regex: re.Pattern[str]
    negated: bool


class Dockerignore:
    def __init__(self, text: str) -> None:
        self.rules: list[IgnoreRule] = []
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            negated = line.startswith("!")
            if negated:
                line = line[1:].strip()
            line = line.lstrip("/")
            while line.startswith("./"):
                line = line[2:]
            line = line.rstrip("/")
            if not line:
                continue
            self.rules.append(IgnoreRule(re.compile(_glob_to_regex(line)), negated))

    def ignored(self, path: str) -> bool:
        parts = path.split("/")
        candidates = ["/".join(parts[:k]) for k in range(1, len(parts) + 1)]
        matched = False
        for rule in self.rules:
            if any(rule.regex.match(c) for c in candidates):
                matched = not rule.negated
        return matched


@dataclass
class Instr:
    keyword: str
    args: str
    first_line: int


def parse_dockerfile(text: str) -> list[Instr]:
    lines = text.split("\n")
    out: list[Instr] = []
    i = 0
    while i < len(lines):
        stripped = lines[i].strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        start = i
        parts: list[str] = []
        while i < len(lines):
            body = lines[i].rstrip()
            if parts and body.lstrip().startswith("#"):
                i += 1
                continue
            if body.endswith("\\"):
                parts.append(body[:-1].strip())
                i += 1
                continue
            parts.append(body.strip())
            i += 1
            break
        joined = " ".join(p for p in parts if p)
        keyword, _, rest = joined.partition(" ")
        out.append(Instr(keyword.upper(), rest.strip(), start + 1))
    return out


def arg_defaults(instrs: list[Instr]) -> dict[str, str]:
    defaults: dict[str, str] = {}
    for ins in instrs:
        if ins.keyword != "ARG":
            continue
        for token in shlex.split(ins.args):
            name, eq, value = token.partition("=")
            defaults[name] = value if eq else ""
    return defaults


def _expand_vars(text: str, values: dict[str, str]) -> str:
    def repl(m: re.Match[str]) -> str:
        name = m.group(1) or m.group(2)
        if name not in values:
            raise ReproBuildError(f"Dockerfile references undefined ARG ${{{name}}}")
        return values[name]
    return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", repl, text)


def resolve_copy_sources(
    dockerfile_text: str,
    ignore: Dockerignore,
    file_modes: dict[str, int],
    *,
    arg_overrides: dict[str, str] | None = None,
    external_paths: frozenset[str] = frozenset(),
) -> list[str]:
    """Return sorted context paths selected by COPY instructions after .dockerignore."""
    instrs = parse_dockerfile(dockerfile_text)
    values = arg_defaults(instrs)
    if arg_overrides:
        for k, v in arg_overrides.items():
            if k in values:
                values[k] = v
    selected: set[str] = set()
    for ins in instrs:
        if ins.keyword != "COPY":
            continue
        if ins.args.lstrip().startswith("["):
            raise ReproBuildError(f"line {ins.first_line}: JSON-form COPY is not supported")
        tokens = shlex.split(ins.args)
        for tok in tokens:
            if tok.startswith("--from"):
                raise ReproBuildError(f"line {ins.first_line}: COPY --from is not supported")
        operands = [_expand_vars(t, values) for t in tokens if not t.startswith("--")]
        if len(operands) < 2:
            raise ReproBuildError(f"line {ins.first_line}: invalid COPY instruction")
        for raw_src in operands[:-1]:
            src = raw_src[2:] if raw_src.startswith("./") else raw_src
            if src in external_paths:
                continue
            clean = src.rstrip("/")
            if clean in file_modes:
                candidates = [clean]
            elif any(ch in clean for ch in "*?["):
                rx = re.compile(_glob_to_regex(clean))
                candidates = sorted(p for p in file_modes if rx.match(p))
            else:
                candidates = sorted(p for p in file_modes if p.startswith(clean + "/"))
            chosen = [p for p in candidates if not ignore.ignored(p)]
            if not chosen:
                raise ReproBuildError(f"line {ins.first_line}: COPY source {raw_src!r} matches no file after .dockerignore")
            selected.update(chosen)
    return sorted(selected)


# --- release manifest & Dockerfile reproducibility validation ---------------------------------------------

def load_release_manifest(tree: SourceTree, manifest_override: Path | None = None) -> dict[str, Any]:
    raw = manifest_override.read_bytes() if manifest_override is not None else tree.read_bytes(RELEASE_MANIFEST_RELPATH)
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ReproBuildError(f"invalid release-manifest.json: {exc}") from None
    if not isinstance(doc, dict) or doc.get("schema") != "threadline-release-manifest-v1":
        raise ReproBuildError("release-manifest.json schema must be 'threadline-release-manifest-v1'")
    epoch = doc.get("source_date_epoch")
    if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch <= 0:
        raise ReproBuildError("release-manifest.json source_date_epoch must be a positive integer")
    for field_name in ("buildkit_digest", "dockerfile_syntax_digest"):
        val = doc.get(field_name, "")
        if not isinstance(val, str) or not SHA256_REF.match(val):
            raise ReproBuildError(f"release-manifest.json {field_name} must be sha256:<64 hex>")
    for img_field, dig_field in (("buildkit_image", "buildkit_digest"), ("dockerfile_syntax_image", "dockerfile_syntax_digest")):
        img = str(doc.get(img_field, ""))
        if not img.endswith("@" + doc[dig_field]):
            raise ReproBuildError(f"release-manifest.json {img_field} must pin @{doc[dig_field]}")
    flags = doc.get("reproducible_build_flags")
    if not isinstance(flags, dict):
        raise ReproBuildError("release-manifest.json missing reproducible_build_flags")
    required_flags = {
        "compression": "gzip",
        "compression_level": 1,
        "force_compression": True,
        "oci_mediatypes": True,
        "provenance": False,
        "rewrite_timestamp": True,
        "sbom": False,
    }
    for k, want in required_flags.items():
        if flags.get(k) != want:
            raise ReproBuildError(f"release-manifest.json reproducible_build_flags.{k} must be {want!r}")
    return doc


def validate_dockerfile_reproducible(dockerfile_text: str, manifest: dict[str, Any], role: str) -> None:
    lines = dockerfile_text.splitlines()
    want_syntax = f"# syntax={manifest['dockerfile_syntax_image']}"
    if not lines or lines[0].strip() != want_syntax:
        raise ReproBuildError(f"{role} Dockerfile line 1 must be {want_syntax!r}")
    instrs = parse_dockerfile(dockerfile_text)
    args = arg_defaults(instrs)
    if "SOURCE_DATE_EPOCH" not in args:
        raise ReproBuildError(f"{role} Dockerfile must declare ARG SOURCE_DATE_EPOCH")
    seen_from = False
    for ins in instrs:
        if ins.keyword == "FROM":
            seen_from = True
        elif seen_from and ins.keyword == "ARG":
            for tok in shlex.split(ins.args):
                if tok.split("=", 1)[0] == "QWEN4_RUNTIME_IMAGE":
                    raise ReproBuildError(f"{role} Dockerfile must not redeclare ARG QWEN4_RUNTIME_IMAGE after FROM")
    non_comment = "\n".join(ln for ln in lines if not ln.lstrip().startswith("#"))
    if "PYTHONNOUSERSITE=1" not in non_comment:
        raise ReproBuildError(f"{role} Dockerfile must set PYTHONNOUSERSITE=1")
    if re.search(r"\b(useradd|groupadd)\b", non_comment):
        raise ReproBuildError(f"{role} Dockerfile must not call useradd/groupadd (causes /etc/shadow day drift)")
    folded = " ".join(non_comment.replace("\\\n", " ").split())
    for m in re.finditer(r"pip install\b[^&;]*", folded):
        cmd = m.group(0)
        if "--no-compile" not in cmd:
            raise ReproBuildError(f"{role} Dockerfile pip install missing --no-compile")
        if "--require-hashes" not in cmd:
            raise ReproBuildError(f"{role} Dockerfile pip install missing --require-hashes")


# --- deterministic USTAR context tar ----------------------------------------------------------------------

def deterministic_ustar(members: dict[str, tuple[int, bytes]], mtime: int) -> bytes:
    """Pack regular files into a deterministic USTAR tar (sorted paths, uid=gid=0, fixed mtime, 0644/0755)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name in sorted(members):
            mode, data = members[name]
            if mode not in (0o644, 0o755):
                raise ReproBuildError(f"non-canonical mode {oct(mode)} for {name}")
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = mtime
            info.mode = mode
            info.uid = 0
            info.gid = 0
            info.uname = "root"
            info.gname = "root"
            info.type = tarfile.REGTYPE
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


@dataclass
class PreparedContext:
    role: str
    dockerfile_in_tar: str
    context_tar: bytes
    context_sha256: str
    members: list[str]
    source_date_epoch: int
    build_args: dict[str, str] = field(default_factory=dict)


def role_dockerfile_paths(role: str, manifest: dict[str, Any]) -> tuple[str, str]:
    """Return (repo_relpath, path_inside_context_tar)."""
    roles = manifest.get("roles") or {}
    if role not in roles:
        raise ReproBuildError(f"unknown role {role!r}; expected one of {', '.join(ROLES)}")
    repo_rel = str(roles[role]["dockerfile"])
    # Scheduler COPYs tee/scheduler/, so place its Dockerfile at tar root to prevent self-copying.
    in_tar = "Dockerfile.scheduler" if role == "scheduler" else repo_rel
    return repo_rel, in_tar


def prepare_context(
    tree: SourceTree,
    role: str,
    manifest: dict[str, Any],
    *,
    source_date_epoch: int | None = None,
    roots_path: Path | None = None,
    extra_build_args: dict[str, str] | None = None,
) -> PreparedContext:
    """Build the deterministic USTAR build context tar for one role."""
    epoch = manifest["source_date_epoch"] if source_date_epoch is None else int(source_date_epoch)
    if epoch <= 0:
        raise ReproBuildError(f"source_date_epoch must be positive, got {epoch}")
    repo_df, tar_df = role_dockerfile_paths(role, manifest)
    df_bytes = tree.read_bytes(repo_df)
    df_text = df_bytes.decode("utf-8")
    validate_dockerfile_reproducible(df_text, manifest, role)

    file_modes = tree.list_files()
    ignore = Dockerignore(tree.read_bytes(DOCKERIGNORE_RELPATH).decode("utf-8"))

    # Default roots handling: worker and key-broker always COPY BROKER_ROOTS_PATH (default macapp/Resources/TEE/roots-v1.json).
    # Keeping the path inside context.tar fixed at macapp/Resources/TEE/roots-v1.json guarantees identical BuildKit history
    # between monorepo Cloud Build, beta overrides, and outsider builds from the public repo.
    external_roots_bytes: bytes | None = None
    external_paths: frozenset[str] = frozenset()
    if role in ("worker", "key-broker"):
        if roots_path is not None:
            rp = Path(roots_path)
            if not rp.is_file() or rp.is_symlink():
                raise ReproBuildError(f"--roots {rp} is not a regular file")
            external_roots_bytes = rp.read_bytes()
            external_paths = frozenset({DEFAULT_ROOTS_RELPATH})
        elif DEFAULT_ROOTS_RELPATH not in file_modes:
            raise ReproBuildError(
                f"{DEFAULT_ROOTS_RELPATH} is not in the source tree; pass --roots <path/to/roots-v1.json>"
            )

    selected = resolve_copy_sources(df_text, ignore, file_modes, external_paths=external_paths)
    for rel in selected:
        if forbidden_context_member(rel):
            raise ReproBuildError(f"forbidden file selected into {role} context: {rel}")

    blobs = tree.read_many(selected)
    if role == "worker" and CLOSED_PINS_RELPATH in blobs:
        try:
            pins_doc = json.loads(blobs[CLOSED_PINS_RELPATH].decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ReproBuildError(f"invalid {CLOSED_PINS_RELPATH}: {exc}") from None
        validate_closed_pins(pins_doc, CLOSED_PINS_RELPATH)
    members: dict[str, tuple[int, bytes]] = {rel: (file_modes[rel], blobs[rel]) for rel in selected}
    members[tar_df] = (0o644, df_bytes)
    if external_roots_bytes is not None:
        members[DEFAULT_ROOTS_RELPATH] = (0o644, external_roots_bytes)

    ctx_tar = deterministic_ustar(members, epoch)

    # Assemble role build args (only non-default / explicit args; never override BROKER_ROOTS_PATH away from default).
    build_args: dict[str, str] = {}
    if role == "key-broker":
        for k, v in (manifest.get("broker_build_args") or {}).items():
            if k != "BROKER_ROOTS_PATH":
                build_args[k] = str(v)
    if extra_build_args:
        for k, v in extra_build_args.items():
            if k == "BROKER_ROOTS_PATH" and v != DEFAULT_ROOTS_RELPATH:
                raise ReproBuildError(
                    "do not override BROKER_ROOTS_PATH (causes OCI history drift); pass --roots instead"
                )
            build_args[k] = v
    if role == "key-broker":
        pool_max = build_args.get("TL_POOL_GENERATION_MAX_TENANTS", "")
        if not pool_max.isdigit() or int(pool_max) < 1:
            raise ReproBuildError(f"key-broker TL_POOL_GENERATION_MAX_TENANTS must be a positive integer, got {pool_max!r}")
        for key in ("TL_BROKER_MT_WORKER_DIGESTS", "TL_BROKER_POOL_WORKER_DIGESTS"):
            raw_list = build_args.get(key, "")
            if raw_list:
                items = raw_list.split(",")
                if any(not SHA256_REF.match(x) for x in items) or len(set(items)) != len(items):
                    raise ReproBuildError(f"key-broker {key} must be unique comma-separated sha256:<64 hex> digests, got {raw_list!r}")

    return PreparedContext(
        role=role,
        dockerfile_in_tar=tar_df,
        context_tar=ctx_tar,
        context_sha256=sha256_bytes(ctx_tar),
        members=sorted(members),
        source_date_epoch=epoch,
        build_args=build_args,
    )


# --- OCI tar verification & extraction --------------------------------------------------------------------

def read_oci_manifest_digest(oci_path: Path) -> str:
    """Verify and return the single OCI image manifest sha256 digest from a BuildKit OCI archive tar or layout directory.

    Verifies the top-level index, any single-entry nested OCI index, the image manifest blob, the config blob,
    and every layer blob (existence, declared size if present, and exact sha256 digest).
    """
    if oci_path.is_dir():
        root = oci_path.resolve()

        def _exists(rel: str) -> bool:
            p = (root / rel).resolve()
            return (p == root or root in p.parents) and p.is_file() and not p.is_symlink()

        def _read(rel: str) -> bytes:
            p = (root / rel).resolve()
            if not ((p == root or root in p.parents) and p.is_file() and not p.is_symlink()):
                raise ReproBuildError(f"OCI layout {oci_path} missing regular file {rel}")
            return p.read_bytes()

        return _verify_oci_layout(_exists, _read, str(oci_path))

    with tarfile.open(oci_path, "r:") as tar:
        members = {m.name: m for m in tar.getmembers()}

        def _exists(rel: str) -> bool:
            m = members.get(rel)
            return m is not None and m.isfile()

        def _read(rel: str) -> bytes:
            m = members.get(rel)
            if m is None or not m.isfile():
                raise ReproBuildError(f"OCI archive missing blob {rel}")
            fh = tar.extractfile(m)
            assert fh is not None
            return fh.read()

        return _verify_oci_layout(_exists, _read, str(oci_path))


def _verify_oci_layout(exists: Callable[[str], bool], read: Callable[[str], bytes], label: str) -> str:
    if not exists("index.json") or not exists("oci-layout"):
        raise ReproBuildError(f"{label} is not a valid OCI layout archive (missing index.json or oci-layout)")
    index = json.loads(read("index.json").decode("utf-8"))
    manifests = index.get("manifests") or []
    if len(manifests) != 1:
        raise ReproBuildError(f"expected exactly 1 top-level OCI manifest, found {len(manifests)}")
    entry = manifests[0]
    digest = str(entry.get("digest", ""))
    media_type = str(entry.get("mediaType", ""))
    if not SHA256_REF.match(digest):
        raise ReproBuildError(f"malformed OCI manifest digest: {digest!r}")

    def _blob(d: str, expected_size: int | None = None) -> bytes:
        if not SHA256_REF.match(d):
            raise ReproBuildError(f"malformed OCI blob digest: {d!r}")
        member_name = f"blobs/sha256/{d.split(':', 1)[1]}"
        if not exists(member_name):
            raise ReproBuildError(f"OCI archive missing blob {member_name}")
        data = read(member_name)
        if expected_size is not None and len(data) != expected_size:
            raise ReproBuildError(f"OCI blob size mismatch for {member_name}: {len(data)} != {expected_size}")
        actual = f"sha256:{sha256_bytes(data)}"
        if actual != d:
            raise ReproBuildError(f"OCI blob digest mismatch for {member_name}: {actual} != {d}")
        return data

    blob_bytes = _blob(digest, entry.get("size") if isinstance(entry.get("size"), int) else None)
    if media_type == OCI_INDEX_MEDIA_TYPE:
        inner = json.loads(blob_bytes.decode("utf-8"))
        inner_list = inner.get("manifests") or []
        if len(inner_list) != 1:
            raise ReproBuildError(f"nested OCI index has {len(inner_list)} manifests (expected 1; provenance/sbom must be off)")
        entry = inner_list[0]
        digest = str(entry.get("digest", ""))
        media_type = str(entry.get("mediaType", ""))
        if not SHA256_REF.match(digest):
            raise ReproBuildError(f"malformed nested OCI manifest digest: {digest!r}")
        blob_bytes = _blob(digest, entry.get("size") if isinstance(entry.get("size"), int) else None)
    if media_type != OCI_MANIFEST_MEDIA_TYPE:
        raise ReproBuildError(f"expected mediaType {OCI_MANIFEST_MEDIA_TYPE}, got {media_type!r}")

    manifest_doc = json.loads(blob_bytes.decode("utf-8"))
    cfg = manifest_doc.get("config")
    if not isinstance(cfg, dict) or not isinstance(cfg.get("digest"), str):
        raise ReproBuildError(f"OCI manifest {digest} missing config descriptor")
    _blob(cfg["digest"], cfg.get("size") if isinstance(cfg.get("size"), int) else None)
    layers = manifest_doc.get("layers")
    if not isinstance(layers, list) or not layers:
        raise ReproBuildError(f"OCI manifest {digest} has no layers")
    for layer in layers:
        if not isinstance(layer, dict) or not isinstance(layer.get("digest"), str):
            raise ReproBuildError(f"OCI manifest {digest} has malformed layer descriptor")
        _blob(layer["digest"], layer.get("size") if isinstance(layer.get("size"), int) else None)
    return digest


def extract_oci_layout(oci_tar: Path, dest_dir: Path) -> Path:
    """Safely extract an OCI archive tar to a directory for BuildKit `oci-layout://` chaining."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    root = dest_dir.resolve()
    with tarfile.open(oci_tar, "r:") as tar:
        for member in tar.getmembers():
            if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                raise ReproBuildError(f"unsafe OCI tar member type: {member.name!r}")
            target = (root / member.name).resolve()
            if target != root and root not in target.parents:
                raise ReproBuildError(f"unsafe OCI tar member path: {member.name!r}")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                src = tar.extractfile(member)
                assert src is not None
                target.write_bytes(src.read())
    if not (root / "oci-layout").is_file() or not (root / "index.json").is_file():
        raise ReproBuildError(f"extracted OCI layout {root} is incomplete")
    return root


# --- closed-pins.json validation (files-v1) ---------------------------------------------------------------

def _contains_gcs_uri(obj: Any) -> bool:
    if isinstance(obj, str):
        return "gs://" in obj.lower()
    if isinstance(obj, dict):
        return any(_contains_gcs_uri(k) or _contains_gcs_uri(v) for k, v in obj.items())
    if isinstance(obj, list):
        return any(_contains_gcs_uri(v) for v in obj)
    return False


def validate_closed_pins(doc: Any, where: str = CLOSED_PINS_RELPATH) -> dict[str, Any]:
    """Validate threadline-closed-pins-v1 (files-v1) strictly against the locked contract."""
    if not isinstance(doc, dict) or doc.get("schema") != "threadline-closed-pins-v1":
        raise ReproBuildError(f"{where} schema must be 'threadline-closed-pins-v1'")
    if "image_digest" in doc:
        raise ReproBuildError(f"{where} must not contain 'image_digest'")
    if _contains_gcs_uri(doc):
        raise ReproBuildError(f"{where} must not contain any gs:// URL")
    for field_name in ("model_family", "served_model_name"):
        val = doc.get(field_name)
        if not isinstance(val, str) or not val.strip() or any(ch.isspace() for ch in val):
            raise ReproBuildError(f"{where} {field_name} must be a non-empty token string")
    unified = doc.get("unified_0lora")
    if not isinstance(unified, bool):
        raise ReproBuildError(f"{where} unified_0lora must be a boolean")
    wh = doc.get("weights_hash", "")
    if not isinstance(wh, str) or not SHA256_REF.match(wh) or wh == WEIGHTS_HASH_PLACEHOLDER:
        raise ReproBuildError(f"{where} weights_hash must be a pinned sha256:<64 hex>")
    cc = doc.get("closed_code")
    if (
        not isinstance(cc, dict)
        or cc.get("format") != "ustar-py-v1"
        or not isinstance(cc.get("sha256"), str)
        or not HEX64.match(cc["sha256"])
        or type(cc.get("size")) is not int
        or cc["size"] <= 0
        or not isinstance(cc.get("entrypoint"), str)
        or not ENTRYPOINT_RE.match(cc["entrypoint"])
    ):
        raise ReproBuildError(
            f"{where} closed_code must pin format='ustar-py-v1', sha256 (64 hex), positive size, and module:callable entrypoint"
        )
    wt = doc.get("weights")
    if not isinstance(wt, dict) or wt.get("format") != "files-v1" or wt.get("weights_hash") != wh:
        raise ReproBuildError(f"{where} weights must use format='files-v1' with weights_hash matching top-level weights_hash")
    wfiles = wt.get("files")
    if not isinstance(wfiles, list) or not wfiles:
        raise ReproBuildError(f"{where} weights must use format='files-v1' with non-empty files list")
    seen_paths: set[str] = set()
    for entry in wfiles:
        rel = entry.get("path") if isinstance(entry, dict) else None
        if (
            not isinstance(entry, dict)
            or not isinstance(rel, str)
            or not rel
            or rel.startswith("/")
            or "\\" in rel
            or any(seg in ("", ".", "..") for seg in rel.split("/"))
            or not (rel.startswith("base/") or rel.startswith("adapters/"))
            or (unified and rel.startswith("adapters/"))
            or not isinstance(entry.get("sha256"), str)
            or not HEX64.match(entry["sha256"])
            or type(entry.get("size")) is not int
            or entry["size"] <= 0
        ):
            raise ReproBuildError(f"{where} invalid weights.files entry: {entry!r}")
        if rel in seen_paths:
            raise ReproBuildError(f"{where} duplicate weights.files path: {rel!r}")
        seen_paths.add(rel)
    return doc


# --- verification against signed policies / digests -------------------------------------------------------

def _verify_signed_document_crypto(
    *,
    role: str,
    signed_path: Path,
    doc: dict[str, Any],
    roots_path: Path | None,
    rekor_bundle_path: Path | None,
    expected_roots_sha256: str = PRODUCTION_ROOTS_SHA256,
    allow_unpinned_roots: bool = False,
) -> dict[str, Any]:
    """Cryptographically verify signed-policy.json / signed-broker-release.json + Rekor proof via tee.verify.release_sign."""
    if roots_path is None or not Path(roots_path).is_file():
        raise ReproBuildError(
            f"cryptographic verification of {signed_path.name} requires --roots <roots-v1.json> "
            "(or pass --allow-unsigned-verify for payload-only structural check)"
        )
    roots_raw = Path(roots_path).read_bytes()
    actual_roots_sha = sha256_bytes(roots_raw)
    if not allow_unpinned_roots and actual_roots_sha != expected_roots_sha256:
        raise ReproBuildError(
            f"roots file {roots_path} sha256 {actual_roots_sha} != expected pin {expected_roots_sha256} "
            "(pass --expected-roots-sha256 <hex> or --allow-unpinned-roots for non-production roots)"
        )
    if rekor_bundle_path is None:
        default_rekor = (
            signed_path.with_name("broker-release-rekor-bundle.json")
            if role == "key-broker" or "broker" in signed_path.name
            else signed_path.with_name("rekor-bundle.json")
        )
        if default_rekor.is_file():
            rekor_bundle_path = default_rekor
        else:
            raise ReproBuildError(
                f"cryptographic verification of {signed_path.name} requires --rekor-bundle <path> "
                f"(sibling {default_rekor.name} not found; or pass --allow-unsigned-verify)"
            )
    try:
        root_dir = Path(__file__).resolve().parents[4]  # the root of the tree
        if str(root_dir) not in sys.path:
            sys.path.insert(0, str(root_dir))
        from tee.verify import release_sign as rs  # noqa: PLC0415
    except Exception as exc:
        raise ReproBuildError(
            f"cannot import tee.verify.release_sign for cryptographic signature/Rekor verification ({exc}); "
            "install tee requirements or pass --allow-unsigned-verify for structural check"
        ) from None

    roots_doc = json.loads(roots_raw.decode("utf-8"))
    rekor_doc = json.loads(Path(rekor_bundle_path).read_text(encoding="utf-8"))
    try:
        payload_bytes = base64.b64decode(doc["canonical_payload_b64"], validate=True)
        payload_preview = json.loads(payload_bytes.decode("utf-8"))
    except (binascii.Error, ValueError, UnicodeDecodeError) as exc:
        raise ReproBuildError(f"invalid canonical_payload_b64 in {signed_path}: {exc}") from None
    payload_sha = sha256_bytes(payload_bytes)
    schema = payload_preview.get("schema", "")
    now = int(time.time())
    try:
        if schema == "tl.broker-release/v1":
            if doc.get("release_sha256_hex") != payload_sha:
                raise ValueError("release_sha256_hex does not match canonical_payload_b64")
            payload = rs.verify_broker_release(roots_doc, doc, now=now)
        else:
            if "policy_sha256_hex" in doc and doc.get("policy_sha256_hex") != payload_sha:
                raise ValueError("policy_sha256_hex does not match canonical_payload_b64")
            payload = rs.verify_mac_release_policy(roots_doc, doc, now=now)
        rs.verify_mac_rekor_inclusion_bundle(roots_doc, rekor_doc, expected_sha256_hex=payload_sha)
        return payload
    except Exception as exc:
        raise ReproBuildError(f"cryptographic verification failed for {signed_path}: {exc}") from None


def expected_digests_from_target(
    verify_against: str,
    role: str,
    *,
    roots_path: Path | None = None,
    rekor_bundle_path: Path | None = None,
    expected_roots_sha256: str = PRODUCTION_ROOTS_SHA256,
    allow_unpinned_roots: bool = False,
    allow_unsigned_verify: bool = False,
) -> tuple[set[str], str]:
    """Parse --verify-against and return (expected_digests, verification_status).

    For signed policy / signed broker release envelopes (`canonical_payload_b64`), verifies pinned roots,
    threshold signatures, and Rekor inclusion proofs via `tee.verify.release_sign` unless `allow_unsigned_verify=True`.
    Unsigned JSON files without `canonical_payload_b64` are refused unless `allow_unsigned_verify=True`.
    """
    if SHA256_REF.match(verify_against):
        return {verify_against}, "digest_match_unsigned"
    path = Path(verify_against)
    if not path.is_file():
        raise ReproBuildError(f"--verify-against {verify_against!r} is neither a sha256 digest nor an existing file")
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ReproBuildError(f"cannot read --verify-against {path}: {exc}") from None
    if not isinstance(doc, dict):
        raise ReproBuildError(f"--verify-against {path} must contain a JSON object")

    if "canonical_payload_b64" in doc:
        if allow_unsigned_verify:
            try:
                payload = json.loads(base64.b64decode(doc["canonical_payload_b64"], validate=True).decode("utf-8"))
            except (binascii.Error, ValueError, UnicodeDecodeError) as exc:
                raise ReproBuildError(f"invalid canonical_payload_b64 in {path}: {exc}") from None
            status = "payload_match_unsigned"
        else:
            payload = _verify_signed_document_crypto(
                role=role,
                signed_path=path,
                doc=doc,
                roots_path=roots_path,
                rekor_bundle_path=rekor_bundle_path,
                expected_roots_sha256=expected_roots_sha256,
                allow_unpinned_roots=allow_unpinned_roots,
            )
            status = "signed_and_rekor_verified"
        schema = payload.get("schema", "")
        candidates: list[str] = []
        if role == "worker":
            for key in ("allowed_image_digests", "multi_tenant_worker_digests", "allowed_worker_image_digests"):
                if isinstance(payload.get(key), list) and (schema != "tl.broker-release/v1" or key != "allowed_image_digests"):
                    candidates.extend(str(x) for x in payload[key])
        elif role == "key-broker":
            if schema == "tl.broker-release/v1" and isinstance(payload.get("allowed_image_digests"), list):
                candidates.extend(str(x) for x in payload["allowed_image_digests"])
        else:
            if isinstance(payload.get("allowed_image_digests"), list):
                candidates.extend(str(x) for x in payload["allowed_image_digests"])
        valid = {c for c in candidates if SHA256_REF.match(c)}
        if not valid:
            raise ReproBuildError(f"no {role} image digests found in signed document {path} (schema={schema!r})")
        return valid, status

    if not allow_unsigned_verify:
        raise ReproBuildError(
            f"{path} is not a signed policy or broker-release envelope (missing canonical_payload_b64); "
            "pass --allow-unsigned-verify to match an unsigned digest file"
        )
    for key in ("image_digest", "containerimage.digest"):
        val = doc.get(key)
        if isinstance(val, str) and SHA256_REF.match(val):
            return {val}, "matches_manifest_unsigned"
    raise ReproBuildError(f"no verifiable digest found in {path}")


def _pinned_runtime_digest_from_tree(tree: SourceTree) -> str:
    """Read RUNTIME_IMAGE_DIGEST from qwen4_runtime.py in the source tree (empty string if unpinned)."""
    try:
        text = tree.read_bytes("tee/infra/gcp/images/qwen4_runtime.py").decode("utf-8")
    except (ReproBuildError, UnicodeDecodeError):
        return ""
    m = re.search(r'^RUNTIME_IMAGE_DIGEST\s*=\s*"(sha256:[0-9a-f]{64})"$', text, re.M)
    return m.group(1) if m else ""


# --- BuildKit driver & build orchestration ----------------------------------------------------------------

def builder_name_for(manifest: dict[str, Any]) -> str:
    hex_part = manifest["buildkit_digest"].split(":", 1)[1]
    return f"tl-repro-bk-{hex_part[:12]}"


def ensure_buildkit_builder(
    manifest: dict[str, Any],
    *,
    docker_bin: str = "docker",
    runner: RunnerFn = default_runner,
) -> str:
    name = builder_name_for(manifest)
    inspect = runner([docker_bin, "buildx", "inspect", name])
    if inspect.returncode == 0 and manifest["buildkit_image"] in inspect.stdout:
        return name
    if inspect.returncode == 0:
        runner([docker_bin, "buildx", "rm", "-f", name])
    create = runner([
        docker_bin, "buildx", "create",
        "--name", name,
        "--driver", "docker-container",
        "--driver-opt", f"image={manifest['buildkit_image']}",
        "--bootstrap",
    ])
    if create.returncode != 0:
        raise ReproBuildError(f"failed to create pinned BuildKit builder {name}: {create.stderr.strip()}")
    return name


def buildx_argv(
    prepared: PreparedContext,
    manifest: dict[str, Any],
    *,
    builder_name: str,
    oci_tar_path: Path,
    metadata_path: Path,
    build_contexts: dict[str, str] | None = None,
    docker_bin: str = "docker",
) -> list[str]:
    flags = manifest["reproducible_build_flags"]
    output_spec = (
        f"type=oci,dest={oci_tar_path},"
        f"rewrite-timestamp={'true' if flags['rewrite_timestamp'] else 'false'},"
        f"compression={flags['compression']},"
        f"compression-level={flags['compression_level']},"
        f"force-compression={'true' if flags['force_compression'] else 'false'},"
        f"oci-mediatypes={'true' if flags['oci_mediatypes'] else 'false'}"
    )
    argv = [
        docker_bin, "buildx", "build",
        "--builder", builder_name,
        f"--platform={manifest['platform']}",
        f"--provenance={'true' if flags['provenance'] else 'false'}",
        f"--sbom={'true' if flags['sbom'] else 'false'}",
        "--no-cache",
        "--file", prepared.dockerfile_in_tar,
        f"--build-arg=SOURCE_DATE_EPOCH={prepared.source_date_epoch}",
    ]
    for k, v in sorted(prepared.build_args.items()):
        argv.append(f"--build-arg={k}={v}")
    for k, v in sorted((build_contexts or {}).items()):
        argv.append(f"--build-context={k}={v}")
    argv += [
        "--metadata-file", str(metadata_path),
        "--output", output_spec,
        "-",
    ]
    return argv


@dataclass
class BuildResult:
    role: str
    digest: str
    context_sha256: str
    source_date_epoch: int
    oci_tar: Path | None
    runtime_digest: str | None = None
    verified_against: str | None = None
    verified_status: str | None = None
    argv: list[str] = field(default_factory=list)


def build_image(
    tree: SourceTree,
    role: str,
    *,
    manifest_path: Path | None = None,
    source_date_epoch: int | None = None,
    roots_path: Path | None = None,
    rekor_bundle_path: Path | None = None,
    expected_roots_sha256: str = PRODUCTION_ROOTS_SHA256,
    allow_unpinned_roots: bool = False,
    runtime_image: str | None = None,
    runtime_oci_layout: Path | None = None,
    allow_unpinned_runtime: bool = False,
    allow_unsigned_verify: bool = False,
    extra_build_args: dict[str, str] | None = None,
    out_dir: Path | None = None,
    verify_against: str | None = None,
    dry_run: bool = False,
    docker_bin: str = "docker",
    runner: RunnerFn = default_runner,
) -> BuildResult:
    """Build (or dry-run plan) one reproducible OCI image and optionally verify its digest."""
    manifest = load_release_manifest(tree, manifest_path)
    build_args = dict(extra_build_args or {})
    build_contexts: dict[str, str] = {}
    runtime_digest: str | None = None

    work_tmp = Path(tempfile.mkdtemp(prefix=f"tl-repro-{role}-")) if out_dir is None else None
    target_dir = work_tmp if out_dir is None else Path(out_dir).resolve()
    target_dir.mkdir(parents=True, exist_ok=True)

    try:
        if role == "worker":
            pinned_rt = _pinned_runtime_digest_from_tree(tree)
            if runtime_image and runtime_oci_layout:
                raise ReproBuildError("pass at most one of --runtime-image and --runtime-oci-layout")
            if runtime_image:
                if "@" not in runtime_image or not SHA256_REF.match(runtime_image.split("@", 1)[1]):
                    raise ReproBuildError(f"--runtime-image must be pinned with @sha256:<64 hex>, got {runtime_image!r}")
                build_args["QWEN4_RUNTIME_IMAGE"] = runtime_image
                runtime_digest = runtime_image.split("@", 1)[1]
            elif runtime_oci_layout:
                layout_path = Path(runtime_oci_layout).resolve()
                if layout_path.is_file():
                    runtime_digest = read_oci_manifest_digest(layout_path)
                    layout_dir = extract_oci_layout(layout_path, target_dir / "runtime-oci")
                elif layout_path.is_dir() and (layout_path / "oci-layout").is_file():
                    runtime_digest = read_oci_manifest_digest(layout_path)
                    layout_dir = layout_path
                else:
                    raise ReproBuildError(f"--runtime-oci-layout is not a valid OCI tar or layout dir: {layout_path}")
                build_args["QWEN4_RUNTIME_IMAGE"] = LOCAL_RUNTIME_CONTEXT_NAME
                build_contexts[LOCAL_RUNTIME_CONTEXT_NAME] = f"oci-layout://{layout_dir}"
            else:
                # Default zero-private-registry path: reproduce runtime locally first, then chain via oci-layout://.
                rt_dir = target_dir / "runtime-stage"
                rt_res = build_image(
                    tree,
                    "runtime",
                    manifest_path=manifest_path,
                    source_date_epoch=source_date_epoch,
                    out_dir=rt_dir,
                    dry_run=dry_run,
                    docker_bin=docker_bin,
                    runner=runner,
                )
                runtime_digest = rt_res.digest
                layout_dir = rt_dir / "runtime-oci"
                if not dry_run:
                    assert rt_res.oci_tar is not None
                    extract_oci_layout(rt_res.oci_tar, layout_dir)
                build_args["QWEN4_RUNTIME_IMAGE"] = LOCAL_RUNTIME_CONTEXT_NAME
                build_contexts[LOCAL_RUNTIME_CONTEXT_NAME] = f"oci-layout://{layout_dir}"
            if not dry_run and not allow_unpinned_runtime:
                if not pinned_rt:
                    raise ReproBuildError(
                        "qwen4_runtime.py has no pinned RUNTIME_IMAGE_DIGEST "
                        "(pass --allow-unpinned-runtime when bootstrapping a new runtime pin)"
                    )
                if not runtime_digest or runtime_digest != pinned_rt:
                    raise ReproBuildError(
                        f"rebuilt/supplied runtime digest {runtime_digest} != qwen4_runtime.py pin {pinned_rt} "
                        "(pass --allow-unpinned-runtime only when bootstrapping a new runtime pin)"
                    )

        prepared = prepare_context(
            tree,
            role,
            manifest,
            source_date_epoch=source_date_epoch,
            roots_path=roots_path,
            extra_build_args=build_args,
        )
        oci_tar = target_dir / f"{role}.oci.tar"
        metadata_path = target_dir / f"{role}.metadata.json"
        bname = builder_name_for(manifest)
        argv = buildx_argv(
            prepared,
            manifest,
            builder_name=bname,
            oci_tar_path=oci_tar,
            metadata_path=metadata_path,
            build_contexts=build_contexts,
            docker_bin=docker_bin,
        )
        if dry_run:
            if out_dir is not None:
                (target_dir / f"{role}.context.tar").write_bytes(prepared.context_tar)
            return BuildResult(
                role=role,
                digest="",
                context_sha256=prepared.context_sha256,
                source_date_epoch=prepared.source_date_epoch,
                oci_tar=None,
                runtime_digest=runtime_digest,
                argv=argv,
            )

        ensure_buildkit_builder(manifest, docker_bin=docker_bin, runner=runner)
        res = runner(argv, stdin=prepared.context_tar)
        if res.returncode != 0:
            raise ReproBuildError(f"buildx build failed for {role} (exit {res.returncode}): {res.stderr.strip()[-1000:]}")
        if not oci_tar.is_file():
            raise ReproBuildError(f"buildx succeeded but did not write {oci_tar}")

        digest = read_oci_manifest_digest(oci_tar)
        if metadata_path.is_file():
            meta = json.loads(metadata_path.read_text(encoding="utf-8"))
            meta_digest = meta.get("containerimage.digest", "")
            if meta_digest and meta_digest != digest:
                raise ReproBuildError(f"metadata digest {meta_digest} != OCI archive digest {digest}")

        verified_status: str | None = None
        if verify_against is not None:
            verify_roots = roots_path
            if verify_roots is None and Path(verify_against).is_file():
                sibling_roots = Path(verify_against).with_name("roots-v1.json")
                if sibling_roots.is_file():
                    verify_roots = sibling_roots
            expected, verified_status = expected_digests_from_target(
                verify_against,
                role,
                roots_path=verify_roots,
                rekor_bundle_path=rekor_bundle_path,
                expected_roots_sha256=expected_roots_sha256,
                allow_unpinned_roots=allow_unpinned_roots,
                allow_unsigned_verify=allow_unsigned_verify,
            )
            if digest not in expected:
                raise ReproBuildError(
                    f"DIGEST MISMATCH for {role}: built {digest}, expected one of {sorted(expected)}"
                )

        return BuildResult(
            role=role,
            digest=digest,
            context_sha256=prepared.context_sha256,
            source_date_epoch=prepared.source_date_epoch,
            oci_tar=oci_tar if out_dir is not None else None,
            runtime_digest=runtime_digest,
            verified_against=verify_against,
            verified_status=verified_status,
            argv=argv,
        )
    finally:
        if work_tmp is not None:
            shutil.rmtree(work_tmp, ignore_errors=True)


def _default_repo_root() -> Path:
    here = Path(__file__).resolve().parent
    proc = subprocess.run(["git", "-C", str(here), "rev-parse", "--show-toplevel"], capture_output=True, env=_clean_git_env())
    if proc.returncode != 0:
        raise ReproBuildError("not inside a git repository; pass --repo or --source-dir")
    return Path(proc.stdout.decode("utf-8").strip())


def _parse_build_args(items: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items:
        k, sep, v = item.partition("=")
        if not sep or not k:
            raise ReproBuildError(f"--build-arg must be KEY=VALUE, got {item!r}")
        out[k] = v
    return out


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--role", required=True, choices=ROLES, help="image role to build reproducibly")
    ap.add_argument("--repo", type=Path, default=None, help="git repository path (default: auto-detect)")
    ap.add_argument("--commit", default="HEAD", help="git commit/ref to read (git objects only; default HEAD)")
    ap.add_argument("--prefix", default=None, help="tree prefix inside repo (default: auto-detected)")
    ap.add_argument("--source-dir", type=Path, default=None, help="build from a plain exported directory instead of git")
    ap.add_argument("--manifest", type=Path, default=None, help="override release-manifest.json path")
    ap.add_argument("--source-date-epoch", type=int, default=None, help="override SOURCE_DATE_EPOCH from release-manifest.json")
    ap.add_argument("--roots", type=Path, default=None, help="override roots-v1.json (staged at macapp/Resources/TEE/roots-v1.json)")
    ap.add_argument("--rekor-bundle", type=Path, default=None, help="Rekor inclusion bundle JSON for cryptographic --verify-against")
    ap.add_argument("--expected-roots-sha256", default=PRODUCTION_ROOTS_SHA256, help="expected sha256 hex of roots-v1.json for cryptographic --verify-against")
    ap.add_argument("--allow-unpinned-roots", action="store_true", help="skip roots-v1.json sha256 pin check (non-production/test roots only)")
    ap.add_argument("--runtime-image", default=None, help="worker only: digest-pinned runtime registry ref (@sha256:...)")
    ap.add_argument("--runtime-oci-layout", type=Path, default=None, help="worker only: pre-built runtime OCI tar or layout dir")
    ap.add_argument("--allow-unpinned-runtime", action="store_true", help="allow chaining a worker onto a runtime digest differing from qwen4_runtime.py")
    ap.add_argument("--allow-unsigned-verify", action="store_true", help="skip cryptographic signature/Rekor check on --verify-against JSON (structural payload check only)")
    ap.add_argument("--build-arg", action="append", default=[], help="KEY=VALUE build argument (repeatable)")
    ap.add_argument("--out", type=Path, default=None, help="output directory to keep OCI tar and metadata")
    ap.add_argument("--verify-against", default=None, help="sha256:<hex> or path to signed-policy.json / signed-broker-release.json")
    ap.add_argument("--dry-run", action="store_true", help="build deterministic context tar and print plan without invoking Docker")
    ap.add_argument("--docker", default="docker", help="docker executable (default: docker)")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        tree: SourceTree = DirTree(args.source_dir) if args.source_dir is not None else GitTree(
            args.repo or _default_repo_root(), args.commit, args.prefix
        )
        res = build_image(
            tree,
            args.role,
            manifest_path=args.manifest,
            source_date_epoch=args.source_date_epoch,
            roots_path=args.roots,
            rekor_bundle_path=args.rekor_bundle,
            expected_roots_sha256=args.expected_roots_sha256,
            allow_unpinned_roots=args.allow_unpinned_roots,
            runtime_image=args.runtime_image,
            runtime_oci_layout=args.runtime_oci_layout,
            allow_unpinned_runtime=args.allow_unpinned_runtime,
            allow_unsigned_verify=args.allow_unsigned_verify,
            extra_build_args=_parse_build_args(args.build_arg),
            out_dir=args.out,
            verify_against=args.verify_against,
            dry_run=args.dry_run,
            docker_bin=args.docker,
        )
    except ReproBuildError as exc:
        print(f"repro_build: ERROR: {exc}", file=sys.stderr)
        return 1
    summary: dict[str, Any] = {
        "role": res.role,
        "context_sha256": res.context_sha256,
        "source_date_epoch": res.source_date_epoch,
    }
    if res.runtime_digest:
        summary["runtime_digest"] = res.runtime_digest
    if res.digest:
        summary["image_digest"] = res.digest
    if res.oci_tar:
        summary["oci_tar"] = str(res.oci_tar)
    if res.verified_against:
        summary["verified_against"] = res.verified_against
    if res.verified_status:
        summary["verified_status"] = res.verified_status
    if args.dry_run:
        summary["dry_run"] = True
        summary["argv"] = res.argv
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
