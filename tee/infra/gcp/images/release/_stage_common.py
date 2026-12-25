"""Shared helpers of the four reproducible Cloud Build stage scripts (runtime, worker, key-broker, scheduler).

Standard library only. The scripts are run as `python3 -I`, which keeps the script's own folder off
`sys.path`, so each one adds this folder explicitly before importing this module.

verify_stage.py does NOT import this file. It is the independent check of what these helpers write.

Everything here reads the repository through git objects of one commit (`git ls-tree`, `git cat-file`),
never through the working tree, and stages a deterministic USTAR `context.tar` + pinned BuildKit scripts
matching `tee/infra/gcp/images/repro_build.py` byte for byte.
"""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import re
import shlex
import subprocess
import sys
import tarfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

# --- the one model-server runtime -------------------------------------------------------------------------

def _load_runtime():
    """tee/infra/gcp/images/qwen4_runtime.py, the one place the vLLM build, its pins and the runtime image digest are written."""
    path = Path(__file__).resolve().parents[1] / "qwen4_runtime.py"
    spec = importlib.util.spec_from_file_location("qwen4_runtime", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("qwen4_runtime", module)
    spec.loader.exec_module(module)
    return module


RUNTIME = _load_runtime()

# --- constants the images share ---------------------------------------------------------------------------

# The public YubiKey roots file: the production trust anchor baked into the worker and the key broker.
# macapp/Sources/ThreadlineTEECore/ProductionRootsLock.swift pins the same value (a test compares them).
PRODUCTION_ROOTS_SHA256 = "6ac959979d10b82979eef1da25fee81072001695612e76c4af46dac5966f8691"

DEFAULT_PROJECT = "byblios-security-lab-261120"
DEFAULT_REGION = "us-central1"
DEFAULT_REPOSITORY = "threadline-teegen"
BUILD_SERVICE_ACCOUNT = "tl-spike-build"

# Named placeholder refused whenever closed-pins.json carries an unpinned weights hash.
WEIGHTS_HASH_PLACEHOLDER = "sha256:0000000000000000000000000000000000000000000000000000000000000001"
# Weights hash used only for a commit that has no closed-pins.json.
DEFAULT_WEIGHTS_HASH = "sha256:e13beb89a57d1d1171e7641a8e3b7fa83f9cee58c28e1e07046f4bf28f6e267a"

# Where the tree (the Docker build context) may sit inside the repository, when it is not at the root.
NESTED_PREFIX = "consumer/threadline"

RUNTIME_DOCKERFILE = "tee/infra/gcp/images/Dockerfile.qwen4-runtime"
WORKER_DOCKERFILE = "tee/infra/gcp/images/Dockerfile.tee-gen-qwen4"
BROKER_DOCKERFILE = "tee/infra/gcp/images/Dockerfile.key-broker"
SCHEDULER_DOCKERFILE = "tee/scheduler/Dockerfile"
DOCKERIGNORE = ".dockerignore"
RELEASE_MANIFEST_PATH = "tee/infra/gcp/images/release-manifest.json"
CLOSED_PINS_PATH = "tee/gen_perimeter/closed-pins.json"
# Canonical context path for roots-v1.json in both Cloud Build and outsider repro_build.py (zero COPY history drift).
ROOTS_CONTEXT_PATH = "macapp/Resources/TEE/roots-v1.json"

CONTEXT_TAR = "context.tar"
BUILDER_NAME = "tl-repro-builder"
REPRO_OUTPUT_FLAGS = "rewrite-timestamp=true,compression=gzip,compression-level=1,force-compression=true,oci-mediatypes=true"

SHA256_REF = re.compile(r"^sha256:[0-9a-f]{64}$")
HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
ENTRYPOINT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*:[A-Za-z_][A-Za-z0-9_]*$")
FORBIDDEN_CONTEXT_MEMBER = re.compile(
    r"(^|/)(tests?|__pycache__)/"
    r"|(^|/)(test_[^/]*|conftest\.py|README\.md)$"
    r"|\.(pyc|whl|safetensors)$"
)
# Every Python file of tee/gen_perimeter that may enter a build context or an image. Anything else in that folder (except
# closed-pins.json) is refused, so a new module is listed on purpose: here, in the worker Dockerfile, in repro_build.py and in
# verify_stage.py. Tests compare the four.
GEN_PERIMETER_DIR = "tee/gen_perimeter/"
PUBLIC_GEN_PERIMETER_FILES = frozenset({
    "__init__.py", "artifact_loader.py", "batch_supervisor.py", "box.py", "c7_canary_harness.py", "cache_probe.py",
    "decryptor.py", "model_files.py", "page.py", "protocol.py", "provenance.py", "recipe_env.py", "runner.py", "sealer.py",
    "serving.py", "vllm_launcher.py",
})


def forbidden_context_member(path: str) -> bool:
    """True for a file that must never enter a build context."""
    if FORBIDDEN_CONTEXT_MEMBER.search(path):
        return True
    if path.startswith(GEN_PERIMETER_DIR) and path != CLOSED_PINS_PATH:
        return path[len(GEN_PERIMETER_DIR):] not in PUBLIC_GEN_PERIMETER_FILES
    return False


class StageError(Exception):
    """A refusal: the message says what is wrong. The scripts print it and exit 2."""


# --- hashing and text helpers -----------------------------------------------------------------------------

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def assert_no_dollar(name: str, text: str) -> None:
    """Cloud Build treats any `$` in cloudbuild.yaml as a substitution: an unexpanded one fails the build."""
    if "$" in text:
        line = next(i for i, ln in enumerate(text.split("\n"), 1) if "$" in ln)
        raise StageError(f"{name} line {line} contains '$' (every value must be expanded when the file is written)")


def short(commit: str) -> str:
    return commit[:8]


# --- git --------------------------------------------------------------------------------------------------

def _git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["LC_ALL"] = "C"
    env["GIT_OPTIONAL_LOCKS"] = "0"
    return env


class Repo:
    """Read access to the objects of one repository. Nothing here looks at the working tree or the index."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def git(self, *args: str, stdin: bytes | None = None) -> bytes:
        proc = subprocess.run(
            ["git", "-C", str(self.path), "-c", "core.quotepath=off", *args],
            input=stdin, capture_output=True, env=_git_env(), check=False,
        )
        if proc.returncode != 0:
            raise StageError(f"git {' '.join(args[:3])} failed: {proc.stderr.decode('utf-8', 'replace').strip()}")
        return proc.stdout

    def resolve_commit(self, rev: str) -> str:
        if not rev or rev.startswith("-"):
            raise StageError(f"not a commit: {rev!r}")
        out = self.git("rev-parse", "--verify", "--end-of-options", rev + "^{commit}").decode().strip()
        if not HEX40.match(out):
            raise StageError(f"{rev!r} did not resolve to a 40-hex commit")
        return out

    def detect_prefix(self, commit: str) -> str:
        """"" when the tree is at the repository root, else NESTED_PREFIX."""
        if self.git("ls-tree", "--name-only", commit, "--", RELEASE_MANIFEST_PATH).strip():
            return ""
        return NESTED_PREFIX

    def commit_time(self, commit: str) -> int:
        return int(self.git("show", "-s", "--format=%ct", commit).decode().strip())

    def tree(self, commit: str, prefix: str) -> dict[str, tuple[str, str]]:
        """{path relative to prefix: (mode, blob oid)} for every regular file of the commit under prefix."""
        tree_ref = f"{commit}:{prefix}" if prefix else commit
        raw = self.git("ls-tree", "-r", "-z", tree_ref)
        files: dict[str, tuple[str, str]] = {}
        for entry in raw.split(b"\0"):
            if not entry:
                continue
            meta, _, name = entry.partition(b"\t")
            mode, kind, oid = meta.decode().split()
            if kind != "blob":
                continue
            files[name.decode("utf-8")] = (mode, oid)
        return files

    def blobs(self, oids: Iterable[str]) -> dict[str, bytes]:
        wanted = sorted(set(oids))
        if not wanted:
            return {}
        raw = self.git("cat-file", "--batch", stdin=("\n".join(wanted) + "\n").encode())
        out: dict[str, bytes] = {}
        pos = 0
        for oid in wanted:
            nl = raw.index(b"\n", pos)
            header = raw[pos:nl].decode().split()
            if len(header) != 3 or header[1] != "blob" or header[0] != oid:
                raise StageError(f"git cat-file gave {raw[pos:nl]!r} for {oid}")
            size = int(header[2])
            out[oid] = raw[nl + 1:nl + 1 + size]
            pos = nl + 1 + size + 1
        return out

    def file(self, commit: str, prefix: str, path: str) -> bytes:
        ref = f"{commit}:{prefix}/{path}" if prefix else f"{commit}:{path}"
        return self.git("cat-file", "blob", ref)


def default_repo_path() -> Path:
    here = Path(__file__).resolve().parent
    out = subprocess.run(["git", "-C", str(here), "rev-parse", "--show-toplevel"], capture_output=True, env=_git_env())
    if out.returncode != 0:
        raise StageError("cannot find the repository this script lives in; pass --repo")
    return Path(out.stdout.decode().strip())


def refuse_inside_git(out_dir: Path) -> None:
    """A staged context must live outside every git work tree: its .gitignore would shape what gcloud uploads."""
    probe = out_dir.resolve()
    for parent in [probe, *probe.parents]:
        if (parent / ".git").exists():
            raise StageError(f"--out {out_dir} is inside the git work tree {parent}; stage under a folder outside every repository")


def prepare_out_dir(out_dir: Path) -> Path:
    out_dir = Path(out_dir)
    refuse_inside_git(out_dir)
    if out_dir.exists() and any(out_dir.iterdir()):
        raise StageError(f"--out {out_dir} exists and is not empty; use a fresh folder")
    out_dir.mkdir(parents=True, exist_ok=True)
    return out_dir.resolve()


# --- release manifest & closed pins -----------------------------------------------------------------------

def read_release_manifest(repo: Repo, commit: str, prefix: str, files: dict[str, tuple[str, str]]) -> dict[str, Any]:
    if RELEASE_MANIFEST_PATH not in files:
        raise StageError(f"{RELEASE_MANIFEST_PATH} is not in commit {commit[:8]}")
    raw = repo.file(commit, prefix, RELEASE_MANIFEST_PATH)
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise StageError(f"{RELEASE_MANIFEST_PATH} at {commit[:8]} is not valid JSON: {exc}") from None
    if not isinstance(doc, dict) or doc.get("schema") != "threadline-release-manifest-v1":
        raise StageError(f"{RELEASE_MANIFEST_PATH} schema must be 'threadline-release-manifest-v1'")
    epoch = doc.get("source_date_epoch")
    if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch <= 0:
        raise StageError(f"{RELEASE_MANIFEST_PATH} source_date_epoch must be a positive integer")
    for key in ("buildkit_digest", "dockerfile_syntax_digest"):
        val = doc.get(key, "")
        if not isinstance(val, str) or not SHA256_REF.match(val):
            raise StageError(f"{RELEASE_MANIFEST_PATH} {key} must be sha256:<64 hex>")
    if not str(doc.get("buildkit_image", "")).endswith("@" + doc["buildkit_digest"]):
        raise StageError(f"{RELEASE_MANIFEST_PATH} buildkit_image must end with @{doc['buildkit_digest']}")
    if not str(doc.get("dockerfile_syntax_image", "")).endswith("@" + doc["dockerfile_syntax_digest"]):
        raise StageError(f"{RELEASE_MANIFEST_PATH} dockerfile_syntax_image must end with @{doc['dockerfile_syntax_digest']}")
    return doc


def _contains_gcs_uri(obj: Any) -> bool:
    if isinstance(obj, str):
        return "gs://" in obj.lower()
    if isinstance(obj, dict):
        return any(_contains_gcs_uri(k) or _contains_gcs_uri(v) for k, v in obj.items())
    if isinstance(obj, list):
        return any(_contains_gcs_uri(v) for v in obj)
    return False


def read_closed_pins(repo: Repo, commit: str, prefix: str, files: dict[str, tuple[str, str]]) -> tuple[dict[str, Any], bytes]:
    if CLOSED_PINS_PATH not in files:
        raise StageError(f"{CLOSED_PINS_PATH} is not in commit {commit[:8]}")
    raw = repo.file(commit, prefix, CLOSED_PINS_PATH)
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise StageError(f"{CLOSED_PINS_PATH} at {commit[:8]} is not valid JSON: {exc}") from None
    if not isinstance(doc, dict) or doc.get("schema") != "threadline-closed-pins-v1":
        raise StageError(f"{CLOSED_PINS_PATH} schema must be 'threadline-closed-pins-v1'")
    if "image_digest" in doc:
        raise StageError(f"{CLOSED_PINS_PATH} must not contain 'image_digest' (supervisor must trust launcher OIDC only)")
    if _contains_gcs_uri(doc):
        raise StageError(f"{CLOSED_PINS_PATH} must not contain any gs:// URL")
    for field_name in ("model_family", "served_model_name"):
        val = doc.get(field_name)
        if not isinstance(val, str) or not val.strip() or any(ch.isspace() for ch in val):
            raise StageError(f"{CLOSED_PINS_PATH} {field_name} must be a non-empty token string")
    unified = doc.get("unified_0lora")
    if not isinstance(unified, bool):
        raise StageError(f"{CLOSED_PINS_PATH} unified_0lora must be a boolean")
    wh = doc.get("weights_hash", "")
    if not isinstance(wh, str) or not SHA256_REF.match(wh) or wh == WEIGHTS_HASH_PLACEHOLDER:
        raise StageError(f"{CLOSED_PINS_PATH} has an unpinned or malformed weights_hash: {wh!r}")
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
        raise StageError(
            f"{CLOSED_PINS_PATH} closed_code must pin format='ustar-py-v1', sha256 (64 hex), positive size, and module:callable entrypoint"
        )
    wt = doc.get("weights")
    if not isinstance(wt, dict) or wt.get("format") != "files-v1" or wt.get("weights_hash") != wh:
        raise StageError(f"{CLOSED_PINS_PATH} weights must have format='files-v1' and weights_hash matching top-level weights_hash")
    wfiles = wt.get("files")
    if not isinstance(wfiles, list) or not wfiles:
        raise StageError(f"{CLOSED_PINS_PATH} weights.files must be a non-empty list")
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
            raise StageError(f"{CLOSED_PINS_PATH} weights file entry must pin safe base/ or adapters/ path, sha256 (64 hex), and positive size: {entry!r}")
        if rel in seen_paths:
            raise StageError(f"{CLOSED_PINS_PATH} lists duplicate weights file path: {rel!r}")
        seen_paths.add(rel)
    return doc, raw


def read_broker_build_args(manifest: dict[str, Any]) -> dict[str, str]:
    raw = manifest.get("broker_build_args")
    if not isinstance(raw, dict):
        raise StageError(f"{RELEASE_MANIFEST_PATH} is missing broker_build_args")
    out = {k: str(v) for k, v in raw.items() if k != "BROKER_ROOTS_PATH"}
    pool_max = out.get("TL_POOL_GENERATION_MAX_TENANTS", "")
    if not pool_max.isdigit() or int(pool_max) < 1:
        raise StageError(f"{RELEASE_MANIFEST_PATH} broker_build_args.TL_POOL_GENERATION_MAX_TENANTS must be a positive integer")
    return out


def require_reproducible_dockerfile(dockerfile_text: str, manifest: dict[str, Any], role: str) -> None:
    lines = dockerfile_text.splitlines()
    want_syntax = f"# syntax={manifest['dockerfile_syntax_image']}"
    if not lines or lines[0].strip() != want_syntax:
        raise StageError(f"{role} Dockerfile line 1 must be {want_syntax!r}")
    non_comment = "\n".join(ln for ln in lines if not ln.lstrip().startswith("#"))
    if "ARG SOURCE_DATE_EPOCH" not in non_comment:
        raise StageError(f"{role} Dockerfile must declare ARG SOURCE_DATE_EPOCH")
    if "PYTHONNOUSERSITE=1" not in non_comment:
        raise StageError(f"{role} Dockerfile must set PYTHONNOUSERSITE=1")
    if re.search(r"\b(useradd|groupadd)\b", non_comment):
        raise StageError(f"{role} Dockerfile must not use useradd/groupadd")
    seen_from = False
    for ins in parse_dockerfile(dockerfile_text):
        if ins.keyword == "FROM":
            seen_from = True
        elif seen_from and ins.keyword == "ARG":
            for tok in shlex.split(ins.args):
                if tok.split("=", 1)[0] == "QWEN4_RUNTIME_IMAGE":
                    raise StageError(f"{role} Dockerfile must not redeclare ARG QWEN4_RUNTIME_IMAGE after FROM (leaks into OCI history)")
    folded = " ".join(non_comment.replace("\\\n", " ").split())
    for m in re.finditer(r"pip install\b[^&;]*", folded):
        if "--no-compile" not in m.group(0):
            raise StageError(f"{role} Dockerfile pip install missing --no-compile")


# --- .dockerignore ----------------------------------------------------------------------------------------

def _glob_to_regex(pattern: str) -> str:
    """Translate one .dockerignore pattern like moby's fileutils does: `*` and `?` stay inside a segment, `**` crosses."""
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
                body = pattern[i + 1:j]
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
    regex: re.Pattern
    negated: bool
    text: str


class Dockerignore:
    """A .dockerignore: the last matching line decides, and a rule that matches a parent folder covers what is inside."""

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
            self.rules.append(IgnoreRule(re.compile(_glob_to_regex(line)), negated, raw.strip()))

    def ignored(self, path: str) -> bool:
        parts = path.split("/")
        candidates = ["/".join(parts[:k]) for k in range(1, len(parts) + 1)]
        matched = False
        for rule in self.rules:
            if any(rule.regex.match(c) for c in candidates):
                matched = not rule.negated
        return matched


# --- Dockerfile reading -----------------------------------------------------------------------------------

@dataclass
class Instr:
    keyword: str
    args: str
    raw: str
    first_line: int
    last_line: int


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
        out.append(Instr(keyword.upper(), rest.strip(), "\n".join(lines[start:i]), start + 1, i))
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


def expand_vars(text: str, values: dict[str, str]) -> str:
    def repl(match: re.Match) -> str:
        name = match.group(1) or match.group(2)
        if name not in values:
            raise StageError(f"Dockerfile uses ${{{name}}} which no ARG defines")
        return values[name]
    return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", repl, text)


def single(instrs: list[Instr], label: str, pred: Callable[[Instr], bool]) -> Instr:
    hits = [ins for ins in instrs if pred(ins)]
    if len(hits) != 1:
        raise StageError(f"expected exactly one {label} in the Dockerfile, found {len(hits)}")
    return hits[0]


# --- COPY resolution --------------------------------------------------------------------------------------

@dataclass
class CopyOp:
    """One COPY instruction resolved against the files of a commit."""

    line: int
    text: str
    sources: list[str]
    dest: str
    dest_is_dir: bool
    pairs: list[tuple[str, str]] = field(default_factory=list)
    dir_sources: list[str] = field(default_factory=list)
    external: list[str] = field(default_factory=list)


def parse_copy(ins: Instr, values: dict[str, str]) -> tuple[list[str], str]:
    if ins.args.lstrip().startswith("["):
        raise StageError(f"line {ins.first_line}: JSON-form COPY is not supported by the stage scripts")
    tokens = shlex.split(ins.args)
    flags = [t for t in tokens if t.startswith("--")]
    for flag in flags:
        if flag.startswith("--from"):
            raise StageError(f"line {ins.first_line}: COPY --from is not supported by the stage scripts")
    tokens = [expand_vars(t, values) for t in tokens if not t.startswith("--")]
    if len(tokens) < 2:
        raise StageError(f"line {ins.first_line}: COPY without a source and a destination")
    return [t[2:] if t.startswith("./") else t for t in tokens[:-1]], tokens[-1]


def _has_glob(text: str) -> bool:
    return any(ch in text for ch in "*?[")


def resolve_copy(ins: Instr, values: dict[str, str], files: dict[str, tuple[str, str]], ignore: Dockerignore,
                 external: frozenset[str] = frozenset()) -> CopyOp:
    """Which files of the commit this COPY puts in the image, and where. Sources that .dockerignore drops are not copied."""
    sources, dest = parse_copy(ins, values)
    dest_is_dir = dest.endswith("/") or len(sources) > 1
    op = CopyOp(ins.first_line, ins.raw, sources, dest, dest_is_dir)
    for src in sources:
        if src in external:
            op.external.append(src)
            continue
        clean = src.rstrip("/")
        if clean in files:
            candidates = [clean]
            is_dir = False
        elif _has_glob(clean):
            rx = re.compile(_glob_to_regex(clean))
            candidates = sorted(p for p in files if rx.match(p))
            is_dir = False
            dest_is_dir = True
        else:
            candidates = sorted(p for p in files if p.startswith(clean + "/"))
            is_dir = True
        chosen = [p for p in candidates if not ignore.ignored(p)]
        if not chosen:
            raise StageError(f"line {ins.first_line}: COPY source {src!r} matches no file of the commit after .dockerignore")
        if is_dir:
            op.dir_sources.append(clean)
            dest_is_dir = True
            for p in chosen:
                op.pairs.append((p, dest.rstrip("/") + "/" + p[len(clean) + 1:]))
        else:
            for p in chosen:
                target = dest.rstrip("/") + "/" + p.rsplit("/", 1)[-1] if dest_is_dir else dest
                op.pairs.append((p, target))
    op.dest_is_dir = dest_is_dir
    return op


# --- deterministic tar & YAML -----------------------------------------------------------------------------

def deterministic_context_tar(members: dict[str, tuple[int, bytes]], mtime: int) -> bytes:
    """USTAR archive of regular files only: sorted names, canonical 0644/0755 mode, owner root, fixed mtime."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name in sorted(members):
            mode, data = members[name]
            if mode not in (0o644, 0o755):
                raise StageError(f"non-canonical mode {oct(mode)} for {name}")
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = mtime
            info.mode = mode
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            info.type = tarfile.REGTYPE
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def canonical_mode(git_mode: str) -> int:
    if git_mode == "100755":
        return 0o755
    if git_mode == "100644":
        return 0o644
    raise StageError(f"unsupported git file mode {git_mode!r}")


def yaml_scalar(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=True)
    raise TypeError(f"cannot write {value!r} as a YAML scalar")


def _emit_block(text: str, indent: int) -> list[str]:
    if text.startswith((" ", "\t", "\n")):
        raise StageError("a multi-line YAML value must not start with whitespace")
    body = text if text.endswith("\n") else text + "\n"
    pad = " " * indent
    return [(pad + ln) if ln.strip() else "" for ln in body.rstrip("\n").split("\n")]


def yaml_lines(value: object, indent: int = 0) -> list[str]:
    pad = " " * indent
    lines: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(item, (dict, list)):
                lines.append(f"{pad}{key}:")
                lines.extend(yaml_lines(item, indent + 2))
            elif isinstance(item, str) and "\n" in item:
                lines.append(f"{pad}{key}: |")
                lines.extend(_emit_block(item, indent + 2))
            else:
                lines.append(f"{pad}{key}: {yaml_scalar(item)}")
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, dict):
                inner = yaml_lines(item, indent + 2)
                lines.append(f"{pad}- {inner[0].lstrip()}")
                lines.extend(inner[1:])
            elif isinstance(item, str) and "\n" in item:
                lines.append(f"{pad}- |")
                lines.extend(_emit_block(item, indent + 2))
            else:
                lines.append(f"{pad}- {yaml_scalar(item)}")
    else:
        raise TypeError(f"cannot write {value!r} as YAML")
    return lines


def yaml_dumps(doc: dict) -> str:
    return "\n".join(yaml_lines(doc)) + "\n"


# --- unified reproducible BuildKit Cloud Build steps ------------------------------------------------------

MAX_STEP_ARG_CHARS = 10_000
SMOKE_WORD = re.compile(r"[A-Za-z0-9_.:/=,@+-]+")
SMOKE_CONTEXT_DIR = "/workspace"


def smoke_tag_for(role: str) -> str:
    return f"local-smoke-{role}:latest"


def _build_arg_flags(source_date_epoch: int, build_args: dict[str, str]) -> list[str]:
    flags = [f"--build-arg=SOURCE_DATE_EPOCH={source_date_epoch}"]
    for k, v in sorted(build_args.items()):
        flags.append(f"--build-arg={k}={v}")
    return flags


def render_build_script(
    *,
    role: str,
    buildkit_image: str,
    dockerfile_in_tar: str,
    source_date_epoch: int,
    build_args: dict[str, str],
) -> str:
    """Step 1 script: create pinned BuildKit builder, produce reproducible OCI tar, and load smoke tag."""
    arg_flags = " ".join(shlex.quote(f) for f in _build_arg_flags(source_date_epoch, build_args))
    smoke_tag = smoke_tag_for(role)
    lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        f"docker buildx rm -f {BUILDER_NAME} >/dev/null 2>&1 || true",
        f"docker buildx create --name {BUILDER_NAME} --driver docker-container --driver-opt image={shlex.quote(buildkit_image)} --bootstrap",
        (
            f"docker buildx build --builder {BUILDER_NAME} --platform=linux/amd64 --provenance=false --sbom=false --no-cache "
            f"--file {shlex.quote(dockerfile_in_tar)} {arg_flags} "
            f"--metadata-file {SMOKE_CONTEXT_DIR}/build.metadata.json "
            f"--output type=oci,dest={SMOKE_CONTEXT_DIR}/image.oci.tar,{REPRO_OUTPUT_FLAGS} "
            f"- < {SMOKE_CONTEXT_DIR}/{CONTEXT_TAR}"
        ),
        f"tar -xOf {SMOKE_CONTEXT_DIR}/image.oci.tar index.json | grep -q 'application/vnd.oci.image.manifest.v1+json'",
        f"test \"$(tar -xOf {SMOKE_CONTEXT_DIR}/image.oci.tar index.json | grep -o '\"digest\"' | wc -l | tr -d ' ')\" -eq 1",
        (
            f"docker buildx build --builder {BUILDER_NAME} --platform=linux/amd64 --provenance=false --sbom=false "
            f"--file {shlex.quote(dockerfile_in_tar)} {arg_flags} "
            f"--output type=docker,name={shlex.quote(smoke_tag)},rewrite-timestamp=true "
            f"- < {SMOKE_CONTEXT_DIR}/{CONTEXT_TAR}"
        ),
    ]
    return "\n".join(lines) + "\n"


def render_push_script(
    *,
    tag: str,
    dockerfile_in_tar: str,
    source_date_epoch: int,
    build_args: dict[str, str],
) -> str:
    """Step 3 script (runs ONLY after smoke passes): push exact OCI manifest via pinned BuildKit and assert digest parity."""
    arg_flags = " ".join(shlex.quote(f) for f in _build_arg_flags(source_date_epoch, build_args))
    extract_sed = r's/.*"containerimage\.digest"[[:space:]]*:[[:space:]]*"\(sha256:[0-9a-f]\{64\}\)".*/\1/p'
    lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        f"trap 'docker buildx rm -f {BUILDER_NAME} >/dev/null 2>&1 || true' EXIT",
        (
            f"docker buildx build --builder {BUILDER_NAME} --platform=linux/amd64 --provenance=false --sbom=false "
            f"--file {shlex.quote(dockerfile_in_tar)} {arg_flags} "
            f"--metadata-file {SMOKE_CONTEXT_DIR}/push.metadata.json "
            f"--output type=registry,name={shlex.quote(tag)},{REPRO_OUTPUT_FLAGS} "
            f"- < {SMOKE_CONTEXT_DIR}/{CONTEXT_TAR}"
        ),
        f"BUILD_DIGEST=$(sed -n '{extract_sed}' {SMOKE_CONTEXT_DIR}/build.metadata.json | head -n 1)",
        f"PUSH_DIGEST=$(sed -n '{extract_sed}' {SMOKE_CONTEXT_DIR}/push.metadata.json | head -n 1)",
        'test -n "$BUILD_DIGEST"',
        'test "$BUILD_DIGEST" = "$PUSH_DIGEST"',
        f'echo "PUSHED_OCI_DIGEST {tag} $PUSH_DIGEST"',
    ]
    return "\n".join(lines) + "\n"


def smoke_step(step_id: str, tag: str, script_name: str, env: tuple[str, ...] = ()) -> dict:
    """Fail-closed smoke step: bash runs ONE plain `docker run --network=none` reading the staged script on stdin."""
    words = ["docker", "run", "--rm", "-i", "--network=none"]
    for item in env:
        words += ["-e", item]
    words += ["--entrypoint=python3", tag, "-B", "-", "<", f"{SMOKE_CONTEXT_DIR}/{script_name}"]
    for word in words:
        if word != "<" and not SMOKE_WORD.fullmatch(word):
            raise StageError(f"the smoke command would hold {word!r}, which is not a plain word")
    return {"id": step_id, "name": "gcr.io/cloud-builders/docker", "entrypoint": "bash", "args": ["-c", " ".join(words)]}


def repro_cloudbuild_doc(
    *,
    role: str,
    build_script: str,
    smoke_script_name: str,
    push_script: str,
    project: str,
    timeout: int,
    smoke_env: tuple[str, ...] = (),
    machine_type: str | None = None,
    disk_gb: str | None = None,
) -> dict:
    """Unified 3-step reproducible BuildKit Cloud Build pipeline (build OCI -> smoke --network=none -> push OCI).

    Omits top-level `images:` intentionally so Cloud Build never overwrites the reproducible OCI manifest with `docker push`.
    """
    options: dict[str, str] = {"logging": "CLOUD_LOGGING_ONLY"}
    if machine_type:
        options["machineType"] = machine_type
    if disk_gb:
        options["diskSizeGb"] = disk_gb
    return {
        "steps": [
            {"id": f"build-{role}", "name": "gcr.io/cloud-builders/docker", "entrypoint": "bash",
             "args": [f"{SMOKE_CONTEXT_DIR}/{build_script}"]},
            smoke_step(f"smoke-{role}", smoke_tag_for(role), smoke_script_name, env=smoke_env),
            {"id": f"push-{role}", "name": "gcr.io/cloud-builders/docker", "entrypoint": "bash",
             "args": [f"{SMOKE_CONTEXT_DIR}/{push_script}"]},
        ],
        "options": options,
        "timeout": f"{timeout}s",
        "serviceAccount": service_account(project),
    }


def write_script_file(out_dir: Path, name: str, text: str, *, mode: int = 0o644) -> None:
    path = out_dir / name
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)


def write_smoke_script(out_dir: Path, name: str, text: str) -> None:
    write_script_file(out_dir, name, text, mode=0o644)


def assert_step_args_short(doc: dict) -> None:
    for number, step in enumerate(doc["steps"]):
        for position, arg in enumerate(step["args"]):
            if len(arg) > MAX_STEP_ARG_CHARS:
                raise StageError(f"build step {number} arg {position} too long (max: {MAX_STEP_ARG_CHARS}): {len(arg)} characters; Cloud Build refuses it")


def registry(project: str = DEFAULT_PROJECT) -> str:
    return f"{DEFAULT_REGION}-docker.pkg.dev/{project}/{DEFAULT_REPOSITORY}"


def service_account(project: str = DEFAULT_PROJECT) -> str:
    return f"projects/{project}/serviceAccounts/{BUILD_SERVICE_ACCOUNT}@{project}.iam.gserviceaccount.com"


def write_json(path: Path, doc: dict) -> None:
    path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def read_roots(path: Path, expected_sha256: str) -> bytes:
    data = Path(path).read_bytes()
    actual = sha256_bytes(data)
    if actual != expected_sha256:
        raise StageError(f"--roots {path} has sha256 {actual}, expected {expected_sha256}")
    return data


def write_gcloudignore(out_dir: Path) -> None:
    """An explicit file, so gcloud uploads every staged file and never falls back to a .gitignore."""
    (out_dir / ".gcloudignore").write_text("# Nothing is ignored: every file in this folder is part of the build context.\n", encoding="utf-8")


def context_listing(out_dir: Path) -> list[dict]:
    entries = []
    for path in sorted(p for p in out_dir.rglob("*") if p.is_file()):
        rel = path.relative_to(out_dir).as_posix()
        entries.append({"path": rel, "sha256": sha256_file(path), "size": path.stat().st_size})
    return entries


def smoke_expected_block(expected: dict[str, str]) -> str:
    """Python source for the dict a smoke script checks: every installed file against the sha256 of its git blob."""
    rows = ",\n".join(f"    {json.dumps(path)}: {json.dumps(digest)}" for path, digest in sorted(expected.items()))
    return "EXPECTED = {\n" + rows + "\n}\n"


def git_listing_for(files: dict[str, tuple[str, str]], blobs: dict[str, bytes], paths: Iterable[str]) -> list[dict]:
    return [{"path": p, "blob": files[p][1], "sha256": sha256_bytes(blobs[files[p][1]]), "size": len(blobs[files[p][1]])} for p in sorted(set(paths))]


def require_regular(files: dict[str, tuple[str, str]], paths: Iterable[str]) -> None:
    for p in paths:
        mode = files[p][0]
        if mode not in ("100644", "100755"):
            raise StageError(f"{p} is a git {mode} entry, not a regular file")


def context_ops(instrs: list[Instr], values: dict[str, str], files: dict[str, tuple[str, str]], ignore: Dockerignore,
                external: frozenset[str] = frozenset()) -> list[CopyOp]:
    """Every COPY of a Dockerfile resolved against the commit."""
    ops = [resolve_copy(ins, values, files, ignore, external) for ins in instrs if ins.keyword == "COPY"]
    if not ops:
        raise StageError("the Dockerfile has no COPY lines")
    return ops


def installed_digests(ops: list[CopyOp], blobs_by_path: dict[str, bytes], extra: dict[str, str],
                      skip_prefixes: tuple[str, ...] = ("/tmp/",), skip_parts: tuple[str, ...] = ()) -> dict[str, str]:
    """{path in the image: sha256} for every file a COPY puts in the image and the Dockerfile keeps."""
    expected: dict[str, str] = {}
    for op in ops:
        for src, dest in op.pairs:
            if dest.startswith(skip_prefixes) or any(part in dest for part in skip_parts):
                continue
            digest = sha256_bytes(blobs_by_path[src])
            if expected.setdefault(dest, digest) != digest:
                raise StageError(f"two different sources land on {dest}")
    expected.update(extra)
    return expected


def require_text(dockerfile: str, snippet: str, why: str) -> None:
    """The Dockerfile must still contain a line the stage script's expectations rest on (whitespace and continuations folded)."""
    folded = " ".join(dockerfile.replace("\\\n", " ").split())
    if " ".join(snippet.split()) not in folded:
        raise StageError(f"the Dockerfile no longer contains {snippet!r} ({why}); update the stage script and its tests")


def digest_list(text: str, label: str, allow_empty: bool = False) -> list[str]:
    if text == "" and allow_empty:
        return []
    items = text.split(",")
    for item in items:
        if not SHA256_REF.match(item):
            raise StageError(f"{label}: {item!r} is not sha256:<64 hex> (comma-separated, no spaces)")
    if len(set(items)) != len(items):
        raise StageError(f"{label}: a digest is listed twice")
    return items
