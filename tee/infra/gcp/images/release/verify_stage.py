#!/usr/bin/env python3
"""Independent check of a staged reproducible BuildKit build context, before any Cloud Build is submitted.

    python3 -I verify_stage.py <staged dir> [--repo <git repo>] [--roots-sha256 <hex>]

The stage scripts (stage_runtime.py, stage_worker.py, stage_key_broker.py, stage_scheduler.py) write
build-record.json next to context.tar and the BuildKit/smoke scripts. This script imports nothing from them or from
repro_build.py. It does execute one file of the commit under review, qwen4_runtime.py, for the runtime pins and smoke
lines, so it is only as trustworthy as that file. It re-reads the release manifest, Dockerfile, .dockerignore,
closed-pins.json and every COPY-selected file from git objects of the recorded commit and verifies:

  - Every Dockerfile pins `# syntax=<release-manifest>`, declares `ARG SOURCE_DATE_EPOCH`, uses `--no-compile`,
    and avoids `useradd`/`groupadd`.
  - `context.tar` is a deterministic USTAR archive (sorted regular files only, uid=gid=0, mode 0644/0755,
    mtime == source_date_epoch, exact git blob bytes, exact roots-v1.json sha256 at `macapp/Resources/TEE/roots-v1.json`,
    zero closed/test/README/wheel/weight files).
  - `cloudbuild.yaml` has no `$`, parses cleanly, omits top-level `images:` (so Cloud Build never overwrites the
    reproducible OCI manifest with `docker push`), restricts step keys and argument lengths, and executes exactly
    3 steps: `build-<role>` -> `smoke-<role>` (--network=none, default user, stdin script) -> `push-<role>`.
  - `build_<role>.sh` and `push_<role>.sh` pin the exact BuildKit image, `--platform=linux/amd64`, `--provenance=false`,
    `--sbom=false`, `--build-arg=SOURCE_DATE_EPOCH=<epoch>`, exact role build args, and reproducible OCI export flags
    (`rewrite-timestamp=true,compression=gzip,compression-level=1,force-compression=true,oci-mediatypes=true`) with
    digest parity verification on push.
  - `smoke_<role>.py` AST asserts euid 10001 (except runtime), every installed file sha256, roots/closed-pins hashes,
    runtime check lines, baked broker digests, module imports, and the exact public file layout of the worker.

Exit 0 and one OK line when everything holds; exit 1 and one line per problem otherwise. Standard library only.
"""
from __future__ import annotations

import argparse
import ast
import fnmatch
import hashlib
import io
import json
import re
import shlex
import subprocess
import sys
import tarfile
import types
from pathlib import Path

RUNTIME_PATH = "tee/infra/gcp/images/qwen4_runtime.py"
MANIFEST_PATH = "tee/infra/gcp/images/release-manifest.json"
CLOSED_PINS_PATH = "tee/gen_perimeter/closed-pins.json"
ROOTS_CONTEXT_PATH = "macapp/Resources/TEE/roots-v1.json"
RT: types.ModuleType | None = None

PINNED_ROOTS_SHA256 = "6ac959979d10b82979eef1da25fee81072001695612e76c4af46dac5966f8691"
REPRO_OUTPUT_FLAGS = "rewrite-timestamp=true,compression=gzip,compression-level=1,force-compression=true,oci-mediatypes=true"
BUILDER_NAME = "tl-repro-builder"

ROLE_FILES = {
    "runtime": ("build_runtime.sh", "smoke_runtime.py", "push_runtime.sh", "qwen4-runtime"),
    "worker": ("build_worker.sh", "smoke_worker.py", "push_worker.sh", "tee-gen-qwen4-multilora"),
    "key-broker": ("build_key_broker.sh", "smoke_key_broker.py", "push_key_broker.sh", "key-broker"),
    "scheduler": ("build_scheduler.sh", "smoke_scheduler.py", "push_scheduler.sh", "tl-teegen-scheduler"),
}
MAX_STEP_ARG_CHARS = 10000
STEP_KEYS = {"id", "name", "entrypoint", "args"}
SMOKE_WORD = re.compile(r"[A-Za-z0-9_.:/=,@+-]+")
WORKER_ROOTS_DEST = "/opt/threadline/roots-v1.json"
WORKER_PINS_DEST = "/opt/threadline/closed-pins.json"
BROKER_ROOTS_DEST = "/opt/threadline/trust/roots-v1.json"
FORBIDDEN_MEMBER = re.compile(
    r"(^|/)(tests?|__pycache__)/"
    r"|(^|/)(test_[^/]*|conftest\.py|README\.md)$"
    r"|\.(pyc|whl|safetensors)$"
)
# The only Python files of tee/gen_perimeter that may enter a context or an image.
GEN_PERIMETER_DIR = "tee/gen_perimeter/"
PUBLIC_GEN_PERIMETER_FILES = frozenset({
    "__init__.py", "artifact_loader.py", "batch_supervisor.py", "box.py", "c7_canary_harness.py", "cache_probe.py",
    "decryptor.py", "model_files.py", "page.py", "protocol.py", "provenance.py", "recipe_env.py", "runner.py", "sealer.py",
    "serving.py", "vllm_launcher.py",
})
# What the worker smoke script may import, besides what qwen4_runtime.smoke_lines() imports and the public modules above.
WORKER_SMOKE_IMPORTS = frozenset({"hashlib", "importlib.util", "json", "os", "pathlib", "sys"})
WORKER_SMOKE_PACKAGES = ("tee.verify", "dial_pkg", "tee_platform")
CLOSED_CODE_CHECK = "importlib.util.find_spec('closed_box') is None"
# The statements the worker smoke script must hold, each at top level: the image has the public layout and nothing else.
WORKER_LAYOUT_CHECK = "\n".join([
    "LAYOUT = {'/app/tee_platform/src': ['tee_platform'], "
    "'/opt/threadline': ['closed-pins.json', 'dial_render', 'perimeter-deps', 'roots-v1.json', 'tee'], "
    "'/opt/threadline/dial_render': ['dial_pkg'], "
    "'/opt/threadline/tee': ['gen_perimeter', 'key_broker', 'verify'], "
    "'/opt/threadline/tee/key_broker': ['__init__.py', 'protocol.py']}",
    "for folder, names in sorted(LAYOUT.items()):",
    "    assert sorted(os.listdir(folder)) == names, (folder, sorted(os.listdir(folder)))",
    f"PUBLIC_GEN_PERIMETER = {sorted(PUBLIC_GEN_PERIMETER_FILES | {'closed-pins.json'})!r}",
    "unexpected = sorted(set(os.listdir('/opt/threadline/tee/gen_perimeter')) - set(PUBLIC_GEN_PERIMETER))",
    "assert not unexpected, ('unexpected file in the public worker image', unexpected)",
])
HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
ENTRYPOINT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*:[A-Za-z_][A-Za-z0-9_]*$")
WEIGHTS_HASH_PLACEHOLDER = "sha256:0000000000000000000000000000000000000000000000000000000000000001"

problems: list[str] = []


def bad(message: str) -> None:
    problems.append(message)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def forbidden_member(path: str) -> bool:
    if FORBIDDEN_MEMBER.search(path):
        return True
    if path.startswith(GEN_PERIMETER_DIR) and path != CLOSED_PINS_PATH:
        return path[len(GEN_PERIMETER_DIR):] not in PUBLIC_GEN_PERIMETER_FILES
    return False


def public_module(name: str, runtime_imports: set[str]) -> bool:
    """True when the worker smoke script may import `name`."""
    if name in WORKER_SMOKE_IMPORTS or name in runtime_imports:
        return True
    if any(name == pkg or name.startswith(pkg + ".") for pkg in WORKER_SMOKE_PACKAGES):
        return True
    head, _, rest = name.partition(".")
    return head == "gen_perimeter" and f"{rest}.py" in PUBLIC_GEN_PERIMETER_FILES


def check_worker_smoke_imports_and_layout(tree: ast.Module) -> None:
    assert RT is not None
    runtime_imports = {a.name for n in ast.walk(ast.parse("\n".join(RT.smoke_lines()))) if isinstance(n, ast.Import) for a in n.names}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            # `from gen_perimeter import x` imports the submodule x; a relative import is never approved.
            if node.level:
                names = ["." * node.level + (node.module or "")]
            elif node.module == "gen_perimeter":
                names = [f"gen_perimeter.{a.name}" for a in node.names]
            else:
                names = [node.module or ""]
        else:
            continue
        for name in names:
            if not public_module(name, runtime_imports):
                bad(f"the public worker smoke step must not import unapproved module {name}")
    if not any(isinstance(s, ast.Assert) and ast.unparse(s.test) == CLOSED_CODE_CHECK for s in tree.body):
        bad("the worker smoke step does not verify closed packages are unimportable via importlib.util.find_spec")
    have = {ast.dump(s) for s in tree.body}
    for stmt in ast.parse(WORKER_LAYOUT_CHECK).body:
        if ast.dump(stmt) not in have:
            bad(f"the worker smoke step lacks the image layout check: {ast.unparse(stmt).splitlines()[0][:100]}")
    for name in ("LAYOUT", "PUBLIC_GEN_PERIMETER"):
        if sum(isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, ast.Store) for n in ast.walk(tree)) > 1:
            bad(f"the worker smoke step assigns {name} more than once")


# --- git ----------------------------------------------------------------------------------------------------

class Git:
    def __init__(self, repo: Path, commit: str, prefix: str) -> None:
        self.repo, self.commit, self.prefix = repo, commit, prefix
        self._listing: dict[str, tuple[str, str]] | None = None
        self._cache: dict[str, bytes] = {}
        self._reader: subprocess.Popen | None = None

    def run(self, *args: str, stdin: bytes | None = None) -> bytes:
        env = {"PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin", "LC_ALL": "C"}
        done = subprocess.run(["git", "-C", str(self.repo), "-c", "core.quotepath=off", *args], input=stdin,
                              capture_output=True, env=env)
        if done.returncode != 0:
            raise RuntimeError(done.stderr.decode("utf-8", "replace").strip())
        return done.stdout

    @property
    def listing(self) -> dict[str, tuple[str, str]]:
        if self._listing is None:
            ref = f"{self.commit}:{self.prefix}" if self.prefix else self.commit
            out = self.run("ls-tree", "-r", "-z", ref)
            table: dict[str, tuple[str, str]] = {}
            for entry in filter(None, out.split(b"\0")):
                left, _, name = entry.partition(b"\t")
                mode, kind, oid = left.decode().split()
                if kind == "blob":
                    table[name.decode()] = (mode, oid)
            self._listing = table
        return self._listing

    def blob(self, path: str) -> bytes:
        oid = self.listing[path][1]
        if oid not in self._cache:
            self._cache[oid] = self._read_object(oid)
        return self._cache[oid]

    def _read_object(self, oid: str) -> bytes:
        if self._reader is None:
            env = {"PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin", "LC_ALL": "C"}
            self._reader = subprocess.Popen(["git", "-C", str(self.repo), "cat-file", "--batch"], stdin=subprocess.PIPE,
                                            stdout=subprocess.PIPE, env=env)
        assert self._reader.stdin is not None and self._reader.stdout is not None
        self._reader.stdin.write(oid.encode() + b"\n")
        self._reader.stdin.flush()
        header = self._reader.stdout.readline().split()
        if len(header) != 3 or header[1] != b"blob" or header[0].decode() != oid:
            raise RuntimeError(f"git cat-file gave {header!r} for {oid}")
        data = self._reader.stdout.read(int(header[2]))
        self._reader.stdout.read(1)
        return data

    def close(self) -> None:
        if self._reader is not None:
            self._reader.stdin.close()  # type: ignore[union-attr]
            self._reader.wait()
            self._reader = None

    def text(self, path: str) -> str:
        return self.blob(path).decode("utf-8")


# --- Dockerfile & .dockerignore parsing ---------------------------------------------------------------------

def logical_lines(text: str) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    pending: list[str] = []
    start = 0
    for number, line in enumerate(text.split("\n"), 1):
        stripped = line.strip()
        if not pending and (not stripped or stripped.startswith("#")):
            continue
        if pending and stripped.startswith("#"):
            continue
        if not pending:
            start = number
        if line.rstrip().endswith("\\"):
            pending.append(line.rstrip()[:-1])
            continue
        pending.append(line)
        out.append((start, " ".join(p.strip() for p in pending)))
        pending = []
    if pending:
        out.append((start, " ".join(p.strip() for p in pending)))
    return out


def arg_values(instructions: list[tuple[int, str]], override: dict[str, str]) -> dict[str, str]:
    values: dict[str, str] = {}
    for _, text in instructions:
        word, _, rest = text.partition(" ")
        if word.upper() == "ARG":
            for token in shlex.split(rest):
                name, eq, default = token.partition("=")
                values[name] = default if eq else ""
    values.update({k: v for k, v in override.items() if k in values})
    return values


def substitute(token: str, values: dict[str, str]) -> str:
    def one(m: re.Match) -> str:
        key = m.group(1) or m.group(2)
        if key not in values:
            raise RuntimeError(f"${key} has no ARG")
        return values[key]
    return re.sub(r"\$\{(\w+)\}|\$(\w+)", one, token)


def pattern_matches(pattern: str, path: str) -> bool:
    segs = [s for s in pattern.strip("/").split("/") if s not in ("", ".")]
    parts = path.split("/")

    def walk(p: list[str], x: list[str]) -> bool:
        if not p:
            return not x
        if p[0] == "**":
            if len(p) == 1:
                return True
            return any(walk(p[1:], x[k:]) for k in range(len(x) + 1))
        return bool(x) and fnmatch.fnmatchcase(x[0], p[0]) and walk(p[1:], x[1:])

    return any(walk(segs, parts[:k]) for k in range(1, len(parts) + 1))


def dockerignore_drops(ignore_text: str, path: str) -> bool:
    verdict = False
    for raw in ignore_text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        keep = line.startswith("!")
        if pattern_matches(line[1:].strip() if keep else line, path):
            verdict = not keep
    return verdict


def derive_copies(dockerfile: str, ignore_text: str, listing: dict, override: dict[str, str],
                  external: set[str]) -> list[dict]:
    instructions = logical_lines(dockerfile)
    values = arg_values(instructions, override)
    result: list[dict] = []
    for number, text in instructions:
        word, _, rest = text.partition(" ")
        if word.upper() != "COPY":
            continue
        tokens = [substitute(t, values) for t in shlex.split(rest) if not t.startswith("--")]
        *sources, dest = tokens
        multi = len(sources) > 1 or dest.endswith("/")
        entry = {"line": number, "sources": sources, "dest": dest, "pairs": [], "external": False, "dir_dest": multi}
        for source in sources:
            plain = source[2:] if source.startswith("./") else source
            if plain in external:
                entry["external"] = True
                continue
            plain = plain.rstrip("/")
            if plain in listing:
                found, is_dir = [plain], False
            elif any(ch in plain for ch in "*?["):
                found, is_dir = sorted(p for p in listing if fnmatch.fnmatchcase(p, plain)), False
                entry["dir_dest"] = True
            else:
                found, is_dir = sorted(p for p in listing if p.startswith(plain + "/")), True
                entry["dir_dest"] = True
            found = [p for p in found if not dockerignore_drops(ignore_text, p)]
            if not found:
                bad(f"Dockerfile line {number}: COPY source {source} selects no file")
            for p in found:
                if is_dir:
                    entry["pairs"].append((p, dest.rstrip("/") + "/" + p[len(plain) + 1:]))
                elif entry["dir_dest"]:
                    entry["pairs"].append((p, dest.rstrip("/") + "/" + p.rsplit("/", 1)[-1]))
                else:
                    entry["pairs"].append((p, dest))
        result.append(entry)
    return result


# --- YAML subset parser -------------------------------------------------------------------------------------

def yaml_scalar_value(text: str):
    text = text.strip()
    if text.startswith('"'):
        return json.loads(text)
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    if text in ("true", "false"):
        return text == "true"
    if text.startswith(("'", "[", "{", "&", "*", "!", "%", "@", "`")) or text.endswith(":") or ": " in text or " #" in text:
        raise ValueError(f"unsupported YAML scalar {text!r}")
    return text


def parse_yaml_subset(text: str):
    rows = text.split("\n")
    if rows and rows[-1] == "":
        rows.pop()
    pos = 0

    def indent_of(line: str) -> int:
        return len(line) - len(line.lstrip(" "))

    def skip_blank() -> None:
        nonlocal pos
        while pos < len(rows) and not rows[pos].strip():
            pos += 1

    def literal(parent_indent: int) -> str:
        nonlocal pos
        block: list[str] = []
        base = None
        while pos < len(rows):
            line = rows[pos]
            if line.strip() == "":
                block.append("")
                pos += 1
                continue
            width = indent_of(line)
            if width <= parent_indent:
                break
            base = width if base is None else base
            if width < base:
                raise ValueError("block scalar indentation drops below its first line")
            block.append(line[base:])
            pos += 1
        while block and block[-1] == "":
            block.pop()
        return "\n".join(block) + "\n"

    def parse(indent: int):
        nonlocal pos
        skip_blank()
        if pos >= len(rows):
            raise ValueError("unexpected end of file")
        first = rows[pos]
        if indent_of(first) != indent:
            raise ValueError(f"line {pos + 1}: expected indent {indent}, found {indent_of(first)}")
        return parse_list(indent) if first.lstrip().startswith("- ") else parse_map(indent)

    def parse_map(indent: int, carry: str | None = None) -> dict:
        nonlocal pos
        out: dict = {}
        while True:
            if carry is None:
                skip_blank()
                if pos >= len(rows) or indent_of(rows[pos]) < indent:
                    return out
                if indent_of(rows[pos]) != indent or rows[pos].lstrip().startswith("- "):
                    raise ValueError(f"line {pos + 1}: unexpected indent")
                content = rows[pos].strip()
                pos += 1
            else:
                content, carry = carry, None
            key, sep, rest = content.partition(":")
            if not sep or not re.fullmatch(r"[A-Za-z_][\w-]*", key):
                raise ValueError(f"line {pos}: not a mapping line: {content!r}")
            if key in out:
                raise ValueError(f"duplicate key {key}")
            rest = rest.strip()
            if rest == "|":
                out[key] = literal(indent)
            elif rest == "":
                skip_blank()
                if pos < len(rows) and indent_of(rows[pos]) > indent:
                    out[key] = parse(indent_of(rows[pos]))
                else:
                    out[key] = None
            else:
                out[key] = yaml_scalar_value(rest)

    def parse_list(indent: int) -> list:
        nonlocal pos
        out: list = []
        while True:
            skip_blank()
            if pos >= len(rows) or indent_of(rows[pos]) != indent or not rows[pos].lstrip().startswith("- "):
                return out
            content = rows[pos].strip()[2:].strip()
            pos += 1
            if content == "|":
                out.append(literal(indent))
            elif re.match(r"[A-Za-z_][\w-]*:(\s|$)", content) and not content.startswith('"'):
                out.append(parse_map(indent + 2, carry=content))
            else:
                out.append(yaml_scalar_value(content))

    result = parse(0)
    skip_blank()
    if pos != len(rows):
        raise ValueError(f"line {pos + 1}: trailing content")
    return result


def load_yaml(text: str):
    try:
        import yaml  # type: ignore
    except ImportError:
        return parse_yaml_subset(text)
    return yaml.safe_load(text)


# --- common checks ------------------------------------------------------------------------------------------

def check_reproducible_dockerfile(text: str, manifest: dict, role: str) -> None:
    lines = text.splitlines()
    want_syntax = f"# syntax={manifest['dockerfile_syntax_image']}"
    if not lines or lines[0].strip() != want_syntax:
        bad(f"{role} Dockerfile line 1 is not {want_syntax!r}")
    non_comment = "\n".join(ln for ln in lines if not ln.lstrip().startswith("#"))
    if "ARG SOURCE_DATE_EPOCH" not in non_comment:
        bad(f"{role} Dockerfile lacks ARG SOURCE_DATE_EPOCH")
    if "PYTHONNOUSERSITE=1" not in non_comment:
        bad(f"{role} Dockerfile lacks PYTHONNOUSERSITE=1")
    if re.search(r"\b(useradd|groupadd)\b", non_comment):
        bad(f"{role} Dockerfile calls useradd/groupadd (causes /etc/shadow drift)")
    seen_from = False
    for _, line in logical_lines(text):
        kw, _, rest = line.partition(" ")
        if kw.upper() == "FROM":
            seen_from = True
        elif seen_from and kw.upper() == "ARG":
            for tok in shlex.split(rest):
                if tok.split("=", 1)[0] == "QWEN4_RUNTIME_IMAGE":
                    bad(f"{role} Dockerfile redeclares ARG QWEN4_RUNTIME_IMAGE after FROM (leaks into OCI history)")
    folded = " ".join(non_comment.replace("\\\n", " ").split())
    for m in re.finditer(r"pip install\b[^&;]*", folded):
        if "--no-compile" not in m.group(0):
            bad(f"{role} Dockerfile pip install lacks --no-compile")
        if "--require-hashes" not in m.group(0):
            bad(f"{role} Dockerfile pip install lacks --require-hashes")


def check_context_tar(
    root: Path,
    record: dict,
    git: Git,
    *,
    expected_git_members: dict[str, str],
    extra_exact_hashes: dict[str, str],
    epoch: int,
) -> None:
    """Verify context.tar is a deterministic USTAR archive of exactly the expected repo blobs and pinned roots."""
    tar_path = root / "context.tar"
    if not tar_path.is_file() or tar_path.is_symlink():
        bad("context.tar is missing or a symlink")
        return
    raw = tar_path.read_bytes()
    if record.get("context_tar_sha256") != sha(raw):
        bad("context.tar differs from context_tar_sha256 in build-record.json")
    seen: list[str] = []
    want_all = set(expected_git_members) | set(extra_exact_hashes)
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tar:
            for member in tar:
                seen.append(member.name)
                if not member.isreg():
                    bad(f"context.tar member {member.name} is not a regular file")
                    continue
                if member.mode not in (0o644, 0o755) or member.uid != 0 or member.gid != 0 or member.uname != "root" or member.gname != "root":
                    bad(f"context.tar member {member.name} has non-canonical mode/owner ({oct(member.mode)} {member.uid}:{member.gid})")
                if member.mtime != epoch:
                    bad(f"context.tar member {member.name} has mtime {member.mtime}, expected SOURCE_DATE_EPOCH {epoch}")
                if forbidden_member(member.name):
                    bad(f"context.tar contains forbidden member {member.name}")
                fh = tar.extractfile(member)
                assert fh is not None
                body = fh.read()
                if member.name in expected_git_members:
                    git_path = expected_git_members[member.name]
                    want_mode = 0o755 if git.listing[git_path][0] == "100755" else 0o644
                    if member.mode != want_mode:
                        bad(f"context.tar member {member.name} has mode {oct(member.mode)}, git has {oct(want_mode)}")
                    if body != git.blob(git_path):
                        bad(f"context.tar member {member.name} differs from git blob {git_path}")
                elif member.name in extra_exact_hashes:
                    if member.mode != 0o644:
                        bad(f"context.tar member {member.name} has mode {oct(member.mode)}, expected 0o644")
                    if sha(body) != extra_exact_hashes[member.name]:
                        bad(f"context.tar member {member.name} has sha256 {sha(body)}, expected {extra_exact_hashes[member.name]}")
    except tarfile.TarError as exc:
        bad(f"context.tar is not a valid tar archive: {exc}")
        return
    if seen != sorted(seen):
        bad("context.tar members are not sorted by name")
    if len(set(seen)) != len(seen):
        bad("context.tar contains a duplicate member")
    for extra in sorted(set(seen) - want_all):
        bad(f"context.tar has unexpected member: {extra}")
    for missing in sorted(want_all - set(seen)):
        bad(f"context.tar is missing expected member: {missing}")


def check_gcloudignore(root: Path) -> None:
    path = root / ".gcloudignore"
    if not path.is_file():
        return
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if line.strip() and not line.strip().startswith("#"):
            bad(f".gcloudignore line {number} would exclude staged files")


def check_inventory(root: Path, record: dict, allowed: set[str]) -> None:
    present = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}
    recorded = {e["path"] for e in record.get("context_files", [])} | {"build-record.json"}
    for extra in sorted(present - allowed):
        bad(f"unexpected file in the staged folder: {extra}")
    for missing in sorted(allowed - present):
        bad(f"expected file is missing from the staged folder: {missing}")
    for path in sorted(present - recorded):
        bad(f"{path} is not in build-record.json")
    for entry in record.get("context_files", []):
        file = root / entry["path"]
        if file.is_file() and sha(file.read_bytes()) != entry["sha256"]:
            bad(f"{entry['path']} does not match the sha256 in build-record.json")
    for path in present:
        if (root / path).is_symlink():
            bad(f"{path} is a symlink")


def check_build_and_push_scripts(
    root: Path,
    role: str,
    manifest: dict,
    *,
    tag: str,
    dockerfile_in_tar: str,
    epoch: int,
    required_build_args: dict[str, str],
) -> None:
    build_name, _, push_name, _ = ROLE_FILES[role]
    build_path = root / build_name
    push_path = root / push_name
    if not build_path.is_file() or not push_path.is_file():
        bad(f"{build_name} or {push_name} is missing")
        return
    btext = build_path.read_text(encoding="utf-8")
    ptext = push_path.read_text(encoding="utf-8")
    want_bk = f"image={manifest['buildkit_image']}"
    if want_bk not in btext:
        bad(f"{build_name} does not pin BuildKit image {manifest['buildkit_image']}")
    for name, text in ((build_name, btext), (push_name, ptext)):
        for needle in (
            "--platform=linux/amd64",
            "--provenance=false",
            "--sbom=false",
            f"--file {dockerfile_in_tar}",
            f"--build-arg=SOURCE_DATE_EPOCH={epoch}",
            REPRO_OUTPUT_FLAGS,
            "< /workspace/context.tar",
        ):
            if needle not in text:
                bad(f"{name} is missing {needle!r}")
        for k, v in sorted(required_build_args.items()):
            token = f"--build-arg={k}={v}"
            if shlex.quote(token) not in text and token not in text:
                bad(f"{name} does not pass {token!r}")
    if "type=oci,dest=/workspace/image.oci.tar," not in btext:
        bad(f"{build_name} does not export reproducible OCI archive /workspace/image.oci.tar")
    if "application/vnd.oci.image.manifest.v1+json" not in btext:
        bad(f"{build_name} does not verify single OCI image manifest in index.json")
    if f"type=docker,name=local-smoke-{role}:latest,rewrite-timestamp=true" not in btext:
        bad(f"{build_name} does not load local-smoke-{role}:latest for the smoke step")
    if f"type=registry,name={tag},{REPRO_OUTPUT_FLAGS}" not in ptext:
        bad(f"{push_name} does not push reproducible OCI manifest to {tag}")
    if 'test "$BUILD_DIGEST" = "$PUSH_DIGEST"' not in ptext:
        bad(f"{push_name} does not assert build digest equals push digest")
    # Independent exact-template verification: catch removed `set -euo pipefail`, appended `|| true`,
    # extra `docker push`, tampered sed expressions, or any other injected command.
    arg_flags = " ".join(
        shlex.quote(f)
        for f in [f"--build-arg=SOURCE_DATE_EPOCH={epoch}", *(f"--build-arg={k}={v}" for k, v in sorted(required_build_args.items()))]
    )
    smoke_tag = f"local-smoke-{role}:latest"
    expected_build = "\n".join([
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        f"docker buildx rm -f {BUILDER_NAME} >/dev/null 2>&1 || true",
        f"docker buildx create --name {BUILDER_NAME} --driver docker-container --driver-opt image={shlex.quote(manifest['buildkit_image'])} --bootstrap",
        (
            f"docker buildx build --builder {BUILDER_NAME} --platform=linux/amd64 --provenance=false --sbom=false --no-cache "
            f"--file {shlex.quote(dockerfile_in_tar)} {arg_flags} "
            f"--metadata-file /workspace/build.metadata.json "
            f"--output type=oci,dest=/workspace/image.oci.tar,{REPRO_OUTPUT_FLAGS} "
            f"- < /workspace/context.tar"
        ),
        "tar -xOf /workspace/image.oci.tar index.json | grep -q 'application/vnd.oci.image.manifest.v1+json'",
        "test \"$(tar -xOf /workspace/image.oci.tar index.json | grep -o '\"digest\"' | wc -l | tr -d ' ')\" -eq 1",
        (
            f"docker buildx build --builder {BUILDER_NAME} --platform=linux/amd64 --provenance=false --sbom=false "
            f"--file {shlex.quote(dockerfile_in_tar)} {arg_flags} "
            f"--output type=docker,name={shlex.quote(smoke_tag)},rewrite-timestamp=true "
            f"- < /workspace/context.tar"
        ),
    ]) + "\n"
    extract_sed = r's/.*"containerimage\.digest"[[:space:]]*:[[:space:]]*"\(sha256:[0-9a-f]\{64\}\)".*/\1/p'
    expected_push = "\n".join([
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        f"trap 'docker buildx rm -f {BUILDER_NAME} >/dev/null 2>&1 || true' EXIT",
        (
            f"docker buildx build --builder {BUILDER_NAME} --platform=linux/amd64 --provenance=false --sbom=false "
            f"--file {shlex.quote(dockerfile_in_tar)} {arg_flags} "
            f"--metadata-file /workspace/push.metadata.json "
            f"--output type=registry,name={shlex.quote(tag)},{REPRO_OUTPUT_FLAGS} "
            f"- < /workspace/context.tar"
        ),
        f"BUILD_DIGEST=$(sed -n '{extract_sed}' /workspace/build.metadata.json | head -n 1)",
        f"PUSH_DIGEST=$(sed -n '{extract_sed}' /workspace/push.metadata.json | head -n 1)",
        'test -n "$BUILD_DIGEST"',
        'test "$BUILD_DIGEST" = "$PUSH_DIGEST"',
        f'echo "PUSHED_OCI_DIGEST {tag} $PUSH_DIGEST"',
    ]) + "\n"
    if btext != expected_build:
        bad(f"{build_name} differs from expected reproducible BuildKit script")
    if ptext != expected_push:
        bad(f"{push_name} differs from expected reproducible BuildKit push script")


def check_cloudbuild(root: Path, record: dict, role: str) -> dict | None:
    build_name, smoke_name, push_name, tag_name = ROLE_FILES[role]
    path = root / "cloudbuild.yaml"
    if not path.is_file():
        bad("cloudbuild.yaml is missing")
        return None
    text = path.read_text(encoding="utf-8")
    if "$" in text:
        bad(f"cloudbuild.yaml contains '$' on line {[i for i, ln in enumerate(text.split(chr(10)), 1) if '$' in ln][0]}")
    try:
        doc = load_yaml(text)
    except Exception as exc:
        bad(f"cloudbuild.yaml does not parse: {exc}")
        return None
    if not isinstance(doc, dict) or not isinstance(doc.get("steps"), list):
        bad("cloudbuild.yaml has no steps")
        return None
    if "images" in doc:
        bad("cloudbuild.yaml must not declare top-level `images:` (docker push breaks reproducible OCI manifests)")
    tag = record.get("image_tag", "")
    commit = record.get("commit", "")
    if not re.fullmatch(r"[a-z0-9-]+-docker\.pkg\.dev/[a-z0-9-]+/[a-z0-9-]+/" + re.escape(tag_name) + r":v\d+-[0-9a-f]{8}", tag) or not tag.endswith("-" + commit[:8]):
        bad(f"image tag {tag!r} is not <registry>/{tag_name}:v<N>-{commit[:8]}")
    options = doc.get("options") or {}
    if options.get("logging") != "CLOUD_LOGGING_ONLY":
        bad("cloudbuild.yaml options.logging is not CLOUD_LOGGING_ONLY")
    if not re.fullmatch(r"projects/[a-z0-9-]+/serviceAccounts/tl-spike-build@[a-z0-9-]+\.iam\.gserviceaccount\.com", str(doc.get("serviceAccount", ""))):
        bad("cloudbuild.yaml serviceAccount is not tl-spike-build")
    if not re.fullmatch(r"\d+s", str(doc.get("timeout", ""))):
        bad(f"cloudbuild.yaml timeout {doc.get('timeout')!r} is not <seconds>s")

    steps = doc["steps"]
    if len(steps) != 3:
        bad(f"cloudbuild.yaml must have exactly 3 steps (build, smoke, push), found {len(steps)}")
        return doc
    for number, step in enumerate(steps):
        if not isinstance(step, dict) or not isinstance(step.get("args"), list) or not step.get("name"):
            bad(f"cloudbuild.yaml step {number} missing name or args")
            continue
        if set(step) - STEP_KEYS:
            bad(f"cloudbuild.yaml step {number} has disallowed keys: {sorted(set(step) - STEP_KEYS)}")
        for pos, arg in enumerate(step["args"]):
            if len(str(arg)) > MAX_STEP_ARG_CHARS:
                bad(f"cloudbuild.yaml step {number} arg {pos} exceeds {MAX_STEP_ARG_CHARS} chars")

    if steps[0] != {"id": f"build-{role}", "name": "gcr.io/cloud-builders/docker", "entrypoint": "bash", "args": [f"/workspace/{build_name}"]}:
        bad(f"step 0 is not build-{role} running /workspace/{build_name}")
    check_smoke_step(steps[1], role, smoke_name)
    if steps[2] != {"id": f"push-{role}", "name": "gcr.io/cloud-builders/docker", "entrypoint": "bash", "args": [f"/workspace/{push_name}"]}:
        bad(f"step 2 is not push-{role} running /workspace/{push_name}")
    return doc


def check_smoke_step(step: dict, role: str, smoke_name: str) -> None:
    if step.get("id") != f"smoke-{role}" or step.get("name") != "gcr.io/cloud-builders/docker" or step.get("entrypoint") != "bash":
        bad(f"smoke step is not smoke-{role} with gcr.io/cloud-builders/docker + bash")
        return
    if len(step.get("args") or []) != 2 or step["args"][0] != "-c" or not isinstance(step["args"][1], str):
        bad("smoke step must have exactly args ['-c', '<command>']")
        return
    command = step["args"][1]
    words = command.split(" ")
    if " ".join(words) != command or words.count("<") != 1 or any(w != "<" and not SMOKE_WORD.fullmatch(w) for w in words):
        bad(f"smoke step command holds unsafe shell syntax: {command[:200]!r}")
        return
    smoke_tag = f"local-smoke-{role}:latest"
    tail = ["-B", "-", "<", f"/workspace/{smoke_name}"]
    if words[:2] != ["docker", "run"] or len(words) < 7 or words[-4:] != tail or words[-5] != smoke_tag:
        bad(f"smoke step does not run `docker run ... {smoke_tag} {' '.join(tail)}`")
        return
    units: list[str] = []
    flags = words[2:-5]
    at = 0
    while at < len(flags):
        if flags[at] == "-e" and at + 1 < len(flags):
            units.append(f"-e {flags[at + 1]}")
            at += 2
        else:
            units.append(flags[at])
            at += 1
    wanted = ["--rm", "-i", "--network=none", "--entrypoint=python3"] + (["-e TL_BROKER_HARDEN=0"] if role == "key-broker" else [])
    if sorted(units) != sorted(wanted):
        bad(f"smoke step docker flags are {units}, expected {wanted}")


def smoke_script_text(root: Path, role: str) -> str:
    name = ROLE_FILES[role][1]
    path = root / name
    if not path.is_file() or path.is_symlink():
        bad(f"{name} is missing or a symlink")
        return ""
    return path.read_text(encoding="utf-8")


def script_expected_rows(script: str) -> dict[str, str]:
    """Extract top-level `EXPECTED = {...}` structurally via AST (cannot be spoofed inside a string literal)."""
    try:
        tree = ast.parse(script)
    except SyntaxError:
        return {}
    found: list[dict[str, str]] = []
    for stmt in tree.body:
        if (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
            and stmt.targets[0].id == "EXPECTED"
            and isinstance(stmt.value, ast.Dict)
        ):
            mapping: dict[str, str] = {}
            for k, v in zip(stmt.value.keys, stmt.value.values):
                if (
                    isinstance(k, ast.Constant)
                    and isinstance(k.value, str)
                    and isinstance(v, ast.Constant)
                    and isinstance(v.value, str)
                    and HEX64.match(v.value)
                ):
                    mapping[k.value] = v.value
                else:
                    bad("smoke script EXPECTED contains non-literal or malformed entry")
                    return {}
            found.append(mapping)
    if len(found) != 1:
        bad(f"smoke script must define EXPECTED exactly once as a dict literal (found {len(found)})")
        return {}
    return found[0]


def check_smoke_script(script: str, role: str, expected_roots: str | None, digests: str | None,
                       closed_pins_sha: str | None = None, weights_hash: str | None = None) -> None:
    try:
        tree = ast.parse(script)
    except SyntaxError as exc:
        bad(f"the {role} smoke script is not valid Python: {exc}")
        return
    # Reject control-flow or early-exit constructs that could bypass assertions.
    forbidden_names = {"SystemExit", "BaseException", "exit", "quit", "_exit", "exec", "eval", "compile", "__import__"}
    allowed_continues: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Try):
            # Only the runtime removed-package check (`try: _m.version(_gone) except _m.PackageNotFoundError: continue`) is permitted.
            ok_try = (
                role in ("runtime", "worker")
                and not node.orelse
                and not node.finalbody
                and len(node.handlers) == 1
                and node.handlers[0].type is not None
                and ast.unparse(node.handlers[0].type) == "_m.PackageNotFoundError"
                and len(node.handlers[0].body) == 1
                and isinstance(node.handlers[0].body[0], ast.Continue)
            )
            if ok_try:
                allowed_continues.add(id(node.handlers[0].body[0]))
            else:
                bad(f"the {role} smoke script contains disallowed try/except block")
    for node in ast.walk(tree):
        if isinstance(node, (ast.If, ast.While, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Return, ast.Break)):
            bad(f"the {role} smoke script contains disallowed control flow {type(node).__name__}")
        elif isinstance(node, ast.Continue) and id(node) not in allowed_continues:
            bad(f"the {role} smoke script contains disallowed control flow Continue")
        elif isinstance(node, ast.Name) and node.id in forbidden_names:
            bad(f"the {role} smoke script references disallowed name {node.id!r}")
        elif isinstance(node, ast.Attribute) and node.attr in forbidden_names:
            bad(f"the {role} smoke script accesses disallowed attribute {node.attr!r}")
        elif isinstance(node, ast.Raise):
            exc = node.exc
            if not (isinstance(exc, ast.Call) and isinstance(exc.func, ast.Name) and exc.func.id == "AssertionError"):
                bad(f"the {role} smoke script raises non-AssertionError exception: {ast.unparse(node)}")
    asserts = [ast.unparse(n.test) for n in ast.walk(tree) if isinstance(n, ast.Assert)]
    constants = {t.id: n.value.value for n in ast.walk(tree) if isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant)
                 and isinstance(n.value.value, str) for t in n.targets if isinstance(t, ast.Name)}
    if role != "runtime" and not any("os.geteuid()" in a and "10001" in a for a in asserts):
        bad(f"the {role} smoke step does not assert euid 10001")
    looped = [n for loop in ast.walk(tree) if isinstance(loop, ast.For) for n in ast.walk(loop) if isinstance(n, ast.Assert)]
    if role != "runtime" and not any("digest" in ast.unparse(n.test) for n in looped):
        bad(f"the {role} smoke step does not assert the installed file hashes in a loop")
    if role in ("worker", "runtime"):
        assert RT is not None
        present = set(script.splitlines())
        for line in RT.smoke_lines():
            if line not in present:
                bad(f"the {role} smoke script lacks runtime check line: {line[:100]!r}")
    if expected_roots is not None:
        if constants.get("ROOTS_SHA256") != expected_roots:
            bad(f"the {role} smoke step does not pin ROOTS_SHA256")
        if not any("hexdigest()" in a and "ROOTS_SHA256" in a for a in asserts):
            bad(f"the {role} smoke step does not assert ROOTS_SHA256")
    if closed_pins_sha is not None:
        if constants.get("CLOSED_PINS_SHA256") != closed_pins_sha:
            bad("the worker smoke step does not pin CLOSED_PINS_SHA256")
        if constants.get("WEIGHTS_HASH") != weights_hash:
            bad("the worker smoke step does not pin WEIGHTS_HASH")
    if digests is not None:
        if constants.get("MT_DIGESTS") != digests:
            bad("the key-broker smoke step does not pin MT_DIGESTS")
        if not any(re.search(r"TL_BROKER_MT_WORKER_DIGESTS.*\bMT_DIGESTS\b", a) for a in asserts):
            bad("the key-broker smoke step does not assert TL_BROKER_MT_WORKER_DIGESTS == MT_DIGESTS")
    calls = {n.func.attr for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)}
    if role == "key-broker" and "create_app_from_env" not in calls:
        bad("the key-broker smoke step does not call create_app_from_env()")
    imported = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    if role == "scheduler" and "tee.scheduler.app" not in imported:
        bad("the scheduler smoke step does not import tee.scheduler.app")
    if role == "worker":
        if not {"gen_perimeter.runner", "gen_perimeter.batch_supervisor", "gen_perimeter.box", "gen_perimeter.page"} <= imported:
            bad("the worker smoke step does not import public gen_perimeter modules")
        check_worker_smoke_imports_and_layout(tree)


def read_record(root: Path) -> dict | None:
    path = root / "build-record.json"
    if not path.is_file():
        bad("build-record.json is missing")
        return None
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        bad(f"build-record.json does not parse: {exc}")
        return None
    if not HEX40.match(str(record.get("commit", ""))):
        bad("build-record.json has no 40-hex commit")
        return None
    return record


def load_manifest(git: Git) -> dict | None:
    if MANIFEST_PATH not in git.listing:
        bad(f"{MANIFEST_PATH} is missing at commit {git.commit[:8]}")
        return None
    try:
        doc = json.loads(git.text(MANIFEST_PATH))
    except ValueError as exc:
        bad(f"{MANIFEST_PATH} is invalid JSON: {exc}")
        return None
    if doc.get("schema") != "threadline-release-manifest-v1":
        bad(f"{MANIFEST_PATH} schema is not threadline-release-manifest-v1")
        return None
    return doc


def stage_allowed_files(role: str) -> set[str]:
    build_name, smoke_name, push_name, _ = ROLE_FILES[role]
    return {"context.tar", build_name, smoke_name, push_name, "cloudbuild.yaml", "build-record.json", ".gcloudignore"}


# --- per-role verifiers -------------------------------------------------------------------------------------

def check_runtime(root: Path, record: dict, git: Git, manifest: dict) -> None:
    assert RT is not None
    check_inventory(root, record, stage_allowed_files("runtime"))
    check_gcloudignore(root)
    df_text = git.text(RT.RUNTIME_DOCKERFILE)
    check_reproducible_dockerfile(df_text, manifest, "runtime")
    lock_text = git.text(RT.RUNTIME_LOCK)
    if lock_text != RT.render_lock():
        bad("requirements.qwen4-runtime.lock at the commit is not what qwen4_runtime.py renders")
    froms = [ln for ln in df_text.splitlines() if ln.startswith("FROM ")]
    if froms != [f"FROM {RT.BASE_IMAGE} AS qwen4-runtime"]:
        bad(f"runtime Dockerfile FROM is {froms}, expected FROM {RT.BASE_IMAGE} AS qwen4-runtime")
    epoch = int(record.get("source_date_epoch") or 0)
    manifest_epoch = int(manifest.get("source_date_epoch") or 0)
    if epoch <= 0:
        bad("build-record.json has invalid source_date_epoch")
    elif epoch != manifest_epoch:
        bad(f"build-record.json source_date_epoch {epoch} differs from release-manifest.json {manifest_epoch}")
    check_context_tar(
        root, record, git,
        expected_git_members={RT.RUNTIME_DOCKERFILE: RT.RUNTIME_DOCKERFILE, RT.RUNTIME_LOCK: RT.RUNTIME_LOCK},
        extra_exact_hashes={},
        epoch=epoch,
    )
    if (record.get("runtime") or {}).get("id") != RT.RUNTIME_ID or record.get("base_image") != RT.BASE_IMAGE:
        bad("build-record.json names another runtime or base image than qwen4_runtime.py")
    check_build_and_push_scripts(
        root, "runtime", manifest,
        tag=str(record.get("image_tag", "")),
        dockerfile_in_tar=RT.RUNTIME_DOCKERFILE,
        epoch=epoch,
        required_build_args={},
    )
    doc = check_cloudbuild(root, record, "runtime")
    if doc:
        options = doc.get("options") or {}
        if options.get("machineType") != "E2_HIGHCPU_32" or str(options.get("diskSizeGb")) != "200":
            bad("runtime cloudbuild.yaml does not request E2_HIGHCPU_32 with 200 GB disk")
        check_smoke_script(smoke_script_text(root, "runtime"), "runtime", None, None)


def check_worker(root: Path, record: dict, git: Git, manifest: dict, expected_roots: str) -> None:
    assert RT is not None
    df_path = "tee/infra/gcp/images/Dockerfile.tee-gen-qwen4"
    check_inventory(root, record, stage_allowed_files("worker"))
    check_gcloudignore(root)
    df_text = git.text(df_path)
    check_reproducible_dockerfile(df_text, manifest, "worker")
    if "TEEGEN_MODEL_PATH=/opt/tl-artifacts/weights" not in df_text:
        bad("worker Dockerfile does not set TEEGEN_MODEL_PATH=/opt/tl-artifacts/weights")
    if "install -d -o 10001 -g 10001 -m 0700 /opt/tl-artifacts" not in df_text:
        bad("worker Dockerfile does not create /opt/tl-artifacts (0700, 10001:10001)")
    if CLOSED_PINS_PATH not in git.listing:
        bad(f"{CLOSED_PINS_PATH} is missing at commit {git.commit[:8]}")
        return
    pins_bytes = git.blob(CLOSED_PINS_PATH)
    pins_sha = sha(pins_bytes)
    pins_doc = json.loads(pins_bytes.decode("utf-8"))

    def _has_gcs(obj) -> bool:
        if isinstance(obj, str):
            return "gs://" in obj.lower()
        if isinstance(obj, dict):
            return any(_has_gcs(k) or _has_gcs(v) for k, v in obj.items())
        if isinstance(obj, list):
            return any(_has_gcs(v) for v in obj)
        return False

    if not isinstance(pins_doc, dict) or pins_doc.get("schema") != "threadline-closed-pins-v1":
        bad(f"{CLOSED_PINS_PATH} schema must be 'threadline-closed-pins-v1'")
        return
    if "image_digest" in pins_doc:
        bad(f"{CLOSED_PINS_PATH} must not contain 'image_digest'")
        return
    if _has_gcs(pins_doc):
        bad(f"{CLOSED_PINS_PATH} must not contain any gs:// URL")
        return
    for field_name in ("model_family", "served_model_name"):
        val = pins_doc.get(field_name)
        if not isinstance(val, str) or not val.strip() or any(ch.isspace() for ch in val):
            bad(f"{CLOSED_PINS_PATH} {field_name} must be a non-empty token string")
            return
    unified = pins_doc.get("unified_0lora")
    if not isinstance(unified, bool):
        bad(f"{CLOSED_PINS_PATH} unified_0lora must be a boolean")
        return
    wh = pins_doc.get("weights_hash", "")
    if not isinstance(wh, str) or not DIGEST.match(wh) or wh == WEIGHTS_HASH_PLACEHOLDER:
        bad(f"{CLOSED_PINS_PATH} has invalid or placeholder weights_hash")
        return
    cc = pins_doc.get("closed_code")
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
        bad(f"{CLOSED_PINS_PATH} has invalid closed_code entry")
        return
    wt = pins_doc.get("weights")
    if not isinstance(wt, dict) or wt.get("format") != "files-v1" or wt.get("weights_hash") != wh:
        bad(f"{CLOSED_PINS_PATH} has invalid weights metadata")
        return
    wfiles = wt.get("files")
    if not isinstance(wfiles, list) or not wfiles:
        bad(f"{CLOSED_PINS_PATH} weights.files must be a non-empty list")
        return
    seen_wpaths: set[str] = set()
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
            or rel in seen_wpaths
        ):
            bad(f"{CLOSED_PINS_PATH} has invalid or duplicate weights.files entry: {entry!r}")
            return
        seen_wpaths.add(rel)
    if record.get("closed_pins_sha256") != pins_sha or record.get("weights_hash") != pins_doc["weights_hash"]:
        bad("build-record.json closed_pins_sha256 or weights_hash disagrees with commit's closed-pins.json")
    if record.get("roots_sha256_expected") != expected_roots or record.get("roots_sha256") != expected_roots:
        bad("build-record.json roots_sha256 disagrees with expected roots pin")
    runtime_ref = str(record.get("runtime_image", ""))
    if "@" not in runtime_ref or not DIGEST.match(runtime_ref.split("@", 1)[1]):
        bad(f"build-record.json runtime_image {runtime_ref!r} is not pinned by @sha256:<64 hex>")
    if (record.get("runtime") or {}) != {"id": RT.RUNTIME_ID, "vllm": RT.VLLM_VERSION, "transformers": RT.TRANSFORMERS_VERSION,
                                         "flashinfer": RT.FLASHINFER_VERSION, "env": dict(RT.RUNTIME_ENV)}:
        bad(f"build-record.json runtime disagrees with qwen4_runtime.py ({RT.RUNTIME_ID})")

    derived = derive_copies(df_text, git.text(".dockerignore"), git.listing, {}, {ROOTS_CONTEXT_PATH})
    sources = {src for op in derived for src, _ in op["pairs"]}
    epoch = int(record.get("source_date_epoch") or 0)
    manifest_epoch = int(manifest.get("source_date_epoch") or 0)
    if epoch <= 0 or epoch != manifest_epoch:
        bad(f"build-record.json source_date_epoch {epoch} differs from release-manifest.json {manifest_epoch}")
    expected_git = {src: src for src in sources}
    expected_git[df_path] = df_path
    check_context_tar(
        root, record, git,
        expected_git_members=expected_git,
        extra_exact_hashes={ROOTS_CONTEXT_PATH: expected_roots},
        epoch=epoch,
    )
    check_build_and_push_scripts(
        root, "worker", manifest,
        tag=str(record.get("image_tag", "")),
        dockerfile_in_tar=df_path,
        epoch=epoch,
        required_build_args={"QWEN4_RUNTIME_IMAGE": runtime_ref},
    )
    doc = check_cloudbuild(root, record, "worker")
    if doc:
        options = doc.get("options") or {}
        if options.get("machineType") != "E2_HIGHCPU_32" or str(options.get("diskSizeGb")) != "200":
            bad("worker cloudbuild.yaml does not request E2_HIGHCPU_32 with 200 GB disk")
        script = smoke_script_text(root, "worker")
        wanted = {dest: sha(git.blob(src)) for op in derived for src, dest in op["pairs"] if not dest.startswith("/tmp/")}
        wanted[WORKER_ROOTS_DEST] = expected_roots
        rows = script_expected_rows(script)
        if rows != wanted:
            for p in sorted(set(rows) ^ set(wanted)):
                bad(f"worker smoke script and derived install list disagree about {p}")
            for p in sorted(p for p in set(rows) & set(wanted) if rows[p] != wanted[p]):
                bad(f"worker smoke script has wrong hash for {p}")
        check_smoke_script(script, "worker", expected_roots, None, closed_pins_sha=pins_sha, weights_hash=pins_doc["weights_hash"])


def check_key_broker(root: Path, record: dict, git: Git, manifest: dict, expected_roots: str) -> None:
    df_path = "tee/infra/gcp/images/Dockerfile.key-broker"
    check_inventory(root, record, stage_allowed_files("key-broker"))
    check_gcloudignore(root)
    df_text = git.text(df_path)
    check_reproducible_dockerfile(df_text, manifest, "key-broker")
    if record.get("roots_sha256_expected") != expected_roots or record.get("roots_sha256") != expected_roots:
        bad("build-record.json roots_sha256 disagrees with expected roots pin")
    digests = record.get("worker_digests", [])
    if not digests or any(not DIGEST.match(d) for d in digests) or len(set(digests)) != len(digests):
        bad("worker_digests in build-record.json is empty, malformed, or has duplicates")
    joined = ",".join(digests)
    pool = ",".join(record.get("pool_worker_digests", []))
    pool_max = str(record.get("pool_max_tenants", ""))
    if not pool_max.isdigit() or int(pool_max) < 1:
        bad(f"pool_max_tenants in build-record.json must be a positive integer, got {pool_max!r}")
    manifest_broker = manifest.get("broker_build_args") if isinstance(manifest.get("broker_build_args"), dict) else {}
    if expected_roots == PINNED_ROOTS_SHA256:
        for arg_name, actual_val in (
            ("TL_BROKER_MT_WORKER_DIGESTS", joined),
            ("TL_BROKER_POOL_WORKER_DIGESTS", pool),
            ("TL_POOL_GENERATION_MAX_TENANTS", pool_max),
        ):
            pinned = str(manifest_broker.get(arg_name, ""))
            if pinned and actual_val != pinned:
                bad(f"key-broker {arg_name}={actual_val!r} disagrees with release-manifest.json ({pinned!r})")

    derived = derive_copies(df_text, git.text(".dockerignore"), git.listing, {}, {ROOTS_CONTEXT_PATH})
    sources = {src for op in derived for src, _ in op["pairs"]}
    epoch = int(record.get("source_date_epoch") or 0)
    manifest_epoch = int(manifest.get("source_date_epoch") or 0)
    if epoch <= 0 or epoch != manifest_epoch:
        bad(f"build-record.json source_date_epoch {epoch} differs from release-manifest.json {manifest_epoch}")
    expected_git = {src: src for src in sources}
    expected_git[df_path] = df_path
    check_context_tar(
        root, record, git,
        expected_git_members=expected_git,
        extra_exact_hashes={ROOTS_CONTEXT_PATH: expected_roots},
        epoch=epoch,
    )
    req_args = {
        "TL_BROKER_MT_WORKER_DIGESTS": joined,
        "TL_BROKER_POOL_WORKER_DIGESTS": pool,
        "TL_POOL_GENERATION_MAX_TENANTS": pool_max,
    }
    check_build_and_push_scripts(
        root, "key-broker", manifest,
        tag=str(record.get("image_tag", "")),
        dockerfile_in_tar=df_path,
        epoch=epoch,
        required_build_args=req_args,
    )
    doc = check_cloudbuild(root, record, "key-broker")
    if doc:
        script = smoke_script_text(root, "key-broker")
        check_smoke_script(script, "key-broker", expected_roots, joined)
        wanted = {
            dest: sha(git.blob(src))
            for op in derived for src, dest in op["pairs"]
            if not dest.startswith("/tmp/")
            and "/opt/threadline/tee/key_broker/tests/" not in dest
            and "/opt/threadline/tee/key_broker/baked_trust/" not in dest
        }
        wanted[BROKER_ROOTS_DEST] = expected_roots
        rows = script_expected_rows(script)
        if rows != wanted:
            for p in sorted(set(rows) ^ set(wanted)):
                bad(f"key-broker smoke script and derived install list disagree about {p}")
            for p in sorted(p for p in set(rows) & set(wanted) if rows[p] != wanted[p]):
                bad(f"key-broker smoke script has wrong hash for {p}")


def check_scheduler(root: Path, record: dict, git: Git, manifest: dict) -> None:
    df_path = "tee/scheduler/Dockerfile"
    check_inventory(root, record, stage_allowed_files("scheduler"))
    check_gcloudignore(root)
    df_text = git.text(df_path)
    check_reproducible_dockerfile(df_text, manifest, "scheduler")
    derived = derive_copies(df_text, git.text(".dockerignore"), git.listing, {}, set())
    sources = {src for op in derived for src, _ in op["pairs"]}
    epoch = int(record.get("source_date_epoch") or 0)
    manifest_epoch = int(manifest.get("source_date_epoch") or 0)
    if epoch <= 0 or epoch != manifest_epoch:
        bad(f"build-record.json source_date_epoch {epoch} differs from release-manifest.json {manifest_epoch}")
    expected_git = {src: src for src in sources}
    expected_git["Dockerfile.scheduler"] = df_path
    check_context_tar(
        root, record, git,
        expected_git_members=expected_git,
        extra_exact_hashes={},
        epoch=epoch,
    )
    check_build_and_push_scripts(
        root, "scheduler", manifest,
        tag=str(record.get("image_tag", "")),
        dockerfile_in_tar="Dockerfile.scheduler",
        epoch=epoch,
        required_build_args={},
    )
    doc = check_cloudbuild(root, record, "scheduler")
    if doc:
        script = smoke_script_text(root, "scheduler")
        check_smoke_script(script, "scheduler", None, None)
        wanted = {dest: sha(git.blob(src)) for op in derived for src, dest in op["pairs"] if not dest.startswith("/tmp/")}
        rows = script_expected_rows(script)
        if rows != wanted:
            for p in sorted(set(rows) ^ set(wanted)):
                bad(f"scheduler smoke script and derived install list disagree about {p}")
            for p in sorted(p for p in set(rows) & set(wanted) if rows[p] != wanted[p]):
                bad(f"scheduler smoke script has wrong hash for {p}")


# --- main ---------------------------------------------------------------------------------------------------

def default_repo() -> Path:
    here = Path(__file__).resolve().parent
    done = subprocess.run(["git", "-C", str(here), "rev-parse", "--show-toplevel"], capture_output=True)
    if done.returncode != 0:
        raise SystemExit("verify_stage: cannot find the repository; pass --repo")
    return Path(done.stdout.decode().strip())


def load_runtime(git: Git) -> types.ModuleType:
    module = types.ModuleType("qwen4_runtime")
    module.__file__ = RUNTIME_PATH
    sys.modules["qwen4_runtime"] = module
    exec(compile(git.blob(RUNTIME_PATH), RUNTIME_PATH, "exec"), module.__dict__)  # noqa: S102
    return module


def verify(root: Path, repo: Path, expected_roots: str) -> list[str]:
    global RT
    problems.clear()
    if not root.is_dir():
        return [f"{root} is not a folder"]
    record = read_record(root)
    if record is None:
        return list(problems)
    prefix = str(record.get("prefix") or "")
    try:
        git = Git(repo, record["commit"], prefix)
        git.run("cat-file", "-e", record["commit"] + "^{commit}")
        git.listing  # noqa: B018
    except (RuntimeError, ValueError) as exc:
        bad(f"cannot read commit {record['commit']} of {repo}: {exc}")
        return list(problems)
    kind = record.get("kind")
    try:
        RT = load_runtime(git)
    except (KeyError, SyntaxError, RuntimeError, ValueError, OSError) as exc:
        bad(f"commit {record['commit'][:8]} has no readable {RUNTIME_PATH} ({type(exc).__name__})")
        git.close()
        return list(problems)
    try:
        manifest = load_manifest(git)
        if manifest is None:
            return list(problems)
        if kind == "worker":
            check_worker(root, record, git, manifest, expected_roots)
        elif kind == "key-broker":
            check_key_broker(root, record, git, manifest, expected_roots)
        elif kind == "scheduler":
            check_scheduler(root, record, git, manifest)
        elif kind == "runtime":
            check_runtime(root, record, git, manifest)
        else:
            bad(f"build-record.json has an unknown kind {kind!r}")
    finally:
        git.close()
    return list(problems)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("staged", type=Path)
    ap.add_argument("--repo", type=Path, default=None)
    ap.add_argument("--roots-sha256", default=PINNED_ROOTS_SHA256, help="the roots hash to require (the production pin; change only in tests)")
    args = ap.parse_args(argv)
    found = verify(args.staged, args.repo or default_repo(), args.roots_sha256)
    if found:
        for line in found:
            print(f"verify_stage: FAIL {line}", file=sys.stderr)
        print(f"verify_stage: {len(found)} problem(s) in {args.staged}", file=sys.stderr)
        return 1
    record = json.loads((args.staged / "build-record.json").read_text(encoding="utf-8"))
    print(f"verify_stage: OK {record['kind']} {record['commit']} {record['image_tag']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
