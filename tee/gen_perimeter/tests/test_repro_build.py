"""tee/infra/gcp/images/repro_build.py: one command that builds an image again and compares its digest. Offline: no Docker, no registry, no network.

BuildKit is replaced by `FakeBuildKit`, a runner that turns exactly what a real build would see (the arguments without local paths, the context archive
on stdin, the content of every oci-layout it is given) into a valid OCI archive. So two equal digests here mean that the inputs of the two builds are
equal byte for byte. Whether BuildKit itself is reproducible on those inputs is not something this file can show.
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import importlib.util
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import time
from pathlib import Path

import pytest

THREADLINE_DIR = Path(__file__).resolve().parents[3]
IMAGES = THREADLINE_DIR / "tee" / "infra" / "gcp" / "images"
RELEASE_DIR = IMAGES / "release"
_spec = importlib.util.spec_from_file_location("repro_build", IMAGES / "repro_build.py")
RB = importlib.util.module_from_spec(_spec)
sys.modules["repro_build"] = RB
_spec.loader.exec_module(RB)

PREFIX = "consumer/threadline"
A, B = "sha256:" + "a" * 64, "sha256:" + "b" * 64
RUNTIME_PY = "tee/infra/gcp/images/qwen4_runtime.py"
ROOTS = RB.DEFAULT_ROOTS_RELPATH
PINS = "tee/gen_perimeter/closed-pins.json"
FAKE_ROOTS = b'{"purpose": "test roots, not the production file"}\n'
FAKE_ROOTS_SHA = hashlib.sha256(FAKE_ROOTS).hexdigest()
FAKE_WEIGHTS_HASH = "sha256:" + "6" * 64
CLOSED_MARKER = "EXCLUDED-FILE-OF-THE-MONOREPO"
_REAL_FOLDERS = ("tee/gen_perimeter", "tee/key_broker", "tee/scheduler", "tee/verify", "tee_platform/src/tee_platform", "tee/infra/gcp/images")
STAND_INS: dict[str, bytes] = {
    PINS: (json.dumps({
        "schema": "threadline-closed-pins-v1",
        "model_family": "qwen4_multilora",
        "served_model_name": "qwen4-r1-fp8",
        "unified_0lora": True,
        "weights_hash": FAKE_WEIGHTS_HASH,
        "closed_code": {"format": "ustar-py-v1", "sha256": "c" * 64, "size": 4096, "entrypoint": "closed_box.entry:run_boxed_job"},
        "weights": {"format": "files-v1", "weights_hash": FAKE_WEIGHTS_HASH, "files": [{"path": "base/config.json", "sha256": "d" * 64, "size": 8192}]},
    }, indent=2, sort_keys=True) + "\n").encode(),
    "tee/dial_render/dial_pkg/__init__.py": b"",
    "tee/dial_render/dial_pkg/dial_explorer.py": b"def render_dial_html(*args, **kwargs):\n    return ''\n",
    "tee/dial_render/dial_pkg/dial_explorer_ui.py": b"CSS = ''\n",
    ROOTS: FAKE_ROOTS,
}
# The files of tee/gen_perimeter that .dockerignore denies by name, when it names any.
_DENIED_MODULES = tuple(re.findall(r"^tee/gen_perimeter/\w+\.py$", (THREADLINE_DIR / ".dockerignore").read_text(encoding="utf-8"), re.M))
CLOSED_FILES = (
    *_DENIED_MODULES,
    "private_pkg/secret.py", "tee/gen_perimeter/tests/test_excluded.py",
    "tee/gen_perimeter/tests/conftest.py", "tee/key_broker/tests/test_excluded.py",
    "tee/scheduler/tests/test_excluded.py", "tee/verify/tests/test_excluded.py",
    "tee/gen_perimeter/README.md", "tee/key_broker/README.md", "tee/scheduler/README.md",
)


def _load_release(name: str):
    if str(RELEASE_DIR) not in sys.path:
        sys.path.insert(0, str(RELEASE_DIR))
    spec = importlib.util.spec_from_file_location(f"_repro_test_{name}", RELEASE_DIR / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


_C = _load_release("_stage_common")
_STAGE_MODS = {
    "runtime": _load_release("stage_runtime"),
    "worker": _load_release("stage_worker"),
    "key-broker": _load_release("stage_key_broker"),
    "scheduler": _load_release("stage_scheduler"),
}
ROLES = ("runtime", "worker", "key-broker", "scheduler")
DOCKERFILE = {"runtime": _C.RUNTIME_DOCKERFILE, "worker": _C.WORKER_DOCKERFILE, "key-broker": _C.BROKER_DOCKERFILE, "scheduler": _C.SCHEDULER_DOCKERFILE}
IN_TAR = {**DOCKERFILE, "scheduler": "Dockerfile.scheduler"}


def write_monorepo(root: Path) -> Path:
    """Populate a fixture tree from this checkout's public Dockerfiles/sources plus synthetic stand-ins and excluded files."""
    keep_out = shutil.ignore_patterns("__pycache__", "*.pyc", "tests", "venv", ".terraform", "*.log")
    for folder in _REAL_FOLDERS:
        shutil.copytree(THREADLINE_DIR / folder, root / folder, ignore=keep_out)
    shutil.copyfile(THREADLINE_DIR / ".dockerignore", root / ".dockerignore")
    with (root / ".dockerignore").open("a", encoding="utf-8") as ignore:
        ignore.write("".join(rel + "\n" for rel in CLOSED_FILES if rel.startswith("tee/gen_perimeter/") and "/tests/" not in rel))
    for rel, data in STAND_INS.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_bytes(data)
    for rel in CLOSED_FILES:
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(f"# {CLOSED_MARKER} {rel}\n", encoding="utf-8")
    return root


def git(repo: Path, *args: str) -> str:
    env = {"PATH": os.environ["PATH"], "HOME": str(repo), "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}
    done = subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args], capture_output=True, env=env)
    assert done.returncode == 0, done.stderr.decode("utf-8", "replace")
    return done.stdout.decode("utf-8").strip()


def commit_all(repo: Path, message: str = "fixture") -> str:
    if not (repo / ".git").exists():
        git(repo, "init", "-q")
    git(repo, "add", "-A", "-f")
    git(repo, "commit", "-q", "-m", message)
    return git(repo, "rev-parse", "HEAD")


def commit_variant(source: Path, target: Path, changes: dict[str, bytes | None], prefix: str = PREFIX) -> str:
    subprocess.run(["git", "clone", "-q", str(source), str(target)], check=True, capture_output=True)
    for rel, data in changes.items():
        path = target / prefix / rel if prefix else target / rel
        if data is None:
            path.unlink()
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
    return commit_all(target, "variant")


def stage(role: str, repo: Path, commit: str, out: Path, roots: Path, **kw) -> dict:
    reader = _C.Repo(repo)
    if role in ("runtime", "scheduler"):
        return _STAGE_MODS[role].stage(reader, commit, out, **kw)
    kw.setdefault("roots_sha256", FAKE_ROOTS_SHA)
    if role == "worker":
        return _STAGE_MODS["worker"].stage(reader, commit, out, roots, **kw)
    return _STAGE_MODS["key-broker"].stage(reader, commit, out, roots, kw.pop("worker_digests", f"{A},{B}"), **kw)

MANIFEST = json.loads((IMAGES / "release-manifest.json").read_text(encoding="utf-8"))


# --- the stand-in for BuildKit --------------------------------------------------------------------------------------

def sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def write_oci(path: Path, content: bytes, *, blob_edit=lambda name, data: data, nested: int = 0, extra: tuple[tarfile.TarInfo, ...] = ()) -> str:
    """A valid OCI archive whose only layer holds `content`; returns the manifest digest. The archive's own mtimes are the wall clock."""
    dumps = lambda doc: json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()  # noqa: E731
    layer = gzip.compress(content, 9, mtime=0)
    config = dumps({"architecture": "amd64", "os": "linux", "rootfs": {"type": "layers", "diff_ids": [sha(content)]}})
    manifest = dumps({"schemaVersion": 2, "mediaType": RB.OCI_MANIFEST_MEDIA_TYPE,
                      "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": sha(config), "size": len(config)},
                      "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": sha(layer), "size": len(layer)}]})
    blobs = [layer, config, manifest]
    entry = {"mediaType": RB.OCI_MANIFEST_MEDIA_TYPE, "digest": sha(manifest), "size": len(manifest)}
    if nested:
        inner = dumps({"schemaVersion": 2, "mediaType": RB.OCI_INDEX_MEDIA_TYPE, "manifests": [entry] * nested})
        blobs.append(inner)
        entry = {"mediaType": RB.OCI_INDEX_MEDIA_TYPE, "digest": sha(inner), "size": len(inner)}
    files = {"oci-layout": b'{"imageLayoutVersion":"1.0.0"}', "index.json": dumps({"schemaVersion": 2, "manifests": [entry]}),
             **{"blobs/sha256/" + sha(b)[7:]: b for b in blobs}}
    with tarfile.open(path, "w") as tar:
        for name, data in files.items():
            data = blob_edit(name, data)
            info = tarfile.TarInfo(name)
            info.size, info.mtime = len(data), int(time.time())
            tar.addfile(info, io.BytesIO(data))
        for info in extra:
            tar.addfile(info)
    return sha(manifest)


class FakeBuildKit:
    """A `runner` for build_image: `docker buildx inspect | create | rm | build`, and nothing else."""

    def __init__(self, metadata_digest: str | None = None):
        self.calls: list[list[str]] = []
        self.builds: list[tuple[list[str], bytes]] = []
        self.builders: dict[str, str] = {}
        self.metadata_digest = metadata_digest

    def __call__(self, argv, *, stdin=None, env=None):
        self.calls.append(list(argv))
        assert argv[:2] == ["docker", "buildx"], f"only buildx may be called: {argv}"
        verb, rest = argv[2], argv[3:]
        if verb == "inspect":
            image = self.builders.get(rest[0])
            return RB.RunResult(0 if image else 1, f"Driver Options: image=\"{image}\"\n" if image else "", "")
        if verb == "rm":
            del self.builders[rest[-1]]
            return RB.RunResult(0, "", "")
        if verb == "create":
            self.builders[rest[rest.index("--name") + 1]] = rest[rest.index("--driver-opt") + 1].removeprefix("image=")
            return RB.RunResult(0, "", "")
        assert verb == "build", argv
        assert rest[rest.index("--builder") + 1] in self.builders, "the pinned builder must exist before a build"
        self.builds.append((list(argv), stdin))
        dest = metadata = None
        seen = []
        for word in rest:
            if word.startswith("type=oci,dest="):
                dest, _, flags = word.removeprefix("type=oci,dest=").partition(",")
                word = f"type=oci,dest=X,{flags}"
            elif rest[rest.index(word) - 1] == "--metadata-file":
                metadata, word = word, "X"
            elif word.startswith("--build-context="):
                name, _, target = word.removeprefix("--build-context=").partition("=")
                layout = Path(target.removeprefix("oci-layout://"))
                assert target.startswith("oci-layout://") and (layout / "oci-layout").is_file(), f"no OCI layout at {target}"
                files = sorted(p for p in layout.rglob("*") if p.is_file())
                word = f"{name}=" + sha(b"".join(p.relative_to(layout).as_posix().encode() + b"\0" + p.read_bytes() for p in files))
            seen.append(word)
        digest = write_oci(Path(dest), json.dumps(seen).encode() + b"\0" + stdin)
        Path(metadata).write_text(json.dumps({"containerimage.digest": self.metadata_digest or digest}), encoding="utf-8")
        return RB.RunResult(0, "", "")


# --- the trees: a monorepo and the public repository exported from it --------------------------------------------------

@pytest.fixture(scope="module")
def runtime_digest(tmp_path_factory) -> str:
    """The digest that FakeBuildKit gives the runtime image of this work tree; the fixture trees pin it, as a release does."""
    root = write_monorepo(tmp_path_factory.mktemp("first"))
    return RB.build_image(RB.DirTree(root), "runtime", runner=FakeBuildKit()).digest


def _pin_runtime(root: Path, digest: str) -> None:
    path = root / RUNTIME_PY
    text, n = re.subn(r'^RUNTIME_IMAGE_DIGEST = ".*"$', f'RUNTIME_IMAGE_DIGEST = "{digest}"', path.read_text(encoding="utf-8"), flags=re.M)
    assert n == 1
    path.write_text(text, encoding="utf-8")


@pytest.fixture(scope="module")
def monorepo(tmp_path_factory, runtime_digest) -> Path:
    repo = tmp_path_factory.mktemp("monorepo")
    _pin_runtime(write_monorepo(repo / PREFIX), runtime_digest)
    (repo / "README.md").write_text("the monorepo\n")
    commit_all(repo)
    return repo


@pytest.fixture(scope="module")
def public(tmp_path_factory, runtime_digest) -> Path:
    """The same files at the root of another repository, without the closed ones and with files of its own."""
    root = write_monorepo(tmp_path_factory.mktemp("public"))
    _pin_runtime(root, runtime_digest)
    for rel in CLOSED_FILES:
        (root / rel).unlink()
    (root / "README.md").write_text("the public repository\n")
    (root / "tee/gen_perimeter/README.md").write_text("another README than the monorepo has\n")
    commit_all(root)
    return root


@pytest.fixture
def tree(monorepo):
    return RB.GitTree(monorepo)


def build(tree, role, out=None, **kw):
    kw.setdefault("runner", FakeBuildKit())
    return RB.build_image(tree, role, out_dir=out, **kw)


# --- the four Dockerfiles of this work tree -----------------------------------------------------------------------------

def _dockerfile(role: str) -> str:
    return (THREADLINE_DIR / DOCKERFILE[role]).read_text(encoding="utf-8")


def _code(text: str) -> str:
    """The Dockerfile without comments and with every continued line joined."""
    return re.sub(r"\\\n", " ", "".join(ln for ln in text.splitlines(keepends=True) if not ln.lstrip().startswith("#")))


@pytest.mark.parametrize("role", ROLES)
def test_a_dockerfile_pins_its_frontend_its_base_and_its_packages(role):
    text, code = _dockerfile(role), _code(_dockerfile(role))
    assert text.splitlines()[0] == f"# syntax={MANIFEST['dockerfile_syntax_image']}"
    assert re.fullmatch(r"docker\.io/docker/dockerfile:[\d.]+@sha256:[0-9a-f]{64}", MANIFEST["dockerfile_syntax_image"])
    bases = re.findall(r"^FROM (\S+)", code, re.M)
    assert len(bases) == 1
    if role == "worker":
        assert bases == ["${QWEN4_RUNTIME_IMAGE}"] and re.search(r"^ARG QWEN4_RUNTIME_IMAGE$", code, re.M), "no default: a build must name it"
    else:
        assert re.search(r"@sha256:[0-9a-f]{64}$", bases[0])
    assert re.search(r"^ARG SOURCE_DATE_EPOCH$", code[code.index("FROM "):], re.M), "declared in the stage, without a default"
    installs = re.findall(r"pip install\b[^&;]*", code)
    assert installs
    for command in installs:
        assert {"--no-compile", "--require-hashes", "--no-deps", "--only-binary=:all:"} <= set(command.split()), command
    assert not re.search(r"\b(apt|apt-get|apk|curl|wget|git clone)\b", code), "nothing unpinned is downloaded"


@pytest.mark.parametrize("role", ROLES)
def test_a_dockerfile_adds_its_user_without_todays_date(role):
    code = _code(_dockerfile(role))
    assert not re.search(r"\b(useradd|groupadd|adduser|addgroup|chage|passwd -)\b", code)
    shadow = re.findall(r"printf '([^']*)' >> /etc/shadow", code)
    if role == "runtime":
        assert not shadow and "/etc/passwd" not in code, "the runtime image adds no user"
        return
    assert len(shadow) == 1
    name, password, last_change = shadow[0].split(":")[:3]
    assert (password, last_change) == ("!", "0"), "locked, and sp_lstchg is a constant instead of the day of the build"
    assert f"'{name}:x:10001:\\n' >> /etc/group" in code and f"'{name}:x:10001:10001::/nonexistent:/usr/sbin/nologin\\n' >> /etc/passwd" in code


@pytest.mark.parametrize("role", ROLES)
def test_the_record_normalizer_makes_two_installs_equal(role, tmp_path):
    """Runs the Dockerfile's own snippet on two copies of an install that differ as two pip runs do."""
    found = re.findall(r'python3 -B -c "([^"]*RECORD[^"]*)"', _code(_dockerfile(role)))
    assert len(found) == 1 and len(re.findall(r"pip install\b", _code(_dockerfile(role)))) == 1
    results = []
    for name, order in (("one", 1), ("two", -1)):
        root = tmp_path / name
        info = root / "pkg-1.0.dist-info"
        (root / "pkg").mkdir(parents=True)
        info.mkdir()
        (root / "pkg/a.py").write_text("A = 1\n")
        (root / "pkg/stray.pyc").write_bytes(name.encode())
        (info / "direct_url.json").write_text(json.dumps({"url": f"file:///tmp/{name}"}))
        (info / "RECORD").write_text("\n".join(["pkg/a.py,sha256=x,6", "pkg-1.0.dist-info/RECORD,,", "pkg/é.py,,"][::order]) + "\n", encoding="utf-8")
        code = re.sub(r"'/opt/threadline/(?:perimeter-)?deps'|sysconfig\.get_paths\(\)\[k\]", lambda _: repr(str(root)), found[0])
        assert str(root) in code and "/opt/" not in code and "get_paths" not in code, "it deletes files: never run it on a real folder"
        subprocess.run([sys.executable, "-I", "-c", code], check=True, capture_output=True)
        results.append({p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()})
    assert results[0] == results[1]
    assert set(results[0]) == {"pkg/a.py", "pkg-1.0.dist-info/RECORD"}
    lines = results[0]["pkg-1.0.dist-info/RECORD"].decode().splitlines()
    assert lines == sorted(lines) and len(lines) == 3


@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("change,needle", [
    (lambda t: "# a comment first\n" + t, "line 1 must be"),
    (lambda t: t.replace("ARG SOURCE_DATE_EPOCH\n", ""), "must declare ARG SOURCE_DATE_EPOCH"),
    (lambda t: t.replace(" --no-compile", ""), "missing --no-compile"),
    (lambda t: t.replace(" --require-hashes", ""), "missing --require-hashes"),
    (lambda t: t + "\nRUN pip install extra\n", "missing --no-compile"),
    (lambda t: t + "\nRUN groupadd extra\n", "must not call useradd/groupadd"),
    (lambda t: t.replace("PYTHONNOUSERSITE=1", "X=1"), "must set PYTHONNOUSERSITE=1"),
    (lambda t: t + "\nARG QWEN4_RUNTIME_IMAGE=x\n", "must not redeclare ARG QWEN4_RUNTIME_IMAGE"),
], ids=["syntax", "epoch", "no-compile", "hashes", "second-install", "groupadd", "user-site", "runtime-arg"])
def test_a_dockerfile_that_is_not_reproducible_is_refused(role, change, needle):
    text = _dockerfile(role)
    RB.validate_dockerfile_reproducible(text, MANIFEST, role)
    with pytest.raises(RB.ReproBuildError, match=needle):
        RB.validate_dockerfile_reproducible(change(text), MANIFEST, role)


# --- two builds of one commit -------------------------------------------------------------------------------------------

@pytest.mark.parametrize("role", ROLES)
def test_two_builds_at_other_times_places_and_time_zones_are_identical(role, tree, tmp_path, monkeypatch):
    results = []
    for name, zone, clock, mask in (("first", "Pacific/Kiritimati", 1_000_000_000.0, 0o022), ("a/second", "America/St_Johns", 2_000_000_000.5, 0o077)):
        with monkeypatch.context() as m:
            m.setenv("TZ", zone)
            m.setattr(time, "time", lambda clock=clock: clock)
            time.tzset()
            old = os.umask(mask)
            try:
                results.append(build(tree, role, tmp_path / name))
            finally:
                os.umask(old)
    time.tzset()
    one, two = results
    assert one.oci_tar != two.oci_tar and one.oci_tar.read_bytes() != two.oci_tar.read_bytes(), "the two archives carry two wall clocks"
    assert one.context_sha256 == two.context_sha256
    assert one.digest == two.digest == RB.read_oci_manifest_digest(one.oci_tar)
    assert one.runtime_digest == two.runtime_digest
    assert build(tree, role).digest == one.digest, "a build in a temporary folder is the same build"


def test_the_stand_in_notices_every_input_of_a_build(tree, monorepo, tmp_path):
    """The test above would mean nothing with a stand-in that gave one digest to different inputs."""
    base = build(tree, "scheduler").digest
    assert build(tree, "scheduler", source_date_epoch=MANIFEST["source_date_epoch"] + 1).digest != base
    assert build(tree, "scheduler", extra_build_args={"X": "1"}).digest != base
    commit_variant(monorepo, tmp_path / "v", {"tee/scheduler/app.py": b"changed = True\n"})
    assert build(RB.GitTree(tmp_path / "v"), "scheduler").digest != base
    commit_variant(monorepo, tmp_path / "w", {"tee/infra/gcp/images/requirements.qwen4-runtime.lock": b"other==1\n"})
    assert build(RB.GitTree(tmp_path / "w"), "worker", allow_unpinned_runtime=True).digest != build(tree, "worker").digest, "through the runtime layout"


@pytest.mark.parametrize("role", ROLES)
def test_the_monorepo_and_the_exported_public_tree_give_the_same_context(role, monorepo, public):
    mono, pub, plain = RB.GitTree(monorepo), RB.GitTree(public), RB.DirTree(public)
    assert (mono.prefix, pub.prefix) == (PREFIX, "") and mono.commit != pub.commit
    contexts = [RB.prepare_context(t, role, RB.load_release_manifest(t)) for t in (mono, pub, plain)]
    assert len({hashlib.sha256(c.context_tar).hexdigest() for c in contexts}) == 1
    assert {c.context_sha256 for c in contexts} == {hashlib.sha256(contexts[0].context_tar).hexdigest()}
    assert len({build(t, role).digest for t in (mono, pub, plain)}) == 1
    assert CLOSED_MARKER.encode() not in contexts[0].context_tar and not set(contexts[0].members) & set(CLOSED_FILES)


@pytest.mark.parametrize("role", ROLES)
def test_an_outsider_and_the_stage_scripts_make_the_same_context(role, monorepo, public, tmp_path):
    """Cloud Build gets context.tar from release/stage_*.py, an outsider from repro_build.py: two implementations, one archive."""
    (tmp_path / "roots.json").write_bytes(FAKE_ROOTS)
    stage(role, monorepo, git(monorepo, "rev-parse", "HEAD"), tmp_path / "staged", tmp_path / "roots.json")
    mine = RB.prepare_context(RB.DirTree(public), role, MANIFEST)
    assert mine.dockerfile_in_tar == IN_TAR[role]
    assert mine.context_tar == (tmp_path / "staged" / "context.tar").read_bytes()


@pytest.mark.parametrize("role", ROLES)
def test_only_the_commit_is_read_from_a_dirty_repository(role, monorepo, tmp_path):
    subprocess.run(["git", "clone", "-q", str(monorepo), str(tmp_path / "dirty")], check=True, capture_output=True)
    for path in (tmp_path / "dirty" / PREFIX / "tee").rglob("*.py"):
        path.write_text("edited = True\n")
    (tmp_path / "dirty" / PREFIX / ".dockerignore").write_text("")
    (tmp_path / "dirty" / PREFIX / "tee/scheduler/zz_untracked.py").write_text("")
    contexts = [RB.prepare_context(RB.GitTree(repo), role, MANIFEST).context_sha256 for repo in (monorepo, tmp_path / "dirty")]
    assert contexts[0] == contexts[1]


@pytest.mark.parametrize("role", ["worker", "key-broker"])
def test_the_roots_option_replaces_the_file_and_not_its_path(role, monorepo, tmp_path):
    """The path is in the image history: a build with --roots must equal one from a tree that holds the same file."""
    (tmp_path / "mine.json").write_bytes(FAKE_ROOTS)
    whole = RB.prepare_context(RB.GitTree(monorepo), role, MANIFEST)
    commit_variant(monorepo, tmp_path / "repo", {ROOTS: None})
    without = RB.GitTree(tmp_path / "repo")
    with pytest.raises(RB.ReproBuildError, match="pass --roots"):
        RB.prepare_context(without, role, MANIFEST)
    given = RB.prepare_context(without, role, MANIFEST, roots_path=tmp_path / "mine.json")
    assert given.context_tar == whole.context_tar and "BROKER_ROOTS_PATH" not in given.build_args


# --- the command that BuildKit gets ----------------------------------------------------------------------------------------

@pytest.mark.parametrize("role", ROLES)
def test_the_build_command_pins_everything_the_manifest_records(role, tree, tmp_path):
    kit = FakeBuildKit()
    result = build(tree, role, tmp_path / "o", runner=kit)
    name = f"tl-repro-bk-{MANIFEST['buildkit_digest'][7:19]}"
    assert kit.builders == {name: MANIFEST["buildkit_image"]}
    argv, stdin = kit.builds[-1]
    assert argv == result.argv and hashlib.sha256(stdin).hexdigest() == result.context_sha256
    assert {"--platform=linux/amd64", "--provenance=false", "--sbom=false", "--no-cache",
            f"--build-arg=SOURCE_DATE_EPOCH={MANIFEST['source_date_epoch']}"} <= set(argv)
    assert argv[argv.index("--file") + 1] == IN_TAR[role] and argv[-1] == "-"
    assert argv[argv.index("--output") + 1] == (f"type=oci,dest={result.oci_tar},rewrite-timestamp=true,compression=gzip,compression-level=1,"
                                                "force-compression=true,oci-mediatypes=true")
    assert not {"--push", "--load", "--tag", "-t"} & set(argv)
    with tarfile.open(fileobj=io.BytesIO(stdin)) as tar:
        assert {(m.mtime, m.uid, m.gid, m.uname, m.gname, m.type) for m in tar} == {(MANIFEST["source_date_epoch"], 0, 0, "root", "root", tarfile.REGTYPE)}


def test_a_builder_with_another_buildkit_is_replaced_and_the_right_one_is_kept(tree):
    kit = FakeBuildKit()
    name = RB.builder_name_for(MANIFEST)
    kit.builders[name] = "docker.io/moby/buildkit:latest"
    build(tree, "scheduler", runner=kit)
    assert kit.builders[name] == MANIFEST["buildkit_image"]
    kit.calls.clear()
    build(tree, "scheduler", runner=kit)
    assert [c[2] for c in kit.calls] == ["inspect", "build"]


def test_a_dry_run_calls_nothing_and_writes_the_context(tree, tmp_path):
    kit = FakeBuildKit()
    plan = build(tree, "worker", tmp_path / "o", runner=kit, dry_run=True)
    assert kit.calls == [] and plan.digest == "" and plan.argv[:3] == ["docker", "buildx", "build"]
    assert sha((tmp_path / "o" / "worker.context.tar").read_bytes()) == "sha256:" + plan.context_sha256


# --- the worker on a runtime built here: no registry of ours ------------------------------------------------------------------

def test_the_worker_is_chained_on_a_local_runtime_without_any_private_registry(tree, tmp_path, runtime_digest):
    kit = FakeBuildKit()
    result = build(tree, "worker", tmp_path / "o", runner=kit)
    (runtime_argv, _), (worker_argv, _) = kit.builds
    assert runtime_argv[runtime_argv.index("--file") + 1] == IN_TAR["runtime"] and worker_argv[worker_argv.index("--file") + 1] == IN_TAR["worker"]
    assert result.runtime_digest == runtime_digest
    layout = tmp_path / "o" / "runtime-stage" / "runtime-oci"
    assert "--build-arg=QWEN4_RUNTIME_IMAGE=qwen4-runtime-local" in worker_argv
    assert f"--build-context=qwen4-runtime-local=oci-layout://{layout.resolve()}" in worker_argv
    assert json.loads((layout / "index.json").read_text())["manifests"][0]["digest"] == runtime_digest
    for argv in kit.calls:
        assert argv[2] in ("inspect", "create", "build") and not re.search(r"pkg\.dev|gcr\.io|type=registry|--push", shlex.join(argv)), argv
    for role in ("runtime", "worker"):
        assert "pkg.dev" not in _code(_dockerfile(role)), role


def test_a_runtime_archive_or_layout_folder_built_before_gives_the_same_worker(tree, tmp_path, runtime_digest):
    whole = build(tree, "worker")
    runtime = build(tree, "runtime", tmp_path / "rt")
    kit = FakeBuildKit()
    from_tar = build(tree, "worker", tmp_path / "w1", runtime_oci_layout=runtime.oci_tar, runner=kit)
    assert len(kit.builds) == 1 and from_tar.runtime_digest == runtime_digest
    folder = RB.extract_oci_layout(runtime.oci_tar, tmp_path / "layout")
    from_folder = build(tree, "worker", tmp_path / "w2", runtime_oci_layout=folder)
    assert whole.digest == from_tar.digest == from_folder.digest


def test_a_runtime_other_than_the_pinned_one_is_refused(monorepo, tree, tmp_path):
    text = (monorepo / PREFIX / RUNTIME_PY).read_text(encoding="utf-8")
    other = re.sub(r'^RUNTIME_IMAGE_DIGEST = ".*"$', f'RUNTIME_IMAGE_DIGEST = "{A}"', text, flags=re.M)
    commit_variant(monorepo, tmp_path / "repo", {RUNTIME_PY: other.encode()})
    kit = FakeBuildKit()
    with pytest.raises(RB.ReproBuildError, match=f"!= qwen4_runtime.py pin {A}"):
        build(RB.GitTree(tmp_path / "repo"), "worker", runner=kit)
    assert len(kit.builds) == 1, "no worker is built on it"
    with pytest.raises(RB.ReproBuildError, match="!= qwen4_runtime.py pin"):
        build(tree, "worker", runtime_image=f"registry.example/qwen4-runtime@{B}")
    assert build(tree, "worker", runtime_image=f"registry.example/qwen4-runtime@{B}", allow_unpinned_runtime=True).runtime_digest == B
    # A pre-built runtime layout folder whose digest differs from qwen4_runtime.py must ALSO be refused unless opted in.
    wrong_tar = tmp_path / "wrong-runtime.oci.tar"
    wrong_digest = write_oci(wrong_tar, b"wrong-runtime-layer")
    wrong_dir = RB.extract_oci_layout(wrong_tar, tmp_path / "wrong-runtime-dir")
    with pytest.raises(RB.ReproBuildError, match=f"rebuilt/supplied runtime digest {wrong_digest} != qwen4_runtime.py pin"):
        build(tree, "worker", runtime_oci_layout=wrong_dir)
    assert build(tree, "worker", runtime_oci_layout=wrong_dir, allow_unpinned_runtime=True).runtime_digest == wrong_digest
    # An empty RUNTIME_IMAGE_DIGEST in qwen4_runtime.py must ALSO fail closed unless --allow-unpinned-runtime is set.
    empty_rt = re.sub(r'^RUNTIME_IMAGE_DIGEST = ".*"$', 'RUNTIME_IMAGE_DIGEST = ""', text, flags=re.M)
    commit_variant(monorepo, tmp_path / "empty-rt-repo", {RUNTIME_PY: empty_rt.encode()})
    with pytest.raises(RB.ReproBuildError, match="no pinned RUNTIME_IMAGE_DIGEST"):
        build(RB.GitTree(tmp_path / "empty-rt-repo"), "worker")
    assert build(RB.GitTree(tmp_path / "empty-rt-repo"), "worker", allow_unpinned_runtime=True).digest


def test_a_pinned_runtime_image_from_a_registry_is_passed_on_as_it_is(tree, runtime_digest):
    kit, ref = FakeBuildKit(), f"registry.example/qwen4-runtime@{runtime_digest}"
    assert build(tree, "worker", runtime_image=ref, runner=kit).runtime_digest == runtime_digest
    assert len(kit.builds) == 1 and f"--build-arg=QWEN4_RUNTIME_IMAGE={ref}" in kit.builds[0][0]


# --- --verify-against ------------------------------------------------------------------------------------------------------------

def envelope(payload: dict) -> dict:
    return {"canonical_payload_b64": base64.b64encode(json.dumps(payload).encode()).decode(), "signatures": []}


def policy_with(role: str, digest: str) -> tuple[str, dict]:
    if role == "key-broker":
        return "signed-broker-release.json", {"schema": "tl.broker-release/v1", "allowed_image_digests": [B, digest], "multi_tenant_worker_digests": [A]}
    return "signed-policy.json", {"policy_version": 1, "allowed_image_digests": [B, digest]}


@pytest.mark.parametrize("role", ROLES)
def test_verify_against_a_literal_digest(role, tree):
    digest = build(tree, role).digest
    result = build(tree, role, verify_against=digest)
    assert (result.verified_against, result.verified_status) == (digest, "digest_match_unsigned")
    with pytest.raises(RB.ReproBuildError, match=f"DIGEST MISMATCH for {role}: built {digest}"):
        build(tree, role, verify_against=A)


@pytest.mark.parametrize("role", ["worker", "key-broker"])
def test_verify_against_the_payload_of_a_release_document(role, tree, tmp_path):
    digest = build(tree, role).digest
    name, payload = policy_with(role, digest)
    path = tmp_path / name
    path.write_text(json.dumps(envelope(payload)))
    result = build(tree, role, verify_against=str(path), allow_unsigned_verify=True)
    assert result.verified_status == "payload_match_unsigned", "the status must not claim a signature that was not checked"
    path.write_text(json.dumps(envelope(policy_with(role, A)[1])))
    with pytest.raises(RB.ReproBuildError, match="DIGEST MISMATCH"):
        build(tree, role, verify_against=str(path), allow_unsigned_verify=True)


def test_a_broker_release_keeps_the_two_images_apart(tree, tmp_path):
    """It lists the broker's own digests and those of the workers it serves: one role's digest must not pass for the other's."""
    path = tmp_path / "signed-broker-release.json"
    for role, field in (("key-broker", "multi_tenant_worker_digests"), ("worker", "allowed_image_digests")):
        payload = {"schema": "tl.broker-release/v1", "allowed_image_digests": [A], "multi_tenant_worker_digests": [B]}
        payload[field] = [build(tree, role).digest]
        path.write_text(json.dumps(envelope(payload)))
        with pytest.raises(RB.ReproBuildError, match="DIGEST MISMATCH"):
            build(tree, role, verify_against=str(path), allow_unsigned_verify=True)


@pytest.mark.parametrize("role", ["worker", "key-broker"])
def test_an_unsigned_document_is_refused_unless_that_is_asked_for(role, tree, tmp_path):
    digest = build(tree, role).digest
    name, payload = policy_with(role, digest)
    (tmp_path / name).write_text(json.dumps(envelope(payload)))
    with pytest.raises(RB.ReproBuildError, match="requires --roots"):
        build(tree, role, verify_against=str(tmp_path / name))
    (tmp_path / "roots-v1.json").write_bytes(FAKE_ROOTS)
    with pytest.raises(RB.ReproBuildError, match="!= expected pin"):
        build(tree, role, verify_against=str(tmp_path / name))
    with pytest.raises(RB.ReproBuildError, match="requires --rekor-bundle"):
        build(tree, role, verify_against=str(tmp_path / name), expected_roots_sha256=hashlib.sha256(FAKE_ROOTS).hexdigest())
    # An unsigned JSON file without canonical_payload_b64 (e.g. {"image_digest": ...}) must fail closed unless --allow-unsigned-verify is passed.
    unsigned_json = tmp_path / "unsigned-manifest.json"
    unsigned_json.write_text(json.dumps({"image_digest": digest}))
    with pytest.raises(RB.ReproBuildError, match="not a signed policy or broker-release envelope"):
        build(tree, role, verify_against=str(unsigned_json))
    res = build(tree, role, verify_against=str(unsigned_json), allow_unsigned_verify=True)
    assert res.verified_status == "matches_manifest_unsigned"


@pytest.mark.parametrize("role", ["worker", "key-broker"])
def test_verify_against_a_signed_and_logged_document(role, tree, tmp_path):
    """Real test keys, two signatures and a Rekor proof. A document that release_sign accepts must be accepted; a changed one must not."""
    from tee.verify import release_sign as rs

    digest, now = build(tree, role).digest, int(time.time())
    keys, log = rs.load_or_create_mac_root_keys(None), rs.load_or_create_staging_rekor_log(None)
    if role == "worker":
        name, bundle, field = "signed-policy.json", "rekor-bundle.json", "policy_sha256_hex"
        signed = rs.sign_mac_release_policy(rs.build_mac_release_policy(
            policy_version=1, issued_at=now, expires_at=now + 3600, min_swversion=261100, allowed_zone_prefixes=["us-"], project_id="p", service_account="s",
            allowed_image_digests=[digest], allowed_weights_hashes=[A]), keys)
    else:
        name, bundle, field = "signed-broker-release.json", "broker-release-rekor-bundle.json", "release_sha256_hex"
        signed = rs.sign_broker_release(rs.build_broker_release(
            release_version=1, issued_at=now, expires_at=now + 3600, allowed_image_digests=[digest], min_swversion=261100, project_id="p", service_account="s",
            min_worker_policy_version=1, multi_tenant_worker_digests=[A]), keys)
    entry = {"apiVersion": "0.0.1", "kind": "hashedrekord", "spec": {"data": {"hash": {"algorithm": "sha256", "value": signed[field]}}}}
    proof = rs.build_mac_rekor_inclusion_bundle(rekor_log=log, entry_bytes=rs.canonical_json(entry), log_index=1, tree_size=3)
    roots_bytes = json.dumps(rs.build_mac_root_trust_anchor(root_keys=keys, rekor_logs=[log])).encode("utf-8")
    roots_sha = hashlib.sha256(roots_bytes).hexdigest()
    (tmp_path / "roots-v1.json").write_bytes(roots_bytes)

    def check(document: dict, rekor: dict = proof, *, pin: str = roots_sha, allow_unpinned: bool = False):
        (tmp_path / name).write_text(json.dumps(document))
        (tmp_path / bundle).write_text(json.dumps(rekor))
        # not roots_path=: that would also bake the test roots into the image. The file beside the document is found on its own.
        return build(tree, role, verify_against=str(tmp_path / name), expected_roots_sha256=pin, allow_unpinned_roots=allow_unpinned)

    # Default PRODUCTION_ROOTS_SHA256 pin refuses unpinned test roots beside the policy.
    with pytest.raises(RB.ReproBuildError, match="!= expected pin"):
        check(signed, pin=RB.PRODUCTION_ROOTS_SHA256)
    assert check(signed).verified_status == "signed_and_rekor_verified"
    assert check(signed, pin=RB.PRODUCTION_ROOTS_SHA256, allow_unpinned=True).verified_status == "signed_and_rekor_verified"
    with pytest.raises(RB.ReproBuildError):
        check({**signed, "signatures": signed["signatures"][:1]})
    payload = {**json.loads(base64.b64decode(signed["canonical_payload_b64"])), "project_id": "other"}
    raw = rs.canonical_json(payload)
    with pytest.raises(RB.ReproBuildError):
        check({**signed, "canonical_payload_b64": base64.b64encode(raw).decode(), field: hashlib.sha256(raw).hexdigest()})
    other = {**entry, "spec": {"data": {"hash": {"algorithm": "sha256", "value": "0" * 64}}}}
    with pytest.raises(RB.ReproBuildError):
        check(signed, rs.build_mac_rekor_inclusion_bundle(rekor_log=log, entry_bytes=rs.canonical_json(other), log_index=1, tree_size=3))


@pytest.mark.parametrize("content,needle", [
    (None, "neither a sha256 digest nor an existing file"), ("{", "cannot read --verify-against"), ("[]", "must contain a JSON object"),
    ("{}", "no verifiable digest"), ('{"canonical_payload_b64": "%%"}', "invalid canonical_payload_b64"),
    (json.dumps(envelope({"allowed_image_digests": []})), "no worker image digests"),
], ids=["missing", "broken", "list", "empty", "base64", "no-digests"])
def test_a_document_that_names_no_digest_is_never_a_match(content, needle, tmp_path):
    path = tmp_path / "doc.json"
    if content is not None:
        path.write_text(content)
    with pytest.raises(RB.ReproBuildError, match=needle):
        RB.expected_digests_from_target(str(path), "worker", allow_unsigned_verify=True)


# --- refusals ----------------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("role", ["worker", "key-broker"])
def test_the_roots_path_cannot_be_overridden(role, tree):
    kit = FakeBuildKit()
    with pytest.raises(RB.ReproBuildError, match="do not override BROKER_ROOTS_PATH"):
        RB.prepare_context(tree, role, MANIFEST, extra_build_args={"BROKER_ROOTS_PATH": "tee/other.json"})
    with pytest.raises(RB.ReproBuildError, match="do not override BROKER_ROOTS_PATH"):
        build(tree, role, extra_build_args={"BROKER_ROOTS_PATH": "tee/other.json"}, runner=kit)
    assert IN_TAR[role] not in [argv[argv.index("--file") + 1] for argv, _ in kit.builds]


@pytest.mark.parametrize("ref", ["qwen4-runtime", "qwen4-runtime:latest", "qwen4-runtime@sha256:abc", "qwen4-runtime@latest", f"qwen4-runtime@{A}0"])
def test_a_runtime_image_without_a_digest_is_refused(ref, tree):
    kit = FakeBuildKit()
    with pytest.raises(RB.ReproBuildError, match="must be pinned with @sha256"):
        build(tree, "worker", runtime_image=ref, runner=kit, allow_unpinned_runtime=True)
    assert kit.calls == []


def test_a_runtime_given_twice_or_not_a_layout_is_refused(tree, tmp_path):
    with pytest.raises(RB.ReproBuildError, match="at most one of"):
        build(tree, "worker", runtime_image=f"x@{A}", runtime_oci_layout=tmp_path)
    with pytest.raises(RB.ReproBuildError, match="not a valid OCI tar or layout dir"):
        build(tree, "worker", runtime_oci_layout=tmp_path)


@pytest.mark.parametrize("name", ["unlisted_module.py", *(path.rsplit("/", 1)[-1] for path in _DENIED_MODULES), "README.md"])
def test_a_closed_or_forbidden_file_in_the_context_is_refused(name, monorepo, tmp_path):
    text = (monorepo / PREFIX / ".dockerignore").read_text(encoding="utf-8")
    changes = {".dockerignore": (text + f"\n!tee/gen_perimeter/{name}\n").encode()}
    if name == "unlisted_module.py":
        changes[f"tee/gen_perimeter/{name}"] = b"NEW = 1\n"
    commit_variant(monorepo, tmp_path / "repo", changes)
    kit = FakeBuildKit()
    with pytest.raises(RB.ReproBuildError, match=f"forbidden file selected into worker context: tee/gen_perimeter/{re.escape(name)}"):
        RB.prepare_context(RB.GitTree(tmp_path / "repo"), "worker", MANIFEST)
    with pytest.raises(RB.ReproBuildError, match="forbidden file selected"):
        build(RB.GitTree(tmp_path / "repo"), "worker", runner=kit)
    assert IN_TAR["worker"] not in [argv[argv.index("--file") + 1] for argv, _ in kit.builds]


@pytest.mark.parametrize("change,needle", [
    (lambda d: d.update(schema="v0"), "schema must be"),
    (lambda d: d.update(image_digest=A), "must not contain 'image_digest'"),
    (lambda d: d.update(prefix="gs://bucket/x"), "must not contain any gs:// URL"),
    (lambda d: d.update(model_family=""), "model_family"),
    (lambda d: d.update(unified_0lora="yes"), "unified_0lora"),
    (lambda d: d["closed_code"].update(entrypoint="invalid"), "entrypoint"),
    (lambda d: d["weights"].update(format="tar"), "must use format='files-v1'"),
    (lambda d: d["weights"].update(files=[]), "non-empty files list"),
    (lambda d: d["weights"]["files"][0].update(path="adapters/r1/x.bin"), "invalid weights.files entry"),
])
def test_bad_closed_pins_are_refused(change, needle, monorepo, tmp_path):
    doc = json.loads(STAND_INS[PINS])
    change(doc)
    commit_variant(monorepo, tmp_path / "repo", {PINS: json.dumps(doc).encode()})
    with pytest.raises(RB.ReproBuildError, match=needle):
        RB.prepare_context(RB.GitTree(tmp_path / "repo"), "worker", MANIFEST)


@pytest.mark.parametrize("change,needle", [
    (lambda d: d.update(schema="v0"), "schema must be"),
    (lambda d: d.update(source_date_epoch=0), "must be a positive integer"),
    (lambda d: d.update(source_date_epoch=True), "must be a positive integer"),
    (lambda d: d.update(buildkit_digest="latest"), "buildkit_digest must be"),
    (lambda d: d.update(buildkit_image="docker.io/moby/buildkit:latest"), "buildkit_image must pin"),
    (lambda d: d.update(dockerfile_syntax_image="docker.io/docker/dockerfile:1"), "dockerfile_syntax_image must pin"),
    (lambda d: d["reproducible_build_flags"].update(rewrite_timestamp=False), "rewrite_timestamp must be True"),
    (lambda d: d["reproducible_build_flags"].update(provenance=True), "provenance must be False"),
    (lambda d: d["reproducible_build_flags"].pop("force_compression"), "force_compression must be True"),
])
def test_a_release_manifest_that_pins_less_is_refused(change, needle, tree, tmp_path):
    doc = json.loads(json.dumps(MANIFEST))
    change(doc)
    (tmp_path / "m.json").write_text(json.dumps(doc))
    with pytest.raises(RB.ReproBuildError, match=needle):
        RB.load_release_manifest(tree, tmp_path / "m.json")


# --- the OCI archive -----------------------------------------------------------------------------------------------------------------

def test_the_digest_is_read_from_a_plain_or_a_nested_index(tmp_path):
    for nested in (0, 1):
        want = write_oci(tmp_path / "a.tar", b"x", nested=nested)
        assert RB.read_oci_manifest_digest(tmp_path / "a.tar") == want
    write_oci(tmp_path / "c.tar", b"x", nested=2)
    with pytest.raises(RB.ReproBuildError, match="nested OCI index has 2 manifests"):
        RB.read_oci_manifest_digest(tmp_path / "c.tar")


@pytest.mark.parametrize("nested", [0, 1])
def test_a_manifest_blob_that_does_not_match_its_digest_is_refused(nested, tmp_path):
    good = write_oci(tmp_path / "good.tar", b"x", nested=nested)
    write_oci(tmp_path / "bad.tar", b"x", nested=nested, blob_edit=lambda name, data: data + b" " if name.endswith(good[7:]) else data)
    with pytest.raises(RB.ReproBuildError, match=f"OCI blob (size|digest) mismatch for blobs/sha256/{good[7:]}"):
        RB.read_oci_manifest_digest(tmp_path / "bad.tar")


def test_a_tampered_layer_or_config_blob_is_refused_in_tar_and_layout_dir(tmp_path):
    good_tar = tmp_path / "good.tar"
    manifest_digest = write_oci(good_tar, b"layer-content")
    layout_dir = RB.extract_oci_layout(good_tar, tmp_path / "layout")
    assert RB.read_oci_manifest_digest(layout_dir) == manifest_digest
    manifest_doc = json.loads((layout_dir / "blobs" / "sha256" / manifest_digest[7:]).read_text(encoding="utf-8"))
    for label, target_digest in (("config", manifest_doc["config"]["digest"]), ("layer", manifest_doc["layers"][0]["digest"])):
        bad_tar = tmp_path / f"bad-{label}.tar"
        write_oci(
            bad_tar,
            b"layer-content",
            blob_edit=lambda name, data, td=target_digest: (bytes([data[0] ^ 0xFF]) + data[1:]) if name.endswith(td[7:]) else data,
        )
        with pytest.raises(RB.ReproBuildError, match=f"OCI blob digest mismatch for blobs/sha256/{target_digest[7:]}"):
            RB.read_oci_manifest_digest(bad_tar)
        bad_dir = RB.extract_oci_layout(bad_tar, tmp_path / f"bad-{label}-dir")
        with pytest.raises(RB.ReproBuildError, match=f"OCI blob digest mismatch for blobs/sha256/{target_digest[7:]}"):
            RB.read_oci_manifest_digest(bad_dir)


def test_metadata_that_names_another_digest_than_the_archive_is_refused(tree):
    with pytest.raises(RB.ReproBuildError, match=f"metadata digest {A} != OCI archive digest"):
        build(tree, "scheduler", runner=FakeBuildKit(metadata_digest=A))


@pytest.mark.parametrize("name,kind,needle", [("../evil", tarfile.REGTYPE, "unsafe OCI tar member path"), ("/etc/evil", tarfile.REGTYPE, "unsafe OCI tar member path"),
                                              ("blobs/link", tarfile.SYMTYPE, "unsafe OCI tar member type"), ("blobs/hard", tarfile.LNKTYPE, "unsafe OCI tar member type")])
def test_an_archive_that_writes_outside_its_folder_is_refused(name, kind, needle, tmp_path):
    info = tarfile.TarInfo(name)
    info.type, info.linkname = kind, "/etc/passwd" if kind != tarfile.REGTYPE else ""
    write_oci(tmp_path / "a.tar", b"x", extra=(info,))
    with pytest.raises(RB.ReproBuildError, match=needle):
        RB.extract_oci_layout(tmp_path / "a.tar", tmp_path / "into" / "here")
    assert not (tmp_path / "into" / "evil").exists()


def test_a_failed_build_is_an_error_and_not_a_digest(tree):
    kit = FakeBuildKit()

    def failing(argv, *, stdin=None, env=None):
        return RB.RunResult(1, "", "no space left") if argv[2] == "build" else kit(argv, stdin=stdin)

    with pytest.raises(RB.ReproBuildError, match="buildx build failed for scheduler .*no space left"):
        build(tree, "scheduler", runner=failing)
    with pytest.raises(RB.ReproBuildError, match="did not write"):
        build(tree, "scheduler", runner=lambda argv, **kw: RB.RunResult(0, "", "") if argv[2] == "build" else kit(argv))


# --- the command line ------------------------------------------------------------------------------------------------------------------

def test_the_command_prints_the_digest_and_fails_on_a_mismatch(public, monorepo, monkeypatch, capsys):
    monkeypatch.setitem(RB.build_image.__kwdefaults__, "runner", FakeBuildKit())
    seen = []
    for where in (["--repo", str(monorepo)], ["--repo", str(public), "--commit", "HEAD"], ["--source-dir", str(public)]):
        assert RB.main(["--role", "worker", *where]) == 0
        seen.append(json.loads(capsys.readouterr().out))
    assert seen[0] == seen[1] == seen[2] and RB.SHA256_REF.match(seen[0]["image_digest"]) and "verified_status" not in seen[0]
    base = ["--role", "worker", "--source-dir", str(public), "--verify-against"]
    assert RB.main([*base, seen[0]["image_digest"]]) == 0
    assert json.loads(capsys.readouterr().out)["verified_status"] == "digest_match_unsigned"
    assert RB.main([*base, A]) == 1
    captured = capsys.readouterr()
    assert captured.out == "" and "DIGEST MISMATCH for worker" in captured.err


def test_the_command_runs_alone_with_the_standard_library_only(public):
    done = subprocess.run([sys.executable, "-I", str(IMAGES / "repro_build.py"), "--role", "scheduler", "--source-dir", str(public), "--dry-run"],
                          capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)["context_sha256"] == RB.prepare_context(RB.DirTree(public), "scheduler", MANIFEST).context_sha256
