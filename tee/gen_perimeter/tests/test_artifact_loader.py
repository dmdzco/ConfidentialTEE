"""The closed code and the weights are taken only as pinned: every byte is checked, and what fails leaves nothing behind (gen_perimeter.artifact_loader).

Needs no closed package. The two packers are not published; their tests are skipped only where the packer's file is absent.
"""
from __future__ import annotations

import ast
import copy
import gzip
import hashlib
import importlib.util
import io
import json
import os
import tarfile
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from types import ModuleType
from typing import Any
from urllib.parse import unquote

import httpx
import pytest

from gen_perimeter import artifact_loader as al
from gen_perimeter import batch_supervisor as bs
from gen_perimeter import model_files as mf
from tee_platform.core.hardening import directory_digest_sha256
from tee_platform.perimeter.supervisor import BatchSupervisorError

GEN_PERIMETER = Path(al.__file__).resolve().parent
RELEASE = GEN_PERIMETER.parent / "infra" / "gcp" / "images" / "release"
REAL_PINS = GEN_PERIMETER / "closed-pins.json"
PREFIX = "gs://example-artifacts-test/release/v1"
CONFIG = b'{"model_type": "synthetic"}'
WORKER_IMAGE = "sha256:" + "55" * 32

needs_code_packer = pytest.mark.skipif(not (RELEASE / "pack_closed_code.py").is_file(), reason="the closed-code packer is not published")
needs_weights_packer = pytest.mark.skipif(not (RELEASE / "pack_weights_archives.py").is_file(), reason="the weights packer is not published")


# ---- Helpers --------------------------------------------------------------

def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _file(name: str, data: bytes = b"x = 1\n") -> tuple[tarfile.TarInfo, bytes]:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    return info, data


def _special(name: str, kind: bytes, target: str = "") -> tuple[tarfile.TarInfo, bytes]:
    info = tarfile.TarInfo(name)
    info.type, info.linkname = kind, target
    return info, b""


def _tar(*members: tuple[tarfile.TarInfo, bytes], mode: str = "w:") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode, format=tarfile.USTAR_FORMAT) as tf:
        for info, data in members:
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _pins_doc(*, code: bytes = b"code", weights_hash: str = "sha256:" + "a" * 64, files: dict[str, bytes] | None = None, unified: bool = True) -> dict[str, Any]:
    return {
        "schema": al.CLOSED_PINS_SCHEMA,
        "model_family": "qwen4_multilora",
        "served_model_name": "synthetic",
        "unified_0lora": unified,
        "weights_hash": weights_hash,
        "closed_code": {"format": al.CLOSED_CODE_FORMAT, "sha256": _sha(code), "size": len(code), "entrypoint": "closed_box.entry:run_boxed_job"},
        "weights": {
            "format": al.WEIGHTS_FILES_FORMAT,
            "weights_hash": weights_hash,
            "files": [{"path": name, "sha256": _sha(raw), "size": len(raw)} for name, raw in (files or {}).items()],
        },
    }


def _write_pins(folder: Path, doc: Any) -> Path:
    path = folder / "closed-pins.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def _tree(root: Path, files: dict[str, bytes]) -> Path:
    for name, data in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_bytes(data)
    return root


def _contents(root: Path) -> dict[str, bytes]:
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def _load_script(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"_release_{name}", RELEASE / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(autouse=True)
def _no_settings_from_outside(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (al.CLOSED_CODE_ARCHIVE_ENV, al.ARTIFACTS_GCS_PREFIX_ENV, al.ARTIFACTS_DIR_ENV):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture()
def known_config(monkeypatch: pytest.MonkeyPatch) -> None:
    """The invented config.json counts as the public one. The loader and ``check_model_folder`` share one list."""
    assert al.QWEN4_PUBLIC_BASE_FILES is mf.PUBLIC_FILES
    monkeypatch.setitem(mf.PUBLIC_FILES, "config.json", _sha(CONFIG))


# ---- load_closed_pins -----------------------------------------------------

def test_the_baked_pins_load() -> None:
    doc = json.loads(REAL_PINS.read_text(encoding="utf-8"))
    assert al.is_closed_pins_manifest(REAL_PINS)
    if not doc["weights"]["files"]:
        # Pre-seed placeholder fails closed until pack_weights_archives.py populates weights.files.
        with pytest.raises(al.ArtifactLoaderError, match="weights.files must not be empty"):
            al.load_closed_pins(REAL_PINS)
        pins = al.load_closed_pins(REAL_PINS, allow_empty_weights=True)
    else:
        pins = al.load_closed_pins(REAL_PINS)
    assert pins.raw_sha256_hex == _sha(REAL_PINS.read_bytes())
    assert (pins.model_family, pins.served_model_name, pins.unified_0lora) == ("qwen4_multilora", doc["served_model_name"], True)
    assert pins.weights_hash == pins.weights.weights_hash == doc["weights_hash"]
    assert (pins.weights.format, len(pins.weights.files)) == ("files-v1", len(doc["weights"]["files"]))
    assert (pins.closed_code.sha256, pins.closed_code.size) == (doc["closed_code"]["sha256"], doc["closed_code"]["size"])
    assert pins.closed_code.entrypoint == "closed_box.entry:run_boxed_job"


def test_valid_pins_keep_their_files_in_order(tmp_path: Path, known_config: None) -> None:
    files = {"base/model-2.safetensors": b"three", "base/config.json": CONFIG, "adapters/example/adapter.safetensors": b"one"}
    pins = al.load_closed_pins(_write_pins(tmp_path, _pins_doc(files=files, unified=False)))
    assert pins.weights.files == tuple(al.WeightsFilePin(name, _sha(raw), len(raw)) for name, raw in files.items())


def _set(*keys: Any, to: Any) -> Callable[[dict[str, Any]], None]:
    def change(doc: dict[str, Any]) -> None:
        at: Any = doc
        for key in keys[:-1]:
            at = at[key]
        at[keys[-1]] = to
    return change


def _path(to: Any) -> Callable[[dict[str, Any]], None]:
    return _set("weights", "files", 0, "path", to=to)


@pytest.mark.parametrize("change, message", [
    (_set("schema", to="threadline-closed-pins-v2"), "schema"),
    (_set("image_digest", to="sha256:" + "a" * 64), "must not contain image_digest"),
    (_set("image_digest", to=None), "must not contain image_digest"),
    (_set("artifacts_gcs_prefix", to="gs://example-artifacts/v1"), "must not contain GCS URLs"),
    (_set("closed_code", "url", to="GS://example-artifacts/closed.tar"), "must not contain GCS URLs"),
    (_set("model_family", to=" "), "model_family"),
    (_set("served_model_name", to=None), "served_model_name"),
    (_set("unified_0lora", to=1), "unified_0lora"),
    (_set("weights_hash", to="a" * 64), "invalid weights_hash"),
    (_set("weights_hash", to="sha256:" + "b" * 64), "weights_hash mismatch"),
    (_set("weights", "weights_hash", to="sha256:" + "b" * 64), "weights_hash mismatch"),
    (_set("closed_code", to=[]), "missing closed_code"),
    (_set("closed_code", "format", to="gzip"), "closed_code.format"),
    (_set("closed_code", "sha256", to="A" * 64), "closed_code.sha256"),
    (_set("closed_code", "sha256", to="a" * 63), "closed_code.sha256"),
    (_set("closed_code", "sha256", to="a" * 64 + "\n"), "closed_code.sha256"),
    (_set("closed_code", "size", to=0), "closed_code.size"),
    (_set("closed_code", "size", to=-1), "closed_code.size"),
    (_set("closed_code", "size", to=True), "closed_code.size"),
    (_set("closed_code", "size", to="10"), "closed_code.size"),
    (_set("closed_code", "size", to=al.MAX_CLOSED_CODE_BYTES + 1), "closed_code.size"),
    (_set("closed_code", "entrypoint", to="closed_box.entry"), "invalid closed_code.entrypoint"),
    (_set("closed_code", "entrypoint", to="closed_box.entry:a.b"), "invalid closed_code.entrypoint"),
    (_set("closed_code", "entrypoint", to="../entry:run"), "invalid closed_code.entrypoint"),
    (_set("closed_code", "entrypoint", to="json:loads"), "entrypoint top package not allowed"),
    (_set("closed_code", "entrypoint", to="gen_perimeter.box:main"), "entrypoint top package not allowed"),
    (_set("closed_code", "entrypoint", to="tee_platform.entry:run"), "entrypoint top package not allowed"),
    (_set("closed_code", "entrypoint", to="dial_pkg.entry:run"), "entrypoint top package not allowed"),
    (_set("weights", to=None), "missing weights"),
    (_set("weights", "format", to="ustar-parts-v1"), "weights.format"),
    (_set("weights", "files", to=[]), "weights.files must not be empty"),
    (_set("weights", "files", to={}), "weights.files"),
    (_set("weights", "files", to=None), "weights.files"),
    (_set("weights", "files", to=[{}] * (al.MAX_WEIGHTS_FILES + 1)), "weights.files"),
    (_set("weights", "files", 0, to="base/model-1.safetensors"), "must be object"),
    (_set("weights", "files", 0, "sha256", to="z" * 64), "weights file sha256"),
    (_set("weights", "files", 0, "sha256", to="a" * 64 + "\n"), "weights file sha256"),
    (_set("weights", "files", 0, "size", to=0), "weights file size"),
    (_set("weights", "files", 0, "size", to=True), "weights file size"),
    (_set("weights", "files", 0, "size", to=al.MAX_WEIGHTS_FILE_BYTES + 1), "weights file size"),
    (_path(None), "weights file path"),
    (_path(""), "file path invalid"),
    (_path("/base/model-1.safetensors"), "file path invalid"),
    (_path("base/model-1.safetensors/"), "file path invalid"),
    (_path("base\\model-1.safetensors"), "file path invalid"),
    (_path("base/model-1\x00.safetensors"), "file path invalid"),
    (_path("base/" + "a" * 255 + ".safetensors"), "file path invalid"),
    (_path("model-1.safetensors"), "path depth"),
    (_path("base/" + "a/" * 7 + "model-1.safetensors"), "path depth"),
    (_path("base/../../evil.safetensors"), "disallowed segment"),
    (_path("base/a b.safetensors"), "disallowed segment"),
    (_path("base/model-1.safetensors\n"), "disallowed segment"),
    (_path("other/model-1.safetensors"), "base/ or adapters/"),
    (_path("adapters/example/adapter.safetensors"), "must not list adapter files"),
    (_path("base/hook.py"), "not a safetensors shard or pinned"),
    (_path("base/config.json"), "not a safetensors shard or pinned"),          # a public name with other content
    (_path("base/sub/config.json"), "not a safetensors shard or pinned"),
    (_path("base/model-2.safetensors"), "non-canonical or duplicate"),
    (_path("base//model-1.safetensors"), "non-canonical or duplicate"),
    (_path("base/./model-1.safetensors"), "non-canonical or duplicate"),
])
def test_wrong_pins_are_refused(tmp_path: Path, change: Callable[[dict[str, Any]], None], message: str) -> None:
    doc = _pins_doc(files={"base/model-1.safetensors": b"one", "base/model-2.safetensors": b"two"})
    al.load_closed_pins(_write_pins(tmp_path, doc))          # right before the one change
    changed = copy.deepcopy(doc)
    change(changed)
    with pytest.raises(al.ArtifactLoaderError, match=message):
        al.load_closed_pins(_write_pins(tmp_path, changed))


@pytest.mark.parametrize("raw", [b"", b"{", b"[]", b"\xff\xfe", b'"text"'])
def test_pins_that_are_no_json_object_are_refused(tmp_path: Path, raw: bytes) -> None:
    path = tmp_path / "closed-pins.json"
    path.write_bytes(raw)
    with pytest.raises(al.ArtifactLoaderError):
        al.load_closed_pins(path)
    assert not al.is_closed_pins_manifest(path)


def test_pins_must_be_a_plain_file_of_a_sane_size(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = _write_pins(tmp_path, _pins_doc())
    link = tmp_path / "link.json"
    link.symlink_to(path)
    for bad in (link, tmp_path, tmp_path / "missing.json"):
        with pytest.raises(al.ArtifactLoaderError):
            al.load_closed_pins(bad)
        assert not al.is_closed_pins_manifest(bad)
    monkeypatch.setattr(al, "MAX_PINS_FILE_BYTES", path.stat().st_size - 1)
    with pytest.raises(al.ArtifactLoaderError, match="size limit"):
        al.load_closed_pins(path)


# ---- verify_and_extract_closed_code_archive -------------------------------

GOOD = "closed_box/good.py"


def _extract(tmp_path: Path, raw: bytes, *, sha256: str | None = None, size: int | None = None) -> Path:
    archive = tmp_path / "closed-code.tar"
    archive.write_bytes(raw)
    return al.verify_and_extract_closed_code_archive(archive, tmp_path / "out", expected_sha256=sha256 or _sha(raw), expected_size=len(raw) if size is None else size)


def test_plain_python_files_of_the_closed_packages_are_unpacked(tmp_path: Path) -> None:
    (tmp_path / "out").mkdir()
    (tmp_path / "out" / "left_over.py").write_text("from an earlier try")
    files = {f"{package}/__init__.py": b"" for package in ("closed_box", "alpha_closed", "_beta2")} | {"alpha_closed/inner/_deep2/Entry.py": b"x = 2\n"}
    out = _extract(tmp_path, _tar(*(_file(name, data) for name, data in files.items())))
    assert _contents(out) == files
    assert {p.stat().st_mode & 0o777 for p in out.rglob("*") if p.is_file()} == {0o600}      # the owner's, and not executable
    assert {p.stat().st_mode & 0o777 for p in (out, *out.rglob("*")) if p.is_dir()} == {0o700}


@pytest.mark.parametrize("member, message", [
    (_file("../evil.py"), "path disallowed"),
    (_file("closed_box/../../evil.py"), "path disallowed"),
    (_file("/tmp/evil.py"), "path disallowed"),
    (_file("closed_box\\evil.py"), "path disallowed"),
    (_file("./closed_box/evil.py"), "path disallowed"),
    (_file("closed_box//evil.py"), "path disallowed"),
    (_file("closed_box/evil.py\n"), "path disallowed"),
    (_file("closed_box/not-a-module.py"), "path disallowed"),
    (_file("closed_box/1st.py"), "path disallowed"),
    (_file("closed_box/caf\u00e9.py"), "path disallowed"),
    (_file("closed_box/native.so"), "path disallowed"),
    (_file("closed_box/cached.pyc"), "path disallowed"),
    (_file("closed_box/hook.pth"), "path disallowed"),
    (_file("closed_box/README"), "path disallowed"),
    (_file("closed_box/good.py/below.py"), "path disallowed"),
    (_file("closed_box/" + "a/" * 15 + "evil.py"), "package disallowed"),
    (_file("evil.py"), "package disallowed"),
    (_file("sitecustomize.py"), "package disallowed"),
    (_file("json/__init__.py"), "package disallowed"),
    (_file("gen_perimeter/box.py"), "package disallowed"),
    (_file("tee_platform/__init__.py"), "package disallowed"),
    (_file("colorsys/__init__.py"), "package disallowed"),
    (_file("tee/__init__.py"), "package disallowed"),
    (_file("dial_pkg/__init__.py"), "package disallowed"),
    (_file("key_broker/__init__.py"), "package disallowed"),
    (_file("scheduler/__init__.py"), "package disallowed"),
    (_file("verify/__init__.py"), "package disallowed"),
    (_file("threadline_tee/__init__.py"), "package disallowed"),
    (_special("closed_box", tarfile.DIRTYPE), "disallowed tar entry"),
    (_special("closed_box/evil.py", tarfile.SYMTYPE, "/etc/hosts"), "disallowed tar entry"),
    (_special("closed_box/evil.py", tarfile.LNKTYPE, GOOD), "disallowed tar entry"),
    (_special("closed_box/evil.py", tarfile.FIFOTYPE), "disallowed tar entry"),
    (_special("closed_box/evil.py", tarfile.CHRTYPE), "disallowed tar entry"),
    (_file(GOOD), "duplicate"),
])
def test_an_archive_with_anything_else_leaves_nothing(tmp_path: Path, member: tuple[tarfile.TarInfo, bytes], message: str) -> None:
    raw = _tar(_file(GOOD), member)                          # the good file comes first, so there is something to clean up
    with pytest.raises(al.ArtifactLoaderError, match=message):
        _extract(tmp_path, raw)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["closed-code.tar"]
    assert not (tmp_path.parent / "evil.py").exists() and not Path("/tmp/evil.py").exists()


@pytest.mark.parametrize("raw, message", [
    (_tar(), "empty"),
    (_tar(_file(GOOD), mode="w:gz"), "corrupt"),
    (_tar(_file(GOOD), mode="w:bz2"), "corrupt"),
    (_tar(_file(GOOD), mode="w:xz"), "corrupt"),
    (b"not an archive" * 100, "corrupt"),
    (_tar(_file(GOOD), _file("closed_box/cut.py", b"y" * 5000))[:3000], "corrupt|truncated"),
])
def test_an_archive_of_another_form_leaves_nothing(tmp_path: Path, raw: bytes, message: str) -> None:
    with pytest.raises(al.ArtifactLoaderError, match=message):
        _extract(tmp_path, raw)
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("headers", [{"comment": "x"}, {"path": "../evil.py"}, {"GNU.sparse.major": "1", "GNU.sparse.minor": "0"}])
def test_extended_headers_are_refused(tmp_path: Path, headers: dict[str, str]) -> None:
    """They can give a member another name or size than the one in its plain header."""
    info, data = _file(GOOD, b"1\n0\n6\n".ljust(512, b"\0") + b"x = 1\n")       # a sparse file's map, then its data
    info.pax_headers = headers
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:", format=tarfile.PAX_FORMAT) as tf:
        tf.addfile(info, io.BytesIO(data))
    with pytest.raises(al.ArtifactLoaderError, match="PAX|sparse"):
        _extract(tmp_path, buf.getvalue())
    assert not (tmp_path / "out").exists()


def test_an_archive_that_is_not_the_pinned_one_leaves_nothing(tmp_path: Path) -> None:
    raw = _tar(_file(GOOD))
    for wrong in ({"sha256": "0" * 64}, {"size": len(raw) + 1}, {"size": len(raw) - 1}):
        with pytest.raises(al.ArtifactLoaderError, match="sha256 mismatch|size"):
            _extract(tmp_path, raw, **wrong)
        assert not (tmp_path / "out").exists()
    for bad_pin in ({"sha256": "0" * 63}, {"size": 0}, {"size": al.MAX_CLOSED_CODE_BYTES + 1}):
        with pytest.raises(al.ArtifactLoaderError, match="invalid closed-code pin"):
            _extract(tmp_path, raw, **bad_pin)


def test_the_limit_on_the_number_of_files_holds(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    raw = _tar(_file("closed_box/a.py"), _file("closed_box/b.py"))
    monkeypatch.setattr(al, "MAX_CLOSED_CODE_FILES", 1)
    with pytest.raises(al.ArtifactLoaderError, match="file count"):
        _extract(tmp_path, raw)
    assert not (tmp_path / "out").exists()


def test_an_archive_or_a_destination_that_is_a_link_is_refused(tmp_path: Path) -> None:
    raw = _tar(_file(GOOD))
    (tmp_path / "real.tar").write_bytes(raw)
    link = tmp_path / "closed-code.tar"
    link.symlink_to(tmp_path / "real.tar")
    pin = {"expected_sha256": _sha(raw), "expected_size": len(raw)}
    out = tmp_path / "out"
    for unreadable in (link, tmp_path / "missing.tar"):
        with pytest.raises(al.ArtifactLoaderError, match="unreadable"):
            al.verify_and_extract_closed_code_archive(unreadable, out, **pin)
        assert not out.exists()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (tmp_path / "out-link").symlink_to(elsewhere)
    with pytest.raises(al.ArtifactLoaderError, match="must not be a symlink"):
        al.verify_and_extract_closed_code_archive(tmp_path / "real.tar", tmp_path / "out-link", **pin)
    assert not list(elsewhere.iterdir())


# ---- ensure_runtime_artifacts ---------------------------------------------

class Cloud:
    """The metadata server and the bucket, as httpx transports. Keeps what was asked."""

    def __init__(self, objects: dict[str, bytes], *, prefix: str | None = PREFIX) -> None:
        self.objects, self.prefix = objects, prefix
        self.metadata_paths: list[str] = []
        self.fetched: list[str] = []
        self.timeouts: list[float] = []                      # what each request to the bucket would have waited for an answer
        self.statuses: list[int] = []                        # answers to give before the real ones
        self.encodings: dict[str, str] = {}                  # the Content-Encoding an object is sent with
        self.cuts: dict[str, int] = {}                       # how often the line breaks halfway through an object
        self.while_sending: Callable[[str], None] = lambda _key: None
        self.together: threading.Barrier | None = None       # when set, a weights file is answered only once all of them were asked for
        self.held: dict[str, tuple[threading.Event, int]] = {}       # first answer to an object: wait for the event, then this status
        self._lock = threading.Lock()
        self.metadata = httpx.MockTransport(self._metadata)
        self.gcs = httpx.MockTransport(self._gcs)

    def _metadata(self, request: httpx.Request) -> httpx.Response:
        assert request.url.host == "metadata.google.internal" and request.headers["Metadata-Flavor"] == "Google"
        path = request.url.path.removeprefix("/computeMetadata/v1")
        with self._lock:
            self.metadata_paths.append(path)
        if path == al.ARTIFACTS_GCS_PREFIX_METADATA_PATH and self.prefix is not None:
            return httpx.Response(200, text=self.prefix + "\n")
        if path == "/instance/service-accounts/default/token":
            return httpx.Response(200, json={"access_token": "synthetic-token", "expires_in": 3600})
        return httpx.Response(404)

    def _gcs(self, request: httpx.Request) -> httpx.Response:
        assert (request.url.scheme, request.url.host, request.method) == ("https", "storage.googleapis.com", "GET")
        assert request.headers["Authorization"] == "Bearer synthetic-token" and request.url.params["alt"] == "media"
        assert request.headers["Accept-Encoding"] == "identity"       # the bytes that are hashed are the bytes that are stored
        bucket, _, name = request.url.raw_path.decode().split("?")[0].removeprefix("/storage/v1/b/").partition("/o/")
        assert "/" not in name                               # the object's name is one quoted segment
        key = f"gs://{bucket}/{unquote(name)}"
        with self._lock:
            self.fetched.append(key)
            self.timeouts.append(request.extensions["timeout"]["read"])
            status = self.statuses.pop(0) if self.statuses else 200
            held = self.held.pop(key, None)
            cut = self.cuts.get(key, 0) > 0
            self.cuts[key] = self.cuts.get(key, 0) - 1
        if self.together is not None and "/weights/" in key:
            self.together.wait(timeout=10)
        if held is not None:
            event, status = held
            event.wait(timeout=10)
        if status != 200 or key not in self.objects:
            return httpx.Response(status if status != 200 else 404)
        headers = {"Content-Encoding": self.encodings[key]} if key in self.encodings else {}
        return httpx.Response(200, headers=headers, content=self._body(key, cut))

    def _body(self, key: str, cut: bool) -> Iterator[bytes]:
        raw = self.objects[key]
        yield raw[:len(raw) // 2]
        self.while_sending(key)
        if cut:
            raise httpx.ReadError("the line broke")
        yield raw[len(raw) // 2:]


class Release:
    """A pinned release of invented files, the bucket that holds it, and a worker's folder."""

    def __init__(self, folder: Path, files: dict[str, bytes], *, weights_hash: str | None = None, unified: bool = True) -> None:
        folder.mkdir(exist_ok=True)
        self.code, self.files = _tar(_file("closed_box/entry.py")), files
        self.source = _tree(folder / "source", files)        # the same weights, already on the machine
        self.runtime = folder / "runtime"
        self.pins_path = _write_pins(folder, _pins_doc(code=self.code, weights_hash=weights_hash or directory_digest_sha256(self.source), files=files, unified=unified))
        self.code_key = f"{PREFIX}/closed-code/{_sha(self.code)}.tar"
        self.cloud = Cloud({self.code_key: self.code, **{self.key(raw): raw for raw in files.values()}})
        self.sleeps: list[float] = []

    @staticmethod
    def key(raw: bytes) -> str:
        return f"{PREFIX}/weights/{_sha(raw)}"

    def ensure(self, **kw: Any) -> al.VerifiedArtifacts:
        return al.ensure_runtime_artifacts(**{"pins_path": self.pins_path, "runtime_dir": self.runtime, "metadata_transport": self.cloud.metadata,
                                              "gcs_transport": self.cloud.gcs, "sleep_fn": self.sleeps.append, **kw})

    def assert_no_weights(self) -> None:
        assert [p.name for p in self.runtime.iterdir() if p.name != "closed-code.tar"] == []


WEIGHTS = {"base/config.json": CONFIG, "base/model-1.safetensors": b"one" * 2000, "base/sub/model-2.safetensors": b"two" * 3000}
ADAPTER = {"adapters/example/adapter.safetensors": b"example"}
SHARD = WEIGHTS["base/model-1.safetensors"]


@pytest.fixture()
def release(tmp_path: Path, known_config: None) -> Release:
    return Release(tmp_path, WEIGHTS)


def test_a_new_worker_fetches_the_files_side_by_side_and_checks_them(release: Release, monkeypatch: pytest.MonkeyPatch) -> None:
    release.cloud.together = threading.Barrier(len(WEIGHTS))               # breaks, and with it the test, if the files come one by one
    monkeypatch.setattr(al.tarfile, "open", lambda *_a, **_k: pytest.fail("an archive was opened outside the jail"))
    checked: list[Path] = []
    monkeypatch.setattr(al, "check_model_folder", lambda folder: (checked.append(folder), mf.check_model_folder(folder)))
    got = release.ensure()
    assert got.weights_dir == release.runtime / "weights" and got.closed_code_archive == release.runtime / "closed-code.tar"
    assert _contents(got.weights_dir) == WEIGHTS
    assert directory_digest_sha256(got.weights_dir) == got.pins.weights_hash
    assert [p.name for p in checked] == ["base"] and checked[0].parent.name.startswith("weights.staging.")       # before it gets its name
    assert got.closed_code_archive.read_bytes() == release.code
    assert sorted(p.name for p in release.runtime.iterdir()) == ["closed-code.tar", "weights"]       # the code stays packed, and no staging is left
    assert sorted(release.cloud.fetched) == sorted(release.cloud.objects)
    assert set(release.cloud.metadata_paths) == {al.ARTIFACTS_GCS_PREFIX_METADATA_PATH, "/instance/service-accounts/default/token"}


def test_what_was_fetched_can_only_be_read(release: Release) -> None:
    got = release.ensure()
    inside = list(got.weights_dir.rglob("*"))
    assert {p.stat().st_mode & 0o777 for p in (got.closed_code_archive, *inside) if p.is_file()} == {0o444}
    folders = [got.weights_dir, *(p for p in inside if p.is_dir())]
    assert {p.name for p in folders} == {"weights", "base", "sub", "adapters"} and {p.stat().st_mode & 0o777 for p in folders} == {0o555}


def test_weights_that_look_like_an_archive_are_kept_as_they_are(tmp_path: Path) -> None:
    files = {"base/model-1.safetensors": _tar(_file("../evil.py"))}
    got = Release(tmp_path, files).ensure()
    assert _contents(got.weights_dir) == files and not list(tmp_path.rglob("evil.py"))


def test_adapters_come_only_with_a_release_that_has_them(tmp_path: Path, known_config: None) -> None:
    files = {**WEIGHTS, **ADAPTER}
    unified = Release(tmp_path / "unified", files)
    with pytest.raises(al.ArtifactLoaderError, match="must not list adapter files"):
        unified.ensure()
    assert unified.cloud.fetched == [] and not unified.runtime.exists()
    _write_pins(tmp_path / "unified", _pins_doc(code=unified.code, files=WEIGHTS, weights_hash=directory_digest_sha256(unified.source)))
    with pytest.raises(al.ArtifactLoaderError, match="empty adapters directory"):
        unified.ensure(weights_dir=unified.source)
    got = Release(tmp_path / "with", files, unified=False).ensure()
    assert _contents(got.weights_dir) == files


def test_a_second_start_uses_what_was_checked_and_checks_it_again(release: Release) -> None:
    first = release.ensure()
    release.cloud.fetched.clear()
    release.cloud.metadata_paths.clear()
    assert release.ensure() == first == release.ensure(allow_download=False)
    assert release.cloud.fetched == [] and release.cloud.metadata_paths == []
    shard = first.weights_dir / "base" / "model-1.safetensors"
    shard.chmod(0o644)
    shard.write_bytes(b"changed on disk")
    with pytest.raises(al.ArtifactLoaderError, match="digest mismatch"):
        release.ensure()
    first.closed_code_archive.chmod(0o644)
    first.closed_code_archive.write_bytes(release.code[:-1] + b"x")
    with pytest.raises(al.ArtifactLoaderError, match="artifact sha256 mismatch"):
        release.ensure()
    assert release.cloud.fetched == []


def test_a_phase_that_may_not_download_does_not(release: Release) -> None:
    with pytest.raises(al.ArtifactLoaderError, match="download disabled"):
        release.ensure(allow_download=False)
    assert release.cloud.fetched == [] and release.cloud.metadata_paths == [] and list(release.runtime.iterdir()) == []


def test_files_already_on_the_machine_need_no_network(release: Release, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    archive = tmp_path / "local.tar"
    archive.write_bytes(release.code)
    monkeypatch.setenv(al.CLOSED_CODE_ARCHIVE_ENV, str(archive))
    got = release.ensure(weights_dir=release.source)
    assert (got.weights_dir, got.closed_code_archive) == (release.source, archive)
    assert release.cloud.fetched == [] and release.cloud.metadata_paths == []


@pytest.mark.parametrize("change, message", [
    (lambda root: (root / "base" / "extra.safetensors").write_bytes(b"x"), "file set does not match"),
    (lambda root: (root / "base" / "hook.py").write_bytes(b"import os"), "file set does not match"),
    (lambda root: (root / "extra").write_bytes(b"x"), "file set does not match"),
    (lambda root: (root / "base" / "model-1.safetensors").unlink(), "file set does not match"),
    (lambda root: (root / "base" / "model-1.safetensors").rename(root / "base" / "model-9.safetensors"), "file set does not match"),
    (lambda root: (root / "base" / "empty").mkdir(), "unexpected subdirectory"),
    (lambda root: (root / "other").mkdir(), "unexpected subdirectory"),
    (lambda root: (root / "adapters" / "example").mkdir(parents=True), "empty adapters directory"),
    (lambda root: (root / "base" / "link.safetensors").symlink_to("model-1.safetensors"), "symlink or special file"),
    (lambda root: (root / "base" / "link").symlink_to("sub"), "symlink or special file"),
    (lambda root: os.mkfifo(root / "base" / "pipe.safetensors"), "symlink or special file"),
    (lambda root: (root / "base" / "model-1.safetensors").write_bytes(SHARD[:-1] + b"x"), "digest mismatch"),
    (lambda root: (root / "base" / "config.json").write_bytes(b"{}"), "unknown or changed file"),
], ids=["a shard more", "code", "a file at the top", "a shard less", "another name", "an empty folder", "a folder at the top", "an adapter's folder",
        "a link to a file", "a link to a folder", "a pipe", "a changed shard", "a changed config"])
def test_the_folder_must_hold_the_pinned_files_and_no_other(release: Release, change: Callable[[Path], Any], message: str) -> None:
    (release.source / "adapters").mkdir()                    # empty, it may be there
    release.ensure(weights_dir=release.source)
    change(release.source)
    with pytest.raises(al.ArtifactLoaderError, match=message):
        release.ensure(weights_dir=release.source)


def test_a_file_that_appears_beside_the_downloads_leaves_no_weights(release: Release) -> None:
    def add(key: str) -> None:
        if key == release.key(SHARD):
            (staging,) = release.runtime.glob("weights.staging.*")
            (staging / "base" / "extra.safetensors").write_bytes(b"x")

    release.cloud.while_sending = add
    with pytest.raises(al.ArtifactLoaderError, match="file set does not match"):
        release.ensure()
    release.assert_no_weights()


def test_right_files_under_a_wrong_weights_hash_leave_no_weights(tmp_path: Path, known_config: None) -> None:
    wrong = Release(tmp_path, WEIGHTS, weights_hash="sha256:" + "0" * 64)
    with pytest.raises(al.ArtifactLoaderError, match="digest mismatch"):
        wrong.ensure()
    wrong.assert_no_weights()


@pytest.mark.parametrize("bad", [
    "http://storage.googleapis.com/example-artifacts-test", "https://evil.example/x", "http://169.254.169.254/x", "file:///etc", "example-artifacts-test/x",
    "gs://", "gs://../x", "gs://example-artifacts-test/..", "gs://example-artifacts-test/a/../b", "gs://example-artifacts-test/./b", "gs://example-artifacts-test/a//b",
    "gs://example-artifacts-test@evil.example/x", "gs://example-artifacts-test:80/x", "gs://example-artifacts-test/x?alt=json", "gs://example-artifacts-test/x#y",
    "gs://example-artifacts-test/%2e%2e/x", "gs://UPPER/x", "gs://example-artifacts-test/a b", "gs://example-artifacts-test/a\nb",
])
@pytest.mark.parametrize("source", ["argument", "metadata", "environment"])
def test_a_place_that_is_no_bucket_is_never_asked(release: Release, monkeypatch: pytest.MonkeyPatch, bad: str, source: str) -> None:
    given: dict[str, Any] = {}
    if source == "argument":
        given["artifacts_gcs_prefix"] = bad
    elif source == "metadata":
        release.cloud.prefix = bad
    else:
        release.cloud.prefix = None
        monkeypatch.setenv(al.ARTIFACTS_GCS_PREFIX_ENV, bad)
    with pytest.raises(al.ArtifactLoaderError, match="invalid artifacts GCS"):
        release.ensure(**given)
    assert release.cloud.fetched == [] and list(release.runtime.iterdir()) == []


def test_the_bucket_is_named_by_the_machine_or_not_at_all(release: Release, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(al.ARTIFACTS_GCS_PREFIX_ENV, "gs://from-the-environment")
    assert al.discover_artifacts_gcs_prefix(metadata_transport=release.cloud.metadata) == PREFIX
    release.cloud.prefix = None
    assert al.discover_artifacts_gcs_prefix(metadata_transport=release.cloud.metadata) == "gs://from-the-environment"
    monkeypatch.delenv(al.ARTIFACTS_GCS_PREFIX_ENV)
    with pytest.raises(al.ArtifactLoaderError, match="tl-artifacts-gcs-prefix unavailable"):
        release.ensure()
    assert al.parse_artifacts_gcs_prefix("gs://bucket-only/") == ("bucket-only", "")


def test_without_a_token_nothing_is_fetched(release: Release) -> None:
    refuse = httpx.MockTransport(lambda _r: httpx.Response(403))
    with pytest.raises(al.ArtifactLoaderError, match="OAuth token"):
        release.ensure(artifacts_gcs_prefix=PREFIX, metadata_transport=refuse)
    assert release.cloud.fetched == []


def test_a_busy_bucket_is_asked_again_and_a_missing_object_is_not(release: Release) -> None:
    release.cloud.statuses = [503, 429]
    release.ensure()
    assert release.cloud.fetched.count(release.code_key) == 3 and release.sleeps == [1.0, 2.0]
    (release.runtime / "closed-code.tar").unlink()
    release.cloud.fetched.clear()
    release.cloud.statuses = [404]
    with pytest.raises(al.ArtifactLoaderError, match="status=404"):
        release.ensure()
    assert release.cloud.fetched == [release.code_key]


def test_a_file_that_is_asked_for_again_starts_over(release: Release) -> None:
    """After a busy answer, and after a line that broke halfway."""
    now = threading.Event()
    now.set()
    release.cloud.held = {release.key(CONFIG): (now, 503)}
    release.cloud.cuts = {release.key(SHARD): 2}
    got = release.ensure()
    assert _contents(got.weights_dir) == WEIGHTS                            # and no half file beside them
    assert [release.cloud.fetched.count(release.key(raw)) for raw in WEIGHTS.values()] == [2, 3, 1]


def test_a_line_that_keeps_breaking_ends_the_start(release: Release) -> None:
    release.cloud.cuts = {release.key(SHARD): 99}
    with pytest.raises(al.ArtifactLoaderError, match="transport error"):
        release.ensure()
    assert release.cloud.fetched.count(release.key(SHARD)) == 3
    release.assert_no_weights()


@pytest.mark.parametrize("encoding", ["gzip", "GZIP", "br", "identity, gzip"])
@pytest.mark.parametrize("what", ["code", "weights"])
def test_an_encoded_answer_is_refused(release: Release, what: str, encoding: str) -> None:
    """Even with the right bytes, and it is not asked for again."""
    key = release.code_key if what == "code" else release.key(SHARD)
    release.cloud.encodings[key] = encoding
    with pytest.raises(al.ArtifactLoaderError, match="unexpected Content-Encoding"):
        release.ensure()
    assert release.cloud.fetched.count(key) == 1
    release.assert_no_weights()
    release.cloud.objects[key] = gzip.compress(release.cloud.objects[key])
    with pytest.raises(al.ArtifactLoaderError, match="unexpected Content-Encoding"):
        release.ensure()
    release.assert_no_weights()


def test_an_answer_that_says_it_is_not_encoded_is_taken(release: Release) -> None:
    release.cloud.encodings = dict.fromkeys(release.cloud.objects, "identity")
    assert _contents(release.ensure().weights_dir) == WEIGHTS


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


def test_a_start_that_takes_too_long_is_ended_between_tries(release: Release) -> None:
    clock = Clock()
    release.cloud.statuses = [503] * 99
    with pytest.raises(al.ArtifactLoaderError, match="deadline exceeded"):
        release.ensure(clock_mono=clock, sleep_fn=clock.sleep, boot_deadline_seconds=3.0)
    assert release.cloud.fetched == [release.code_key] * 2                  # at 0 s and at 1 s; the third would be at 3 s
    assert release.cloud.timeouts == [3.0, 2.0]                             # no request may outlast the deadline
    assert list(release.runtime.iterdir()) == []


def test_a_start_that_takes_too_long_is_ended_in_the_middle_of_a_file(tmp_path: Path) -> None:
    files = {"base/model-1.safetensors": SHARD}              # the only one: no other download can run into the deadline instead
    release, clock = Release(tmp_path, files), Clock()
    release.cloud.while_sending = lambda key: clock.sleep(60.0) if key == release.key(SHARD) else None
    with pytest.raises(al.ArtifactLoaderError, match="deadline exceeded"):
        release.ensure(clock_mono=clock, boot_deadline_seconds=60.0)
    assert release.cloud.fetched == [release.code_key, release.key(SHARD)]
    release.assert_no_weights()
    release.cloud.while_sending = lambda _key: None
    assert _contents(release.ensure(clock_mono=clock, boot_deadline_seconds=60.0).weights_dir) == files       # the next start has its own time


def test_the_time_for_a_start_ends_before_the_scheduler_gives_up() -> None:
    assert 0 < al.DEFAULT_BOOT_DEADLINE_SECONDS < 3080.0


def test_a_file_still_on_its_way_when_another_fails_leaves_nothing(release: Release) -> None:
    later = threading.Event()
    release.cloud.objects[release.key(CONFIG)] = b"changed"
    release.cloud.held[release.key(SHARD)] = (later, 503)
    before = set(threading.enumerate())
    timer = threading.Timer(1.0, later.set)                  # a loader that waits for its files must not wait for ever
    # Hold all weight downloads until SHARD is actually in flight so CONFIG cannot fail and cancel SHARD before it starts.
    release.cloud.together = threading.Barrier(
        len(WEIGHTS),
        action=lambda: (setattr(release.cloud, "together", None), timer.start()),
    )
    with pytest.raises(al.ArtifactLoaderError, match="mismatch"):
        release.ensure()
    assert later.is_set()                                    # it waited for the other one, which then
    assert release.cloud.fetched.count(release.key(SHARD)) == 1             # did not ask again
    timer.join(timeout=10)
    assert set(threading.enumerate()) - before == set()
    release.assert_no_weights()


@pytest.mark.parametrize("change", [lambda raw: raw[:600] + bytes([raw[600] ^ 1]) + raw[601:], lambda raw: raw + b"\x00", lambda raw: raw[:-1], lambda raw: b""],
                         ids=["a weight", "longer", "shorter", "empty"])
def test_a_changed_file_leaves_no_weights(release: Release, change: Callable[[bytes], bytes]) -> None:
    """The bucket gives other bytes under the pinned name."""
    release.cloud.objects[release.key(SHARD)] = change(SHARD)
    with pytest.raises(al.ArtifactLoaderError, match="mismatch|exceeded"):
        release.ensure()
    assert release.cloud.fetched.count(release.key(SHARD)) == 1
    release.assert_no_weights()


def test_changed_closed_code_is_not_kept(release: Release) -> None:
    for other in (release.code[:-1] + b"x", release.code + b"x", release.code[:-1]):
        release.cloud.objects[release.code_key] = other
        with pytest.raises(al.ArtifactLoaderError, match="mismatch|exceeded"):
            release.ensure()
        assert list(release.runtime.iterdir()) == []


def test_pins_without_files_cannot_fetch(release: Release) -> None:
    orig = release.pins_path.read_text(encoding="utf-8")
    doc = json.loads(orig)
    doc["weights"]["files"] = []
    _write_pins(release.pins_path.parent, doc)
    with pytest.raises(al.ArtifactLoaderError, match="weights.files must not be empty"):
        release.ensure()
    with pytest.raises(al.ArtifactLoaderError, match="weights.files must not be empty"):
        release.ensure(weights_dir=release.source)
    assert not release.runtime.exists() and release.cloud.fetched == []
    # With populated pins, local weights are still verified against both the pinned set and model_files.
    release.pins_path.write_text(orig, encoding="utf-8")
    assert release.ensure(weights_dir=release.source).weights_dir == release.source
    (release.source / "base" / "hook.py").write_text("import os")
    with pytest.raises(al.ArtifactLoaderError, match="file set does not match|unknown or changed"):
        release.ensure(weights_dir=release.source)


# ---- What the supervisor does with them -----------------------------------

@pytest.fixture()
def worker_image(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TEE_IMAGE_DIGEST", WORKER_IMAGE)     # the pins do not name the image: the platform does


def _rewrite(path: Path) -> None:
    """The same size and the same time, as someone who hides a change would leave them."""
    was = path.stat()
    path.chmod(0o644)
    path.write_bytes(path.read_bytes()[:-1] + b"x")
    path.chmod(0o444)
    os.utime(path, ns=(was.st_atime_ns, was.st_mtime_ns))
    assert (path.stat().st_size, path.stat().st_mtime_ns, path.stat().st_ino) == (was.st_size, was.st_mtime_ns, was.st_ino)


def _replace(path: Path) -> None:
    other = path.parent / "other"
    other.write_bytes(path.read_bytes())
    path.unlink()
    other.rename(path)


@pytest.mark.parametrize("change, message", [
    (lambda got: _rewrite(got.weights_dir / "base" / "model-1.safetensors"), "changed since boot"),
    (lambda got: _replace(got.weights_dir / "base" / "model-1.safetensors"), "changed since boot"),
    (lambda got: (got.weights_dir / "base" / "extra.safetensors").write_bytes(b"x"), "changed since boot"),
    (lambda got: (got.weights_dir / "base" / "model-1.safetensors").unlink(), "changed since boot"),
    (lambda got: (got.weights_dir / "base" / "link.safetensors").symlink_to("model-1.safetensors"), "contains symlink"),
    (lambda got: _rewrite(got.closed_code_archive), "changed since boot"),
    (lambda got: _replace(got.closed_code_archive), "changed since boot"),
    (lambda got: got.closed_code_archive.unlink(), "closed_code_archive missing"),
    (lambda got: got.pins_path.write_bytes(got.pins_path.read_bytes() + b" "), "manifest digest changed"),
], ids=["a rewritten shard", "a replaced shard", "a shard more", "a shard less", "a link", "rewritten code", "replaced code", "no code", "other pins"])
def test_a_change_after_the_start_is_seen_before_the_next_claim(release: Release, worker_image: None, change: Callable[[al.VerifiedArtifacts], Any], message: str) -> None:
    cached = bs._load_runtime_once(release.pins_path, None, runtime_dir=release.runtime, metadata_transport=release.cloud.metadata, gcs_transport=release.cloud.gcs)
    got = release.ensure()
    assert (cached.paths.weights_dir, cached.closed_code_archive, cached.image_digest) == (got.weights_dir, got.closed_code_archive, WORKER_IMAGE)
    assert {row[0] for row in cached.artifact_stats or ()} == {"__closed_code__", *WEIGHTS}
    bs._fast_verify_cached_runtime(cached)
    for folder in (got.weights_dir, got.weights_dir / "base"):
        folder.chmod(0o755)                                  # the worker's own user can take the lock off
    bs._fast_verify_cached_runtime(cached)
    time.sleep(0.02)                                         # a file system may count time in steps of some milliseconds
    change(got)
    with pytest.raises(BatchSupervisorError, match=message):
        bs._fast_verify_cached_runtime(cached)


def _batch(monkeypatch: pytest.MonkeyPatch, release: Release, on_phase: Callable[[str, list[str]], None]) -> list[tuple[str, Any]]:
    """A batch for ``orchestrate_batch`` with the invented release in the bucket. Every phase it starts calls ``on_phase``, sends what phase 1
    owes the parent, and ends well. Answers what the scheduler was sent."""
    posted: list[tuple[str, Any]] = []
    seed_message = bs._encode_phase1_ipc_payload(seed_bytes=b"\x33" * 32, attempt_id="att-1", release_state="released",
                                                 sealer_contexts={"j1": {"job_id": "j1"}}, phase1_failures={})

    class Phase:
        def __init__(self, cmd: list[str], pass_fds: tuple[int, ...] = (), **_kw: Any) -> None:
            phase = cmd[cmd.index("--phase") + 1]
            on_phase(phase, cmd)
            if phase == "1":
                bs._write_ipc_frame(os.dup(int(cmd[cmd.index("--seed-out-fd") + 1])), seed_message)
            elif phase == "3":
                Path(cmd[cmd.index("--complete-ack-path") + 1]).write_bytes(b"1")

        def wait(self, timeout: float | None = None) -> int:
            return 0

        def poll(self) -> int:
            return 0

    def scheduler(method: str, path: str, **kw: Any) -> httpx.Response:
        if method == "POST":
            posted.append((path.rsplit("/", 1)[1], kw.get("json_body")))
        return httpx.Response(200, json={"attempt_id": "att-1", "jobs": [{"job_id": "j1"}]})

    fetch = al.ensure_runtime_artifacts
    monkeypatch.setattr(bs, "ensure_runtime_artifacts", lambda **kw: fetch(**{"gcs_transport": release.cloud.gcs, **{k: v for k, v in kw.items() if v is not None}}))
    monkeypatch.setattr(bs, "discover_batch_target", lambda **_: ("b-1", "https://sched.example"))
    monkeypatch.setattr(bs, "harden_process", lambda **_: True)
    monkeypatch.setattr(bs, "install_logging_policy", lambda *_: None)
    monkeypatch.setattr(bs, "_make_scheduler_call", lambda *_a, **_kw: scheduler)
    monkeypatch.setattr(bs.subprocess, "Popen", Phase)
    return posted


@pytest.mark.parametrize("own_folder", [True, False], ids=["a batch folder of its own", "the machine's folders"])
def test_phase_1_wipes_the_batch_folder_and_the_artifacts_stay(release: Release, worker_image: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, own_folder: bool) -> None:
    batch_root = tmp_path / "batch"
    batch_root.mkdir()
    (batch_root / "left-over").write_text("from an earlier batch")
    if not own_folder:
        monkeypatch.setenv("TL_BATCH_ROOT", str(batch_root))
        monkeypatch.setenv(al.ARTIFACTS_DIR_ENV, str(release.runtime))
    used: list[tuple[str, Path]] = []

    def on_phase(phase: str, cmd: list[str]) -> None:
        """What the real phases do with their arguments before anything else; phase 1 then wipes the batch folder."""
        at = {name: Path(cmd[cmd.index(name) + 1]) for name in ("--runtime-manifest", "--weights-dir", "--closed-code-archive", "--runtime-dir")}
        for name in ("--weights-dir", "--closed-code-archive", "--runtime-dir"):
            assert not at[name].resolve().is_relative_to(batch_root.resolve())
        asked = len(release.cloud.fetched)
        bs._load_runtime(at["--runtime-manifest"], at["--weights-dir"], runtime_dir=at["--runtime-dir"], closed_code_archive=at["--closed-code-archive"], allow_download=False)
        assert len(release.cloud.fetched) == asked == len(release.cloud.objects)             # fetched once, before the first phase
        if phase == "1":
            bs.secure_scrub_tree(batch_root)
            assert not batch_root.exists()
        assert _contents(at["--weights-dir"]) == WEIGHTS and at["--closed-code-archive"].read_bytes() == release.code
        used.append((phase, at["--runtime-dir"]))

    _batch(monkeypatch, release, on_phase)
    given = {"batch_root_dir": batch_root} if own_folder else {}
    assert bs.orchestrate_batch(prewarm_vllm=False, runtime_manifest_path=release.pins_path, metadata_transport=release.cloud.metadata, **given) == 0
    assert [phase for phase, _ in used] == ["1", "2", "3"] and len({folder for _, folder in used}) == 1
    artifacts = used[0][1]
    assert not batch_root.exists()
    assert not artifacts.exists() if own_folder else artifacts == release.runtime and _contents(artifacts / "weights") == WEIGHTS


def test_a_batch_whose_artifacts_are_wrong_asks_for_no_key(release: Release, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    release.cloud.objects[release.key(SHARD)] = b"changed"
    started: list[str] = []
    posted = _batch(monkeypatch, release, lambda phase, _cmd: started.append(phase))
    assert bs.orchestrate_batch(prewarm_vllm=False, runtime_manifest_path=release.pins_path, metadata_transport=release.cloud.metadata, batch_root_dir=tmp_path / "batch") == 1
    assert started == []
    assert [body for path, body in posted if path == "complete"] == [{"release_state": "unreleased", "job_failures": {"j1": "worker_vllm_failed"}, "attempt_id": "att-1"}]


def test_the_machines_artifact_folder_is_none_that_is_wiped() -> None:
    assert al.DEFAULT_ARTIFACTS_DIR == Path("/opt/tl-artifacts")
    for wiped in (Path("/tmp"), bs.DEFAULT_POOL_ROOT_DIR, bs.MODEL_SERVER_SCRATCH):
        assert not al.DEFAULT_ARTIFACTS_DIR.is_relative_to(wiped) and not wiped.is_relative_to(al.DEFAULT_ARTIFACTS_DIR)


class ModelServerStarted(Exception):
    """As far as these tests go."""


def _pool_worker(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, asked: list[str], **kw: Any) -> bs.PoolWorker:
    """A worker as in production: no stand-in for the extraction or the model server's connection."""
    def start(**_kw: Any) -> Any:
        asked.append("model server")
        raise ModelServerStarted

    def scheduler(request: httpx.Request) -> httpx.Response:
        asked.append(request.url.path)
        return httpx.Response(200, json={})

    base_meta = kw.pop("metadata_transport", None)

    def metadata(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/identity"):
            return httpx.Response(200, text="tok")
        if base_meta is not None:
            return base_meta.handle_request(request)
        return httpx.Response(404)

    monkeypatch.setattr(bs, "harden_process", lambda **_: True)
    monkeypatch.setattr(bs, "strip_proxy_env_in_place", lambda: None)
    monkeypatch.setattr(bs, "install_logging_policy", lambda *_: None)
    worker = bs.PoolWorker(worker_id="w-1", scheduler_url="https://sched.example", pool_root_dir=tmp_path / "pool", vllm_starter=start,
                           metadata_transport=httpx.MockTransport(metadata),
                           scheduler_transport=httpx.MockTransport(scheduler), fail_closed_hardening=False, **kw)
    assert worker._run_extraction_fn is None and worker._vllm_http_transport is None
    assert not worker.artifacts_dir.is_relative_to(worker.pool_root)
    return worker


def _run(worker: bs.PoolWorker) -> None:
    mask = os.umask(0o077)                                   # `run` sets it for its whole process
    try:
        worker.run()
    finally:
        os.umask(mask)


def test_a_pool_worker_without_closed_code_starts_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An image with the older manifest, which names no closed code. Reports shutdown without starting vLLM or registering."""
    weights = _tree(tmp_path / "weights", {"model.safetensors": b"x"})
    manifest = tmp_path / "runtime-manifest.json"
    manifest.write_text(json.dumps({"schema_version": "threadline-runtime-manifest-v1", "model_family": "example", "image_digest": WORKER_IMAGE,
                                    "weights_hash": directory_digest_sha256(weights)}))
    asked: list[str] = []
    with pytest.raises(BatchSupervisorError, match="closed_code_archive required"):
        _run(_pool_worker(monkeypatch, tmp_path, asked, runtime_manifest_path=manifest, weights_dir=weights))
    assert asked == ["/v1/teegen/workers/w-1/shutdown"]
    asked.clear()
    archive = tmp_path / "closed-code.tar"
    archive.write_bytes(_tar(_file(GOOD)))
    with pytest.raises(ModelServerStarted):
        _run(_pool_worker(monkeypatch, tmp_path, asked, runtime_manifest_path=manifest, weights_dir=weights, closed_code_archive=archive))
    assert asked == ["model server", "/v1/teegen/workers/w-1/shutdown"]


def test_a_pool_worker_with_wrong_closed_code_starts_nothing(release: Release, worker_image: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    asked: list[str] = []
    given = {"runtime_manifest_path": release.pins_path, "metadata_transport": release.cloud.metadata, "gcs_transport": release.cloud.gcs}
    release.cloud.objects[release.code_key] = release.code[:-1] + b"x"
    with pytest.raises(BatchSupervisorError, match="mismatch"):
        _run(_pool_worker(monkeypatch, tmp_path, asked, **given))
    assert asked == ["/v1/teegen/workers/w-1/shutdown"]
    asked.clear()
    release.cloud.objects[release.code_key] = release.code
    worker = _pool_worker(monkeypatch, tmp_path, asked, **given)
    with pytest.raises(ModelServerStarted):
        _run(worker)
    assert asked == ["model server", "/v1/teegen/workers/w-1/shutdown"]
    assert not worker.pool_root.exists() and _contents(worker.artifacts_dir / "weights") == WEIGHTS       # the end of a run wipes only the jobs' folder


def test_orchestrate_batch_reports_unreleased_on_boot_oserror(release: Release, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An OSError during Step 0a boot artifact fetch must still notify /worker/complete with unreleased."""
    started: list[str] = []
    posted = _batch(monkeypatch, release, lambda phase, _cmd: started.append(phase))
    monkeypatch.setattr(bs, "ensure_runtime_artifacts", lambda **_kw: (_ for _ in ()).throw(OSError("ENOSPC")))
    rc = bs.orchestrate_batch(
        prewarm_vllm=False,
        runtime_manifest_path=release.pins_path,
        metadata_transport=release.cloud.metadata,
        batch_root_dir=tmp_path / "batch",
    )
    assert rc == 1 and started == []
    assert [body for path, body in posted if path == "complete"] == [
        {"release_state": "unreleased", "job_failures": {"j1": "worker_vllm_failed"}, "attempt_id": "att-1"}
    ]


def test_phase1_uses_preverified_runtime_without_rehashing_and_catches_drift(
    release: Release, worker_image: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    got = release.ensure()
    stats = al.snapshot_artifact_stats(got.weights_dir, got.closed_code_archive)
    preverified = {
        "rm_sha256": got.pins.raw_sha256_hex,
        "weights_hash": got.pins.weights_hash,
        "stats": [list(r) for r in stats],
    }
    # Must NOT invoke directory_digest_sha256 when preverified_runtime matches!
    monkeypatch.setattr(al, "directory_digest_sha256", lambda _p: (_ for _ in ()).throw(AssertionError("should not rehash")))
    paths, rm_sha, w_hash, img = bs._verify_preverified_runtime(
        runtime_manifest_path=got.pins_path,
        weights_dir=got.weights_dir,
        closed_code_archive=got.closed_code_archive,
        preverified_runtime=preverified,
    )
    assert (paths.weights_dir, rm_sha, w_hash, img) == (got.weights_dir, got.pins.raw_sha256_hex, got.pins.weights_hash, WORKER_IMAGE)
    # When TEE_IMAGE_DIGEST is unset (real Confidential Space VM), must discover via _platform_discover_image_digest.
    monkeypatch.delenv("TEE_IMAGE_DIGEST", raising=False)
    discovered_digest = "sha256:" + "d" * 64
    seen_docs: list[Any] = []
    monkeypatch.setattr(bs, "_platform_discover_image_digest", lambda doc: seen_docs.append(doc) or discovered_digest)
    _, _, _, img_from_cs = bs._verify_preverified_runtime(
        runtime_manifest_path=got.pins_path,
        weights_dir=got.weights_dir,
        closed_code_archive=got.closed_code_archive,
        preverified_runtime=preverified,
    )
    assert img_from_cs == discovered_digest and len(seen_docs) == 1 and seen_docs[0]["schema"] == al.CLOSED_PINS_SCHEMA
    # Any change on disk must fail closed.
    os.chmod(got.weights_dir / "base", 0o700)
    (got.weights_dir / "base" / "extra.safetensors").write_bytes(b"drift")
    with pytest.raises(al.ArtifactLoaderError, match="changed since boot"):
        bs._verify_preverified_runtime(
            runtime_manifest_path=got.pins_path,
            weights_dir=got.weights_dir,
            closed_code_archive=got.closed_code_archive,
            preverified_runtime=preverified,
        )


def test_clear_dir_fail_closed_refuses_symlink_and_leftover(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    (real / "sub").mkdir()
    (real / "sub" / "ro.txt").write_text("x", encoding="utf-8")
    os.chmod(real / "sub" / "ro.txt", 0o400)
    os.chmod(real / "sub", 0o500)
    bs._clear_dir_fail_closed(real)
    assert list(real.iterdir()) == []
    link = tmp_path / "scratch-link"
    link.symlink_to(real)
    with pytest.raises(BatchSupervisorError, match="model_server_scratch_is_symlink"):
        bs._clear_dir_fail_closed(link)


# ---- The packers (not published) ------------------------------------------

@needs_code_packer
def test_the_packed_closed_code_is_the_same_twice_and_unpacks(tmp_path: Path) -> None:
    packer = _load_script("pack_closed_code")
    pins_path = _write_pins(tmp_path, json.loads(REAL_PINS.read_text(encoding="utf-8")))
    first = packer.pack_closed_code(out_dir=tmp_path / "a", update_pins=pins_path, allow_dirty=True)
    second = packer.pack_closed_code(out_dir=tmp_path / "b")
    raw = Path(first["out"]).read_bytes()
    assert Path(second["out"]).read_bytes() == raw and first["sha256"] == second["sha256"] == _sha(raw) == Path(first["out"]).stem

    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tf:
        members = tf.getmembers()
    names = [m.name for m in members]
    assert names == sorted(set(names)) and len(names) == first["file_count"] and all(m.isreg() and m.name.endswith(".py") for m in members)
    assert "closed_box" in {n.split("/")[0] for n in names}
    assert {(m.mtime, m.uid, m.gid, m.uname, m.gname, m.mode) for m in members} == {(0, 0, 0, "", "", 0o644)}
    assert not set(names) & packer.FORBIDDEN_RELPATHS and [n for n in names if "dial_explorer" in n] == []     # the page is drawn by open code
    assert [n for n in names if {"tests", "fixtures", "__pycache__"} & set(n.split("/"))] == []

    pins = al.load_closed_pins(pins_path, allow_empty_weights=True)  # what the packer writes is what the worker reads
    assert (pins.closed_code.sha256, pins.closed_code.size) == (first["sha256"], first["size"])
    out = al.verify_and_extract_closed_code_archive(Path(first["out"]), tmp_path / "x", expected_sha256=pins.closed_code.sha256, expected_size=pins.closed_code.size)
    assert sorted(_contents(out)) == names
    module, _, function = pins.closed_code.entrypoint.partition(":")
    tree = ast.parse((out / (module.replace(".", "/") + ".py")).read_text(encoding="utf-8"))
    assert function in {n.name for n in tree.body if isinstance(n, ast.FunctionDef)}


@needs_code_packer
def test_the_pins_are_not_changed_from_an_uncommitted_tree_by_accident(tmp_path: Path) -> None:
    pins_path = _write_pins(tmp_path, _pins_doc())
    before = pins_path.read_bytes()
    with pytest.raises(RuntimeError, match="requires --commit"):
        _load_script("pack_closed_code").pack_closed_code(update_pins=pins_path)
    assert pins_path.read_bytes() == before


@needs_code_packer
def test_the_baked_pins_name_the_packers_format_and_entry() -> None:
    """Not the hash: the pins name a release, and the closed code in the tree moves on between releases."""
    packer, pins = _load_script("pack_closed_code"), al.load_closed_pins(REAL_PINS, allow_empty_weights=True)
    assert (pins.closed_code.format, pins.closed_code.entrypoint) == (packer.CLOSED_CODE_FORMAT, packer.CLOSED_ENTRYPOINT)


@needs_code_packer
def test_the_packer_refuses_what_must_not_ship() -> None:
    packer = _load_script("pack_closed_code")
    assert packer.FORBIDDEN_RELPATHS
    for name in (*sorted(packer.FORBIDDEN_RELPATHS), "../evil.py", "/evil.py", "native.so"):
        with pytest.raises(RuntimeError, match="forbidden|unsafe"):
            packer.build_deterministic_ustar({"ok.py": b"", name: b""})


@needs_weights_packer
@pytest.mark.parametrize("files", [WEIGHTS, {**WEIGHTS, **ADAPTER}], ids=["unified", "with an adapter"])
def test_packed_weights_arrive_as_they_were(tmp_path: Path, known_config: None, files: dict[str, bytes]) -> None:
    packer, unified = _load_script("pack_weights_archives"), files is WEIGHTS
    release = Release(tmp_path, files, unified=unified)
    digest = directory_digest_sha256(release.source)
    _write_pins(tmp_path, _pins_doc(code=release.code, unified=unified))                     # of an earlier release: other weights, no files
    pack = {"weights_dir": release.source, "unified_0lora": unified}
    with pytest.raises(RuntimeError, match="requires --expect-weights-hash"):
        packer.pack_weights_files(**pack, out_dir=tmp_path / "a", update_pins=release.pins_path)
    assert not (tmp_path / "a").exists()
    manifest = packer.pack_weights_files(**pack, out_dir=tmp_path / "a", update_pins=release.pins_path, expect_weights_hash=digest)
    assert packer.pack_weights_files(**pack, out_dir=tmp_path / "b") == manifest
    assert manifest == {"format": "files-v1", "weights_hash": digest, "files": [{"path": n, "sha256": _sha(files[n]), "size": len(files[n])} for n in sorted(files)]}
    packed = _contents(tmp_path / "a" / "weights")
    assert packed == {_sha(raw): raw for raw in files.values()} == _contents(tmp_path / "b" / "weights")     # the files themselves, in no wrapper

    release.cloud.objects = {release.code_key: release.code, **{f"{PREFIX}/weights/{name}": raw for name, raw in packed.items()}}
    got = release.ensure()
    assert directory_digest_sha256(got.weights_dir) == got.pins.weights_hash == digest
    assert _contents(got.weights_dir) == files


@needs_weights_packer
def test_the_weights_packer_refuses_other_weights(release: Release, tmp_path: Path) -> None:
    packer, out = _load_script("pack_weights_archives"), tmp_path / "out"
    with pytest.raises(RuntimeError, match="!= expected"):
        packer.pack_weights_files(weights_dir=release.source, out_dir=out, expect_weights_hash="sha256:" + "0" * 64)
    _tree(release.source, ADAPTER)
    with pytest.raises(RuntimeError, match="requires empty adapters/"):
        packer.pack_weights_files(weights_dir=release.source, out_dir=out)
    (release.source / "base" / "hook.py").write_text("import os")
    with pytest.raises(mf.ModelFolderError):
        packer.pack_weights_files(weights_dir=release.source, out_dir=out, unified_0lora=False)
    assert not out.exists()
