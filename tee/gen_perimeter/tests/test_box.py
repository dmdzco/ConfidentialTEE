"""The box's open half: nothing closed is loaded before the jail, no jail means no run, and what comes back is held to a list."""
from __future__ import annotations

import ast
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import Any

import httpx
import pytest

from gen_perimeter import box, serving
from gen_perimeter.artifact_loader import ArtifactLoaderError, load_closed_pins
from tee_platform.perimeter.supervisor import BatchSupervisorError


def _sys_path() -> list[str]:
    return [entry for entry in sys.path if entry]


def _python(code: str, *, extra_path: Path | None = None) -> subprocess.CompletedProcess[str]:
    entries = ([str(extra_path)] if extra_path is not None else []) + _sys_path()
    return subprocess.run(
        [sys.executable, "-P", "-c", code],
        capture_output=True,
        text=True,
        timeout=60,
        env={**os.environ, "PYTHONPATH": os.pathsep.join(entries)},
    )


def _closed_code(folder: Path, files: dict[str, str], entrypoint: str = "closed_box.entry:run_boxed_job") -> tuple[Path, Path]:
    """An invented ``closed-code.tar`` and the pins that name it."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:", format=tarfile.USTAR_FORMAT) as tf:
        for name, text in sorted(files.items()):
            info = tarfile.TarInfo(name)
            info.size = len(text.encode())
            tf.addfile(info, io.BytesIO(text.encode()))
    raw, weights_hash = buf.getvalue(), "sha256:" + "a" * 64
    fake_weight_sha = hashlib.sha256(b"w").hexdigest()
    archive, pins = folder / "closed-code.tar", folder / "closed-pins.json"
    archive.write_bytes(raw)
    pins.write_text(json.dumps({
        "schema": "threadline-closed-pins-v1", "model_family": "qwen4_multilora", "served_model_name": "m", "unified_0lora": True, "weights_hash": weights_hash,
        "closed_code": {"format": "ustar-py-v1", "sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw), "entrypoint": entrypoint},
        "weights": {
            "format": "files-v1",
            "weights_hash": weights_hash,
            "files": [{"path": "base/model.safetensors", "sha256": fake_weight_sha, "size": 1}],
        },
    }))
    return archive, pins


# Run in a fresh process after some imports: every loaded file is Python's, an installed library's or published code.
_ONLY_PUBLIC_FILES = """
import sys, pathlib, gen_perimeter, tee_platform
public = [pathlib.Path(gen_perimeter.__file__).resolve().parents[1], pathlib.Path(tee_platform.__file__).resolve().parent,
          pathlib.Path(sys.prefix).resolve(), pathlib.Path(sys.base_prefix).resolve()]
print([n for n, m in list(sys.modules.items())
       if getattr(m, "__file__", None) and not any(pathlib.Path(m.__file__).resolve().is_relative_to(p) for p in public)])
"""


def test_the_supervisor_that_holds_the_keys_loads_no_closed_code() -> None:
    """The jail proves nothing if the process with the keys runs closed code itself."""
    out = _python("import gen_perimeter.batch_supervisor, gen_perimeter.runner, gen_perimeter.sealer, gen_perimeter.decryptor, gen_perimeter.box as b\n"
                  "b._refuse_loaded_closed_code()\n" + _ONLY_PUBLIC_FILES)
    assert out.stdout.strip() == "[]", out.stdout[-600:] + out.stderr[-600:]


def test_the_list_of_published_modules_is_what_the_image_gets() -> None:
    """The box refuses any other module of this package, so the list and the image's build context have to agree."""
    here = Path(box.__file__).resolve().parent
    ignore = (here.parents[1] / ".dockerignore").read_text(encoding="utf-8").splitlines()
    left_out = {Path(line).stem for line in ignore if line.startswith("tee/gen_perimeter/") and line.endswith(".py")}
    assert {p.stem for p in here.glob("*.py")} - left_out - {"__init__"} == box.PUBLISHED_MODULES


def test_published_files_import_only_published_code() -> None:
    """Not even in a function: the box loads the closed entry by the name in the pins, after the jail."""
    ours = {"tee_platform", "gen_perimeter", "dial_pkg", "tee", "key_broker", "verify", "threadline_tee"}
    libraries = {"cryptography", "httpx", "jwt"}
    found = set()
    for stem in sorted(box.PUBLISHED_MODULES | {"__init__"}):
        tree = ast.parse((Path(box.__file__).parent / f"{stem}.py").read_text(encoding="utf-8"))
        for top in tree.body:
            if isinstance(top, ast.If) and getattr(top.test, "id", "") == "TYPE_CHECKING":
                continue
            for node in ast.walk(top):
                names = [a.name for a in node.names] if isinstance(node, ast.Import) else []
                if isinstance(node, ast.ImportFrom):
                    module = ".".join(filter(None, ("gen_perimeter" if node.level else "", node.module)))
                    names = [f"{module}.{a.name}" for a in node.names] if module == "gen_perimeter" else [module]
                for name in names:
                    parts = name.split(".")
                    if parts[0] not in ours | libraries | sys.stdlib_module_names:
                        found.add(f"{stem}: {name}")
                    if parts[0] == "gen_perimeter" and len(parts) > 1 and parts[1] not in box.PUBLISHED_MODULES:
                        found.add(f"{stem}: {name}")
    assert found == set()


@pytest.mark.parametrize("status,content", [(500, "{}"), (200, "no json"), (200, "[]"), (200, '{"no": 1}'), (200, '{"ok": "yes"}'), (200, '{"ok": true, "more": 1}')])
def test_a_wrong_smoke_answer_stops_the_start(status: int, content: str) -> None:
    mock = httpx.MockTransport(lambda _r: httpx.Response(status, json={"choices": [{"message": {"content": content}}]}))
    with pytest.raises(serving.SmokeError):
        serving.run_structured_smoke(model="m", uds_path="", http_transport=mock)


def test_the_box_loads_no_closed_code_before_the_jail() -> None:
    out = _python("import sys, gen_perimeter.box as b; b._refuse_loaded_closed_code(); print('clean')")
    assert out.stdout.strip() == "clean", out.stderr[-600:]


@pytest.mark.parametrize("module", ["closed_box", "closed_box.entry", "gen_perimeter.not_published", "gen_perimeter.not_published.deeper"])
def test_the_box_refuses_to_start_with_closed_code_loaded(module: str) -> None:
    """An empty module under the name is enough, so this needs no closed code."""
    out = _python(f"import sys, types, gen_perimeter.box as b; sys.modules[{module!r}] = types.ModuleType({module!r}); b._refuse_loaded_closed_code()")
    assert out.returncode == 1 and "JailError: 1 closed modules are loaded before the jail" in out.stderr


def test_the_box_refuses_to_start_where_closed_code_could_be_imported(tmp_path: Path) -> None:
    (tmp_path / "closed_box").mkdir()
    (tmp_path / "closed_box" / "__init__.py").write_text("raise SystemExit(9)")
    out = _python(f"import sys, gen_perimeter.box as b; sys.path.append({str(tmp_path)!r}); b._refuse_loaded_closed_code()")
    assert out.returncode == 1 and "closed package closed_box is importable before the jail" in out.stderr


def test_the_folder_the_box_was_started_in_is_not_granted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An empty entry on the import path means the current folder, which may hold the jobs."""
    named = tmp_path / "named"
    named.mkdir()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "path", ["", str(named)])
    folders = box.code_folders()
    assert named in folders and Path(os.getcwd()) not in folders and tmp_path not in folders


def _job(root: Path) -> None:
    (root / "job-1").mkdir()
    (root / "job-1" / "job_state.json").write_text('{"job_id": "job-1"}')


@pytest.mark.skipif(sys.platform.startswith("linux"), reason="box_linux_check.py runs the box on Linux")
def test_without_a_jail_the_job_fails(tmp_path: Path) -> None:
    """The archive is good and its code would leave a mark, so what stops the job is the jail, and the archive is still packed then."""
    _job(tmp_path)
    mark = tmp_path / "mark"
    archive, pins = _closed_code(tmp_path, {"closed_box/entry.py": f"open({str(mark)!r}, 'w').close()\ndef run_boxed_job(**kw): return '/x'\n"})
    seen: list[str] = []

    def run(cmd: list[str], fds: tuple[int, ...]) -> int:
        done = subprocess.run(cmd, pass_fds=fds, capture_output=True, text=True, timeout=60, env={**os.environ, "PYTHONPATH": os.pathsep.join(_sys_path())})
        seen.append(done.stderr)
        return done.returncode

    with pytest.raises(BatchSupervisorError, match="rc=1"):
        box.run_box(run, batch_root=tmp_path, job_id="job-1", proxy_uds="/tmp/none.sock", proxy_auth_token="t", per_job_workers=1,
                    runtime_manifest=pins, weights_dir=tmp_path, closed_code_archive=archive)
    assert "JailError: the jail needs Linux" in seen[0]
    assert not (tmp_path / "job-1" / "work" / box.RESULT_FILENAME).exists()
    assert not mark.exists() and list((tmp_path / "job-1" / "tmp").iterdir()) == []


def test_the_answer_of_the_box_is_one_path(tmp_path: Path) -> None:
    path = tmp_path / box.RESULT_FILENAME
    assert box._read_result(path) is None
    path.write_text(json.dumps({"out_dir": "/x", "dial_render_status": "Mara Quill moved"}))
    assert box._read_result(path) == "/x"
    for bad in ("[]", '{"out_dir": ["/x"]}', "{", "[" * 9000, '{"a": "' + "x" * 20_000 + '"}'):
        path.write_text(bad)
        with pytest.raises(BatchSupervisorError):
            box._read_result(path)
    path.unlink()
    path.symlink_to("/etc/hosts")
    with pytest.raises(BatchSupervisorError):
        box._read_result(path)
    path.unlink()
    path.mkdir()
    with pytest.raises(BatchSupervisorError):
        box._read_result(path)


def test_a_saved_build_that_cannot_be_used_is_the_one_failure_the_box_names(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from gen_perimeter import batch_supervisor

    _job(tmp_path)
    archive, pins = _closed_code(tmp_path, {"closed_box/entry.py": ""})
    codes = {}
    seen: list[list[str]] = []

    def ends_with(rc: int) -> Any:
        return lambda cmd, fds: seen.append(cmd) or rc

    for rc in (box.SAVED_BUILD_EXIT, 1, 2, 4, 137):
        with pytest.raises(BatchSupervisorError) as err:
            box.run_box(ends_with(rc), batch_root=tmp_path, job_id="job-1", proxy_uds="/tmp/none.sock", proxy_auth_token="t", per_job_workers=1,
                        runtime_manifest=pins, weights_dir=tmp_path, closed_code_archive=archive)
        codes[rc] = batch_supervisor._classify_phase2_failure(err.value)
    assert codes == {box.SAVED_BUILD_EXIT: "saved_build_unusable", **dict.fromkeys((1, 2, 4, 137), "worker_extract_failed")}
    assert all(cmd[cmd.index("--closed-code-archive") + 1] == str(archive) and cmd[cmd.index("--runtime-manifest") + 1] == str(pins) for cmd in seen)


# The real `main` in a process of its own; only the jail, which needs Linux, is a stand-in. It notes what it finds when it is called.
_MAIN = """
import json, os, sys
from pathlib import Path
from gen_perimeter import box
root, archive, pins = map(Path, sys.argv[1:4])
def enter(spec):
    (root / "at-the-jail.json").write_text(json.dumps({
        "loaded": [m for m in sys.modules if m.split(".")[0] in box.CLOSED_PACKAGES], "unpacked": os.listdir(root / "job-1" / "tmp"),
        "read_only": [str(p) for p in spec.read_only], "read_write": [str(p) for p in spec.read_write], "path": sys.path}))
box.enter_jail, box.harden_process = enter, lambda **kw: None
r, w = os.pipe(); os.write(w, b"token"); os.close(w)
sys.exit(box.main(["--job", "job-1", "--batch-root", str(root), "--model-link-fd", "0", "--proxy-auth-fd", str(r), "--per-job-workers", "1",
                   "--runtime-manifest", str(pins), "--weights-dir", str(root / "weights"), "--closed-code-archive", str(archive)]))
"""


def _main(root: Path, archive: Path, pins: Path, *, first_on_path: Path | None = None) -> subprocess.CompletedProcess[str]:
    (root / "weights").mkdir(exist_ok=True)
    return subprocess.run([sys.executable, "-P", "-c", _MAIN, str(root), str(archive), str(pins)], capture_output=True, text=True, timeout=60,
                          env={**os.environ, "PYTHONPATH": os.pathsep.join(str(p) for p in (first_on_path, *_sys_path()) if p)})


def test_closed_code_is_unpacked_after_the_jail_and_shadows_nothing(tmp_path: Path) -> None:
    root = Path(os.path.realpath(tmp_path))
    _job(root)
    entry = """
import json, sys, types
from pathlib import Path
import colorsys, gen_perimeter.serving as serving, closed_box.helper
def run_boxed_job(*, batch_root, item, **kw):
    import wave, cryptography.hazmat.primitives.hmac                 # a library file and an installed one, only now
    sys.modules["made_in_memory"] = types.ModuleType("made_in_memory")
    seen = {"path": sys.path, "own": closed_box.helper.__file__, "colorsys": colorsys.__file__, "serving": serving.__file__, "item": item, "given": sorted(kw)}
    (Path(batch_root) / "job-1" / "work" / "seen.json").write_text(json.dumps(seen))
    return Path(batch_root) / "job-1" / "work" / "out"
"""
    # `colorsys` and `gen_perimeter.serving` are not loaded yet when the closed code asks for them. The archive may not hold either name
    # (`test_an_archive_with_a_name_of_ours_or_of_python_does_not_run`), so what is checked here is where they come from.
    archive, pins = _closed_code(root, {"closed_box/__init__.py": "", "closed_box/entry.py": entry, "closed_box/helper.py": ""})
    out = _main(root, archive, pins)
    assert out.returncode == 0, out.stderr[-800:]
    before = json.loads((root / "at-the-jail.json").read_text())
    assert before["loaded"] == [] and before["unpacked"] == []
    assert {str(archive), str(pins)} <= set(before["read_only"]) and before["read_write"] == [str(root / "job-1" / n) for n in ("work", "in", "uploads", "tmp")]
    seen = json.loads((root / "job-1" / "work" / "seen.json").read_text())
    (folder,) = (root / "job-1" / "tmp").iterdir()                       # a new folder of its own, with a name nobody can know before
    assert folder.name.startswith("closed-code-") and folder.name != "closed-code-" and folder.stat().st_mode & 0o777 == 0o700
    unpacked = str(folder)
    assert seen["path"] == [*before["path"], unpacked]                    # at the end, once
    assert seen["own"].startswith(unpacked) and not seen["colorsys"].startswith(unpacked) and seen["serving"] == serving.__file__
    assert seen["item"] == {"job_id": "job-1"} and seen["given"] == ["adapters", "model_link_fd", "per_job_workers", "proxy_auth_token", "runtime_manifest", "weights_dir"]
    assert box._read_result(root / "job-1" / "work" / box.RESULT_FILENAME) == str(root / "job-1" / "work" / "out")


@pytest.mark.parametrize("change", ["same size", "longer", "missing", "link"])
def test_an_archive_that_is_not_the_pinned_one_does_not_run(tmp_path: Path, change: str) -> None:
    _job(tmp_path)
    mark = tmp_path / "mark"
    archive, pins = _closed_code(tmp_path, {"closed_box/entry.py": f"open({str(mark)!r}, 'w').close()\nclass SavedBuildNeeded(Exception): pass\ndef run_boxed_job(**kw): raise SavedBuildNeeded\n"})
    raw = archive.read_bytes()
    if change == "same size":
        archive.write_bytes(raw.replace(b"SavedBuildNeeded", b"SavedBuildNeedeX"))
    elif change == "longer":
        archive.write_bytes(raw + b"x")
    else:
        archive.rename(tmp_path / "moved.tar")
        if change == "link":
            archive.symlink_to(tmp_path / "moved.tar")
    out = _main(tmp_path, archive, pins)
    says = {"same size": "ArtifactLoaderError: closed-code archive sha256 mismatch", "longer": "ArtifactLoaderError: closed-code archive size"}
    assert out.returncode == 1 and says.get(change, "BatchSupervisorError: closed_code_archive missing") in out.stderr
    assert not mark.exists() and [p for p in (tmp_path / "job-1" / "tmp").rglob("*") if p.is_file()] == []
    assert not (tmp_path / "job-1" / "work" / box.RESULT_FILENAME).exists()


@pytest.mark.parametrize("name", ["colorsys.py", "colorsys/__init__.py", "gen_perimeter/serving.py", "tee_platform/__init__.py"])
def test_an_archive_with_a_name_of_ours_or_of_python_does_not_run(tmp_path: Path, name: str) -> None:
    _job(tmp_path)
    mark = tmp_path / "mark"
    archive, pins = _closed_code(tmp_path, {"closed_box/entry.py": f"open({str(mark)!r}, 'w').close()\ndef run_boxed_job(**kw): return '/x'\n", name: ""})
    out = _main(tmp_path, archive, pins)
    assert out.returncode == 1 and "ArtifactLoaderError: closed-code archive member package disallowed" in out.stderr
    assert not mark.exists() and list((tmp_path / "job-1" / "tmp").iterdir()) == []          # what was unpacked before it is gone too


def test_the_entry_must_have_a_closed_name(tmp_path: Path) -> None:
    _job(tmp_path)
    archive, pins = _closed_code(tmp_path, {"json/__init__.py": "def loads(**kw): return '/x'\n"}, entrypoint="json:loads")
    with pytest.raises(ArtifactLoaderError, match="entrypoint top package not allowed"):
        load_closed_pins(pins)
    out = _main(tmp_path, archive, pins)
    assert out.returncode == 1 and "ArtifactLoaderError: closed-pins entrypoint top package not allowed" in out.stderr
    assert not (tmp_path / "job-1" / "work" / box.RESULT_FILENAME).exists()


_OUTSIDE = "closed-code package is importable from outside the verified extract directory"
_LOADED = "closed-code package is already loaded from outside the verified extract directory"
_MOVED = "closed-code module resolved outside verified extract directory"


def test_the_entry_must_come_from_the_archive(tmp_path: Path) -> None:
    """A copy of one of the archive's packages that is already loaded, or importable from elsewhere, stops the job before the archive's code runs."""
    _job(tmp_path)
    elsewhere, mark = tmp_path / "elsewhere", tmp_path / "mark"
    (elsewhere / "alpha_closed").mkdir(parents=True)
    (elsewhere / "alpha_closed" / "__init__.py").write_text("")
    (elsewhere / "alpha_closed" / "fake_entry.py").write_text("def run_boxed_job(**kw): return '/x'\n")
    code = f"open({str(mark)!r}, 'w').close()\ndef run_boxed_job(**kw): return '/x'\n"
    archive, pins = _closed_code(tmp_path, {"alpha_closed/__init__.py": "", "alpha_closed/fake_entry.py": code},
                                 entrypoint="alpha_closed.fake_entry:run_boxed_job")
    assert load_closed_pins(pins).closed_code.entrypoint == "alpha_closed.fake_entry:run_boxed_job"
    out = _main(tmp_path, archive, pins, first_on_path=elsewhere)
    assert out.returncode == 1 and f"ArtifactLoaderError: {_OUTSIDE}" in out.stderr
    assert not mark.exists() and not (tmp_path / "job-1" / "work" / box.RESULT_FILENAME).exists()
    for number, (setup, says) in enumerate((
        (f"sys.path.insert(0, {str(elsewhere)!r})", _OUTSIDE),
        ("sys.modules['alpha_closed'] = types.ModuleType('alpha_closed')", _LOADED),
        ("sys.modules['alpha_closed.fake_entry'] = types.ModuleType('alpha_closed.fake_entry')", _LOADED),
    )):
        out = _python(
            f"import sys, types; from pathlib import Path; from gen_perimeter import box\n{setup}\n"
            f"box._load_closed_entrypoint(runtime_manifest=Path({str(pins)!r}), "
            f"closed_code_archive=Path({str(archive)!r}), extract_dir=Path({str(tmp_path / f'ex{number}')!r}))"
        )
        assert out.returncode == 1 and f"ArtifactLoaderError: {says}" in out.stderr, out.stderr[-600:]
        assert not mark.exists()


@pytest.mark.parametrize("how", ["a folder the job adds", "a package the job extends", "a module the job replaces"])
def test_a_later_import_from_outside_is_refused(tmp_path: Path, how: str) -> None:
    """The entrypoint is from the archive, but what it brings in while it runs is not: no result is written."""
    _job(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "outside_mod.py").write_text("SHADOWED = True\n")
    body = {
        # Not a folder Python was started with.
        "a folder the job adds": f"sys.path.insert(0, {str(elsewhere)!r})\n    import outside_mod\n    assert outside_mod.SHADOWED",
        # A folder Python was started with, which is still no place for a module of the archive's own package.
        "a package the job extends": f"closed_box.__path__.append({str(elsewhere)!r})\n    importlib.import_module('closed_box.outside_mod')",
        "a module the job replaces": "sys.modules['colorsys'] = types.ModuleType('colorsys')\n"
                                     f"    sys.modules['colorsys'].__file__ = {str(elsewhere / 'outside_mod.py')!r}",
    }[how]
    entry = f"""
import importlib, sys, types, colorsys, closed_box
def run_boxed_job(*, batch_root, item, **kw):
    {body}
    return str(batch_root / item["job_id"] / "work" / "out")
"""
    archive, pins = _closed_code(tmp_path, {"closed_box/__init__.py": "", "closed_box/entry.py": entry})
    out = _main(tmp_path, archive, pins, first_on_path=elsewhere if how == "a package the job extends" else None)
    assert out.returncode == 1 and f"ArtifactLoaderError: {_MOVED}" in out.stderr, out.stderr[-800:]
    assert not (tmp_path / "job-1" / "work" / box.RESULT_FILENAME).exists()


@pytest.mark.parametrize("error, status", [("SavedBuildNeeded", box.SAVED_BUILD_EXIT), ("SavedBuildNeededToo", 1), ("ValueError", 1), ("KeyboardInterrupt", None)])
def test_the_box_ends_with_that_status_only_for_that_error(tmp_path: Path, error: str, status: int | None) -> None:
    _job(tmp_path)
    archive, pins = _closed_code(tmp_path, {"closed_box/entry.py": f"""
class SavedBuildNeeded(Exception): pass
class SavedBuildNeededToo(SavedBuildNeeded): pass
def run_boxed_job(**kw): raise {error}("SavedBuildNeeded")
"""})
    out = _main(tmp_path, archive, pins)
    assert (out.returncode == status if status is not None else out.returncode not in (0, box.SAVED_BUILD_EXIT)), out.stderr[-800:]
    assert not (tmp_path / "job-1" / "work" / box.RESULT_FILENAME).exists()
