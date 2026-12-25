"""The tiny demo: its packer, whole runs in local mode, what it refuses, and that it is fit to be published."""
from __future__ import annotations

import ast
import contextlib
import hashlib
import io
import json
import os
import platform
import re
import sqlite3
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

DEMO_DIR = Path(__file__).resolve().parents[1]
TEE_DIR = DEMO_DIR.parents[1]
IMPORT_PATH = [str(TEE_DIR.parent), str(TEE_DIR), str(TEE_DIR.parent / "tee_platform" / "src")]
for _folder in reversed(IMPORT_PATH):
    if _folder not in sys.path:
        sys.path.insert(0, _folder)

from tee.examples.tiny_demo import pack_demo, run_tiny_demo as demo
from tee_platform.core.hardening import directory_digest_sha256
from tee_platform.perimeter.server_jail import ServerJailSpec
from tee_platform.perimeter.vllm import build_vllm_command

JAIL_MACHINE = sys.platform.startswith("linux") and platform.machine() == "x86_64"
NAMES = {"Mina Chen", "Tariq Al-Mansoor", "Elena Novak"}


def _cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-m", "tee.examples.tiny_demo.run_tiny_demo", *args], capture_output=True, text=True, timeout=120,
                          env={**os.environ, "PYTHONPATH": os.pathsep.join(IMPORT_PATH)}, check=False)


def _checks(result: dict, status: str) -> list[str]:
    return [c["text"] for step in result["steps"] for c in step["checks"] if c["status"] == status]


@pytest.fixture()
def packed(tmp_path: Path) -> dict:
    archive, weights, pins_path = tmp_path / "closed-code.tar", pack_demo.create_stub_weights(tmp_path / "weights"), tmp_path / "closed-pins.json"
    code = pack_demo.pack_demo_closed_code(archive)
    pins = pack_demo.build_demo_closed_pins(closed_code_tar=archive, weights_dir=weights, output_pins=pins_path)
    return {"archive": archive, "weights": weights, "pins_path": pins_path, "code": code, "pins": pins}


# ---- Packer ---------------------------------------------------------------

def test_archive_is_deterministic_ustar(packed, tmp_path):
    again = tmp_path / "again.tar"
    assert pack_demo.pack_demo_closed_code(again) == packed["code"]
    raw = packed["archive"].read_bytes()
    assert again.read_bytes() == raw
    assert (packed["code"]["sha256"], packed["code"]["size"]) == (hashlib.sha256(raw).hexdigest(), len(raw))
    assert packed["code"]["entrypoint"] == "closed_box.entry:run_boxed_job"
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tar:
        members = tar.getmembers()
    assert [m.name for m in members] == ["closed_box/__init__.py", "closed_box/entry.py"] == [f["path"] for f in packed["code"]["files"]]
    for m in members:
        assert (m.type, m.mode, m.mtime, m.uid, m.gid, m.uname, m.gname, m.pax_headers) == (tarfile.REGTYPE, 0o644, 0, 0, 0, "", "", {})


def test_closed_pins_have_the_release_format(packed):
    pins, text = packed["pins"], packed["pins_path"].read_text()
    assert json.loads(text) == pins
    assert set(pins) == {"schema", "model_family", "served_model_name", "unified_0lora", "weights_hash", "closed_code", "weights"}
    assert (pins["schema"], pins["model_family"], pins["served_model_name"]) == ("threadline-closed-pins-v1", "demo_tiny_llm", "tiny-demo-llm")
    assert pins["unified_0lora"] is True
    assert pins["closed_code"] == {k: packed["code"][k] for k in ("format", "sha256", "size", "entrypoint")}
    assert pins["closed_code"]["format"] == "ustar-py-v1" and pins["weights"]["format"] == "files-v1"
    assert pins["weights_hash"] == pins["weights"]["weights_hash"] == directory_digest_sha256(packed["weights"])
    assert [f["path"] for f in pins["weights"]["files"]] == ["base/config.json", "base/model.safetensors"]
    for f in pins["weights"]["files"]:
        raw = (packed["weights"] / f["path"]).read_bytes()
        assert (f["sha256"], f["size"]) == (hashlib.sha256(raw).hexdigest(), len(raw))
    assert "image_digest" not in text and "gs://" not in text


def test_the_production_loader_takes_the_demo_artifacts(packed, tmp_path):
    loader = pytest.importorskip("gen_perimeter.artifact_loader")
    pins = loader.load_closed_pins(packed["pins_path"])
    assert pins.weights_hash == packed["pins"]["weights_hash"]
    dest = loader.verify_and_extract_closed_code_archive(packed["archive"], tmp_path / "x", expected_sha256=pins.closed_code.sha256,
                                                         expected_size=pins.closed_code.size)
    assert (dest / "closed_box" / "entry.py").read_bytes() == (DEMO_DIR / "demo_closed_box" / "entry.py").read_bytes()


def test_a_changed_or_foreign_archive_is_not_unpacked(packed, tmp_path):
    pin, raw = packed["pins"]["closed_code"], bytearray(packed["archive"].read_bytes())
    raw[600] ^= 1
    changed = tmp_path / "changed.tar"
    changed.write_bytes(raw)
    with pytest.raises(pack_demo.PackError, match="does not match its pin"):
        pack_demo.unpack_closed_code(changed, tmp_path / "x", sha256=pin["sha256"], size=pin["size"])
    for name, kind in (("../evil.py", tarfile.REGTYPE), ("closed_box/evil.py", tarfile.SYMTYPE), ("closed_box/evil.so", tarfile.REGTYPE)):
        foreign = io.BytesIO()
        with tarfile.open(fileobj=foreign, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            info = tarfile.TarInfo(name)
            info.type, info.linkname = kind, "entry.py" if kind == tarfile.SYMTYPE else ""
            tar.addfile(info)
        changed.write_bytes(foreign.getvalue())
        with pytest.raises(pack_demo.PackError, match="something other"):
            pack_demo.unpack_closed_code(changed, tmp_path / "x", sha256=hashlib.sha256(foreign.getvalue()).hexdigest(), size=len(foreign.getvalue()))
    assert not (tmp_path / "x").exists() and not (tmp_path / "evil.py").exists()


@pytest.mark.parametrize(("spoil", "message"), [
    (lambda w: (w / "notes.txt").write_text("x"), "not a weights file under base/"),
    (lambda w: (w / "base" / "link").symlink_to("config.json"), "symlink"),
    (lambda w: (w / "base" / "empty").touch(), "empty file"),
])
def test_weights_that_the_pins_cannot_describe_are_refused(packed, tmp_path, spoil, message):
    spoil(packed["weights"])
    with pytest.raises(pack_demo.PackError, match=message):
        pack_demo.build_demo_closed_pins(closed_code_tar=packed["archive"], weights_dir=packed["weights"], output_pins=tmp_path / "p.json")


@pytest.mark.parametrize("change", [
    {"image_digest": "sha256:" + "a" * 64}, {"model_family": "gs" + "://bucket"}, {"schema": "v2"}, {"unified_0lora": 1},
    {"weights_hash": "sha256:" + "b" * 64}, {"closed_code": None}, {"weights": None},
])
def test_bad_pins_are_refused(packed, change):
    with pytest.raises(pack_demo.PackError):
        pack_demo.check_closed_pins({**packed["pins"], **change})


def test_pack_cli(tmp_path, capsys):
    assert pack_demo.main(["--out-dir", str(tmp_path / "out"), "--stub-weights", "--served-model-name", "m"]) == 0
    pins = json.loads((tmp_path / "out" / "closed-pins.json").read_text())
    assert pins["served_model_name"] == "m" and pins["closed_code"]["sha256"] in capsys.readouterr().out
    assert pack_demo.main(["--out-dir", str(tmp_path / "out2"), "--weights-dir", str(tmp_path)]) == 1


# ---- Whole runs -----------------------------------------------------------

def test_local_run_with_a_hostile_box(tmp_path):
    keep, lines = tmp_path / "keep", []
    result = demo.run_tiny_demo(keep_dir=keep, say=lines.append)
    assert result["ok"] is True and [s["step"] for s in result["steps"]] == [1, 2, 3, 4, 5, 6]
    passed = "\n".join(_checks(result, "pass"))
    for claim in ("round trip", "flipped bit in the sealed input is refused", "it was discarded", "offline content policy", "same byte for byte"):
        assert claim in passed
    assert result["proxy_usage"]["proxy_requests"] >= 3 and result["proxy_usage"]["cached_tokens"] > 0
    assert result["proxy_usage"]["proxy_upstream_errors"] == 0
    hostile = result["hostile"]
    assert hostile["fake_page_planted"] and hostile["fake_page_discarded"] and hostile["network_attempted"]
    # Without a jail the connection goes through, and the report says so instead of claiming protection.
    assert hostile["listener_reached"] and not hostile["network_blocked"]
    assert any("no jail" in note for note in _checks(result, "note"))
    assert "says nothing about isolation" in "\n".join(lines)
    assert result["sealed"]["client_opened_byte_for_byte"] and set(result["sealed"]["summaries"]) == NAMES
    assert not any(name.split(".")[0] == "closed_box" for name in sys.modules)

    page = (keep / "graph.html").read_text()
    assert "default-src 'none'" in page and "connect-src 'none'" in page
    assert "DEMO_BOX_WRITTEN_FAKE_PAGE" not in page and "exfil.invalid" not in page
    assert all(name in page and bio in page for name, bio in result["sealed"]["summaries"].items())
    with contextlib.closing(sqlite3.connect(keep / "graph.db")) as db:
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        assert {"entities", "entity_names", "edges_with_status", "rel_summaries", "entity_metrics", "person_cards", "entity_bios", "places_geo"} <= tables
        assert {r[0] for r in db.execute("SELECT DISTINCT predicate FROM edges_with_status")} == {"lives_in", "friend_of", "family_of", "works_with"}
        assert {r[0] for r in db.execute("SELECT DISTINCT source FROM rel_summaries")} == {"msum_ego", "ysum_ego", "msum_thread"}
    assert {p.name for p in (keep / "sealed").iterdir()} >= {"graph.db.enc", "graph.html.enc", "manifest.json.enc", "manifest.sig", "wrapped_keys.bin"}
    with pytest.raises(demo.DemoUsageError, match="new or an empty folder"):           # what a run kept is never written over
        demo.run_tiny_demo(keep_dir=keep)


def test_local_run_with_a_well_behaved_box():
    result = demo.run_tiny_demo(simulate_hostile=False)
    assert result["ok"] is True and result["hostile"] is None and not _checks(result, "note")
    assert not any("discarded" in text for text in _checks(result, "pass"))


def test_cli_json(tmp_path):
    done = _cli("--mode", "local", "--json")
    assert done.returncode == 0, done.stderr
    result = json.loads(done.stdout)
    assert result["ok"] is True and result["hostile"]["fake_page_discarded"] is True and result["elapsed_seconds"] < 60


def test_a_kept_fake_page_fails_the_run(monkeypatch):
    """The page check is real: a supervisor that keeps the box's page does not pass."""
    monkeypatch.setattr(demo, "page_html", lambda _db: demo.FAKE_PAGE_MARKS[0])
    with pytest.raises(demo.DemoError, match="trace of the box's page"):
        demo.run_tiny_demo()


def test_nothing_is_left_behind(monkeypatch, tmp_path):
    made = []
    real = demo.tempfile.mkdtemp
    monkeypatch.setattr(demo.tempfile, "mkdtemp", lambda *a, **kw: made.append(Path(real(*a, **kw))) or str(made[-1]))
    monkeypatch.setattr(demo, "page_html", lambda _db: b"")
    with pytest.raises(demo.DemoError):
        demo.run_tiny_demo()
    assert made and not any(p.exists() for p in made)


# ---- The jail -------------------------------------------------------------

@pytest.mark.skipif(JAIL_MACHINE, reason="this machine can run the jail")
def test_jail_is_refused_where_it_cannot_run(tmp_path):
    done = _cli("--mode", "local", "--jail", "--json", "--keep-dir", str(tmp_path / "keep"))
    assert done.returncode == 2 and "--jail needs Linux on x86-64" in done.stderr
    assert json.loads(done.stdout)["ok"] is False and not (tmp_path / "keep").exists()


@pytest.mark.skipif(JAIL_MACHINE, reason="this machine can run the jail")
def test_the_box_itself_fails_closed_without_a_jail(monkeypatch):
    """Even past the first check, the box's process stops at ``enter_jail`` and never imports the closed code."""
    monkeypatch.setattr(demo, "_check_request", lambda *_args: None)
    with pytest.raises(demo.DemoError, match="the jail needs Linux on x86-64"):
        demo.run_tiny_demo(jail=True)


@pytest.mark.skipif(not JAIL_MACHINE, reason="the jail needs Linux on x86-64")
def test_local_run_in_the_jail():
    try:
        result = demo.run_tiny_demo(jail=True)
    except demo.DemoError as exc:
        if re.search(r"new namespaces failed|user map could not be written", str(exc)):
            pytest.skip("this machine does not let an ordinary user make namespaces")
        raise
    assert result["hostile"]["network_blocked"] and not result["hostile"]["listener_reached"] and not _checks(result, "note")


# ---- vLLM settings (no GPU) -----------------------------------------------

def test_vllm_command_and_server_jail(packed, tmp_path):
    weights, socket_folder, scratch = packed["weights"], tmp_path / "sock", tmp_path / "scratch"
    socket_folder.mkdir()
    scratch.mkdir()
    spec = demo.build_vllm_demo_launch_spec(weights, uds_path=socket_folder / "m.sock")
    command = build_vllm_command(spec)
    assert command[:5] == ["vllm", "serve", str(weights / "base"), "--served-model-name", "qwen2.5-0.5b-instruct"]
    assert command[command.index("--uds") + 1] == str(socket_folder / "m.sock")
    assert "--no-enable-log-requests" in command and "--enable-prefix-caching" in command
    assert not {"--host", "--port", "--trust-remote-code", "--quantization"} & set(command)
    jail = demo.build_vllm_demo_server_jail(weights, socket_folder=socket_folder, scratch=scratch)
    assert jail == ServerJailSpec(read_only=((weights / "base").resolve(),), socket_folder=socket_folder.resolve(), scratch=scratch.resolve())
    assert ServerJailSpec.from_json(jail.to_json()) == jail


def test_vllm_mode_explains_what_is_missing(packed, tmp_path, monkeypatch):
    flat = tmp_path / "flat"
    flat.mkdir()
    (flat / "config.json").write_text("{}")
    with pytest.raises(demo.DemoUsageError, match="base/ folder"):
        demo.run_tiny_demo(mode="vllm", weights_dir=flat)
    with pytest.raises(demo.DemoUsageError, match="--weights-dir"):
        demo.run_tiny_demo(mode="vllm")
    monkeypatch.setattr(demo.shutil, "which", lambda _name: None)
    with pytest.raises(demo.DemoUsageError, match="vllm command"):
        demo.run_tiny_demo(mode="vllm", weights_dir=packed["weights"])


def test_child_python_path_preserves_container_entries(monkeypatch, tmp_path):
    deps_dir = tmp_path / "perimeter-deps"
    deps_dir.mkdir()
    rel_dir = tmp_path / "extra-rel"
    rel_dir.mkdir()
    caller_cwd = tmp_path / "caller-cwd-only-on-sys-path"
    caller_cwd.mkdir()
    monkeypatch.chdir(tmp_path)
    monkeypatch.syspath_prepend(str(caller_cwd))
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join((str(deps_dir), "extra-rel", "", str(deps_dir))))

    vllm_paths = demo._child_python_path(demo._folder_of(demo.tee_platform))
    assert vllm_paths[0] == os.path.abspath(str(demo._folder_of(demo.tee_platform)))
    assert os.path.abspath(str(deps_dir)) in vllm_paths
    assert os.path.abspath(str(rel_dir)) in vllm_paths
    assert os.path.abspath(str(caller_cwd)) not in vllm_paths
    assert len(vllm_paths) == len(set(vllm_paths))

    box_paths = demo._child_python_path(demo._folder_of(demo.gen_perimeter), demo._folder_of(demo.tee_platform))
    assert box_paths[:2] == [os.path.abspath(str(demo._folder_of(demo.gen_perimeter))),
                             os.path.abspath(str(demo._folder_of(demo.tee_platform)))]
    assert os.path.abspath(str(deps_dir)) in box_paths
    assert os.path.abspath(str(caller_cwd)) not in box_paths
    assert all(os.path.isabs(p) for p in box_paths)
    assert len(box_paths) == len(set(box_paths))


def test_box_and_vllm_subprocesses_preserve_existing_pythonpath(monkeypatch, packed, tmp_path):
    deps_dir = tmp_path / "perimeter-deps"
    deps_dir.mkdir()
    caller_cwd = tmp_path / "unrelated-sys-path"
    caller_cwd.mkdir()
    monkeypatch.syspath_prepend(str(caller_cwd))
    existing = os.environ.get("PYTHONPATH", "")
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join(p for p in (str(deps_dir), existing) if p))

    seen_box_pypaths: list[str] = []
    real_subproc_run = demo.subprocess.run

    def spy_run(cmd, *args, **kwargs):
        if "--box-child" in cmd:
            seen_box_pypaths.append(kwargs["env"]["PYTHONPATH"])
        return real_subproc_run(cmd, *args, **kwargs)

    monkeypatch.setattr(demo.subprocess, "run", spy_run)
    demo.run_tiny_demo(simulate_hostile=False)
    assert len(seen_box_pypaths) == 1
    box_entries = seen_box_pypaths[0].split(os.pathsep)
    assert os.path.abspath(str(deps_dir)) in box_entries
    assert os.path.abspath(str(caller_cwd)) not in box_entries

    seen_vllm_env: dict[str, str] = {}

    class _FakeProc:
        pid = 999999

        def wait(self, timeout=None):
            return 0

    def fake_spawn(spec, *, log_path, base_env, server_jail):
        seen_vllm_env.update(base_env)
        log_path.write_text("", encoding="utf-8")
        return _FakeProc(), log_path.open("rb")

    monkeypatch.setattr(demo, "spawn_vllm_process", fake_spawn)
    monkeypatch.setattr(demo, "wait_for_vllm_ready", lambda **_kw: None)
    monkeypatch.setattr(demo.os, "killpg", lambda *_a: None)
    sock = tmp_path / "sock" / "m.sock"
    sock.parent.mkdir()
    with demo._vllm_model(tmp_path, sock, packed["weights"], "qwen2.5-0.5b-instruct", jail=False):
        pass
    vllm_entries = seen_vllm_env["PYTHONPATH"].split(os.pathsep)
    assert os.path.abspath(str(demo._folder_of(demo.tee_platform))) == vllm_entries[0]
    assert os.path.abspath(str(deps_dir)) in vllm_entries
    assert os.path.abspath(str(caller_cwd)) not in vllm_entries


# ---- Fit to publish -------------------------------------------------------

def _imports(path: Path) -> set[str]:
    found = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            found.add(str(node.module).split(".")[0])
    return found


def test_the_box_imports_only_the_standard_library():
    for path in (DEMO_DIR / "demo_closed_box").glob("*.py"):
        assert _imports(path) <= sys.stdlib_module_names, path.name


def test_the_demo_imports_only_open_code():
    for path in DEMO_DIR.glob("*.py"):
        assert _imports(path) <= sys.stdlib_module_names | {"tee_platform", "gen_perimeter"}, path.name

