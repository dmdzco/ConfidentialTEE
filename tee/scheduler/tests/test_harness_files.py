"""The files through which the acceptance tests and their worker processes talk to each other."""

from __future__ import annotations

import ast
import os
from pathlib import Path

from . import harness


def _of_the_worker_script(name: str):
    """A function of the script that the worker process runs."""
    tree = ast.parse(harness._FAKE_CLOSED_ENTRY_SRC)
    tree.body = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name]
    scope = {"os": os, "Path": Path}
    exec(compile(tree, name, "exec"), scope)
    return scope[name]


def test_a_signal_is_there_whole_or_not_yet(tmp_path: Path, monkeypatch) -> None:
    signal, seen = tmp_path / "started_a.json", []
    write_text, replace = Path.write_text, os.replace

    def writing(self, *args, **kwargs):
        done = write_text(self, *args, **kwargs)
        seen.append(("written", signal.exists()))
        return done

    def replacing(source, target):
        seen.append((Path(source).read_text(encoding="utf-8"), signal.exists()))
        replace(source, target)

    monkeypatch.setattr(Path, "write_text", writing)
    monkeypatch.setattr(os, "replace", replacing)
    _of_the_worker_script("write_whole")(signal, '{"tag": "a"}')
    assert seen == [("written", False), ('{"tag": "a"}', False)]
    assert signal.read_text(encoding="utf-8") == '{"tag": "a"}'
    assert [p.name for p in tmp_path.iterdir()] == [signal.name]
    assert 'write_whole(\n            coord_dir / f"started_' in harness._FAKE_CLOSED_ENTRY_SRC
