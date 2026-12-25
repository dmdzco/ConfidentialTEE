"""The scheduler stands alone and stays small."""

from __future__ import annotations

import ast
import os
import subprocess
import sys
from pathlib import Path

PKG = Path(__file__).resolve().parents[1]
THREADLINE = PKG.parents[1]
LINE_BUDGET = 4010  # runtime source lines, tests excluded
FORBIDDEN = ("tee_platform.scheduler",)  # this service must never depend on a platform scheduler package


def _runtime_files() -> list[Path]:
    return sorted(p for p in PKG.rglob("*.py") if "tests" not in p.relative_to(PKG).parts)


def test_runtime_source_stays_under_the_line_budget() -> None:
    total = sum(len(p.read_text().splitlines()) for p in _runtime_files())
    assert total <= LINE_BUDGET, f"scheduler runtime is {total} lines; budget is {LINE_BUDGET}"


def test_no_runtime_file_imports_the_platform_scheduler() -> None:
    offenders = []
    for path in _runtime_files():
        for node in ast.walk(ast.parse(path.read_text())):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            for name in names:
                if any(name == f or name.startswith(f + ".") for f in FORBIDDEN):
                    offenders.append(f"{path.relative_to(THREADLINE)}:{node.lineno} imports {name}")
    assert not offenders, "\n".join(offenders)


def test_runtime_imports_nothing_the_image_leaves_out() -> None:
    """The image copies only this folder and its requirements (``Dockerfile``): no tee_platform, tee/shared or sibling service."""
    copied = [line.split()[1:-1] for line in (PKG / "Dockerfile").read_text().splitlines() if line.startswith("COPY ")]
    assert sorted(src for srcs in copied for src in srcs) == ["tee/scheduler/", "tee/scheduler/requirements.lock"]
    offenders = []
    for path in _runtime_files():
        for node in ast.walk(ast.parse(path.read_text())):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else (
                [node.module] if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module else [])
            offenders += [f"{path.name}:{node.lineno} imports {n}" for n in names
                          if n.split(".")[0] in {"tee_platform", "threadline_tee", "gen_perimeter", "key_broker", "tee"}]
    assert not offenders, "\n".join(offenders)


def test_importing_the_app_loads_no_platform_scheduler_module() -> None:
    code = (
        "import sys; import scheduler.app; "
        "bad = sorted(m for m in sys.modules if m == 'tee_platform.scheduler' or m.startswith('tee_platform.scheduler.')); "
        "print(bad); sys.exit(1 if bad else 0)"
    )
    env_path = f"{THREADLINE / 'tee'}:{THREADLINE / 'tee_platform' / 'src'}"
    proc = subprocess.run([sys.executable, "-c", code], env={"PYTHONPATH": env_path}, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_harness_imports_no_scheduler_module() -> None:
    """Nothing the harness imports may pull in ``tee_platform.scheduler`` or the scheduler under test."""
    tee = PKG.parent
    code = (
        "import sys; import scheduler.tests.harness; "
        "ok = {'scheduler', 'scheduler.tests', 'scheduler.tests.harness'}; "
        "bad = sorted(m for m in sys.modules if (m == 'scheduler' or m.startswith('scheduler.')) and m not in ok "
        "or m == 'tee_platform.scheduler' or m.startswith('tee_platform.scheduler.')); "
        "print(bad); sys.exit(1 if bad else 0)"
    )
    path = os.pathsep.join(str(p) for p in (tee, tee / "shared", THREADLINE, THREADLINE / "tee_platform" / "src"))
    proc = subprocess.run([sys.executable, "-c", code], env={**os.environ, "PYTHONPATH": path}, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
