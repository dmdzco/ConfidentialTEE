"""The page is drawn by open code: nothing the box wrote under its name survives, and only a plain file of ours is taken (gen_perimeter.page)."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from gen_perimeter import page


@pytest.fixture()
def job(tmp_path: Path) -> tuple[Path, Path]:
    out = tmp_path / "job-1" / "work" / "out"
    out.mkdir(parents=True)
    (out / "graph.db").write_bytes(b"db")
    return tmp_path / "job-1", out


def _folder(cmd: list[str]) -> Path:
    return Path(cmd[cmd.index("--folder") + 1])


def test_the_page_of_the_box_is_replaced(job: tuple[Path, Path]) -> None:
    job_dir, out = job
    (out / "graph.html").write_text("<script>send(everything)</script>")
    seen: list[list[str]] = []

    def run(cmd: list[str], fds: tuple[int, ...]) -> int:
        assert fds == () and not (out / "graph.html").exists()
        seen.append(cmd)
        (_folder(cmd) / "graph.html").write_text("<html>ours</html>")
        return 0

    assert page.draw_page(run, job_dir=job_dir, out_dir=out) == ("ok", None)
    assert (out / "graph.html").read_text() == "<html>ours</html>" and not (job_dir / "page").exists()
    assert seen[0][1:4] == ["-P", "-m", "gen_perimeter.page"]


@pytest.mark.parametrize("left", ["file", "link", "folder"])
def test_a_page_that_cannot_be_drawn_leaves_none_of_the_box(job: tuple[Path, Path], left: str) -> None:
    job_dir, out = job
    path = out / "graph.html"
    {"file": lambda: path.write_text("closed"), "link": lambda: path.symlink_to("/etc/hosts"), "folder": path.mkdir}[left]()
    assert page.draw_page(lambda cmd, fds: 1, job_dir=job_dir, out_dir=out) == ("failed", "render_failed")
    assert not path.exists() and not path.is_symlink() and Path("/etc/hosts").exists()


@pytest.mark.parametrize("made", ["nothing", "link", "folder", "empty", "large"])
def test_only_a_plain_file_is_taken(job: tuple[Path, Path], made: str, monkeypatch: pytest.MonkeyPatch) -> None:
    job_dir, out = job
    monkeypatch.setattr(page, "MAX_PAGE_BYTES", 10)

    def run(cmd: list[str], fds: tuple[int, ...]) -> int:
        path = _folder(cmd) / "graph.html"
        {"nothing": lambda: None, "link": lambda: path.symlink_to("/etc/hosts"), "folder": path.mkdir, "empty": path.touch,
         "large": lambda: path.write_text("x" * 11)}[made]()
        return 0

    assert page.draw_page(run, job_dir=job_dir, out_dir=out) == ("failed", "render_failed") and not (out / "graph.html").exists()


def test_a_database_that_is_a_link_is_not_read(job: tuple[Path, Path]) -> None:
    job_dir, out = job
    (out / "graph.db").unlink()
    (out / "graph.db").symlink_to("/etc/hosts")
    assert page.draw_page(lambda cmd, fds: pytest.fail("started"), job_dir=job_dir, out_dir=out) == ("skipped", "missing_graph_db")


def test_the_page_process_loads_only_the_two_open_files() -> None:
    """``dial_pkg`` stands alone under ``tee/dial_render``: the page process loads published code, Python and installed libraries only."""
    code = ("import sys, pathlib\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "import gen_perimeter.page, dial_pkg.dial_explorer, tee_platform\n"
            "public = [pathlib.Path(p).resolve() for p in (sys.argv[1], pathlib.Path(gen_perimeter.page.__file__).parent,\n"
            "          pathlib.Path(tee_platform.__file__).parent, sys.prefix, sys.base_prefix)]\n"
            "print(sorted(n for n, m in list(sys.modules.items()) if getattr(m, '__file__', None)\n"
            "             and not any(pathlib.Path(m.__file__).resolve().is_relative_to(p) for p in public)))")
    root = Path(__file__).resolve().parents[2] / "dial_render"
    out = subprocess.run([sys.executable, "-c", code, str(root)], capture_output=True, text=True, timeout=60)
    assert out.stdout.strip() == "[]", out.stdout[-500:] + out.stderr[-500:]
