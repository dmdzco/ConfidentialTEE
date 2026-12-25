"""The graph page, drawn by open code from the finished graph.

The box (``box``) returns data only. The page is HTML with a script that runs on the person's own computer, outside every jail, so closed code
must not write it: whatever the box left under the page's name is thrown away. The page is drawn after the box has ended, in a process of its
own, because it reads a database that closed code wrote. That process is jailed like the box, sees the one database and has no connection at
all, not even to the model server. The page itself forbids every network request (``dial_explorer_ui.CSP_META``).

A page that cannot be drawn does not fail the job: the graph is what the person asked for.
"""
from __future__ import annotations

import argparse
import os
import shutil
import stat
import sys
import tempfile
from collections.abc import Callable, Sequence
from pathlib import Path

from tee_platform.core.hardening import harden_process, install_logging_policy, strip_proxy_env_in_place, write_private_bytes
from tee_platform.perimeter.jail import JailSpec, enter_jail

PAGE_ENTRY = ("-P", "-m", "gen_perimeter.page")
PAGE_FILENAME = "graph.html"
MAX_PAGE_BYTES = 64 * 1024 * 1024


# ---- Supervisor side ------------------------------------------------------

def draw_page(run: Callable[[list[str], tuple[int, ...]], int], *, job_dir: Path, out_dir: Path) -> tuple[str, str | None]:
    """Put the page into ``out_dir``. ``run`` starts the command and returns the exit status. Answers (status, error) for the sealed telemetry."""
    remove_page(out_dir)
    db = out_dir / "graph.db"
    if db.is_symlink() or not db.is_file():
        return "skipped", "missing_graph_db"
    folder = Path(os.path.realpath(job_dir)) / "page"
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(mode=0o700)
    try:
        if run([sys.executable, *PAGE_ENTRY, "--db", os.path.realpath(db), "--folder", str(folder)], ()) != 0:
            return "failed", "render_failed"
        page = _read_page(folder / PAGE_FILENAME)
        if page is None:
            return "failed", "render_failed"
        write_private_bytes(out_dir / PAGE_FILENAME, page)
        return "ok", None
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def remove_page(out_dir: Path) -> None:
    path = out_dir / PAGE_FILENAME
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    else:
        path.unlink(missing_ok=True)


def _read_page(path: Path) -> bytes | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        return None
    with os.fdopen(fd, "rb") as f:
        page = f.read(MAX_PAGE_BYTES + 1)
    return page if 0 < len(page) <= MAX_PAGE_BYTES else None


# ---- Jail side ------------------------------------------------------------

def _ensure_dial_render_on_path() -> None:
    """In a source checkout, expose sibling ``tee/dial_render`` so ``dial_pkg`` is mounted RO inside the jail."""
    dev_root = Path(__file__).resolve().parents[1] / "dial_render"
    if (dev_root / "dial_pkg" / "dial_explorer.py").is_file() and str(dev_root) not in sys.path:
        sys.path.append(str(dev_root))


def page_html(db: Path) -> bytes:
    _ensure_dial_render_on_path()
    from dial_pkg.dial_explorer import render_dial_html

    return render_dial_html(db, strict_privacy=True, audience="owner_private")[0].encode("utf-8")


def main(argv: Sequence[str] | None = None) -> int:
    from .box import code_folders

    parser = argparse.ArgumentParser(prog="gen_perimeter.page")
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--folder", type=Path, required=True)
    args = parser.parse_args(argv)
    harden_process(fail_closed=True, no_new_privs=True)
    strip_proxy_env_in_place()
    install_logging_policy(("gen_perimeter",))
    os.umask(0o077)
    os.environ["TMPDIR"] = str(args.folder)
    tempfile.tempdir = None
    _ensure_dial_render_on_path()
    enter_jail(JailSpec(read_only=(*code_folders(), args.db), read_write=(args.folder,)))
    (args.folder / PAGE_FILENAME).write_bytes(page_html(args.db))
    return 0


if __name__ == "__main__":
    sys.exit(main())
