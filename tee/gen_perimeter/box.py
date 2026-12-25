"""The process that runs one job's closed workload (the box): open code up to the jail, closed code only after it.

The supervisor starts ``python -P -m gen_perimeter.box`` for every job (``run_box``). ``main`` reads what the job needs,
mounts the hash-pinned ``closed-code.tar`` read-only into the jail, locks the process in (``tee_platform.perimeter.jail``),
and ONLY AFTER ``enter_jail()`` re-verifies the archive's SHA-256 against read-only ``closed-pins.json``, extracts pure
``.py`` files into the job's ``noexec`` ``tmp/closed-code-*`` folder, appends it to ``sys.path``, and imports the closed
entrypoint. It refuses to start when closed code is already loaded or importable, and without a jail the job fails.

Where code may come from is stated without knowing any closed name. The archive's own top-level packages are read from
what was unpacked: none may be loaded or importable from anywhere else. Every other module imported after that, up to
the end of the job, must come from the unpacked folder or from a folder Python was given before closed code ran.

What the supervisor takes back is the job's own output folder, which the sealer encrypts for the person, and the page
render status produced by the separate open-code page jail (``gen_perimeter.page``).
"""
from __future__ import annotations

import argparse
import importlib
import importlib.util
import json
import os
import stat
import sys
import sysconfig
import tempfile
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from tee_platform.core.crypto import canonical_json
from tee_platform.core.hardening import harden_process, install_logging_policy, strip_proxy_env_in_place, write_private_bytes
from tee_platform.perimeter.jail import JailError, JailSpec, enter_jail
from tee_platform.perimeter.model_link import ModelLink
from tee_platform.perimeter.supervisor import (
    BATCH_STATE_FILENAME,
    BatchSupervisorError,
    _prepare_secret_pipe,
    _read_secret_fd,
    _resolve_confined_job_out_dir,
    _validate_safe_id,
)

from .artifact_loader import (
    ArtifactLoaderError,
    load_closed_pins,
    verify_and_extract_closed_code_archive,
)
from .page import draw_page

# The closed code's entry package. It exists only inside the archive, so it is neither loaded nor importable before the jail is on.
CLOSED_PACKAGES = frozenset({"closed_box"})
# The modules of this package that are published. No other module of it may be loaded before the jail is on.
PUBLISHED_MODULES = frozenset({
    "artifact_loader", "batch_supervisor", "box", "c7_canary_harness", "cache_probe", "decryptor", "model_files", "page", "protocol",
    "provenance", "recipe_env", "runner", "sealer", "serving", "vllm_launcher",
})

BOX_ENTRY = ("-P", "-m", "gen_perimeter.box")      # -P: the current folder is not on the import path, so the jail does not hold it
RESULT_FILENAME = "extract_result.json"
JOB_STATE_FILENAME = "job_state.json"
SAVED_BUILD_EXIT = 3         # the one failure the box may name: only new messages came, and no earlier build to add them to
_MAX_RESULT_BYTES = 16 * 1024
_JOB_FOLDERS = ("work", "in", "uploads", "tmp")


class SavedBuildUnusable(BatchSupervisorError):
    """The person's Mac has to send the whole history."""


# ---- Supervisor side ------------------------------------------------------

def run_box(
    run: Callable[[list[str], tuple[int, ...]], int],
    *,
    batch_root: Path,
    job_id: str,
    proxy_uds: str,
    proxy_auth_token: str,
    per_job_workers: int,
    runtime_manifest: Path,
    weights_dir: Path,
    closed_code_archive: Path,
) -> tuple[Path, str, str | None]:
    """Run one job in its box, then draw its page (``page``). ``run`` starts a command with the open files it is given and returns the exit
    status. Answers the folder of the result and the page's status and error."""
    jid = _validate_safe_id(job_id, "job_id")
    own = Path(batch_root) / jid / JOB_STATE_FILENAME
    if not own.exists():                          # a shared batch has one list: the box gets its own entry, not the others'
        write_private_bytes(own, canonical_json(_job_item(Path(batch_root) / BATCH_STATE_FILENAME, jid)))
    link = ModelLink(proxy_uds)
    token_fd = -1
    try:
        token_fd = _prepare_secret_pipe(proxy_auth_token)
        rc = run(
            [
                sys.executable, *BOX_ENTRY,
                "--job", jid,
                "--batch-root", str(batch_root),
                "--model-link-fd", str(link.child_fd),
                "--proxy-auth-fd", str(token_fd),
                "--per-job-workers", str(per_job_workers),
                "--runtime-manifest", str(runtime_manifest),
                "--weights-dir", str(weights_dir),
                "--closed-code-archive", str(closed_code_archive),
            ],
            (link.child_fd, token_fd),
        )
    finally:
        link.close()
        if token_fd >= 0:
            os.close(token_fd)
    if rc == SAVED_BUILD_EXIT:
        raise SavedBuildUnusable("saved build unusable")
    if rc != 0:
        raise BatchSupervisorError(f"extraction subprocess failed rc={rc}")
    job_dir = Path(batch_root) / jid
    out_dir = _resolve_confined_job_out_dir(Path(batch_root), jid, candidate=_read_result(job_dir / "work" / RESULT_FILENAME), allow_work_root=False)
    return out_dir, *draw_page(run, job_dir=job_dir, out_dir=out_dir)


def _read_result(path: Path) -> str | None:
    """The box's answer: where in its own folder the result is. It wrote the file, so the caller holds the path to the job's folder."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError:
        raise BatchSupervisorError(f"{RESULT_FILENAME} cannot be read or is a symlink") from None
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise BatchSupervisorError(f"{RESULT_FILENAME} is not a file")
    with os.fdopen(fd, "rb") as f:
        raw = f.read(_MAX_RESULT_BYTES + 1)
    try:
        doc = json.loads(raw.decode("utf-8")) if len(raw) <= _MAX_RESULT_BYTES else None
    except (ValueError, RecursionError):
        doc = None
    if not isinstance(doc, Mapping) or not isinstance(doc.get("out_dir"), (str, type(None))):
        raise BatchSupervisorError(f"invalid {RESULT_FILENAME}")
    return doc.get("out_dir")


# ---- Box side -------------------------------------------------------------

def _refuse_loaded_closed_code() -> None:
    loaded = [
        m for m in sys.modules
        if m.split(".", 1)[0] in CLOSED_PACKAGES
        or (m.startswith("gen_perimeter.") and m.split(".")[1] not in PUBLISHED_MODULES)
    ]
    if loaded:
        raise JailError(f"{len(loaded)} closed modules are loaded before the jail")
    for pkg in sorted(CLOSED_PACKAGES):
        if importlib.util.find_spec(pkg) is not None:
            raise JailError(f"closed package {pkg} is importable before the jail")


def _refuse_outside_copies(packages: frozenset[str]) -> None:
    """Before the unpacked folder is on the import path: nothing may already answer to one of the archive's package names."""
    if any(name.split(".", 1)[0] in packages for name in sys.modules):
        raise ArtifactLoaderError("closed-code package is already loaded from outside the verified extract directory")
    if any(importlib.util.find_spec(package) is not None for package in sorted(packages)):
        raise ArtifactLoaderError("closed-code package is importable from outside the verified extract directory")


def _verify_closed_modules_origin(
    extract_dir: Path, *, packages: frozenset[str], before: Mapping[str, Any], folders: tuple[Path, ...]
) -> None:
    """Hold every module to where it may come from.

    A module of one of the archive's ``packages`` comes from ``extract_dir``. Any other module imported or replaced since
    ``before`` comes from there or from ``folders``, which were noted before closed code ran.
    """
    root = extract_dir.resolve()
    for name, mod in list(sys.modules.items()):
        closed = name.split(".", 1)[0] in packages
        if mod is None or (not closed and before.get(name) is mod):
            continue
        mod_file = getattr(mod, "__file__", None)
        places = [mod_file] if mod_file is not None else list(getattr(mod, "__path__", None) or ())
        if not places:
            if closed:
                raise ArtifactLoaderError("closed-code module missing verified __file__")
            continue                                  # built into Python, or made in memory
        allowed = (root,) if closed else (root, *folders)
        if not all(any(Path(place).resolve().is_relative_to(folder) for folder in allowed) for place in places):
            raise ArtifactLoaderError("closed-code module resolved outside verified extract directory")


def _import_folders() -> tuple[Path, ...]:
    """Python's own library and the import path as it stands now."""
    wanted = [sysconfig.get_path("stdlib"), sysconfig.get_path("platstdlib"), *(p for p in sys.path if p)]
    return tuple(sorted({Path(p).resolve() for p in wanted}))


def code_folders() -> tuple[Path, ...]:
    """What Python needs to run: itself, the system libraries, the time zones and every non-empty folder on the import path."""
    wanted = [sys.prefix, sys.base_prefix, sys.exec_prefix, "/usr", "/lib", "/lib64", "/etc/localtime", *(p for p in sys.path if p)]
    return tuple(sorted({Path(os.path.abspath(p)) for p in wanted if os.path.exists(p)}))


def _job_item(path: Path, job_id: str) -> dict[str, Any]:
    """The job's entry in its own file or, on the supervisor's side, in the batch's list."""
    if path.is_symlink() or not path.is_file():
        raise BatchSupervisorError(f"{path.name} missing")
    doc = json.loads(path.read_text(encoding="utf-8"))
    for item in doc["jobs"] if path.name == BATCH_STATE_FILENAME else [doc]:
        if isinstance(item, dict) and str(item.get("job_id")) == job_id:
            return item
    raise BatchSupervisorError(f"{path.name} mismatch")


def _load_closed_entrypoint(
    *,
    runtime_manifest: Path,
    closed_code_archive: Path,
    extract_dir: Path,
) -> tuple[Callable[..., Path], Callable[[], None]]:
    """Verify and unpack ``closed-code.tar`` into ``extract_dir`` (``noexec`` inside jail) and load its entrypoint.

    Answers the entrypoint and the check of where modules came from, which the caller runs again after the job.
    """
    pins = load_closed_pins(runtime_manifest)
    folders, before = _import_folders(), dict(sys.modules)
    verify_and_extract_closed_code_archive(
        closed_code_archive,
        extract_dir,
        expected_sha256=pins.closed_code.sha256,
        expected_size=pins.closed_code.size,
    )
    packages = frozenset(p.name for p in extract_dir.iterdir())     # a new folder that holds only the verified members
    _refuse_outside_copies(packages)
    # Append (never prepend) so closed code cannot shadow stdlib, tee_platform, or gen_perimeter.
    extract_str = str(extract_dir)
    if extract_str not in sys.path:
        sys.path.append(extract_str)
    importlib.invalidate_caches()
    mod_name, _, attr_name = pins.closed_code.entrypoint.partition(":")
    mod = importlib.import_module(mod_name)
    mod_file = getattr(mod, "__file__", None)
    if not mod_file or not Path(mod_file).resolve().is_relative_to(extract_dir.resolve()):
        raise ArtifactLoaderError("closed-code entrypoint resolved outside verified extract directory")
    entry = getattr(mod, attr_name, None)
    if not callable(entry):
        raise ArtifactLoaderError("closed-code entrypoint is not callable")
    entry_mod = sys.modules.get(getattr(entry, "__module__", ""))
    entry_file = getattr(entry_mod, "__file__", None) if entry_mod is not None else None
    if not entry_file or not Path(entry_file).resolve().is_relative_to(extract_dir.resolve()):
        raise ArtifactLoaderError("closed-code entrypoint resolved outside verified extract directory")

    def verify() -> None:
        _verify_closed_modules_origin(extract_dir, packages=packages, before=before, folders=folders)

    verify()
    return entry, verify


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="gen_perimeter.box")
    parser.add_argument("--job", required=True)
    parser.add_argument("--batch-root", type=Path, required=True)
    parser.add_argument("--model-link-fd", type=int, required=True)
    parser.add_argument("--proxy-auth-fd", type=int, required=True)
    parser.add_argument("--per-job-workers", type=int, required=True)
    parser.add_argument("--runtime-manifest", type=Path, required=True)
    parser.add_argument("--weights-dir", type=Path, required=True)
    parser.add_argument("--closed-code-archive", type=Path, required=True)
    args = parser.parse_args(argv)

    harden_process(fail_closed=True, no_new_privs=True)
    strip_proxy_env_in_place()
    install_logging_policy(("gen_perimeter",))
    os.umask(0o077)
    token = _read_secret_fd(args.proxy_auth_fd)
    job_id = _validate_safe_id(args.job, "job_id")
    batch_root = Path(os.path.realpath(args.batch_root))
    item = _job_item(batch_root / job_id / JOB_STATE_FILENAME, job_id)
    folders = tuple(batch_root / job_id / name for name in _JOB_FOLDERS)
    # Looked up here: in the jail a folder that was not granted would read as "not installed" and quietly change the recipe.
    if not args.weights_dir.is_dir():
        raise BatchSupervisorError("weights_dir missing")
    if args.runtime_manifest.is_symlink() or not args.runtime_manifest.is_file():
        raise BatchSupervisorError("runtime_manifest missing")
    if args.closed_code_archive.is_symlink() or not args.closed_code_archive.is_file():
        raise BatchSupervisorError("closed_code_archive missing")
    adapters = frozenset(p.name for p in (args.weights_dir / "adapters").glob("*") if p.is_dir())
    for folder in folders:
        folder.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.environ["TMPDIR"] = str(folders[-1])
    tempfile.tempdir = None

    _refuse_loaded_closed_code()
    manifest_abs = Path(os.path.realpath(args.runtime_manifest))
    archive_abs = Path(os.path.realpath(args.closed_code_archive))
    enter_jail(JailSpec(
        read_only=(*code_folders(), manifest_abs, archive_abs),
        read_write=folders,
        keep_fds=(args.model_link_fd,),
    ))

    # ONLY AFTER enter_jail(): verify raw archive hash against read-only closed-pins.json, unpack pure .py files
    # into a fresh mkdtemp folder inside this job's tmp/, append to sys.path, and import the closed entrypoint.
    extract_dir = Path(tempfile.mkdtemp(prefix="closed-code-", dir=folders[-1]))
    run_boxed_job, verify_origins = _load_closed_entrypoint(
        runtime_manifest=manifest_abs,
        closed_code_archive=archive_abs,
        extract_dir=extract_dir,
    )

    try:
        out_dir = run_boxed_job(
            batch_root=batch_root, item=item, model_link_fd=args.model_link_fd, proxy_auth_token=token,
            per_job_workers=args.per_job_workers, runtime_manifest=manifest_abs, weights_dir=args.weights_dir,
            adapters=adapters,
        )
    except Exception as exc:
        if type(exc).__name__ == "SavedBuildNeeded":          # of the closed extraction code, which this open code does not import
            return SAVED_BUILD_EXIT
        raise
    verify_origins()
    (folders[0] / RESULT_FILENAME).write_text(
        json.dumps({"out_dir": str(out_dir)}), encoding="utf-8"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
