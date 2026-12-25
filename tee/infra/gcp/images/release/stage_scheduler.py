#!/usr/bin/env python3
"""Stage the reproducible Cloud Build context of the scheduler image from ONE commit.

    python3 -I stage_scheduler.py --commit <C> --out <dir>

Packs all COPY-selected files of `tee/scheduler/Dockerfile` (read from git objects of <C>) plus the Dockerfile
itself at `Dockerfile.scheduler` into a deterministic USTAR `context.tar` (mtime = release-manifest.json
source_date_epoch) and emits pinned-BuildKit build/smoke/push steps matching `repro_build.py --role scheduler`.
Verify with verify_stage.py before submitting.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _stage_common as C  # noqa: E402

TOOL = "stage_scheduler.py"
ROLE = "scheduler"
IMAGE_NAME = "tl-teegen-scheduler"
DEFAULT_VERSION = "v17"
DEFAULT_TIMEOUT_SECONDS = 600
STAGED_DOCKERFILE = "Dockerfile.scheduler"
BUILD_FILE = "build_scheduler.sh"
SMOKE_FILE = "smoke_scheduler.py"
PUSH_FILE = "push_scheduler.sh"


def smoke_script(expected: dict[str, str]) -> str:
    lines = [
        "import hashlib, os",
        "from pathlib import Path",
        "",
        "assert os.geteuid() == 10001 and os.getegid() == 10001, (os.geteuid(), os.getegid())",
        C.smoke_expected_block(expected).rstrip("\n"),
        "for path, digest in sorted(EXPECTED.items()):",
        "    actual = hashlib.sha256(Path(path).read_bytes()).hexdigest()",
        "    assert actual == digest, (path, actual, digest)",
        "import tee.scheduler.app as sch_app",
        "assert hasattr(sch_app, 'app')",
        # The service imports these only when first used, so importing the app does not prove the image has them.
        "from google.cloud import compute_v1, firestore, storage",
        "assert all((compute_v1, firestore, storage))",
        "print('SCHEDULER_STAGE_SMOKE_OK', {'files': len(EXPECTED)})",
    ]
    return "\n".join(lines) + "\n"


def stage(repo: C.Repo, commit_arg: str, out: Path, *, prefix: str | None = None, project: str = C.DEFAULT_PROJECT,
          version: str = DEFAULT_VERSION, timeout: int = DEFAULT_TIMEOUT_SECONDS,
          source_date_epoch: int | None = None) -> dict:
    commit = repo.resolve_commit(commit_arg)
    prefix = repo.detect_prefix(commit) if prefix is None else prefix
    files = repo.tree(commit, prefix)
    for need in (C.SCHEDULER_DOCKERFILE, C.DOCKERIGNORE, C.RELEASE_MANIFEST_PATH):
        if need not in files:
            raise C.StageError(f"{need} is not in commit {commit[:8]}")
    manifest = C.read_release_manifest(repo, commit, prefix, files)
    epoch = manifest["source_date_epoch"] if source_date_epoch is None else int(source_date_epoch)
    if epoch <= 0:
        raise C.StageError(f"source_date_epoch must be positive, got {epoch}")

    dockerfile_bytes = repo.file(commit, prefix, C.SCHEDULER_DOCKERFILE)
    dockerfile = dockerfile_bytes.decode("utf-8")
    C.require_reproducible_dockerfile(dockerfile, manifest, ROLE)
    ignore = C.Dockerignore(repo.file(commit, prefix, C.DOCKERIGNORE).decode("utf-8"))
    instrs = C.parse_dockerfile(dockerfile)
    values = C.arg_defaults(instrs)
    C.require_text(dockerfile, "rm -rf /app/tee/scheduler/tests", "the staged context never holds tests")

    ops = C.context_ops(instrs, values, files, ignore)
    members = sorted({src for op in ops for src, _ in op.pairs})
    C.require_regular(files, members)
    for m in members:
        if C.forbidden_context_member(m):
            raise C.StageError(f"{m} is forbidden in the scheduler build context")
    all_paths = sorted(set(members) | {C.SCHEDULER_DOCKERFILE})
    blobs = repo.blobs(files[m][1] for m in all_paths)
    blobs_by_path = {m: blobs[files[m][1]] for m in all_paths}

    out = C.prepare_out_dir(out)
    tar_members: dict[str, tuple[int, bytes]] = {
        m: (C.canonical_mode(files[m][0]), blobs_by_path[m]) for m in members
    }
    tar_members[STAGED_DOCKERFILE] = (0o644, dockerfile_bytes)
    ctx_tar = C.deterministic_context_tar(tar_members, epoch)
    (out / C.CONTEXT_TAR).write_bytes(ctx_tar)
    (out / C.CONTEXT_TAR).chmod(0o644)

    tag = f"{C.registry(project)}/{IMAGE_NAME}:{version}-{C.short(commit)}"
    build_sh = C.render_build_script(
        role=ROLE,
        buildkit_image=manifest["buildkit_image"],
        dockerfile_in_tar=STAGED_DOCKERFILE,
        source_date_epoch=epoch,
        build_args={},
    )
    push_sh = C.render_push_script(
        tag=tag,
        dockerfile_in_tar=STAGED_DOCKERFILE,
        source_date_epoch=epoch,
        build_args={},
    )
    expected = C.installed_digests(ops, blobs_by_path, {})
    C.write_script_file(out, BUILD_FILE, build_sh, mode=0o755)
    C.write_smoke_script(out, SMOKE_FILE, smoke_script(expected))
    C.write_script_file(out, PUSH_FILE, push_sh, mode=0o755)
    doc = C.repro_cloudbuild_doc(
        role=ROLE,
        build_script=BUILD_FILE,
        smoke_script_name=SMOKE_FILE,
        push_script=PUSH_FILE,
        project=project,
        timeout=timeout,
    )
    C.assert_step_args_short(doc)
    yaml_text = C.yaml_dumps(doc)
    C.assert_no_dollar("cloudbuild.yaml", yaml_text)
    (out / "cloudbuild.yaml").write_text(yaml_text, encoding="utf-8")
    C.write_gcloudignore(out)

    record = {
        "tool": TOOL, "kind": ROLE, "commit": commit, "commit_time": repo.commit_time(commit),
        "source_date_epoch": epoch,
        "buildkit_image": manifest["buildkit_image"],
        "dockerfile_syntax_image": manifest["dockerfile_syntax_image"],
        "prefix": prefix,
        "image_tag": tag, "dockerfile": C.SCHEDULER_DOCKERFILE, "staged_dockerfile": STAGED_DOCKERFILE,
        "context_tar_sha256": C.sha256_bytes(ctx_tar),
        "files": C.git_listing_for(files, blobs, all_paths),
        "context_files": C.context_listing(out),
    }
    C.write_json(out / "build-record.json", record)
    return record


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--commit", required=True)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--repo", type=Path, default=None)
    ap.add_argument("--prefix", default=None, help="path of the tree inside the repository (default: detected)")
    ap.add_argument("--project", default=C.DEFAULT_PROJECT)
    ap.add_argument("--version", default=DEFAULT_VERSION)
    ap.add_argument("--timeout-seconds", type=int, default=DEFAULT_TIMEOUT_SECONDS)
    ap.add_argument("--source-date-epoch", type=int, default=None)
    args = ap.parse_args(argv)
    try:
        repo = C.Repo(args.repo or C.default_repo_path())
        record = stage(repo, args.commit, args.out, prefix=args.prefix, project=args.project, version=args.version,
                       timeout=args.timeout_seconds, source_date_epoch=args.source_date_epoch)
    except C.StageError as exc:
        print(f"{TOOL}: {exc}", file=sys.stderr)
        return 2
    print(f"{TOOL}: staged {record['commit']} into {args.out}")
    print(f"  context.tar {record['context_tar_sha256']} ({len(record['files'])} files, Dockerfile staged as {STAGED_DOCKERFILE})")
    print(f"  image {record['image_tag']}")
    print(f"  next: python3 -I {Path(__file__).resolve().parent / 'verify_stage.py'} {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
