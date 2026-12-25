#!/usr/bin/env python3
"""Stage the reproducible Cloud Build context of the ONE Qwen 4 model-server runtime image from ONE commit.

    python3 -I stage_runtime.py --commit <C> --out <dir>

Packs `Dockerfile.qwen4-runtime` and `requirements.qwen4-runtime.lock` from git objects of <C> into a deterministic
USTAR `context.tar` (mtime = release-manifest.json source_date_epoch), and generates pinned-BuildKit build/smoke/push
steps matching `repro_build.py --role runtime` byte for byte. Check with verify_stage.py before submitting.
Standard library only.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _stage_common as C  # noqa: E402

TOOL = "stage_runtime.py"
ROLE = "runtime"
IMAGE_NAME = "qwen4-runtime"
DEFAULT_VERSION = "v1"
DEFAULT_TIMEOUT_SECONDS = 3600
MACHINE_TYPE = "E2_HIGHCPU_32"
DISK_GB = "200"
BUILD_FILE = "build_runtime.sh"
SMOKE_FILE = "smoke_runtime.py"
PUSH_FILE = "push_runtime.sh"


def smoke_script() -> str:
    """Runs in the built image with no network: versions, runtime id, frontend setting, FlashInfer sm90a, Qwen4ExpConfig."""
    lines = [
        *C.RUNTIME.smoke_lines(),
        "import flashinfer_jit_cache",
        "from transformers import Qwen4ExpConfig",
        "print('QWEN4_RUNTIME_SMOKE_OK', _RUNTIME)",
    ]
    return "\n".join(lines) + "\n"


def cloudbuild_doc(tag: str, project: str, timeout: int) -> dict:
    return C.repro_cloudbuild_doc(
        role=ROLE,
        build_script=BUILD_FILE,
        smoke_script_name=SMOKE_FILE,
        push_script=PUSH_FILE,
        project=project,
        timeout=timeout,
        machine_type=MACHINE_TYPE,
        disk_gb=DISK_GB,
    )


def stage(repo: C.Repo, commit_arg: str, out: Path, *, prefix: str | None = None, project: str = C.DEFAULT_PROJECT,
          version: str = DEFAULT_VERSION, timeout: int = DEFAULT_TIMEOUT_SECONDS,
          source_date_epoch: int | None = None) -> dict:
    rt = C.RUNTIME
    commit = repo.resolve_commit(commit_arg)
    prefix = repo.detect_prefix(commit) if prefix is None else prefix
    commit_time = repo.commit_time(commit)
    files = repo.tree(commit, prefix)
    for need in (rt.RUNTIME_DOCKERFILE, rt.RUNTIME_LOCK, C.RELEASE_MANIFEST_PATH):
        if need not in files:
            raise C.StageError(f"{need} is not in commit {commit[:8]}")
    manifest = C.read_release_manifest(repo, commit, prefix, files)
    epoch = manifest["source_date_epoch"] if source_date_epoch is None else int(source_date_epoch)
    if epoch <= 0:
        raise C.StageError(f"source_date_epoch must be positive, got {epoch}")

    dockerfile = repo.file(commit, prefix, rt.RUNTIME_DOCKERFILE)
    lock = repo.file(commit, prefix, rt.RUNTIME_LOCK)
    text = dockerfile.decode("utf-8")
    if lock.decode("utf-8") != rt.render_lock():
        raise C.StageError(f"{rt.RUNTIME_LOCK} at {commit[:8]} is not what qwen4_runtime.py renders from its pins; run "
                           "`python3 tee/infra/gcp/images/qwen4_runtime.py --write-lock` and commit it")
    C.require_reproducible_dockerfile(text, manifest, ROLE)
    C.require_text(text, f"FROM {rt.BASE_IMAGE} AS qwen4-runtime", "the runtime starts from the vLLM image qwen4_runtime.py pins")
    C.require_text(text, f"ARG QWEN4_RUNTIME_ID={rt.RUNTIME_ID}", "the image carries the runtime id qwen4_runtime.py states")
    C.require_text(text, f"COPY {rt.RUNTIME_LOCK} /tmp/qwen4-runtime.lock", "the build installs the hash-locked requirements")
    out = C.prepare_out_dir(out)

    context_members = {
        rt.RUNTIME_DOCKERFILE: (0o644, dockerfile),
        rt.RUNTIME_LOCK: (C.canonical_mode(files[rt.RUNTIME_LOCK][0]), lock),
    }
    ctx_tar = C.deterministic_context_tar(context_members, epoch)
    (out / C.CONTEXT_TAR).write_bytes(ctx_tar)
    (out / C.CONTEXT_TAR).chmod(0o644)

    tag = f"{C.registry(project)}/{IMAGE_NAME}:{version}-{C.short(commit)}"
    build_sh = C.render_build_script(
        role=ROLE,
        buildkit_image=manifest["buildkit_image"],
        dockerfile_in_tar=rt.RUNTIME_DOCKERFILE,
        source_date_epoch=epoch,
        build_args={},
    )
    push_sh = C.render_push_script(
        tag=tag,
        dockerfile_in_tar=rt.RUNTIME_DOCKERFILE,
        source_date_epoch=epoch,
        build_args={},
    )
    C.write_script_file(out, BUILD_FILE, build_sh, mode=0o755)
    C.write_smoke_script(out, SMOKE_FILE, smoke_script())
    C.write_script_file(out, PUSH_FILE, push_sh, mode=0o755)
    doc = cloudbuild_doc(tag, project, timeout)
    C.assert_step_args_short(doc)
    yaml_text = C.yaml_dumps(doc)
    C.assert_no_dollar("cloudbuild.yaml", yaml_text)
    (out / "cloudbuild.yaml").write_text(yaml_text, encoding="utf-8")
    C.write_gcloudignore(out)

    record = {
        "tool": TOOL,
        "kind": ROLE,
        "commit": commit,
        "commit_time": commit_time,
        "source_date_epoch": epoch,
        "buildkit_image": manifest["buildkit_image"],
        "dockerfile_syntax_image": manifest["dockerfile_syntax_image"],
        "prefix": prefix,
        "image_tag": tag,
        "dockerfile": rt.RUNTIME_DOCKERFILE,
        "base_image": rt.BASE_IMAGE,
        "context_tar_sha256": C.sha256_bytes(ctx_tar),
        "runtime": {"id": rt.RUNTIME_ID, "vllm": rt.VLLM_VERSION, "transformers": rt.TRANSFORMERS_VERSION,
                    "flashinfer": rt.FLASHINFER_VERSION, "env": dict(rt.RUNTIME_ENV),
                    "pins": [{"name": p.name, "version": p.version, "sha256": p.sha256} for p in rt.PINS]},
        "dockerfile_sha256": C.sha256_bytes(dockerfile),
        "lock_sha256": C.sha256_bytes(lock),
        "context_files": C.context_listing(out),
    }
    C.write_json(out / "build-record.json", record)
    return record


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--commit", required=True, help="the commit the Dockerfile and the lock come from (any rev; recorded as 40 hex)")
    ap.add_argument("--out", required=True, type=Path, help="a new, empty folder outside every git work tree")
    ap.add_argument("--repo", type=Path, default=None, help="git repository to read (default: the one this script lives in)")
    ap.add_argument("--prefix", default=None, help="path of the tree inside the repository (default: detected)")
    ap.add_argument("--project", default=C.DEFAULT_PROJECT)
    ap.add_argument("--version", default=DEFAULT_VERSION, help="tag prefix: <version>-<first 8 of the commit>")
    ap.add_argument("--timeout-seconds", type=int, default=DEFAULT_TIMEOUT_SECONDS)
    ap.add_argument("--source-date-epoch", type=int, default=None, help="override release-manifest.json source_date_epoch")
    args = ap.parse_args(argv)
    try:
        repo = C.Repo(args.repo or C.default_repo_path())
        record = stage(repo, args.commit, args.out, prefix=args.prefix, project=args.project, version=args.version,
                       timeout=args.timeout_seconds, source_date_epoch=args.source_date_epoch)
    except C.StageError as exc:
        print(f"{TOOL}: {exc}", file=sys.stderr)
        return 2
    print(f"{TOOL}: staged {record['commit']} into {args.out}")
    print(f"  runtime {record['runtime']['id']}: vLLM {record['runtime']['vllm']}, transformers {record['runtime']['transformers']}, FlashInfer {record['runtime']['flashinfer']}")
    print(f"  context.tar {record['context_tar_sha256']}")
    print(f"  image {record['image_tag']} on {record['base_image']}")
    print(f"  next: python3 -I {Path(__file__).resolve().parent / 'verify_stage.py'} {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
