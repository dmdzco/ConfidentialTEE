#!/usr/bin/env python3
"""Stage the reproducible Cloud Build context of the public Qwen4 TEE worker image from ONE commit.

    python3 -I stage_worker.py --commit <C> --out <dir> --roots <roots-v1.json> [--runtime-image <ref>]

Builds the exact repository `tee/infra/gcp/images/Dockerfile.tee-gen-qwen4` FROM the shared Qwen 4 runtime image
(`qwen4_runtime.runtime_image_ref()` by default, or `--runtime-image` for beta). Contains ZERO closed extraction
wheels, ZERO closed modules, and ZERO baked weights: closed code and weights are hash-pinned in
`tee/gen_perimeter/closed-pins.json` (baked at `/opt/threadline/closed-pins.json`) and fetched/verified at boot.

Packs all public COPY-selected git objects + `macapp/Resources/TEE/roots-v1.json` into a deterministic USTAR
`context.tar` (matching `repro_build.py --role worker` byte for byte) and runs pinned BuildKit build -> smoke -> push.
Verify with verify_stage.py before submitting. Standard library only.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _stage_common as C  # noqa: E402

TOOL = "stage_worker.py"
ROLE = "worker"
IMAGE_NAME = "tee-gen-qwen4-multilora"
DEFAULT_VERSION = "v17"
DEFAULT_TIMEOUT_SECONDS = 1800
MACHINE_TYPE = "E2_HIGHCPU_32"
DISK_GB = "200"
BUILD_FILE = "build_worker.sh"
SMOKE_FILE = "smoke_worker.py"
PUSH_FILE = "push_worker.sh"
ROOTS_DEST = "/opt/threadline/roots-v1.json"
CLOSED_PINS_DEST = "/opt/threadline/closed-pins.json"
# Everything the worker Dockerfile puts in these folders of the image, and nothing else.
IMAGE_LAYOUT = {
    "/app/tee_platform/src": ["tee_platform"],
    "/opt/threadline": ["closed-pins.json", "dial_render", "perimeter-deps", "roots-v1.json", "tee"],
    "/opt/threadline/dial_render": ["dial_pkg"],
    "/opt/threadline/tee": ["gen_perimeter", "key_broker", "verify"],
    "/opt/threadline/tee/key_broker": ["__init__.py", "protocol.py"],
}


def smoke_script(expected: dict[str, str], roots_sha: str, closed_pins_sha: str, weights_hash: str) -> str:
    lines = [
        "import hashlib, importlib.util, json, os",
        "from pathlib import Path",
        "",
        "assert os.geteuid() == 10001 and os.getegid() == 10001, (os.geteuid(), os.getegid())",
        # Assert the shared runtime pins (vLLM, transformers, FlashInfer sm90a, frontend env).
        *C.RUNTIME.smoke_lines(),
        C.smoke_expected_block(expected).rstrip("\n"),
        "for path, digest in sorted(EXPECTED.items()):",
        "    actual = hashlib.sha256(Path(path).read_bytes()).hexdigest()",
        "    assert actual == digest, (path, actual, digest)",
        f"ROOTS_SHA256 = {roots_sha!r}",
        f"roots = Path({ROOTS_DEST!r})",
        "assert roots.is_file() and hashlib.sha256(roots.read_bytes()).hexdigest() == ROOTS_SHA256",
        f"CLOSED_PINS_SHA256 = {closed_pins_sha!r}",
        f"pins_path = Path({CLOSED_PINS_DEST!r})",
        "assert pins_path.is_file() and hashlib.sha256(pins_path.read_bytes()).hexdigest() == CLOSED_PINS_SHA256",
        "pins = json.loads(pins_path.read_text(encoding='utf-8'))",
        f"WEIGHTS_HASH = {weights_hash!r}",
        "assert pins.get('schema') == 'threadline-closed-pins-v1' and pins.get('weights_hash') == WEIGHTS_HASH, pins",
        "import gen_perimeter.runner",
        "import gen_perimeter.batch_supervisor",
        "import gen_perimeter.box",
        "import gen_perimeter.page",
        "from tee.verify import release_sign, trust_bundle",
        "from dial_pkg.dial_explorer import render_dial_html",
        "assert callable(render_dial_html)",
        # Public-only worker invariants: the closed package is not importable, and the image holds the public layout only.
        "assert importlib.util.find_spec('closed_box') is None, 'closed code is importable in the public worker image'",
        f"LAYOUT = {IMAGE_LAYOUT!r}",
        "for folder, names in sorted(LAYOUT.items()):",
        "    assert sorted(os.listdir(folder)) == names, (folder, sorted(os.listdir(folder)))",
        f"PUBLIC_GEN_PERIMETER = {sorted(C.PUBLIC_GEN_PERIMETER_FILES | {'closed-pins.json'})!r}",
        "unexpected = sorted(set(os.listdir('/opt/threadline/tee/gen_perimeter')) - set(PUBLIC_GEN_PERIMETER))",
        "assert not unexpected, ('unexpected file in the public worker image', unexpected)",
        "print('WORKER_STAGE_SMOKE_OK', {'files': len(EXPECTED), 'weights_hash': WEIGHTS_HASH})",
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


def stage(repo: C.Repo, commit_arg: str, out: Path, roots: Path, *,
          runtime_image: str | None = None,
          prefix: str | None = None, project: str = C.DEFAULT_PROJECT, version: str = DEFAULT_VERSION,
          timeout: int = DEFAULT_TIMEOUT_SECONDS,
          roots_sha256: str = C.PRODUCTION_ROOTS_SHA256,
          source_date_epoch: int | None = None) -> dict:
    if runtime_image is None:
        try:
            runtime_ref = C.RUNTIME.runtime_image_ref()
        except C.RUNTIME.RuntimeNotBuilt as exc:
            raise C.StageError(str(exc)) from None
    else:
        runtime_ref = runtime_image
        if "@" not in runtime_ref or not C.SHA256_REF.match(runtime_ref.split("@", 1)[1]):
            raise C.StageError(f"--runtime-image must be pinned with @sha256:<64 hex>, got {runtime_ref!r}")

    commit = repo.resolve_commit(commit_arg)

    prefix = repo.detect_prefix(commit) if prefix is None else prefix
    commit_time = repo.commit_time(commit)
    roots_bytes = C.read_roots(roots, roots_sha256)
    files = repo.tree(commit, prefix)
    for need in (C.WORKER_DOCKERFILE, C.DOCKERIGNORE, C.RELEASE_MANIFEST_PATH, C.CLOSED_PINS_PATH):
        if need not in files:
            raise C.StageError(f"{need} is not in commit {commit[:8]}")

    manifest = C.read_release_manifest(repo, commit, prefix, files)
    epoch = manifest["source_date_epoch"] if source_date_epoch is None else int(source_date_epoch)
    if epoch <= 0:
        raise C.StageError(f"source_date_epoch must be positive, got {epoch}")
    closed_pins, closed_pins_bytes = C.read_closed_pins(repo, commit, prefix, files)

    dockerfile_bytes = repo.file(commit, prefix, C.WORKER_DOCKERFILE)
    dockerfile = dockerfile_bytes.decode("utf-8")
    C.require_reproducible_dockerfile(dockerfile, manifest, ROLE)
    C.require_text(dockerfile, "ARG QWEN4_RUNTIME_IMAGE", "the worker builds FROM the one shared runtime")
    C.require_text(dockerfile, "FROM ${QWEN4_RUNTIME_IMAGE} AS teegen-qwen4", "the worker builds FROM QWEN4_RUNTIME_IMAGE")
    C.require_text(dockerfile, f"ARG BROKER_ROOTS_PATH={C.ROOTS_CONTEXT_PATH}", "the worker defaults BROKER_ROOTS_PATH to the public roots path")
    C.require_text(dockerfile, f"TEEGEN_RUNTIME_MANIFEST={CLOSED_PINS_DEST}", "the worker binds TEEGEN_RUNTIME_MANIFEST to closed-pins.json")
    C.require_text(dockerfile, f"COPY {C.CLOSED_PINS_PATH} {CLOSED_PINS_DEST}", "the worker bakes closed-pins.json")

    ignore = C.Dockerignore(repo.file(commit, prefix, C.DOCKERIGNORE).decode("utf-8"))
    instrs = C.parse_dockerfile(dockerfile)
    values = C.arg_defaults(instrs)
    if values.get("TL_RUN_AS") != "10001:10001":
        raise C.StageError(f"the Dockerfile's TL_RUN_AS is {values.get('TL_RUN_AS')!r}, expected 10001:10001")

    ops = C.context_ops(instrs, values, files, ignore, frozenset({C.ROOTS_CONTEXT_PATH}))
    externals = [op for op in ops if op.external]
    if len(externals) != 1 or externals[0].dest != ROOTS_DEST:
        raise C.StageError(f"expected one COPY of the roots to {ROOTS_DEST}")

    members = sorted({src for op in ops for src, _ in op.pairs})
    C.require_regular(files, members)
    for m in members:
        if C.forbidden_context_member(m):
            raise C.StageError(f"{m} is not a public file (closed, test, cache, wheel and README files never enter the public worker context)")

    all_paths = sorted(set(members) | {C.WORKER_DOCKERFILE})
    blobs = repo.blobs(files[m][1] for m in all_paths)
    blobs_by_path = {m: blobs[files[m][1]] for m in all_paths}

    out = C.prepare_out_dir(out)

    tar_members: dict[str, tuple[int, bytes]] = {
        m: (C.canonical_mode(files[m][0]), blobs_by_path[m]) for m in members
    }
    tar_members[C.WORKER_DOCKERFILE] = (0o644, dockerfile_bytes)
    tar_members[C.ROOTS_CONTEXT_PATH] = (0o644, roots_bytes)
    ctx_tar = C.deterministic_context_tar(tar_members, epoch)
    (out / C.CONTEXT_TAR).write_bytes(ctx_tar)
    (out / C.CONTEXT_TAR).chmod(0o644)

    tag = f"{C.registry(project)}/{IMAGE_NAME}:{version}-{C.short(commit)}"
    build_args = {"QWEN4_RUNTIME_IMAGE": runtime_ref}
    build_sh = C.render_build_script(
        role=ROLE,
        buildkit_image=manifest["buildkit_image"],
        dockerfile_in_tar=C.WORKER_DOCKERFILE,
        source_date_epoch=epoch,
        build_args=build_args,
    )
    push_sh = C.render_push_script(
        tag=tag,
        dockerfile_in_tar=C.WORKER_DOCKERFILE,
        source_date_epoch=epoch,
        build_args=build_args,
    )
    expected = C.installed_digests(ops, blobs_by_path, {ROOTS_DEST: C.sha256_bytes(roots_bytes)})
    C.write_script_file(out, BUILD_FILE, build_sh, mode=0o755)
    C.write_smoke_script(
        out,
        SMOKE_FILE,
        smoke_script(expected, C.sha256_bytes(roots_bytes), C.sha256_bytes(closed_pins_bytes), closed_pins["weights_hash"]),
    )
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
        "dockerfile": C.WORKER_DOCKERFILE,
        "runtime_image": runtime_ref,
        "image_tag": tag,
        "weights_hash": closed_pins["weights_hash"],
        "closed_pins_sha256": C.sha256_bytes(closed_pins_bytes),
        "runtime": {"id": C.RUNTIME.RUNTIME_ID, "vllm": C.RUNTIME.VLLM_VERSION, "transformers": C.RUNTIME.TRANSFORMERS_VERSION,
                    "flashinfer": C.RUNTIME.FLASHINFER_VERSION, "env": dict(C.RUNTIME.RUNTIME_ENV)},
        "roots_sha256_expected": roots_sha256,
        "roots_sha256": C.sha256_bytes(roots_bytes),
        "context_tar_sha256": C.sha256_bytes(ctx_tar),
        "files": C.git_listing_for(files, blobs, all_paths),
        "context_files": C.context_listing(out),
    }
    C.write_json(out / "build-record.json", record)
    return record


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--commit", required=True, help="the commit every file comes from (any rev; recorded as 40 hex)")
    ap.add_argument("--out", required=True, type=Path, help="a new, empty folder outside every git work tree")
    ap.add_argument("--roots", required=True, type=Path, help="the roots-v1.json to bake (its sha256 is checked)")
    ap.add_argument("--runtime-image", default=None, help="digest-pinned qwen4-runtime image ref (default: qwen4_runtime.runtime_image_ref())")
    ap.add_argument("--repo", type=Path, default=None, help="git repository to read (default: the one this script lives in)")
    ap.add_argument("--prefix", default=None, help="path of the tree inside the repository (default: detected)")
    ap.add_argument("--project", default=C.DEFAULT_PROJECT)
    ap.add_argument("--version", default=DEFAULT_VERSION, help="tag prefix: <version>-<first 8 of the commit>")
    ap.add_argument("--timeout-seconds", type=int, default=DEFAULT_TIMEOUT_SECONDS)
    ap.add_argument("--roots-sha256", default=C.PRODUCTION_ROOTS_SHA256, help="the hash --roots must have (the production pin; change only in tests/beta)")
    ap.add_argument("--source-date-epoch", type=int, default=None, help="override release-manifest.json source_date_epoch")
    args = ap.parse_args(argv)
    try:
        repo = C.Repo(args.repo or C.default_repo_path())
        record = stage(repo, args.commit, args.out, args.roots, runtime_image=args.runtime_image, prefix=args.prefix,
                       project=args.project, version=args.version, timeout=args.timeout_seconds,
                       roots_sha256=args.roots_sha256, source_date_epoch=args.source_date_epoch)
    except C.StageError as exc:
        print(f"{TOOL}: {exc}", file=sys.stderr)
        return 2
    print(f"{TOOL}: staged {record['commit']} into {args.out}")
    print(f"  context.tar {record['context_tar_sha256']} ({len(record['files'])} repo files + roots-v1.json)")
    print(f"  closed-pins.json {record['closed_pins_sha256']} (weights {record['weights_hash'][:19]}...)")
    print(f"  roots-v1.json {record['roots_sha256']}")
    print(f"  image {record['image_tag']} on runtime {record['runtime_image']}")
    print(f"  next: python3 -I {Path(__file__).resolve().parent / 'verify_stage.py'} {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
