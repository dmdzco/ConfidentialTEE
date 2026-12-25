#!/usr/bin/env python3
"""Stage the reproducible Cloud Build context of the key-broker image from ONE commit, with worker digests baked in.

    python3 -I stage_key_broker.py --commit <C> --worker-digests sha256:<new>[,sha256:<old>] --out <dir> --roots <roots-v1.json>

Packs all COPY-selected git objects + `macapp/Resources/TEE/roots-v1.json` (at the default `BROKER_ROOTS_PATH`,
so BuildKit COPY history matches outsider `repro_build.py --role key-broker` byte for byte) into a deterministic
USTAR `context.tar`, and emits pinned-BuildKit build/smoke/push steps. Verify with verify_stage.py before submitting.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _stage_common as C  # noqa: E402

TOOL = "stage_key_broker.py"
ROLE = "key-broker"
IMAGE_NAME = "key-broker"
DEFAULT_VERSION = "v19"
DEFAULT_TIMEOUT_SECONDS = 1200
ROOTS_DEST = "/opt/threadline/trust/roots-v1.json"
REMOVED_PARTS = ("/opt/threadline/tee/key_broker/tests/", "/opt/threadline/tee/key_broker/baked_trust/")
OPTIONAL_ARGS = ("TL_BROKER_POOL_WORKER_DIGESTS", "TL_POOL_GENERATION_MAX_TENANTS")
BUILD_FILE = "build_key_broker.sh"
SMOKE_FILE = "smoke_key_broker.py"
PUSH_FILE = "push_key_broker.sh"


def smoke_script(expected: dict[str, str], roots_sha: str, mt_digests: str, pool_digests: str) -> str:
    lines = [
        "import hashlib, os",
        "from pathlib import Path",
        "",
        "assert os.geteuid() == 10001 and os.getegid() == 10001, (os.geteuid(), os.getegid())",
        C.smoke_expected_block(expected).rstrip("\n"),
        "for path, digest in sorted(EXPECTED.items()):",
        "    actual = hashlib.sha256(Path(path).read_bytes()).hexdigest()",
        "    assert actual == digest, (path, actual, digest)",
        f"ROOTS_SHA256 = {roots_sha!r}",
        f"roots = Path({ROOTS_DEST!r})",
        "assert hashlib.sha256(roots.read_bytes()).hexdigest() == ROOTS_SHA256",
        f"MT_DIGESTS = {mt_digests!r}",
        "assert os.environ['TL_BROKER_MT_WORKER_DIGESTS'] == MT_DIGESTS, os.environ['TL_BROKER_MT_WORKER_DIGESTS']",
        f"POOL_DIGESTS = {pool_digests!r}",
        "assert os.environ.get('TL_BROKER_POOL_WORKER_DIGESTS', '') == POOL_DIGESTS",
        "assert not Path('/opt/threadline/tee/shared/threadline_tee').exists()",
        "import key_broker.app as kb_app",
        "app = kb_app.create_app_from_env()",
        "assert len(app.routes) >= 6, len(app.routes)",
        "print('KEY_BROKER_STAGE_SMOKE_OK', {'files': len(EXPECTED), 'routes': len(app.routes), 'mt_digests': MT_DIGESTS})",
    ]
    return "\n".join(lines) + "\n"


def stage(repo: C.Repo, commit_arg: str, out: Path, roots: Path, worker_digests: str | None = None, *,
          pool_digests: str | None = None, pool_max_tenants: str | None = None,
          prefix: str | None = None, project: str = C.DEFAULT_PROJECT,
          version: str = DEFAULT_VERSION, timeout: int = DEFAULT_TIMEOUT_SECONDS,
          roots_sha256: str = C.PRODUCTION_ROOTS_SHA256,
          source_date_epoch: int | None = None) -> dict:
    commit = repo.resolve_commit(commit_arg)
    prefix = repo.detect_prefix(commit) if prefix is None else prefix
    roots_bytes = C.read_roots(roots, roots_sha256)

    files = repo.tree(commit, prefix)
    for need in (C.BROKER_DOCKERFILE, C.DOCKERIGNORE, C.RELEASE_MANIFEST_PATH):
        if need not in files:
            raise C.StageError(f"{need} is not in commit {commit[:8]}")
    manifest = C.read_release_manifest(repo, commit, prefix, files)
    manifest_broker = C.read_broker_build_args(manifest)
    epoch = manifest["source_date_epoch"] if source_date_epoch is None else int(source_date_epoch)
    if epoch <= 0:
        raise C.StageError(f"source_date_epoch must be positive, got {epoch}")

    # Default broker build arguments from release-manifest.json so Cloud Build and outsider `repro_build.py`
    # produce byte-identical OCI layers & history. Production builds refuse disagreements with non-empty manifest pins.
    resolved_mt = manifest_broker.get("TL_BROKER_MT_WORKER_DIGESTS", "") if worker_digests is None else worker_digests
    resolved_pool = manifest_broker.get("TL_BROKER_POOL_WORKER_DIGESTS", "") if pool_digests is None else pool_digests
    resolved_pool_max = manifest_broker.get("TL_POOL_GENERATION_MAX_TENANTS", "") if pool_max_tenants is None else pool_max_tenants
    mt_list = C.digest_list(resolved_mt, "--worker-digests")
    pool_list = C.digest_list(resolved_pool, "--pool-worker-digests", allow_empty=True)
    if not resolved_pool_max.isdigit() or int(resolved_pool_max) < 1:
        raise C.StageError(f"--pool-max-tenants must be a positive integer, got {resolved_pool_max!r}")
    if roots_sha256 == C.PRODUCTION_ROOTS_SHA256:
        for arg_name, actual_val in (
            ("TL_BROKER_MT_WORKER_DIGESTS", ",".join(mt_list)),
            ("TL_BROKER_POOL_WORKER_DIGESTS", ",".join(pool_list)),
            ("TL_POOL_GENERATION_MAX_TENANTS", resolved_pool_max),
        ):
            pinned = manifest_broker.get(arg_name, "")
            if pinned and actual_val != pinned:
                raise C.StageError(
                    f"{arg_name}={actual_val!r} disagrees with {C.RELEASE_MANIFEST_PATH} broker_build_args ({pinned!r}); "
                    "update release-manifest.json so Cloud Build and outsider repro_build.py stay byte-identical"
                )

    dockerfile_bytes = repo.file(commit, prefix, C.BROKER_DOCKERFILE)
    dockerfile = dockerfile_bytes.decode("utf-8")
    C.require_reproducible_dockerfile(dockerfile, manifest, ROLE)
    ignore = C.Dockerignore(repo.file(commit, prefix, C.DOCKERIGNORE).decode("utf-8"))
    instrs = C.parse_dockerfile(dockerfile)
    values = C.arg_defaults(instrs)
    for required in ("BROKER_ROOTS_PATH", "TL_BROKER_MT_WORKER_DIGESTS"):
        if required not in values:
            raise C.StageError(f"the Dockerfile at {commit[:8]} declares no ARG {required}")
    if values.get("BROKER_ROOTS_PATH") != C.ROOTS_CONTEXT_PATH:
        raise C.StageError(f"Dockerfile BROKER_ROOTS_PATH default must be {C.ROOTS_CONTEXT_PATH!r}, got {values.get('BROKER_ROOTS_PATH')!r}")
    given = {"TL_BROKER_POOL_WORKER_DIGESTS": ",".join(pool_list), "TL_POOL_GENERATION_MAX_TENANTS": resolved_pool_max}
    for name, value in given.items():
        if value and name not in values:
            raise C.StageError(f"{name} was given but the Dockerfile at {commit[:8]} declares no such ARG")
    C.require_text(dockerfile, "rm -rf /opt/threadline/tee/key_broker/tests /opt/threadline/tee/key_broker/baked_trust",
                   "the smoke step skips what this line removes")

    ops = C.context_ops(instrs, values, files, ignore, frozenset({C.ROOTS_CONTEXT_PATH}))
    externals = [op for op in ops if op.external]
    if len(externals) != 1 or externals[0].dest != ROOTS_DEST:
        raise C.StageError(f"expected one COPY of the roots to {ROOTS_DEST}")
    members = sorted({src for op in ops for src, _ in op.pairs})
    C.require_regular(files, members)
    for m in members:
        if C.forbidden_context_member(m):
            raise C.StageError(f"{m} is forbidden in the key-broker build context")

    all_paths = sorted(set(members) | {C.BROKER_DOCKERFILE})
    blobs = repo.blobs(files[m][1] for m in all_paths)
    blobs_by_path = {m: blobs[files[m][1]] for m in all_paths}

    out = C.prepare_out_dir(out)
    tar_members: dict[str, tuple[int, bytes]] = {
        m: (C.canonical_mode(files[m][0]), blobs_by_path[m]) for m in members
    }
    tar_members[C.BROKER_DOCKERFILE] = (0o644, dockerfile_bytes)
    tar_members[C.ROOTS_CONTEXT_PATH] = (0o644, roots_bytes)
    ctx_tar = C.deterministic_context_tar(tar_members, epoch)
    (out / C.CONTEXT_TAR).write_bytes(ctx_tar)
    (out / C.CONTEXT_TAR).chmod(0o644)

    tag = f"{C.registry(project)}/{IMAGE_NAME}:{version}-{C.short(commit)}"
    build_args = {"TL_BROKER_MT_WORKER_DIGESTS": ",".join(mt_list)}
    for name in OPTIONAL_ARGS:
        if name in values:
            build_args[name] = given[name]

    build_sh = C.render_build_script(
        role=ROLE,
        buildkit_image=manifest["buildkit_image"],
        dockerfile_in_tar=C.BROKER_DOCKERFILE,
        source_date_epoch=epoch,
        build_args=build_args,
    )
    push_sh = C.render_push_script(
        tag=tag,
        dockerfile_in_tar=C.BROKER_DOCKERFILE,
        source_date_epoch=epoch,
        build_args=build_args,
    )
    expected = C.installed_digests(ops, blobs_by_path, {ROOTS_DEST: C.sha256_bytes(roots_bytes)}, skip_parts=REMOVED_PARTS)
    C.write_script_file(out, BUILD_FILE, build_sh, mode=0o755)
    C.write_smoke_script(out, SMOKE_FILE, smoke_script(expected, C.sha256_bytes(roots_bytes), ",".join(mt_list), ",".join(pool_list)))
    C.write_script_file(out, PUSH_FILE, push_sh, mode=0o755)
    doc = C.repro_cloudbuild_doc(
        role=ROLE,
        build_script=BUILD_FILE,
        smoke_script_name=SMOKE_FILE,
        push_script=PUSH_FILE,
        project=project,
        timeout=timeout,
        smoke_env=("TL_BROKER_HARDEN=0",),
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
        "image_tag": tag, "dockerfile": C.BROKER_DOCKERFILE, "roots_context_path": C.ROOTS_CONTEXT_PATH,
        "worker_digests": mt_list, "pool_worker_digests": pool_list, "pool_max_tenants": resolved_pool_max,
        "declared_args": sorted(values),
        "roots_sha256_expected": roots_sha256, "roots_sha256": C.sha256_bytes(roots_bytes),
        "context_tar_sha256": C.sha256_bytes(ctx_tar),
        "files": C.git_listing_for(files, blobs, all_paths),
        "context_files": C.context_listing(out),
    }
    C.write_json(out / "build-record.json", record)
    return record


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--commit", required=True)
    ap.add_argument("--worker-digests", default=None, help="comma-separated sha256:<64 hex> worker digests (defaults to release-manifest.json)")
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--roots", required=True, type=Path)
    ap.add_argument("--pool-worker-digests", default=None, help="defaults to release-manifest.json broker_build_args")
    ap.add_argument("--pool-max-tenants", default=None, help="defaults to release-manifest.json broker_build_args")
    ap.add_argument("--repo", type=Path, default=None)
    ap.add_argument("--prefix", default=None, help="path of the tree inside the repository (default: detected)")
    ap.add_argument("--project", default=C.DEFAULT_PROJECT)
    ap.add_argument("--version", default=DEFAULT_VERSION)
    ap.add_argument("--timeout-seconds", type=int, default=DEFAULT_TIMEOUT_SECONDS)
    ap.add_argument("--roots-sha256", default=C.PRODUCTION_ROOTS_SHA256)
    ap.add_argument("--source-date-epoch", type=int, default=None)
    args = ap.parse_args(argv)
    try:
        repo = C.Repo(args.repo or C.default_repo_path())
        record = stage(repo, args.commit, args.out, args.roots, args.worker_digests, pool_digests=args.pool_worker_digests,
                       pool_max_tenants=args.pool_max_tenants, prefix=args.prefix, project=args.project, version=args.version,
                       timeout=args.timeout_seconds, roots_sha256=args.roots_sha256, source_date_epoch=args.source_date_epoch)
    except C.StageError as exc:
        print(f"{TOOL}: {exc}", file=sys.stderr)
        return 2
    print(f"{TOOL}: staged {record['commit']} into {args.out}")
    print(f"  context.tar {record['context_tar_sha256']} ({len(record['files'])} files + roots-v1.json {record['roots_sha256']})")
    print(f"  baked worker digests: {','.join(record['worker_digests'])}")
    print(f"  image {record['image_tag']}")
    print(f"  next: python3 -I {Path(__file__).resolve().parent / 'verify_stage.py'} {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
