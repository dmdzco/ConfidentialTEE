# Release Staging Scripts (`tee/infra/gcp/images/release/`)

We use these scripts to prepare the build contexts for release builds. To check a digest yourself, you do not need them: use `../repro_build.py`, as described in [VERIFICATION.md](../../../../../VERIFICATION.md#2-rebuild-the-images).

- `stage_runtime.py`, `stage_worker.py`, `stage_key_broker.py` and `stage_scheduler.py` read the files of one git commit, never uncommitted changes, and write a deterministic `context.tar`. They also write the pinned BuildKit settings and a smoke test. The worker and broker scripts take `--roots <path>` for `roots-v1.json`.
- The smoke test runs in the built image without network access and compares the installed files with their expected SHA-256.
- `verify_stage.py` checks a staged folder against the git commit. It shares no code with the staging scripts.

All of them use only the Python standard library. The output folder must be outside any git repository.
