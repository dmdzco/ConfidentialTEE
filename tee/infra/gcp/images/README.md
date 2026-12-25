# Reproducible Container Images (`tee/infra/gcp/images/`)

Dockerfiles, hash-locked dependencies and the build script for the container images. No image contains the closed extraction code or the model weights. The worker image contains their hashes.

| Role | Dockerfile | Built from |
|---|---|---|
| `runtime` | `Dockerfile.qwen4-runtime` | `docker.io/vllm/vllm-openai@sha256:63a160daa7b2c7eac713d2097c6d84d52d4ccf9a935788acdd610a563d39d286` and `requirements.qwen4-runtime.lock` |
| `worker` | `Dockerfile.tee-gen-qwen4` | The `runtime` image, `requirements.inference.lock`, the worker code, `closed-pins.json` and `roots-v1.json` |
| `key-broker` | `Dockerfile.key-broker` | `python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b`, `tee/key_broker/requirements.lock` and `roots-v1.json` |
| `scheduler` | `../../../scheduler/Dockerfile` | The same Python image and `tee/scheduler/requirements.lock` |

`release-manifest.json` pins BuildKit, the Dockerfile frontend, `SOURCE_DATE_EPOCH` and the build arguments.

## Rebuild an Image

From the repository root, with Docker and `buildx`:

```bash
python3 tee/infra/gcp/images/repro_build.py --role worker --verify-against macapp/Resources/TEE/signed-policy.json
python3 tee/infra/gcp/images/repro_build.py --role key-broker --verify-against macapp/Resources/TEE/signed-broker-release.json
python3 tee/infra/gcp/images/repro_build.py --role scheduler
```

The build fails if the digest is not in the signed file.

- `--roots <path>` uses another copy of `roots-v1.json`. Its place in the build context stays the same.
- The broker image also contains the digests of the workers that it accepts for shared jobs. Its digest matches only if `broker_build_args` in `release-manifest.json`, or `--build-arg`, has the values of that release.
- The scheduler is not trusted, so no signed file lists its digest.

See [VERIFICATION.md](../../../../VERIFICATION.md#2-rebuild-the-images) for the details, and [`release/`](release/README.md) for the staging scripts.
