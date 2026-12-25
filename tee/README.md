# `tee/`: Confidential Graph-Build Perimeter

Open-source server, broker, scheduler, verification, and infrastructure code for Backstory Private's confidential graph build. See the repository root [README.md](../README.md), [ARCHITECTURE.md](../ARCHITECTURE.md), [SECURITY.md](../SECURITY.md), and [VERIFICATION.md](../VERIFICATION.md) for the end-to-end trust model and disclosures.

| Path | Role |
|---|---|
| [`gen_perimeter/`](gen_perimeter/README.md) | Confidential H100 worker supervisor, boot artifact verifier (`artifact_loader.py`, `closed-pins.json`), Qwen 4 public file pin (`model_files.py`), boxed extraction runner (`box.py`), jailed graph page renderer (`page.py`), and sealer |
| [`dial_render/`](dial_render/README.md) | Standalone offline CSP-locked Dial graph HTML renderer (`dial_explorer.py`, `dial_explorer_ui.py`) |
| [`key_broker/`](key_broker/README.md) | Always-on CPU-only Intel TDX Key Broker (`c3-standard-4`, RAM-only grants, zero KMS) |
| [`scheduler/`](scheduler/README.md) | Untrusted Cloud Run scheduler managing ciphertext uploads and warm-pool H100 VMs |
| [`verify/`](verify/README.md) | Offline release-policy & Rekor verifier, YubiKey PIV signing ceremony CLI, and Terraform/IAM policy auditor |
| [`infra/gcp/`](infra/gcp/README.md) | Reproducible OCI Dockerfiles, `repro_build.py`, and Terraform stacks (`tee_gen`, `key_broker`) |
| [`examples/tiny_demo/`](examples/tiny_demo/README.md) | Self-contained tiny-LLM + stdlib end-to-end demo/smoke harness (demo only; production pins Qwen 4) |
| [`shared/`](shared/README.md) | Minimal Google Confidential Space claim verifier (`gcp.py`) imported by `verify/` |

The worker supervisor shares its crypto, hardening, Linux jails (`jail.py`, `server_jail.py`), `ModelLink`, `JobScopedVLLMProxy`, and `GlobalFairQueue` with [`tee_platform/`](../tee_platform/README.md).
