# Confidential H100 Worker (`tee/gen_perimeter/`)

This code runs in a Google Confidential Space VM with Intel TDX and an NVIDIA H100 in Confidential Computing mode (`a3-highgpu-1g`). It gets keys for a job, runs the closed extraction code in a jail, and seals the results.

The container starts `python3 -m gen_perimeter.runner`. It refuses single-user direct jobs and runs only as a brokered batch worker or a shared-pool worker. [ARCHITECTURE.md](../../ARCHITECTURE.md) follows a job through these modules.

| Module | Role |
|---|---|
| `runner.py` | Entry point |
| `batch_supervisor.py` | Supervises the model server and jobs, attests to the broker, handles keys, and freezes other processes while it does |
| `artifact_loader.py`, `closed-pins.json` | Download the closed code archive (`closed-code/<sha256>.tar`, kept unopened) and raw per-file weights (`files-v1`, `weights/<sha256>`, no unjailed tar parser) into `/opt/tl-artifacts`, verifying exact size and SHA-256 before any user's keys are requested. |
| `model_files.py` | Allows only `.safetensors` files and 13 pinned public Qwen files in the model's base folder. Four of the public files are Python code that vLLM runs. |
| `serving.py`, `vllm_launcher.py`, `cache_probe.py` | Model server settings, start-up test and prompt cache check |
| `decryptor.py` | Decrypts a job's input |
| `box.py` | Enters the jail, then checks, unpacks and runs the closed code |
| `page.py` | Deletes any page that the closed code left and draws a new one with `tee/dial_render/`, in a jail with no connections |
| `sealer.py`, `provenance.py` | Encrypt the results, seal their keys to the Mac and sign the manifest |
| `protocol.py` | Names and formats of the inputs and results |
| `c7_canary_harness.py` | Tests that one user's data does not appear in another user's results |

The jails and the model proxy are in [`tee_platform/src/tee_platform/perimeter/`](../../tee_platform/src/tee_platform/perimeter/).

## Limits

- Up to four people's jobs share this machine and its prompt cache.
- Two hostile jobs on one machine could signal each other through timing.
- The size, timing and success of a job are visible outside the VM.
- The model server sees every prompt in plain text. It has no network route out, but if it were compromised it could stop another job or mix one person's text into another person's answers.

[SECURITY.md](../../SECURITY.md) explains these and has the full threat model.
