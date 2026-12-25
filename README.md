# Backstory Confidential TEE Perimeter

Backstory Private turns your message history into a personal knowledge graph. The work runs in a confidential virtual machine (Intel TDX with an NVIDIA H100 in Confidential Computing mode). This repository has the code around that work: the Mac verification and encryption library, the key broker, the scheduler, the worker supervisor and its Linux jails, the graph page renderer, the Terraform, and the reproducible container builds.

Our extraction code and fine-tuned model weights stay **closed**. The point of this repository is to let you check how they are contained during a build, without having to trust what they do there. What they write into your graph is a different matter, because the app uploads a copy of it (see below).

## Limits to Know First

1. **Shared machine and shared prompt cache.** Up to four people's jobs run at once on one H100, in one model server that keeps one prefix (KV) cache for all of them. Shared execution is mandatory today (solo runs are refused), and each job's `telemetry.json` includes aggregate cache counters as well as timing.
2. **Hostile jobs could signal each other.** Two hostile jobs on one machine could pass information through timing. We do not close this channel.
3. **Size, timing and success are visible.** The operator can see the size of uploads and results, how long a job takes, and whether it succeeds.
4. **The model server sees every prompt in plain text.** It has no network route out. But it runs under the same Linux user ID (UID) as the other jobs, so if it were compromised it could stop another job on the same machine, or put one person's text into another person's answers.

You also have to trust some things that this repository cannot prove:

- **Hardware and cloud:** Intel TDX, NVIDIA H100 Confidential Computing, and Google Confidential Space. Google also mediates the GPU claims in the attestation token.
- **One signing key:** today a single YubiKey, held by Backstory's founder, can approve a new worker image. Approvals record the policy's SHA-256 in the public Sigstore Rekor log with a one-time upload key, which timestamps the hash without attributing it to the root key. We plan to move to several custodians.
- **The Mac app:** this repository has its security library, not the whole app, and the app's build is not reproducible.
- **The account server:** after every build and background update, the Mac app automatically uploads a copy of your finished graph to it. No setting turns this off. It is a normal server outside the confidential VM, and we can read the graph there. The copy has no table of raw messages, but the closed code writes its text and could hide message text in it.

No independent security firm has reviewed this yet. [SECURITY.md](SECURITY.md) has the full threat model, limits and test status.

## What Is Open and What Is Closed

| Part | Status | What you can check |
|---|---|---|
| Mac verification and encryption library (`macapp/Sources/ThreadlineTEECore/`) | Open | Read it and run its tests. You cannot reproduce the shipped app from it. |
| Key Broker (`tee/key_broker/`) | Open | Rebuild the image and compare its digest with the signed broker release |
| Worker supervisor, jails and model proxy (`tee/gen_perimeter/`, `tee_platform/`) | Open | Rebuild the image and compare its digest with the signed worker policy. Run the escape tests. |
| Scheduler (`tee/scheduler/`) | Open, not trusted | Read what it receives. It has no decryption keys. |
| Graph page renderer ([tee/dial_render/](tee/dial_render/README.md)) | Open | Read it and run its offline tests |
| Base images, packages, Qwen tokenizer and config files | Public, pinned by hash | Compare the pins with the public originals |
| Extraction code (`closed-code.tar`) | **Closed**, pinned by hash | Its SHA-256 is in the attested image. It is unpacked and run only inside `jail.py`. |
| Fine-tuned weights (`.safetensors`) | **Closed**, pinned by hash | Their hash is in the attested image and the signed policy. They are loaded only inside `server_jail.py`. |

A release is verified only if you can rebuild its images from this source and get the digests in its signed files. See [VERIFICATION.md](VERIFICATION.md).

## How It Works

```text
 Mac (ThreadlineTEECore)
  │  1. Verify the broker's attestation, its signed release and the Rekor proofs
  │  2. Encrypt the messages; seal the keys to the broker
  ▼
 Scheduler (Cloud Run, not trusted): ciphertext and metadata, no keys
  │
  ├──► Key Broker (Intel TDX): holds sealed grants in memory
  │      3. Verify the worker's TDX and H100 attestation, image and weights hash
  │      4. Seal each job's keys to that worker
  ▼
 Worker (Intel TDX + NVIDIA H100 CC)
  ├─ Boot: fetch the closed files and check them against the pinned hashes
  ├─ Model server, in server_jail.py: no network route out
  ├─ Decrypt: everything else is paused while keys are handled
  ├─ Extract, in jail.py: closed code, no network, one connection to a text-only model proxy
  ├─ Draw the page, in a second jail: open code, no connections
  └─ Seal: encrypt the results to the Mac's key, sign the manifest, delete the job's files
  ▼
 Mac: verify the receipt, the worker's attestation and the signature, then decrypt
  │
  ▼
 Account server (a normal server, outside all of this): a readable copy of the finished graph
```

[ARCHITECTURE.md](ARCHITECTURE.md) follows a job step by step. [CRYPTO_AND_ATTESTATION_SPEC.md](CRYPTO_AND_ATTESTATION_SPEC.md) has the exact wire formats.

## Repository Layout

| Path | Contents |
|---|---|
| `tee_platform/` | Shared crypto and hardening, the two jails, the model connection and proxy |
| `tee/gen_perimeter/` | Worker supervisor, closed file loader and pins, boxed runner, page renderer, result sealing |
| [tee/dial_render/](tee/dial_render/README.md) | The offline graph page |
| `tee/key_broker/` | Key Broker |
| `tee/scheduler/` | Scheduler |
| `tee/verify/` | Release and Rekor verification, signing ceremony, policy audit |
| `tee/infra/gcp/` | Dockerfiles, `repro_build.py`, Terraform |
| [tee/examples/tiny_demo/](tee/examples/tiny_demo/README.md) | Self-contained tiny-LLM + stdlib demo/smoke harness (demo only; production pins Qwen 4) |
| [tee/shared/](tee/shared/README.md) | The Confidential Space claim verifier that `tee/verify/` imports |
| [macapp/](macapp/README.md) | `ThreadlineTEECore` Swift package and tests, the public trust files, and a notarization check |

## Running the Tests

Python 3.12 or later, from the repository root:

```bash
python3 -m venv .venv
.venv/bin/pip install -r tee/requirements.txt -r tee/scheduler/requirements.txt
PYTHONPATH="$PWD:$PWD/tee:$PWD/tee/shared:$PWD/tee/dial_render:$PWD/tee_platform/src" \
  .venv/bin/python -m pytest -q \
    tee_platform/tests tee/gen_perimeter/tests tee/dial_render/tests \
    tee/examples/tiny_demo/tests \
    tee/key_broker/tests tee/scheduler/tests tee/verify/tests \
    tee/infra/gcp/stacks/tee_gen/tests tee/infra/gcp/stacks/key_broker/tests
```

`make -C tee venv test` does the same. Activate the environment (`source .venv/bin/activate`) before you run the Python commands in the other documents.

End-to-end tiny-LLM demo (0 GPU, runs in under a second locally; add `--jail` on Linux x86-64 or `--mode vllm --weights-dir <dir>` on a GPU — see [tee/examples/tiny_demo/README.md](tee/examples/tiny_demo/README.md)):

```bash
PYTHONPATH="$PWD:$PWD/tee:$PWD/tee/dial_render:$PWD/tee_platform/src" \
  .venv/bin/python -m tee.examples.tiny_demo.run_tiny_demo --mode local
```

Swift, on macOS 14 or later:

```bash
swift test --package-path macapp --filter ThreadlineTEECoreTests
```

Jail escape attempts, on x86-64 Linux 5.12 or later with unprivileged user namespaces:

```bash
python3 tee_platform/tests/jail_escape.py
```

The model server's jail has its own test, which needs the worker's runtime image. See [VERIFICATION.md](VERIFICATION.md#jail-escape-attempts).

## Contributing

This repository is generated from Backstory's private repository. [CONTRIBUTING.md](CONTRIBUTING.md) says how to report a problem and how a change gets in.

## License

Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE).
