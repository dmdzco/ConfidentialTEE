# GlassBoxTEE

**Transparent to the auditor, sealed to the operator.**

AI personalization is incredible, but only as far as we can trust it.

GlassBoxTEE runs one AI job on one person's data in one fresh confidential VM, then throws the VM away. The client
encrypts its input to a machine whose code it has checked. The operator who runs the machine, the storage and the
network sees ciphertext. The trusted part is 7,750 lines of code, small enough to read.

Your workload does not have to be public. It runs in a jail without a network, pinned by hash, and the open code around
it decides what goes in and what comes out.

> **Status: pre-production.** The full stack — `Dockerfile.broker` (Intel TDX), `Dockerfile.kernel` (Intel TDX + NVIDIA
> H100 Confidential Computing), and the Mac Swift client — has completed an end-to-end sealed job on real H100 CC
> hardware, alongside unit, fuzz, and local end-to-end tests. No independent third-party audit has been completed yet.
> Read [the known limits](SECURITY.md#known-limits) before you rely on any of this.

## How it fits together

```text
   CLIENT (trusted by its owner)                    OPERATOR'S CLOUD (sees ciphertext only)
  +-----------------------------+
  | your app                    |     sealed keys    +------------------------------------------+
  |  ThreadlineTCBClient (Swift)|------------------->| KEY BROKER            Intel TDX VM       |
  |  tl-ffi (C ABI, Rust)       |<-------------------|  tl-key-broker, FROM scratch, in memory  |
  +-----------------------------+  attested evidence |  one release per VM, then the VM is burnt |
        |                 ^                          +------------------------------------------+
        | sealed          | sealed                        ^  attestation token   | sealed keys,
        | input           | results                       |  (TDX + H100 CC)     v signed receipt
        v                 |                          +------------------------------------------+
  +-----------------------------+   ciphertext and   | WORKER                TDX + NVIDIA H100  |
  | bucket + orchestrator       |<------------------>|  PID 1: tl-enclave-kernel                |
  | (untrusted, UID 10000)      |   descriptors only |   |                                      |
  +-----------------------------+                    |   +- jail, UID 10010, no network         |
                                                     |   |    box_stub.py -> YOUR WORKLOAD      |
                                                     |   |         | sockets handed over by PID 1|
                                                     |   +- proxy with a field allowlist        |
                                                     |   |         v                            |
                                                     |   +- vLLM, UID 10002, loopback only, GPU |
                                                     +------------------------------------------+
```

The orchestrator runs inside the worker VM as its own user, and is drawn outside because nothing trusts it.
[ARCHITECTURE.md](ARCHITECTURE.md) walks through each piece.

## The code you have to trust

| Component | What it does | Files | SLOC | `wc -l` |
| --- | --- | ---: | ---: | ---: |
| `crates/tl-tee-core` | Cryptography, attestation, trust documents, wire format, chunk streams | 7 | 1,873 | 3,599 |
| `crates/tl-key-broker` | Holds a job's keys in memory, releases them to one attested VM | 6 | 1,012 | 2,419 |
| `crates/tl-enclave-kernel` | PID 1 of the GPU VM: attest, open, jail, seal, wipe | 14 | 2,935 | 5,536 |
| `stub/box_stub.py` | First Python code in the jail: system-call filter, then the pinned workload | 1 | 157 | 201 |
| `crates/tl-ffi` | The client's checks behind a C ABI | 2 | 773 | 2,037 |
| `swift/Sources/ThreadlineTCBClient` | Mac client: key custody and rollback state | 5 | 1,000 | 1,347 |
| **Trusted code** | | **35** | **7,750** | **15,139** |

The first four rows run inside attested images: **5,977** lines. SLOC are lines that are neither blank, nor
comments or docstrings, nor in `#[cfg(test)]`; `wc -l` counts everything, tests in the same file included. The export
measures both from the exact files you see here. [SECURITY.md](SECURITY.md#size-of-each-trusted-file) has them per file.

Not trusted, and not counted above:

| Component | What it does | Files | SLOC | `wc -l` |
| --- | --- | ---: | ---: | ---: |
| `orchestrator/orchestrator.py` | Moves ciphertext; can stop a job, cannot open it | 1 | 285 | 418 |
| `swift/Sources/tl-tcb-cli` | Command-line client for test machines | 4 | 443 | 559 |

## Quickstart

You need Rust (the version in [`rust-toolchain.toml`](rust-toolchain.toml); `rustup` fetches it), Python 3.11 or newer,
and for the Swift client a Mac with macOS 14 and Swift 6.

```bash
python3 examples/hello_glassbox/run_hello.py "hello from inside the glass box"
```

This seals your text, attests a broker and a worker against a test authority, releases the keys once, runs a small
workload that counts words and asks a stand-in model, seals the result, and opens it again. Then it attacks the same
parts eighteen ways and shows how each was refused. The first time it compiles for about ten seconds; after that a
run takes about half a second. No GPU, no cloud account, no Python packages.

```bash
cargo test --workspace                                                 # Rust: the trusted code
cargo test --manifest-path fuzz/Cargo.toml --release                   # Adversarial parser fuzzing
python3 -m unittest stub/test_box_stub.py orchestrator/test_orchestrator.py
MACOSX_DEPLOYMENT_TARGET=14.0 cargo build --release -p tl-ffi          # then, on a Mac:
swift test --package-path swift
```

On Linux, run the tests as a normal user, not as root.

## Run your own workload

You write one Python function. You do not touch the trusted code.

**1. Write `entry.py` in a folder of its own**, here `my_workload`.

```python
def run_boxed_job(*, batch_root, item, model_link_fd, proxy_auth_token, per_job_workers,
                  runtime_manifest, weights_dir, adapters):
    job = batch_root / item["job_id"]
    text = (job / "in" / "hello.bin").read_text()        # an input that the client sealed as "hello"
    out = job / "work" / "out"
    out.mkdir()
    (out / "graph.db").write_text(text.upper())          # the result; any bytes will do
    return out
```

[The example's `entry.py`](examples/hello_glassbox/hello_workload/entry.py) is a complete one that also asks the model.

**2. Try it here.** Copy the example, change `hello_workload`, and run `run_hello.py`.

**3. Pack and pin it.**

```bash
python3 examples/hello_glassbox/pack_workload.py my_workload closed-code.tar --weights <folder with base/> --pins closed-pins.json
TL_CLOSED_PINS_JSON="$PWD/closed-pins.json" cargo test -p tl-enclave-kernel
```

**4. Build the image** as the head of [`Dockerfile.kernel`](Dockerfile.kernel) says. The pins are compiled into the
kernel, so a new workload has a new attested digest although no trusted source changed. Put that digest and the weights
hash in your signed worker policy. Clients accept nothing else.

What the jail gives a workload, and what it does not:

| | |
| --- | --- |
| Code | Python files only, in a plain USTAR archive, as the package `closed_box` |
| Input | `in/<name>.bin`, read-only, at most 128 files |
| Output | `graph.db` is required; `graph-state.json` and `answers.bin` are optional. At most 256 MiB each. The names are fixed in the kernel, which never looks inside. Any other file stays in the VM and is wiped |
| Model | OpenAI-style `/v1/chat/completions` over `model_link_fd`, 96 connections at a time. Fields that are not on the list in [`proxy.rs`](crates/tl-enclave-kernel/src/proxy.rs) are dropped, and images and streaming are refused |
| Forbidden | Network, new sockets, new processes, `/proc`, `/sys`. Threads are allowed |
| Time | The deadline in the job, at most 86,100 seconds. One job, then the VM ends |

Two things are set in the trusted code and need an edit there, and a review, if yours differ:

- The model server's command line and model name, in [`live.rs`](crates/tl-enclave-kernel/src/live.rs). They fit one
  family of models.
- The folders of the worker image that a workload may import from, in
  [`main.rs`](crates/tl-enclave-kernel/src/main.rs). `Dockerfile.kernel` checks that they exist.

## What is in this repository

| Path | What it is |
| --- | --- |
| [`crates/`](crates/) | The Rust workspace: core, broker, kernel, C ABI |
| [`stub/`](stub/) | The first Python code in the jail |
| [`swift/`](swift/README.md) | The Mac client, and a command-line tool for test machines |
| [`orchestrator/`](orchestrator/) | The untrusted program that moves ciphertext |
| [`fuzz/`](fuzz/README.md) | Adversarial fuzz and property tests for every parser that reads untrusted bytes |
| [`tests_linux/`](tests_linux/) | Hostile workload harness that tries 23 sandbox escapes on Linux |
| [`Dockerfile.broker`](Dockerfile.broker), [`Dockerfile.kernel`](Dockerfile.kernel) | The two attested images |
| [The hello example](examples/hello_glassbox/README.md) | The reference example. Not part of any attested image |
| [`GLASSBOX_EXPORT_MANIFEST.json`](GLASSBOX_EXPORT_MANIFEST.json) | The commit this was cut from, the SHA-256 of every file, and every file that differs from that commit, with the reason |

Some names, such as `threadline` and `graph.db`, come from the first product that used this code. They are part of
signed formats and stored keys, so they stay.

## Security

Threat model and known limits: [SECURITY.md](SECURITY.md). $100 per Critical ($50 High / $25 Medium) in early-preview rewards: [BOUNTY.md](BOUNTY.md). Please
report privately, through this repository's **Security** tab or to security@byblio.ai.

## License

[Apache-2.0](LICENSE)
