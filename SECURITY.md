# Security

## Report a vulnerability

Privately, please: use **Security → Report a vulnerability** in this repository, or write to security@byblio.ai. Do not
open a public issue. [BOUNTY.md](BOUNTY.md) has the scope, the rewards and the safe harbor.

## What is protected

One client's input, results and keys, for one job, from everyone but that client. That includes the operator: whoever
controls the cloud project, the storage, the network, the scheduler and the orchestrator.

## Threat model

**The attacker may** read, change, drop, delay and replay every byte outside the two VMs; run and restart as many VMs as
they like; hand out old, revoked or self-made documents; control the orchestrator inside the worker VM; and send the
broker anything.

**The attacker must not** learn plaintext or keys, make a client accept a result that did not come from the approved
image, weights and input, or replace a newer result with an older one.

**The workload is not trusted with the outside.** It sees the plaintext, because that is its job. It must not be able to
send it anywhere but into the results, which only the client can open.

## How it is protected

| Rule | How |
| --- | --- |
| One tenant and one job per VM | The worker is a fresh VM (`n_tenants = 1`). The broker burns its `instance_id` in the same step in which it releases the keys, and the kernel refuses a second job and ends |
| Separate users | Orchestrator `10000`, vLLM `10002`, workload `10010`. Each has its own root, no capabilities and a system-call filter. Only PID 1 is root |
| No network for the workload | An empty network namespace, and a system-call allowlist without `socket`. The model is reached only through sockets that PID 1 hands over, behind a proxy with a field allowlist |
| A small broker | One static Rust binary `FROM scratch` on Intel TDX, about 1.3 MB. No shell, no disk, no interpreter |
| A small first process | One static Rust binary as PID 1 of the H100 VM, about 397 KB. Its image also holds the vLLM runtime, which runs without rights |
| Only approved code gets keys | Worker policy and broker release are signed by pinned root keys. Each must be in Rekor, in an entry whose own P-256 signature was made by a pinned root key and so is attributed to it. The log's checkpoint and the inclusion proof are checked offline |
| Nothing is configured at launch | Attestation refuses a VM with an overridden command or environment. Hashes come from the compiled pins alone |
| No development mode | No build feature and no setting turns a check off |
| No rollback | The client keeps version floors, revocations and a hash chain of accepted results |

The two binary sizes are the maintainers' figures from Linux builds. The export does not measure them.

## What you still have to trust

No software removes these:

- **Intel TDX**: its hardware, firmware and attestation keys.
- **NVIDIA H100 confidential computing**: the GPU, its firmware, and the encrypted path to it.
- **Google Confidential Space**: that its image measures the container and that its attestation service signs only what is
  true. The root certificate is Google's.
- **The holders of the pinned root keys**, up to the signature threshold.
- **The client's own machine**, and whoever built the client that runs on it.
- **The cryptography**: Ed25519, X25519, ChaCha20-Poly1305, SHA-256, P-256, RSA, and the crates in `Cargo.lock`.

## Not goals

- **Availability.** The operator can always refuse service, lose data or make a job fail.
- **Hiding sizes, counts and times.** The operator sees how large each encrypted file is, how many there are, and when and
  how long a job ran. Nothing is padded.
- **Physical attacks and side channels** against the CPU, the GPU or memory, including those the vendors know about.
- **A correct workload.** Attestation proves which code ran, not that it is good. A workload can write nonsense, or put
  anything about its input into the results.
- **Good weights.** Their hash is pinned. What they learned is not checked.

## Known limits

At this commit:

- **Live H100 CC run vs. latest post-audit hardening.** The full stack (`Dockerfile.broker` on Intel TDX,
  `Dockerfile.kernel` on Intel TDX + NVIDIA H100 Confidential Computing on Confidential Space 261100, and the Swift
  client) has completed an end-to-end sealed job on real H100 CC hardware: regional Confidential Space PKI attestation,
  weight streaming and SHA-256 verification, sandboxed workload execution over the proxied model link, output sealing,
  slot wiping, and client verification. Subsequent hardening checks (`SO_PEERCRED` peer verification on `vllm.sock` and
  blocking `ustat`/`statfs`/`fstatfs` on the server filter) are unit-tested locally and await confirmation on the next
  live H100 run.
- **Local end-to-end tests do not enter the Linux sandbox.** Users, namespaces, mounts and system-call filters
  ([`sandbox.rs`](crates/tl-enclave-kernel/src/sandbox.rs)) exist only on Linux as root. CI compiles and lints that file;
  filter bytes and profiles have unit tests, and [`tests_linux/jail_escape_tcb.py`](tests_linux/jail_escape_tcb.py)
  provides 23 escape checks for live Linux runs.
- **No independent audit has been completed.**
- **Reproducible builds are prepared, not proven.** Base images, crates and timestamps are pinned, but independent
  builders have not compared digests yet.
- **vLLM has no PID namespace of its own.** It shares the VM's. Its user still cannot open other users' processes.
- **The kernel's image inherits from the worker image.** Any `ENV` or label that `Dockerfile.kernel` does not set comes
  from there. The digest covers it, but no tool here compares it with an allowlist.
- **Some TDX warnings pass.** `SWHardeningNeeded` and `ConfigurationNeeded` are accepted, because no tenant can clear
  them. `OutOfDate` passes only if the signed policy says so. `Revoked` never does.
- **Rekor is checked against one log view.** One logged signer is enough, whatever the threshold is, and two checkpoints
  are not compared, so a log that shows different people different views would not be noticed.
- **A grant may serve up to three VMs**, if the client allows replacements. Each is burnt on its own.
- **The relay token protects no key.** It keeps strangers off the broker's routes. The orchestrator can read it.
- **Lost client state looks like a new client.** If the Keychain item with the chain and the floors is lost, the floors
  are gone until the app sets them again.
- **Memory in Swift** is wiped where this package owns it. Copies that the system's own frameworks make are not.
- **The Keychain and the Secure Enclave are replaced in the tests.** The real ones need a signed app.

## Not trusted, not audited

`examples/` is a reference example. No byte of it enters `Dockerfile.broker` or `Dockerfile.kernel`: `.dockerignore` keeps
it out, `python3 examples/hello_glassbox/docker_context.py` shows it, and CI fails if that changes. `orchestrator/` runs
in the worker VM but has no key. `swift/Sources/tl-tcb-cli` keeps keys in files and is for test machines only. The keys in
`crates/tl-tee-core/tests/testkit` are public and protect nothing.

## Size of each trusted file

7,750 SLOC in all, 5,977 of them inside attested images.

| File | SLOC | `wc -l` |
| --- | ---: | ---: |
| `crates/tl-tee-core/src/attest.rs` | 255 | 623 |
| `crates/tl-tee-core/src/crypto.rs` | 165 | 305 |
| `crates/tl-tee-core/src/json.rs` | 297 | 437 |
| `crates/tl-tee-core/src/lib.rs` | 96 | 133 |
| `crates/tl-tee-core/src/stream.rs` | 133 | 248 |
| `crates/tl-tee-core/src/trust.rs` | 381 | 729 |
| `crates/tl-tee-core/src/wire.rs` | 546 | 1,124 |
| `crates/tl-key-broker/src/http.rs` | 156 | 376 |
| `crates/tl-key-broker/src/http1.rs` | 220 | 511 |
| `crates/tl-key-broker/src/lib.rs` | 4 | 18 |
| `crates/tl-key-broker/src/main.rs` | 113 | 199 |
| `crates/tl-key-broker/src/state.rs` | 463 | 1,174 |
| `crates/tl-key-broker/src/uds_peer.rs` | 56 | 141 |
| `crates/tl-enclave-kernel/build.rs` | 50 | 61 |
| `crates/tl-enclave-kernel/src/artifacts.rs` | 171 | 299 |
| `crates/tl-enclave-kernel/src/control.rs` | 132 | 457 |
| `crates/tl-enclave-kernel/src/fd_pass.rs` | 97 | 226 |
| `crates/tl-enclave-kernel/src/jail.rs` | 275 | 508 |
| `crates/tl-enclave-kernel/src/job.rs` | 523 | 1,177 |
| `crates/tl-enclave-kernel/src/json_out.rs` | 85 | 105 |
| `crates/tl-enclave-kernel/src/lib.rs` | 17 | 29 |
| `crates/tl-enclave-kernel/src/live.rs` | 198 | 347 |
| `crates/tl-enclave-kernel/src/main.rs` | 209 | 253 |
| `crates/tl-enclave-kernel/src/model_link.rs` | 23 | 81 |
| `crates/tl-enclave-kernel/src/proxy.rs` | 423 | 806 |
| `crates/tl-enclave-kernel/src/sandbox.rs` | 398 | 493 |
| `crates/tl-enclave-kernel/src/spawn.rs` | 334 | 694 |
| `stub/box_stub.py` | 157 | 201 |
| `crates/tl-ffi/src/client_ops.rs` | 295 | 347 |
| `crates/tl-ffi/src/lib.rs` | 478 | 1,690 |
| `swift/Sources/ThreadlineTCBClient/LockDirectory.swift` | 34 | 47 |
| `swift/Sources/ThreadlineTCBClient/MonotonicSeqStoreV3.swift` | 130 | 178 |
| `swift/Sources/ThreadlineTCBClient/SecretBytes.swift` | 45 | 72 |
| `swift/Sources/ThreadlineTCBClient/TEEKeyStoreV3.swift` | 214 | 287 |
| `swift/Sources/ThreadlineTCBClient/TLCoreBridge.swift` | 577 | 763 |

SLOC are lines that are neither blank, nor comments or docstrings, nor in `#[cfg(test)]`.
