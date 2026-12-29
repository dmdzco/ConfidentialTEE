# Security

## Report a vulnerability

Privately, please: use **Security → Report a vulnerability** in this repository, or write to security@byblio.ai. Do not
open a public issue. [BOUNTY.md](BOUNTY.md) has the scope, the rewards and the safe harbor.

## What is protected

One client's input, results and keys, for one job, from everyone but that client. That includes the operator: whoever
controls the cloud project, the storage, the network and the scheduler.

## Threat model

**The attacker may** read, change, drop, delay and replay every byte outside the two VMs; run and restart as many VMs as
they like; hand out old, revoked or self-made documents; answer PID 1's requests with anything; and send the broker
anything.

**The attacker must not** learn plaintext or keys, make a client accept a result that did not come from the approved
image, weights and input, or replace a newer result with an older one.

**The workload is not trusted with the outside.** It sees the plaintext, because that is its job. It must not be able to
send it anywhere but into the results, which only the client can open.

## How it is protected

| Rule | How |
| --- | --- |
| One tenant and one job per VM | The worker is a fresh VM (`n_tenants = 1`). The broker burns its `instance_id` in the same step in which it releases the keys, and the kernel refuses a second job and ends |
| Separate users | vLLM `10002`, workload `10010`. Each has its own root, no capabilities and a system-call filter. Only PID 1 is root |
| One program with a network | Only PID 1 has one. There is no untrusted helper beside it that could carry out what the workload or vLLM hints at. PID 1 opens TLS 1.3 connections to fixed Google addresses, never asks DNS, and sends only what is sealed, signed or a fixed code. Four Google Trust Services roots are compiled in, and no other |
| Nothing is sealed while a program that saw the input runs | PID 1 kills the workload and vLLM, checks in `/proc` that no process of either user is left, and deletes the opened input. Only then it seals. If one stays, the job fails |
| Few ways to hint at another process | The workload's filter has neither `fadvise64` (a shared page cache) nor `PR_SET_NAME` (a thread's name). vLLM is refused the calls in `SERVER_REFUSED_SYSCALLS`. Both have a limit on threads, and vLLM sees only named GPU devices |
| An old clock does not revive old documents | The host sets the clock. PID 1 refuses a time before its own build (`SOURCE_DATE_EPOCH`) or behind its fresh attestation token, and checks the documents again at the later of the clock and that token's `iat` |
| A crash says nothing | A panic in PID 1 wipes the job folder as well as it can, writes one fixed line and exits with code 70. The panic's text is never printed |
| Kernel console logs are silenced | On the H100 worker VM, PID 1 checks that it holds only the 14 default container capabilities plus `CAP_SYSLOG` (refusing to boot on any extra capability), silences kernel `printk` on `ttyS0` (`SYSLOG_ACTION_CONSOLE_OFF` + `/proc/sys/kernel/printk <= 1`, re-checked continuously in the reaper loop), and permanently drops `CAP_SYSLOG` from all five capability sets before parking any child; all inherited SUID/SGID bits are stripped at image build time. The TDX key broker keeps `allow_capabilities="false"` |
| No network for the workload or vLLM | An empty network namespace each. For the workload also a system-call allowlist without `socket`. The model is reached only through sockets that PID 1 hands over, behind a proxy with a field allowlist |
| A small broker | One static Rust binary `FROM scratch` on Intel TDX, about 1.3 MB. No shell, no disk, no interpreter |
| A small first process | One static Rust binary as PID 1 of the H100 VM. Its image also holds the vLLM runtime, which runs without rights |
| Only approved code gets keys | Worker policy and broker release are signed by pinned root keys. Each must be in Rekor, in an entry whose own P-256 signature was made by a pinned root key and so is attributed to it. The log's checkpoint and the inclusion proof are checked offline |
| Nothing is configured at launch | Attestation refuses a VM with an overridden command or environment. Hashes come from the compiled pins alone |
| No development mode | No build feature and no setting turns a check off |
| No rollback | The client keeps version floors, revocations and a hash chain of accepted results |

The size of the broker is the maintainers' figure from a Linux build. The export does not measure it.

## What you still have to trust

No software removes these:

- **Intel TDX**: its hardware, firmware and attestation keys.
- **NVIDIA H100 confidential computing**: the GPU, its firmware, and the encrypted path to it.
- **Google Confidential Space**: that its image measures the container and that its attestation service signs only what is
  true. The root certificate is Google's.
- **The holders of the pinned root keys**, up to the signature threshold.
- **The client's own machine**, and whoever built the client that runs on it.
- **The cryptography**: Ed25519, X25519, ChaCha20-Poly1305, SHA-256, P-256, RSA, and the crates in `Cargo.lock`.
- **`rustls`, and `once_cell`, which it needs**: a TLS library of tens of thousands of lines inside PID 1. It reads bytes
  from the network, so a flaw that let an attacker run code there would be as bad as one in our own. It is written in
  Rust and forbids `unsafe` in its own code; its cryptography is `ring`, which was needed before. It is not trusted with
  secrets of a job: sealing (HPKE and ChaCha20-Poly1305), SHA-256 pins and Ed25519 signatures in `tl-tee-core` decide
  alone, whatever TLS says.

## Not goals

- **Availability.** The operator can always refuse service, lose data or make a job fail.
- **Hiding sizes, counts and times.** The operator sees how large each encrypted file is, how many there are, and when and
  how long a job ran, and whether it failed and with which code. Nothing is padded. A hostile workload could hint at its
  input that way.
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
  slot wiping, and client verification. That run had a separate, untrusted program in the worker VM for the
  network. It is gone, and what replaced it has not run on an H100 yet: PID 1's own connections (`tls.rs`,
  `http_client.rs`, `gcp.rs`, `drive.rs`), the `SO_PEERCRED` check on `vllm.sock`, the longer list of calls that vLLM is refused
  (`SERVER_REFUSED_SYSCALLS` in `jail.rs`), the limits on threads and devices, and killing every process before the results
  are sealed. All of it is tested locally only.
- **A clock that runs ahead is not noticed.** The two floors only stop one that is behind. A host that sets it ahead can make
  documents look expired, which fails the job.
- **Local end-to-end tests do not enter the Linux sandbox.** Users, namespaces, mounts and system-call filters
  ([`sandbox.rs`](crates/tl-enclave-kernel/src/sandbox.rs)) exist only on Linux as root. CI compiles and lints that file;
  filter bytes and profiles have unit tests, and [`tests_linux/jail_escape_tcb.py`](tests_linux/jail_escape_tcb.py)
  provides 23 escape checks for live Linux runs.
- **No independent audit has been completed.**
- **Reproducible builds are prepared, not proven.** Base images, crates and timestamps are pinned, but independent
  builders have not compared digests yet.
- **vLLM has no PID namespace of its own.** It shares the VM's. Its user still cannot open other users' processes.
- **The workload and vLLM share a few read-only files**, such as Python's own. Record locks on those (`fcntl`) are not
  refused, so the two could signal each other. They may talk through the proxy anyway, and neither has a network.
- **TLS has no post-quantum key exchange**, because `ring` has none. Neither has the sealing of the job's keys (X25519).
- **The kernel's image inherits from the worker image.** Any `ENV` or label that `Dockerfile.kernel` does not set comes
  from there. The digest covers it, but no tool here compares it with an allowlist.
- **Some TDX warnings pass.** `SWHardeningNeeded` and `ConfigurationNeeded` are accepted, because no tenant can clear
  them. `OutOfDate` passes only if the signed policy says so. `Revoked` never does.
- **Rekor is checked against one log view.** One logged signer is enough, whatever the threshold is, and two checkpoints
  are not compared, so a log that shows different people different views would not be noticed.
- **A grant may serve up to three VMs**, if the client allows replacements. Each is burnt on its own.
- **The relay token protects no key.** It keeps strangers off the broker's routes. Whoever may read the VM's metadata in
  the cloud project can read it, and it crosses the private network without TLS.
- **Lost client state looks like a new client.** If the Keychain item with the chain and the floors is lost, the floors
  are gone until the app sets them again.
- **Memory in Swift** is wiped where this package owns it. Copies that the system's own frameworks make are not.
- **The Keychain and the Secure Enclave are replaced in the tests.** The real ones need a signed app.

## Not trusted, not audited

`examples/` is a reference example. No byte of it enters `Dockerfile.broker` or `Dockerfile.kernel`: `.dockerignore` keeps
it out, `python3 examples/hello_glassbox/docker_context.py` shows it, and CI fails if that changes.
`swift/Sources/tl-tcb-cli` keeps keys in files and is for test machines only. The keys in
`crates/tl-tee-core/tests/testkit` are public and protect nothing.

## Acknowledgments

We thank the security researchers who have responsibly disclosed vulnerabilities and helped strengthen this code:

- **[@0xYoung](https://github.com/0xYoung)** — discovered and reported five co-resident Linux kernel covert channels
  between the untrusted in-VM orchestrator and the sandboxed workload/vLLM (`fcntl` locks, `inotify`, shared `futex`,
  shared tmpfs `inode`, and `sysinfo`), which led directly to removing the untrusted in-VM orchestrator altogether and
  moving narrow TLS 1.3 transport into trusted Rust PID 1 (fixed in `a598da5c32`, $175 early-preview bounty).

## Size of each trusted file

11,436 SLOC in all, 9,487 of them inside attested images.

| File | SLOC | `wc -l` |
| --- | ---: | ---: |
| `crates/tl-tee-core/src/attest.rs` | 288 | 768 |
| `crates/tl-tee-core/src/crypto.rs` | 165 | 305 |
| `crates/tl-tee-core/src/json.rs` | 297 | 437 |
| `crates/tl-tee-core/src/lib.rs` | 96 | 133 |
| `crates/tl-tee-core/src/stream.rs` | 292 | 528 |
| `crates/tl-tee-core/src/trust.rs` | 421 | 838 |
| `crates/tl-tee-core/src/wire.rs` | 590 | 1,273 |
| `crates/tl-key-broker/src/http.rs` | 229 | 607 |
| `crates/tl-key-broker/src/http1.rs` | 237 | 605 |
| `crates/tl-key-broker/src/lib.rs` | 4 | 18 |
| `crates/tl-key-broker/src/main.rs` | 199 | 477 |
| `crates/tl-key-broker/src/state.rs` | 585 | 1,894 |
| `crates/tl-key-broker/src/uds_peer.rs` | 167 | 326 |
| `crates/tl-enclave-kernel/build.rs` | 66 | 81 |
| `crates/tl-enclave-kernel/src/artifacts.rs` | 172 | 300 |
| `crates/tl-enclave-kernel/src/clock.rs` | 10 | 80 |
| `crates/tl-enclave-kernel/src/drive.rs` | 650 | 1,537 |
| `crates/tl-enclave-kernel/src/fatal.rs` | 52 | 230 |
| `crates/tl-enclave-kernel/src/fd_pass.rs` | 55 | 201 |
| `crates/tl-enclave-kernel/src/gcp.rs` | 658 | 1,481 |
| `crates/tl-enclave-kernel/src/http_client.rs` | 582 | 1,519 |
| `crates/tl-enclave-kernel/src/jail.rs` | 419 | 1,146 |
| `crates/tl-enclave-kernel/src/job.rs` | 662 | 1,703 |
| `crates/tl-enclave-kernel/src/json_out.rs` | 85 | 105 |
| `crates/tl-enclave-kernel/src/lib.rs` | 23 | 39 |
| `crates/tl-enclave-kernel/src/live.rs` | 206 | 398 |
| `crates/tl-enclave-kernel/src/main.rs` | 206 | 265 |
| `crates/tl-enclave-kernel/src/model_link.rs` | 23 | 81 |
| `crates/tl-enclave-kernel/src/proxy.rs` | 427 | 828 |
| `crates/tl-enclave-kernel/src/sandbox.rs` | 562 | 695 |
| `crates/tl-enclave-kernel/src/spawn.rs` | 449 | 987 |
| `crates/tl-enclave-kernel/src/tls.rs` | 253 | 757 |
| `crates/tl-enclave-kernel/src/uds_connect.rs` | 200 | 349 |
| `stub/box_stub.py` | 157 | 201 |
| `crates/tl-ffi/src/client_ops.rs` | 302 | 355 |
| `crates/tl-ffi/src/lib.rs` | 491 | 1,776 |
| `swift/Sources/ThreadlineTCBClient/LockDirectory.swift` | 60 | 79 |
| `swift/Sources/ThreadlineTCBClient/MonotonicSeqStoreV3.swift` | 147 | 199 |
| `swift/Sources/ThreadlineTCBClient/SecretBytes.swift` | 51 | 81 |
| `swift/Sources/ThreadlineTCBClient/TEEKeyStoreV3.swift` | 241 | 329 |
| `swift/Sources/ThreadlineTCBClient/TLCoreBridge.swift` | 657 | 863 |

SLOC are lines that are neither blank, nor comments or docstrings, nor in `#[cfg(test)]`.
