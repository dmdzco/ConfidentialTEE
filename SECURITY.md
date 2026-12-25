# Security Model, Trust and Known Limits

This document says what the system is designed to protect, what you have to trust, and what it does not protect. It covers the confidential **graph build**: turning an encrypted message history into a personal knowledge graph.

---

## 1. Threat Model

### Not Trusted

- **The operator (Backstory) and its cloud administrators.** They can read logs, storage and database records, change firewall rules, start modified VMs, replay, reorder or drop ciphertext, stop jobs, and submit jobs of their own.
- **The scheduler** (`tee/scheduler/`). It handles ciphertext and metadata and has no decryption keys.
- **The network** between the Mac and Google Cloud.
- **The closed extraction code and the fine-tuned weights.** You cannot read them, so the design does not assume that they are harmless. It tries to limit what they can do.

### Goals

1. **The operator cannot read messages directly.** The Mac seals the keys to an attested broker. The broker releases them only to a worker whose attested image is in a root-signed policy. This depends on everything in section 2. It covers the build, not the copy of the finished graph that the app uploads afterwards ([Disclosure 5](#disclosure-5-the-finished-graph-is-uploaded-outside-the-tee)).
2. **Closed code runs only inside a jail** (`jail.py`). There it has no network, no `/proc`, no attestation socket, no other user's files and no Linux capabilities. A seccomp allowlist limits its system calls. Its one connection leads to a proxy that accepts only text requests for the local model. If a step of the jail setup fails, the job does not start.
3. **The model server has no network route out** (`server_jail.py`). It has only a loopback interface, and no job folders, attestation socket or metadata server. Its model folder may hold only `.safetensors` weights and 13 public Qwen files pinned by SHA-256 (`model_files.py`). Four of those are Python files that vLLM runs, so they are public code that you have to trust.
4. **The closed code does not write the graph page.** `page.py` deletes any page that it left and draws a new one with open code, in a second jail that has no connections. HTML escaping prevents script injection; the page's `<meta>` Content-Security-Policy is a defense-in-depth second layer (a `<meta>` CSP does not block top-level link navigation). The closed code does write the graph data, `graph.db`, which the page renderer and the Mac app must parse safely.
5. **Results are bound to the job.** They are encrypted to a key on the Mac and signed with an attested key. The Mac checks the job, user, sequence number, previous result, image and weights.

Availability is not a goal. The operator can always refuse, delay or stop a job.

---

## 2. What You Have to Trust

If one of these fails or works against you, the guarantees above can break.

| Component | What you rely on |
|---|---|
| **Intel TDX** | Protects the memory of the broker VM (`c3-standard-4`) and the worker VM (`a3-highgpu-1g`) from the host. The broker rejects a worker whose TDX status is `REVOKED`. It only logs other statuses that are not up to date, and the Mac does not check this status. |
| **NVIDIA H100 Confidential Computing** | Protects GPU memory and traffic between CPU and GPU (`cc_mode=ON`, `cc_feature=SPT`). |
| **Google Confidential Space** | Google's OS image starts the container, and Google's service signs the attestation token. **Google also mediates the GPU attestation: the GPU claims are Google's statement inside its OIDC JWT.** Neither the Mac nor the broker checks a raw NVIDIA report or Intel quote. |
| **The Key Broker** (`tee/key_broker/`) | Runs in its own TDX VM and holds parked keys only in memory. The Mac checks its attestation, signed release and Rekor proof before sealing keys to it. |
| **Public software** | The pinned vLLM image (with CUDA and PyTorch), the Python image and its Debian packages, the hash-locked Python packages, and the public Qwen files. Pinning means that everyone gets the same bytes. It does not make them free of bugs or malice. |
| **The Linux kernel** | Both jails depend on namespaces and seccomp in the Confidential Space kernel. A kernel bug could break them. |
| **The Mac app and Apple** | The app reads your messages and holds your keys. This repository has its verification and encryption library, not the whole app, and **the app's build is not reproducible**. Apple's notarization does not prove that the app contains this code. You trust us to ship it. |
| **The root signing key** | Decides which images and weights are approved. See section 4. |

### The Closed Files

We build two artifacts that you cannot inspect: the extraction archive (`closed-code.tar`) and the fine-tuned weights (46 `files-v1` entries). `tee/gen_perimeter/closed-pins.json` holds their SHA-256 hashes and exact sizes and is part of the attested worker image. The worker checks every file before using it (`artifact_loader.py`). It and `repro_build.py --role worker` refuse an empty or malformed `weights.files` list. `verify_public_release.py` refuses one too, but only if you pass it `--closed-pins tee/gen_perimeter/closed-pins.json`; without that option it does not read the file. With it, the tool also checks that `weights_hash` is one that the signed policy allows. The policy does not sign the file list or the code hash directly: they are covered by the digest of the worker image that holds the file. The closed files are used only inside the two jails: the code in `jail.py`, and the weights in `server_jail.py`.

A hash proves *which* file ran. It does not show what the file does. The closed code also decides what goes into your graph, so you trust it for the quality and truth of the result, and not to hide message text in it (Disclosure 5).

---

## 3. Known Limits

### Disclosure 1: Shared Machine and Shared Prompt Cache

Up to four people's jobs run at the same time on one H100, in one model server. Shared execution is mandatory today (solo runs are refused; the wire mode name is `opt_in_shared_tee_v1` / `shared_tee_v1`). Jobs on the same machine share the model server's prefix KV cache, so that common extraction prompts are computed only once. All jobs use the same random `cache_salt`, which changes when the model server restarts. `JobScopedVLLMProxy` removes `cached_tokens` from per-call answers returned to the extraction box (closing the direct in-box cache-count oracle). However, each job's encrypted `telemetry.json` returned to that job's owner includes aggregate per-job proxy counts and machine-wide prefix cache counters (`vllm_prefix_cache`), and a cached prompt is still answered faster. An operator submitting their own job on the same machine can therefore probe whether a given text was recently in the cache through both timing and those returned cache counters.

### Disclosure 2: Hostile Jobs Could Signal Each Other

Jobs on one machine share its GPU, CPU, disk and cache. If the closed code were hostile, two jobs could signal each other through timing. The operator could place its own job, whose results it can decrypt, next to yours and use it as the receiver. The jail blocks some shared system counters, such as disk and memory statistics. It does not close timing channels, and we have not measured their capacity.

### Disclosure 3: Size, Timing and Success Are Visible

The scheduler and the operator can see this metadata:

- which account submitted a job, and when;
- the number and size of encrypted uploads;
- when a job starts and ends, and which other jobs share its machine;
- whether it succeeded, or which failure code from a fixed list it returned;
- the exact size and SHA-256 hash of each result file. The signed manifest carries these unencrypted. The files themselves are encrypted, but not padded.

Hostile closed code could hide information in any of these, for example by choosing the size or contents of a result file. We have not measured the capacity of this channel.

### Disclosure 4: The Model Server Sees Every Prompt in Plain Text

The model server processes the prompts and answers of everyone on the machine, unencrypted. It has no network route out. However:

- It runs under the same Linux user ID (UID) as the other worker processes and does not have its own process namespace. If it were compromised, it could stop another job on the machine.
- It can see the container's `/proc` (which stays writable with `nosuid,nodev,noexec`, while `/sys` and containerd's `/proc/{sys,bus,fs,irq,sysrq-trigger}` masks stay read-only because `libcuda` `cuInit(0)` returns error 304 on a read-only `/proc`), so it can see that other processes exist. Its seccomp filter blocks `ptrace` and direct reads of other processes' memory.
- It answers every job. A compromised server could put one person's text into another person's answers.

### Disclosure 5: The Finished Graph Is Uploaded Outside the TEE

After every build and background update, the Mac app automatically uploads a copy of your finished graph to your Backstory account, so that the AI apps you connect can search it. You have to sign in to build, and no setting turns the upload off. The account server is a normal server, **not** a confidential VM, and we can read the graph there. Nothing in this repository lets you verify that server.

The app does not send the file that the closed code wrote. It makes a new database with only the tables and columns that search reads. That copy holds the derived graph (names, relationships, summaries, places, dates and personal details such as birthdays and allergies, written from your messages), not a table of raw messages. But the closed code writes the text in those fields, so hostile closed code could hide message text there. This is a limit of the design: what we say about the jails covers the build, not this upload.

### Other Limits

- **A grant can be released more than once.** If a worker loses the broker's reply, the broker can answer again: up to three releases in total within a short window, only to the same VM and model-server generation, and each with a fresh attestation.
- **The worker checks the broker less strictly than the Mac does.** See [section 3.2 of the specification](CRYPTO_AND_ATTESTATION_SPEC.md#32-differences-between-the-verifiers).
- **Side channels and physical attacks** on TDX or the H100 are out of scope.

### Test and Review Status

As of December 2026 (updated 2026-12-25):

- **No independent security firm has reviewed this design or code.**
- We ran the jail escape tests on Confidential Space VMs without a GPU and on a live H100 Confidential Space VM (`a3-highgpu-1g`): `jail_escape.py` (14 of 14) and `server_jail_escape.py` (all 14 ways out shut) passed, and `server_jail.py` booted `vllm serve` and served `/v1/chat/completions` inference (keeping `/proc` writable with `nosuid,nodev,noexec` while `/sys` and containerd's `/proc/{sys,bus,fs,irq,sysrq-trigger}` masks stay read-only, because `libcuda` `cuInit(0)` returns error 304 on a read-only `/proc`). One attempt against the model server jail, reading the supervisor's memory, also failed without the jail on the CPU VM, so that line alone is not proof for the jail.
- **Multi-user H100 Confidential Space run (`2026-12-25`, beta build from the same source tree and closed artifacts as production worker `sha256:3e495128...`, using throwaway beta roots):** a complete 4-user synthetic graph-build run with real Qwen 4 weights (`weights_hash = sha256:e13beb89a57d1d1171e7641a8e3b7fa83f9cee58c28e1e07046f4bf28f6e267a`) and both jails active passed on a live `a3-highgpu-1g` Confidential Space VM (`cc_mode=ON`, `cc_feature=SPT`, Confidential Space `261100`): 4 of 4 users succeeded, concurrent tenancy reached 2 (`[1, 2, 1, 1]`), model-server generation rollover (`gen0 -> gen1` at `generation_cap = 3`) succeeded, 0 cross-user canary leaks were detected, and `prefix_cache_probe` confirmed prompt cache hits across both generations.
- **Live production release (`v23` / `v13`, `2026-12-25`):** worker policy `v23` (pinning worker image `sha256:3e495128e17863b70b6a8776c89a18d86fb977608d2535f427184f5e6243e01e` and weights `sha256:e13beb89a57d1d1171e7641a8e3b7fa83f9cee58c28e1e07046f4bf28f6e267a`) and broker release `v13` (pinning broker image `sha256:f91a107619e881463f70a1ed90f232a7ef22581c90940e3606680e91a4c55b3d`) are live in production, signed by `tl-root-1`, and recorded in public Sigstore Rekor at log indices `239946597` and `239948430`.

---

## 4. Release Signing and Root Custody

**Today, one person can approve a release.** The production `roots-v1.json` has a threshold of **1 of 1**: a single P-256 key, `tl-root-1`, on a YubiKey held by Backstory's founder. The code supports a threshold of several keys (`tee/verify/yubikey_ceremony.py`). We plan to move to several independent custodians, but have not done so.

This means that the holder of that key could sign a policy that approves a malicious worker, and the cryptography would not stop it. What Rekor does and does not add:

- The Mac and the broker accept a policy only with an offline inclusion proof for its SHA-256 in the public [Sigstore Rekor](https://docs.sigstore.dev/logging/overview/) log.
- `tee/verify/release_sign.py` submits each hash to Rekor using a **fresh throwaway P-256 key created only for that upload**, and the verifiers check only the payload hash, never the uploader key.
- Rekor therefore proves timestamped inclusion of a known payload hash (preventing backdating once you have the signed file), **not** attribution to `tl-root-1` and **not** public detectability: under a 1-of-1 root key, an operator could log an unattributed hash and ship a targeted policy to one Mac without anyone monitoring Rekor being able to tell it came from Backstory.
- True public observability requires publishing signed payloads alongside a multi-custodian root threshold.
- For the open part, once you have a signed policy, you can rebuild an image and compare its digest. For the closed files, you can see that a hash changed, but not why.

**On the Mac**, release builds accept only a `roots-v1.json` that matches the hash compiled into the app (`ProductionRootsLock.swift`). They refuse signed files older than the versions in `ProductionTrustFloor.swift`, or older than those the Mac has already accepted.

---

## 5. Keys on Your Mac

`CLIENT_EXPORT_KEY` opens your results. It is an X25519 key created on your Mac and kept in the Data Protection Keychain, for this device only and without iCloud sync. When a Secure Enclave is available, a key inside it encrypts the stored copy. The Secure Enclave does not support X25519, so the app decrypts the key into its own memory to use it. Malware that controls the running app could read it.

`RecoveryPhrase.swift` implements an optional backup of this key, encrypted with a random 256-bit secret that is shown as 24 words (HKDF-SHA256 and ChaCha20-Poly1305). Anyone who has both the backup and the words has the key.

---

## 6. Reporting a Vulnerability

Please report jail escapes, attestation bypasses, digest mismatches and protocol bugs privately through GitHub Security Advisories on this repository, or by email to `security@byblio.ai`. Do not test against accounts or data that are not yours.
