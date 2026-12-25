# Architecture

This document follows one graph build from the Mac to the confidential worker and back, and names the code for each step. [CRYPTO_AND_ATTESTATION_SPEC.md](CRYPTO_AND_ATTESTATION_SPEC.md) has the exact formats. [SECURITY.md](SECURITY.md) has the trust assumptions and limits.

---

## 1. The Mac Verifies the Broker and Parks Its Keys

Code: `macapp/Sources/ThreadlineTEECore/`

1. **Check the signed files.** `ProductionRootsLock` compares `roots-v1.json` with a compiled-in hash. `ReleaseTrustPolicy` and `BrokerReleasePolicy` check the root signatures, expiry and minimum versions of `signed-policy.json` and `signed-broker-release.json`. `RekorInclusionVerifier` checks their Rekor proofs offline.
2. **Check the broker.** The Mac calls `GET /v1/teegen/broker/attestation`, which the scheduler relays. `BrokerAttestationVerifier` checks Google's signature on the token, the platform claims, the broker's image digest and two nonces. The nonces bind the Mac's challenge and the broker's identity: its boot ID, X25519 and Ed25519 public keys, and active worker policy. That policy must be the one that the Mac verified in step 1.
3. **Encrypt and park.** The Mac encrypts its messages with ChaCha20-Poly1305 and uploads the ciphertext. `ParkGrantSealer` signs a grant that names the job and the images and weights the user accepts, and seals the input keys to the broker with HPKE.

The Mac can now go offline. The broker (`tee/key_broker/state.py`) keeps the grant only in memory and removes expired grants every 30 seconds. If the broker restarts, all parked grants are lost and the Mac has to start again.

## 2. The Scheduler Finds a Worker

Code: `tee/scheduler/`

The scheduler is a Cloud Run service. It keeps job records in Firestore and ciphertext in Cloud Storage, and starts and deletes `a3-highgpu-1g` VMs. It never has a decryption key.

It gives a worker up to four jobs at a time. In the standard mode (`shared_tee_v1`), at most four different people share one model-server generation. A fifth waits until the model server restarts. The code also has a mode for up to 16 people per generation, but the broker's entry point does not enable it.

## 3. The Worker Boots

Code: `tee/gen_perimeter/`, `tee_platform/src/tee_platform/perimeter/`

This all happens before the worker asks for any user's keys.

1. **Load the closed files.** The worker image has open code and `/opt/threadline/closed-pins.json`, which lists the path, size and SHA-256 of every closed weight file (46 `files-v1` entries for the Qwen 4 weights), and the size and SHA-256 of the closed code archive. The worker, `repro_build.py --role worker` and `verify_public_release.py --closed-pins` all fail closed if `weights.files` is empty or invalid. `artifact_loader.py` downloads the files from the storage bucket into `/opt/tl-artifacts` (outside `/tmp`, outside `PYTHONPATH`, and outside vLLM's writable scratch) and verifies them before any user keys are requested:
   - The code archive (`closed-code/<sha256>.tar`) is verified as raw bytes and stored unopened.
   - Each weight file (`weights.format: "files-v1"`, content-addressed at `weights/<sha256>`) is fetched directly as raw bytes into a `.partial` file, verified for exact size and SHA-256, and atomically renamed into `/opt/tl-artifacts/weights` (**no** unjailed tar parser touches the weights). Files are marked read-only (`0444`/`0555`), `model_files.py` checks that the model's base folder holds only `.safetensors` files and the 13 pinned public Qwen files, and the loader checks the hash of the whole weights folder (`weights_hash`).
2. **Start the model server in a jail.** `server_jail.py` gives vLLM its own user, mount, network and IPC namespaces.
   - **It gets:** loopback networking, `/opt/tl-artifacts/weights` (read-only), the GPU devices, a scratch folder (cleared on generation rollover), one folder for its socket, `/proc` mounted `nosuid,nodev,noexec` (keeping `/proc` writable because `libcuda` `cuInit(0)` returns CUDA error 304 on read-only `/proc`), and `/sys` plus containerd's `/proc/{sys,bus,fs,irq,sysrq-trigger}` masks read-only.
   - **It does not get:** job folders, the attestation socket or the metadata server.
   - **Its seccomp filter is a denylist.** It blocks new namespaces, mounts, `ptrace`, reads of other processes' memory, `bpf`, `io_uring` and similar calls, and all socket families except Unix, IPv4, IPv6 and netlink.
3. **Test it.** `serving.py` sends a test request, and `cache_probe.py` checks the prompt cache.

## 4. The Worker Gets the Keys

Code: `tee/gen_perimeter/batch_supervisor.py`

1. The supervisor stops sending model requests, pauses the model server and every running job with `SIGSTOP`, and checks in `/proc` that they have stopped. A 15-second timer limits this pause. If it fires, the key-handling process is killed.
2. A separate, short-lived process creates new X25519 and Ed25519 keys. It gets a Google attestation token that binds them, and checks the broker's attestation, signed release and Rekor proof against the `roots-v1.json` in its image.
3. The broker checks the worker (`verifier.py`) and seals each job's keys to it. It also signs a receipt.
4. The process decrypts each job's input into that job's folder and passes the Ed25519 signing seed to the supervisor through a pipe. It overwrites its copies of the input keys and exits. The other processes then continue.

## 5. The Closed Code Runs in a Jail

Code: `tee/gen_perimeter/box.py`, `tee_platform/src/tee_platform/perimeter/jail.py`

Each job gets its own process, with no signing seed and no scheduler credentials. **Before** it opens the closed archive, it enters the jail:

- new user, mount, network and IPC namespaces, with no network interface configured. There is no separate process namespace, but `/proc` is not visible;
- a new, small root file system with read-only code and this job's folders (`work`, `in`, `uploads`, `tmp`), mounted `nosuid,nodev,noexec`;
- no Linux capabilities, and no way to gain privileges;
- a seccomp **allowlist**. New sockets, `fork`, `exec`, `ptrace`, mounts, namespaces and system statistics such as `statfs` and `sysinfo` are refused. Threads are allowed. The process is killed if it uses a non-x86-64 system call;
- `/dev/null` for input and output, and one open connection to the model proxy.

`_try_the_doors()` then tries several forbidden actions and stops the job if one works. Only after that does `box.py` check the archive's hash again in RAM, unpack its regular `.py` files into a fresh temporary folder inside the jail and run them. The mount flags (`nosuid,nodev,noexec`) prevent `execve` from those folders, though seccomp already denies `execve` and permits `mmap`/`mprotect` for Python's runtime, so containment relies on the namespaces, empty network, read-only root and seccomp allowlist rather than `noexec`.

**The model proxy** (`JobScopedVLLMProxy` in `vllm.py`) runs outside the jail and is the job's only connection:

- It allows two routes: list the models, and chat completions.
- Messages must be text. Images, URLs, streaming, several answers per request, and JSON schemas that refer to something outside themselves are refused.
- Unknown request fields are removed, and the cache salt is always set by the proxy.
- Cache counts are removed from the answers.
- Each job has its own access token, at most 256 connections, and a 120-second limit on silent connections.

## 6. Open Code Draws the Page

Code: `tee/gen_perimeter/page.py`, `tee/dial_render/dial_pkg/`

The supervisor deletes any `graph.html` that the closed code left. A new process enters a second jail, this time with no connection at all, reads `graph.db` and draws the page. If this fails, the user gets the graph without the page.

## 7. The Worker Seals the Results

Code: `tee/gen_perimeter/sealer.py`, `tee_platform/src/tee_platform/core/crypto.py`

The worker encrypts each result file with new keys, seals those keys to the Mac's public key, and signs a manifest with its attested key. It uploads the results through the scheduler and deletes the job's folder. The files are `graph.db`, `graph-state.json` and, when present, `graph.html`, `telemetry.json` and `answers.bin`. The scheduler can read the manifest, which has the exact size and hash of each file.

## 8. The Mac Verifies and Decrypts

Code: `ParkGrantSealer.swift`, `BrokeredJobClient.swift`, `DirectJobKeyRelease.swift`

The Mac checks the broker's receipt, then checks the worker's TDX and H100 attestation itself. It checks the manifest signature, the sequence number and the link to the previous result, and decrypts the files. If the broker's signed count of people on the machine is present, the app can show it.

This check happens **after** the work is done. Before that, the broker decides whether a worker gets the keys, which is why the Mac attests the broker first.

The Mac app then automatically uploads a copy of your finished graph to your Backstory account. That is a normal server that can read it, and none of the protection described here covers it. See [Disclosure 5](SECURITY.md#disclosure-5-the-finished-graph-is-uploaded-outside-the-tee).

---

## Network and Storage

Terraform: `tee/infra/gcp/stacks/`

- **Worker and broker VMs** have no external IP address. Firewall rules deny all outgoing traffic except TCP 80 and 443 to Google's private API addresses (`199.36.153.8/30`). Port 80 is for a certificate download by Confidential Space. The worker accepts no incoming connections.
- **The broker** has a fixed internal address and accepts connections only from the scheduler's subnet, on TCP port 8443.
- **Storage:** the `bundles` and `results` buckets hold ciphertext, and the worker's account has no access to them. The `artifacts` bucket (provisioned outside `tee_gen`) holds the closed files, and `tee_gen` grants the worker's account read-only access without granting the untrusted scheduler write or delete access.

The operator controls these settings and can change them. They are a second layer of defense. Confidentiality must not depend on them, which is why the jails and the attestation checks exist.
