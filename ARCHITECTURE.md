# Architecture

Five pieces. Four are trusted, one is not.

| # | Piece | Where it runs | Trusted |
| --- | --- | --- | --- |
| 1 | [`tl-tee-core`](crates/tl-tee-core/) | Inside all the others | Yes |
| 2 | [`tl-key-broker`](crates/tl-key-broker/) | An Intel TDX VM without a GPU | Yes |
| 3 | [`tl-enclave-kernel`](crates/tl-enclave-kernel/) and [`box_stub.py`](stub/box_stub.py) | A TDX VM with one H100 | Yes |
| 4 | [`tl-ffi`](crates/tl-ffi/) and [`swift/`](swift/README.md) | The client's machine | Yes, by the client |
| 5 | [`orchestrator.py`](orchestrator/orchestrator.py), storage, network, scheduler | Anywhere | **No** |

## 1. `tl-tee-core`: every format and every check

No I/O, no clock, no `unsafe` (`forbid(unsafe_code)`). All cryptography comes from `ring`, `rustls-webpki` and
`x25519-dalek`.

- `wire`: the v4 binary format. Each document lists its fields once, and that list both writes and reads it.
- `attest`: Confidential Space tokens with a certificate chain (`x5c`), checked up to a pinned root.
- `trust`: pinned root keys, threshold-signed worker policy and broker release, version floors, Rekor inclusion proofs.
- `stream`: files as sequences of authenticated chunks.
- `crypto`, `json`: thin wrappers, and a bounded reader for documents that others write.

## 2. `tl-key-broker`: holds a job's keys, gives them away once

One static binary in an image `FROM scratch`. It has no disk, no shell and no log of what it holds. Its keys are made at
boot and live in memory, so a restart loses every parked job.

| Route | What it does |
| --- | --- |
| `GET /attest` | The broker's own attestation token, and a signed challenge with a fresh X25519 key |
| `POST /park` | Takes a job's keys, sealed to that challenge and signed by the tenant |
| `POST /release` | Checks a worker's token against the policy and the grant, burns the VM's `instance_id`, seals the keys to that VM and signs a receipt |
| `POST /cancel` | Drops a job for the tenant who parked it, and says how many VMs already got the keys |
| `GET /health` | For probes |

## 3. `tl-enclave-kernel`: PID 1 of a VM that serves one job

It is the first process of the worker VM. It forks every other program before it has a second thread, while there is
nothing secret in memory:

| Program | User | Sees |
| --- | ---: | --- |
| Orchestrator | 10000 | The network and its end of the control channel. No job folder, no artifacts, no model |
| vLLM | 10002 | The weights, the GPU, loopback. No job folder |
| The box: `box_stub.py`, then the workload | 10010 | The job's folders and the pinned archive. No network, no `/proc`, no other process |

Each gets its own mount and IPC namespaces, a new root with only the listed folders, no capabilities and a system-call
filter. The box and the orchestrator also get their own PID namespace; the box and vLLM an empty network namespace.

`box_stub.py` is the first Python code in the box. It installs the system-call allowlist, tries the forbidden doors and
stops if one opens, checks the archive's hash again, unpacks only plain `.py` files, and calls the workload.

The box cannot open a socket. It asks PID 1 for one, and gets one end of a socket pair whose other end is `proxy.rs`. The
proxy rebuilds every request from an allowlist of fields before vLLM sees it.

## 4. `tl-ffi` and `swift/`: the client

Four C functions ([`tl_ffi.h`](crates/tl-ffi/include/tl_ffi.h)): `tl_call` for every operation, and three for streams.
Rust does every check. Swift owns the client's key (Keychain, wrapped by the Secure Enclave when there is one) and the
record of the last accepted result, so an old result can never replace a newer one.

## 5. The orchestrator: untrusted on purpose

It carries encrypted files between a bucket, the broker and PID 1. It holds no key. PID 1 checks every artifact, document
and answer again, so the worst it can do is make the job fail.

## The life of a job

```text
 client                      broker                       worker (PID 1)
   |  1 nonce                   |                              |
   |--------------------------->|                              |
   |  token + signed challenge  |                              |
   |<---------------------------|                              |
   |  checks both against its   |                              |
   |  pinned roots, policy and  |                              |
   |  Rekor proofs              |                              |
   |  2 keys, sealed + signed   |                              |
   |--------------------------->|  3 nonce                     |
   |                            |<-----------------------------|  artifacts match the pins,
   |                            |  token + signed challenge    |  the model answers
   |                            |----------------------------->|  checks the broker as the client did
   |                            |  4 token: job, VM keys,      |
   |                            |    weights, runtime manifest |
   |                            |<-----------------------------|
   |                            |  burns instance_id           |
   |                            |  sealed keys + receipt       |
   |                            |----------------------------->|  5 opens the input, runs the box,
   |                            |                              |    seals the results, signs the
   |  6 receipt, token, manifest, sealed keys, sealed files    |    manifest, wipes
   |<----------------------------------------------------------|    and ends
   |  checks all of it, opens the files, advances its chain
```

### Wire format

Every message between our own programs is the version byte 4, then the fields in a fixed order. Integers are 64-bit
big-endian. Texts, bytes, lists and maps start with a 32-bit length, and map keys ascend. Every value has exactly one
encoding. A missing, extra or malformed field is an error, and **no other version is read**. A signed document ends in 64
bytes of Ed25519 signature over its schema name and its body, so a signature over one kind of document never fits
another.

JSON is left only where someone else decides the format: Google's tokens, Rekor entries, the signed trust documents,
vLLM and the box's job file.

### Attestation

A token must come from Google Confidential Space and chain to the pinned root. Among the claims that are checked: Intel
TDX with an acceptable TCB status, secure boot, no debug, a minimum image version, `STABLE` support, memory monitoring
off, no overridden command or environment, the exact container digest, project, zone and service account. A worker must
also report exactly one H100 with confidential computing `ON`.

The nonces tie a token to what it is for. A broker's names its boot, its signing key and the worker policy it enforces. A
worker's names the broker's challenge, the job, the VM's two public keys, the weights hash and the runtime manifest hash.
A genuine token for anything else does not fit.

### Key release

The broker verifies the token first. Under one lock it then checks that this `instance_id` is unused and that the
client's grant allows this image and these weights, and marks the VM as burnt. A burnt VM gets no other job for the
lifetime of that broker boot (up to a 65,536-VM table cap that fails closed), and the kernel ends after one job anyway.
A grant can allow a replacement VM, at most three in all.

### Files

A file is split into chunks of 1 MiB, each sealed with ChaCha20-Poly1305 under a key made for that file alone. The
associated data of each chunk holds what the file is, the chunk's index and whether it is the last. For a result that
includes the image and weights that made it, the job, the tenant and the previous result. Cutting, reordering, swapping
or extending a file therefore fails. What the opener returns is provisional until the whole file matches the signed
manifest.

### The control channel

PID 1 and the orchestrator share one Unix socket pair and a fixed script of three requests: load, attest, run. Files
travel as open descriptors, never in a message. The first failure ends the script. There is no retry, no status request
and no second job.

## Images and pins

`build.rs` compiles the names, sizes and hashes of the workload, the runtime manifest and the weights into the kernel. A
kernel without pins does not start, and nothing at run time can change them.

[`.dockerignore`](.dockerignore) is an allowlist: a build context holds the manifests, the crates' sources, `box_stub.py`
and `orchestrator.py`. Tests, documents and `examples/` stay out. Check it yourself:

```bash
python3 examples/hello_glassbox/docker_context.py
```
