# `swift/`: the Mac's side of a sealed job

A SwiftPM package, `ThreadlineTCBClient`, over the C ABI of [`tl-ffi`](../crates/tl-ffi/include/tl_ffi.h).
Rust checks everything that comes from outside. Swift writes the requests in the v4 binary format, owns the
streams, and keeps the client's key and its anti-rollback state.

## What is here

| File | What it does |
| --- | --- |
| `Sources/CThreadlineFFI` | Includes the header by path and links `../target/release/libtl_ffi.a`. Declares nothing |
| `TLCoreBridge.swift` | `TLCoreBridge` (trust, nonce, grant, cancel, the broker's answers, receipt, chain), `TLSealer`, `TLOpener`, `TLCoreError`, and the writer and reader for v4 messages |
| `SecretBytes.swift` | Memory for keys, overwritten before it is freed |
| `TEEKeyStoreV3.swift` | The client export key: Data Protection Keychain, wrapped by the Secure Enclave when there is one |
| `MonotonicSeqStoreV3.swift` | Per tenant, in one Keychain item: the last accepted result, the oldest acceptable releases, all known revocations |
| `LockDirectory.swift` | A private folder of empty lock files, for one writer at a time across threads and processes |
| `Sources/tl-tcb-cli` | A command-line tool over the library, for test runs |

## Build and test

```bash
export PATH="/opt/homebrew/bin:$HOME/.cargo/bin:$PATH"
cd "$(git rev-parse --show-toplevel)"
MACOSX_DEPLOYMENT_TARGET=14.0 cargo build --release -p tl-ffi   # writes target/release/libtl_ffi.a
swift test --package-path swift
```

Without `MACOSX_DEPLOYMENT_TARGET` the linker warns that some objects were built for a newer macOS.
SwiftPM does not notice a new `libtl_ffi.a`: run `swift package --package-path swift clean` after a
rebuild. Never commit `.build/`, `target/` or a `.a` file.

The tests call the real library. A test authority made afresh in each run plays the release signers, the
Rekor log, the broker and the worker, and no key of it is stored. The Keychain and the Secure Enclave are
behind protocols and replaced in the tests, so nothing prompts. **The real two have therefore not been
exercised here**: that needs a signed app with the `keychain-access-groups` entitlement.

## `tl-tcb-cli`

Parks one job and collects its result, as an app would, for test runs. Called without a command it prints its flags.

| Command | What it does |
| --- | --- |
| `tenant` | Makes the test keys if there are none, and prints the tenant id that `park` must be given |
| `park` | Checks the trust documents and the broker, seals each `--input` as one bundle, parks the keys and checks the broker's signed answer. Writes the sealed files and `park_state.json` |
| `collect` | Checks the receipt, the manifest and the chain, and puts every file into `--decrypt-dir`, or none |

- **It keeps its keys in files, so it is not for customers.** The folders are `0700` and the files `0600`.
- It prints one line of JSON with counts, hashes and ids, and an error is one fixed code. No path, message or key.
- `--rekor-proof` is given twice: first the policy's proof, then the broker release's.
- An input must be an upload as the app makes it. The tool does not look inside.
- **`park` can be repeated when its answer was lost.** It writes `park_state.json.pending`, with the job and the exact
  request, before it asks the broker, and renames it to `park_state.json` once the broker's answer is verified. The
  same command then sends the same request, and the broker gives the same answer for an hour. A pending file
  of another job, or one whose grant has ended, is an error and stays. Take a new `--out-dir` for another job.
- **`collect` can be repeated too.** It opens all files in a hidden folder next to `--decrypt-dir`, records the
  result, and then renames that folder to `--decrypt-dir`, which must be empty or missing. A crash can
  leave the hidden folder behind, with plain text in it. The next `collect` to the same place removes it.
- `--grant-seconds` is 60 to 86,400, and a job id has at most 122 bytes, since its grant is `grant-<job id>`. Both are
  checked before anything is sealed.

## Rules that are easy to break

- **The header is the contract.** It lists the fields of every message in order, and has four entrypoints. A key
  has no length in front of it, so the writer refuses one that is not 32 bytes. An answer that does not fit
  the layout is `malformedAnswer`.
- **Give `sealGrant` the broker's `/attest` answer as it came**, and send `TLSealedGrant.parkRequest` to `/park`
  as it is. The bridge takes the answer apart and writes both parts again, so nothing in it can pose as
  another field of the request. The broker's boot id comes back in `TLParkedJob`; there is no way to pass one.
- **`TLSealedBundle.inputManifest` gives the manifest and its hash.** Never build either by hand: the grant
  commits to those exact bytes. Give `sealGrant` the manifest as well: it compares the hash with the terms, and
  the bundle names and keys with `bundleKeys`. A mix-up is `invalidArgument`, before anything is sealed.
- **`sealGrant` refuses what the floor lists as revoked**, also the broker's own image. Its comment lists what
  leaves the nonce unspent. Only a sealed grant or a broker that does not prove itself spends it.
- **Check the broker's answers**: `verifyParkAck` before the job counts as parked, `verifyCancelAck` after a
  cancel. `cancelRequest` makes the whole body of `/cancel`. It cancels that one grant, not a later one of the
  same job.
- **`TLParkedJob.brokerImageDigest` is needed to collect.** Once that image is revoked, collection is `revoked`.
  A job stored before the field existed does not decode, so it cannot be collected. The same goes for
  `approvedWorkerPolicySha256`: collection with any other policy than that one is `trust`.
- **Give `verifyReceiptAndManifest` the stored chain** (`chain:`). A result that neither follows it nor is the last one
  is then refused before any of it can be opened. Without it, call `advance` before using anything of the result.
- **Only `verifyReceiptAndManifest` makes a `TLVerifiedResult`.** It cannot be decoded or constructed by the app,
  and it carries the job it was verified for, so `TLOpener` needs no other.
- **A sealer's output does not open in an opener.** `TLSealer` writes input bundles for the worker and
  `TLOpener` reads the worker's results, under different associated data.
- **Never wipe CryptoKit's `rawRepresentation`.** It is a view of the key's own memory, so wiping it
  destroys the live key. Copy it into `SecretBytes`.
- **What is wiped:** requests, answers, and `SecretBytes`, which is all that a `TEESecretStore` hands out. What is
  not: the immutable `CFData` that the Keychain and the Secure Enclave calls answer with. It is copied from
  where it is, without a `Data` in between, and let go at once. No key passes through a JSON coder.
- **Keychain names and the stored key format are those of the app**. A chain the app already
  has, under `threadline.tee.seq.<tenant>`, is continued and not restarted.
- **The anti-rollback state is only in the Keychain**, whole, under `threadline.tee.state-v3.<tenant>`. One
  write replaces it, so a crash leaves the old state or the new one. An item that does not parse or
  validate is `corruptedState` and is never replaced. The store's folder holds empty lock files that are
  never read. A folder or lock that is a link, belongs to someone else or is writable by others is refused.
- **A lost state item looks like a new tenant.** The next result is then refused, because it does not follow
  an empty chain, but the floor and the revocations are gone until `raiseFloor` is called again. Call it at
  every launch with what the app knows.
- **Collect under `floorForCollect`**, not under the floor of `state(for:)`. It throws `missingFloor` for every tenant
  without a stored floor, also for one the store knows nothing of: whoever has a job to collect is not new.
- **`TEETenantState.isMissingFloor`** is true for a tenant that is known but has no floor. That is so after an update
  from the older app, and when the item was lost and the older app's chain took its place. It stays true until
  `raiseFloor` is called, if only with the lowest floor. **Start every job from `stateForNextJob`**, which throws
  `missingFloor` until then. `tl-tcb-cli park` does; there a revocation flag starts a new floor,
  also for `collect`.
- **`raiseFloor` stores revocations even when it throws `floorLowered`.** It keeps the higher of each version
  and all revocations, then reports the lower version. Only `invalidFloor` stores nothing: a version outside
  `1...Int64.max`, or a revocation that is not 64 lowercase hex digits with or without `sha256:`.
- **Collect with the documents the job was parked under.** Rust checks them as of park time and refuses ones
  issued later. `TLParkedJob` carries the version floor of that time but not the documents, so the app must
  keep both. Of today's floor only the revocations count: raising a version never strands a parked job.
- **`advance` takes a result only with the job it was verified for**, and records it under that job's tenant.
- **The client key is stored raw only on a Mac without a Secure Enclave.** If wrapping fails, creating the
  key fails and nothing is stored. A raw item from an older install is still read.
- **Several Secure Enclave keys can have one tag.** Creation is serialized within the process, and across
  processes when `TEEKeyStoreV3` is given `locks`. Unwrapping tries every key with the tag.
- **Plaintext from `openChunk` is provisional** until `finish` returns. `open` returns only confirmed bytes.
- **`seal` and `open` close their stream on any error.** Start again with a new sealer or opener.
- **An unreadable client key is an error and is never replaced**, because results are sealed to it.

## Size

Lines that are neither blank nor comments, and all lines:

| Production file | SLOC | `wc -l` |
| --- | ---: | ---: |
| `TLCoreBridge.swift` | 577 | 763 |
| `TEEKeyStoreV3.swift` | 214 | 287 |
| `MonotonicSeqStoreV3.swift` | 130 | 178 |
| `SecretBytes.swift` | 45 | 72 |
| `LockDirectory.swift` | 34 | 47 |
| **Total** | **1000** | **1347** |

The count covers `Sources/ThreadlineTCBClient/*.swift`. The C shim is 2 lines, `tl-tcb-cli` is 443 (559) and the tests
are 2163 (2553).
