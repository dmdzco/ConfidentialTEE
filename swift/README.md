# `swift/`: the Mac's side of a sealed job

A SwiftPM package, `ThreadlineTCBClient`, over the C ABI of [`tl-ffi`](../crates/tl-ffi/include/tl_ffi.h).
Rust checks everything that comes from outside. Swift writes the requests in the v4 binary format, owns the
streams, and keeps the client's key and its anti-rollback state.

## What is here

| File | What it does |
| --- | --- |
| `Sources/CThreadlineFFI` | Includes the header by path and links `../target/release/libtl_ffi.a`. Declares nothing |
| `TLCoreBridge.swift` | `TLCoreBridge` (trust, nonce, grant, cancel, the broker's answers, receipt, chain), `TLSealer`, `TLOpener`, `TLCoreError`, and the writer and reader for v4 messages |
| `SecretBytes.swift` | Memory for keys, locked out of swap and overwritten before it is freed |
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
| `tenant` | Makes the test keys if there are none, and prints the tenant id that `park` must be given. A tenant made here starts with an empty floor |
| `park` | Checks the trust documents and the broker, seals each `--input` as one bundle, parks the keys and checks the broker's signed answer. Writes the sealed files and `park_state.json` into `--out-dir`, which must be empty or missing |
| `collect` | Checks the receipt, the manifest and the chain, and puts every file into `--decrypt-dir`, or none. Makes no keys: without the ones that the job was parked with it is `keys_missing` |

- **It keeps its keys in files, so it is not for customers.** The folders are `0700` and the files `0600`.
- It prints one line of JSON with counts, hashes and ids, and an error is one fixed code. No path, message or key.
- `--rekor-proof` is given twice: first the policy's proof, then the broker release's.
- An input must be an upload as the app makes it. The tool does not look inside.
- **A key file is whole or not there.** It is written under another name and renamed, and never over an existing one, so
  commands that start together get the same keys. A damaged key is an error and is never replaced.
- **`park` can be repeated, wherever it stopped.** It seals into a staging folder, adds `park_state.json.pending` with the job,
  the exact request and the hash of every sealed file, and renames all of it to `--out-dir` in one step. Only then
  does it ask the broker to take the job. Before that step `--out-dir` stays as it was, and the same command starts afresh.
  After it, the same command checks the sealed files (`sealed_file_damaged`) and sends the same request, and the broker
  gives the same answer for an hour. Once that is verified the file becomes `park_state.json`, and the same command
  only prints its line again. It tells inputs apart by their number and size, not by what is in them.
  A pending file of another job, or one whose grant has ended, is an error and stays. Take a new `--out-dir` for another job.
- **`collect` can be repeated too.** It opens all files in a staging folder, records the result, and then renames that
  folder to `--decrypt-dir`, which must be empty or missing.
- **The staging folder is `.tl-tcb-staging`, next to the target.** It has one folder per run, named by a UUID, with an `owner` file
  that the run holds locked. A crash can leave one behind, with plain text in it if it was `collect`. The next `park` or
  `collect` with a target in the same place removes it, but only if the `owner` file is right and nobody holds it. A name
  alone is never enough. Folders `.<target>.staging-*` of older versions are not touched any more: remove those by hand.
- **A request to the broker ends after 60 seconds, or 30 without a byte** (`broker_timeout`), and an answer over 1 MiB is
  `broker_answer_too_large`. `BrokerLimits` in `Park.swift` has the numbers.
- **A tenant without a floor is refused**, also one without results: its state may have been deleted. `park` stores one
  only when given a revocation or `--allow-init-floor`, which starts an empty one and the chain at 1 again.
  `collect` has no such switch.
- After the broker's `/attest` answer `park` reads the state again. A revocation that came in meanwhile counts, and
  a result recorded meanwhile is `chain_moved_on`.
- `--decrypt-dir` ends up with a `.metadata_never_index` file and is excluded from Time Machine. The hidden folder has
  both marks before anything is opened into it.
- **Give `--decrypt-dir` a name that ends in `.noindex`, or put it in a folder with such a name.** The marker file alone
  does not stop Spotlight: on macOS 27.2 it still found the text of a file in a marked folder within 5 seconds.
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
  the bundle names and keys with `bundleKeys`. A mix-up is `invalidArgument`, before anything is sealed. So is a
  manifest that the worker would refuse: not 1 to 128 bundles in ascending order, a name that is no id, or
  sizes that cannot be.
- **Give a nonce back with `dropNonce` when no `sealGrant` follows**, say because `/attest` failed. Rust keeps 256 for 15
  minutes each, and then every new job is `capacity`.
- **Call `stateForNextJob` again once `/attest` has answered.** Seal under that floor, and stop if the chain moved.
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
- **Locked memory is best effort.** Each `SecretBytes` has pages of its own, since `munlock` would unlock a neighbour in
  the same page. If the system locks no more, the key works all the same.
- **What is wiped:** requests, answers, and `SecretBytes`, which is all that a `TEESecretStore` hands out. What is
  not: the immutable `CFData` that the Keychain and the Secure Enclave calls answer with. It is copied from
  where it is, without a `Data` in between, and let go at once. No key passes through a JSON coder.
- **Keychain names and the stored key format are those of the app**. A chain the app already
  has, under `threadline.tee.seq.<tenant>`, is continued and not restarted.
- **The anti-rollback state is only in the Keychain**, whole, under `threadline.tee.state-v3.<tenant>`. One
  write replaces it, so a crash leaves the old state or the new one. An item that does not parse or
  validate is `corruptedState` and is never replaced. The store's folder holds empty lock files that are
  never read. A folder or lock that is a link, belongs to someone else or is writable by others is refused.
- **A lost state item looks like a new tenant.** Both have no floor, so `stateForNextJob` and `floorForCollect` throw
  `missingFloor` for either until `raiseFloor` was called, if only with the lowest floor. An item of an older
  version that does not say so has none either, whatever it lists.
- **Call `raiseFloor` with an empty floor only when the tenant's key was just made.** Called without a look at every
  launch, it would hide that the item was lost, and the chain would begin again at 1. This store cannot notice
  an older copy of the Keychain that was put back.
- **Start every job from `stateForNextJob`, and collect under `floorForCollect`**, not under the floor of `state(for:)`.
- **`raiseFloor` stores revocations even when it throws `floorLowered`.** It keeps the higher of each version
  and all revocations, then reports the lower version. Only `invalidFloor` stores nothing: a version outside
  `1...Int64.max`, or a revocation that is not 64 lowercase hex digits with or without `sha256:`.
- **Collect with the documents the job was parked under.** Rust checks them as of park time and refuses ones
  issued later. `TLParkedJob` carries the version floor of that time but not the documents, so the app must
  keep both. Of today's floor only the revocations count: raising a version never strands a parked job.
- **`advance` takes a result only with the job it was verified for**, and records it under that job's tenant. It looks
  at the stored state again under its lock: `revoked` if a revocation came in since the result was verified, and
  `missingFloor` if the state was lost since then, also for a result that is recorded already.
- **The client key is stored raw only on a Mac without a Secure Enclave.** If wrapping fails, creating the
  key fails and nothing is stored. A raw item from an older install is still read.
- **Several Secure Enclave keys can have one tag.** Creation is serialized within the process, and across
  processes with `locks`, which `TEEKeyStoreV3` and `SecureEnclaveWrapper` take. `system()` uses a folder in
  Application Support if it is given none. Unwrapping tries every key with the tag.
- **Every Keychain call names one access group**, the app's first unless `system(accessGroup:)` says otherwise. Without
  a name macOS reads and changes the items of all of its groups. To change the first group of the
  entitlement therefore hides every stored item.
- **Plaintext from `openChunk` is provisional** until `finish` returns. `open` returns only confirmed bytes.
- **`seal` and `open` close their stream on any error.** Start again with a new sealer or opener.
- **An unreadable client key is an error and is never replaced**, because results are sealed to it.

## Size

Lines that are neither blank nor comments, and all lines:

| Production file | SLOC | `wc -l` |
| --- | ---: | ---: |
| `TLCoreBridge.swift` | 606 | 803 |
| `TEEKeyStoreV3.swift` | 241 | 329 |
| `MonotonicSeqStoreV3.swift` | 138 | 189 |
| `SecretBytes.swift` | 51 | 81 |
| `LockDirectory.swift` | 37 | 52 |
| **Total** | **1073** | **1454** |

The count covers `Sources/ThreadlineTCBClient/*.swift`. The C shim is 2 lines, `tl-tcb-cli` is 655 (854) and the tests
are 2823 (3326).
