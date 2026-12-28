# Fuzzer for the trusted code's parsers

Everything in `tee/tcb` that reads bytes from outside is attacked here with damaged, made-up and
random input. This is a workspace of its own: nothing in it is built into the product, and the
parent's `Cargo.toml` and `Cargo.lock` do not know about it.

| Target | What it attacks |
| --- | --- |
| `json` | The strict JSON parser and `Obj`, with every profile |
| `wire` | The binary message codec, for every message type |
| `attest` | Google's tokens, certificate chains, the pinned roots, signed policies and releases, Rekor proofs |
| `http1` | The broker's HTTP/1.1 reader |
| `http_client` | PID 1's HTTP/1.1 client: heads, chunks, ranges and refusals of a server, and the requests it writes |
| `gcp` | What the metadata server and the scheduler tell PID 1: jobs, claims, addresses, URLs and tokens |
| `broker` | The broker's routes behind that reader (an extra, at half the count) |
| `ffi` | Every function that `tl-ffi` exports, through damaged pointers, lengths and streams |

## Run it

```sh
export PATH="/opt/homebrew/bin:$HOME/.cargo/bin:$PATH"
cd fuzz
cargo test --release -- --nocapture
```

That is 500,000 inputs for each target, in about ten seconds on 36 cores. It needs no network beyond
the crates that the parent workspace already uses, no nightly compiler and no `cargo-fuzz`. A debug
build runs 5,000 inputs for each target.

| Variable | Meaning |
| --- | --- |
| `FUZZ_ITERS` | Inputs for each target |
| `FUZZ_SEED` | Where the random numbers start, decimal or `0x…`; the default is fixed |
| `FUZZ_INDEX` | Run only this one case of the seed |
| `FUZZ_REPLAY` | Run only the input in this file |
| `FUZZ_THREADS` | Threads; the default is one for each core |
| `FUZZ_CORPUS` | Write starting inputs for libFuzzer into this folder |

A long run with a new seed:

```sh
FUZZ_SEED=$RANDOM FUZZ_ITERS=20000000 cargo test --release --test json -- --nocapture
```

## When it finds something

It prints the seed and the index, and saves the input as `artifacts/<target>-<hash>.bin`. Either one
brings the case back:

```sh
FUZZ_SEED=0x5eed7ee020261226 FUZZ_INDEX=<index> cargo test --release --test wire -- --nocapture
FUZZ_REPLAY=$PWD/artifacts/wire-<hash>.bin cargo test --release --test wire -- --nocapture
```

- A case is a function of seed, target and index, so the number of threads does not matter. A change
  to a target's generator gives its indexes other cases; a saved file stays what it was.
- **For `ffi`, trust the saved file, not the index.** The library draws keys for what it seals, so the
  same index holds other sealed bytes in another process.
- A crash that kills the process cannot save anything. `artifacts/in-flight-<target>` then names the
  cases that were running.
- A case that runs for 30 seconds counts as a hang, and stops the run with its seed and index.

Do not fix a finding by relaxing a check here. Add the input to the crate's regression test.

## What counts as a failure

- A panic, also one that the FFI boundary catches; an overflow; a failed debug assertion.
- Memory left behind after a case, or more than 2 MiB plus 100 bytes for each input byte during one.
- A read or write past a buffer of the FFI: each ends at a page that may not be touched, and has
  known bytes in front of it.
- A wrong answer. Each target has a second opinion that does not share the library's code path: another JSON
  parser, another decoder for the messages, two other HTTP readers for each side, a browser's
  reading of a URL, a second reader of jobs and claims, the tree of RFC 6962 word for word, a count of
  who signed, and a model of every FFI stream, of each signed cancel and of each acknowledgement.
- An outcome that the target should reach but did not. This keeps the generators honest: a fuzzer
  whose inputs all fail at the first check would otherwise look perfect.

## With libFuzzer

`fuzz_targets/` holds the same eight targets for libFuzzer, which looks for new paths by itself. The
`libfuzzer` feature downloads `libfuzzer-sys`; nothing else needs it. With a nightly compiler:

```sh
cargo install cargo-fuzz
FUZZ_CORPUS=$PWD/corpus cargo test --release corpus
cargo +nightly fuzz run json --fuzz-dir . --features libfuzzer
```

This has not been tried here, because there is no nightly compiler on this Mac. What has been run is
the stable compiler, without AddressSanitizer:

```sh
export RUSTFLAGS="-Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 \
 -Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table \
 -Cllvm-args=-sanitizer-coverage-trace-compares --cfg fuzzing -Ccodegen-units=1"
CARGO_TARGET_DIR=$PWD/target/libfuzzer cargo build --release --features libfuzzer --bins \
  --target aarch64-apple-darwin
unset RUSTFLAGS
mkdir -p artifacts corpus/json
target/libfuzzer/aarch64-apple-darwin/release/json corpus/json -max_total_time=60 \
  -artifact_prefix=$PWD/artifacts/
```

`FUZZ_REPLAY` also takes the files that libFuzzer saves.

## Findings

Four so far, all fixed: the first three on 2026-12-26, the last on 2026-12-27. None was a crash. The
targets make no exception for them any more, and the regression tests hold the new answers.

1. **Fixed: sizes that cannot add up were accepted.** `MemberCipherMeta::fields` in
   `tl-tee-core/src/wire.rs` multiplied the number of chunks by the tag size with `saturating_mul`, so
   2^60 chunks or more passed with a total of `u64::MAX`. Such a member could never be opened, so
   nothing was exposed. It uses `checked_mul` now, and refuses them.
2. **Fixed: nonces from the far future stayed.** After 256 nonces begun with a clock far ahead,
   `TL_OP_NONCE_BEGIN` in `tl-ffi/src/lib.rs` answered `TL_ERR_CAPACITY` under the right clock. Now a
   full table drops those that expire later than the new one, and a grant takes none that has longer to
   live than a nonce can have. Only the app itself could cause this.
3. **Fixed: control characters were allowed in heads.** `read_head` in `tl-key-broker/src/http1.rs`
   refused NUL in header names only. Now the method must be a token, the target visible ASCII, and a
   header value may hold no control character but a tab.
4. **Fixed: a job could name one bundle twice.** `JobSpec` in `tl-enclave-kernel/src/gcp.rs` refuses early
   what PID 1 would refuse later, as by then the broker may have released the job's only grant. This it
   let through, and `open_inputs` refused it after the release. Whoever writes the job could so waste its
   grant, but nothing was exposed. Now both `tl-job` and a claim are refused at once.

One thing that looks like a leak and is none: nonces from the far future stay in the table until it is
full, so up to 255 of them, about 23 KB, outlive a case. The leak tests therefore fill the table with
nonces of a right clock before they count; see `settle` in `src/targets/ffi.rs`.

## What this does not show

- It is not a proof that there is no undefined behaviour. Neither Miri nor AddressSanitizer has run.
- The broker's socket code is not covered: the thread pool, the deadlines, `read_request` around the
  head parser, and the reading of the launcher's answers over its Unix socket. They need live sockets.
- `broker` signs a token for each new broker, as `refresh_boot_token` takes no other. How it refuses the rest, and
  how the broker keeps its time, is tested in the crate.
- `broker` starts each case with a new broker, so `/release` gets no further than "no such grant".
  What follows, up to the released keys, is tested only by the crates' own tests.
- `gcp` and `http_client` never open TLS or wait for a slow server. A URL that may have the scheduler's token
  is only followed up to the first request for that token, at a port of this machine where nobody listens.
  `Resuming`, bodies from a file and the deadlines are tested in the crate.
- Lengths that promise more memory than there is, and `out_written` inside another buffer, are not
  tried: the FFI's contract forbids both.

Lines reached on 2026-12-26, before these fixes: `json.rs`, `attest.rs` and `trust.rs` all but one each, `wire.rs` 98%,
`tl-ffi/src/lib.rs` 96%, `client_ops.rs` and `stream.rs` 100%, and `read_head` all but one line.

## The quick version in the crates

`cargo test --workspace` in `tee/tcb` runs a small, fixed part of this in each crate:
`tl-tee-core/tests/fuzz_regression.rs`, `tl-key-broker/tests/http1_fuzz_regression.rs` and
`tl-ffi/tests/ffi_fuzz_regression.rs`. They include files from `src/` here by path, so moving or
renaming those breaks the crates' tests. `tl-enclave-kernel/tests/http_gcp_fuzz_regression.rs` does the
same for `http_client` and `gcp`, but takes nothing from here.
