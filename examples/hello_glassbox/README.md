# Hello, GlassBoxTEE

> **Reference Example Only — Excluded from Production Attestation Digests & Independent Security Audit Scope**
>
> 0 bytes of this folder enter `Dockerfile.broker` or `Dockerfile.kernel`. `python3 docker_context.py` proves it.

One confidential job from start to end, on your own computer, in about half a second:

```bash
python3 examples/hello_glassbox/run_hello.py "your text"
python3 -m unittest examples/hello_glassbox/test_hello_glassbox.py -v
```

You need Rust and Python 3.11 or newer. The first run compiles. There is no GPU, cloud account, package or model weight.

## What happens

1. `pack_workload.py` packs `hello_workload/` into `closed-code.tar`. The same files always give the same bytes.
2. The client checks the trust documents and the broker's evidence, seals your text and parks its keys.
3. The kernel attests, gets the keys once, opens the text and starts the box.
4. The real `box_stub.py` checks the archive against its pin and calls the workload, which counts words and asks the
   model one question through PID 1's proxy.
5. The kernel seals the result, signs it and wipes. The client checks the receipt and the manifest, then opens it.
6. Eighteen attacks on the same parts: altered documents, tokens, receipts, manifests, keys, chunks and code, a rollback,
   a revoked image, and a second job for a used VM. Each must be refused with the expected code.

## What is real

| Real | Stand-in |
| --- | --- |
| `tl-ffi` through its C ABI, `tl-key-broker`'s routes and state, `tl-enclave-kernel` from finding its job to its last report: downloads, TLS, job, process starts, proxy and model link | The certificate authorities, Rekor log and launcher: the test authority of `crates/tl-tee-core/tests/testkit`, with real signatures and fixed dates |
| `box_stub.py`: archive check, unpacking, import, results | `model_server.py` instead of vLLM and a model |
| Every signature, key exchange and authenticated chunk | The cloud: a metadata server and a bucket on this computer, which also pass requests on to the broker's routes |

**Not covered:** the Linux sandbox. Users, namespaces, mounts and the system-call filter are off, because they need root on
Linux, so here the workload is an ordinary process of yours. The two programs' own `main.rs` are not started either.

## Files

| File | What it is |
| --- | --- |
| `hello_workload/entry.py` | The workload. Start here to write your own |
| `pack_workload.py` | Makes the archive, and the pins for a kernel build |
| `model_server.py` | Answers like vLLM, without a model |
| `src/main.rs` | The client's side, and the attacks |
| `docker_context.py` | Works out what could enter each attested image |
| `Cargo.toml`, `Cargo.lock` | A package of its own. It adds no crate that the workspace does not already use |
| `tests/e2e/stub_without_seccomp.py` | Where the kernel's test rig looks for the stub |
