# Tiny demo: one job through the whole perimeter

This folder runs one invented job through the open-source perimeter on your own machine and checks every step. It takes about a second, needs no GPU and downloads nothing.

> **Demo only.** The extraction here is a small plugin written with the Python standard library, and the model is a stub or a tiny open model such as `Qwen/Qwen2.5-0.5B-Instruct` (about 1 GB). It shows how the perimeter works, not what the product's graphs look like. Production builds pin Qwen 4 in `tee/gen_perimeter/`, through `serving.py` and a `closed-pins.json` of their own, and never ship or run this plugin.

All people, places and messages in it are invented.

## Run it

You need Python 3.12 or newer with `httpx`, `cryptography` and `pyhpke` (they are in `tee/requirements.txt`). Run the commands from the folder that holds `tee/` and `tee_platform/`:

```sh
export PYTHONPATH="$PWD:$PWD/tee:$PWD/tee/dial_render:$PWD/tee_platform/src"

# Stub model, no jail. Works on macOS and Linux.
python3 -m tee.examples.tiny_demo.run_tiny_demo --mode local

# The same, in the real jail. Linux on x86-64 only.
python3 -m tee.examples.tiny_demo.run_tiny_demo --mode local --jail

# Keep the result, then open tiny-demo-out/graph.html in a browser.
python3 -m tee.examples.tiny_demo.run_tiny_demo --mode local --keep-dir tiny-demo-out
```

`--json` prints a report for programs instead of the transcript. The exit status is 0 only if every check held, 1 if one did not, and 2 if this machine or the options cannot run what you asked for.

`--jail` never falls back. On non-Linux or non-x86-64 hosts, the demo stops up front before running anything; on x86-64 Linux without user namespaces, it fails closed when entering the jail. The jail needs Linux 5.12 or newer, and an ordinary user must be allowed to make user namespaces. Many container runtimes and some distributions switch that off.

### With a real model on a GPU

Install vLLM into the same Python environment. The command line is built for the vLLM version that the worker image pins, and an older one may not know every option. Then:

```sh
hf download Qwen/Qwen2.5-0.5B-Instruct --local-dir tiny-weights/base
rm -rf tiny-weights/base/.cache

python3 -m tee.examples.tiny_demo.run_tiny_demo --mode vllm --weights-dir tiny-weights
python3 -m tee.examples.tiny_demo.run_tiny_demo --mode vllm --weights-dir tiny-weights --jail
```

The model must be in `base/`, and nothing else may be in the weights folder, because every file in it is hashed into `closed-pins.json`. With `--jail` the model server gets a jail of its own (`server_jail.py`).

### Only pack the box

```sh
python3 -m tee.examples.tiny_demo.pack_demo --out-dir tiny-demo-pack --stub-weights
```

This writes `closed-code.tar` and `closed-pins.json`. Run it on two machines and compare the hashes: they are the same.

## What each step shows

1. **The client seals its input, the worker opens it.** ChaCha20-Poly1305 gives back the same bytes, and a sealed input with one flipped bit is refused.
2. **The closed code and the weights are packed and pinned.** Two builds of `closed-code.tar` are identical. The archive and every weights file match `closed-pins.json`, which has the format of a production release.
3. **The model server and the job's proxy start.** The real `JobScopedVLLMProxy` stands between the box and the model, with a token drawn for this run.
4. **The box builds the graph.** A separate process checks the archive again, unpacks it and only then imports it. It reaches the model only through connections that the supervisor hands over (`ModelLink`). With `--jail`, the process is locked in before it opens the archive.
5. **Open code draws the page.** Whatever the box left as `graph.html` is thrown away. The open renderer escapes graph text and draws a new page from `graph.db`, with an offline `<meta>` content policy (`default-src 'none'`, `connect-src 'none'`) as a second layer.
6. **The worker seals and signs the result, the client opens it.** The client opens the HPKE key wrap with its private key, checks the Ed25519 signature on the manifest, and gets `graph.db` and `graph.html` back byte for byte.

### The box that misbehaves

By default (`--simulate-hostile`) the box also does two things that a hostile box might do:

- It leaves a `graph.html` with a script that would send data away. Step 5 shows that this page is discarded, with or without a jail.
- It opens a network connection to a listener that the demo holds on this machine. With `--jail` the connection must be refused, or the demo fails. Without a jail nothing stops it, and the transcript says so in a line marked `note`.

`--no-simulate-hostile` leaves both out.

## What this demo does not show

- **Attestation.** There is no confidential machine here, so nothing proves to the client which code ran. The manifest's image digest is all zeros, the graph carries no provenance stamp, and the client takes the worker's signing key on trust. In production that key comes out of a checked attestation.
- **Key release.** The input key stays in one process. In production the client sends it, sealed, to a worker that it has attested.
- **Isolation, unless you pass `--jail`.** Without it the box is an ordinary process of your user.

## Files

| File | What it is |
|---|---|
| `run_tiny_demo.py` | The demo: all six steps and their checks |
| `pack_demo.py` | Packs the box and writes `closed-pins.json` |
| `demo_closed_box/entry.py` | The stand-in for the closed extraction, standard library only |
| `tests/test_tiny_demo.py` | The tests, which need no GPU |
