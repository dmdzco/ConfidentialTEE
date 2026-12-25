# Independent Verification Guide

These are the checks that you can run from a checkout of this repository, without access to Backstory's closed code, model weights or cloud projects. Run every command from the repository root.

## What You Can and Cannot Verify

| You can check | You cannot check from this repository |
|---|---|
| The code of the broker, scheduler, worker supervisor, jails and proxy, and of the Mac verification library | The closed extraction code and the fine-tuned weights. You see only their hashes. |
| That this source builds the image digests in the signed release files | That the notarized Mac app was built from the published library. The app also has closed code, and its build is not reproducible. |
| That the root key signed the release files and that their hashes are in Rekor | Which image is running for someone else. The Mac app and the broker check attestation for each job. |
| That the jails refuse a set of known escape attempts | That no other escape exists |

**A release is verified only if section 2 reproduces the digests in the signed files.** If a digest does not match, this source is not shown to be what that release runs. Releases signed before this repository was published were not built from it and will not match.

---

## 1. Read the Security-Critical Code

1. **Extraction jail:** `tee_platform/src/tee_platform/perimeter/jail.py` (about 430 lines, standard library only).
2. **Model server jail and model file pins:** `tee_platform/src/tee_platform/perimeter/server_jail.py`, `tee/gen_perimeter/model_files.py`.
3. **Closed code loader:** `tee/gen_perimeter/box.py`, `tee/gen_perimeter/artifact_loader.py`, `tee/gen_perimeter/closed-pins.json`.
4. **The jail's one connection:** `tee_platform/src/tee_platform/perimeter/model_link.py`, `tee_platform/src/tee_platform/perimeter/vllm.py`.
5. **Graph page renderer:** `tee/gen_perimeter/page.py`, `tee/dial_render/dial_pkg/`.
6. **Key Broker:** `tee/key_broker/{app,protocol,state,verifier}.py`.
7. **Mac library:** in `macapp/Sources/ThreadlineTEECore/`, start with `TEEGCPAttestationVerifier.swift`, `BrokerAttestationVerifier.swift`, `ReleaseTrustPolicy.swift`, `BrokerReleasePolicy.swift`, `RekorInclusionVerifier.swift`, `ParkGrantSealer.swift`, `BrokeredJobClient.swift` and `TEEKeyStore.swift`.

---

## 2. Rebuild the Images

You need Python 3.12 or later, Docker with `buildx`, and enough disk space for the vLLM base image. Builds target `linux/amd64`. Upstream images are pinned by digest and Python packages by hash. `tee/infra/gcp/images/release-manifest.json` pins BuildKit, the Dockerfile frontend and `SOURCE_DATE_EPOCH`.

```bash
# Worker. This also builds the runtime image that it is based on.
python3 tee/infra/gcp/images/repro_build.py --role worker \
  --verify-against macapp/Resources/TEE/signed-policy.json

# Key Broker
python3 tee/infra/gcp/images/repro_build.py --role key-broker \
  --verify-against macapp/Resources/TEE/signed-broker-release.json

# Scheduler. It is untrusted, so no signed file lists its digest and there is nothing to compare with.
python3 tee/infra/gcp/images/repro_build.py --role scheduler
```

With `--verify-against`, the build fails on a digest that is not in the signed file. `--role worker` also validates every entry of `tee/gen_perimeter/closed-pins.json` (46 `files-v1` weight entries plus `closed_code`) and fails closed on an empty or malformed manifest. Useful options:

- `--dry-run` prepares the build context and prints the plan. It does not need Docker.
- `--source-dir .` builds from a plain directory. By default the script reads the files from a git commit (`--commit`, default `HEAD`).
- `--roots <path>` uses another copy of `roots-v1.json`. The file is always placed at `macapp/Resources/TEE/roots-v1.json` in the build context, so the path does not change the image. Different *contents* do.
- `--out <dir>` keeps the OCI archive and metadata.

**The broker image contains worker digests.** `TL_BROKER_MT_WORKER_DIGESTS` and `TL_BROKER_POOL_WORKER_DIGESTS` are baked into it and change its digest. They are read from `broker_build_args` in `release-manifest.json` (populated for the current release; if you are reproducing an older or alternate release, pass that release's exact values with `--build-arg KEY=VALUE`, and compare them with `multi_tenant_worker_digests` in its signed broker release).

**Compare the closed-file pins.** `weights_hash` in `tee/gen_perimeter/closed-pins.json` must be listed in `allowed_weights_hashes` in the signed policy. The next section prints that list.

---

## 3. Verify the Signed Files and Rekor Proofs Offline

You need the Python packages from the [README](README.md#running-the-tests). Neither command in this section makes network calls.

```bash
PYTHONPATH="$PWD:$PWD/tee:$PWD/tee/shared:$PWD/tee_platform/src" \
  python3 -m tee.verify.verify_public_release \
    --trust-dir macapp/Resources/TEE \
    --roots-lock-swift macapp/Sources/ThreadlineTEECore \
    --min-policy-version 22 --min-broker-release-version 12
```

It exits with 0 only if every check that you asked for passes. It checks:

- that `roots-v1.json` matches the hash pinned in the Mac library's source;
- the root signatures, expiry dates and minimum versions of the worker policy and the broker release;
- both Rekor inclusion proofs, and that they come from the production Sigstore log;
- that the two signed files agree on the project, the worker images and the lowest allowed policy version.

Read the two minimum versions from `macapp/Sources/ThreadlineTEECore/ProductionTrustFloor.swift`. The tool does not read them itself, and the numbers above may be out of date.

To compare images that you rebuilt in section 2 or check `closed-pins.json` against the signed policy, add `--reproduced-worker-digest sha256:<hex>`, `--reproduced-broker-digest sha256:<hex>`, or `--closed-pins tee/gen_perimeter/closed-pins.json`. The tool only compares the values that you give it; it does not build anything. `--json` prints the report as JSON, and `--help` lists the other options.

With `--closed-pins`, the verifier checks `tee/gen_perimeter/closed-pins.json` (schema, `weights_hash` against `allowed_weights_hashes`, non-empty `files-v1` entries, and absence of `image_digest` or `gs://` URLs) and fails closed on an empty or malformed `weights.files` list. Without `--closed-pins`, the checks above do not read `closed-pins.json`.

**What a pass does not show.** The pin comes from the source in this checkout, not from your installed app. Section 4 compares the app's own `roots-v1.json` with this one. A pass also says nothing about which image is running.

<details>
<summary>The core checks in a few lines of Python</summary>

This calls the same signing library directly, so it is shorter to read, not an independent implementation. It leaves out the roots pin and the production log check.

```bash
PYTHONPATH="$PWD:$PWD/tee:$PWD/tee/shared:$PWD/tee_platform/src" python3 - <<'PY'
import hashlib, json, time
from pathlib import Path
from tee.verify import release_sign as rs

trust = Path("macapp/Resources/TEE")
load = lambda name: json.loads((trust / name).read_text())
now = int(time.time())
roots, policy, release = load("roots-v1.json"), load("signed-policy.json"), load("signed-broker-release.json")

p = rs.verify_mac_release_policy(roots, policy, now=now)
policy_sha = hashlib.sha256(rs.b64dec(policy["canonical_payload_b64"])).hexdigest()
rs.verify_mac_rekor_inclusion_bundle(roots, load("rekor-bundle.json"), expected_sha256_hex=policy_sha)

r = rs.verify_broker_release(roots, release, now=now)
release_sha = hashlib.sha256(rs.b64dec(release["canonical_payload_b64"])).hexdigest()
rs.verify_mac_rekor_inclusion_bundle(roots, load("broker-release-rekor-bundle.json"), expected_sha256_hex=release_sha)

print("roots-v1.json sha256:", hashlib.sha256((trust / "roots-v1.json").read_bytes()).hexdigest())
print("threshold:", roots["signature_threshold"], "of", [k["key_id"] for k in roots["root_keys"]])
print("worker policy: v%s payload %s" % (p["policy_version"], policy_sha))
print("  images: ", p["allowed_image_digests"])
print("  weights:", p["allowed_weights_hashes"])
print("broker release: v%s payload %s" % (r["release_version"], release_sha))
print("  images: ", r["allowed_image_digests"])
print("  shared workers:", r["multi_tenant_worker_digests"])
PY
```

Compare the printed `roots-v1.json` hash with `productionRootsSHA256` in `macapp/Sources/ThreadlineTEECore/AppFlavor.swift`, and the two versions with `ProductionTrustFloor.swift`. This applies only the lower floors in `roots-v1.json`.

</details>

**Look in the public log yourself.** Search [Rekor](https://search.sigstore.dev/) for either payload SHA-256 printed above. Search by hash, not by the `log_index` in the bundle: that number is the position within one shard of the log, not Rekor's global index. A Rekor entry holds the payload's hash signed by a throwaway upload key (not the root key and not the policy text), so it proves timestamped inclusion of a known hash rather than attribution; you need the signed file to verify the root signature and see what was approved.

---

## 4. Inspect the Mac App

```bash
APP="/Applications/Backstory Private.app"

# Signature, Developer ID authority, bundle ID, optional --team-id, Hardened Runtime,
# entitlements, notarization, embedded roots-v1.json SHA-256 pin, and private-network scan
macapp/scripts/verify-notarized-tee.sh "$APP"
# To enforce an expected Apple Developer Team ID explicitly:
# macapp/scripts/verify-notarized-tee.sh --team-id <TEAM_ID> "$APP"

# Compare the trust files in the app with this checkout
for f in roots-v1 signed-policy rekor-bundle signed-broker-release broker-release-rekor-bundle; do
  cmp "$APP/Contents/Resources/TEE/$f.json" "macapp/Resources/TEE/$f.json" && echo "same: $f.json"
done
```

`roots-v1.json` must be the same. The signed files can differ if the app and your checkout come from different releases. The app can also download newer signed files, which it checks against the same roots.

These checks show who signed the app and that Apple notarized it. They do **not** show that it was built from the source in this repository.

---

## 5. Run the Tests

### Python and Swift

Follow [Running the Tests](README.md#running-the-tests) in the README. The Python tests include adversarial proxy and jail regression tests (`tee_platform/tests/test_adversarial_proxy_and_jail.py`) covering JSON-schema `$ref`/Draft-04 `id` escapes, streaming/batching/template overrides, connection caps, result-file attacks, and seccomp BPF denials. The Swift tests need macOS 14 or later and a Swift 6 toolchain. They include about 1,100 generated malformed inputs for the JSON parser and attestation verifier.

The H100 attestation fixture, `macapp/Tests/ThreadlineTEECoreTests/Fixtures/synthetic_h100_cc_fixture.json`, is synthetic: a token for a machine that does not exist, signed with a test key. It tests the Swift verifier's rules. It is not evidence that any H100 ran this code.

### Jail escape attempts

**Extraction jail.** This needs x86-64 Linux 5.12 or later with unprivileged user namespaces, and only the Python standard library. Each attempt runs twice: inside the jail, where it must fail, and without the jail, where it should work:

```bash
python3 tee_platform/tests/jail_escape.py
```

**Model server jail.** This has to run inside the worker's runtime image, because it uses vLLM and PyTorch. Attempts that involve cloud services are meaningful only on a Confidential Space VM:

```bash
PYTHONPATH="$PWD/tee_platform/src" python3 tee_platform/tests/server_jail_escape.py
```

Read the output, not only the exit status. The brackets at the end of a line say what happened *without* the jail. If the attempt failed there too, that line is weak evidence for the jail, or none, even if it says `pass`. In our own runs of the model server test, reading the supervisor's memory was such a case (`control did not work either`).

`tee/gen_perimeter/tests/box_linux_check.py` runs a whole job through the jail. It needs the closed extraction package, so it does not run from this repository.

### End-to-end tiny-LLM demo (demo only)

To watch the full pipeline run locally without Backstory's closed extraction package or 58 GB Qwen 4 weights (encrypt -> unpack `closed-code.tar` -> `JobScopedVLLMProxy` + `ModelLink` -> minimal SQLite `graph.db` -> `page.py` discards box-written `graph.html` and draws clean offline Dial HTML -> HPKE + Ed25519 + AEAD seal/decrypt), run the self-contained demo in [tee/examples/tiny_demo/README.md](tee/examples/tiny_demo/README.md):

```bash
PYTHONPATH="$PWD:$PWD/tee:$PWD/tee/dial_render:$PWD/tee_platform/src" \
  python3 -m tee.examples.tiny_demo.run_tiny_demo --mode local
```

Add `--jail` on x86-64 Linux to run the demo extraction inside `jail.py`, or `--mode vllm --weights-dir <dir>` on a Linux GPU host with a small open model (for example `Qwen/Qwen2.5-0.5B-Instruct`). This is a demo harness only; production pins Qwen 4.

---

## 6. Audit the Code and Launch Settings

```bash
export PYTHONPATH="$PWD:$PWD/tee:$PWD/tee/shared:$PWD/tee_platform/src"

# 1. The production Rekor log is pinned, and no shipped Python code turns off JWT signature checks
python3 -m tee.verify.policy_audit release \
  --mac-roots macapp/Resources/TEE/roots-v1.json \
  --broker-roots macapp/Resources/TEE/roots-v1.json \
  --source-root tee
python3 -m tee.verify.policy_audit release \
  --mac-roots macapp/Resources/TEE/roots-v1.json \
  --broker-roots macapp/Resources/TEE/roots-v1.json \
  --source-root tee_platform

# 2. Terraform turns off log redirection, memory monitoring and the serial port, and sets no overrides
python3 - <<'PY'
from pathlib import Path
from tee.verify.policy_audit import Report, check_teegen_launch_policy
report = Report()
check_teegen_launch_policy(Path("."), report)
print(report.findings or "launch settings OK")
raise SystemExit(report.code)
PY

# 3. Terraform formatting (needs Terraform; this is not a security check)
terraform -chdir=tee/infra/gcp/stacks/tee_gen fmt -check -diff
terraform -chdir=tee/infra/gcp/stacks/key_broker fmt -check -diff
```

Step 1 does not look at Terraform, which is why step 2 is separate. Terraform shows what we intend to deploy. What protects a job is that the Mac and the broker check the attested settings, and that the image's launch policy labels forbid overrides.

---

## 7. The Export Manifest

This repository is generated (see [CONTRIBUTING.md](CONTRIBUTING.md)). `PUBLIC_EXPORT_MANIFEST.json` describes the snapshot:

| Field | Meaning |
|---|---|
| `source_commit` | The commit of the private repository that the snapshot was exported from |
| `strict_mode` | Whether the export passed the release gates. A published snapshot has `true`. |
| `files` | The path, size, line count and SHA-256 of every exported file, except the manifest itself |
| `docker_context_digests` | For each public Dockerfile, a SHA-256 over the Dockerfile and the files it can copy: their names, bytes and executable bits |

To check that your checkout matches the manifest:

```bash
python3 - <<'PY'
import hashlib, json
from pathlib import Path
manifest = json.loads(Path("PUBLIC_EXPORT_MANIFEST.json").read_text())
changed = [f["path"] for f in manifest["files"] if hashlib.sha256(Path(f["path"]).read_bytes()).hexdigest() != f["sha256"]]
print("source commit:", manifest["source_commit"], "strict:", manifest["strict_mode"])
print(changed or f"all {len(manifest['files'])} files match")
PY
```

The manifest is not signed. A match shows that the files were not changed after the export, as long as you trust where you got the manifest.

`docker_context_digests` records what the export tool compared between its source commit and this tree. It is not an image digest, and the export tool is not part of this repository. To check what an image holds, rebuild it (section 2).
