# Cryptography & Attestation Specification

This specification covers the wire formats shared by the macOS library (`macapp/Sources/ThreadlineTEECore/`, Swift and Apple CryptoKit), the Key Broker (`tee/key_broker/`, Python), and the H100 worker (`tee/gen_perimeter/` and `tee_platform/`, Python with `pyhpke` and `cryptography`).

There are two protocol modes, and their constants are **not** interchangeable:

- **Brokered mode** is the production path. The Mac seals keys to the Key Broker, which later releases them to an attested worker. Sections 3 to 6 describe it.
- **Direct mode** is an older path where the Mac seals keys straight to one worker. Its code and test vectors are still in the tree, but the worker entry point (`gen_perimeter.runner`) refuses such jobs. Section 7 lists its constants.

If this document and the code disagree, the code and the golden vectors in section 8 are authoritative. Please report the mismatch.

---

## 1. Shared Primitives and Encoding

| Item | Value |
|---|---|
| Attestation issuer (`iss`) | `https://confidentialcomputing.googleapis.com` |
| Attestation signing keys (JWKS) | `https://www.googleapis.com/service_accounts/v1/metadata/jwk/signer@confidentialspace-sign.iam.gserviceaccount.com` |
| Attestation signature | RS256, RSA modulus of at least 2048 bits |
| HPKE (RFC 9180, Base mode) | DHKEM(X25519, HKDF-SHA256) `0x0020`, HKDF-SHA256 `0x0001`, ChaCha20Poly1305 `0x0003` |
| Input and output encryption | ChaCha20-Poly1305 with a random 12-byte nonce, encoded as `nonce \|\| ciphertext \|\| tag` |
| Protocol message signatures | Ed25519 |
| Release signatures | ECDSA P-256 with SHA-256, raw 64-byte `r \|\| s` (production root), or Ed25519 |
| Canonical JSON | Sorted keys, separators `,` and `:`, UTF-8 with non-ASCII characters left unescaped, no trailing newline |

In this document `||` means concatenation, `\0` is one zero byte, and `hex()` is lowercase. HPKE messages are sent as `enc (32 bytes) || ciphertext`.

---

## 2. Signed Releases and Rekor

Two root-signed envelopes are checked against `roots-v1.json`. The macOS library requires the bundled `roots-v1.json` to match a SHA-256 compiled into the app (`ProductionRootsLock.swift`, `AppFlavor.swift`).

| | Worker policy (`signed-policy.json`) | Broker release (`signed-broker-release.json`) |
|---|---|---|
| Signed bytes | the canonical payload | `"threadline/broker-release/v1\0" \|\| canonical payload` |
| Version field | `policy_version` | `release_version` |
| Approves | `allowed_image_digests`, `allowed_weights_hashes` | `allowed_image_digests`, `multi_tenant_worker_digests` |
| Also binds | `issued_at`, `expires_at`, `min_swversion`, `allowed_zone_prefixes`, `project_id`, `service_account` | `schema` (`tl.broker-release/v1`), `issued_at`, `expires_at`, `min_swversion`, `project_id`, `service_account`, `audience`, `hwmodel`, `cobatch_mode`, `require_support_attribute`, `min_worker_policy_version`, `max_grant_ttl_seconds` |

The worker policy has no domain prefix. The broker release has one, so a policy signature cannot be replayed as a broker release.

**Checks, in order:** at least `signature_threshold` distinct root keys sign the payload; the payload parses; it has not expired; its version is not below the floor. The Mac's floor is the highest of the value in `roots-v1.json`, the value compiled into `ProductionTrustFloor.swift`, and the highest version this Mac has accepted before (kept in the Keychain).

**Rekor proof** (`rekor-bundle.json`, `broker-release-rekor-bundle.json`), checked offline:

1. The log ID is pinned in `roots-v1.json`.
2. The log's signature over the checkpoint is valid. This is checked before the checkpoint is used.
3. The RFC 6962 audit path (leaf prefix `0x00`, node prefix `0x01`) leads from the entry to the checkpoint's root hash.
4. The entry is a `hashedrekord` whose `spec.data.hash.value` equals the SHA-256 of the canonical payload.

**What the proof does not show.** `submit_rekor_hashedrekord` in `tee/verify/release_sign.py` signs each Rekor `hashedrekord` upload with a fresh throwaway ephemeral P-256 key generated only for that upload — **not** with `tl-root-1`. The entry contains the payload's hash and that ephemeral key/signature, **not** the policy text and **not** the root key. The verifiers do not check consistency between checkpoints, do not require witness signatures, and do not compare the key or signature inside the entry with the envelope (the root signature is checked separately on the envelope). Rekor therefore proves timestamped inclusion of a known payload hash, not root-key attribution or public detectability of targeted releases.

---

## 3. Verifying a Google Attestation Token

Google Confidential Space issues the token. GPU claims in it are Google's statement about the GPU: no code in this repository checks a raw NVIDIA report, and none checks a raw Intel TDX quote.

### 3.1 Checks made by both the Mac and the broker

`TEEGCPAttestationVerifier.swift` (Mac) and `tee/key_broker/verifier.py` (broker, for worker tokens) both require:

- A token of at most 65,536 bytes and a header of at most 4,096, `alg` = `RS256`, no `crit`, and a known `kid`. The signing keys come from the fixed URL above, never from the token.
- A valid RS256 signature, checked **before** any claim is trusted.
- The issuer above and the exact audience for the role.
- Integer `iat`, `nbf` and `exp`; not expired; at most 900 seconds old; at most 60 seconds of clock skew.
- `swname` = `CONFIDENTIAL_SPACE`, `hwmodel` = `GCP_INTEL_TDX`, `secboot` = `true`, `dbgstat` = `disabled-since-boot`, and `swversion` at or above the signed minimum (the Mac library's compiled floor is `260400` in `TEEProtocolConstants.swift`, while the live signed production policy raises `min_swversion`, e.g. `>= 261100` for H100 CC).
- `support_attributes` contains `STABLE` and nothing with "debug" in it; `monitoring_enabled` is exactly `{"memory": false}`.
- `image_digest` is in the signed release. `cmd_override` and `env_override` are absent or empty; `null` is rejected.
- Project, zone prefix and service account match the signed release.
- For workers: `nvidia_gpu.cc_mode` = `ON`, `cc_feature` = `SPT`, and exactly one GPU with `hwmodel` = `GCP_NVIDIA_H100`.
- `eat_nonce` equals the expected list, in order.

### 3.2 Differences between the verifiers

The verifiers are separate implementations and are not identical:

| Check | Mac | Broker (worker token) | Worker (broker token) |
|---|---|---|---|
| JSON parser rejects duplicate keys | Yes (`StrictJSON.swift`) | No (PyJWT) | No (PyJWT) |
| TDX TCB status | Not checked | `REVOKED` is rejected; any other status that is not up to date is only logged | Not checked |
| Numeric `instance_id` required | No | Yes | No |
| `STABLE`, debug attributes, `monitoring_enabled`, zone, 900-second age limit | Yes | Yes | **Not checked** |

The last column is `_verify_broker_identity_from_batch_doc` in `tee/gen_perimeter/batch_supervisor.py`. The worker uses it to make sure that it is talking to an approved broker. It does check the signed broker release, the Rekor proof, the image digest, Secure Boot, `dbgstat`, the OS version floor, the overrides, project, service account and nonces.

### 3.3 Nonces

**Broker token**, audience `https://byblio.ai/threadline/attestation/key-broker/v2`:

```text
eat_nonce[0] = hex(SHA256("threadline-gcp-broker-challenge-v2\0" || client_nonce_32B))
eat_nonce[1] = hex(SHA256("threadline-gcp-broker-identity-v2\0"  || canonical_json(identity)))
```

`identity` (`tl.broker-identity/v2`) has `schema`, `boot_id`, `hpke_pub_b64`, `sign_pub_b64`, `active_policy_sha256`, `active_policy_version`, `cobatch_mode` and `max_grant_ttl_seconds`. The Mac also requires the active policy's hash and version to equal those of the worker policy that it verified itself.

**Worker token**, audience `https://byblio.ai/threadline/attestation/tee-gen-batch/v1`:

```text
eat_nonce[0] = hex(SHA256("threadline-gcp-batch-x25519-v1\0" || broker_nonce_32B || worker_x25519_pub_32B))
eat_nonce[1] = hex(SHA256("threadline-gcp-batch-bind-v1\0"   || broker_nonce_32B || canonical_json({
                 attempt_id, batch_commitment, batch_id, broker_boot_id,
                 runtime_manifest_hash, worker_ed25519_pub })))
```

- `worker_ed25519_pub` is base64.
- `batch_commitment` is the SHA-256 of canonical JSON with `attempt_id`, `batch_id` and `jobs`. `jobs` is sorted by `job_id`, and each entry has `grant_digest`, `grant_id`, `input_manifest_sha256`, `job_id`, `prev_manifest_hash`, `seq` and `tenant_id`.
- `runtime_manifest_hash` is the SHA-256 of `/opt/threadline/closed-pins.json`.

**How the closed files are bound.** `closed-pins.json` is part of the worker image, so the attested `image_digest` already commits to the hashes of the closed code and weights. `runtime_manifest_hash` and `weights_hash` are values that the worker's code reports about itself. They can be relied on only because the attested image contains the open code that checks the files before reporting them. The broker and the Mac compare `weights_hash` with the signed policy. They do not compare `runtime_manifest_hash` with a signed value.

---

## 4. Parking Keys (Mac to Broker)

The Mac encrypts its input bundles, then gives the broker a signed and sealed grant.

- **Tenant identity:** `tenant_id` = SHA-256 of the tenant's Ed25519 public key.
- **Grant:** `tl.park-grant/v2`, signed by the tenant under `"threadline/park-grant-v2\0"`. It binds the job, the broker's one-time `challenge_id`, `input_manifest_sha256`, `seq`, `prev_manifest_hash`, the worker image digests and weights hashes that the tenant accepts, and the sharing consent (`cobatch`). The app asks for `shared_tee_v1` with `max_tenants` 4. `max_attempts` must be 1. The lifetime is 60 to 86,400 seconds, and at least 3,600 for shared jobs.
- **Sealed contents:** the input bundle keys, the prior state key and `client_export_pubkey`.

```text
info = "threadline-broker-park-v2\0" || SHA256(canonical broker identity) || SHA256(canonical worker policy)
aad  = canonical_json({aad_version: "tl.park-aad/v2", approved_worker_policy_sha256, broker_boot_id,
                       broker_identity_sha256, challenge_id, cobatch, grant_id, job_id, tenant_id})
```

Both hashes in `info` are 32 raw bytes. The broker acknowledges with a message signed under `"threadline-broker-park-ack-v1\0"`.

---

## 5. Releasing Keys (Broker to Worker)

1. The worker sends its attestation token and, in shared-pool mode, a `worker_pool_state` signed under `"threadline/worker-pool-state/v1\0"`. The state has `boot_nonce`, `worker_mode`, `release_seq`, `generation`, `gen_tenant_ids`, `active_job_ids` and, optionally, `pinned_broker_epoch`.
2. The broker checks the token, the signed worker policy, the digests approved for sharing, each tenant's own grant, and the limits on people per model-server generation.
3. The broker seals each job's keys to the worker's attested X25519 key:

```text
info = "threadline-broker-release-v1|" || SHA256(worker_jwt) || SHA256(broker_ed25519_pub)
aad  = canonical_json({attempt_id, batch_commitment, batch_id, broker_boot_id, grant_digest, grant_id,
                       input_manifest_sha256, job_id, prev_manifest_hash, seq, tenant_id,
                       worker_ed25519_pub_b64, worker_jwt_sha256})
```

**One grant is not always one release.** An identical request can get the same cached response for up to one hour. In shared-pool mode, the broker can also release the same batch up to three times in total within a short window. A repeat goes only to the same VM instance, boot nonce, release sequence and generation, and needs a fresh attestation. After that the job ID stays blocked for as long as the broker process runs. A broker restart loses every parked key and every such record, and creates new broker keys, so old grants cannot be opened.

### Receipts

The broker signs a **Receipt v2** (`tl.broker-release-receipt/v2`, 29 fields) for each job under `"threadline/broker-release-receipt/v2\0"`. It has the worker's keys, image digest, weights hash, nonces and token hash, the job's sequence data, and a Merkle proof that the job was in the batch. The tree splits like RFC 6962 but uses its own hash prefixes:

```text
leaf = SHA256("tl-batch-leaf-v1\0" || canonical_json({grant_digest, grant_id, job_id, released_envelope_sha256, tenant_id}))
node = SHA256("tl-batch-node-v1\0" || left || right)
```

For shared machines the broker also signs a **pool addendum** (`tl.broker-pool-addendum/v1`) under `"threadline/broker-pool-addendum/v1\0"`. It is bound to the receipt by hash and says how many people were on the machine at release, how many this model-server generation had taken so far, and the maximum. The scheduler relays it and can withhold it. The Mac then shows only the maximum from the user's own grant, and still accepts the result.

---

## 6. Sealing Results (Worker to Mac)

1. The worker creates two random 32-byte keys: `K_graph` and `S_next`. `S_next` encrypts `graph-state.json`. `K_graph` encrypts every other member.
2. Members are `graph.db` and `graph-state.json` (required), and `graph.html`, `telemetry.json` and `answers.bin` (optional). `answers.bin` holds saved model answers that can speed up the user's next build.
3. The AAD of each member is canonical JSON. `prev_manifest_hash` is `null` for a first build:

   ```json
   {"image_digest":"sha256:...","job_id":"...","member":"graph.db","prev_manifest_hash":null,"seq":1,"tenant_id":"...","weights_hash":"sha256:..."}
   ```

4. `{K_graph, S_next}` is sealed with HPKE to `client_export_pubkey`, with `info = "threadline-teegen-artifact-wrap-v1|" || job_id` and empty AAD.
5. `manifest.json` lists the SHA-256 and exact size of each **plaintext** member, along with the job's identifiers and hashes. The worker's attested Ed25519 key signs it. One copy is sealed with `K_graph`, and one copy is sent to the scheduler **unencrypted**. The scheduler can therefore see the exact size and hash of each result file, but not its contents.

**The Mac then checks**, in `ParkGrantSealer.swift`, `BrokeredJobClient.swift` and `DirectJobKeyRelease.swift`:

- the receipt's signature, using the broker key that was attested when the job was parked, and its Merkle proof;
- the worker's token, evaluated at the release time stated in the broker-signed receipt, with nonces that the Mac recomputes itself;
- that the image and weights are in the signed policy and in this job's own grant;
- the manifest signature, the sequence number and the previous manifest hash;
- the hash and authentication tag of every member.

`CLIENT_EXPORT_KEY` is an X25519 key. The Secure Enclave does not support X25519, so it cannot do this unwrapping. When a Secure Enclave is available, a P-256 key inside it encrypts the X25519 private key at rest. While a result is opened, the X25519 key and the output keys are in the app's memory.

---

## 7. Direct-Mode Constants (Not Used in Production)

| Item | Value |
|---|---|
| Audience | `https://byblio.ai/threadline/attestation/tee-gen/v1` |
| `eat_nonce[0]` | `hex(SHA256("threadline-gcp-teegen-x25519-v1\0" \|\| client_nonce \|\| worker_x25519_pub))` |
| `eat_nonce[1]` | `hex(SHA256("threadline-gcp-teegen-job-v1\0" \|\| client_nonce \|\| worker_ed25519_pub \|\| job_id \|\| manifest_hash))` |
| `eat_nonce[2]` (optional) | `hex(SHA256("threadline-gcp-teegen-tls-v1\0" \|\| client_nonce \|\| tls_spki_sha256))` |
| Key-release HPKE `info` | `"threadline-teegen-key-release-v1\|" \|\| SHA256(worker_jwt)` |

---

## 8. Golden Vectors

The Python and Swift implementations are tested against byte-identical copies of the same files:

| Python | Swift (`macapp/Tests/ThreadlineTEECoreTests/Fixtures/`) | Covers |
|---|---|---|
| `tee/key_broker/tests/fixtures/teebroker_vectors_v1.json` | `teebroker_vectors_v1.json` | brokered mode |
| `tee/gen_perimeter/tests/fixtures/teegen_vectors_v1.json` | `teegen_vectors_v1.json` | direct mode and result sealing |
| `tee/verify/tests/fixtures/p256_roots_vector_v1.json` | `p256_roots_vector_v1.json` | P-256 root signatures |
