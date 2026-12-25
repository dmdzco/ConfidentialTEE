# Verification and Signing Tools (`tee/verify/`)

For step-by-step checks, start with [VERIFICATION.md](../../VERIFICATION.md).

| Module | Role | Network |
|---|---|---|
| `release_sign.py` | Signs and verifies the worker policy (`signed-policy.json` + `rekor-bundle.json`), the broker release (`signed-broker-release.json` + `broker-release-rekor-bundle.json`), and their Rekor proofs. Live Rekor submission requires persistent root keys via `--signing-keys-dir` (distinct from the ephemeral upload key used for the Rekor entry itself). The Swift library is tested against the same vectors. | None to verify |
| `verify_public_release.py` | Verifies the five public trust files of a release in one command: roots pin, signatures, expiry, versions, Rekor proofs, and image digests that you rebuilt | None |
| `policy_audit.py` | `release` checks that the production Rekor log is pinned and that no shipped Python code turns off JWT signature checks. `static` and `live` review Terraform plans and IAM exports of the older coordinator service. | None |
| `yubikey_ceremony.py` | Signs a release with keys on YubiKeys: `prepare-payload`, `sign-partial`, `assemble-release`, `fetch-rekor-pin` | Rekor, for some steps |
| `trust_bundle.py` | Verifies the older `threadline-release-v1` bundle format | None |

`policy_audit release` needs all three paths:

```bash
PYTHONPATH="$PWD:$PWD/tee:$PWD/tee/shared:$PWD/tee_platform/src" \
  python3 -m tee.verify.policy_audit release \
    --mac-roots macapp/Resources/TEE/roots-v1.json \
    --broker-roots macapp/Resources/TEE/roots-v1.json \
    --source-root tee
PYTHONPATH="$PWD:$PWD/tee:$PWD/tee/shared:$PWD/tee_platform/src" \
  python3 -m tee.verify.policy_audit release \
    --mac-roots macapp/Resources/TEE/roots-v1.json \
    --broker-roots macapp/Resources/TEE/roots-v1.json \
    --source-root tee_platform
```

It does not check Terraform launch settings. [VERIFICATION.md](../../VERIFICATION.md#6-audit-the-code-and-launch-settings) shows how to do that.

The ceremony tool supports several signers, but production uses one key today. See [SECURITY.md](../../SECURITY.md#4-release-signing-and-root-custody).

## Tests

From the repository root:

```bash
PYTHONPATH="$PWD:$PWD/tee:$PWD/tee/shared:$PWD/tee_platform/src" \
  python3 -m pytest tee/verify/tests -q
```
