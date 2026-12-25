# Mac Library (`macapp/`)

`ThreadlineTEECore` is the Swift package that the Backstory Private app uses for the security checks of a confidential graph build: attestation verification, signed release and Rekor proof checks, HPKE sealing, Keychain custody of keys, the recovery phrase, and reading the graph that comes back.

**This is not the whole app.** The Mac app shell around the library (its interface, reading your messages, and uploading the finished graph) is closed, and **the shipped app cannot be reproduced from this repository**. See [SECURITY.md](../SECURITY.md#2-what-you-have-to-trust).

| Path | Contents |
|---|---|
| `Package.swift` | Builds the library and its tests, and nothing else |
| `Sources/ThreadlineTEECore/` | The library |
| `Tests/ThreadlineTEECoreTests/` | Unit tests and shared test vectors. The H100 attestation fixture is synthetic. |
| `Resources/TEE/` | The public trust files of a release |
| `Resources/ThreadlinePrivate.entitlements` | The entitlements of the app |
| `scripts/verify-notarized-tee.sh` | Checks an installed, notarized app |

## Public Trust Files

| File in `Resources/TEE/` | Contents |
|---|---|
| `roots-v1.json` | The root public keys, the signature threshold and the pinned Rekor log |
| `signed-policy.json` | The signed worker policy: which worker images and weights are approved |
| `rekor-bundle.json` | The Rekor inclusion proof of the worker policy |
| `signed-broker-release.json` | The signed Key Broker release |
| `broker-release-rekor-bundle.json` | The Rekor inclusion proof of the broker release |

[VERIFICATION.md](../VERIFICATION.md#3-verify-the-signed-files-and-rekor-proofs-offline) shows how to check them.

## Test the Library

On macOS 14 or later with a Swift 6 toolchain, from the repository root:

```bash
swift test --package-path macapp --filter ThreadlineTEECoreTests
```

## Check the Installed App

```bash
macapp/scripts/verify-notarized-tee.sh "/Applications/Backstory Private.app"
```

It checks the code signature, Hardened Runtime, entitlements, notarization, the pinned hash of the embedded `roots-v1.json`, and that no private network address is in the binary. A pass shows who signed the app, not that it was built from this source. [VERIFICATION.md](../VERIFICATION.md#4-inspect-the-mac-app) has the options and the trust file comparison.
