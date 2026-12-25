# Key Broker (`tee/key_broker/`)

A small service in its own Intel TDX Confidential Space VM. The Mac seals a job's keys to the broker and can then go offline. The broker releases the keys to a worker after checking the worker's attestation.

| Module | Role |
|---|---|
| `protocol.py` | Message formats: broker identity, grant, receipt and pool addendum. The Swift library is tested against the same vectors. |
| `state.py` | Holds parked grants in memory, and enforces the release rules and sharing limits |
| `verifier.py` | Checks worker attestation tokens, and the signed worker policy with its Rekor proof |
| `app.py` | The HTTP service, log filter and rate limit |

## Behavior

- **Memory only.** Parked keys are never written to disk. A restart loses them and creates new broker keys. Expired grants are removed every 30 seconds.
- **No policy, no service.** The image contains only `roots-v1.json`. The broker refuses attestation, parking and release until it gets a root-signed worker policy with a valid Rekor proof.
- **A new policy drops waiting grants** that were sealed under the old one.
- **Release checks.** The worker's TDX and H100 claims, image digest and weights hash must match the signed policy and the user's own grant. Workers for shared jobs must also be on the list that is built into the broker image.
- **Repeated releases.** If a reply is lost, the broker can release a batch again: up to three times in total within a short window, only to the same VM and model-server generation, and each time with a fresh attestation. An identical request can get the cached reply for up to one hour.
- **TDX status.** A worker whose TCB status is `REVOKED` is refused. Any other status that is not up to date is only logged.
- **Sharing.** The shipped entry point requires shared execution (solo runs are refused; the internal wire mode name is `opt_in_shared_tee_v1` / `shared_tee_v1`): up to four people per model-server generation, each with signed consent.

`TL_BROKER_ENFORCE_REKOR=0` and `TL_BROKER_HARDEN=0` turn off protections for tests. In production they cannot be set from outside: the image's launch policy allows no environment overrides, and the Mac rejects a broker whose attestation shows one.

See [CRYPTO_AND_ATTESTATION_SPEC.md](../../CRYPTO_AND_ATTESTATION_SPEC.md) for the formats, and [SECURITY.md](../../SECURITY.md) for the limits.

## Tests

From the repository root:

```bash
PYTHONPATH="$PWD:$PWD/tee:$PWD/tee/shared:$PWD/tee_platform/src" \
  python3 -m pytest tee/key_broker/tests tee/infra/gcp/stacks/key_broker/tests -q
```
