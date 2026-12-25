# `tee_platform/`: Shared Confidential Platform, Jails & Model Proxy

Shared library used by Backstory's confidential H100 worker (`tee/gen_perimeter/`) and verification/client tests. See the repository root [README.md](../README.md), [ARCHITECTURE.md](../ARCHITECTURE.md), [SECURITY.md](../SECURITY.md), and [VERIFICATION.md](../VERIFICATION.md) for the end-to-end threat model and disclosures.

## Layout

| Path | Role |
|---|---|
| `src/tee_platform/core/` | Shared crypto primitives (HPKE RFC 9180 Base mode, ChaCha20-Poly1305, Ed25519, canonical JSON), process hardening (`PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`, proxy env stripping, redacted logging), contracts, and attestation verification |
| `src/tee_platform/perimeter/jail.py` | Extraction and page-renderer Linux jail (user, mount, network, IPC namespaces; read-only minimal root; zero capabilities; seccomp allowlist; `_try_the_doors()` self-check; standard library only) |
| `src/tee_platform/perimeter/server_jail.py` | Model server Linux jail (user, mount, network, IPC namespaces; loopback-only network; read-only weights and `/sys`; `/proc` mounted `nosuid,nodev,noexec` while verifying `/sys` and containerd's `/proc/{sys,bus,fs,irq,sysrq-trigger}` masks stay read-only; seccomp denylist) |
| `src/tee_platform/perimeter/model_link.py` | Single inherited file descriptor carrying HTTP-over-Unix-socket traffic between a jailed job and the model proxy |
| `src/tee_platform/perimeter/vllm.py` | `JobScopedVLLMProxy` (per-job bearer token, text-only chat-completions allowlist, schema `$ref`/external-reference rejection, `cached_tokens` stripping from per-call responses, forced random per-generation `cache_salt`, connection caps, idle timeouts) and `GlobalFairQueue` |
| `src/tee_platform/perimeter/supervisor.py` | Generic confidential batch orchestration and framed Phase 1 IPC primitives |
| `src/tee_platform/tools/client.py` | Python brokered-mode v2 client SDK used by platform end-to-end tests |
| `tests/` | Unit tests, `jail_escape.py`, `server_jail_escape.py`, and adversarial proxy/jail regression tests |

## Key Properties and Limits

- **Grant release and retries:** In shared-pool mode, a parked grant may be released up to three times within a short retry window to the same VM instance, boot nonce, release sequence, and model-server generation (each with a fresh attestation) before the job ID is permanently blocked for the life of the broker process. See [SECURITY.md](../SECURITY.md#other-limits) and [CRYPTO_AND_ATTESTATION_SPEC.md](../CRYPTO_AND_ATTESTATION_SPEC.md#5-releasing-keys-broker-to-worker).
- **Shared prompt cache:** Co-scheduled jobs on one H100 share one model server and one random per-generation `cache_salt`. `JobScopedVLLMProxy` removes `cached_tokens` from per-call responses seen by the extraction box, while timing still reflects cache hits. See [SECURITY.md](../SECURITY.md#3-known-limits).

## Tests

From the repository root:

```bash
PYTHONPATH="$PWD:$PWD/tee:$PWD/tee/shared:$PWD/tee_platform/src" \
  python3 -m pytest tee_platform/tests -q
```

On x86-64 Linux 5.12 or later with unprivileged user namespaces:

```bash
python3 tee_platform/tests/jail_escape.py
```
