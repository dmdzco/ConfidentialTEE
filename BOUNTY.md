# GlassBoxTEE security bounty

**$100 per Critical finding** ($50 High / $25 Medium) for valid early-preview reports — one reward per distinct root cause. Break the box, show us how, get paid.

## Rewards

| Severity | What it takes | Reward |
| --- | --- | ---: |
| **Critical** | An attacker from the [threat model](SECURITY.md#threat-model) gets plaintext or keys of a job, or a client accepts a forged result | $100 (per distinct root cause) |
| **High** | One of the main walls falls: a check of attestation, trust documents, receipt or manifest is bypassed; a burnt VM gets a second job's keys; code in the box escapes the jail or reaches a network; an old result replaces a newer one | $50 (per distinct root cause) |
| **Medium** | A real weakness that breaks a rule in [SECURITY.md](SECURITY.md#how-it-is-protected) but needs another flaw to do harm; or one unauthenticated request that crashes the broker | $25 (per distinct root cause) |

Rewards are paid per distinct root cause (first valid report wins). When we close or change this early-preview program, we will say so here.

## In scope

The 10,096 lines of trusted code, at the latest commit of the default branch:

- `crates/tl-tee-core`, `crates/tl-key-broker`, `crates/tl-enclave-kernel`, `crates/tl-ffi`
- `stub/box_stub.py`
- `swift/Sources/ThreadlineTCBClient`
- `Dockerfile.broker`, `Dockerfile.kernel` and `.dockerignore`, where they weaken any of the above

## Out of scope

- `examples/`, tests, test keys, documents and `swift/Sources/tl-tcb-cli`
- Denial of service, and anything that only makes a job fail. The operator can always do that
- Flaws in Intel, NVIDIA or Google hardware, firmware or services, in vLLM, or in a dependency, unless this code uses it
  wrongly
- Physical access, side channels, and attacks that need a pinned root key or the client's own unlocked machine
- Everything under [Not goals](SECURITY.md#not-goals) and [Known limits](SECURITY.md#known-limits), unless you show harm
  that is not described there
- Floods, social engineering, and reports from a scanner or a model without a working proof

## Rules

1. **Bring a proof.** A test, script or input that shows the problem on an unchanged checkout. A test beside
   `crates/tl-enclave-kernel/tests/e2e_four_crates.rs` is ideal. For parts that need Linux or a GPU, a precise argument
   from the code can be enough, if we can confirm it.
2. **Use your own machine, keys and data.** Never test against a running service, or anyone else's data.
3. **Report privately**: **Security → Report a vulnerability** in this repository, or security@byblio.ai.
4. **Give us time.** Please wait until a fix is out, or 90 days, before you publish. We tell you when it is fixed.
5. **The first valid report counts.** Reports with one root cause are one report. We decide on severity and explain why.
6. We cannot pay where the law forbids it. Taxes are yours. People who worked on this code cannot take part.

We aim to answer within 3 working days and to decide within 14.

## Safe harbor

If you act in good faith and follow these rules, we consider your research authorized. We will not take or support legal
action against you for it, and if someone else does, we will say that you had our permission. If you are not sure whether
something is allowed, ask first.

We name you in the fix and in [Acknowledgments](SECURITY.md#acknowledgments), unless you would rather not be named.
