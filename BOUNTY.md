# GlassBoxTEE security bounty

**$100 max total**, for the first valid reports during this early preview. Break the box, show us how, get paid.

## Rewards

| Severity | What it takes | Reward | Rewards |
| --- | --- | ---: | ---: |
| **Critical** | An attacker from the [threat model](SECURITY.md#threat-model) gets plaintext or keys of a job, or a client accepts a forged result | $50 | 1 |
| **High** | One of the main walls falls: a check of attestation, trust documents, receipt or manifest is bypassed; a burnt VM gets a second job's keys; code in the box escapes the jail or reaches a network; an old result replaces a newer one | $25 | 1 |
| **Medium** | A real weakness that breaks a rule in [SECURITY.md](SECURITY.md#how-it-is-protected) but needs another flaw to do harm; or one unauthenticated request that crashes the broker | $15 | Up to cap |

Capped at **$100** total across all rewards during this early preview (for example, $50 + $25 + $15 = $90 across one of each, or multiple valid reports up to $100 max total). When a tier is used up, or the $100 cap is reached, we say so here. We still
want reports after that, and credit them, but cannot promise money.

## In scope

The 7,186 lines of trusted code, at the latest commit of the default branch:

- `crates/tl-tee-core`, `crates/tl-key-broker`, `crates/tl-enclave-kernel`, `crates/tl-ffi`
- `stub/box_stub.py`
- `swift/Sources/ThreadlineTCBClient`
- `Dockerfile.broker`, `Dockerfile.kernel` and `.dockerignore`, where they weaken any of the above

## Out of scope

- `examples/`, tests, test keys, documents and `swift/Sources/tl-tcb-cli`
- Denial of service by or against `orchestrator/`, and anything that only makes a job fail. The operator can always do that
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

We name you in the fix, unless you would rather not be named.
