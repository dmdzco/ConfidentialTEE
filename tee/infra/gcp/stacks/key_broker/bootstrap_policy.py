#!/usr/bin/env python3
"""Fail-closed post-boot policy bootstrap for the CPU-TDX Key-Broker.

The broker image bakes ONLY ``roots-v1.json``; it refuses attest/park/reserve/release
until a threshold-signed worker policy plus its strict ``hashedrekord`` Rekor inclusion
bundle is pushed to ``POST /v1/broker/policy``.  This operator CLI:

  1. verifies ``signed-policy.json`` (threshold signatures, rollback floor, validity)
     and ``rekor-bundle.json`` (strict hashedrekord whose subject is the policy
     SHA-256) locally against ``roots-v1.json`` BEFORE sending anything;
  2. unless ``--force``, refuses to change the policy while grants are queued (advisory: skipped when the health probe
     fails or does not answer 200), then pushes the policy with the relay bearer token;
  3. confirms the broker's response and a fresh ``GET /v1/broker/attestation``
     ``identity_doc`` report exactly the pushed ``active_policy_sha256`` and
     ``active_policy_version`` (and a well-formed ``tl.broker-identity/v2`` doc).

Note: the Confidential Space OIDC JWT returned by the attestation endpoint is verified
by clients (Mac) against Google's JWKS; this tool deliberately does not decode it
without signature verification.  It prints the expected ``eat_nonce`` values instead.

Exit codes: 0 ok, 2 local verification failed, 3 push rejected/failed,
4 post-push attestation mismatch, 5 usage / unsafe configuration.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import urlparse

_HERE = Path(__file__).resolve()
_TEE_ROOT = _HERE.parents[4]
_THREADLINE_ROOT = _HERE.parents[5]
for _p in (
    _THREADLINE_ROOT,
    _TEE_ROOT,
    _TEE_ROOT / "shared",
    _THREADLINE_ROOT / "tee_platform" / "src",
):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import httpx  # noqa: E402

from key_broker.protocol import (  # noqa: E402
    compute_broker_eat_nonces_v2,
    validate_broker_identity_doc,
)
from tee.verify import release_sign  # noqa: E402

EXIT_OK = 0
EXIT_LOCAL_VERIFY = 2
EXIT_PUSH = 3
EXIT_ATTEST = 4
EXIT_USAGE = 5

_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


class BootstrapError(Exception):
    """Fail-closed error carrying a process exit code."""

    def __init__(self, message: str, code: int) -> None:
        super().__init__(message)
        self.code = code


def verify_policy_locally(
    *,
    roots_doc: Mapping[str, Any],
    signed_policy: Mapping[str, Any],
    rekor_bundle: Mapping[str, Any],
    now: int,
) -> dict[str, Any]:
    """Return ``{policy_sha256_hex, policy_version, expires_at}`` or raise BootstrapError(2)."""
    try:
        floor = int(roots_doc.get("min_policy_version", 1))
        raw = release_sign.verify_mac_release_policy(
            dict(roots_doc), dict(signed_policy), now=now, stored_min_version=floor
        )
        payload = base64.b64decode(signed_policy["canonical_payload_b64"], validate=True)
        policy_sha = hashlib.sha256(payload).hexdigest()
        declared = signed_policy.get("policy_sha256_hex")
        if declared is not None and declared != policy_sha:
            raise ValueError("policy_sha256_hex does not match canonical payload")
        release_sign.verify_mac_rekor_inclusion_bundle(
            dict(roots_doc), dict(rekor_bundle), expected_sha256_hex=policy_sha
        )
    except BootstrapError:
        raise
    except Exception as exc:
        raise BootstrapError(f"local policy verification failed: {exc}", EXIT_LOCAL_VERIFY) from exc
    return {
        "policy_sha256_hex": policy_sha,
        "policy_version": int(raw["policy_version"]),
        "expires_at": int(raw["expires_at"]),
    }


def _check_url(broker_url: str, allow_insecure_loopback: bool) -> str:
    u = urlparse(broker_url)
    if u.scheme not in ("https", "http") or not u.hostname:
        raise BootstrapError("broker URL must be http(s)://host[:port]", EXIT_USAGE)
    if u.scheme == "http" and not (allow_insecure_loopback and u.hostname in _LOOPBACK_HOSTS):
        raise BootstrapError(
            "refusing plain http (relay token would travel in clear); use https "
            "or --allow-insecure-loopback with a loopback host",
            EXIT_USAGE,
        )
    return broker_url.rstrip("/")


def bootstrap(
    *,
    broker_url: str,
    roots_doc: Mapping[str, Any],
    signed_policy: Mapping[str, Any],
    rekor_bundle: Mapping[str, Any],
    relay_token: str | None,
    client: httpx.Client | None = None,
    now: int | None = None,
    allow_insecure_loopback: bool = False,
    path_prefix: str = "/v1",
    force: bool = False,
    rng: Callable[[int], bytes] = os.urandom,
) -> dict[str, Any]:
    """Run verify -> drain-check -> push -> attest-check; returns a zero-secret JSON report."""
    base = _check_url(broker_url, allow_insecure_loopback)
    clean_prefix = path_prefix.strip("/")
    prefix = f"/{clean_prefix}" if clean_prefix else ""
    local = verify_policy_locally(
        roots_doc=roots_doc,
        signed_policy=signed_policy,
        rekor_bundle=rekor_bundle,
        now=int(time.time()) if now is None else now,
    )
    headers = {"Authorization": f"Bearer {relay_token}"} if relay_token else {}
    own_client = client is None
    http = client or httpx.Client(timeout=30.0, trust_env=False, follow_redirects=False)
    try:
        # Refuse policy rotation while parked_count or reserved_count > 0 unless --force. This check is advisory:
        # when the health probe fails or does not answer 200, the push goes ahead.
        if not force:
            health_url = (
                f"{base}{prefix}/broker/health" if prefix and prefix != "/v1" else f"{base}/healthz"
            )
            try:
                hz_resp = http.get(health_url, headers=headers)
                if hz_resp.status_code == 200:
                    hz = hz_resp.json()
                    if isinstance(hz, dict) and hz.get("policy_loaded"):
                        cur_sha = hz.get("active_policy_sha256")
                        parked_n = int(hz.get("parked_count") or 0)
                        reserved_n = int(hz.get("reserved_count") or 0)
                        if (
                            cur_sha != local["policy_sha256_hex"]
                            and (parked_n > 0 or reserved_n > 0)
                        ):
                            raise BootstrapError(
                                f"refusing policy rotation while queue is active "
                                f"(parked={parked_n}, reserved={reserved_n}); drain first or pass --force",
                                EXIT_USAGE,
                            )
            except BootstrapError:
                raise
            except Exception:
                # Health probe is advisory if target endpoint predates /broker/health.
                pass

        try:
            push = http.post(
                f"{base}{prefix}/broker/policy",
                headers=headers,
                json={"signed_policy": dict(signed_policy), "rekor_bundle": dict(rekor_bundle)},
            )
        except httpx.HTTPError as exc:
            raise BootstrapError(f"policy push transport error: {type(exc).__name__}", EXIT_PUSH) from None
        push_rejected_400 = push.status_code == 400
        if push.status_code not in (200, 400):
            raise BootstrapError(f"broker rejected policy (HTTP {push.status_code})", EXIT_PUSH)
        if not push_rejected_400:
            try:
                pushed = push.json()
            except ValueError:
                raise BootstrapError("broker policy response is not JSON", EXIT_PUSH) from None
            if (
                pushed.get("policy_sha256_hex") != local["policy_sha256_hex"]
                or pushed.get("policy_version") != local["policy_version"]
            ):
                raise BootstrapError("broker acknowledged a different policy than was pushed", EXIT_ATTEST)

        client_nonce = rng(32)
        nonce_b64 = base64.b64encode(client_nonce).decode("ascii")
        try:
            att = http.get(
                f"{base}{prefix}/broker/attestation",
                headers=headers,
                params={"client_nonce_b64": nonce_b64},
            )
        except httpx.HTTPError as exc:
            raise BootstrapError(f"attestation transport error: {type(exc).__name__}", EXIT_ATTEST) from None
        if att.status_code != 200:
            if push_rejected_400:
                raise BootstrapError("broker rejected policy (HTTP 400)", EXIT_PUSH)
            raise BootstrapError(f"attestation failed (HTTP {att.status_code})", EXIT_ATTEST)
        try:
            doc = att.json()
            ident = validate_broker_identity_doc(doc["identity_doc"])
            expected_nonces = compute_broker_eat_nonces_v2(
                client_nonce_32b=client_nonce, identity_doc=ident
            )
        except Exception:
            if push_rejected_400:
                raise BootstrapError("broker rejected policy (HTTP 400)", EXIT_PUSH) from None
            raise BootstrapError("attestation identity_doc malformed", EXIT_ATTEST) from None
        if not isinstance(doc.get("oidc_jwt"), str) or not doc["oidc_jwt"]:
            raise BootstrapError("attestation missing oidc_jwt", EXIT_ATTEST)
        if (
            ident["active_policy_sha256"] != local["policy_sha256_hex"]
            or ident["active_policy_version"] != local["policy_version"]
        ):
            if push_rejected_400:
                raise BootstrapError("broker rejected policy (HTTP 400)", EXIT_PUSH)
            raise BootstrapError(
                "attested active policy does not match the pushed policy", EXIT_ATTEST
            )
        report: dict[str, Any] = {
            "ok": True,
            "policy_sha256_hex": local["policy_sha256_hex"],
            "policy_version": local["policy_version"],
            "policy_expires_at": local["expires_at"],
            "broker_boot_id": ident["boot_id"],
            "cobatch_mode": ident["cobatch_mode"],
            "expected_eat_nonces": expected_nonces,
        }
        if push_rejected_400:
            report["already_active"] = True
        return report
    finally:
        if own_client:
            http.close()


def _load_json(path: str) -> dict[str, Any]:
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise BootstrapError(f"cannot read JSON file {path}: {type(exc).__name__}", EXIT_USAGE) from None
    if not isinstance(value, dict):
        raise BootstrapError(f"{path} must contain a JSON object", EXIT_USAGE)
    return value


def main(argv: Sequence[str] | None = None, *, client: httpx.Client | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--broker-url", required=True)
    ap.add_argument("--roots", required=True, help="pinned roots-v1.json")
    ap.add_argument("--signed-policy", required=True)
    ap.add_argument("--rekor-bundle", required=True)
    ap.add_argument("--relay-token-env", default="TL_BROKER_RELAY_TOKEN")
    ap.add_argument(
        "--no-relay-token",
        action="store_true",
        help="explicitly send no bearer token (only for brokers without a relay token)",
    )
    ap.add_argument("--allow-insecure-loopback", action="store_true")
    ap.add_argument("--path-prefix", default="/v1", help="API path prefix (e.g. /v1/teegen via scheduler)")
    ap.add_argument(
        "--force",
        action="store_true",
        help="Allow policy rotation even when parked_count or reserved_count is non-zero (wipes queue).",
    )
    ap.add_argument("--now", type=int, default=None, help="override clock (tests)")
    args = ap.parse_args(argv)
    try:
        token = os.environ.get(args.relay_token_env) or None
        if token is None and not args.no_relay_token:
            raise BootstrapError(
                f"{args.relay_token_env} is not set (use --no-relay-token to send none explicitly)",
                EXIT_USAGE,
            )
        report = bootstrap(
            broker_url=args.broker_url,
            roots_doc=_load_json(args.roots),
            signed_policy=_load_json(args.signed_policy),
            rekor_bundle=_load_json(args.rekor_bundle),
            relay_token=token,
            client=client,
            now=args.now,
            allow_insecure_loopback=args.allow_insecure_loopback,
            path_prefix=args.path_prefix,
            force=args.force,
        )
    except BootstrapError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return exc.code
    print(json.dumps(report, sort_keys=True, indent=2))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
