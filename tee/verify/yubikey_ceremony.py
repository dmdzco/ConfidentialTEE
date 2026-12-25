"""Detached threshold signing ceremony tooling (YubiKey PIV P-256 compatible, e.g. 2-of-3; production currently runs 1-of-1) for roots-v1 releases.

Flow (each step is a separate, offline-reviewable artifact; nothing here talks to a token unless asked):

1. ``prepare-payload``  canonical unsigned worker-policy / broker-release JSON + SHA-256 + signing domain.
2. ``sign-partial``     one custodian signs the message with ONE key (PIV slot via PKCS#11, or ``--key-file`` in tests)
                        and writes a detached partial. The partial is verified against ``roots-v1.json`` before it is
                        written. Fails closed when no key source is given; never creates keys.
3. ``assemble-release`` combines >= threshold partials, re-verifies every signature against ``roots-v1.json``,
                        obtains strict ``hashedrekord`` inclusion (live Rekor or offline staging) and writes the
                        signed envelope + ``rekor-bundle.json``
                        (worker policy) or ``broker-release-rekor-bundle.json`` (broker release).
4. ``fetch-rekor-pin``  read-only: prints the exact ``rekor_logs`` entry for a production ``roots-v1.json``.

Wire format: P-256 public keys are 65-byte uncompressed SEC1; signatures are 64-byte raw ``r||s`` (P1363).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Sequence

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from tee.verify import release_sign as rs

PAYLOAD_SCHEMA = "tl.signing-payload/v1"
PARTIAL_SCHEMA = "tl.detached-signature/v1"
KINDS = ("worker-policy", "broker-release")
PIV_SLOT_TO_PKCS11_ID = {"9a": "01", "9c": "02", "9d": "03", "9e": "04"}
DEFAULT_PKCS11_MODULES = (
    "/opt/homebrew/lib/libykcs11.dylib",
    "/usr/local/lib/libykcs11.dylib",
    "/usr/lib/x86_64-linux-gnu/libykcs11.so",
)
_HEX64 = re.compile(r"^[0-9a-f]{64}$")

Runner = Callable[[Sequence[str]], "subprocess.CompletedProcess[bytes]"]


class CeremonyError(ValueError):
    """Fixed-reason ceremony failure (fail closed)."""


def _domain(kind: str) -> bytes:
    if kind == "broker-release":
        return rs.BROKER_RELEASE_DOMAIN
    if kind == "worker-policy":
        return b""
    raise CeremonyError("unknown payload kind")


def _read_json(path: Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _write_json(path: Path, doc: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")


# ---- 1. prepare-payload ----------------------------------------------------

_POLICY_KEYS = {
    "policy_version", "issued_at", "expires_at", "min_swversion", "allowed_zone_prefixes", "project_id",
    "service_account", "allowed_image_digests", "allowed_weights_hashes",
}


def prepare_payload(kind: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Validate an unsigned payload and emit the canonical signing document."""
    if kind not in KINDS:
        raise CeremonyError("unknown payload kind")
    if not isinstance(payload, dict):
        raise CeremonyError("payload must be a JSON object")
    if kind == "broker-release":
        try:
            rebuilt = rs.build_broker_release(
                release_version=payload["release_version"],
                issued_at=payload["issued_at"],
                expires_at=payload["expires_at"],
                allowed_image_digests=payload["allowed_image_digests"],
                min_swversion=payload["min_swversion"],
                project_id=payload["project_id"],
                service_account=payload["service_account"],
                min_worker_policy_version=payload["min_worker_policy_version"],
                cobatch_mode=payload["cobatch_mode"],
                multi_tenant_worker_digests=payload["multi_tenant_worker_digests"],
                max_grant_ttl_seconds=payload["max_grant_ttl_seconds"],
                audience=payload["audience"],
            )
        except (KeyError, TypeError) as exc:
            raise CeremonyError("broker-release payload malformed") from exc
        if rebuilt != payload:
            raise CeremonyError("broker-release payload has unexpected or non-canonical fields")
    else:
        if not _POLICY_KEYS <= set(payload):
            raise CeremonyError("worker-policy payload missing required fields")
        if payload["expires_at"] <= payload["issued_at"] or payload["policy_version"] < 1:
            raise CeremonyError("worker-policy validity window or version invalid")
    canonical = rs.canonical_json(payload)
    domain = _domain(kind)
    return {
        "schema": PAYLOAD_SCHEMA,
        "kind": kind,
        "canonical_payload_b64": rs.b64(canonical),
        "payload_sha256_hex": hashlib.sha256(canonical).hexdigest(),
        "signing_domain_b64": rs.b64(domain),
        "message_sha256_hex": hashlib.sha256(domain + canonical).hexdigest(),
    }


def _load_signing_doc(doc: dict[str, Any]) -> tuple[str, bytes, bytes]:
    """Re-derive and cross-check every field of a signing document; returns (kind, canonical, message)."""
    if doc.get("schema") != PAYLOAD_SCHEMA or doc.get("kind") not in KINDS:
        raise CeremonyError("not a signing payload document")
    canonical = rs.b64dec(doc["canonical_payload_b64"])
    if hashlib.sha256(canonical).hexdigest() != doc.get("payload_sha256_hex"):
        raise CeremonyError("payload_sha256_hex mismatch")
    domain = _domain(doc["kind"])
    if rs.b64dec(doc["signing_domain_b64"]) != domain:
        raise CeremonyError("signing domain mismatch")
    message = domain + canonical
    if hashlib.sha256(message).hexdigest() != doc.get("message_sha256_hex"):
        raise CeremonyError("message_sha256_hex mismatch")
    # Re-validate payload content so a tampered file cannot be signed blindly.
    prepare_payload(doc["kind"], json.loads(canonical.decode("utf-8")))
    return doc["kind"], canonical, message


# ---- 2. sign-partial -------------------------------------------------------

def _signer_from_key_file(path: Path) -> tuple[str, str, Callable[[bytes], bytes]]:
    item = _read_json(path)
    kid = item["key_id"]
    alg = item.get("algorithm", "ed25519")
    if alg == "ed25519":
        priv = ed25519.Ed25519PrivateKey.from_private_bytes(rs.b64dec(item["ed25519_priv_b64"]))
        return kid, alg, priv.sign
    if alg == "ecdsa-p256-sha256":
        p256 = ec.derive_private_key(int.from_bytes(rs.b64dec(item["p256_priv_b64"]), "big"), ec.SECP256R1())
        return kid, alg, rs.P256RawSigner(p256).sign
    raise CeremonyError("unsupported key algorithm")


def _default_runner(argv: Sequence[str]) -> "subprocess.CompletedProcess[bytes]":
    return subprocess.run(list(argv), check=False, capture_output=True)  # noqa: S603 - fixed argv, no shell


def _normalise_p256_signature(raw: bytes) -> bytes:
    """Accept PKCS#11 raw r||s (64B) or ASN.1 DER; always return 64B raw."""
    if len(raw) == 64:
        return raw
    try:
        r, s = decode_dss_signature(raw)
    except ValueError as exc:
        raise CeremonyError("token returned an unrecognised signature encoding") from exc
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def piv_signer(slot: str, *, module: str | None = None, runner: Runner | None = None) -> Callable[[bytes], bytes]:
    """ECDSA-P256-SHA256 signer using a YubiKey PIV slot through ``pkcs11-tool`` + ykcs11 (PIN/touch prompted by the tool)."""
    if slot not in PIV_SLOT_TO_PKCS11_ID:
        raise CeremonyError("unsupported PIV slot (use 9a, 9c, 9d or 9e)")
    run = runner or _default_runner
    mod = module
    if mod is None:
        mod = next((m for m in DEFAULT_PKCS11_MODULES if Path(m).is_file()), None)
    if mod is None:
        raise CeremonyError("ykcs11 PKCS#11 module not found; pass --pkcs11-module")

    def sign(message: bytes) -> bytes:
        with tempfile.TemporaryDirectory() as td:
            msg_path, sig_path = Path(td) / "msg.bin", Path(td) / "sig.bin"
            msg_path.write_bytes(message)
            proc = run([
                "pkcs11-tool", "--module", mod, "--login", "--sign", "--mechanism", "ECDSA-SHA256",
                "--id", PIV_SLOT_TO_PKCS11_ID[slot], "--input-file", str(msg_path), "--output-file", str(sig_path),
            ])
            if proc.returncode != 0 or not sig_path.is_file():
                raise CeremonyError("token signing failed")
            return _normalise_p256_signature(sig_path.read_bytes())

    return sign


def sign_partial(
    signing_doc: dict[str, Any],
    *,
    key_id: str,
    algorithm: str,
    signer: Callable[[bytes], bytes],
    roots_doc: dict[str, Any],
) -> dict[str, Any]:
    """Sign and self-verify one detached partial signature against ``roots_doc``."""
    kind, _canonical, message = _load_signing_doc(signing_doc)
    verifiers = rs.parse_root_keys(roots_doc)
    if key_id not in verifiers:
        raise CeremonyError("key_id is not a root key in roots-v1.json")
    if verifiers[key_id].algorithm != algorithm:
        raise CeremonyError("key algorithm does not match roots-v1.json")
    sig = signer(message)
    try:
        verifiers[key_id].verify(sig, message)
    except InvalidSignature as exc:
        raise CeremonyError("produced signature does not verify against roots-v1.json (wrong key/slot?)") from exc
    return {
        "schema": PARTIAL_SCHEMA,
        "kind": kind,
        "payload_sha256_hex": signing_doc["payload_sha256_hex"],
        "key_id": key_id,
        "algorithm": algorithm,
        "signature_b64": rs.b64(sig),
    }


# ---- 3. assemble-release ---------------------------------------------------

def assemble_release(
    signing_doc: dict[str, Any],
    partials: Sequence[dict[str, Any]],
    roots_doc: dict[str, Any],
    *,
    output_dir: Path,
    offline_staging_rekor: bool = False,
    signing_keys_dir: Path | None = None,
    rekor_url: str = "https://rekor.sigstore.dev",
    http_client: httpx.Client | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    kind, canonical, message = _load_signing_doc(signing_doc)
    verifiers = rs.parse_root_keys(roots_doc)
    threshold = int(roots_doc["signature_threshold"])
    accepted: dict[str, str] = {}
    for part in partials:
        if part.get("schema") != PARTIAL_SCHEMA or part.get("kind") != kind:
            raise CeremonyError("partial has wrong schema or kind")
        if part.get("payload_sha256_hex") != signing_doc["payload_sha256_hex"]:
            raise CeremonyError("partial signs a different payload")
        kid = part.get("key_id")
        if kid not in verifiers:
            raise CeremonyError("partial from a key that is not in roots-v1.json")
        if kid in accepted:
            raise CeremonyError("duplicate partial for key_id")
        if part.get("algorithm") != verifiers[kid].algorithm:
            raise CeremonyError("partial algorithm does not match roots-v1.json")
        try:
            verifiers[kid].verify(rs.b64dec(part["signature_b64"]), message)
        except InvalidSignature as exc:
            raise CeremonyError(f"partial signature invalid for {kid}") from exc
        accepted[kid] = part["signature_b64"]
    if len(accepted) < threshold:
        raise CeremonyError(f"threshold not met: {len(accepted)} < {threshold}")
    signatures = [{"key_id": k, "signature_b64": accepted[k]} for k in sorted(accepted)]
    sha = signing_doc["payload_sha256_hex"]
    if kind == "broker-release":
        envelope = {"canonical_payload_b64": signing_doc["canonical_payload_b64"],
                    "release_sha256_hex": sha, "signatures": signatures}
        name = "signed-broker-release.json"
    else:
        envelope = {"canonical_payload_b64": signing_doc["canonical_payload_b64"],
                    "policy_sha256_hex": sha, "signatures": signatures}
        name = "signed-policy.json"

    # Verify the signed envelope BEFORE submitting anything to the public Rekor log,
    # so a malformed or invalid payload is never published permanently.
    verify_now = int(time.time()) if now is None else int(now)
    payload = json.loads(canonical.decode("utf-8"))
    verify_now = max(verify_now, int(payload["issued_at"]))
    if kind == "broker-release":
        rs.verify_broker_release(roots_doc, envelope, now=verify_now)
    else:
        rs.verify_mac_release_policy(roots_doc, envelope, now=verify_now)

    if offline_staging_rekor:
        if signing_keys_dir is None:
            raise CeremonyError("--offline-staging-rekor needs --signing-keys-dir")
        log = rs.load_or_create_staging_rekor_log(signing_keys_dir)
        entry = rs.canonical_json({
            "apiVersion": "0.0.1", "kind": "hashedrekord",
            "spec": {"data": {"hash": {"algorithm": "sha256", "value": sha}}},
        })
        bundle = rs.build_mac_rekor_inclusion_bundle(rekor_log=log, entry_bytes=entry, log_index=0, tree_size=1)
        mode = "offline-staging"
    else:
        _log, bundle = rs.submit_rekor_hashedrekord(
            rekor_url=rekor_url, artifact_bytes=canonical, http_client=http_client
        )
        mode = "rekor-live"

    rs.verify_mac_rekor_inclusion_bundle(roots_doc, bundle, expected_sha256_hex=sha)  # also rejects logs not pinned in roots

    output_dir.mkdir(parents=True, exist_ok=True)
    _write_json(output_dir / name, envelope)
    # Distinct names: the worker policy and the broker release may share one output directory.
    bundle_path = output_dir / (rs.BROKER_REKOR_BUNDLE_NAME if kind == "broker-release" else "rekor-bundle.json")
    _write_json(bundle_path, bundle)
    return {"kind": kind, "payload_sha256_hex": sha, "signers": sorted(accepted), "rekor_mode": mode,
            "envelope_path": str(output_dir / name), "rekor_bundle_path": str(bundle_path)}


# ---- 4. fetch-rekor-pin ----------------------------------------------------

def fetch_rekor_pin(rekor_url: str = "https://rekor.sigstore.dev", http_client: httpx.Client | None = None) -> dict[str, str]:
    """Read-only: build the exact ``rekor_logs`` entry for a production roots-v1.json from a live Rekor."""
    base = rekor_url.rstrip("/")
    owns = http_client is None
    client = http_client or httpx.Client(timeout=20.0)
    try:
        info = client.get(f"{base}/api/v1/log")
        info.raise_for_status()
        pk = client.get(f"{base}/api/v1/log/publicKey")
        pk.raise_for_status()
    finally:
        if owns:
            client.close()
    tree_id = str(info.json().get("treeID", ""))
    if not tree_id.isdigit():
        raise CeremonyError("Rekor /api/v1/log did not return a numeric treeID")
    pub = serialization.load_pem_public_key(pk.content)
    if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(pub.curve, ec.SECP256R1):
        raise CeremonyError("Rekor log public key is not ECDSA P-256")
    spki = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    x963 = pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    host = re.sub(r"^https?://", "", base).split("/")[0]
    return {
        "algorithm": "ecdsa-p256-sha256",
        "log_id_hex": hashlib.sha256(spki).hexdigest(),
        "origin": f"{host} - {tree_id}",
        "pubkey_b64": rs.b64(x963),
    }


# ---- CLI -------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    pp = sub.add_parser("prepare-payload")
    pp.add_argument("--kind", choices=KINDS, required=True)
    pp.add_argument("--payload-json", type=Path, required=True, help="unsigned policy / broker-release JSON")
    pp.add_argument("--out", type=Path, required=True)

    sp = sub.add_parser("sign-partial")
    sp.add_argument("--payload", type=Path, required=True)
    sp.add_argument("--roots", type=Path, required=True)
    sp.add_argument("--out", type=Path, required=True)
    src = sp.add_mutually_exclusive_group(required=True)
    src.add_argument("--yubikey-piv-slot", choices=sorted(PIV_SLOT_TO_PKCS11_ID))
    src.add_argument("--yubikey-pgp", action="store_true", help="not supported: OpenPGP signatures are not raw signatures over the message")
    src.add_argument("--key-file", type=Path, help="TEST ONLY software key file")
    sp.add_argument("--key-id", help="root key_id (required with --yubikey-piv-slot)")
    sp.add_argument("--pkcs11-module", default=None)

    ar = sub.add_parser("assemble-release")
    ar.add_argument("--payload", type=Path, required=True)
    ar.add_argument("--partial", type=Path, action="append", required=True)
    ar.add_argument("--roots", type=Path, required=True)
    ar.add_argument("--output-dir", type=Path, required=True)
    ar.add_argument("--rekor-url", default="https://rekor.sigstore.dev")
    ar.add_argument("--offline-staging-rekor", action="store_true")
    ar.add_argument("--signing-keys-dir", type=Path, default=None)
    ar.add_argument("--now", type=int, default=None)

    fr = sub.add_parser("fetch-rekor-pin")
    fr.add_argument("--rekor-url", default="https://rekor.sigstore.dev")

    args = ap.parse_args(argv)
    try:
        if args.cmd == "prepare-payload":
            _write_json(args.out, prepare_payload(args.kind, _read_json(args.payload_json)))
            print(json.dumps({"written": str(args.out)}))
        elif args.cmd == "sign-partial":
            if args.yubikey_pgp:
                raise CeremonyError("--yubikey-pgp is unsupported: OpenPGP signs a framed hash, not the raw message; use PIV P-256")
            if args.key_file is not None:
                kid, alg, signer = _signer_from_key_file(args.key_file)
            else:
                if not args.key_id:
                    raise CeremonyError("--key-id is required with --yubikey-piv-slot")
                kid, alg = args.key_id, "ecdsa-p256-sha256"
                signer = piv_signer(args.yubikey_piv_slot, module=args.pkcs11_module)
            partial = sign_partial(_read_json(args.payload), key_id=kid, algorithm=alg, signer=signer,
                                   roots_doc=_read_json(args.roots))
            _write_json(args.out, partial)
            print(json.dumps({"written": str(args.out), "key_id": kid}))
        elif args.cmd == "assemble-release":
            summary = assemble_release(
                _read_json(args.payload), [_read_json(p) for p in args.partial], _read_json(args.roots),
                output_dir=args.output_dir, offline_staging_rekor=args.offline_staging_rekor,
                signing_keys_dir=args.signing_keys_dir, rekor_url=args.rekor_url, now=args.now,
            )
            print(json.dumps(summary, indent=2))
        else:
            print(json.dumps(fetch_rekor_pin(args.rekor_url), indent=2))
    except (CeremonyError, ValueError, KeyError, OSError, httpx.HTTPError) as exc:
        print(f"ceremony error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
