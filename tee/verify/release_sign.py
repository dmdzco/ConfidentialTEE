"""Offline release-signing, root trust bundle generation, and RFC 6962 Rekor inclusion fixture tooling.

Supports both:
  1. Python ``tee.verify.trust_bundle`` (ECDSA P-256 ``threadline-roots-v1`` / ``trust-bundle-v1``)
  2. macOS ``ThreadlineTEECore`` (``ReleaseTrustPolicy.swift`` Ed25519 threshold ``roots-v1.json`` +
     ``RekorInclusionVerifier.swift`` offline RFC 6962 Merkle inclusion proofs & signed checkpoints).

All cryptographic primitives come from ``cryptography`` (zero hand-rolled crypto).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

from tee.verify import trust_bundle

# Fixed epoch for deterministic cross-language test fixtures (2027-01-15T08:00:00Z).
FIXTURE_NOW = 1_800_000_000
FIXTURE_VALID_FROM = FIXTURE_NOW - 3_600
FIXTURE_VALID_UNTIL = FIXTURE_NOW + 30 * 86_400

DEFAULT_FIXTURES_DIR = Path(__file__).resolve().parent / "tests" / "fixtures"
DEFAULT_CROSS_LANG_FIXTURE = DEFAULT_FIXTURES_DIR / "release_policy_rekor_v1.json"
DEFAULT_STAGING_ROOTS_FIXTURE = DEFAULT_FIXTURES_DIR / "staging-roots-v1.json"

P256_ORDER = int(
    "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16
)


def canonical_json(value: Any) -> bytes:
    """Sorted compact UTF-8 JSON matching ``trust_bundle.canonical`` and Swift ``StrictJSON``."""
    return json.dumps(
        value,
        separators=(",", ":"),
        sort_keys=True,
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def b64dec(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


# ---- Key Generation & Deterministic Fixture Derivation -------------------

def generate_ed25519_keypair() -> tuple[ed25519.Ed25519PrivateKey, bytes]:
    priv = ed25519.Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return priv, pub_raw


def generate_p256_keypair() -> tuple[ec.EllipticCurvePrivateKey, bytes, bytes]:
    """Return ``(priv, spki_der, x963_uncompressed_65b)``."""
    priv = ec.generate_private_key(ec.SECP256R1())
    pub = priv.public_key()
    spki_der = pub.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    x963 = pub.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    return priv, spki_der, x963


def derive_deterministic_ed25519_key(label: str) -> tuple[ed25519.Ed25519PrivateKey, bytes]:
    """Deterministic Ed25519 keypair for reproducible offline test fixtures ONLY."""
    seed = hashlib.sha256(f"threadline-fixture-ed25519-v1|{label}".encode("utf-8")).digest()
    priv = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
    pub_raw = priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return priv, pub_raw


def derive_deterministic_p256_key(label: str) -> tuple[ec.EllipticCurvePrivateKey, bytes, bytes]:
    """Deterministic ECDSA P-256 keypair for reproducible offline test fixtures ONLY."""
    digest = hashlib.sha256(f"threadline-fixture-p256-v1|{label}".encode("utf-8")).digest()
    private_value = (int.from_bytes(digest, "big") % (P256_ORDER - 1)) + 1
    priv = ec.derive_private_key(private_value, ec.SECP256R1())
    pub = priv.public_key()
    spki_der = pub.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    x963 = pub.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    return priv, spki_der, x963


# ---- RFC 6962 Merkle Tree & Inclusion Proof Construction -----------------

def rfc6962_leaf_hash(entry_bytes: bytes) -> bytes:
    """RFC 6962 leaf hash: ``SHA256(0x00 || entry_bytes)``."""
    return hashlib.sha256(b"\x00" + entry_bytes).digest()


def rfc6962_node_hash(left: bytes, right: bytes) -> bytes:
    """RFC 6962 interior node hash: ``SHA256(0x01 || left || right)``."""
    if len(left) != 32 or len(right) != 32:
        raise ValueError("RFC 6962 node hashes must be 32 bytes")
    return hashlib.sha256(b"\x01" + left + right).digest()


def _largest_power_of_two_less_than(n: int) -> int:
    return 1 << ((n - 1).bit_length() - 1)


def rfc6962_merkle_root(leaf_hashes: Sequence[bytes]) -> bytes:
    """Compute the RFC 6962 Merkle Tree Head (MTH) from 32-byte leaf hashes."""
    if not leaf_hashes:
        raise ValueError("Merkle tree requires at least one leaf")
    if len(leaf_hashes) == 1:
        return leaf_hashes[0]
    k = _largest_power_of_two_less_than(len(leaf_hashes))
    return rfc6962_node_hash(
        rfc6962_merkle_root(leaf_hashes[:k]),
        rfc6962_merkle_root(leaf_hashes[k:]),
    )


def rfc6962_inclusion_proof(leaf_hashes: Sequence[bytes], leaf_index: int) -> list[bytes]:
    """Compute the RFC 6962 Merkle audit path for ``leaf_index`` in ``leaf_hashes``."""
    n = len(leaf_hashes)
    if n == 0 or not (0 <= leaf_index < n):
        raise ValueError("invalid leaf_index for Merkle tree")
    if n == 1:
        return []
    k = _largest_power_of_two_less_than(n)
    if leaf_index < k:
        return rfc6962_inclusion_proof(leaf_hashes[:k], leaf_index) + [
            rfc6962_merkle_root(leaf_hashes[k:])
        ]
    return rfc6962_inclusion_proof(leaf_hashes[k:], leaf_index - k) + [
        rfc6962_merkle_root(leaf_hashes[:k])
    ]


def compute_rfc6962_root_from_proof(
    *,
    leaf_hash: bytes,
    leaf_index: int,
    tree_size: int,
    proof: Sequence[bytes],
) -> bytes:
    """Recompute the RFC 6962 root from a leaf hash and audit path (matches Swift & ``trust_bundle``)."""
    if len(leaf_hash) != 32 or tree_size <= 0 or not (0 <= leaf_index < tree_size):
        raise ValueError("invalid RFC 6962 inclusion proof bounds")
    fn = leaf_index
    sn = tree_size - 1
    r = leaf_hash
    idx = 0
    while sn != 0:
        if idx >= len(proof):
            raise ValueError("inclusion proof truncated")
        sibling = proof[idx]
        idx += 1
        if len(sibling) != 32:
            raise ValueError("sibling hash must be 32 bytes")
        if (fn & 1) == 1 or fn == sn:
            r = rfc6962_node_hash(sibling, r)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            r = rfc6962_node_hash(r, sibling)
        fn >>= 1
        sn >>= 1
    if idx != len(proof):
        raise ValueError("inclusion proof has trailing hashes")
    return r


# ---- Mac ThreadlineTEECore Release Policy & Rekor Helpers ----------------

@dataclass(frozen=True)
class MacRootKeyMaterial:
    """A threshold root key. ``private_key.sign(msg)`` returns the wire signature (64B for both algorithms)."""

    key_id: str
    private_key: Any  # Ed25519PrivateKey, or P256RawSigner for ecdsa-p256-sha256
    public_key_raw: bytes  # 32B raw Ed25519, or 65B uncompressed SEC1 (0x04||x||y) for P-256
    algorithm: str = "ed25519"


ROOT_KEY_ALGORITHMS = ("ed25519", "ecdsa-p256-sha256")


class P256RawSigner:
    """ECDSA P-256 over SHA-256 emitting the 64-byte raw IEEE P1363 ``r||s`` signature (CryptoKit wire format)."""

    def __init__(self, private_key: ec.EllipticCurvePrivateKey):
        self._key = private_key

    def sign(self, message: bytes) -> bytes:
        der = self._key.sign(message, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def p256_root_from_private(key_id: str, private_key: ec.EllipticCurvePrivateKey) -> MacRootKeyMaterial:
    x963 = private_key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    return MacRootKeyMaterial(key_id, P256RawSigner(private_key), x963, "ecdsa-p256-sha256")


def derive_deterministic_p256_root(key_id: str, label: str) -> MacRootKeyMaterial:
    """Deterministic P-256 root key for reproducible TEST vectors ONLY."""
    priv, _, _ = derive_deterministic_p256_key(label)
    return p256_root_from_private(key_id, priv)


def root_public_key_entry(rk: MacRootKeyMaterial) -> dict[str, str]:
    """``roots-v1.json`` ``root_keys`` entry. Ed25519 keeps the legacy shape; P-256 adds algorithm + pubkey_b64."""
    if rk.algorithm == "ed25519":
        return {"key_id": rk.key_id, "ed25519_pubkey_b64": b64(rk.public_key_raw)}
    if rk.algorithm == "ecdsa-p256-sha256":
        return {"key_id": rk.key_id, "algorithm": rk.algorithm, "pubkey_b64": b64(rk.public_key_raw)}
    raise ValueError(f"unsupported root key algorithm: {rk.algorithm}")


class _RootVerifier:
    def __init__(self, algorithm: str, key: Any, pubkey_raw: bytes):
        self.algorithm = algorithm
        self._key = key
        self.pubkey_raw = pubkey_raw

    def verify(self, signature: bytes, message: bytes) -> None:
        """Raises InvalidSignature. Signature is always the 64-byte wire form."""
        if len(signature) != 64:
            raise InvalidSignature()
        if self.algorithm == "ed25519":
            self._key.verify(signature, message)
        else:
            r = int.from_bytes(signature[:32], "big")
            s = int.from_bytes(signature[32:], "big")
            self._key.verify(encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))


def parse_root_keys(roots_doc: dict[str, Any]) -> dict[str, _RootVerifier]:
    """Map key_id -> verifier for every root key (algorithm defaults to ed25519; duplicates & dual-key rejected)."""
    out: dict[str, _RootVerifier] = {}
    seen_pubkeys: set[tuple[str, bytes]] = set()
    for entry in roots_doc["root_keys"]:
        kid = entry["key_id"]
        if kid in out:
            raise ValueError(f"duplicate root key_id: {kid}")
        if "ed25519_pubkey_b64" in entry and "pubkey_b64" in entry:
            raise ValueError(f"ambiguous dual-key root entry: {kid}")
        alg = entry.get("algorithm", "ed25519")
        if alg == "ed25519":
            raw = b64dec(entry["ed25519_pubkey_b64"])
            if len(raw) != 32:
                raise ValueError("Ed25519 root key must be 32 bytes")
            if (alg, raw) in seen_pubkeys:
                raise ValueError(f"duplicate root public key: {kid}")
            seen_pubkeys.add((alg, raw))
            out[kid] = _RootVerifier(alg, ed25519.Ed25519PublicKey.from_public_bytes(raw), raw)
        elif alg == "ecdsa-p256-sha256":
            raw = b64dec(entry["pubkey_b64"])
            if len(raw) != 65 or raw[0] != 4:
                raise ValueError("P-256 root key must be 65-byte uncompressed SEC1")
            if (alg, raw) in seen_pubkeys:
                raise ValueError(f"duplicate root public key: {kid}")
            seen_pubkeys.add((alg, raw))
            out[kid] = _RootVerifier(
                alg, ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw), raw
            )
        else:
            raise ValueError(f"unsupported root key algorithm: {alg}")
    return out


@dataclass(frozen=True)
class MacRekorLogMaterial:
    log_id_hex: str
    origin: str
    algorithm: str  # "ed25519" or "ecdsa-p256-sha256"
    private_key: Any
    public_key_bytes: bytes  # 32B raw for ed25519, 65B X9.63 for ecdsa-p256-sha256


def build_mac_root_trust_anchor(
    *,
    root_keys: Sequence[MacRootKeyMaterial],
    rekor_logs: Sequence[MacRekorLogMaterial],
    min_policy_version: int = 1,
    signature_threshold: int = 2,
) -> dict[str, Any]:
    """Build a ``roots-v1.json`` compatible with ``CompiledRootTrustAnchor.parse`` in Swift."""
    if signature_threshold < 1 or len(root_keys) < signature_threshold:
        raise ValueError("signature_threshold must be >= 1 and <= len(root_keys)")
    return {
        "schema_version": 1,
        "min_policy_version": min_policy_version,
        "signature_threshold": signature_threshold,
        "root_keys": [
            root_public_key_entry(rk)
            for rk in root_keys
        ],
        "rekor_logs": [
            {
                "log_id_hex": rl.log_id_hex,
                "origin": rl.origin,
                "algorithm": rl.algorithm,
                "pubkey_b64": b64(rl.public_key_bytes),
            }
            for rl in rekor_logs
        ],
    }


def build_mac_release_policy(
    *,
    policy_version: int,
    issued_at: int,
    expires_at: int,
    min_swversion: int,
    allowed_zone_prefixes: Sequence[str],
    project_id: str,
    service_account: str,
    allowed_image_digests: Sequence[str],
    allowed_weights_hashes: Sequence[str],
    roles: dict[str, Any] | None = None,
    reproducible_build_recipe: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a release policy payload verified by ``ReleaseTrustPolicyVerifier.verifyAndAccept``."""
    policy: dict[str, Any] = {
        "policy_version": policy_version,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "min_swversion": min_swversion,
        "allowed_zone_prefixes": list(allowed_zone_prefixes),
        "project_id": project_id,
        "service_account": service_account,
        "allowed_image_digests": list(allowed_image_digests),
        "allowed_weights_hashes": list(allowed_weights_hashes),
    }
    if roles is not None:
        policy["roles"] = roles
    if reproducible_build_recipe is not None:
        policy["reproducible_build_recipe"] = reproducible_build_recipe
    return policy


def sign_mac_release_policy(
    policy: dict[str, Any],
    signers: Sequence[MacRootKeyMaterial],
) -> dict[str, Any]:
    """Sign canonical policy JSON with one or more Ed25519 root keys."""
    canonical_payload = canonical_json(policy)
    signatures = []
    for signer in signers:
        sig = signer.private_key.sign(canonical_payload)
        signatures.append(
            {
                "key_id": signer.key_id,
                "signature_b64": b64(sig),
            }
        )
    return {
        "canonical_payload_b64": b64(canonical_payload),
        "policy_sha256_hex": hashlib.sha256(canonical_payload).hexdigest(),
        "signatures": signatures,
    }


def verify_mac_release_policy(
    roots_doc: dict[str, Any],
    envelope: dict[str, Any],
    *,
    now: int,
    stored_min_version: int = 0,
) -> dict[str, Any]:
    """Python reference verifier matching ``ReleaseTrustPolicy.swift`` semantics."""
    if roots_doc.get("schema_version") != 1:
        raise ValueError("unsupported roots schema_version")
    threshold = int(roots_doc["signature_threshold"])
    if threshold < 1:
        raise ValueError("signature_threshold must be >= 1")
    root_map = parse_root_keys(roots_doc)
    payload_bytes = b64dec(envelope["canonical_payload_b64"])
    verified_ids: set[str] = set()
    verified_pubkeys: set[tuple[str, bytes]] = set()
    for sig_entry in envelope["signatures"]:
        kid = sig_entry["key_id"]
        if kid in verified_ids or kid not in root_map:
            continue
        rv = root_map[kid]
        pk_ident = (rv.algorithm, rv.pubkey_raw)
        if pk_ident in verified_pubkeys:
            continue
        sig_bytes = b64dec(sig_entry["signature_b64"])
        if len(sig_bytes) != 64:
            continue
        try:
            rv.verify(sig_bytes, payload_bytes)
            verified_ids.add(kid)
            verified_pubkeys.add(pk_ident)
        except InvalidSignature:
            continue
    if len(verified_ids) < threshold:
        raise ValueError(f"signature threshold not met: {len(verified_ids)} < {threshold}")

    policy = trust_bundle.strict_json(payload_bytes)
    min_required = max(int(roots_doc["min_policy_version"]), stored_min_version)
    if policy["policy_version"] < min_required:
        raise ValueError(
            f"policy_version rollback: {policy['policy_version']} < {min_required}"
        )
    if policy["expires_at"] <= now or policy["expires_at"] <= policy["issued_at"]:
        raise ValueError("release policy expired or invalid validity window")
    return policy


def build_mac_rekor_inclusion_bundle(
    *,
    rekor_log: MacRekorLogMaterial,
    entry_bytes: bytes,
    log_index: int,
    tree_size: int,
    other_leaf_seed: str = "threadline-rekor-padding-v1",
) -> dict[str, Any]:
    """Build an offline RFC 6962 Rekor inclusion bundle matching ``RekorInclusionVerifier.swift``."""
    if tree_size <= 0 or not (0 <= log_index < tree_size):
        raise ValueError("invalid log_index / tree_size")
    leaves: list[bytes] = []
    for i in range(tree_size):
        if i == log_index:
            leaves.append(rfc6962_leaf_hash(entry_bytes))
        else:
            pad = f"{other_leaf_seed}|{rekor_log.log_id_hex}|{i}".encode("utf-8")
            leaves.append(rfc6962_leaf_hash(pad))
    root_hash = rfc6962_merkle_root(leaves)
    proof_hashes = rfc6962_inclusion_proof(leaves, log_index)
    checkpoint_body = f"{rekor_log.origin}\n{tree_size}\n{b64(root_hash)}\n"
    body_bytes = checkpoint_body.encode("utf-8")

    if rekor_log.algorithm == "ed25519":
        checkpoint_sig = rekor_log.private_key.sign(body_bytes)
    elif rekor_log.algorithm == "ecdsa-p256-sha256":
        checkpoint_sig = rekor_log.private_key.sign(body_bytes, ec.ECDSA(hashes.SHA256()))
    else:
        raise ValueError(f"unsupported Rekor algorithm: {rekor_log.algorithm}")

    return {
        "log_id_hex": rekor_log.log_id_hex,
        "log_index": log_index,
        "tree_size": tree_size,
        "entry_bytes_b64": b64(entry_bytes),
        "inclusion_proof_hashes_b64": [b64(h) for h in proof_hashes],
        "inclusion_proof_hashes_hex": [h.hex() for h in proof_hashes],
        "checkpoint_body": checkpoint_body,
        "checkpoint_signature_b64": b64(checkpoint_sig),
        "expected_leaf_hash_hex": leaves[log_index].hex(),
        "expected_root_hash_hex": root_hash.hex(),
    }


_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _require_hashedrekord_subject(entry_bytes: bytes, expected_sha256_hex: str) -> None:
    """Strictly require a ``hashedrekord`` entry whose data hash is ``expected_sha256_hex``."""
    if not isinstance(expected_sha256_hex, str) or not _SHA256_HEX_RE.match(expected_sha256_hex):
        raise ValueError("expected subject must be 64 hex chars (SHA-256)")
    try:
        entry = json.loads(entry_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError("rekor entry is not valid JSON") from exc
    if not isinstance(entry, dict) or entry.get("kind") != "hashedrekord":
        raise ValueError("rekor entry kind is not hashedrekord")
    spec = entry.get("spec")
    data = spec.get("data") if isinstance(spec, dict) else None
    h = data.get("hash") if isinstance(data, dict) else None
    if not isinstance(h, dict) or h.get("algorithm") != "sha256":
        raise ValueError("rekor entry hash algorithm is not sha256")
    value = h.get("value")
    if not isinstance(value, str) or value.lower() != expected_sha256_hex.lower():
        raise ValueError("rekor entry subject hash mismatch")


def verify_mac_rekor_inclusion_bundle(
    roots_doc: dict[str, Any],
    bundle: dict[str, Any],
    *,
    expected_sha256_hex: str | None = None,
    expected_subject_substring: str | None = None,
) -> dict[str, Any]:
    """Python reference verifier matching ``RekorInclusionVerifier.swift`` semantics.

    ``expected_sha256_hex`` is the SHA-256 (hex) of the signed canonical payload and is
    matched strictly against ``spec.data.hash.value`` of a ``hashedrekord`` entry.
    ``expected_subject_substring`` is a deprecated alias with the same strict semantics
    (no substring matching is performed).
    """
    if expected_subject_substring is not None:
        if expected_sha256_hex is not None and expected_sha256_hex != expected_subject_substring:
            raise ValueError("conflicting expected_sha256_hex / expected_subject_substring")
        expected_sha256_hex = expected_subject_substring
    logs = {entry["log_id_hex"]: entry for entry in roots_doc.get("rekor_logs", [])}
    log_id = bundle["log_id_hex"]
    if log_id not in logs:
        raise ValueError(f"unknown Rekor log_id: {log_id}")
    log_entry = logs[log_id]

    checkpoint_body: str = bundle["checkpoint_body"]
    body_bytes = checkpoint_body.encode("utf-8")
    sig_bytes = b64dec(bundle["checkpoint_signature_b64"])
    pub_bytes = b64dec(log_entry["pubkey_b64"])
    alg = log_entry["algorithm"]
    if alg == "ed25519":
        pub = ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)
        pub.verify(sig_bytes, body_bytes)
    elif alg == "ecdsa-p256-sha256":
        pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub_bytes)
        pub.verify(sig_bytes, body_bytes, ec.ECDSA(hashes.SHA256()))
    else:
        raise ValueError(f"unsupported algorithm: {alg}")

    lines = checkpoint_body.split("\n")
    if len(lines) < 3 or lines[0] != log_entry["origin"] or int(lines[1]) != bundle["tree_size"]:
        raise ValueError("invalid checkpoint format or tree_size mismatch")
    signed_root = b64dec(lines[2])
    if len(signed_root) != 32:
        raise ValueError("signed checkpoint root must be 32 bytes")

    entry_bytes = b64dec(bundle["entry_bytes_b64"])
    leaf_hash = rfc6962_leaf_hash(entry_bytes)
    proof_hashes = [b64dec(h) for h in bundle["inclusion_proof_hashes_b64"]]
    computed_root = compute_rfc6962_root_from_proof(
        leaf_hash=leaf_hash,
        leaf_index=bundle["log_index"],
        tree_size=bundle["tree_size"],
        proof=proof_hashes,
    )
    if computed_root != signed_root:
        raise ValueError("Merkle root mismatch")

    if expected_sha256_hex is not None:
        _require_hashedrekord_subject(entry_bytes, expected_sha256_hex)

    return {
        "log_id_hex": log_id,
        "log_index": bundle["log_index"],
        "tree_size": bundle["tree_size"],
        "checkpoint_root_hex": signed_root.hex(),
        "leaf_hash_hex": leaf_hash.hex(),
    }


# ---- Python tee.verify.trust_bundle Helpers (ECDSA P-256) ----------------

def build_trust_bundle_roots_and_release(
    *,
    release_priv: ec.EllipticCurvePrivateKey,
    set_priv: ec.EllipticCurvePrivateKey,
    checkpoint_priv: ec.EllipticCurvePrivateKey,
    project_id: str,
    image_digests: dict[str, str],
    git_commit: str,
    release_id: str,
    sequence: int = 1,
    now: int = FIXTURE_NOW,
    tree_size: int = 5,
    log_index: int = 2,
) -> tuple[dict[str, Any], dict[str, Any], str]:
    """Construct a complete ``trust_bundle.py``-compatible roots config, signed envelope, and release pin."""
    def spki_der(priv: ec.EllipticCurvePrivateKey) -> bytes:
        return priv.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def spki_pem(priv: ec.EllipticCurvePrivateKey) -> bytes:
        return priv.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )

    roles_list = trust_bundle.ROLES
    repositories = {
        r: f"us-docker.pkg.dev/{project_id}/threadline-tee/{r}" for r in roles_list
    }
    policy = {
        "profile": "threadline-cs-v1",
        "project_id": project_id,
        "service_accounts": {
            r: f"tl-{r}-sa@{project_id}.iam.gserviceaccount.com" for r in roles_list
        },
        "min_swversion": 261100,
        "allowed_zone_prefixes": ["us-"],
        "worker_gpu": "h100-spt",
        "inference_gpu": "h100-spt",
        "wif_cel_sha256": {
            r: hashlib.sha256(f"wif-cel-staging-{r}".encode()).hexdigest()
            for r in roles_list
        },
    }
    set_der = spki_der(set_priv)
    log_id = hashlib.sha256(set_der).hexdigest()
    note_hint = hashlib.sha256(spki_der(checkpoint_priv)).hexdigest()[:8]

    roots_cfg = {
        "schema_version": "threadline-roots-v1",
        "version": 1,
        "valid_from": FIXTURE_VALID_FROM,
        "valid_until": FIXTURE_VALID_UNTIL,
        "release_spki_der": b64(spki_der(release_priv)),
        "set_spki_der": b64(set_der),
        "checkpoint_spki_der": b64(spki_der(checkpoint_priv)),
        "log_id": log_id,
        "checkpoint_origin": "rekor.staging.threadline.example - 1",
        "note_signer": "rekor.staging.threadline.example",
        "note_hint": note_hint,
        "checkpoint_algorithm": trust_bundle.ALGORITHM,
        "source_repo": "https://github.com/byblio/threadline",
        "repositories": repositories,
        "policy": policy,
    }

    buildkit_digest = "sha256:" + hashlib.sha256(b"moby/buildkit:v0.20.2").hexdigest()
    frontend_digest = "sha256:" + hashlib.sha256(b"docker/dockerfile:1.14.0").hexdigest()

    roles_payload: dict[str, Any] = {}
    for role in roles_list:
        img_digest = image_digests[role]
        role_hash = hashlib.sha256(f"staging-{role}-{img_digest}".encode()).hexdigest()
        roles_payload[role] = {
            "repository": repositories[role],
            "image_digest": img_digest,
            "media_type": "application/vnd.oci.image.manifest.v1+json",
            "platform": "linux/amd64",
            "dockerfile_sha256": role_hash,
            "inputs_tree_sha256": role_hash,
            "materials_sha256": role_hash,
            "reproducible_build_flags": {
                "source_date_epoch": FIXTURE_VALID_FROM,
                "rewrite_timestamp": True,
                "root": False,
                "target": "confidential" if role == "inference" else "default",
                "buildkit_image": buildkit_digest,
                "frontend_image": frontend_digest,
                "compression": "gzip",
                "compression_level": 9,
                "force_compression": True,
                "provenance_inline": False,
                "sbom_inline": False,
            },
        }

    payload = {
        "schema_version": "threadline-release-v1",
        "release_id": release_id,
        "sequence": sequence,
        "valid_from": FIXTURE_VALID_FROM,
        "valid_until": FIXTURE_VALID_UNTIL,
        "source_repo": roots_cfg["source_repo"],
        "git_commit": git_commit,
        "roles": roles_payload,
        "policy": policy,
    }

    artifact = trust_bundle.release_artifact(payload)
    release_pin = hashlib.sha256(artifact).hexdigest()
    release_sig = release_priv.sign(artifact, ec.ECDSA(hashes.SHA256()))

    body_bytes = canonical_json(
        {
            "apiVersion": "0.0.1",
            "kind": "hashedrekord",
            "spec": {
                "data": {"hash": {"algorithm": "sha256", "value": release_pin}},
                "signature": {
                    "content": b64(release_sig),
                    "publicKey": {"content": b64(spki_pem(release_priv))},
                },
            },
        }
    )

    leaves = [
        rfc6962_leaf_hash(body_bytes if i == log_index else f"tb-pad-{i}".encode("utf-8"))
        for i in range(tree_size)
    ]
    root_hash = rfc6962_merkle_root(leaves)
    proof_hashes = rfc6962_inclusion_proof(leaves, log_index)

    set_payload = canonical_json(
        {
            "body": b64(body_bytes),
            "integratedTime": now,
            "logID": log_id,
            "logIndex": log_index,
        }
    )
    set_sig = set_priv.sign(set_payload, ec.ECDSA(hashes.SHA256()))

    checkpoint_text = (
        f'{roots_cfg["checkpoint_origin"]}\n{tree_size}\n{b64(root_hash)}\n'
    ).encode("utf-8")
    note_sig = bytes.fromhex(note_hint) + checkpoint_priv.sign(
        checkpoint_text, ec.ECDSA(hashes.SHA256())
    )
    signed_note = checkpoint_text + f'\n— {roots_cfg["note_signer"]} {b64(note_sig)}\n'.encode(
        "utf-8"
    )

    envelope = {
        "schema_version": "trust-bundle-v1",
        "payload": payload,
        "release_signature": {
            "algorithm": trust_bundle.ALGORITHM,
            "key_id": hashlib.sha256(spki_der(release_priv)).hexdigest(),
            "der": b64(release_sig),
        },
        "rekor": {
            "profile": "rekor-v1-hashedrekord-p256",
            "log_id": log_id,
            "log_index": log_index,
            "integrated_time": now,
            "canonicalized_body": b64(body_bytes),
            "signed_entry_timestamp": b64(set_sig),
            "inclusion_proof": {
                "tree_size": tree_size,
                "root_hash": root_hash.hex(),
                "hashes": [h.hex() for h in proof_hashes],
            },
            "signed_checkpoint": b64(signed_note),
        },
    }
    return roots_cfg, envelope, release_pin


# ---- Deterministic Cross-Language Fixture Generation ---------------------

def generate_cross_language_fixture() -> tuple[dict[str, Any], dict[str, Any]]:
    """Build the deterministic ``release_policy_rekor_v1.json`` and ``staging-roots-v1.json`` fixtures.

    Note: ECDSA P-256 signatures in ``cryptography`` use randomized nonces, so the
    cross-language fixture is deterministic in its keys, payloads, Merkle trees,
    and Ed25519 signatures (RFC 8032 deterministic signing), and every ECDSA
    signature is freshly verified before emission.
    """
    project_id = "threadline-staging-01"
    image_digests = {
        "coordinator": "sha256:" + "11" * 32,
        "worker": "sha256:" + "22" * 32,
        "inference": "sha256:" + "33" * 32,
    }
    weights_hash = "sha256:" + "44" * 32
    git_commit = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"

    # 1. Mac ThreadlineTEECore 2-of-3 Ed25519 root keys + Rekor logs (Ed25519 & P-256).
    rk1_priv, rk1_pub = derive_deterministic_ed25519_key("root-key-1")
    rk2_priv, rk2_pub = derive_deterministic_ed25519_key("root-key-2")
    rk3_priv, rk3_pub = derive_deterministic_ed25519_key("root-key-3")
    root_keys = [
        MacRootKeyMaterial("tl-root-2026-1", rk1_priv, rk1_pub),
        MacRootKeyMaterial("tl-root-2026-2", rk2_priv, rk2_pub),
        MacRootKeyMaterial("tl-root-2026-3", rk3_priv, rk3_pub),
    ]

    rekor_ed_priv, rekor_ed_pub = derive_deterministic_ed25519_key("rekor-ed25519-log-1")
    rekor_p256_priv, rekor_p256_spki, rekor_p256_x963 = derive_deterministic_p256_key(
        "rekor-p256-log-1"
    )
    rekor_logs = [
        MacRekorLogMaterial(
            log_id_hex=hashlib.sha256(rekor_ed_pub).hexdigest(),
            origin="rekor.staging.threadline.example/ed25519 - 1",
            algorithm="ed25519",
            private_key=rekor_ed_priv,
            public_key_bytes=rekor_ed_pub,
        ),
        MacRekorLogMaterial(
            log_id_hex=hashlib.sha256(rekor_p256_spki).hexdigest(),
            origin="rekor.staging.threadline.example/p256 - 2",
            algorithm="ecdsa-p256-sha256",
            private_key=rekor_p256_priv,
            public_key_bytes=rekor_p256_x963,
        ),
    ]

    mac_roots = build_mac_root_trust_anchor(
        root_keys=root_keys,
        rekor_logs=rekor_logs,
        min_policy_version=1,
        signature_threshold=2,
    )
    reproducible_recipe = {
        "source_date_epoch": FIXTURE_VALID_FROM,
        "rewrite_timestamp": True,
        "compression": "gzip",
        "compression_level": 9,
        "force_compression": True,
        "provenance_inline": False,
        "sbom_inline": False,
        "git_commit": git_commit,
    }
    mac_policy = build_mac_release_policy(
        policy_version=2,
        issued_at=FIXTURE_VALID_FROM,
        expires_at=FIXTURE_VALID_UNTIL,
        min_swversion=261100,
        allowed_zone_prefixes=["us-"],
        project_id=project_id,
        service_account=f"tl-inference-sa@{project_id}.iam.gserviceaccount.com",
        allowed_image_digests=[image_digests["inference"]],
        allowed_weights_hashes=[weights_hash],
        roles=image_digests,
        reproducible_build_recipe=reproducible_recipe,
    )
    mac_envelope = sign_mac_release_policy(mac_policy, [root_keys[0], root_keys[2]])

    # Build canonical Rekor entry bytes binding the release policy SHA-256 + image digest + weights hash.
    rekor_entry_bytes = canonical_json(
        {
            "apiVersion": "0.0.1",
            "kind": "hashedrekord",
            "spec": {
                "data": {
                    "hash": {
                        "algorithm": "sha256",
                        "value": mac_envelope["policy_sha256_hex"],
                    },
                    "image_digest": image_digests["inference"],
                    "weights_hash": weights_hash,
                }
            },
        }
    )
    mac_rekor_ed25519 = build_mac_rekor_inclusion_bundle(
        rekor_log=rekor_logs[0],
        entry_bytes=rekor_entry_bytes,
        log_index=2,
        tree_size=5,
    )
    mac_rekor_p256 = build_mac_rekor_inclusion_bundle(
        rekor_log=rekor_logs[1],
        entry_bytes=rekor_entry_bytes,
        log_index=5,
        tree_size=8,
    )

    # 2. Python tee.verify.trust_bundle (ECDSA P-256) staging roots + signed release bundle.
    tb_release_priv, _, _ = derive_deterministic_p256_key("tb-release-key")
    tb_set_priv, _, _ = derive_deterministic_p256_key("tb-set-key")
    tb_ckpt_priv, _, _ = derive_deterministic_p256_key("tb-checkpoint-key")
    staging_roots, tb_envelope, tb_release_pin = build_trust_bundle_roots_and_release(
        release_priv=tb_release_priv,
        set_priv=tb_set_priv,
        checkpoint_priv=tb_ckpt_priv,
        project_id=project_id,
        image_digests=image_digests,
        git_commit=git_commit,
        release_id="v1.0.0-staging.1",
        sequence=2,
        now=FIXTURE_NOW,
        tree_size=5,
        log_index=2,
    )

    cross_lang_fixture = {
        "schema_version": "threadline-release-rekor-fixture-v1",
        "now_epoch": FIXTURE_NOW,
        "expected_image_digest": image_digests["inference"],
        "expected_weights_hash": weights_hash,
        "mac_tee_core": {
            "roots_v1": mac_roots,
            "signed_policy_envelope": mac_envelope,
            "rekor_inclusion_ed25519": mac_rekor_ed25519,
            "rekor_inclusion_p256": mac_rekor_p256,
        },
        "python_trust_bundle": {
            "roots_v1": staging_roots,
            "trust_bundle_envelope": tb_envelope,
            "release_sha256": tb_release_pin,
        },
    }
    return cross_lang_fixture, staging_roots


def write_fixtures(
    *,
    cross_lang_path: Path = DEFAULT_CROSS_LANG_FIXTURE,
    staging_roots_path: Path = DEFAULT_STAGING_ROOTS_FIXTURE,
) -> tuple[Path, Path]:
    cross_lang, staging_roots = generate_cross_language_fixture()
    cross_lang_path.parent.mkdir(parents=True, exist_ok=True)
    staging_roots_path.parent.mkdir(parents=True, exist_ok=True)
    cross_lang_path.write_text(
        json.dumps(cross_lang, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    staging_roots_path.write_text(
        json.dumps(staging_roots, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return cross_lang_path, staging_roots_path


def verify_fixture_file(cross_lang_path: Path = DEFAULT_CROSS_LANG_FIXTURE) -> dict[str, Any]:
    """Verify every signature, policy, and RFC 6962 proof in ``release_policy_rekor_v1.json``."""
    doc = json.loads(cross_lang_path.read_text(encoding="utf-8"))
    now = int(doc["now_epoch"])
    expected_image = doc["expected_image_digest"]
    expected_weights = doc["expected_weights_hash"]

    mac = doc["mac_tee_core"]
    verified_policy = verify_mac_release_policy(
        mac["roots_v1"], mac["signed_policy_envelope"], now=now
    )
    if expected_image not in verified_policy["allowed_image_digests"]:
        raise ValueError("expected_image_digest missing from verified Mac policy")
    if expected_weights not in verified_policy["allowed_weights_hashes"]:
        raise ValueError("expected_weights_hash missing from verified Mac policy")

    rekor_ed = verify_mac_rekor_inclusion_bundle(
        mac["roots_v1"],
        mac["rekor_inclusion_ed25519"],
        expected_sha256_hex=mac["signed_policy_envelope"]["policy_sha256_hex"],
    )
    rekor_p256 = verify_mac_rekor_inclusion_bundle(
        mac["roots_v1"],
        mac["rekor_inclusion_p256"],
        expected_sha256_hex=mac["signed_policy_envelope"]["policy_sha256_hex"],
    )

    py_tb = doc["python_trust_bundle"]
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        roots_file = td_path / "roots-v1.json"
        bundle_file = td_path / "bundle.json"
        roots_file.write_bytes(canonical_json(py_tb["roots_v1"]))
        bundle_file.write_bytes(canonical_json(py_tb["trust_bundle_envelope"]))
        loaded_roots = trust_bundle.load_roots(roots_file)
        verified_tb = trust_bundle.verify_bundle_file(
            bundle_file,
            loaded_roots,
            py_tb["release_sha256"],
            transparency="required",
            now=now,
        )

    return {
        "ok": True,
        "mac_policy_version": verified_policy["policy_version"],
        "rekor_ed25519_root": rekor_ed["checkpoint_root_hex"],
        "rekor_p256_root": rekor_p256["checkpoint_root_hex"],
        "trust_bundle_release_id": verified_tb.payload["release_id"],
        "trust_bundle_tree_size": verified_tb.transparency["tree_size"],
    }


_IMAGE_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_WEIGHTS_HASH_RE = re.compile(r"^(?:sha256:)?[0-9a-f]{64}$")


def _write_secret_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")


def _require_kept_keys(signing_keys_dir: Path | None, offline_staging_rekor: bool) -> None:
    """A public Rekor entry is permanent: never make one with root keys that are discarded on exit."""
    if signing_keys_dir is None and not offline_staging_rekor:
        raise ValueError("signing_keys_dir is required unless offline_staging_rekor is set")


def load_or_create_mac_root_keys(signing_keys_dir: Path | None) -> list[MacRootKeyMaterial]:
    """Load existing 2-of-3 Ed25519 root keys or generate a fresh set."""
    if signing_keys_dir is not None:
        keys_file = signing_keys_dir / "root-keys.json"
        if keys_file.is_file():
            entries = json.loads(keys_file.read_text(encoding="utf-8"))
            loaded: list[MacRootKeyMaterial] = []
            for item in entries:
                if item.get("algorithm") == "ecdsa-p256-sha256":
                    p256 = ec.derive_private_key(
                        int.from_bytes(b64dec(item["p256_priv_b64"]), "big"), ec.SECP256R1()
                    )
                    loaded.append(p256_root_from_private(item["key_id"], p256))
                    continue
                priv = ed25519.Ed25519PrivateKey.from_private_bytes(b64dec(item["ed25519_priv_b64"]))
                pub = priv.public_key().public_bytes(
                    serialization.Encoding.Raw, serialization.PublicFormat.Raw
                )
                loaded.append(MacRootKeyMaterial(item["key_id"], priv, pub))
            if len(loaded) < 2:
                raise ValueError("root-keys.json must contain at least 2 keys for 2-of-3 threshold")
            return loaded

    generated: list[MacRootKeyMaterial] = []
    serialized: list[dict[str, str]] = []
    for idx in range(1, 4):
        priv, pub_raw = generate_ed25519_keypair()
        priv_raw = priv.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
        key_id = f"tl-root-{idx}"
        generated.append(MacRootKeyMaterial(key_id, priv, pub_raw))
        serialized.append(
            {
                "key_id": key_id,
                "ed25519_priv_b64": b64(priv_raw),
                "ed25519_pub_b64": b64(pub_raw),
            }
        )
    if signing_keys_dir is not None:
        _write_secret_json(signing_keys_dir / "root-keys.json", serialized)
    return generated


def load_or_create_staging_rekor_log(signing_keys_dir: Path | None) -> MacRekorLogMaterial:
    """Load or generate a local staging Ed25519 Rekor log keypair for offline builds."""
    origin = "rekor.staging.threadline.example/teegen - 1"
    if signing_keys_dir is not None:
        key_file = signing_keys_dir / "staging-rekor-key.json"
        if key_file.is_file():
            d = json.loads(key_file.read_text(encoding="utf-8"))
            priv = ed25519.Ed25519PrivateKey.from_private_bytes(b64dec(d["ed25519_priv_b64"]))
            pub_raw = priv.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            return MacRekorLogMaterial(
                log_id_hex=hashlib.sha256(pub_raw).hexdigest(),
                origin=d.get("origin", origin),
                algorithm="ed25519",
                private_key=priv,
                public_key_bytes=pub_raw,
            )

    priv, pub_raw = generate_ed25519_keypair()
    if signing_keys_dir is not None:
        priv_raw = priv.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
        _write_secret_json(
            signing_keys_dir / "staging-rekor-key.json",
            {
                "origin": origin,
                "ed25519_priv_b64": b64(priv_raw),
                "ed25519_pub_b64": b64(pub_raw),
            },
        )
    return MacRekorLogMaterial(
        log_id_hex=hashlib.sha256(pub_raw).hexdigest(),
        origin=origin,
        algorithm="ed25519",
        private_key=priv,
        public_key_bytes=pub_raw,
    )


def submit_rekor_hashedrekord(
    *,
    rekor_url: str,
    artifact_bytes: bytes,
    http_client: httpx.Client | None = None,
) -> tuple[MacRekorLogMaterial, dict[str, Any]]:
    """Submit a ``hashedrekord`` entry to Rekor v1 and convert the proof for ``RekorInclusionVerifier.swift``."""
    base = rekor_url.rstrip("/")
    artifact_sha256 = hashlib.sha256(artifact_bytes).hexdigest()

    submit_priv, _, _ = generate_p256_keypair()
    submit_sig = submit_priv.sign(artifact_bytes, ec.ECDSA(hashes.SHA256()))
    submit_pub_pem = submit_priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    req_body = {
        "apiVersion": "0.0.1",
        "kind": "hashedrekord",
        "spec": {
            "data": {"hash": {"algorithm": "sha256", "value": artifact_sha256}},
            "signature": {
                "content": b64(submit_sig),
                "publicKey": {"content": b64(submit_pub_pem)},
            },
        },
    }

    owns_client = http_client is None
    client = http_client or httpx.Client(timeout=20.0)
    try:
        pk_resp = client.get(f"{base}/api/v1/log/publicKey")
        pk_resp.raise_for_status()
        rekor_pub = serialization.load_pem_public_key(pk_resp.content)
        if not isinstance(rekor_pub, ec.EllipticCurvePublicKey) or not isinstance(
            rekor_pub.curve, ec.SECP256R1
        ):
            raise ValueError("Rekor log publicKey must be ECDSA P-256")
        rekor_spki_der = rekor_pub.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        log_id_hex = hashlib.sha256(rekor_spki_der).hexdigest()
        rekor_x963 = rekor_pub.public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )

        post_resp = client.post(f"{base}/api/v1/log/entries", json=req_body)
        if post_resp.status_code == 409 and "Location" in post_resp.headers:
            loc = post_resp.headers["Location"]
            get_url = loc if loc.startswith("http") else f"{base}{loc}"
            post_resp = client.get(get_url)
        post_resp.raise_for_status()
        entries_map = post_resp.json()
    finally:
        if owns_client:
            client.close()

    if not isinstance(entries_map, dict) or len(entries_map) != 1:
        raise ValueError("unexpected Rekor log entry response shape")
    entry_obj = next(iter(entries_map.values()))
    entry_bytes = b64dec(entry_obj["body"])
    proof = entry_obj["verification"]["inclusionProof"]
    log_index = int(proof.get("logIndex", entry_obj["logIndex"]))
    tree_size = int(proof["treeSize"])
    proof_hashes = [bytes.fromhex(h) for h in proof["hashes"]]
    checkpoint_note: str = proof["checkpoint"]

    if "\n\n" not in checkpoint_note:
        raise ValueError("Rekor checkpoint missing signed-note separator")
    note_body_raw, note_sigs_raw = checkpoint_note.split("\n\n", 1)
    checkpoint_body = note_body_raw + "\n"
    body_lines = checkpoint_body.split("\n")
    if len(body_lines) < 3 or not body_lines[0]:
        raise ValueError("invalid Rekor checkpoint note body")
    origin = body_lines[0]

    checkpoint_sig_bytes: bytes | None = None
    for sig_line in note_sigs_raw.splitlines():
        m = re.fullmatch(r"— [!-~]{1,200} ([A-Za-z0-9+/=]+)", sig_line.strip())
        if not m:
            continue
        raw_sig = b64dec(m.group(1))
        if len(raw_sig) <= 4:
            continue
        candidate_sig = raw_sig[4:]
        try:
            rekor_pub.verify(candidate_sig, checkpoint_body.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
            checkpoint_sig_bytes = candidate_sig
            break
        except InvalidSignature:
            continue

    if checkpoint_sig_bytes is None:
        raise ValueError("Rekor checkpoint signature did not verify against log public key")

    rekor_log = MacRekorLogMaterial(
        log_id_hex=log_id_hex,
        origin=origin,
        algorithm="ecdsa-p256-sha256",
        private_key=None,
        public_key_bytes=rekor_x963,
    )
    leaf_hash = rfc6962_leaf_hash(entry_bytes)
    root_hash = compute_rfc6962_root_from_proof(
        leaf_hash=leaf_hash,
        leaf_index=log_index,
        tree_size=tree_size,
        proof=proof_hashes,
    )
    bundle = {
        "log_id_hex": log_id_hex,
        "log_index": log_index,
        "tree_size": tree_size,
        "entry_bytes_b64": b64(entry_bytes),
        "inclusion_proof_hashes_b64": [b64(h) for h in proof_hashes],
        "inclusion_proof_hashes_hex": [h.hex() for h in proof_hashes],
        "checkpoint_body": checkpoint_body,
        "checkpoint_signature_b64": b64(checkpoint_sig_bytes),
        "expected_leaf_hash_hex": leaf_hash.hex(),
        "expected_root_hash_hex": root_hash.hex(),
    }
    return rekor_log, bundle


def sign_teegen_release(
    *,
    image_digest: str,
    weights_hash: str,
    project_id: str,
    service_account: str,
    policy_version: int,
    valid_days: int = 30,
    min_policy_version: int = 1,
    min_swversion: int = 261100,
    allowed_zone_prefixes: Sequence[str] = ("us-",),
    signing_keys_dir: Path | None = None,
    output_dir: Path = Path("."),
    rekor_url: str = "https://rekor.sigstore.dev",
    offline_staging_rekor: bool = False,
    now: int | None = None,
    http_client: httpx.Client | None = None,
) -> dict[str, Any]:
    """Sign a worker release policy and emit Mac-compatible trust artifacts."""
    if not _IMAGE_DIGEST_RE.match(image_digest):
        raise ValueError("image_digest must be sha256:<64 lowercase hex>")
    if not _WEIGHTS_HASH_RE.match(weights_hash):
        raise ValueError("weights_hash must be sha256:<64 lowercase hex> or <64 lowercase hex>")
    if not project_id or not service_account:
        raise ValueError("project_id and service_account must be non-empty")
    if policy_version < 1 or min_policy_version < 1 or policy_version < min_policy_version:
        raise ValueError("policy_version must be >= min_policy_version >= 1")
    if valid_days < 1 or min_swversion < 1:
        raise ValueError("valid_days and min_swversion must be >= 1")
    zones = [z for z in allowed_zone_prefixes if z]
    if not zones or len(zones) != len(allowed_zone_prefixes):
        raise ValueError("allowed_zone_prefixes must be non-empty strings")

    _require_kept_keys(signing_keys_dir, offline_staging_rekor)

    issued_at = int(time.time()) if now is None else int(now)
    expires_at = issued_at + valid_days * 86_400

    root_keys = load_or_create_mac_root_keys(signing_keys_dir)
    policy = build_mac_release_policy(
        policy_version=policy_version,
        issued_at=issued_at,
        expires_at=expires_at,
        min_swversion=min_swversion,
        allowed_zone_prefixes=zones,
        project_id=project_id,
        service_account=service_account,
        allowed_image_digests=[image_digest],
        allowed_weights_hashes=[weights_hash],
    )
    signed_policy = sign_mac_release_policy(policy, root_keys[:2])
    canonical_payload = b64dec(signed_policy["canonical_payload_b64"])

    if offline_staging_rekor:
        rekor_log = load_or_create_staging_rekor_log(signing_keys_dir)
        rekor_entry_bytes = canonical_json(
            {
                "apiVersion": "0.0.1",
                "kind": "hashedrekord",
                "spec": {
                    "data": {
                        "hash": {
                            "algorithm": "sha256",
                            "value": signed_policy["policy_sha256_hex"],
                        },
                        "image_digest": image_digest,
                        "weights_hash": weights_hash,
                    }
                },
            }
        )
        rekor_bundle = build_mac_rekor_inclusion_bundle(
            rekor_log=rekor_log,
            entry_bytes=rekor_entry_bytes,
            log_index=0,
            tree_size=1,
        )
    else:
        rekor_log, rekor_bundle = submit_rekor_hashedrekord(
            rekor_url=rekor_url,
            artifact_bytes=canonical_payload,
            http_client=http_client,
        )

    roots_v1 = build_mac_root_trust_anchor(
        root_keys=root_keys,
        rekor_logs=[rekor_log],
        min_policy_version=min_policy_version,
        signature_threshold=2,
    )

    # Self-verify all generated artifacts before writing to disk.
    verify_mac_release_policy(
        roots_v1,
        signed_policy,
        now=issued_at,
        stored_min_version=min_policy_version,
    )
    verify_mac_rekor_inclusion_bundle(
        roots_v1,
        rekor_bundle,
        expected_sha256_hex=signed_policy["policy_sha256_hex"],
    )

    output_dir.mkdir(parents=True, exist_ok=True)
    roots_path = output_dir / "roots-v1.json"
    policy_path = output_dir / "signed-policy.json"
    rekor_path = output_dir / "rekor-bundle.json"

    roots_path.write_text(json.dumps(roots_v1, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    policy_path.write_text(
        json.dumps(signed_policy, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    rekor_path.write_text(
        json.dumps(rekor_bundle, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    return {
        "roots_v1_path": str(roots_path),
        "signed_policy_path": str(policy_path),
        "rekor_bundle_path": str(rekor_path),
        "policy_version": policy_version,
        "policy_sha256_hex": signed_policy["policy_sha256_hex"],
        "rekor_log_id_hex": rekor_log.log_id_hex,
        "rekor_mode": "offline-staging" if offline_staging_rekor else "rekor-live",
    }


# ---- broker-release-v1 (CPU TDX key broker release) -----------------------

BROKER_AUDIENCE_V2 = "https://byblio.ai/threadline/attestation/key-broker/v2"
BROKER_RELEASE_SCHEMA = "tl.broker-release/v1"
BROKER_RELEASE_DOMAIN = b"threadline/broker-release/v1\x00"
BROKER_COBATCH_MODES = ("single_tenant", "opt_in_shared_tee_v1", "opt_in_isolated_v1")
BROKER_DEFAULT_COBATCH_MODE = "opt_in_shared_tee_v1"
BROKER_REKOR_BUNDLE_NAME = "broker-release-rekor-bundle.json"


def build_broker_release(
    *,
    release_version: int,
    issued_at: int,
    expires_at: int,
    allowed_image_digests: Sequence[str],
    min_swversion: int,
    project_id: str,
    service_account: str,
    min_worker_policy_version: int,
    cobatch_mode: str = BROKER_DEFAULT_COBATCH_MODE,
    multi_tenant_worker_digests: Sequence[str] = (),
    allowed_worker_image_digests: Sequence[str] | None = None,
    max_grant_ttl_seconds: int = 86_400,
    audience: str = BROKER_AUDIENCE_V2,
) -> dict[str, Any]:
    """Build a ``tl.broker-release/v1`` payload (validated)."""
    imgs = list(allowed_image_digests)
    if not imgs or any(not isinstance(d, str) or not _IMAGE_DIGEST_RE.match(d) for d in imgs):
        raise ValueError("allowed_image_digests must be non-empty sha256:<64 hex>")
    mt = list(multi_tenant_worker_digests)
    if any(not isinstance(d, str) or not _IMAGE_DIGEST_RE.match(d) for d in mt):
        raise ValueError("multi_tenant_worker_digests must be sha256:<64 hex>")
    # Every multi-tenant worker digest must be a member of the paired worker policy allowlist.
    if allowed_worker_image_digests is not None:
        allowed_worker_set = set(allowed_worker_image_digests)
        extra_mt = sorted(set(mt) - allowed_worker_set)
        if extra_mt:
            raise ValueError(
                f"multi_tenant_worker_digests not present in worker policy allowed_image_digests: {extra_mt}"
            )
    if release_version < 1:
        raise ValueError("release_version must be >= 1")
    if expires_at <= issued_at:
        raise ValueError("expires_at must be > issued_at")
    if min_swversion < 1 or min_worker_policy_version < 1:
        raise ValueError("min_swversion and min_worker_policy_version must be >= 1")
    if not project_id or not service_account:
        raise ValueError("project_id and service_account must be non-empty")
    if cobatch_mode not in BROKER_COBATCH_MODES:
        raise ValueError("invalid cobatch_mode")
    if cobatch_mode == "single_tenant" and mt:
        raise ValueError("multi_tenant_worker_digests must be empty for single_tenant")
    if cobatch_mode == "opt_in_shared_tee_v1" and not mt:
        raise ValueError("multi_tenant_worker_digests must be non-empty for opt_in_shared_tee_v1")
    if audience != BROKER_AUDIENCE_V2:
        raise ValueError("audience must be BROKER_AUDIENCE_V2")
    if max_grant_ttl_seconds < 1:
        raise ValueError("max_grant_ttl_seconds must be >= 1")
    return {
        "schema": BROKER_RELEASE_SCHEMA,
        "release_version": release_version,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "allowed_image_digests": imgs,
        "hwmodel": "GCP_INTEL_TDX",
        "min_swversion": min_swversion,
        "require_support_attribute": "STABLE",
        "project_id": project_id,
        "service_account": service_account,
        "audience": audience,
        "cobatch_mode": cobatch_mode,
        "multi_tenant_worker_digests": mt,
        "min_worker_policy_version": min_worker_policy_version,
        "max_grant_ttl_seconds": max_grant_ttl_seconds,
    }


def sign_broker_release(
    release: dict[str, Any], signers: Sequence[MacRootKeyMaterial]
) -> dict[str, Any]:
    """Domain-separated Ed25519 threshold signing of a broker-release payload."""
    canonical_payload = canonical_json(release)
    signatures = [
        {
            "key_id": s.key_id,
            "signature_b64": b64(s.private_key.sign(BROKER_RELEASE_DOMAIN + canonical_payload)),
        }
        for s in signers
    ]
    return {
        "canonical_payload_b64": b64(canonical_payload),
        "release_sha256_hex": hashlib.sha256(canonical_payload).hexdigest(),
        "signatures": signatures,
    }


def verify_broker_release(
    roots_doc: dict[str, Any],
    envelope: dict[str, Any],
    *,
    now: int,
    stored_min_version: int = 0,
) -> dict[str, Any]:
    """Verify threshold signatures (domain separated), schema, rollback and validity."""
    if roots_doc.get("schema_version") != 1:
        raise ValueError("unsupported roots schema_version")
    threshold = int(roots_doc["signature_threshold"])
    if threshold < 1:
        raise ValueError("signature_threshold must be >= 1")
    root_map = parse_root_keys(roots_doc)
    payload_bytes = b64dec(envelope["canonical_payload_b64"])
    if hashlib.sha256(payload_bytes).hexdigest() != envelope.get("release_sha256_hex"):
        raise ValueError("release_sha256_hex mismatch")
    verified: set[str] = set()
    verified_pubkeys: set[tuple[str, bytes]] = set()
    for sig_entry in envelope["signatures"]:
        kid = sig_entry["key_id"]
        if kid in verified or kid not in root_map:
            continue
        rv = root_map[kid]
        pk_ident = (rv.algorithm, rv.pubkey_raw)
        if pk_ident in verified_pubkeys:
            continue
        sig = b64dec(sig_entry["signature_b64"])
        if len(sig) != 64:
            continue
        try:
            rv.verify(sig, BROKER_RELEASE_DOMAIN + payload_bytes)
            verified.add(kid)
            verified_pubkeys.add(pk_ident)
        except InvalidSignature:
            continue
    if len(verified) < threshold:
        raise ValueError(f"signature threshold not met: {len(verified)} < {threshold}")

    rel = trust_bundle.strict_json(payload_bytes)
    if canonical_json(rel) != payload_bytes:
        raise ValueError("payload is not canonical JSON")
    if rel.get("schema") != BROKER_RELEASE_SCHEMA:
        raise ValueError("unexpected broker-release schema")
    if rel.get("hwmodel") != "GCP_INTEL_TDX" or rel.get("require_support_attribute") != "STABLE":
        raise ValueError("invalid hwmodel / support attribute")
    if rel.get("audience") != BROKER_AUDIENCE_V2:
        raise ValueError("invalid audience")
    if rel.get("cobatch_mode") not in BROKER_COBATCH_MODES:
        raise ValueError("invalid cobatch_mode")
    mtd = rel.get("multi_tenant_worker_digests")
    if not isinstance(mtd, list) or any(not isinstance(d, str) or not _IMAGE_DIGEST_RE.match(d) for d in mtd):
        raise ValueError("invalid multi_tenant_worker_digests")
    # Tolerant parse: signed releases with empty multi_tenant_worker_digests still load for
    # single-tenant runs; the signing tool (build_broker_release) refuses new ones, and the
    # broker and client decision gates fail closed on shared_tee_v1 / n_tenants > 1.
    if rel["cobatch_mode"] == "single_tenant" and mtd:
        raise ValueError("multi_tenant_worker_digests must be empty for single_tenant")
    if not isinstance(rel.get("release_version"), int) or rel["release_version"] < 1:
        raise ValueError("invalid release_version")
    min_required = max(int(roots_doc.get("min_broker_release_version", 1)), stored_min_version)
    if rel["release_version"] < min_required:
        raise ValueError(f"release_version rollback: {rel['release_version']} < {min_required}")
    if rel["expires_at"] <= now or rel["expires_at"] <= rel["issued_at"]:
        raise ValueError("broker release expired or invalid validity window")
    return rel


def sign_broker_release_cli(
    *,
    release_version: int,
    image_digests: Sequence[str],
    project_id: str,
    service_account: str,
    min_worker_policy_version: int,
    valid_days: int = 30,
    min_swversion: int = 261100,
    cobatch_mode: str = BROKER_DEFAULT_COBATCH_MODE,
    multi_tenant_worker_digests: Sequence[str] = (),
    max_grant_ttl_seconds: int = 86_400,
    min_policy_version: int = 1,
    signing_keys_dir: Path | None = None,
    output_dir: Path = Path("."),
    rekor_url: str = "https://rekor.sigstore.dev",
    offline_staging_rekor: bool = False,
    now: int | None = None,
    http_client: httpx.Client | None = None,
) -> dict[str, Any]:
    """Sign a broker-release and emit ``roots-v1.json``, ``signed-broker-release.json``, ``broker-release-rekor-bundle.json``."""
    _require_kept_keys(signing_keys_dir, offline_staging_rekor)
    issued_at = int(time.time()) if now is None else int(now)
    release = build_broker_release(
        release_version=release_version,
        issued_at=issued_at,
        expires_at=issued_at + valid_days * 86_400,
        allowed_image_digests=image_digests,
        min_swversion=min_swversion,
        project_id=project_id,
        service_account=service_account,
        min_worker_policy_version=min_worker_policy_version,
        cobatch_mode=cobatch_mode,
        multi_tenant_worker_digests=multi_tenant_worker_digests,
        max_grant_ttl_seconds=max_grant_ttl_seconds,
    )
    root_keys = load_or_create_mac_root_keys(signing_keys_dir)
    signed = sign_broker_release(release, root_keys[:2])
    # Rekor artifact is the canonical payload; subject is SHA256(canonical payload) only.
    canonical_payload = b64dec(signed["canonical_payload_b64"])
    if offline_staging_rekor:
        rekor_log = load_or_create_staging_rekor_log(signing_keys_dir)
        entry = canonical_json(
            {
                "apiVersion": "0.0.1",
                "kind": "hashedrekord",
                "spec": {
                    "data": {"hash": {"algorithm": "sha256", "value": signed["release_sha256_hex"]}}
                },
            }
        )
        rekor_bundle = build_mac_rekor_inclusion_bundle(
            rekor_log=rekor_log, entry_bytes=entry, log_index=0, tree_size=1
        )
    else:
        rekor_log, rekor_bundle = submit_rekor_hashedrekord(
            rekor_url=rekor_url, artifact_bytes=canonical_payload, http_client=http_client
        )
    roots_v1 = build_mac_root_trust_anchor(
        root_keys=root_keys,
        rekor_logs=[rekor_log],
        min_policy_version=min_policy_version,
        signature_threshold=2,
    )
    verify_broker_release(roots_v1, signed, now=issued_at)
    verify_mac_rekor_inclusion_bundle(
        roots_v1, rekor_bundle, expected_sha256_hex=signed["release_sha256_hex"]
    )
    output_dir.mkdir(parents=True, exist_ok=True)
    paths = {
        "roots_v1_path": (output_dir / "roots-v1.json", roots_v1),
        "signed_broker_release_path": (output_dir / "signed-broker-release.json", signed),
        "rekor_bundle_path": (output_dir / BROKER_REKOR_BUNDLE_NAME, rekor_bundle),
    }
    for _, (path, doc) in paths.items():
        path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {
        **{k: str(v[0]) for k, v in paths.items()},
        "release_version": release_version,
        "release_sha256_hex": signed["release_sha256_hex"],
        "rekor_mode": "offline-staging" if offline_staging_rekor else "rekor-live",
    }


_CEREMONY_CMDS = ("prepare-payload", "sign-partial", "assemble-release", "fetch-rekor-pin")


def main(argv: list[str] | None = None) -> int:
    raw_argv = sys.argv[1:] if argv is None else list(argv)
    if raw_argv and raw_argv[0] in _CEREMONY_CMDS:
        from tee.verify import yubikey_ceremony

        return yubikey_ceremony.main(raw_argv)
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    emit_p = sub.add_parser("emit-fixtures", help="Write offline release & Rekor fixtures")
    emit_p.add_argument("--cross-lang", type=Path, default=DEFAULT_CROSS_LANG_FIXTURE)
    emit_p.add_argument("--staging-roots", type=Path, default=DEFAULT_STAGING_ROOTS_FIXTURE)

    ver_p = sub.add_parser("verify-fixtures", help="Verify offline release & Rekor fixtures")
    ver_p.add_argument("--cross-lang", type=Path, default=DEFAULT_CROSS_LANG_FIXTURE)

    sign_p = sub.add_parser(
        "sign-teegen",
        help="Sign a worker release policy and emit roots-v1.json, signed-policy.json, and rekor-bundle.json",
    )
    sign_p.add_argument("--image-digest", required=True)
    sign_p.add_argument("--weights-hash", required=True)
    sign_p.add_argument("--project-id", required=True)
    sign_p.add_argument("--service-account", required=True)
    sign_p.add_argument("--policy-version", type=int, required=True)
    sign_p.add_argument("--valid-days", type=int, default=30)
    sign_p.add_argument("--min-policy-version", type=int, default=1)
    sign_p.add_argument("--min-swversion", type=int, default=261100)
    sign_p.add_argument("--allowed-zone-prefixes", nargs="+", default=["us-"])
    sign_p.add_argument("--signing-keys-dir", type=Path, default=None)
    sign_p.add_argument("--output-dir", type=Path, default=Path("."))
    sign_p.add_argument("--rekor-url", default="https://rekor.sigstore.dev")
    sign_p.add_argument("--offline-staging-rekor", action="store_true")
    sign_p.add_argument("--now", type=int, default=None)

    br_p = sub.add_parser("sign-broker-release", help="Sign a tl.broker-release/v1 document")
    br_p.add_argument("--image-digest", action="append", required=True, dest="image_digests")
    br_p.add_argument("--project-id", required=True)
    br_p.add_argument("--service-account", required=True)
    br_p.add_argument("--release-version", type=int, required=True)
    br_p.add_argument("--min-worker-policy-version", type=int, required=True)
    br_p.add_argument("--valid-days", type=int, default=30)
    br_p.add_argument("--min-policy-version", type=int, default=1)
    br_p.add_argument("--min-swversion", type=int, default=261100)
    br_p.add_argument("--cobatch-mode", choices=BROKER_COBATCH_MODES, default=BROKER_DEFAULT_COBATCH_MODE)
    br_p.add_argument("--multi-tenant-worker-digest", action="append", default=[])
    br_p.add_argument("--max-grant-ttl-seconds", type=int, default=86_400)
    br_p.add_argument("--signing-keys-dir", type=Path, default=None)
    br_p.add_argument("--output-dir", type=Path, default=Path("."))
    br_p.add_argument("--rekor-url", default="https://rekor.sigstore.dev")
    br_p.add_argument("--offline-staging-rekor", action="store_true")
    br_p.add_argument("--now", type=int, default=None)

    args = parser.parse_args(argv)
    if args.cmd == "sign-broker-release":
        summary = sign_broker_release_cli(
            release_version=args.release_version,
            image_digests=args.image_digests,
            project_id=args.project_id,
            service_account=args.service_account,
            min_worker_policy_version=args.min_worker_policy_version,
            valid_days=args.valid_days,
            min_swversion=args.min_swversion,
            cobatch_mode=args.cobatch_mode,
            multi_tenant_worker_digests=args.multi_tenant_worker_digest,
            max_grant_ttl_seconds=args.max_grant_ttl_seconds,
            min_policy_version=args.min_policy_version,
            signing_keys_dir=args.signing_keys_dir,
            output_dir=args.output_dir,
            rekor_url=args.rekor_url,
            offline_staging_rekor=args.offline_staging_rekor,
            now=args.now,
        )
        print(json.dumps(summary, indent=2))
        return 0
    if args.cmd == "emit-fixtures":
        cl_path, sr_path = write_fixtures(
            cross_lang_path=args.cross_lang,
            staging_roots_path=args.staging_roots,
        )
        summary = verify_fixture_file(cl_path)
        print(json.dumps({"written": [str(cl_path), str(sr_path)], "verified": summary}, indent=2))
        return 0
    if args.cmd == "verify-fixtures":
        summary = verify_fixture_file(args.cross_lang)
        print(json.dumps(summary, indent=2))
        return 0
    if args.cmd == "sign-teegen":
        summary = sign_teegen_release(
            image_digest=args.image_digest,
            weights_hash=args.weights_hash,
            project_id=args.project_id,
            service_account=args.service_account,
            policy_version=args.policy_version,
            valid_days=args.valid_days,
            min_policy_version=args.min_policy_version,
            min_swversion=args.min_swversion,
            allowed_zone_prefixes=args.allowed_zone_prefixes,
            signing_keys_dir=args.signing_keys_dir,
            output_dir=args.output_dir,
            rekor_url=args.rekor_url,
            offline_staging_rekor=args.offline_staging_rekor,
            now=args.now,
        )
        print(json.dumps(summary, indent=2))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
