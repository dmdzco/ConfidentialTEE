"""Emit tests/fixtures/p256_roots_vector_v1.json (deterministic KEYS; signatures are valid but randomized).

Run: PYTHONPATH=.:tee python -m tee.verify.tests.gen_p256_root_vector
The committed fixture is what Swift/Python parity tests consume; do not regenerate casually.
"""
from __future__ import annotations

import json
from pathlib import Path

from tee.verify import release_sign as rs

OUT = Path(__file__).resolve().parent / "fixtures" / "p256_roots_vector_v1.json"
IMG = "sha256:" + "ab" * 32


def build() -> dict:
    p1 = rs.derive_deterministic_p256_root("tl-root-p256-1", "p256-root-vector-1")
    p2 = rs.derive_deterministic_p256_root("tl-root-p256-2", "p256-root-vector-2")
    p3 = rs.derive_deterministic_p256_root("tl-root-p256-3", "p256-root-vector-3")
    e_priv, e_pub = rs.derive_deterministic_ed25519_key("p256-root-vector-ed")
    ed = rs.MacRootKeyMaterial("tl-root-ed-1", e_priv, e_pub)
    log = rs.derive_deterministic_p256_key("p256-root-vector-rekor")
    roots = rs.build_mac_root_trust_anchor(
        root_keys=[p1, p2, p3, ed],
        rekor_logs=[],
        min_policy_version=1,
        signature_threshold=2,
    )
    now = rs.FIXTURE_NOW
    policy = rs.build_mac_release_policy(
        policy_version=1, issued_at=now - 3600, expires_at=now + 86400, min_swversion=261100,
        allowed_zone_prefixes=["us-"], project_id="proj",
        service_account="sa@proj.iam.gserviceaccount.com",
        allowed_image_digests=[IMG], allowed_weights_hashes=["cd" * 32],
    )
    pol_env = rs.sign_mac_release_policy(policy, [p1, p3])
    rel = rs.build_broker_release(
        release_version=1, issued_at=now - 3600, expires_at=now + 86400,
        allowed_image_digests=[IMG], min_swversion=261100, project_id="proj",
        service_account="sa@proj.iam.gserviceaccount.com", min_worker_policy_version=1,
        multi_tenant_worker_digests=[IMG],
    )
    rel_env = rs.sign_broker_release(rel, [p2, ed])  # mixed P-256 + Ed25519
    one_sig = rs.sign_broker_release(rel, [p2])
    der_sig = dict(rel_env["signatures"][0])
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    raw = rs.b64dec(der_sig["signature_b64"])
    der = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
    return {
        "schema": "tl.p256-roots-vector/v1",
        "wire": {
            "public_key": "65-byte uncompressed SEC1 0x04||x||y, base64, field pubkey_b64 + algorithm=ecdsa-p256-sha256",
            "signature": "64-byte raw IEEE P1363 r||s (big-endian 32+32), base64",
            "signed_message_policy": "SHA-256 over canonical payload bytes",
            "signed_message_broker_release": "SHA-256 over b'threadline/broker-release/v1\\x00' + canonical payload",
        },
        "now": now,
        "roots_doc": roots,
        "worker_policy_envelope": pol_env,
        "broker_release_envelope": rel_env,
        "negative": [
            {"name": "broker_release_only_one_sig", "kind": "broker_release", "envelope": one_sig},
            {"name": "broker_release_der_signature_rejected", "kind": "broker_release",
             "envelope": {**rel_env, "signatures": [
                 {"key_id": der_sig["key_id"], "signature_b64": rs.b64(der)}, rel_env["signatures"][1]]}},
        ],
    }


if __name__ == "__main__":
    OUT.write_text(json.dumps(build(), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(OUT)
