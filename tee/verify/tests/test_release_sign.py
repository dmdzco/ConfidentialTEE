"""Tests for offline release signing, root trust bundles, and RFC 6962 Rekor inclusion fixtures."""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from tee.verify import release_sign as rs
from tee.verify import trust_bundle


def test_committed_fixtures_verify_cleanly() -> None:
    assert rs.DEFAULT_CROSS_LANG_FIXTURE.is_file()
    assert rs.DEFAULT_STAGING_ROOTS_FIXTURE.is_file()

    # Staging roots load cleanly with trust_bundle.load_roots.
    loaded_staging = trust_bundle.load_roots(rs.DEFAULT_STAGING_ROOTS_FIXTURE)
    assert loaded_staging.config["schema_version"] == "threadline-roots-v1"
    assert loaded_staging.config["policy"]["inference_gpu"] == "h100-spt"

    # Cross-language fixture passes full verification (Mac Ed25519 + Rekor Ed25519/P256 + Python trust_bundle).
    summary = rs.verify_fixture_file(rs.DEFAULT_CROSS_LANG_FIXTURE)
    assert summary["ok"] is True
    assert summary["mac_policy_version"] == 2
    assert summary["trust_bundle_tree_size"] == 5


def test_committed_fixture_mac_deterministic_fields() -> None:
    committed = json.loads(rs.DEFAULT_CROSS_LANG_FIXTURE.read_text(encoding="utf-8"))
    regenerated, staging_roots = rs.generate_cross_language_fixture()

    # Mac Ed25519 keys, signed policy envelope (Ed25519 is deterministic), and Ed25519 Rekor proof are bit-for-bit deterministic.
    assert committed["mac_tee_core"]["roots_v1"] == regenerated["mac_tee_core"]["roots_v1"]
    assert (
        committed["mac_tee_core"]["signed_policy_envelope"]
        == regenerated["mac_tee_core"]["signed_policy_envelope"]
    )
    assert (
        committed["mac_tee_core"]["rekor_inclusion_ed25519"]
        == regenerated["mac_tee_core"]["rekor_inclusion_ed25519"]
    )
    # P-256 Rekor Merkle root & leaf hash are deterministic (only ECDSA sig nonce varies).
    assert (
        committed["mac_tee_core"]["rekor_inclusion_p256"]["expected_root_hash_hex"]
        == regenerated["mac_tee_core"]["rekor_inclusion_p256"]["expected_root_hash_hex"]
    )
    assert (
        committed["mac_tee_core"]["rekor_inclusion_p256"]["inclusion_proof_hashes_hex"]
        == regenerated["mac_tee_core"]["rekor_inclusion_p256"]["inclusion_proof_hashes_hex"]
    )
    # Staging roots JSON matches bit-for-bit.
    committed_staging = json.loads(rs.DEFAULT_STAGING_ROOTS_FIXTURE.read_text(encoding="utf-8"))
    assert committed_staging == staging_roots


@pytest.mark.parametrize("tree_size", [1, 2, 3, 4, 5, 7, 8, 9])
def test_rfc6962_merkle_inclusion_all_indices(tree_size: int) -> None:
    leaves = [rs.rfc6962_leaf_hash(f"entry-{i}".encode("utf-8")) for i in range(tree_size)]
    root = rs.rfc6962_merkle_root(leaves)
    for idx in range(tree_size):
        proof = rs.rfc6962_inclusion_proof(leaves, idx)
        recomputed = rs.compute_rfc6962_root_from_proof(
            leaf_hash=leaves[idx],
            leaf_index=idx,
            tree_size=tree_size,
            proof=proof,
        )
        assert recomputed == root


def test_mac_release_policy_threshold_expiry_and_rollback_enforcement() -> None:
    fixture = json.loads(rs.DEFAULT_CROSS_LANG_FIXTURE.read_text(encoding="utf-8"))
    mac = fixture["mac_tee_core"]
    roots = mac["roots_v1"]
    env = mac["signed_policy_envelope"]
    now = fixture["now_epoch"]

    # Valid 2-of-3 passes.
    pol = rs.verify_mac_release_policy(roots, env, now=now, stored_min_version=2)
    assert pol["policy_version"] == 2

    # 1-of-2 fails threshold.
    one_sig = copy.deepcopy(env)
    one_sig["signatures"] = [one_sig["signatures"][0]]
    with pytest.raises(ValueError, match="threshold"):
        rs.verify_mac_release_policy(roots, one_sig, now=now)

    # Duplicate key_id cannot satisfy threshold=2.
    dup_sig = copy.deepcopy(env)
    dup_sig["signatures"] = [dup_sig["signatures"][0], dup_sig["signatures"][0]]
    with pytest.raises(ValueError, match="threshold"):
        rs.verify_mac_release_policy(roots, dup_sig, now=now)

    # Expired policy fails.
    with pytest.raises(ValueError, match="expired"):
        rs.verify_mac_release_policy(roots, env, now=pol["expires_at"])

    # Monotonic anti-rollback rejects lower policy_version.
    with pytest.raises(ValueError, match="rollback"):
        rs.verify_mac_release_policy(roots, env, now=now, stored_min_version=3)

    # Tampered payload fails signature verification.
    tampered = copy.deepcopy(env)
    raw = bytearray(rs.b64dec(tampered["canonical_payload_b64"]))
    raw[-2] ^= 0x01
    tampered["canonical_payload_b64"] = rs.b64(bytes(raw))
    with pytest.raises(ValueError, match="threshold"):
        rs.verify_mac_release_policy(roots, tampered, now=now)


def test_mac_rekor_inclusion_rejects_tampering() -> None:
    fixture = json.loads(rs.DEFAULT_CROSS_LANG_FIXTURE.read_text(encoding="utf-8"))
    mac = fixture["mac_tee_core"]
    roots = mac["roots_v1"]
    bundle = mac["rekor_inclusion_ed25519"]

    # Unknown log_id rejected.
    bad_log = copy.deepcopy(bundle)
    bad_log["log_id_hex"] = "00" * 32
    with pytest.raises(ValueError, match="unknown Rekor log_id"):
        rs.verify_mac_rekor_inclusion_bundle(roots, bad_log)

    # Tampered checkpoint signature rejected.
    bad_sig = copy.deepcopy(bundle)
    sig_raw = bytearray(rs.b64dec(bad_sig["checkpoint_signature_b64"]))
    sig_raw[0] ^= 0xFF
    bad_sig["checkpoint_signature_b64"] = rs.b64(bytes(sig_raw))
    with pytest.raises(Exception):
        rs.verify_mac_rekor_inclusion_bundle(roots, bad_sig)

    # Tampered inclusion proof hash rejected.
    bad_proof = copy.deepcopy(bundle)
    bad_proof["inclusion_proof_hashes_b64"][0] = rs.b64(b"\xaa" * 32)
    with pytest.raises(ValueError, match="Merkle root mismatch"):
        rs.verify_mac_rekor_inclusion_bundle(roots, bad_proof)

    # Subject substring mismatch rejected.
    with pytest.raises(ValueError, match="subject"):
        rs.verify_mac_rekor_inclusion_bundle(roots, bundle, expected_sha256_hex="ff" * 32)


def test_cli_emit_and_verify_roundtrip(tmp_path: Path) -> None:
    cl_path = tmp_path / "release_policy_rekor_v1.json"
    sr_path = tmp_path / "staging-roots-v1.json"
    assert (
        rs.main(["emit-fixtures", "--cross-lang", str(cl_path), "--staging-roots", str(sr_path)])
        == 0
    )
    assert cl_path.is_file()
    assert sr_path.is_file()
    assert rs.main(["verify-fixtures", "--cross-lang", str(cl_path)]) == 0


def _assert_swift_teegen_schemas(
    *,
    roots_v1: dict,
    signed_policy: dict,
    rekor_bundle: dict,
    expected_image_digest: str,
    expected_weights_hash: str,
    expected_valid_days: int,
) -> None:
    """Assert exact field, type, and byte-length invariants required by ReleaseTrustPolicy.swift & RekorInclusionVerifier.swift."""
    # ReleaseTrustPolicy.swift: CompiledRootTrustAnchor.parse
    assert roots_v1["schema_version"] == 1
    assert isinstance(roots_v1["min_policy_version"], int) and roots_v1["min_policy_version"] >= 1
    assert roots_v1["signature_threshold"] == 2
    assert len(roots_v1["root_keys"]) == 3
    for rk in roots_v1["root_keys"]:
        assert isinstance(rk["key_id"], str) and rk["key_id"]
        assert len(rs.b64dec(rk["ed25519_pubkey_b64"])) == 32

    assert len(roots_v1["rekor_logs"]) == 1
    rl = roots_v1["rekor_logs"][0]
    assert len(rl["log_id_hex"]) == 64 and rl["log_id_hex"] == rl["log_id_hex"].lower()
    assert isinstance(rl["origin"], str) and rl["origin"]
    assert rl["algorithm"] in ("ed25519", "ecdsa-p256-sha256")
    pub_bytes = rs.b64dec(rl["pubkey_b64"])
    if rl["algorithm"] == "ed25519":
        assert len(pub_bytes) == 32
    else:
        assert len(pub_bytes) == 65 and pub_bytes[0] == 0x04

    # SignedReleasePolicyEnvelope + VerifiedReleasePolicy
    payload_bytes = rs.b64dec(signed_policy["canonical_payload_b64"])
    policy = json.loads(payload_bytes.decode("utf-8"))
    assert policy["expires_at"] - policy["issued_at"] == expected_valid_days * 86_400
    assert policy["min_swversion"] >= 261100
    assert expected_image_digest in policy["allowed_image_digests"]
    assert expected_weights_hash in policy["allowed_weights_hashes"]
    assert len(signed_policy["signatures"]) == 2
    for sig in signed_policy["signatures"]:
        assert len(rs.b64dec(sig["signature_b64"])) == 64

    # RekorInclusionVerifier.swift: RekorInclusionBundle
    assert rekor_bundle["log_id_hex"] == rl["log_id_hex"]
    lines = rekor_bundle["checkpoint_body"].split("\n")
    assert len(lines) >= 3
    assert lines[0] == rl["origin"]
    assert int(lines[1]) == rekor_bundle["tree_size"]
    assert len(rs.b64dec(lines[2])) == 32
    assert len(rekor_bundle["inclusion_proof_hashes_b64"]) == len(
        rekor_bundle["inclusion_proof_hashes_hex"]
    )
    for b64_h, hex_h in zip(
        rekor_bundle["inclusion_proof_hashes_b64"],
        rekor_bundle["inclusion_proof_hashes_hex"],
    ):
        assert rs.b64dec(b64_h).hex() == hex_h
        assert len(rs.b64dec(b64_h)) == 32


def test_sign_teegen_cli_offline_staging_reuses_keys_and_matches_swift_schema(
    tmp_path: Path,
) -> None:
    keys_dir = tmp_path / "keys"
    out_v1 = tmp_path / "out-v1"
    out_v2 = tmp_path / "out-v2"
    img1 = "sha256:" + "ab" * 32
    img2 = "sha256:" + "cd" * 32
    weights = "sha256:" + "ef" * 32
    now = 1_800_000_000

    rc = rs.main(
        [
            "sign-teegen",
            "--image-digest",
            img1,
            "--weights-hash",
            weights,
            "--project-id",
            "tl-staging-proj",
            "--service-account",
            "tl-teegen-worker@tl-staging-proj.iam.gserviceaccount.com",
            "--policy-version",
            "1",
            "--valid-days",
            "30",
            "--signing-keys-dir",
            str(keys_dir),
            "--output-dir",
            str(out_v1),
            "--offline-staging-rekor",
            "--now",
            str(now),
        ]
    )
    assert rc == 0
    assert (keys_dir / "root-keys.json").stat().st_mode & 0o777 == 0o600

    roots1 = json.loads((out_v1 / "roots-v1.json").read_text(encoding="utf-8"))
    pol1 = json.loads((out_v1 / "signed-policy.json").read_text(encoding="utf-8"))
    rekor1 = json.loads((out_v1 / "rekor-bundle.json").read_text(encoding="utf-8"))

    _assert_swift_teegen_schemas(
        roots_v1=roots1,
        signed_policy=pol1,
        rekor_bundle=rekor1,
        expected_image_digest=img1,
        expected_weights_hash=weights,
        expected_valid_days=30,
    )
    verified_pol1 = rs.verify_mac_release_policy(roots1, pol1, now=now)
    assert verified_pol1["policy_version"] == 1
    rs.verify_mac_rekor_inclusion_bundle(roots1, rekor1, expected_sha256_hex=pol1["policy_sha256_hex"])

    # Second release v2 reuses the exact same 2-of-3 root keys and staging Rekor key
    rc2 = rs.main(
        [
            "sign-teegen",
            "--image-digest",
            img2,
            "--weights-hash",
            weights,
            "--project-id",
            "tl-staging-proj",
            "--service-account",
            "tl-teegen-worker@tl-staging-proj.iam.gserviceaccount.com",
            "--policy-version",
            "2",
            "--valid-days",
            "45",
            "--signing-keys-dir",
            str(keys_dir),
            "--output-dir",
            str(out_v2),
            "--offline-staging-rekor",
            "--now",
            str(now + 100),
        ]
    )
    assert rc2 == 0
    roots2 = json.loads((out_v2 / "roots-v1.json").read_text(encoding="utf-8"))
    pol2 = json.loads((out_v2 / "signed-policy.json").read_text(encoding="utf-8"))
    rekor2 = json.loads((out_v2 / "rekor-bundle.json").read_text(encoding="utf-8"))

    assert roots1 == roots2
    # V1 compiled-in roots verify V2 policy cleanly
    verified_pol2 = rs.verify_mac_release_policy(roots1, pol2, now=now + 100, stored_min_version=1)
    assert verified_pol2["policy_version"] == 2
    # Anti-rollback rejects v1 after stored_min_version=2
    with pytest.raises(ValueError, match="rollback"):
        rs.verify_mac_release_policy(roots1, pol1, now=now + 100, stored_min_version=2)
    rs.verify_mac_rekor_inclusion_bundle(roots1, rekor2, expected_sha256_hex=pol2["policy_sha256_hex"])


def test_sign_teegen_live_rekor_mock_submission_and_validation(tmp_path: Path) -> None:
    import hashlib
    import httpx
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    rekor_priv, rekor_spki_der, _ = rs.derive_deterministic_p256_key("mock-sigstore-rekor-log")
    rekor_pub_pem = rekor_priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    log_id_hex = hashlib.sha256(rekor_spki_der).hexdigest()
    origin = "rekor.sigstore.dev - 1193050959916656506"
    note_hint = hashlib.sha256(rekor_spki_der).digest()[:4]

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path == "/api/v1/log/publicKey":
            return httpx.Response(200, content=rekor_pub_pem)
        if request.method == "POST" and request.url.path == "/api/v1/log/entries":
            req_json = json.loads(request.content.decode("utf-8"))
            entry_bytes = rs.canonical_json(req_json)
            leaves = [
                rs.rfc6962_leaf_hash(entry_bytes if i == 2 else f"pad-{i}".encode())
                for i in range(5)
            ]
            root = rs.rfc6962_merkle_root(leaves)
            proof = rs.rfc6962_inclusion_proof(leaves, 2)
            ckpt_body = f"{origin}\n5\n{rs.b64(root)}\n"
            ckpt_sig = note_hint + rekor_priv.sign(
                ckpt_body.encode("utf-8"), ec.ECDSA(hashes.SHA256())
            )
            ckpt_note = f"{ckpt_body}\n— rekor.sigstore.dev {rs.b64(ckpt_sig)}\n"
            return httpx.Response(
                201,
                json={
                    "deadbeef": {
                        "body": rs.b64(entry_bytes),
                        "integratedTime": 1_800_000_000,
                        "logID": log_id_hex,
                        # Sharded Rekor returns cumulative virtual logIndex (> treeSize) at top level,
                        # while inclusionProof.logIndex holds the shard-local Merkle leaf index.
                        "logIndex": 200_000_002,
                        "verification": {
                            "inclusionProof": {
                                "checkpoint": ckpt_note,
                                "hashes": [h.hex() for h in proof],
                                "logIndex": 2,
                                "rootHash": root.hex(),
                                "treeSize": 5,
                            }
                        },
                    }
                },
            )
        return httpx.Response(404)

    img = "sha256:" + "12" * 32
    weights = "sha256:" + "34" * 32
    out_dir = tmp_path / "live-out"
    with httpx.Client(transport=httpx.MockTransport(handler)) as http_client:
        summary = rs.sign_teegen_release(
            image_digest=img,
            weights_hash=weights,
            project_id="tl-prod-proj",
            service_account="tl-teegen-worker@tl-prod-proj.iam.gserviceaccount.com",
            policy_version=3,
            valid_days=30,
            output_dir=out_dir,
            signing_keys_dir=tmp_path / "keys",
            rekor_url="https://rekor.sigstore.dev",
            offline_staging_rekor=False,
            now=1_800_000_000,
            http_client=http_client,
        )

    assert summary["rekor_mode"] == "rekor-live"
    assert summary["rekor_log_id_hex"] == log_id_hex
    roots = json.loads((out_dir / "roots-v1.json").read_text(encoding="utf-8"))
    pol = json.loads((out_dir / "signed-policy.json").read_text(encoding="utf-8"))
    rekor = json.loads((out_dir / "rekor-bundle.json").read_text(encoding="utf-8"))

    _assert_swift_teegen_schemas(
        roots_v1=roots,
        signed_policy=pol,
        rekor_bundle=rekor,
        expected_image_digest=img,
        expected_weights_hash=weights,
        expected_valid_days=30,
    )
    assert roots["rekor_logs"][0]["algorithm"] == "ecdsa-p256-sha256"
    assert rekor["log_index"] == 2
    assert rekor["tree_size"] == 5
    rs.verify_mac_release_policy(roots, pol, now=1_800_000_000)
    rs.verify_mac_rekor_inclusion_bundle(
        roots, rekor, expected_sha256_hex=pol["policy_sha256_hex"]
    )

    # Validation failures
    with pytest.raises(ValueError, match="image_digest"):
        rs.sign_teegen_release(
            image_digest="not-a-digest",
            weights_hash=weights,
            project_id="p",
            service_account="s",
            policy_version=1,
            offline_staging_rekor=True,
            output_dir=tmp_path / "bad",
        )
    with pytest.raises(ValueError, match="weights_hash"):
        rs.sign_teegen_release(
            image_digest=img,
            weights_hash="bad",
            project_id="p",
            service_account="s",
            policy_version=1,
            offline_staging_rekor=True,
            output_dir=tmp_path / "bad",
        )
