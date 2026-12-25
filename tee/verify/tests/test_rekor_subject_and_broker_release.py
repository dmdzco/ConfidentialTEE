"""Strict Rekor hashedrekord subject + broker-release-v1 tests."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest

from tee.verify import policy_audit as pa
from tee.verify import release_sign as rs

IMG = "sha256:" + "ab" * 32
POLICY_SHA = "cd" * 32


def _bundle(entry: bytes):
    keys = rs.load_or_create_mac_root_keys(None)
    log = rs.load_or_create_staging_rekor_log(None)
    roots = rs.build_mac_root_trust_anchor(root_keys=keys, rekor_logs=[log])
    b = rs.build_mac_rekor_inclusion_bundle(
        rekor_log=log, entry_bytes=entry, log_index=0, tree_size=1
    )
    return roots, b


def _entry(**over) -> bytes:
    doc = {
        "apiVersion": "0.0.1",
        "kind": "hashedrekord",
        "spec": {"data": {"hash": {"algorithm": "sha256", "value": POLICY_SHA}}},
    }
    doc.update(over)
    return rs.canonical_json(doc)


def test_positive_and_case_insensitive() -> None:
    roots, b = _bundle(_entry())
    rs.verify_mac_rekor_inclusion_bundle(roots, b, expected_sha256_hex=POLICY_SHA)
    rs.verify_mac_rekor_inclusion_bundle(roots, b, expected_sha256_hex=POLICY_SHA.upper())


def test_substring_smuggling_rejected() -> None:
    entry = rs.canonical_json(
        {
            "apiVersion": "0.0.1",
            "kind": "hashedrekord",
            "spec": {"data": {"hash": {"algorithm": "sha256", "value": "00" * 32},
                              "note": POLICY_SHA}},
        }
    )
    roots, b = _bundle(entry)
    with pytest.raises(ValueError, match="subject"):
        rs.verify_mac_rekor_inclusion_bundle(roots, b, expected_sha256_hex=POLICY_SHA)
    # Raw non-JSON blob containing the hex is rejected too.
    roots, b = _bundle(b"prefix " + POLICY_SHA.encode() + b" suffix")
    with pytest.raises(ValueError, match="JSON"):
        rs.verify_mac_rekor_inclusion_bundle(roots, b, expected_sha256_hex=POLICY_SHA)


def test_wrong_hash_kind_algorithm_rejected() -> None:
    roots, b = _bundle(_entry())
    with pytest.raises(ValueError, match="mismatch"):
        rs.verify_mac_rekor_inclusion_bundle(roots, b, expected_sha256_hex="11" * 32)
    roots, b = _bundle(_entry(kind="intoto"))
    with pytest.raises(ValueError, match="hashedrekord"):
        rs.verify_mac_rekor_inclusion_bundle(roots, b, expected_sha256_hex=POLICY_SHA)
    roots, b = _bundle(
        _entry(spec={"data": {"hash": {"algorithm": "sha512", "value": POLICY_SHA}}})
    )
    with pytest.raises(ValueError, match="algorithm"):
        rs.verify_mac_rekor_inclusion_bundle(roots, b, expected_sha256_hex=POLICY_SHA)


def test_image_digest_substitution_rejected() -> None:
    # Entry carries image digest as an extra field; subject must be the policy SHA only.
    entry = _entry(
        spec={"data": {"hash": {"algorithm": "sha256", "value": POLICY_SHA},
                       "image_digest": IMG}}
    )
    roots, b = _bundle(entry)
    for bad in (IMG, IMG.split(":")[1]):
        with pytest.raises(ValueError):
            rs.verify_mac_rekor_inclusion_bundle(roots, b, expected_sha256_hex=bad)
        with pytest.raises(ValueError):
            rs.verify_mac_rekor_inclusion_bundle(roots, b, expected_subject_substring=bad)
    rs.verify_mac_rekor_inclusion_bundle(roots, b, expected_sha256_hex=POLICY_SHA)


# ---- broker-release-v1 ----

def _release(**over):
    kw = dict(
        release_version=1, issued_at=rs.FIXTURE_NOW, expires_at=rs.FIXTURE_NOW + 86400,
        allowed_image_digests=[IMG], min_swversion=261100, project_id="proj",
        service_account="sa@proj.iam.gserviceaccount.com", min_worker_policy_version=1,
        multi_tenant_worker_digests=[IMG],
    )
    if over.get("cobatch_mode") == "single_tenant" and "multi_tenant_worker_digests" not in over:
        kw["multi_tenant_worker_digests"] = ()
    kw.update(over)
    return rs.build_broker_release(**kw)


def _roots_keys():
    keys = rs.load_or_create_mac_root_keys(None)
    log = rs.load_or_create_staging_rekor_log(None)
    return keys, rs.build_mac_root_trust_anchor(root_keys=keys, rekor_logs=[log])


def test_broker_release_roundtrip_and_fields() -> None:
    keys, roots = _roots_keys()
    rel = _release()
    assert rel["schema"] == "tl.broker-release/v1"
    assert rel["hwmodel"] == "GCP_INTEL_TDX" and rel["max_grant_ttl_seconds"] == 86400
    assert rel["audience"] == rs.BROKER_AUDIENCE_V2
    env = rs.sign_broker_release(rel, keys[:2])
    payload = rs.b64dec(env["canonical_payload_b64"])
    assert env["release_sha256_hex"] == hashlib.sha256(payload).hexdigest()
    assert rs.verify_broker_release(roots, env, now=rs.FIXTURE_NOW) == rel


def test_broker_release_threshold_expiry_rollback_domain() -> None:
    keys, roots = _roots_keys()
    env = rs.sign_broker_release(_release(), keys[:2])
    with pytest.raises(ValueError, match="threshold"):
        rs.verify_broker_release(
            roots, {**env, "signatures": env["signatures"][:1]}, now=rs.FIXTURE_NOW
        )
    dup = {**env, "signatures": [env["signatures"][0]] * 2}
    with pytest.raises(ValueError, match="threshold"):
        rs.verify_broker_release(roots, dup, now=rs.FIXTURE_NOW)
    with pytest.raises(ValueError, match="expired"):
        rs.verify_broker_release(roots, env, now=rs.FIXTURE_NOW + 86400)
    with pytest.raises(ValueError, match="rollback"):
        rs.verify_broker_release(roots, env, now=rs.FIXTURE_NOW, stored_min_version=2)
    # Worker policy floor must NOT gate broker releases; dedicated floor does.
    hi_policy = {**roots, "min_policy_version": 99}
    rs.verify_broker_release(hi_policy, env, now=rs.FIXTURE_NOW)
    with pytest.raises(ValueError, match="rollback"):
        rs.verify_broker_release(
            {**roots, "min_broker_release_version": 2}, env, now=rs.FIXTURE_NOW
        )
    # Worker-policy-style signatures (no domain prefix) must not verify.
    payload = rs.b64dec(env["canonical_payload_b64"])
    replay = {**env, "signatures": [
        {"key_id": k.key_id, "signature_b64": rs.b64(k.private_key.sign(payload))}
        for k in keys[:2]
    ]}
    with pytest.raises(ValueError, match="threshold"):
        rs.verify_broker_release(roots, replay, now=rs.FIXTURE_NOW)
    # Tampered payload.
    bad = copy.deepcopy(env)
    bad["canonical_payload_b64"] = rs.b64(payload.replace(b"proj", b"evil"))
    with pytest.raises(ValueError):
        rs.verify_broker_release(roots, bad, now=rs.FIXTURE_NOW)


def test_broker_release_builder_validation() -> None:
    for kw in (
        dict(release_version=0), dict(allowed_image_digests=[]),
        dict(allowed_image_digests=["nope"]), dict(cobatch_mode="x"),
        dict(cobatch_mode="single_tenant", multi_tenant_worker_digests=[IMG]), dict(audience="https://x/v1"),
        dict(expires_at=rs.FIXTURE_NOW),
    ):
        with pytest.raises(ValueError):
            _release(**kw)
    _release(cobatch_mode="opt_in_isolated_v1", multi_tenant_worker_digests=[IMG])


def test_sign_broker_release_cli_offline_staging(tmp_path: Path) -> None:
    out = tmp_path / "o"
    rc = rs.main([
        "sign-broker-release", "--image-digest", IMG, "--project-id", "p",
        "--service-account", "sa@p.iam.gserviceaccount.com", "--release-version", "1",
        "--min-worker-policy-version", "1", "--multi-tenant-worker-digest", IMG,
        "--offline-staging-rekor",
        "--signing-keys-dir", str(tmp_path / "k"), "--output-dir", str(out),
        "--now", str(rs.FIXTURE_NOW),
    ])
    assert rc == 0
    roots = json.loads((out / "roots-v1.json").read_text())
    env = json.loads((out / "signed-broker-release.json").read_text())
    rb = json.loads((out / "broker-release-rekor-bundle.json").read_text())
    assert not (out / "rekor-bundle.json").exists()
    rs.verify_broker_release(roots, env, now=rs.FIXTURE_NOW)
    rs.verify_mac_rekor_inclusion_bundle(roots, rb, expected_sha256_hex=env["release_sha256_hex"])


@pytest.mark.parametrize("cmd", [
    ["sign-teegen", "--image-digest", IMG, "--weights-hash", "cd" * 32, "--policy-version", "1"],
    ["sign-broker-release", "--image-digest", IMG, "--release-version", "1", "--min-worker-policy-version", "1",
     "--multi-tenant-worker-digest", IMG],
])
def test_live_rekor_signing_refuses_throwaway_root_keys(tmp_path: Path, monkeypatch, cmd) -> None:
    def never(**_kw):
        raise AssertionError("reached the public transparency log")

    monkeypatch.setattr(rs, "submit_rekor_hashedrekord", never)
    with pytest.raises(ValueError, match="signing_keys_dir"):
        rs.main([*cmd, "--project-id", "p", "--service-account", "sa@p.iam.gserviceaccount.com",
                 "--output-dir", str(tmp_path / "o")])
    assert not (tmp_path / "o").exists()


# ---- policy_audit release gate ----

# Public Sigstore rekor.sigstore.dev P-256 verification key whose SPKI SHA-256 equals PROD_ID.
PROD_PUBKEY_B64 = "BNhtmPtrWm3U1eQXBogSMdGvXwBcK5AW5i0hrZLOC96l+smGNM7nwZ4QvFK/4sueRoVj//QP22Ni4Qt9DPfkWLc="


def _roots_file(path: Path, origin: str, lid: str, pubkey_b64: str | None = None) -> Path:
    pub = PROD_PUBKEY_B64 if (pubkey_b64 is None and lid == PROD_ID) else (pubkey_b64 or "y")
    doc = {"schema_version": 1, "min_policy_version": 1, "signature_threshold": 2,
           "root_keys": [{"key_id": "a", "ed25519_pubkey_b64": "x"}],
           "rekor_logs": [{"log_id_hex": lid, "origin": origin, "algorithm": "ecdsa-p256-sha256",
                           "pubkey_b64": pub}]}
    path.write_text(json.dumps(doc))
    return path


def _rules(report):
    return {f["rule_id"] for f in report.findings}


PROD_ID = next(iter(pa.PROD_REKOR_LOG_IDS))


def test_release_gate_rejects_staging_and_mismatch(tmp_path: Path) -> None:
    stg = _roots_file(tmp_path / "s.json", "rekor.staging.threadline.example/x - 1", "aa" * 32)
    r = pa.Report()
    pa.check_production_rekor(stg, stg, r)
    assert "rekor_staging_origin" in _rules(r) and r.code == 4
    r = pa.Report()
    pa.check_production_rekor(stg, stg, r, allow_staging=True)
    assert r.code == 0
    prod = _roots_file(tmp_path / "p.json", "rekor.sigstore.dev - 1193050959916656506", PROD_ID)
    r = pa.Report()
    pa.check_production_rekor(prod, prod, r)
    assert r.code == 0
    r = pa.Report()
    pa.check_production_rekor(prod, stg, r)
    assert "rekor_roots_mismatch" in _rules(r)
    fake = _roots_file(tmp_path / "f.json", "rekor.sigstore.dev - 1", "bb" * 32)
    r = pa.Report()
    pa.check_production_rekor(fake, fake, r)
    assert "rekor_not_production_pin" in _rules(r)


def test_verify_signature_false_scan(tmp_path: Path) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "t.py").write_text("x(verify_signature=False)\n")
    (tmp_path / "ok.py").write_text("x(verify_signature=True)\n")
    r = pa.Report()
    pa.check_no_unverified_signature(tmp_path, r)
    assert r.code == 0
    (tmp_path / "bad.py").write_text("a = 1\nx(verify_signature=False)\ny = {'verify_signature': False}\n")
    r = pa.Report()
    pa.check_no_unverified_signature(tmp_path, r)
    assert [f["resource"] for f in r.findings] == ["bad.py:2", "bad.py:3"]
    assert r.code == 4


def test_release_gate_algorithm_and_custom_pin(tmp_path: Path) -> None:
    ok = _roots_file(tmp_path / "ok.json", "rekor.sigstore.dev - 1193050959916656506", PROD_ID)
    bad_alg = json.loads(ok.read_text())
    bad_alg["rekor_logs"][0]["algorithm"] = "ed25519"
    bp = tmp_path / "alg.json"
    bp.write_text(json.dumps(bad_alg))
    r = pa.Report()
    pa.check_production_rekor(bp, bp, r)
    assert "rekor_not_production_pin" in _rules(r)
    bad_pk = _roots_file(tmp_path / "bad_pk.json", "rekor.sigstore.dev - 1193050959916656506", PROD_ID, pubkey_b64="y")
    r = pa.Report()
    pa.check_production_rekor(bad_pk, bad_pk, r)
    assert "rekor_not_production_pin" in _rules(r)
    custom_raw = b"\x04" + b"\xdd" * 64
    custom_lid = hashlib.sha256(pa._P256_SPKI_HEADER + custom_raw).hexdigest()
    custom = _roots_file(tmp_path / "c.json", "rekor.sigstore.dev - 1", custom_lid, pubkey_b64=rs.b64(custom_raw))
    r = pa.Report()
    pa.check_production_rekor(custom, custom, r, allowed_rekor_log_ids=[custom_lid])
    assert r.code == 0


def test_broker_release_floor_independent_of_worker_policy_floor() -> None:
    keys, roots = _roots_keys()
    env = rs.sign_broker_release(_release(), keys[:2])
    roots7 = {**roots, "min_policy_version": 7, "min_broker_release_version": 1}
    assert rs.verify_broker_release(roots7, env, now=rs.FIXTURE_NOW)["release_version"] == 1
    zero = rs.sign_broker_release({**_release(), "release_version": 0}, keys[:2])
    with pytest.raises(ValueError, match="release_version"):
        rs.verify_broker_release(roots7, zero, now=rs.FIXTURE_NOW)
    with pytest.raises(ValueError, match="rollback"):
        rs.verify_broker_release(roots7, env, now=rs.FIXTURE_NOW, stored_min_version=2)


def test_broker_release_cobatch_modes() -> None:
    keys, roots = _roots_keys()
    assert _release()["cobatch_mode"] == "opt_in_shared_tee_v1"
    for mode in ("single_tenant", "opt_in_shared_tee_v1", "opt_in_isolated_v1"):
        env = rs.sign_broker_release(_release(cobatch_mode=mode), keys[:2])
        assert rs.verify_broker_release(roots, env, now=rs.FIXTURE_NOW)["cobatch_mode"] == mode
    shared = _release(multi_tenant_worker_digests=[IMG])
    assert shared["multi_tenant_worker_digests"] == [IMG]
    bad = rs.sign_broker_release({**_release(), "cobatch_mode": "bogus"}, keys[:2])
    with pytest.raises(ValueError, match="cobatch_mode"):
        rs.verify_broker_release(roots, bad, now=rs.FIXTURE_NOW)
    bad = rs.sign_broker_release(
        {**_release(cobatch_mode="single_tenant"), "multi_tenant_worker_digests": [IMG]}, keys[:2]
    )
    with pytest.raises(ValueError, match="single_tenant"):
        rs.verify_broker_release(roots, bad, now=rs.FIXTURE_NOW)
    # build_broker_release refuses opt_in_shared_tee_v1 with empty multi_tenant_worker_digests,
    # while verify_broker_release stays tolerant so already-signed releases load for single-tenant runs.
    with pytest.raises(ValueError, match="opt_in_shared_tee_v1"):
        _release(cobatch_mode="opt_in_shared_tee_v1", multi_tenant_worker_digests=[])
    legacy_empty = rs.sign_broker_release(
        {**_release(cobatch_mode="opt_in_shared_tee_v1"), "multi_tenant_worker_digests": []}, keys[:2]
    )
    verified_legacy = rs.verify_broker_release(roots, legacy_empty, now=rs.FIXTURE_NOW)
    assert verified_legacy["multi_tenant_worker_digests"] == []


def test_verify_signature_scan_ignores_strings_and_comments(tmp_path: Path) -> None:
    (tmp_path / "doc.py").write_text(
        '"""verify_signature=False is banned."""\nmsg = "verify_signature: False"\n# verify_signature=False\n'
    )
    r = pa.Report()
    pa.check_no_unverified_signature(tmp_path, r)
    assert r.code == 0
    (tmp_path / "bad.py").write_text('jwt.decode(t, options={"verify_signature": False})\n')
    r = pa.Report()
    pa.check_no_unverified_signature(tmp_path, r)
    assert [f["resource"] for f in r.findings] == ["bad.py:1"]


def test_policy_audit_catches_p256_root_pubkey_mismatch(tmp_path: Path) -> None:
    """The policy_audit root-key parity check must compare algorithm and pubkey_b64 for P-256 roots."""
    base = {
        "schema_version": 1,
        "min_policy_version": 1,
        "signature_threshold": 2,
        "root_keys": [
            {"key_id": "yk-1", "algorithm": "ecdsa-p256-sha256", "pubkey_b64": "AAAA"},
        ],
        "rekor_logs": [
            {
                "log_id_hex": PROD_ID,
                "origin": "rekor.sigstore.dev - 1193050959916656506",
                "algorithm": "ecdsa-p256-sha256",
                "pubkey_b64": PROD_PUBKEY_B64,
            }
        ],
    }
    other = copy.deepcopy(base)
    other["root_keys"][0]["pubkey_b64"] = "BBBB"
    p1 = tmp_path / "mac-roots.json"
    p2 = tmp_path / "broker-roots.json"
    p1.write_text(json.dumps(base))
    p2.write_text(json.dumps(other))
    r = pa.Report()
    pa.check_production_rekor(p1, p2, r)
    assert "rekor_roots_mismatch" in _rules(r) and r.code == 4
    r_ok = pa.Report()
    pa.check_production_rekor(p1, p1, r_ok)
    assert r_ok.code == 0

    # Dual-key entry and duplicate decoded pubkey under different key_ids rejected
    keys, roots = _roots_keys()
    dual = copy.deepcopy(roots)
    dual["root_keys"][0]["pubkey_b64"] = rs.b64(b"\x04" + b"\x11" * 64)
    with pytest.raises(ValueError, match="dual-key"):
        rs.parse_root_keys(dual)
    dup_pk = copy.deepcopy(roots)
    dup_pk["root_keys"][1]["ed25519_pubkey_b64"] = dup_pk["root_keys"][0]["ed25519_pubkey_b64"]
    with pytest.raises(ValueError, match="duplicate root public key"):
        rs.parse_root_keys(dup_pk)

    # Zero or negative signature_threshold must be rejected by both verifiers
    for bad_thr in (0, -1):
        bad_roots = {**roots, "signature_threshold": bad_thr}
        rel_payload = _release()
        rel_env = rs.sign_broker_release(rel_payload, keys[:2])
        with pytest.raises(ValueError, match="signature_threshold"):
            rs.verify_broker_release(bad_roots, rel_env, now=rs.FIXTURE_NOW + 10)
        pol_payload = rs.build_mac_release_policy(
            policy_version=1,
            min_swversion=261100,
            allowed_zone_prefixes=["us-"],
            allowed_image_digests=[IMG],
            allowed_weights_hashes=["sha256:" + "ab" * 32],
            project_id="p",
            service_account="sa@p.iam.gserviceaccount.com",
            issued_at=rs.FIXTURE_NOW,
            expires_at=rs.FIXTURE_NOW + 3600,
        )
        pol_env = rs.sign_mac_release_policy(pol_payload, keys[:2])
        with pytest.raises(ValueError, match="signature_threshold"):
            rs.verify_mac_release_policy(bad_roots, pol_env, now=rs.FIXTURE_NOW + 10)
