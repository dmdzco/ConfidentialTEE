"""P-256 root keys + detached 2-of-3 ceremony (all offline; Rekor/pkcs11 mocked)."""
from __future__ import annotations

import copy
import json
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

from tee.verify import release_sign as rs
from tee.verify import yubikey_ceremony as yc

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "p256_roots_vector_v1.json"
IMG = "sha256:" + "ab" * 32


# ---- committed cross-language vector ----

def test_committed_p256_vector_verifies() -> None:
    v = json.loads(FIXTURE.read_text())
    roots, now = v["roots_doc"], v["now"]
    algs = {k.get("algorithm", "ed25519") for k in roots["root_keys"]}
    assert algs == {"ed25519", "ecdsa-p256-sha256"}
    for k in roots["root_keys"]:
        if k.get("algorithm") == "ecdsa-p256-sha256":
            assert len(rs.b64dec(k["pubkey_b64"])) == 65
    assert rs.verify_mac_release_policy(roots, v["worker_policy_envelope"], now=now)["policy_version"] == 1
    assert rs.verify_broker_release(roots, v["broker_release_envelope"], now=now)["release_version"] == 1
    for neg in v["negative"]:
        with pytest.raises(ValueError, match="threshold"):
            rs.verify_broker_release(roots, neg["envelope"], now=now)


def test_p256_signature_is_raw_p1363_and_domain_separated() -> None:
    k = rs.derive_deterministic_p256_root("k", "x")
    sig = k.private_key.sign(b"m")
    assert len(sig) == 64
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), k.public_key_raw)
    from cryptography.hazmat.primitives import hashes
    pub.verify(encode_dss_signature(r, s), b"m", ec.ECDSA(hashes.SHA256()))
    # a worker-policy signature must not satisfy broker-release verification
    keys = [k, rs.derive_deterministic_p256_root("k2", "y")]
    roots = rs.build_mac_root_trust_anchor(root_keys=keys, rekor_logs=[])
    rel = rs.build_broker_release(
        release_version=1, issued_at=rs.FIXTURE_NOW, expires_at=rs.FIXTURE_NOW + 100,
        allowed_image_digests=[IMG], min_swversion=1, project_id="p", service_account="s",
        min_worker_policy_version=1, multi_tenant_worker_digests=[IMG],
    )
    payload = rs.canonical_json(rel)
    env = {"canonical_payload_b64": rs.b64(payload), "release_sha256_hex": rs.hashlib.sha256(payload).hexdigest(),
           "signatures": [{"key_id": x.key_id, "signature_b64": rs.b64(x.private_key.sign(payload))} for x in keys]}
    with pytest.raises(ValueError, match="threshold"):
        rs.verify_broker_release(roots, env, now=rs.FIXTURE_NOW)


def test_roots_parser_rejects_bad_entries() -> None:
    k = rs.derive_deterministic_p256_root("k", "x")
    roots = rs.build_mac_root_trust_anchor(root_keys=[k], rekor_logs=[], signature_threshold=1)
    dup = copy.deepcopy(roots)
    dup["root_keys"].append(dup["root_keys"][0])
    with pytest.raises(ValueError, match="duplicate"):
        rs.parse_root_keys(dup)
    bad = copy.deepcopy(roots)
    bad["root_keys"][0]["algorithm"] = "rsa"
    with pytest.raises(ValueError, match="unsupported"):
        rs.parse_root_keys(bad)
    short = copy.deepcopy(roots)
    short["root_keys"][0]["pubkey_b64"] = rs.b64(b"\x04" + b"\x00" * 10)
    with pytest.raises(ValueError):
        rs.parse_root_keys(short)


# ---- ceremony ----

@pytest.fixture()
def ceremony(tmp_path: Path):
    keys_dir = tmp_path / "keys"
    keys_dir.mkdir()
    roots_keys = [rs.derive_deterministic_p256_root(f"tl-yk-{i}", f"cer-{i}") for i in (1, 2, 3)]
    log = rs.load_or_create_staging_rekor_log(keys_dir)
    roots = rs.build_mac_root_trust_anchor(root_keys=roots_keys, rekor_logs=[log])
    roots_path = tmp_path / "roots-v1.json"
    roots_path.write_text(json.dumps(roots))
    kf = []
    for i, rk in enumerate(roots_keys, 1):
        raw = rk.private_key._key.private_numbers().private_value.to_bytes(32, "big")
        p = tmp_path / f"k{i}.json"
        p.write_text(json.dumps({"key_id": rk.key_id, "algorithm": "ecdsa-p256-sha256", "p256_priv_b64": rs.b64(raw)}))
        kf.append(p)
    rel = rs.build_broker_release(
        release_version=1, issued_at=rs.FIXTURE_NOW, expires_at=rs.FIXTURE_NOW + 86400,
        allowed_image_digests=[IMG], min_swversion=261100, project_id="p", service_account="s@p.iam",
        min_worker_policy_version=1, multi_tenant_worker_digests=[IMG],
    )
    payload_json = tmp_path / "rel.json"
    payload_json.write_text(json.dumps(rel))
    return dict(tmp=tmp_path, roots=roots, roots_path=roots_path, keyfiles=kf, keys_dir=keys_dir,
                payload_json=payload_json, rel=rel, rk=roots_keys)


def _cli(*a: str) -> int:
    return rs.main(list(a))


def test_full_cli_ceremony_broker_release_offline(ceremony) -> None:
    c, t = ceremony, ceremony["tmp"]
    assert _cli("prepare-payload", "--kind", "broker-release", "--payload-json", str(c["payload_json"]),
                "--out", str(t / "payload.json")) == 0
    for i in (0, 2):
        assert _cli("sign-partial", "--payload", str(t / "payload.json"), "--roots", str(c["roots_path"]),
                    "--key-file", str(c["keyfiles"][i]), "--out", str(t / f"p{i}.json")) == 0
    out = t / "out"
    assert _cli("assemble-release", "--payload", str(t / "payload.json"), "--partial", str(t / "p0.json"),
                "--partial", str(t / "p2.json"), "--roots", str(c["roots_path"]), "--output-dir", str(out),
                "--offline-staging-rekor", "--signing-keys-dir", str(c["keys_dir"]), "--now", str(rs.FIXTURE_NOW)) == 0
    env = json.loads((out / "signed-broker-release.json").read_text())
    bundle = json.loads((out / "broker-release-rekor-bundle.json").read_text())
    assert not (out / "rekor-bundle.json").exists()
    assert rs.verify_broker_release(c["roots"], env, now=rs.FIXTURE_NOW) == c["rel"]
    rs.verify_mac_rekor_inclusion_bundle(c["roots"], bundle, expected_sha256_hex=env["release_sha256_hex"])


def test_worker_policy_ceremony_and_threshold_failures(ceremony) -> None:
    c = ceremony
    pol = rs.build_mac_release_policy(
        policy_version=1, issued_at=rs.FIXTURE_NOW, expires_at=rs.FIXTURE_NOW + 100, min_swversion=1,
        allowed_zone_prefixes=["us-"], project_id="p", service_account="s",
        allowed_image_digests=[IMG], allowed_weights_hashes=["cd" * 32],
    )
    doc = yc.prepare_payload("worker-policy", pol)
    assert doc["signing_domain_b64"] == "" and doc["message_sha256_hex"] == doc["payload_sha256_hex"]
    parts = [
        yc.sign_partial(doc, key_id=rk.key_id, algorithm=rk.algorithm, signer=rk.private_key.sign, roots_doc=c["roots"])
        for rk in c["rk"]
    ]
    out = c["tmp"] / "o"
    summary = yc.assemble_release(doc, parts[:2], c["roots"], output_dir=out, offline_staging_rekor=True,
                                  signing_keys_dir=c["keys_dir"], now=rs.FIXTURE_NOW)
    assert summary["signers"] == sorted([parts[0]["key_id"], parts[1]["key_id"]])
    env = json.loads((out / "signed-policy.json").read_text())
    rs.verify_mac_release_policy(c["roots"], env, now=rs.FIXTURE_NOW)
    kw = dict(output_dir=out, offline_staging_rekor=True, signing_keys_dir=c["keys_dir"], now=rs.FIXTURE_NOW)
    with pytest.raises(yc.CeremonyError, match="threshold"):
        yc.assemble_release(doc, parts[:1], c["roots"], **kw)
    with pytest.raises(yc.CeremonyError, match="duplicate"):
        yc.assemble_release(doc, [parts[0], parts[0]], c["roots"], **kw)
    other = yc.prepare_payload("worker-policy", {**pol, "policy_version": 2})
    with pytest.raises(yc.CeremonyError, match="different payload"):
        yc.assemble_release(other, parts[:2], c["roots"], **kw)
    forged = {**parts[1], "signature_b64": parts[0]["signature_b64"]}
    with pytest.raises(yc.CeremonyError, match="invalid"):
        yc.assemble_release(doc, [parts[0], forged], c["roots"], **kw)
    wrong_kind = {**parts[1], "kind": "broker-release"}
    with pytest.raises(yc.CeremonyError, match="schema or kind"):
        yc.assemble_release(doc, [parts[0], wrong_kind], c["roots"], **kw)
    stranger = rs.derive_deterministic_p256_root("tl-not-a-root", "stranger")
    with pytest.raises(yc.CeremonyError, match="not a root key"):
        yc.sign_partial(doc, key_id="tl-not-a-root", algorithm=stranger.algorithm,
                        signer=stranger.private_key.sign, roots_doc=c["roots"])
    # signing with the wrong key for a claimed key_id is caught before a partial is written
    with pytest.raises(yc.CeremonyError, match="does not verify"):
        yc.sign_partial(doc, key_id=c["rk"][0].key_id, algorithm="ecdsa-p256-sha256",
                        signer=c["rk"][1].private_key.sign, roots_doc=c["roots"])
    # a broker-release partial cannot satisfy a worker policy of the same bytes (domain separation)
    rel_doc = yc.prepare_payload("broker-release", c["rel"])
    rel_part = yc.sign_partial(rel_doc, key_id=c["rk"][0].key_id, algorithm="ecdsa-p256-sha256",
                               signer=c["rk"][0].private_key.sign, roots_doc=c["roots"])
    assert rel_part["signature_b64"] != parts[0]["signature_b64"]


def test_both_releases_in_one_output_dir_keep_their_own_rekor_bundles(ceremony) -> None:
    c = ceremony
    pol = rs.build_mac_release_policy(
        policy_version=1, issued_at=rs.FIXTURE_NOW, expires_at=rs.FIXTURE_NOW + 100, min_swversion=1,
        allowed_zone_prefixes=["us-"], project_id="p", service_account="s",
        allowed_image_digests=[IMG], allowed_weights_hashes=["cd" * 32],
    )
    out = c["tmp"] / "shared"
    summaries = {}
    for kind, payload in (("worker-policy", pol), ("broker-release", c["rel"])):
        doc = yc.prepare_payload(kind, payload)
        parts = [
            yc.sign_partial(doc, key_id=rk.key_id, algorithm=rk.algorithm, signer=rk.private_key.sign,
                            roots_doc=c["roots"])
            for rk in c["rk"][:2]
        ]
        summaries[kind] = yc.assemble_release(doc, parts, c["roots"], output_dir=out, offline_staging_rekor=True,
                                              signing_keys_dir=c["keys_dir"], now=rs.FIXTURE_NOW)
    for kind, name in (("worker-policy", "rekor-bundle.json"), ("broker-release", "broker-release-rekor-bundle.json")):
        assert summaries[kind]["rekor_bundle_path"] == str(out / name)
        rs.verify_mac_rekor_inclusion_bundle(
            c["roots"], json.loads((out / name).read_text()),
            expected_sha256_hex=summaries[kind]["payload_sha256_hex"],
        )


def test_prepare_rejects_tampered_or_bad_payloads(ceremony) -> None:
    rel = dict(ceremony["rel"])
    with pytest.raises(yc.CeremonyError):
        yc.prepare_payload("broker-release", {**rel, "hwmodel": "EVIL"})
    with pytest.raises(yc.CeremonyError):
        yc.prepare_payload("broker-release", {**rel, "extra": 1})
    with pytest.raises(yc.CeremonyError):
        yc.prepare_payload("worker-policy", {"policy_version": 1})
    with pytest.raises(yc.CeremonyError):
        yc.prepare_payload("nope", rel)
    doc = yc.prepare_payload("broker-release", rel)
    bad = {**doc, "payload_sha256_hex": "00" * 32}
    with pytest.raises(yc.CeremonyError, match="mismatch"):
        yc._load_signing_doc(bad)
    bad2 = {**doc, "signing_domain_b64": ""}
    with pytest.raises(yc.CeremonyError, match="domain"):
        yc._load_signing_doc(bad2)


def test_sign_partial_fails_closed_without_key_source(ceremony, capsys) -> None:
    c, t = ceremony, ceremony["tmp"]
    _cli("prepare-payload", "--kind", "broker-release", "--payload-json", str(c["payload_json"]), "--out", str(t / "p.json"))
    with pytest.raises(SystemExit):  # argparse: a key source is mandatory
        _cli("sign-partial", "--payload", str(t / "p.json"), "--roots", str(c["roots_path"]), "--out", str(t / "x.json"))
    assert _cli("sign-partial", "--payload", str(t / "p.json"), "--roots", str(c["roots_path"]),
                "--yubikey-pgp", "--out", str(t / "x.json")) == 2
    assert _cli("sign-partial", "--payload", str(t / "p.json"), "--roots", str(c["roots_path"]),
                "--yubikey-piv-slot", "9c", "--out", str(t / "x.json")) == 2  # no --key-id
    assert not (t / "x.json").exists()
    assert not (t / "root-keys.json").exists()  # never auto-creates keys


def test_piv_signer_with_mock_pkcs11(ceremony) -> None:
    c = ceremony
    doc = yc.prepare_payload("broker-release", c["rel"])
    rk = c["rk"][0]
    seen: dict = {}

    def runner(argv):
        seen["argv"] = list(argv)
        msg = Path(argv[argv.index("--input-file") + 1]).read_bytes()
        raw = rk.private_key.sign(msg)
        out = Path(argv[argv.index("--output-file") + 1])
        # token returns ASN.1 DER here; signer must normalise to 64B raw
        out.write_bytes(encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")))
        return type("P", (), {"returncode": 0})()

    signer = yc.piv_signer("9c", module="/fake/ykcs11.so", runner=runner)
    part = yc.sign_partial(doc, key_id=rk.key_id, algorithm=rk.algorithm, signer=signer, roots_doc=c["roots"])
    assert len(rs.b64dec(part["signature_b64"])) == 64
    assert seen["argv"][0] == "pkcs11-tool" and "--id" in seen["argv"] and seen["argv"][seen["argv"].index("--id") + 1] == "02"
    with pytest.raises(yc.CeremonyError):
        yc.piv_signer("85", module="/x")

    def failing(argv):
        return type("P", (), {"returncode": 1})()

    with pytest.raises(yc.CeremonyError, match="token signing failed"):
        yc.piv_signer("9c", module="/x", runner=failing)(b"m")


def test_assemble_release_validates_envelope_before_submitting_to_rekor(ceremony, monkeypatch) -> None:
    c, t = ceremony, ceremony["tmp"]
    expired_rel = {**c["rel"], "issued_at": rs.FIXTURE_NOW - 7200, "expires_at": rs.FIXTURE_NOW - 3600}
    doc = yc.prepare_payload("broker-release", expired_rel)
    parts = [
        yc.sign_partial(doc, key_id=rk.key_id, algorithm=rk.algorithm,
                        signer=lambda m, k=rk: k.private_key.sign(m), roots_doc=c["roots"])
        for rk in c["rk"][:2]
    ]
    called = []
    monkeypatch.setattr(rs, "submit_rekor_hashedrekord", lambda **kw: called.append(kw))
    with pytest.raises(ValueError, match="expired"):
        yc.assemble_release(doc, parts, c["roots"], output_dir=t / "expired_out",
                            offline_staging_rekor=False, now=rs.FIXTURE_NOW)
    assert called == []
    assert not (t / "expired_out").exists()


def test_fetch_rekor_pin_mocked_transport() -> None:
    priv, _, x963 = rs.derive_deterministic_p256_key("rekor-pin")
    pem = priv.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET" and request.url.host == "rekor.example.test"
        if request.url.path == "/api/v1/log":
            return httpx.Response(200, json={"treeID": "1193050959916656506", "treeSize": 5})
        if request.url.path == "/api/v1/log/publicKey":
            return httpx.Response(200, content=pem)
        return httpx.Response(404)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    pin = yc.fetch_rekor_pin("https://rekor.example.test", http_client=client)
    spki = priv.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    assert pin == {"algorithm": "ecdsa-p256-sha256", "log_id_hex": rs.hashlib.sha256(spki).hexdigest(),
                   "origin": "rekor.example.test - 1193050959916656506", "pubkey_b64": rs.b64(x963)}
    bad = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"treeID": "x"}, content=None)
                                                     if r.url.path == "/api/v1/log" else httpx.Response(200, content=pem)))
    with pytest.raises(yc.CeremonyError, match="treeID"):
        yc.fetch_rekor_pin("https://rekor.example.test", http_client=bad)
