"""End-to-end tests for Phase 1 (decryptor) -> Phase 3 (sealer) temporal separation."""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from gen_perimeter.decryptor import (
    DecryptorError,
    DecryptorJobSpec,
    directory_digest_sha256,
    run_decryptor,
)
from gen_perimeter.protocol import (
    KeyReleasePayload,
    artifact_member_aad,
    canonical_json,
    key_release_aad,
    open_artifact_member,
    seal_artifact_member,
    seal_key_release,
    unwrap_artifact_keys,
    verify_manifest_signature,
)
from gen_perimeter.sealer import SealerError, seal_job_outputs

IMAGE_DIGEST = "sha256:" + "aa" * 32


def _make_weights_and_manifest(tmp_path: Path) -> tuple[Path, Path, str]:
    weights_dir = tmp_path / "weights"
    weights_dir.mkdir()
    (weights_dir / "config.json").write_text('{"model_type":"synthetic"}\n')
    (weights_dir / "model.safetensors").write_bytes(b"FP8_WEIGHTS_BYTES_001")
    weights_hash = directory_digest_sha256(weights_dir)
    manifest_path = tmp_path / "runtime-manifest.json"
    manifest_path.write_text(json.dumps({
        "model": "example/model",
        "quantization": "fp8",
        "weights_hash": weights_hash,
    }))
    return weights_dir, manifest_path, weights_hash


def _make_encrypted_input_bundle(bundles_dir: Path, bundle_id: str, plaintext: bytes) -> tuple[bytes, dict]:
    bundles_dir.mkdir(parents=True, exist_ok=True)
    key = os.urandom(32)
    header = json.dumps({"v": 1, "bundle_id": bundle_id}, sort_keys=True, separators=(",", ":")).encode()
    nonce = os.urandom(12)
    ct = nonce + ChaCha20Poly1305(key).encrypt(nonce, plaintext, header)
    (bundles_dir / f"{bundle_id}.header.json").write_bytes(header)
    (bundles_dir / f"{bundle_id}.enc").write_bytes(ct)
    entry = {
        "bundle_id": bundle_id,
        "ciphertext_sha256": hashlib.sha256(ct).hexdigest(),
        "header_sha256": hashlib.sha256(header).hexdigest(),
    }
    return key, entry


def test_full_phase1_to_phase3_roundtrip_and_key_hygiene(tmp_path):
    weights_dir, runtime_manifest_path, weights_hash = _make_weights_and_manifest(tmp_path)
    bundles_dir = tmp_path / "encrypted_bundles"
    b1_key, b1_entry = _make_encrypted_input_bundle(bundles_dir, "b-001", b'{"messages":[{"id":1,"text":"hello"}]}')
    b2_key, b2_entry = _make_encrypted_input_bundle(bundles_dir, "b-002", b'{"messages":[{"id":2,"text":"world"}]}')

    input_manifest_path = tmp_path / "input-manifest.json"
    input_manifest_raw = json.dumps({
        "prev_manifest_hash": None,
        "bundles": [b1_entry, b2_entry],
    }, sort_keys=True, separators=(",", ":")).encode("utf-8")
    input_manifest_path.write_bytes(input_manifest_raw)
    input_manifest_sha256 = hashlib.sha256(input_manifest_raw).hexdigest()

    mac_export_priv = X25519PrivateKey.generate()
    mac_export_pub = mac_export_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    job_dir = tmp_path / "shm_job"
    in_dir = job_dir / "in"
    out_dir = job_dir / "out"
    sealer_ctx_path = job_dir / "sealer_context.json"
    sealer_sign_path = job_dir / ".sealer_sign.key"

    spec = DecryptorJobSpec(
        job_id="job-seq1-0001",
        tenant_id="tenant-alice",
        seq=1,
        prev_manifest_hash=None,
        image_digest=IMAGE_DIGEST,
        client_nonce_32b=os.urandom(32),
        input_manifest_path=input_manifest_path,
        encrypted_bundles_dir=bundles_dir,
        runtime_manifest_path=runtime_manifest_path,
        weights_dir=weights_dir,
        out_in_dir=in_dir,
        sealer_context_path=sealer_ctx_path,
        sealer_sign_key_path=sealer_sign_path,
    )

    captured_ed25519_pub = {}

    def fake_mac_exchange(oidc_jwt: bytes, eph_x25519_pub: bytes, eph_ed25519_pub: bytes, nonces: list[str]) -> bytes:
        assert len(nonces) == 2
        captured_ed25519_pub["pub"] = eph_ed25519_pub
        aad = key_release_aad(
            input_manifest_sha256=input_manifest_sha256,
            job_id=spec.job_id,
            prev_manifest_hash=None,
            seq=1,
            tenant_id=spec.tenant_id,
        )
        return seal_key_release(
            recipient_x25519_pub_32b=eph_x25519_pub,
            oidc_jwt_utf8=oidc_jwt,
            aad=aad,
            payload=KeyReleasePayload(
                bundle_keys={"b-001": b1_key, "b-002": b2_key},
                prior_state_key=None,
                client_export_pubkey=mac_export_pub,
                seq=1,
                prev_manifest_hash=None,
            ),
        )

    # Phase 1: Decryptor
    dec_res = run_decryptor(
        spec,
        exchange_key_release=fake_mac_exchange,
        request_oidc=lambda _ns: b"hdr.pay.sig",
        fail_closed_hardening=False,
    )
    assert dec_res.decrypted_bundle_ids == ("b-001", "b-002")
    assert dec_res.decrypted_prior_state is False
    assert (in_dir / "b-001.bin").read_bytes() == b'{"messages":[{"id":1,"text":"hello"}]}'
    assert (in_dir / "b-002.bin").read_bytes() == b'{"messages":[{"id":2,"text":"world"}]}'

    # Verify sealer_context.json contains ZERO decryption keys
    ctx_text = sealer_ctx_path.read_text()
    assert base64.b64encode(b1_key).decode() not in ctx_text
    assert base64.b64encode(b2_key).decode() not in ctx_text
    assert "bundle_keys" not in ctx_text
    assert "prior_state_key" not in ctx_text

    # Phase 2 (simulated): extraction writes Schema v2 outputs to /dev/shm/job/out
    out_dir.mkdir(parents=True)
    (out_dir / "graph.db").write_bytes(b"SQLite format 3\x00schema-v2-serving-tables")
    (out_dir / "graph-state.json").write_bytes(b'{"schema_version":2,"entities":7}')

    # Phase 3: Sealer
    attempt_dir = tmp_path / "attempt-0001"
    seal_res = seal_job_outputs(
        out_dir=out_dir,
        sealer_context_path=sealer_ctx_path,
        sealer_sign_key_path=sealer_sign_path,
        attempt_dir=attempt_dir,
        fail_closed_hardening=False,
    )
    # Ed25519 signing seed must be wiped and unlinked after sealing
    assert not sealer_sign_path.exists()

    # Attempt bundle is immutable (re-sealing into same dir fails)
    with pytest.raises(SealerError):
        seal_job_outputs(
            out_dir=out_dir,
            sealer_context_path=sealer_ctx_path,
            sealer_sign_key_path=sealer_sign_path,
            attempt_dir=attempt_dir,
            fail_closed_hardening=False,
        )

    # Mac-side verification: unwrap {K_graph, S_next}, open all 3 members, verify Ed25519 manifest signature
    k_graph, s_next = unwrap_artifact_keys(
        wrapped=(attempt_dir / "wrapped_keys.bin").read_bytes(),
        client_export_priv=mac_export_priv,
        job_id=spec.job_id,
    )
    opened_members = {}
    for member, key in [("graph.db", k_graph), ("graph-state.json", s_next), ("manifest.json", k_graph)]:
        aad = artifact_member_aad(
            image_digest=IMAGE_DIGEST,
            job_id=spec.job_id,
            member=member,
            prev_manifest_hash=None,
            seq=1,
            tenant_id=spec.tenant_id,
            weights_hash=weights_hash,
        )
        opened_members[member] = open_artifact_member(
            key_32b=key,
            sealed=(attempt_dir / f"{member}.enc").read_bytes(),
            aad=aad,
        )
    assert opened_members["graph.db"] == b"SQLite format 3\x00schema-v2-serving-tables"
    assert opened_members["graph-state.json"] == b'{"schema_version":2,"entities":7}'

    sig = (attempt_dir / "manifest.sig").read_bytes()
    verify_manifest_signature(opened_members["manifest.json"], sig, captured_ed25519_pub["pub"])
    manifest_doc = json.loads(opened_members["manifest.json"].decode("utf-8"))
    assert manifest_doc["seq"] == 1
    assert manifest_doc["members"]["graph.db"]["sha256"] == hashlib.sha256(opened_members["graph.db"]).hexdigest()
    assert seal_res.manifest_sha256 == hashlib.sha256(opened_members["manifest.json"]).hexdigest()


def test_decryptor_fails_closed_on_weights_tamper_before_attestation(tmp_path):
    weights_dir, runtime_manifest_path, _ = _make_weights_and_manifest(tmp_path)
    # Tamper a weight byte after manifest was pinned
    (weights_dir / "model.safetensors").write_bytes(b"TAMPERED_WEIGHTS")
    input_manifest = tmp_path / "in.json"
    input_manifest.write_text('{"prev_manifest_hash":null,"bundles":[]}')

    attested = {"called": False}

    def should_not_attest(_ns):
        attested["called"] = True
        return b"a.b.c"

    spec = DecryptorJobSpec(
        job_id="job-tamper",
        tenant_id="tenant-a",
        seq=1,
        prev_manifest_hash=None,
        image_digest=IMAGE_DIGEST,
        client_nonce_32b=os.urandom(32),
        input_manifest_path=input_manifest,
        encrypted_bundles_dir=tmp_path,
        runtime_manifest_path=runtime_manifest_path,
        weights_dir=weights_dir,
        out_in_dir=tmp_path / "in",
        sealer_context_path=tmp_path / "ctx.json",
        sealer_sign_key_path=tmp_path / ".key",
    )
    with pytest.raises(DecryptorError, match="weights SHA-256 mismatch"):
        run_decryptor(
            spec,
            exchange_key_release=lambda *a: b"",
            request_oidc=should_not_attest,
            fail_closed_hardening=False,
        )
    assert attested["called"] is False


def test_decryptor_seq2_decrypts_prior_state_and_verifies_prev_manifest_hash(tmp_path):
    weights_dir, runtime_manifest_path, weights_hash = _make_weights_and_manifest(tmp_path)
    bundles_dir = tmp_path / "bundles"
    b1_key, b1_entry = _make_encrypted_input_bundle(bundles_dir, "b-002", b"delta-2")
    prev_hash = "11" * 32

    prior_state_key = os.urandom(32)
    prior_state_pt = b'{"schema_version":2,"seq":1}'
    prior_aad = artifact_member_aad(
        image_digest=IMAGE_DIGEST,
        job_id="job-seq1",
        member="graph-state.json",
        prev_manifest_hash=None,
        seq=1,
        tenant_id="tenant-bob",
        weights_hash=weights_hash,
    )
    prior_enc_path = tmp_path / "prior-state.enc"
    prior_enc_path.write_bytes(seal_artifact_member(key_32b=prior_state_key, plaintext=prior_state_pt, aad=prior_aad))

    input_manifest_path = tmp_path / "input.json"
    raw = json.dumps({"prev_manifest_hash": prev_hash, "bundles": [b1_entry]}, sort_keys=True, separators=(",", ":")).encode()
    input_manifest_path.write_bytes(raw)
    im_sha = hashlib.sha256(raw).hexdigest()

    spec = DecryptorJobSpec(
        job_id="job-seq2",
        tenant_id="tenant-bob",
        seq=2,
        prev_manifest_hash=prev_hash,
        image_digest=IMAGE_DIGEST,
        client_nonce_32b=os.urandom(32),
        input_manifest_path=input_manifest_path,
        encrypted_bundles_dir=bundles_dir,
        runtime_manifest_path=runtime_manifest_path,
        weights_dir=weights_dir,
        out_in_dir=tmp_path / "in",
        sealer_context_path=tmp_path / "ctx.json",
        sealer_sign_key_path=tmp_path / ".key",
        prior_state_enc_path=prior_enc_path,
        prior_job_id="job-seq1",
        prior_prev_manifest_hash=None,
    )

    export_pub = X25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    def exchange(oidc_jwt, eph_x25519_pub, _eph_ed25519_pub, _nonces):
        aad = key_release_aad(
            input_manifest_sha256=im_sha,
            job_id=spec.job_id,
            prev_manifest_hash=prev_hash,
            seq=2,
            tenant_id=spec.tenant_id,
        )
        return seal_key_release(
            recipient_x25519_pub_32b=eph_x25519_pub,
            oidc_jwt_utf8=oidc_jwt,
            aad=aad,
            payload=KeyReleasePayload(
                bundle_keys={"b-002": b1_key},
                prior_state_key=prior_state_key,
                client_export_pubkey=export_pub,
                seq=2,
                prev_manifest_hash=prev_hash,
            ),
        )

    res = run_decryptor(spec, exchange_key_release=exchange, request_oidc=lambda _n: b"h.p.s", fail_closed_hardening=False)
    assert res.decrypted_prior_state is True
    assert (tmp_path / "in" / "prior-graph-state.json").read_bytes() == prior_state_pt


def test_decryptor_supports_a_compact_job_manifest_with_empty_aad(tmp_path):
    weights_dir, runtime_manifest_path, _ = _make_weights_and_manifest(tmp_path)
    bundles_dir = tmp_path / "compact_bundles"
    bundles_dir.mkdir()

    b1_key = os.urandom(32)
    pt = b'{"stream":"messages","record":{"text":"compact"}}\n'
    nonce = os.urandom(12)
    ct = nonce + ChaCha20Poly1305(b1_key).encrypt(nonce, pt, b"")
    (bundles_dir / "b-001.enc").write_bytes(ct)
    # Intentionally omit b-001.header.json so AAD defaults to b"".

    compact_map = {"b-001": hashlib.sha256(ct).hexdigest()}
    input_manifest_sha256 = hashlib.sha256(canonical_json(compact_map)).hexdigest()
    input_manifest_path = tmp_path / "input-manifest.json"
    # Pretty-printed JSON; decryptor must hash canonical_json(compact_map).
    input_manifest_path.write_text(json.dumps(compact_map, indent=2), encoding="utf-8")

    export_pub = X25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    spec = DecryptorJobSpec(
        job_id="job-compact-1",
        tenant_id="tenant-compact",
        seq=1,
        prev_manifest_hash=None,
        image_digest=IMAGE_DIGEST,
        client_nonce_32b=os.urandom(32),
        input_manifest_path=input_manifest_path,
        encrypted_bundles_dir=bundles_dir,
        runtime_manifest_path=runtime_manifest_path,
        weights_dir=weights_dir,
        out_in_dir=tmp_path / "in",
        sealer_context_path=tmp_path / "ctx.json",
        sealer_sign_key_path=tmp_path / ".key",
        expected_input_manifest_sha256=input_manifest_sha256,
    )

    def exchange(oidc_jwt, eph_x25519_pub, _eph_ed25519_pub, _nonces):
        aad = key_release_aad(
            input_manifest_sha256=input_manifest_sha256,
            job_id=spec.job_id,
            prev_manifest_hash=None,
            seq=1,
            tenant_id=spec.tenant_id,
        )
        return seal_key_release(
            recipient_x25519_pub_32b=eph_x25519_pub,
            oidc_jwt_utf8=oidc_jwt,
            aad=aad,
            payload=KeyReleasePayload(
                bundle_keys={"b-001": b1_key},
                prior_state_key=None,
                client_export_pubkey=export_pub,
                seq=1,
                prev_manifest_hash=None,
            ),
        )

    res = run_decryptor(spec, exchange_key_release=exchange, request_oidc=lambda _n: b"h.p.s", fail_closed_hardening=False)
    assert res.decrypted_bundle_ids == ("b-001",)
    assert (tmp_path / "in" / "b-001.bin").read_bytes() == pt

    # Tampered expected_input_manifest_sha256 must fail closed BEFORE attestation
    attested = {"called": False}
    bad_spec = DecryptorJobSpec(
        job_id="job-compact-bad",
        tenant_id="tenant-compact",
        seq=1,
        prev_manifest_hash=None,
        image_digest=IMAGE_DIGEST,
        client_nonce_32b=os.urandom(32),
        input_manifest_path=input_manifest_path,
        encrypted_bundles_dir=bundles_dir,
        runtime_manifest_path=runtime_manifest_path,
        weights_dir=weights_dir,
        out_in_dir=tmp_path / "in2",
        sealer_context_path=tmp_path / "ctx2.json",
        sealer_sign_key_path=tmp_path / ".key2",
        expected_input_manifest_sha256="00" * 32,
    )
    with pytest.raises(DecryptorError, match="input manifest SHA-256 mismatch"):
        run_decryptor(
            bad_spec,
            exchange_key_release=exchange,
            request_oidc=lambda _ns: attested.update(called=True) or b"h.p.s",
            fail_closed_hardening=False,
        )
    assert attested["called"] is False


def test_sealer_seals_optional_dial_html_and_verifies_in_manifest(tmp_path):
    from gen_perimeter.protocol import ed25519_private_seed, generate_ed25519_keypair

    ed_priv, ed_pub = generate_ed25519_keypair()
    ed_pub_b64 = base64.b64encode(ed_pub).decode("ascii")
    mac_export_priv = X25519PrivateKey.generate()
    mac_export_pub_b64 = base64.b64encode(
        mac_export_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ).decode("ascii")

    out_dir = tmp_path / "out"
    out_dir.mkdir()
    db_bytes = b"SQLITE_V2_DUMMY"
    gs_bytes = b'{"format":"example-state-v1"}'
    dial_bytes = b"<!doctype html><html><body>Dial</body></html>"
    (out_dir / "graph.db").write_bytes(db_bytes)
    (out_dir / "graph-state.json").write_bytes(gs_bytes)
    (out_dir / "graph.html").write_bytes(dial_bytes)

    ctx_path = tmp_path / "sealer_context.json"
    ctx = {
        "job_id": "job-dial-1",
        "tenant_id": "tenant-dial",
        "seq": 1,
        "prev_manifest_hash": None,
        "image_digest": IMAGE_DIGEST,
        "weights_hash": "sha256:" + "11" * 32,
        "runtime_manifest_sha256": "22" * 32,
        "input_manifest_sha256": "33" * 32,
        "client_export_pubkey_b64": mac_export_pub_b64,
        "eph_ed25519_pub_b64": ed_pub_b64,
    }
    ctx_path.write_text(json.dumps(ctx), encoding="utf-8")

    sign_key_path = tmp_path / ".sealer_sign.key"
    sign_key_path.write_bytes(ed25519_private_seed(ed_priv))

    attempt_dir = tmp_path / "attempt"
    bundle = seal_job_outputs(
        out_dir=out_dir,
        sealer_context_path=ctx_path,
        sealer_sign_key_path=sign_key_path,
        attempt_dir=attempt_dir,
        fail_closed_hardening=False,
    )
    assert "graph.html" in bundle.member_ciphertexts_sha256
    assert (attempt_dir / "graph.html.enc").is_file()

    k_graph, _s_next = unwrap_artifact_keys(
        wrapped=(attempt_dir / "wrapped_keys.bin").read_bytes(),
        client_export_priv=mac_export_priv,
        job_id="job-dial-1",
    )
    man_pt = open_artifact_member(
        key_32b=k_graph,
        sealed=(attempt_dir / "manifest.json.enc").read_bytes(),
        aad=artifact_member_aad(
            image_digest=ctx["image_digest"],
            job_id=ctx["job_id"],
            member="manifest.json",
            prev_manifest_hash=None,
            seq=1,
            tenant_id=ctx["tenant_id"],
            weights_hash=ctx["weights_hash"],
        ),
    )
    verify_manifest_signature(man_pt, (attempt_dir / "manifest.sig").read_bytes(), ed_pub)
    man_obj = json.loads(man_pt.decode("utf-8"))
    assert man_obj["members"]["graph.html"] == {
        "sha256": hashlib.sha256(dial_bytes).hexdigest(),
        "size_bytes": len(dial_bytes),
    }
    dial_pt = open_artifact_member(
        key_32b=k_graph,
        sealed=(attempt_dir / "graph.html.enc").read_bytes(),
        aad=artifact_member_aad(
            image_digest=ctx["image_digest"],
            job_id=ctx["job_id"],
            member="graph.html",
            prev_manifest_hash=None,
            seq=1,
            tenant_id=ctx["tenant_id"],
            weights_hash=ctx["weights_hash"],
        ),
    )
    assert dial_pt == dial_bytes


def test_tee_canonical_digest_rejects_smuggled_graph_manifest_rows_and_missing_table(tmp_path):
    import sqlite3
    from contextlib import closing

    from gen_perimeter.provenance import canonical_digest_serving_tables

    cases = {
        "null": "INSERT INTO graph_manifest VALUES (NULL, 'x')",
        "real": "INSERT INTO graph_manifest VALUES (2.0, 'x')",
        "dup2": "INSERT INTO graph_manifest VALUES (2, 'x'), (2, 'y')",
        "other": "INSERT INTO graph_manifest VALUES (3, 'x')",
    }
    for name, stmt in cases.items():
        db = tmp_path / f"{name}.db"
        with closing(sqlite3.connect(str(db))) as conn:
            conn.execute("CREATE TABLE graph_manifest(id, manifest_json)")
            conn.execute("INSERT INTO graph_manifest VALUES (1, '{}')")
            conn.execute(stmt)
            conn.commit()
        with pytest.raises(ValueError):
            canonical_digest_serving_tables(db)

    # DB without graph_manifest: digest is unchanged once an (id=2-only) manifest table is created.
    db = tmp_path / "nomanifest.db"
    with closing(sqlite3.connect(str(db))) as conn:
        conn.execute("CREATE TABLE person_cards (entity_id TEXT PRIMARY KEY, preferred_name TEXT, short_bio TEXT)")
        conn.commit()
    before = canonical_digest_serving_tables(db)
    with closing(sqlite3.connect(str(db))) as conn:
        conn.execute("CREATE TABLE graph_manifest(id INTEGER PRIMARY KEY, manifest_json TEXT)")
        conn.execute("INSERT INTO graph_manifest VALUES (2, 'tok')")
        conn.commit()
    assert canonical_digest_serving_tables(db) == before
