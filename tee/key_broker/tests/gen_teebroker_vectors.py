"""Deterministic generator for ``fixtures/teebroker_vectors_v1.json``.

Cross-language (Python <-> Swift) golden vectors for the CPU-TDX Key-Broker v2
protocol.  All key material is TEST-ONLY and derived from fixed labels; zero real
personal data.  Regenerate with::

    cd tee && PYTHONPATH=.:shared:.. python key_broker/tests/gen_teebroker_vectors.py    # from the repository root

``tests/test_vectors.py`` re-generates in memory and asserts byte-equality with the
committed file, so the fixture can never silently drift from the implementation.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gen_perimeter.protocol import HPKE_SUITE, canonical_json, x25519_keypair_from_ikm
from key_broker import protocol as P
from tee.verify import release_sign as rs

FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "teebroker_vectors_v1.json"
NOW = 1_800_000_000
IMAGE_DIGEST = "sha256:" + "11" * 32
WEIGHTS_HASH = "sha256:" + "22" * 32


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _ed(label: str) -> tuple[Ed25519PrivateKey, bytes, bytes]:
    seed = hashlib.sha256(b"teebroker-vectors-v1/" + label.encode()).digest()
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    return priv, seed, priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def _x(label: str):
    ikm = hashlib.sha256(b"teebroker-vectors-v1/" + label.encode()).digest()
    priv, pub = x25519_keypair_from_ikm(ikm)
    return priv, ikm, pub, priv.to_private_bytes()


def _broker_release_section() -> dict[str, Any]:
    k1 = rs.derive_deterministic_ed25519_key("tb-root-1")
    k2 = rs.derive_deterministic_ed25519_key("tb-root-2")
    k3 = rs.derive_deterministic_ed25519_key("tb-root-3")
    roots_keys = [
        rs.MacRootKeyMaterial("tb-root-2026-1", k1[0], k1[1]),
        rs.MacRootKeyMaterial("tb-root-2026-2", k2[0], k2[1]),
        rs.MacRootKeyMaterial("tb-root-2026-3", k3[0], k3[1]),
    ]
    rk_priv, rk_pub = rs.derive_deterministic_ed25519_key("tb-rekor-log-1")
    log = rs.MacRekorLogMaterial(
        log_id_hex=hashlib.sha256(rk_pub).hexdigest(),
        origin="rekor.staging.threadline.example/teebroker - 1",
        algorithm="ed25519",
        private_key=rk_priv,
        public_key_bytes=rk_pub,
    )
    roots = rs.build_mac_root_trust_anchor(
        root_keys=roots_keys, rekor_logs=[log], min_policy_version=1, signature_threshold=2
    )
    release = rs.build_broker_release(
        release_version=3,
        issued_at=NOW - 100,
        expires_at=NOW + 86_400,
        allowed_image_digests=[IMAGE_DIGEST],
        min_swversion=261100,
        project_id="threadline-vectors",
        service_account="tl-key-broker@threadline-vectors.iam.gserviceaccount.com",
        min_worker_policy_version=7,
        cobatch_mode=P.COBATCH_MODE,
        multi_tenant_worker_digests=[IMAGE_DIGEST],
    )
    env = rs.sign_broker_release(release, roots_keys[:2])
    one_sig = rs.sign_broker_release(release, roots_keys[:1])

    def _bundle(subject_hex: str, extra: dict[str, Any] | None = None) -> dict[str, Any]:
        data: dict[str, Any] = {"hash": {"algorithm": "sha256", "value": subject_hex}}
        data.update(extra or {})
        entry = json.dumps(
            {"apiVersion": "0.0.1", "kind": "hashedrekord", "spec": {"data": data}}, sort_keys=True
        ).encode()
        return rs.build_mac_rekor_inclusion_bundle(
            rekor_log=log, entry_bytes=entry, log_index=0, tree_size=1
        )

    good_bundle = _bundle(env["release_sha256_hex"])
    tampered = dict(release, release_version=99)
    tampered_env = dict(env, canonical_payload_b64=b64(canonical_json(tampered)))
    return {
        "domain_utf8_escaped": "threadline/broker-release/v1\\x00",
        "now": NOW,
        "roots_doc": roots,
        "release_payload": release,
        "envelope": env,
        "rekor_bundle": good_bundle,
        "release_sha256_hex": env["release_sha256_hex"],
        "negative": [
            {"name": "single_signature_below_threshold", "envelope": one_sig, "expected": "reject"},
            {"name": "tampered_payload_sha_mismatch", "envelope": tampered_env, "expected": "reject"},
            {
                "name": "rekor_subject_is_image_digest_only",
                "rekor_bundle": _bundle(IMAGE_DIGEST.split(":", 1)[1]),
                "expected": "reject",
            },
            {
                "name": "rekor_subject_smuggled_in_extra_field",
                "rekor_bundle": _bundle("00" * 32, {"image_digest": IMAGE_DIGEST, "note": env["release_sha256_hex"]}),
                "expected": "reject",
            },
        ],
    }


def build_vectors() -> dict[str, Any]:
    b_hpke_priv, b_hpke_ikm, b_hpke_pub, b_hpke_priv_raw = _x("broker-hpke")
    b_sign_priv, b_sign_seed, b_sign_pub = _ed("broker-sign")
    t_priv, t_seed, t_pub = _ed("tenant")
    a_priv, a_seed, a_pub = _ed("attacker")
    _, export_ikm, export_pub, _ = _x("client-export")
    eph = HPKE_SUITE.kem.derive_key_pair(hashlib.sha256(b"teebroker-vectors-v1/hpke-ephemeral").digest())

    boot_id = hashlib.sha256(b"teebroker-vectors-v1/boot").hexdigest()
    other_boot = hashlib.sha256(b"teebroker-vectors-v1/other-boot").hexdigest()
    policy_sha = hashlib.sha256(b"teebroker-vectors-v1/policy").hexdigest()
    other_policy = hashlib.sha256(b"teebroker-vectors-v1/other-policy").hexdigest()
    client_nonce = bytes(range(32))

    identity = P.broker_identity_doc(
        boot_id=boot_id,
        hpke_pub_32b=b_hpke_pub,
        sign_pub_32b=b_sign_pub,
        active_policy_sha256=policy_sha,
        active_policy_version=7,
    )
    ident_sha = P.broker_identity_sha256_hex(identity)
    nonces = P.compute_broker_eat_nonces_v2(client_nonce_32b=client_nonce, identity_doc=identity)
    identity_negative = []
    for name, mut, expected in (
        ("cobatch_mode_unknown", {"cobatch_mode": "isolated_v1"}, "reject_schema"),
        ("cobatch_mode_flipped_to_single_tenant", {"cobatch_mode": "single_tenant"}, "eat_nonce_1_mismatch"),
        ("policy_sha_swapped", {"active_policy_sha256": other_policy}, "eat_nonce_1_mismatch"),
        ("extra_cross_tenant_allowed_field", {"cross_tenant_allowed": True}, "reject_schema"),
        ("boot_id_not_64hex", {"boot_id": "brk-123"}, "reject_schema"),
    ):
        doc = dict(identity, **mut)
        identity_negative.append({
            "name": name,
            "identity_doc": doc,
            "identity_sha256": hashlib.sha256(canonical_json(doc)).hexdigest(),
            "expected": expected,
        })

    tenant_id = hashlib.sha256(t_pub).hexdigest()
    challenge_id = "chk-vec-1"
    grant = P.ParkGrantPayload(
        grant_id="grant-vec-1",
        tenant_id=tenant_id,
        job_id="job-vec-1",
        seq=1,
        prev_manifest_hash=None,
        input_manifest_sha256=hashlib.sha256(b"job-vec-1").hexdigest(),
        bundle_keys={"bundle-0": bytes([0x55]) * 32},
        prior_state_key=None,
        client_export_pubkey=export_pub,
        broker_boot_id=boot_id,
        approved_worker_policy_sha256=policy_sha,
        allowed_worker_image_digests=(IMAGE_DIGEST,),
        allowed_worker_weights_hashes=(WEIGHTS_HASH,),
        ttl_seconds=3600,
        max_attempts=1,
        tenant_pub=t_pub,
        broker_identity_sha256=ident_sha,
        cobatch_mode="none",
        cobatch_max_tenants=1,
        challenge_id=challenge_id,
    )
    signed = P.sign_park_grant(grant, t_priv)
    unsigned_doc = P._unsigned_park_grant_doc(signed)
    unsigned_bytes = canonical_json(unsigned_doc)
    aad = P.park_grant_aad(
        grant_id=grant.grant_id,
        broker_boot_id=boot_id,
        broker_identity_sha256=ident_sha,
        challenge_id=challenge_id,
        tenant_id=tenant_id,
        job_id=grant.job_id,
        approved_worker_policy_sha256=policy_sha,
        cobatch=grant.cobatch,
    )
    info = P.park_grant_info(broker_identity_sha256=ident_sha, approved_worker_policy_sha256=policy_sha)
    sealed = P.seal_park_grant(broker_hpke_pub_32b=b_hpke_pub, aad=aad, payload=signed, _ephemeral_keypair=eph)
    plaintext = P.encode_park_grant_plaintext(signed)

    def _neg(name: str, expected: str, sealed_b: bytes, aad_b: bytes, layer: str) -> dict[str, Any]:
        return {
            "name": name,
            "sealed_b64": b64(sealed_b),
            "aad_b64": b64(aad_b),
            "expected_layer": layer,
            "expected": expected,
        }

    def _seal_variant(g: P.ParkGrantPayload, *, aad_override: bytes | None = None, pt_override: bytes | None = None) -> tuple[bytes, bytes]:
        a = aad_override or P.park_grant_aad(
            grant_id=g.grant_id, broker_boot_id=g.broker_boot_id,
            broker_identity_sha256=g.broker_identity_sha256, challenge_id=g.challenge_id,
            tenant_id=g.tenant_id,
            job_id=g.job_id, approved_worker_policy_sha256=g.approved_worker_policy_sha256,
            cobatch=g.cobatch,
        )
        info_v = P.park_grant_info(
            broker_identity_sha256=g.broker_identity_sha256,
            approved_worker_policy_sha256=g.approved_worker_policy_sha256,
        )
        pt = pt_override if pt_override is not None else P.encode_park_grant_plaintext(g)
        pkr = P.KEMKey.from_pyca_cryptography_key(P._x25519_pub_from_raw(b_hpke_pub))
        enc, ctx = HPKE_SUITE.create_sender_context(pkr, info=info_v, eks=eph)
        return enc + ctx.seal(pt, aad=a), a

    flipped = bytearray(sealed)
    flipped[-1] ^= 1
    # forged tenant: victim tenant_id with attacker pub/signature
    forged_g = replace(signed, tenant_pub=a_pub)
    forged_doc = {**unsigned_doc, "tenant_pub_b64": b64(a_pub)}
    forged_sig = a_priv.sign(P.SIG_DOMAIN_PARK_GRANT_V2 + canonical_json(forged_doc))
    forged_pt = canonical_json({**forged_doc, "tenant_sig_b64": b64(forged_sig)})
    forged_sealed, forged_aad = _seal_variant(forged_g, pt_override=forged_pt)
    # tampered after signing: ttl changed, signature kept
    tamper_doc = {**unsigned_doc, "ttl_seconds": 3601, "tenant_sig_b64": signed.tenant_sig_b64}
    tamper_sealed, tamper_aad = _seal_variant(signed, pt_override=canonical_json(tamper_doc))
    # wrong boot (valid grant otherwise; broker state layer rejects)
    wb = P.sign_park_grant(replace(grant, broker_boot_id=other_boot), t_priv)
    wb_sealed, wb_aad = _seal_variant(wb)
    # wrong policy (aad/info bind other policy; broker rejects before open)
    wp = P.sign_park_grant(replace(grant, approved_worker_policy_sha256=other_policy), t_priv)
    wp_sealed, wp_aad = _seal_variant(wp)
    # unknown cobatch mode, validly tenant-signed and sealed (raw AAD/plaintext)
    cb_unsigned = {**unsigned_doc, "cobatch": {"mode": "isolated_v1", "max_tenants": 1}}
    cb_sig = t_priv.sign(P.SIG_DOMAIN_PARK_GRANT_V2 + canonical_json(cb_unsigned))
    cb_aad_raw = canonical_json({
        "aad_version": P.PARK_AAD_VERSION,
        "approved_worker_policy_sha256": policy_sha,
        "broker_boot_id": boot_id,
        "broker_identity_sha256": ident_sha,
        "challenge_id": challenge_id,
        "cobatch": {"mode": "isolated_v1", "max_tenants": 1},
        "grant_id": grant.grant_id,
        "job_id": grant.job_id,
        "tenant_id": tenant_id,
    })
    cb_sealed, cb_aad = _seal_variant(
        signed, aad_override=cb_aad_raw,
        pt_override=canonical_json({**cb_unsigned, "tenant_sig_b64": b64(cb_sig)}),
    )
    # challenge_id mismatch between signed grant and AAD (replay-binding negative)
    mismatch_cid_aad = P.park_grant_aad(
        grant_id=grant.grant_id, broker_boot_id=boot_id, broker_identity_sha256=ident_sha,
        challenge_id="chk-vec-other", tenant_id=tenant_id, job_id=grant.job_id,
        approved_worker_policy_sha256=policy_sha, cobatch=grant.cobatch,
    )
    mismatch_cid_sealed, mismatch_cid_aad = _seal_variant(signed, aad_override=mismatch_cid_aad)
    # v1-style grant (no schema)
    v1_pt = canonical_json({"grant_id": "g", "tenant_id": "tenant-a", "job_id": "j", "ttl_seconds": 3600, "max_attempts": 1})
    v1_sealed, v1_aad = _seal_variant(signed, pt_override=v1_pt)

    grant_section = {
        "domain_sign_utf8_escaped": "threadline/park-grant-v2\\x00",
        "info_prefix_utf8_escaped": "threadline-broker-park-v2\\x00",
        "tenant": {"seed_hex": t_seed.hex(), "pub_b64": b64(t_pub), "tenant_id": tenant_id},
        "attacker": {"seed_hex": a_seed.hex(), "pub_b64": b64(a_pub)},
        "client_export_pub_b64": b64(export_pub),
        "client_export_ikm_hex": export_ikm.hex(),
        "unsigned_grant": unsigned_doc,
        "canonical_unsigned_b64": b64(unsigned_bytes),
        "tenant_sig_b64": signed.tenant_sig_b64,
        "plaintext_b64": b64(plaintext),
        "grant_digest_sha256": hashlib.sha256(plaintext).hexdigest(),
        "aad_b64": b64(aad),
        "aad_json": aad.decode(),
        "hpke_info_hex": info.hex(),
        "hpke_ephemeral_ikm_hex": hashlib.sha256(b"teebroker-vectors-v1/hpke-ephemeral").digest().hex(),
        "sealed_b64": b64(sealed),
        "expected_bundle_key_hex": (bytes([0x55]) * 32).hex(),
        "negative": [
            _neg("ciphertext_bit_flip", "reject", bytes(flipped), aad, "protocol:open_park_grant"),
            _neg("forged_tenant_pub_with_victim_tenant_id", "reject", forged_sealed, forged_aad, "protocol:open_park_grant"),
            _neg("tampered_ttl_after_tenant_signature", "reject", tamper_sealed, tamper_aad, "protocol:open_park_grant"),
            _neg("v1_style_grant_without_schema", "reject", v1_sealed, v1_aad, "protocol:open_park_grant"),
            _neg("wrong_boot_id", "reject", wb_sealed, wb_aad, "broker:park_grant"),
            _neg("approved_policy_not_active", "reject", wp_sealed, wp_aad, "broker:park_grant"),
            _neg("cobatch_unknown_mode_isolated_v1", "reject", cb_sealed, cb_aad, "protocol:open_park_grant"),
            _neg("aad_challenge_id_mismatch", "reject", mismatch_cid_sealed, mismatch_cid_aad, "protocol:open_park_grant"),
        ],
    }

    # ---- multi-tenant opt-in (shared_tee_v1) grants + consent matrix ------
    def _mk_grant(label: str, cobatch: dict[str, Any]) -> dict[str, Any]:
        tp, tseed, tpub = _ed("tenant-" + label)
        tid = hashlib.sha256(tpub).hexdigest()
        cid = f"chk-vec-{label}"
        gr = P.ParkGrantPayload(
            grant_id=f"grant-{label}", tenant_id=tid, job_id=f"job-{label}", seq=1, prev_manifest_hash=None,
            input_manifest_sha256=hashlib.sha256(f"job-{label}".encode()).hexdigest(),
            bundle_keys={"bundle-0": hashlib.sha256(label.encode()).digest()}, prior_state_key=None,
            client_export_pubkey=export_pub, broker_boot_id=boot_id, approved_worker_policy_sha256=policy_sha,
            allowed_worker_image_digests=(IMAGE_DIGEST,), allowed_worker_weights_hashes=(WEIGHTS_HASH,),
            ttl_seconds=3600, max_attempts=1, tenant_pub=tpub, broker_identity_sha256=ident_sha,
            cobatch_mode=cobatch["mode"], cobatch_max_tenants=cobatch["max_tenants"],
            challenge_id=cid,
        )
        sg = P.sign_park_grant(gr, tp)
        ad = P.park_grant_aad(
            grant_id=gr.grant_id, broker_boot_id=boot_id, broker_identity_sha256=ident_sha,
            challenge_id=cid, tenant_id=tid, job_id=gr.job_id,
            approved_worker_policy_sha256=policy_sha, cobatch=cobatch,
        )
        sl = P.seal_park_grant(broker_hpke_pub_32b=b_hpke_pub, aad=ad, payload=sg, _ephemeral_keypair=eph)
        return {
            "label": label, "tenant_seed_hex": tseed.hex(), "tenant_pub_b64": b64(tpub), "tenant_id": tid,
            "grant_id": gr.grant_id, "job_id": gr.job_id, "challenge_id": cid, "cobatch": cobatch,
            "bundle_key_hex": hashlib.sha256(label.encode()).digest().hex(),
            "tenant_sig_b64": sg.tenant_sig_b64, "plaintext_b64": b64(P.encode_park_grant_plaintext(sg)),
            "aad_b64": b64(ad), "sealed_b64": b64(sl),
        }

    shared16 = {"mode": "shared_tee_v1", "max_tenants": 16}
    cb_grants = {
        "tenant_a_shared": _mk_grant("tenant-a", shared16),
        "tenant_b_shared": _mk_grant("tenant-b", shared16),
        "tenant_c_none": _mk_grant("tenant-c", {"mode": "none", "max_tenants": 1}),
        "tenant_d_shared_max1": _mk_grant("tenant-d", {"mode": "shared_tee_v1", "max_tenants": 1}),
    }
    consent_cases = [
        {"name": "two_tenants_both_shared_ok", "jobs": ["tenant_a_shared", "tenant_b_shared"], "expected_http": 200, "n_tenants": 2,
         "isolation_profile": P.ISOLATION_PROFILE_SHARED_TEE},
        {"name": "mixed_none_and_shared_409", "jobs": ["tenant_a_shared", "tenant_c_none"], "expected_http": 409},
        {"name": "exceeds_min_max_tenants_409", "jobs": ["tenant_a_shared", "tenant_d_shared_max1"], "expected_http": 409},
    ]

    # ---- release receipt v2 + Merkle ------------------------------------
    jobs = [
        {"job_id": f"job-vec-{i}", "grant_id": f"grant-vec-{i}", "grant_digest": hashlib.sha256(f"gd{i}".encode()).hexdigest(),
         "released_envelope_sha256": hashlib.sha256(f"env{i}".encode()).hexdigest()}
        for i in (1, 2, 3)
    ]
    leaf_docs = [
        P.batch_leaf_doc(job_id=j["job_id"], tenant_id=tenant_id, grant_id=j["grant_id"],
                         grant_digest=j["grant_digest"], released_envelope_sha256=j["released_envelope_sha256"])
        for j in jobs
    ]
    leaf_hashes = [P.batch_leaf_hash(d) for d in leaf_docs]
    root = P.batch_merkle_root(leaf_hashes).hex()
    worker_jwt = "vector.worker.jwt"
    worker_jwt_sha = hashlib.sha256(worker_jwt.encode()).hexdigest()
    broker_nonce = bytes([0x99]) * 32
    wx_pub = _x("worker-x25519")[2]
    we_pub = _ed("worker-ed25519")[2]
    eat = [hashlib.sha256(b"vec-eat-0").hexdigest(), hashlib.sha256(b"vec-eat-1").hexdigest()]
    receipts = []
    for idx, j in enumerate(jobs):
        body = {
            "schema": P.RELEASE_RECEIPT_SCHEMA_V2,
            "attempt_id": "att-vec-1",
            "batch_commitment": hashlib.sha256(b"commit").hexdigest(),
            "batch_id": "batch-vec-1",
            "batch_merkle_proof": P.batch_merkle_proof(leaf_hashes, idx),
            "batch_merkle_root": root,
            "broker_boot_id": boot_id,
            "broker_ed25519_pub_b64": b64(b_sign_pub),
            "broker_nonce_b64": b64(broker_nonce),
            "grant_digest": j["grant_digest"],
            "grant_id": j["grant_id"],
            "input_manifest_sha256": hashlib.sha256(j["job_id"].encode()).hexdigest(),
            "isolation_profile": P.ISOLATION_PROFILE_SINGLE_TENANT,
            "job_id": j["job_id"],
            "n_jobs": 3,
            "n_tenants": 1,
            "policy_sha256_hex": policy_sha,
            "prev_manifest_hash": None,
            "released_envelope_sha256": j["released_envelope_sha256"],
            "runtime_manifest_hash": "33" * 32,
            "seq": 1,
            "tenant_id": tenant_id,
            "verified_at_unix": NOW,
            "worker_eat_nonces": eat,
            "worker_ed25519_pub_b64": b64(we_pub),
            "worker_image_digest": IMAGE_DIGEST,
            "worker_jwt_sha256": worker_jwt_sha,
            "worker_weights_hash": WEIGHTS_HASH,
            "worker_x25519_pub_b64": b64(wx_pub),
        }
        sig = P.sign_broker_message(P.SIG_DOMAIN_BATCH_RELEASE_V2, body, b_sign_priv)
        P.verify_release_receipt_v2(body, sig, b_sign_pub)
        receipts.append({"receipt": body, "signature_b64": sig})

    # Two-tenant (consented) batch: same builder, n_tenants=2, shared isolation profile.
    two_jobs = [
        (cb_grants["tenant_a_shared"], hashlib.sha256(b"gdA").hexdigest(), hashlib.sha256(b"envA").hexdigest()),
        (cb_grants["tenant_b_shared"], hashlib.sha256(b"gdB").hexdigest(), hashlib.sha256(b"envB").hexdigest()),
    ]
    two_jobs.sort(key=lambda x: x[0]["job_id"])
    two_leaf_docs = [
        P.batch_leaf_doc(job_id=gj["job_id"], tenant_id=gj["tenant_id"], grant_id=gj["grant_id"], grant_digest=gd, released_envelope_sha256=ev)
        for gj, gd, ev in two_jobs
    ]
    two_hashes = [P.batch_leaf_hash(d) for d in two_leaf_docs]
    two_root = P.batch_merkle_root(two_hashes).hex()
    two_receipts = []
    for idx, (gj, gd, ev) in enumerate(two_jobs):
        body = {**receipts[0]["receipt"],
                "batch_merkle_proof": P.batch_merkle_proof(two_hashes, idx), "batch_merkle_root": two_root,
                "grant_digest": gd, "grant_id": gj["grant_id"], "job_id": gj["job_id"], "released_envelope_sha256": ev,
                "input_manifest_sha256": hashlib.sha256(gj["job_id"].encode()).hexdigest(),
                "isolation_profile": P.ISOLATION_PROFILE_SHARED_TEE, "n_jobs": 2, "n_tenants": 2,
                "tenant_id": gj["tenant_id"]}
        sig = P.sign_broker_message(P.SIG_DOMAIN_BATCH_RELEASE_V2, body, b_sign_priv)
        P.verify_release_receipt_v2(body, sig, b_sign_pub)
        two_receipts.append({"receipt": body, "signature_b64": sig})

    r0 = receipts[0]
    bad_tenant = {**r0["receipt"], "tenant_id": hashlib.sha256(a_pub).hexdigest()}
    bad_proof_receipt = {**r0["receipt"], "batch_merkle_proof": [{"side": "left", "hash_hex": "00" * 32}]}
    bad_proof_sig = P.sign_broker_message(P.SIG_DOMAIN_BATCH_RELEASE_V2, bad_proof_receipt, b_sign_priv)
    merkle_cases = []
    for n in (1, 2, 3, 5):
        docs = [{"job_id": f"j{i}", "n": n} for i in range(n)]
        hs = [P.batch_leaf_hash(d) for d in docs]
        merkle_cases.append({
            "leaf_docs": docs,
            "leaf_hashes_hex": [h.hex() for h in hs],
            "root_hex": P.batch_merkle_root(hs).hex(),
            "proofs": [P.batch_merkle_proof(hs, i) for i in range(n)],
        })

    release_section = {
        "domain_utf8_escaped": "threadline/broker-release-receipt/v2\\x00",
        "leaf_prefix_utf8_escaped": "tl-batch-leaf-v1\\x00",
        "node_prefix_utf8_escaped": "tl-batch-node-v1\\x00",
        "worker_jwt": worker_jwt,
        "worker_jwt_sha256": worker_jwt_sha,
        "receipts": receipts,
        "two_tenant_receipts": two_receipts,
        "merkle_cases": merkle_cases,
        "negative": [
            {"name": "forged_tenant_id_in_receipt", "receipt": bad_tenant, "signature_b64": r0["signature_b64"], "expected": "reject"},
            {"name": "bogus_merkle_proof_validly_signed", "receipt": bad_proof_receipt, "signature_b64": bad_proof_sig, "expected": "reject"},
            {"name": "wrong_signature_key", "receipt": r0["receipt"],
             "signature_b64": P.sign_broker_message(P.SIG_DOMAIN_BATCH_RELEASE_V2, r0["receipt"], a_priv), "expected": "reject"},
            {"name": "worker_jwt_sha_mismatch", "worker_jwt": "attacker.jwt", "receipt": r0["receipt"],
             "signature_b64": r0["signature_b64"], "expected": "reject_sha_mismatch"},
        ],
    }

    cobatch_consent = {
        "description": "multi-tenant batch needs attested broker opt_in_shared_tee_v1 AND every grant cobatch.mode=="
                       "shared_tee_v1 with n_tenants <= min(max_tenants); else HTTP 409 with zero state change "
                       "(same rule at reserve and release)",
        "grants": cb_grants,
        "cases": consent_cases,
    }

    return {
        "schema": "tl.teebroker-vectors/v1",
        "notice": "TEST-ONLY deterministic keys; zero real data. Regenerate via key_broker/tests/gen_teebroker_vectors.py",
        "constants": {
            "broker_audience_v2": P.BROKER_AUDIENCE_V2,
            "eat_nonce_challenge_domain": "threadline-gcp-broker-challenge-v2\\x00",
            "eat_nonce_identity_domain": "threadline-gcp-broker-identity-v2\\x00",
            "sig_domain_park_ack": "threadline-broker-park-ack-v1\\x00",
            "max_grant_ttl_seconds": P.MAX_GRANT_TTL_SECONDS,
            "max_broker_batch_jobs": P.MAX_BROKER_BATCH_JOBS,
            "cobatch_mode": P.COBATCH_MODE,
            "isolation_profile_single": P.ISOLATION_PROFILE_SINGLE_TENANT,
            "isolation_profile_shared": P.ISOLATION_PROFILE_SHARED_TEE,
        },
        "keys": {
            "broker_hpke": {"ikm_hex": b_hpke_ikm.hex(), "priv_hex": b_hpke_priv_raw.hex(), "pub_b64": b64(b_hpke_pub)},
            "broker_sign": {"seed_hex": b_sign_seed.hex(), "pub_b64": b64(b_sign_pub)},
        },
        "broker_release_v1": _broker_release_section(),
        "identity_v2": {
            "client_nonce_hex": client_nonce.hex(),
            "identity_doc": identity,
            "identity_canonical_b64": b64(canonical_json(identity)),
            "identity_sha256": ident_sha,
            "eat_nonces": nonces,
            "negative": identity_negative,
        },
        "grant_v2": grant_section,
        "release_receipt_v2": release_section,
        "cobatch_consent": cobatch_consent,
    }


def render() -> str:
    return json.dumps(build_vectors(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def main() -> int:
    FIXTURE_PATH.write_text(render(), encoding="utf-8")
    print(f"wrote {FIXTURE_PATH}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
