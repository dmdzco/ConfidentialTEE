"""Offline, independently signed synthetic v1 release and checkpoint."""
import base64
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

NOW = 1_800_000_000
ROLES = ("coordinator", "worker", "inference")


def packed(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def hexhash(data):
    return hashlib.sha256(data).hexdigest()


def b64(data):
    return base64.b64encode(data).decode()


def make_fixture(*, edit_payload=None, edit_body=None, index=2, size=3):
    release, log, note = (ec.generate_private_key(ec.SECP256R1()) for _ in range(3))
    def spki(key, encoding=serialization.Encoding.DER):
        return key.public_key().public_bytes(encoding, serialization.PublicFormat.SubjectPublicKeyInfo)

    def sign(key, data):
        return key.sign(data, ec.ECDSA(hashes.SHA256()))

    repositories = {r: "registry.example/project/" + r for r in ROLES}
    policy = dict(profile="threadline-cs-v1", project_id="fixture-project",
                  service_accounts={r: r+"@fixture-project.iam.gserviceaccount.com" for r in ROLES},
                  min_swversion=260400, allowed_zone_prefixes=["us-"], worker_gpu="h100-spt",
                  inference_gpu="h100-spt", wif_cel_sha256={r: hexhash(r.encode()) for r in ROLES})
    roots = dict(schema_version="threadline-roots-v1", version=1, valid_from=NOW-100, valid_until=NOW+100,
                 release_spki_der=b64(spki(release)), set_spki_der=b64(spki(log)),
                 checkpoint_spki_der=b64(spki(note)), log_id=hexhash(spki(log)), checkpoint_origin="fixture.example/log",
                 note_signer="fixture.example", note_hint="1234abcd", checkpoint_algorithm="ecdsa-p256-sha256",
                 source_repo="https://source.example/org/project", repositories=repositories, policy=copy.deepcopy(policy))
    roles = {}
    for role in ROLES:
        digest = hexhash(role.encode())
        flags = dict(source_date_epoch=NOW-100, rewrite_timestamp=True, root=False,
                     target="confidential" if role=="inference" else "default",
                     buildkit_image="sha256:"+digest, frontend_image="sha256:"+digest,
                     compression="gzip", compression_level=9, force_compression=True,
                     provenance_inline=False, sbom_inline=False)
        roles[role] = dict(repository=repositories[role], image_digest="sha256:"+digest,
                           media_type="application/vnd.oci.image.manifest.v1+json", platform="linux/amd64",
                           dockerfile_sha256=digest, inputs_tree_sha256=digest, materials_sha256=digest,
                           reproducible_build_flags=flags)
    payload = dict(schema_version="threadline-release-v1", release_id="fixture", sequence=1,
                   valid_from=NOW-5, valid_until=NOW+20, source_repo=roots["source_repo"],
                   git_commit=hashlib.sha1(b"fixture").hexdigest(), roles=roles, policy=policy)
    if edit_payload:
        edit_payload(payload)
    artifact = b"threadline-release-v1\x00" + packed(payload)
    pin = hexhash(artifact)
    signature = sign(release, artifact)
    body = dict(apiVersion="0.0.1", kind="hashedrekord", spec=dict(
        data=dict(hash=dict(algorithm="sha256", value=pin)),
        signature=dict(content=b64(signature), publicKey=dict(content=b64(spki(release, serialization.Encoding.PEM))))))
    if edit_body:
        edit_body(body)
    raw_body = json.dumps(body, indent=1).encode()
    leaves = [hashlib.sha256(b"\0"+(raw_body if i==index else str(i).encode())).digest() for i in range(size)]

    def subtree(nodes):
        if len(nodes)==1:
            return nodes[0]
        k = 1 << ((len(nodes)-1).bit_length()-1)
        return hashlib.sha256(b"\1"+subtree(nodes[:k])+subtree(nodes[k:])).digest()

    def inclusion(nodes, i):
        if len(nodes)==1:
            return []
        k = 1 << ((len(nodes)-1).bit_length()-1)
        if i<k:
            return inclusion(nodes[:k], i)+[subtree(nodes[k:]).hex()]
        return inclusion(nodes[k:], i-k)+[subtree(nodes[:k]).hex()]

    root = subtree(leaves)
    checkpoint = f'{roots["checkpoint_origin"]}\n{size}\n{b64(root)}\n'.encode()
    note_sig = b64(bytes.fromhex(roots["note_hint"])+sign(note, checkpoint))
    evidence = dict(profile="rekor-v1-hashedrekord-p256", log_id=roots["log_id"], log_index=index,
                    integrated_time=NOW-1, canonicalized_body=b64(raw_body),
                    signed_entry_timestamp=b64(sign(log, packed(dict(body=b64(raw_body), integratedTime=NOW-1,
                                                                     logID=roots["log_id"], logIndex=index)))),
                    inclusion_proof=dict(tree_size=size, root_hash=root.hex(), hashes=inclusion(leaves,index)),
                    signed_checkpoint=b64(checkpoint+f'\n— {roots["note_signer"]} {note_sig}\n'.encode()))
    return roots, dict(schema_version="trust-bundle-v1", payload=payload,
                       release_signature=dict(key_id=hexhash(spki(release)), algorithm="ecdsa-p256-sha256",
                                              der=b64(signature)), rekor=evidence), pin


class TrustBundleTests(unittest.TestCase):
    def verify(self, roots, envelope, pin, **kwargs):
        from tee.verify.trust_bundle import load_roots, verify_bundle_file
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path/"roots").write_bytes(packed(roots))
            (path/"bundle").write_bytes(packed(envelope))
            return verify_bundle_file(path/"bundle", load_roots(path/"roots"), pin, now=NOW, **kwargs)

    def test_rfc6962_paths(self):
        for n in (1, 2, 3, 5, 8):
            for i in range(n):
                with self.subTest(n=n,i=i):
                    release = self.verify(*make_fixture(size=n,index=i))
                    self.assertEqual(release.transparency["status"], "included_at_checkpoint")

    def test_invalid_evidence_never_downgrades(self):
        roots, bundle, pin = make_fixture()
        for field, value in (("signed_checkpoint","AAAA"), ("signed_entry_timestamp","AAAA"),
                             ("log_index",1), ("log_id","0"*64), ("canonicalized_body","AAAA")):
            copy_bundle = copy.deepcopy(bundle)
            copy_bundle["rekor"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError) as e:
                self.verify(roots, copy_bundle, pin, transparency="signature-only")
            self.assertEqual(e.exception.code,4)

    def test_signed_body_cannot_substitute_artifact(self):
        for edit in (lambda b:b.update(kind="other"),lambda b:b["spec"]["data"]["hash"].update(value=hexhash(b"x")),
                     lambda b:b["spec"]["signature"].update(content=b64(b"other")),
                     lambda b:b["spec"]["signature"]["publicKey"].update(content=b64(b"unknown")),
                     lambda b:b["spec"].update(extra={})):
            with self.subTest(edit=edit),self.assertRaises(ValueError) as e:
                self.verify(*make_fixture(edit_body=edit))
            self.assertEqual(e.exception.code,4)

    def test_release_restrictions_even_with_valid_signature(self):
        for edit in (lambda p:p.update(sequence=True),lambda p:p.update(valid_until=NOW),
                     lambda p:p["roles"]["worker"]["reproducible_build_flags"].update(root=0),
                     lambda p:p["roles"]["worker"]["reproducible_build_flags"].update(target="confidential"),
                     lambda p:p["policy"].update(worker_gpu="none"), lambda p:p.update(unknown=1),
                     lambda p:p["roles"]["worker"].update(image_digest=p["roles"]["inference"]["image_digest"])):
            with self.subTest(edit=edit),self.assertRaises(ValueError) as e:
                self.verify(*make_fixture(edit_payload=edit))
            self.assertEqual(e.exception.code,3)

    def test_signature_only_requires_explicit_choice(self):
        roots,bundle,pin=make_fixture()
        bundle["rekor"]=None
        with self.assertRaises(ValueError) as e:
            self.verify(roots,bundle,pin)
        self.assertEqual(e.exception.code,4)
        self.assertEqual(self.verify(roots,bundle,pin,transparency="signature-only").transparency,
                         {"status":"signature_only"})

    def test_strict_json_rejections(self):
        from tee.verify.trust_bundle import strict_json
        for raw in (b'{"a":1,"a":2}', b'-0', b'2e1', b'0.1', b'NaN', b'1 2', br'"\udc01"',
                    b'\xef\xbb\xbf{}', b'['*17+b']'*17):
            with self.subTest(raw=raw),self.assertRaises(ValueError):
                strict_json(raw)

    def test_pin_root_and_signature_are_independent(self):
        roots, bundle, pin = make_fixture()
        other, _, _ = make_fixture()
        for selected_roots, selected_bundle, selected_pin in (
            (other, bundle, pin),
            (roots, bundle, hexhash(b"different artifact")),
            ({**roots, "log_id": other["log_id"]}, bundle, pin),
            ({**roots, "valid_until": NOW}, bundle, pin),
            (roots, {**bundle, "release_signature": {**bundle["release_signature"],
                                                     "der": b64(b"not DER")}}, pin),
        ):
            with self.assertRaises(ValueError) as e:
                self.verify(selected_roots, selected_bundle, selected_pin)
            self.assertEqual(e.exception.code, 3)

    def test_checkpoint_framing_and_trusted_signer(self):
        roots, bundle, pin = make_fixture()
        evidence = bundle["rekor"]
        note = base64.b64decode(evidence["signed_checkpoint"])
        text, signature = note.split(b"\n\n")
        for altered in (note.replace(b"\n", b"\r\n"), text + b"\n\n" + signature * 2,
                        note.replace(b"\n3\n", b"\n03\n"), note.replace(b"fixture.example/log", b"other/log"),
                        note.replace(b"fixture.example ", b"unknown.example "), note.rstrip(b"\n"),
                        text + b"\nextension\n\n" + signature):
            with self.subTest(note=altered[:25]), self.assertRaises(ValueError) as e:
                self.verify(roots, {**bundle, "rekor": {**evidence, "signed_checkpoint": b64(altered)}}, pin)
            self.assertEqual(e.exception.code, 4)

    def test_inclusion_rejects_extra_missing_and_mismatched_siblings(self):
        roots, bundle, pin = make_fixture()
        evidence = bundle["rekor"]
        proof = evidence["inclusion_proof"]
        for path in ([], [hexhash(b"unrelated")], proof["hashes"] * 2):
            altered = {**evidence, "inclusion_proof": {**proof, "hashes": path}}
            with self.assertRaises(ValueError) as e:
                self.verify(roots, {**bundle, "rekor": altered}, pin)
            self.assertEqual(e.exception.code, 4)

    def test_missing_packaged_roots_fails_closed(self):
        from tee.verify.trust_bundle import BundleError, load_roots
        with self.assertRaises(BundleError) as e:
            load_roots(None)
        self.assertEqual((e.exception.code, e.exception.reason), (3, "roots_unavailable"))

    def test_published_rekor_checkpoint_interoperability(self):
        # Sigstore's example bundle and public log key. Public test vector only.
        # https://github.com/sigstore/docs/blob/main/content/en/about/bundle.md
        # https://github.com/sigstore/root-signing/blob/main/targets/rekor.pub
        from tee.verify.trust_bundle import load_roots, verify_note

        roots, _, _ = make_fixture()
        roots.update(
            checkpoint_origin="rekor.sigstore.dev - 1193050959916656506",
            note_signer="rekor.sigstore.dev", note_hint="c0d23d6a",
            checkpoint_spki_der=(
                "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwr"
                "kBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw=="
            ),
        )
        root = "nEpjeg/gaT1EOcKQAr3q/XGdnuKzLsf4UhgZrwtTU+8="
        signature = (
            "wNI9ajBEAiA/TrOctVDd1vjn/IrzCU8Fm7mhUlJ2FN739iGpqMomHgIg"
            "RwwqXaijp0RRTgyRxYUsCZ6LFvewTTEyaPmO4vHKqgk="
        )
        checkpoint = (f'{roots["checkpoint_origin"]}\n3775939\n{root}\n\n'
                      f'— rekor.sigstore.dev {signature}\n').encode()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/"roots"
            path.write_bytes(packed(roots))
            verify_note(checkpoint, load_roots(path), 3775939, base64.b64decode(root))

    def test_root_fingerprint_ignores_json_presentation(self):
        from tee.verify.trust_bundle import load_roots
        cfg, _, _ = make_fixture()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "roots"
            path.write_text(json.dumps(cfg, indent=2))
            self.assertEqual(load_roots(path).sha256, hexhash(packed(cfg)))

    def test_release_can_tighten_local_policy(self):
        roots, envelope, pin = make_fixture(edit_payload=lambda p: p["policy"].update(min_swversion=260401))
        roots["policy"].update(allowed_zone_prefixes=["europe-west4-", "us-"], worker_gpu="none")
        self.assertEqual(self.verify(roots, envelope, pin).payload["policy"]["min_swversion"], 260401)
        roots["policy"]["min_swversion"] = 260402
        with self.assertRaises(ValueError) as err:
            self.verify(roots, envelope, pin)
        self.assertEqual(err.exception.reason, "unauthorized_policy")

    def test_signing_and_synthetic_fixture_helpers(self):
        from tee.verify.trust_bundle import BundleError, load_roots, sign_release, synthetic_rekor_fixture
        cfg, previous, _ = make_fixture()
        keys = [ec.generate_private_key(ec.SECP256R1()) for _ in range(3)]
        for field, key in zip(("release_spki_der", "set_spki_der", "checkpoint_spki_der"), keys):
            cfg[field] = b64(key.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
        cfg["log_id"] = hexhash(base64.b64decode(cfg["set_spki_der"]))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "roots"
            path.write_bytes(packed(cfg))
            roots = load_roots(path)
            payload = previous["payload"]
            payload["git_commit"] = "e" * 40
            payload["roles"]["inference"]["materials_sha256"] = "7" * 64
            envelope, pin = sign_release(payload, roots, keys[0], now=NOW)
            self.assertIsNone(envelope["rekor"])
            self.assertEqual(pin, hexhash(b"threadline-release-v1\x00" + packed(payload)))
            envelope["rekor"] = synthetic_rekor_fixture(envelope, roots, keys[1], keys[2], now=NOW)
            self.assertEqual(self.verify(cfg, envelope, pin).transparency["tree_size"], 1)
            for key in (keys[1], None, ec.generate_private_key(ec.SECP384R1())):
                with self.assertRaises(BundleError):
                    sign_release(payload, roots, key, now=NOW)

    def test_roots_cannot_change_after_their_fingerprint_is_recorded(self):
        from tee.verify.trust_bundle import BundleError, load_roots, verify_bundle_file
        cfg, envelope, pin = make_fixture()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input"
            path.write_bytes(packed(cfg))
            roots = load_roots(path)
            roots.config.pop("valid_until")
            path.write_bytes(packed(envelope))
            with self.assertRaises(BundleError):
                verify_bundle_file(path, roots, pin, now=NOW)


def test_signed_version_floor_fits_the_supported_version_width():
    from tee.verify.trust_bundle import BundleError
    import pytest
    with pytest.raises(BundleError) as caught:
        TrustBundleTests().verify(*make_fixture(edit_payload=lambda p: p["policy"].update(min_swversion=10**9)))
    assert caught.value.code == 3
