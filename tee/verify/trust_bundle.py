"""Offline verifier for the independently pinned Threadline v1 release profile."""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import re
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

PACKAGED_ROOTS = Path(__file__).with_name("roots-v1.json")
MAX_BYTES = 1 << 20
MAX_INT = (1 << 53) - 1
ROLES = ("coordinator", "worker", "inference")
ALGORITHM = "ecdsa-p256-sha256"


class BundleError(ValueError):
    def __init__(self, code: int, reason: str):
        super().__init__(reason)
        self.code = code
        self.reason = reason


def require(condition, reason="invalid_release", code=3):
    if not condition:
        raise BundleError(code, reason)


def _reject_number(token):
    raise ValueError("unsupported JSON number")


def strict_json(raw: bytes, *, max_bytes=MAX_BYTES):
    """Read release-format JSON, which excludes floating-point numbers."""
    return _decode_json(raw, max_bytes, _reject_number)


def claims_json(raw: bytes):
    """Preserve non-integer JWT claim types for the signed claims policy."""
    def finite_float(token):
        require(len(token) <= 64, "invalid_json")
        value = float(token)
        require(math.isfinite(value), "invalid_json")
        return value
    return _decode_json(raw, 65_536, finite_float)


def _decode_json(raw, max_bytes, parse_float):
    def integer(token):
        require(len(token) <= 17 and token != "-0", "invalid_json")
        result = int(token)
        require(abs(result) <= MAX_INT, "invalid_json")
        return result

    def pairs(items):
        result = dict(items)
        require(len(result) == len(items), "invalid_json")
        return result

    def inspect(value, depth):
        if isinstance(value, (dict, list)):
            require(depth <= 16, "invalid_json")
            if isinstance(value, dict):
                for key in value:
                    key.encode("utf-8")
                children = value.values()
            else:
                children = value
            for child in children:
                inspect(child, depth + 1)
        elif isinstance(value, str):
            value.encode("utf-8")

    require(type(max_bytes) is int and isinstance(raw, bytes) and len(raw) <= max_bytes, "invalid_json")
    try:
        result = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_int=integer,
                            parse_float=parse_float, parse_constant=_reject_number)
        inspect(result, 1)
        return result
    except (ValueError, RecursionError) as exc:
        raise BundleError(3, "invalid_json") from exc


def canonical(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True,
                      ensure_ascii=False, allow_nan=False).encode()


def obj(value, keys):
    require(isinstance(value, dict) and set(value) == set(keys.split()))


def string(value, pattern, limit):
    require(isinstance(value, str) and 0 < len(value) <= limit and re.fullmatch(pattern, value, re.ASCII))


def uint(value):
    require(type(value) is int and 0 <= value <= MAX_INT)


def hexdigest(value):
    string(value, r"[a-f0-9]{64}", 64)


def digest(value):
    string(value, r"sha256:[a-f0-9]{64}", 71)
    hexdigest(value[7:])


def decode(value, limit):
    require(isinstance(value, str) and 0 < len(value) <= 4 * ((limit + 2)//3))
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise BundleError(3, "invalid_encoding") from exc
    require(len(raw) <= limit and base64.b64encode(raw).decode() == value)
    return raw


def role_map(value):
    obj(value, " ".join(ROLES))
    return [value[r] for r in ROLES]


def validate_policy(policy):
    obj(policy, "profile project_id service_accounts min_swversion allowed_zone_prefixes worker_gpu inference_gpu wif_cel_sha256")
    require(policy["profile"] == "threadline-cs-v1")
    project = policy["project_id"]
    string(project, r"[a-z][a-z0-9-]{4,28}[a-z0-9]", 30)
    accounts = role_map(policy["service_accounts"])
    for account in accounts:
        string(account, r"[a-z][a-z0-9-]{4,28}[a-z0-9]@" + re.escape(project) + r"\.iam\.gserviceaccount\.com", 128)
    require(len(set(accounts)) == 3)
    uint(policy["min_swversion"])
    require(260400 <= policy["min_swversion"] <= 999_999_999)
    require(policy["allowed_zone_prefixes"] in (["us-"], ["europe-west4-", "us-"]))
    require(policy["worker_gpu"] in ("h100-spt", "none") and policy["inference_gpu"] == "h100-spt")
    for value in role_map(policy["wif_cel_sha256"]):
        hexdigest(value)


def bounded_read(path, limit):
    try:
        with Path(path).open("rb") as stream:
            raw = stream.read(limit + 1)
    except (OSError, TypeError, ValueError) as exc:
        raise BundleError(3, "file_unavailable") from exc
    require(len(raw) <= limit, "file_too_large")
    return raw


@dataclass(frozen=True)
class TrustRoots:
    config: dict
    release_key: ec.EllipticCurvePublicKey
    set_key: ec.EllipticCurvePublicKey
    checkpoint_key: ec.EllipticCurvePublicKey
    sha256: str


def load_roots(path: Path | None) -> TrustRoots:
    if path is None:
        require(PACKAGED_ROOTS.is_file(), "roots_unavailable")
        path = PACKAGED_ROOTS
    raw = bounded_read(path, MAX_BYTES)
    try:
        cfg = strict_json(raw)
        obj(cfg, "schema_version version valid_from valid_until release_spki_der set_spki_der checkpoint_spki_der log_id checkpoint_origin note_signer note_hint checkpoint_algorithm source_repo repositories policy")
        require(cfg["schema_version"] == "threadline-roots-v1" and cfg["checkpoint_algorithm"] == ALGORITHM)
        for field in ("version", "valid_from", "valid_until"):
            uint(cfg[field])
        require(cfg["version"] > 0 and cfg["valid_from"] < cfg["valid_until"])
        keys = []
        for field in ("release_spki_der", "set_spki_der", "checkpoint_spki_der"):
            der = decode(cfg[field], 512)
            key = serialization.load_der_public_key(der)
            require(isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1))
            require(key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) == der)
            keys.append(key)
        require(hashlib.sha256(decode(cfg["set_spki_der"], 512)).hexdigest() == cfg["log_id"])
        string(cfg["note_hint"], r"[0-9a-f]{8}", 8)
        string(cfg["note_signer"], r"[!-~]+", 200)
        string(cfg["checkpoint_origin"], r"[!-~][ -~]*", 256)
        host = r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
        string(cfg["source_repo"], r"https://"+host+r"(?:/[a-zA-Z0-9_-][a-zA-Z0-9._-]*)+", 512)
        for repo in role_map(cfg["repositories"]):
            string(repo, host+r"(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)+", 255)
        validate_policy(cfg["policy"])
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise BundleError(3, "invalid_roots") from exc
    return TrustRoots(cfg, *keys, sha256=hashlib.sha256(canonical(cfg)).hexdigest())


def validate_image(image, role, repo):
    obj(image, "repository image_digest media_type platform dockerfile_sha256 inputs_tree_sha256 materials_sha256 reproducible_build_flags")
    require(image["repository"] == repo and image["platform"] == "linux/amd64" and
            image["media_type"] == "application/vnd.oci.image.manifest.v1+json")
    digest(image["image_digest"])
    for field in ("dockerfile_sha256", "inputs_tree_sha256", "materials_sha256"):
        hexdigest(image[field])
    flags = image["reproducible_build_flags"]
    obj(flags, "source_date_epoch rewrite_timestamp target root buildkit_image frontend_image compression compression_level force_compression provenance_inline sbom_inline")
    uint(flags["source_date_epoch"])
    for field in ("rewrite_timestamp", "force_compression"):
        require(flags[field] is True)
    for field in ("root", "provenance_inline", "sbom_inline"):
        require(flags[field] is False)
    for field in ("buildkit_image", "frontend_image"):
        digest(flags[field])
    require(flags["target"] == ("confidential" if role == "inference" else "default"))
    uint(flags["compression_level"])
    require(flags["compression"] == "gzip" and flags["compression_level"] == 9)


def validate_payload(payload, cfg, now):
    obj(payload, "schema_version release_id sequence valid_from valid_until source_repo git_commit roles policy")
    require(payload["schema_version"] == "threadline-release-v1" and payload["source_repo"] == cfg["source_repo"])
    string(payload["release_id"], r"[a-z0-9][a-z0-9._-]{0,63}", 64)
    string(payload["git_commit"], r"[a-f0-9]{40}", 40)
    for field in ("sequence", "valid_from", "valid_until"):
        uint(payload[field])
    require(payload["sequence"] >= 1 and payload["valid_from"] <= now < payload["valid_until"], "release_validity")
    validate_policy(payload["policy"])
    policy = payload["policy"]
    local = cfg["policy"]
    for field in ("profile", "project_id", "service_accounts", "inference_gpu", "wif_cel_sha256"):
        require(policy[field] == local[field], "unauthorized_policy")
    require(policy["min_swversion"] >= local["min_swversion"], "unauthorized_policy")
    require(set(policy["allowed_zone_prefixes"]) <= set(local["allowed_zone_prefixes"]), "unauthorized_policy")
    require(policy["worker_gpu"] == "h100-spt" or local["worker_gpu"] == "none", "unauthorized_policy")
    for role, image in zip(ROLES, role_map(payload["roles"])):
        validate_image(image, role, cfg["repositories"][role])
    require(len({image["image_digest"] for image in payload["roles"].values()}) == 3)


def verify_signature(key, signature, data):
    try:
        require(utils.encode_dss_signature(*utils.decode_dss_signature(signature)) == signature)
        key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError) as exc:
        raise BundleError(3, "invalid_signature") from exc


def inclusion(proof, index, body):
    obj(proof, "tree_size root_hash hashes")
    size = proof["tree_size"]
    uint(size)
    require(index < size)
    hexdigest(proof["root_hash"])
    path = proof["hashes"]
    require(isinstance(path, list) and len(path) <= 53)
    node = hashlib.sha256(b"\x00" + body).digest()
    fn, sn = index, size - 1
    for sibling in path:
        hexdigest(sibling)
        require(sn != 0)
        other = bytes.fromhex(sibling)
        if fn & 1 or fn == sn:
            node = hashlib.sha256(b"\x01" + other + node).digest()
            while fn and not fn & 1:
                fn, sn = fn >> 1, sn >> 1
        else:
            node = hashlib.sha256(b"\x01" + node + other).digest()
        fn, sn = fn >> 1, sn >> 1
    require(sn == 0 and node.hex() == proof["root_hash"])
    return node


def verify_note(raw, roots, size, root_hash):
    cfg = roots.config
    text = (cfg["checkpoint_origin"] + "\n" + str(size) + "\n").encode() + base64.b64encode(root_hash) + b"\n"
    require(raw.startswith(text + b"\n") and raw.endswith(b"\n"))
    lines = raw[len(text)+1:-1].decode("utf-8").split("\n")
    matched = False
    for line in lines:
        match = re.fullmatch(r"— ([!-~]{1,200}) ([A-Za-z0-9+/=]+)", line)
        require(match is not None)
        name, encoded = match.groups()
        signature = decode(encoded, 8192)
        require(len(signature) > 4)
        if name == cfg["note_signer"] and signature[:4].hex() == cfg["note_hint"]:
            require(not matched)
            verify_signature(roots.checkpoint_key, signature[4:], text)
            matched = True
    require(matched)


def verify_evidence(evidence, roots, pin, signature):
    obj(evidence, "profile log_id log_index integrated_time canonicalized_body signed_entry_timestamp inclusion_proof signed_checkpoint")
    require(evidence["profile"] == "rekor-v1-hashedrekord-p256" and evidence["log_id"] == roots.config["log_id"])
    uint(evidence["log_index"])
    uint(evidence["integrated_time"])
    raw = decode(evidence["canonicalized_body"], 65536)
    body = strict_json(raw, max_bytes=65536)
    obj(body, "apiVersion kind spec")
    require(body["apiVersion"] == "0.0.1" and body["kind"] == "hashedrekord")
    spec = body["spec"]
    obj(spec, "data signature")
    obj(spec["data"], "hash")
    require(spec["data"]["hash"] == {"algorithm":"sha256", "value":pin})
    sig = spec["signature"]
    obj(sig, "content publicKey")
    obj(sig["publicKey"], "content")
    require(decode(sig["content"], 80) == signature)
    pem = decode(sig["publicKey"]["content"], 1024)
    match = re.fullmatch(rb"-----BEGIN PUBLIC KEY-----\r?\n([A-Za-z0-9+/=\r\n]+)\r?\n-----END PUBLIC KEY-----(?:\r?\n)?", pem)
    require(match is not None)
    encoded_der = b"".join(match[1].splitlines()).decode("ascii")
    require(decode(encoded_der, 512) == decode(roots.config["release_spki_der"], 512))
    signed_entry = dict(body=evidence["canonicalized_body"], integratedTime=evidence["integrated_time"],
                        logID=evidence["log_id"], logIndex=evidence["log_index"])
    verify_signature(roots.set_key, decode(evidence["signed_entry_timestamp"], 80), canonical(signed_entry))
    proof = evidence["inclusion_proof"]
    root_hash = inclusion(proof, evidence["log_index"], raw)
    verify_note(decode(evidence["signed_checkpoint"], 16384), roots, proof["tree_size"], root_hash)
    return dict(status="included_at_checkpoint", log_id=evidence["log_id"], log_index=evidence["log_index"],
                tree_size=proof["tree_size"], checkpoint_root=root_hash.hex())


@dataclass(frozen=True)
class VerifiedRelease:
    payload: dict
    transparency: dict
    roots_sha256: str


def check_root_validity(roots, now):
    uint(now)
    require(isinstance(roots, TrustRoots), "invalid_roots")
    try:
        current_fingerprint = hashlib.sha256(canonical(roots.config)).hexdigest()
    except (ValueError, TypeError, RecursionError) as exc:
        raise BundleError(3, "invalid_roots") from exc
    require(current_fingerprint == roots.sha256, "invalid_roots")
    require(roots.config["valid_from"] <= now < roots.config["valid_until"], "roots_validity")


def release_artifact(payload):
    return b"threadline-release-v1\x00" + canonical(payload)


def encode(raw):
    return base64.b64encode(raw).decode("ascii")


def select_signer(key, public_key):
    require(isinstance(key, ec.EllipticCurvePrivateKey) and isinstance(key.curve, ec.SECP256R1),
            "signer_key_mismatch")
    require(key.public_key().public_numbers() == public_key.public_numbers(), "signer_key_mismatch")


def sign_release(payload: dict, roots: TrustRoots, release_key: ec.EllipticCurvePrivateKey,
                 *, now: int) -> tuple[dict, str]:
    """Validate the release and sign its domain-separated canonical bytes with the pinned key."""
    check_root_validity(roots, now)
    validate_payload(payload, roots.config, now)
    select_signer(release_key, roots.release_key)
    artifact = release_artifact(payload)
    signature = release_key.sign(artifact, ec.ECDSA(hashes.SHA256()))
    key_id = hashlib.sha256(decode(roots.config["release_spki_der"], 512)).hexdigest()
    envelope = {
        "schema_version": "trust-bundle-v1",
        "payload": payload,
        "release_signature": {"algorithm": ALGORITHM, "key_id": key_id, "der": encode(signature)},
        "rekor": None,
    }
    return envelope, hashlib.sha256(artifact).hexdigest()


def synthetic_rekor_fixture(envelope: dict, roots: TrustRoots,
                            set_key: ec.EllipticCurvePrivateKey,
                            checkpoint_key: ec.EllipticCurvePrivateKey, *, now: int) -> dict:
    """Create a one-leaf synthetic log entry with independently supplied test keys."""
    check_root_validity(roots, now)
    cfg = roots.config
    require(cfg["note_signer"].endswith((".example", ".test")), "fixture_signer_required")
    select_signer(set_key, roots.set_key)
    select_signer(checkpoint_key, roots.checkpoint_key)
    obj(envelope, "schema_version payload release_signature rekor")
    require(envelope["schema_version"] == "trust-bundle-v1" and envelope["rekor"] is None)
    payload = envelope["payload"]
    validate_payload(payload, cfg, now)
    artifact = release_artifact(payload)
    signature = verified_release_signature(envelope["release_signature"], roots, artifact)
    pem = roots.release_key.public_bytes(serialization.Encoding.PEM,
                                         serialization.PublicFormat.SubjectPublicKeyInfo)
    body = canonical({
        "apiVersion": "0.0.1",
        "kind": "hashedrekord",
        "spec": {
            "data": {"hash": {"algorithm": "sha256", "value": hashlib.sha256(artifact).hexdigest()}},
            "signature": {"content": encode(signature), "publicKey": {"content": encode(pem)}},
        },
    })
    set_bytes = canonical(dict(body=encode(body), integratedTime=now, logID=cfg["log_id"], logIndex=0))
    root = hashlib.sha256(b"\x00" + body).digest()
    text = f'{cfg["checkpoint_origin"]}\n1\n{encode(root)}\n'.encode()
    note_signature = bytes.fromhex(cfg["note_hint"]) + checkpoint_key.sign(text, ec.ECDSA(hashes.SHA256()))
    note = text + f'\n— {cfg["note_signer"]} {encode(note_signature)}\n'.encode()
    return {
        "profile": "rekor-v1-hashedrekord-p256",
        "log_id": cfg["log_id"],
        "log_index": 0,
        "integrated_time": now,
        "canonicalized_body": encode(body),
        "signed_entry_timestamp": encode(set_key.sign(set_bytes, ec.ECDSA(hashes.SHA256()))),
        "inclusion_proof": {"tree_size": 1, "root_hash": root.hex(), "hashes": []},
        "signed_checkpoint": encode(note),
    }


def verified_release_signature(sig, roots, artifact):
    obj(sig, "key_id algorithm der")
    key_id = hashlib.sha256(decode(roots.config["release_spki_der"], 512)).hexdigest()
    require(sig["algorithm"] == ALGORITHM and sig["key_id"] == key_id, "release_key_mismatch")
    signature = decode(sig["der"], 80)
    verify_signature(roots.release_key, signature, artifact)
    return signature


def verify_bundle_file(path: Path, roots: TrustRoots, release_sha256: str, *,
                       transparency="required", now: int) -> VerifiedRelease:
    require(transparency in ("required", "signature-only"), "unsupported_transparency")
    check_root_validity(roots, now)
    hexdigest(release_sha256)
    envelope = strict_json(bounded_read(path, MAX_BYTES))
    obj(envelope, "schema_version payload release_signature rekor")
    require(envelope["schema_version"] == "trust-bundle-v1")
    payload = envelope["payload"]
    validate_payload(payload, roots.config, now)
    artifact = release_artifact(payload)
    require(hashlib.sha256(artifact).hexdigest() == release_sha256, "release_pin_mismatch")
    signature = verified_release_signature(envelope["release_signature"], roots, artifact)
    if envelope["rekor"] is None:
        require(transparency == "signature-only", "transparency_required", 4)
        observation = {"status":"signature_only"}
    else:
        try:
            observation = verify_evidence(envelope["rekor"], roots, release_sha256, signature)
        except (ValueError, UnsupportedAlgorithm) as exc:
            raise BundleError(4, "invalid_transparency") from exc
    return VerifiedRelease(payload, observation, roots.sha256)
