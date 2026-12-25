import base64
import json
import time

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

import pytest

from tee.shared.threadline_tee import gcp


PINS = ("sha256:" + "a" * 64, "project", "account")
NONCE = base64.urlsafe_b64encode(bytes(32)).decode()
KEY = bytes(32)


def claims():
    return {
        "aud": gcp.SYNC_AUDIENCE, "iat": 100, "nbf": 100, "exp": 200,
        "hwmodel": "GCP_INTEL_TDX", "swname": "CONFIDENTIAL_SPACE",
        "dbgstat": "disabled-since-boot", "secboot": True, "swversion": ["260400"],
        "eat_nonce": gcp.binding_nonce(NONCE, KEY), "google_service_accounts": ["account"],
        "submods": {
            "container": {"image_digest": PINS[0]},
            "confidential_space": {"support_attributes": ["STABLE"], "monitoring_enabled": {"memory": False}},
            "gce": {"project_id": "project", "zone": "us-central1-a"},
        },
    }


def verify(c):
    gcp.validate_claims(c, NONCE, KEY, gcp.Policy.for_coordinator(*PINS), now=150)


def test_production_profiles(monkeypatch):
    monkeypatch.setenv("THREADLINE_GCP_GPU_CC_FEATURE", "")
    coordinator = gcp.Policy.for_coordinator(*PINS)
    worker = gcp.Policy.for_worker(*PINS, tls_spki=KEY, runtime_manifest_hash="b" * 64, require_gpu=True)
    inference = gcp.Policy.for_inference(*PINS)
    for p in (coordinator, worker, inference):
        assert (p.min_swversion, p.allowed_zone_prefixes, p.allow_debug) == (260400, ("us-",), False)
    assert not coordinator.require_gpu
    assert worker.require_gpu and worker.gpu_cc_feature == "SPT" and worker.audience == gcp.WORKER_AUDIENCE
    assert inference.require_gpu and inference.binding_domain == gcp.INFERENCE_BINDING_DOMAIN
    for overrides in ({"min_swversion": None}, {"allowed_zone_prefixes": ()}):
        with pytest.raises(gcp.AttestationError):
            gcp.Policy.for_coordinator(*PINS, **overrides)
    with pytest.raises(gcp.AttestationError):
        gcp.Policy.for_worker(*PINS, tls_spki=None, runtime_manifest_hash=None, require_gpu=True)
    verify(claims())


@pytest.mark.parametrize("field,value", [("cmd_override", None), ("cmd_override", {}), ("env_override", None), ("env_override", [])])
def test_overrides(field, value):
    c = claims()
    c["submods"]["container"][field] = value
    with pytest.raises(gcp.AttestationError):
        verify(c)


@pytest.mark.parametrize("version", [True, 0, 10**9, "0260400", "２６０４００", "9" * 5000])
def test_version(version):
    c = claims()
    c["swversion"] = [version]
    with pytest.raises(gcp.AttestationError):
        verify(c)


@pytest.mark.parametrize("field,value", [("iat", -1), ("nbf", -1), ("nbf", 200), ("aud", [gcp.SYNC_AUDIENCE])])
def test_dates_and_audience(field, value):
    c = claims()
    c[field] = value
    with pytest.raises(gcp.TimeClaimError):
        verify(c)


def test_posture_precedes_binding():
    c = claims()
    c["eat_nonce"] = "wrong"
    c["submods"]["gce"]["zone"] = "us-invalid!"
    with pytest.raises(gcp.AttestationError, match="zone"):
        verify(c)


@pytest.mark.parametrize("marker", gcp.FAKE_MARKERS)
def test_false_fake_marker(marker):
    c = claims()
    c[marker] = False
    with pytest.raises(gcp.FakeEvidenceError):
        verify(c)


@pytest.mark.parametrize("minimum", [1, 260399, 10**9])
def test_production_minimum_range(minimum):
    with pytest.raises(gcp.AttestationError):
        gcp.Policy.for_coordinator(*PINS, min_swversion=minimum)


@pytest.mark.parametrize("value", [None, [], ["0001"], [True]])
def test_legacy_rejects_malformed_version(value):
    c = claims()
    c["swversion"] = value
    with pytest.raises(gcp.AttestationError):
        gcp.validate_claims(c, NONCE, KEY, gcp.Policy(*PINS), now=150)


def test_legacy_accepts_missing_version_and_empty_overrides():
    c = claims()
    del c["swversion"]
    c["submods"]["container"].update(cmd_override=[], env_override={})
    gcp.validate_claims(c, NONCE, KEY, gcp.Policy(*PINS), now=150)


@pytest.fixture(scope="module")
def signer():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private.public_key()))
    return private, {"keys": [dict(jwk, kid="fixture")]}


@pytest.mark.parametrize("version,zone,accepted", [
    ("260400", "us-central1-a", True),
    ("260399", "us-central1-a", False),
    ("260400", "europe-west4-a", False),
])
def test_signed_token_is_checked_end_to_end(signer, version, zone, accepted):
    private, jwks = signer
    now = int(time.time())
    c = claims()
    c.update(iss=gcp.ISSUER, iat=now, nbf=now, exp=now + 60, swversion=[version])
    c["submods"]["gce"]["zone"] = zone
    token = jwt.encode(c, private, algorithm="RS256", headers={"kid": "fixture"})
    policy = gcp.Policy.for_coordinator(*PINS)
    if accepted:
        gcp.verify_token(token, NONCE, KEY, policy, jwks=jwks)
        with pytest.raises(gcp.AttestationError):
            gcp.verify_token(token, NONCE, bytes([1]) * 32, policy, jwks=jwks)
    else:
        with pytest.raises(gcp.AttestationError):
            gcp.verify_token(token, NONCE, KEY, policy, jwks=jwks)
