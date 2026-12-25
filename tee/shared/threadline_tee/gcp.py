"""Google Confidential Space OIDC evidence. No fake/ADC/ordinary-VM fallback.

Protocol: eat_nonce = hex(SHA256(domain || decoded client nonce || raw X25519
public key)). Both inputs have fixed/validated lengths. Audience separates the
Mac->server and server->GPU roles. The exact token bytes bind HPKE as before.
See tee/infra/gcp/README.md for the provider contracts and live-test gates.

Worker RA-TLS: the extraction worker also binds the
SHA-256 of its boot-time TLS SubjectPublicKeyInfo as a SECOND nonce under
WORKER_TLS_BINDING_DOMAIN, so ``eat_nonce`` is the ordered list
[X25519 binding, TLS binding] and the verifier pins that certificate
(``Policy.tls_spki``). The order is checked exactly, so a token that returns the
nonces in any other order is rejected.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import math
import os
import re
import threading
import time
from dataclasses import dataclass, field

import httpx
import jwt
import requests

ISSUER = "https://confidentialcomputing.googleapis.com"
JWKS_URL = ("https://www.googleapis.com/service_accounts/v1/metadata/jwk/"
            "signer@confidentialspace-sign.iam.gserviceaccount.com")
SOCKET = "/run/container_launcher/teeserver.sock"
SYNC_AUDIENCE = "https://byblio.ai/threadline/attestation/sync/v1"
WORKER_AUDIENCE = "https://byblio.ai/threadline/attestation/worker/v1"
# The shared inference service attests to its callers: the evidence
# binds the caller's nonce to the service's TLS key rather than an X25519 key.
INFERENCE_AUDIENCE = "https://byblio.ai/threadline/attestation/inference/v1"
AUDIENCES = (SYNC_AUDIENCE, WORKER_AUDIENCE, INFERENCE_AUDIENCE)
BINDING_DOMAIN = b"threadline-gcp-attestation-v1\x00"
INFERENCE_BINDING_DOMAIN = b"threadline-gcp-inference-channel-v1\x00"
WORKER_TLS_BINDING_DOMAIN = b"threadline-gcp-worker-tls-v1\x00"
WORKER_MANIFEST_BINDING_DOMAIN = b"threadline-gcp-worker-manifest-v1\x00"
DOMAINS = (
    BINDING_DOMAIN,
    INFERENCE_BINDING_DOMAIN,
    WORKER_TLS_BINDING_DOMAIN,
    WORKER_MANIFEST_BINDING_DOMAIN,
)
DEFAULT_MIN_SWVERSION = 260400
_MAX_SWVERSION = 999_999_999
DEFAULT_ALLOWED_ZONE_PREFIXES = ("us-",)
_ZONE_PREFIX_RE = re.compile(r"^[a-z][a-z0-9-]*-$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
# Launcher limits: Google documents 8-88 bytes per nonce on one page and 10-74
# on another; enforce the stricter pair. A hex digest is 64 bytes.
MAX_NONCES = 6
NONCE_BYTES = (10, 74)
# Proof that the attest caller holds the worker capability, without sending the
# capability itself over the not-yet-verified bootstrap TLS hop (see attest_proof).
WORKER_ATTEST_PROOF_DOMAIN = b"threadline-worker-attest-proof-v2\x00"
ATTEST_PROOF_SKEW_SECONDS = 120      # accepted |worker clock - proof timestamp|
ATTEST_PROOF_MAX_SEEN = 256          # nonces remembered per worker process


class AttestationError(RuntimeError):
    pass


class TimeClaimError(AttestationError):
    pass


class IdentityError(AttestationError):
    pass


class BindingError(AttestationError):
    pass


class MonitoringError(AttestationError):
    pass


class FakeEvidenceError(AttestationError):
    pass


FAKE_MARKERS = ("x-ms-local-dev-fake", "x-nvidia-local-dev-fake", "x-google-local-dev-fake", "local_dev_fake")


def binding_nonce(nonce: str, public_key: bytes, domain: bytes = BINDING_DOMAIN) -> str:
    """``public_key`` is 32 bytes: a raw X25519 key (sync/worker roles) or the
    SHA-256 of a TLS SubjectPublicKeyInfo (inference role, worker TLS binding)."""
    if domain not in DOMAINS:
        raise AttestationError("unsupported binding domain")
    try:
        raw = base64.b64decode(nonce + "=" * (-len(nonce) % 4),
                               altchars=b"-_", validate=True)
    except (ValueError, TypeError) as exc:
        raise BindingError("invalid client nonce") from exc
    if not 16 <= len(raw) <= 64 or len(public_key) != 32:
        raise BindingError("invalid nonce or X25519 key length")
    return hashlib.sha256(domain + raw + public_key).hexdigest()


def check_launcher_nonces(nonces) -> None:
    if (not isinstance(nonces, list) or not 1 <= len(nonces) <= MAX_NONCES
            or any(not isinstance(n, str) or not n.isascii()
                   or not NONCE_BYTES[0] <= len(n) <= NONCE_BYTES[1] for n in nonces)):
        raise AttestationError("launcher nonces outside the documented limits")


def attest_proof(capability: str, nonce: str, timestamp: int) -> str:
    """hex HMAC-SHA256(capability, domain || decimal timestamp || NUL || nonce):
    sent by the coordinator, with the timestamp, in place of the bearer on the
    unverified bootstrap hop. A relay learns a value bound to this one nonce
    and moment, not the capability; AttestProofGuard refuses it a second time."""
    if type(timestamp) is not int or timestamp < 0:
        raise AttestationError("invalid attest proof timestamp")
    message = WORKER_ATTEST_PROOF_DOMAIN + str(timestamp).encode() + b"\x00" + nonce.encode()
    return hmac.new(capability.encode(), message, hashlib.sha256).hexdigest()


class AttestProofGuard:
    """Worker side of attest_proof: a proof is accepted only within
    ``skew`` seconds of its timestamp and only once per nonce. Nonces are
    remembered until their proof would be stale anyway, at most ``capacity``
    at a time; with that many live entries new proofs are refused (fail
    closed) rather than an entry evicted early, which would re-open its
    replay. Only proofs that verify are remembered, so a caller without the
    capability cannot fill the memory."""

    def __init__(self, *, skew: int = ATTEST_PROOF_SKEW_SECONDS,
                 capacity: int = ATTEST_PROOF_MAX_SEEN, clock=time.time):
        self._skew, self._capacity, self._clock = skew, capacity, clock
        self._lock = threading.Lock()
        self._seen: dict[str, int] = {}          # nonce -> last second its proof is fresh

    def __len__(self) -> int:
        with self._lock:
            return len(self._seen)

    def check(self, capability: str, nonce: str, timestamp: str, proof: str) -> bool:
        if (not isinstance(capability, str) or not capability
                or not isinstance(nonce, str) or not 0 < len(nonce) <= 128
                or not isinstance(timestamp, str) or not re.fullmatch(r"[0-9]{1,12}", timestamp)
                or not isinstance(proof, str)):
            return False
        stamp, now = int(timestamp), self._clock()
        if abs(now - stamp) > self._skew:
            return False
        try:
            if not hmac.compare_digest(proof, attest_proof(capability, nonce, stamp)):
                return False
        except (TypeError, UnicodeEncodeError):
            return False
        with self._lock:
            for seen in [n for n, until in self._seen.items() if until < now]:
                del self._seen[seen]
            if nonce in self._seen or len(self._seen) >= self._capacity:
                return False
            self._seen[nonce] = stamp + self._skew
        return True


def request_token(nonce: str, public_key: bytes, audience: str,
                  *, socket_path: str = SOCKET, domain: bytes = BINDING_DOMAIN,
                  tls_spki: bytes | None = None,
                  manifest_hash: bytes | None = None) -> bytes:
    """``tls_spki`` (worker role only): SHA-256 of the worker's TLS SPKI, bound
    as the second nonce under WORKER_TLS_BINDING_DOMAIN.
    ``manifest_hash`` (worker role only): 32-byte raw SHA-256 of the worker's
    runtime manifest, bound as an additional nonce under WORKER_MANIFEST_BINDING_DOMAIN."""
    if audience not in AUDIENCES:
        raise AttestationError("unsupported attestation audience")
    nonces = [binding_nonce(nonce, public_key, domain)]
    if tls_spki is not None:
        if audience != WORKER_AUDIENCE or domain != BINDING_DOMAIN:
            raise AttestationError("TLS key binding is defined for the worker role only")
        nonces.append(binding_nonce(nonce, tls_spki, WORKER_TLS_BINDING_DOMAIN))
    if manifest_hash is not None:
        if audience != WORKER_AUDIENCE or domain != BINDING_DOMAIN:
            raise AttestationError("runtime manifest binding is defined for the worker role only")
        if type(manifest_hash) is not bytes or len(manifest_hash) != 32:
            raise AttestationError("invalid runtime manifest hash length")
        nonces.append(binding_nonce(nonce, manifest_hash, WORKER_MANIFEST_BINDING_DOMAIN))
    check_launcher_nonces(nonces)
    body = {"audience": audience, "token_type": "OIDC", "nonces": nonces}
    try:
        with httpx.Client(transport=httpx.HTTPTransport(uds=socket_path),
                          timeout=30, trust_env=False) as client:
            with client.stream("POST", "http://localhost/v1/token", json=body) as response:
                if response.status_code != 200:
                    raise AttestationError("Confidential Space launcher refused attestation")
                data = bytearray()
                for chunk in response.iter_bytes():
                    data.extend(chunk)
                    if len(data) > 64 * 1024:
                        raise AttestationError("attestation token exceeds size limit")
        token = bytes(data).strip()
        if token.count(b".") != 2:
            raise AttestationError("launcher did not return a compact OIDC token")
        return token
    except httpx.HTTPError as exc:
        # Never include launcher response bodies/tokens in logs or HTTP errors.
        raise AttestationError("Confidential Space launcher unavailable") from exc


def _default_cc_feature() -> str | None:
    """``submods.nvidia_gpu.cc_feature`` required with ``require_gpu``. Google's
    claim reference lists ``cc_mode`` and ``gpus[].hwmodel`` but no
    ``cc_feature``, so it is configurable. Default "SPT"; a baked
    THREADLINE_GCP_GPU_CC_FEATURE changes it for every verifier in the image,
    and an empty value skips this one claim. cc_mode == ON and the H100 device
    model stay mandatory."""
    value = os.environ.get("THREADLINE_GCP_GPU_CC_FEATURE", "SPT")
    return value or None


@dataclass(frozen=True)
class Policy:
    image_digest: str
    project_id: str
    service_account: str
    audience: str = SYNC_AUDIENCE
    require_gpu: bool = False
    max_age: int = 900
    binding_domain: bytes = BINDING_DOMAIN
    # Worker RA-TLS: SHA-256 of the presented certificate's SPKI (32 bytes).
    # Set, eat_nonce must be [X25519 binding, TLS binding] (plus manifest binding when set).
    tls_spki: bytes | None = None
    gpu_cc_feature: str | None = field(default_factory=_default_cc_feature)
    # Worker runtime manifest hash (64 lowercase hex chars): when set, eat_nonce
    # must bind it under WORKER_MANIFEST_BINDING_DOMAIN.
    runtime_manifest_hash: str | None = None
    # Reject Confidential Space DEBUG images unless explicitly enabled for non-prod testing.
    allow_debug: bool = False
    # Minimum Confidential Space OS swversion (swversion[0] >= min_swversion).
    min_swversion: int | None = None
    # Allowed GCE zone prefixes (e.g. ("us-",) or ("us-", "europe-west4-")).
    allowed_zone_prefixes: tuple[str, ...] = ()

    @classmethod
    def for_coordinator(cls, image_digest, project_id, service_account, *,
                        min_swversion=DEFAULT_MIN_SWVERSION,
                        allowed_zone_prefixes=DEFAULT_ALLOWED_ZONE_PREFIXES):
        return cls._production(image_digest, project_id, service_account, SYNC_AUDIENCE,
                               False, min_swversion, allowed_zone_prefixes)

    @classmethod
    def for_worker(cls, image_digest, project_id, service_account, *, tls_spki,
                   runtime_manifest_hash, require_gpu=True, min_swversion=DEFAULT_MIN_SWVERSION,
                   allowed_zone_prefixes=DEFAULT_ALLOWED_ZONE_PREFIXES):
        if tls_spki is None or runtime_manifest_hash is None:
            raise AttestationError("production worker requires TLS and manifest bindings")
        return cls._production(image_digest, project_id, service_account, WORKER_AUDIENCE,
                               require_gpu, min_swversion, allowed_zone_prefixes,
                               tls_spki=tls_spki, runtime_manifest_hash=runtime_manifest_hash)

    @classmethod
    def for_inference(cls, image_digest, project_id, service_account, *,
                      min_swversion=DEFAULT_MIN_SWVERSION,
                      allowed_zone_prefixes=DEFAULT_ALLOWED_ZONE_PREFIXES):
        return cls._production(image_digest, project_id, service_account, INFERENCE_AUDIENCE,
                               True, min_swversion, allowed_zone_prefixes,
                               binding_domain=INFERENCE_BINDING_DOMAIN)

    @classmethod
    def _production(cls, image_digest, project_id, service_account, audience, require_gpu,
                    min_swversion, allowed_zone_prefixes, **bindings):
        if (type(min_swversion) is not int
                or not DEFAULT_MIN_SWVERSION <= min_swversion <= _MAX_SWVERSION
                or not allowed_zone_prefixes or type(require_gpu) is not bool):
            raise AttestationError("production policy requires a version floor, zone prefixes and GPU policy")
        policy = cls(image_digest, project_id, service_account, audience=audience,
                     require_gpu=require_gpu, min_swversion=min_swversion,
                     allowed_zone_prefixes=allowed_zone_prefixes, gpu_cc_feature="SPT",
                     allow_debug=False, **bindings)
        policy.validate()
        return policy

    def validate(self):
        if not isinstance(self.image_digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", self.image_digest):
            raise AttestationError("approved container SHA256 digest required")
        if not all(isinstance(pin, str) and pin for pin in (self.project_id, self.service_account)):
            raise AttestationError("approved project and service account required")
        if self.audience not in AUDIENCES or self.max_age <= 0:
            raise AttestationError("invalid attestation policy")
        if self.binding_domain not in (BINDING_DOMAIN, INFERENCE_BINDING_DOMAIN):
            raise AttestationError("invalid attestation binding domain")
        if (self.audience == INFERENCE_AUDIENCE) != (self.binding_domain == INFERENCE_BINDING_DOMAIN):
            raise AttestationError("inference audience requires the inference binding domain")
        if self.tls_spki is not None and (
                type(self.tls_spki) is not bytes or len(self.tls_spki) != 32
                or self.audience != WORKER_AUDIENCE or self.binding_domain != BINDING_DOMAIN):
            raise AttestationError("TLS key binding requires the worker role and a 32-byte SPKI hash")
        if self.runtime_manifest_hash is not None and (
                not isinstance(self.runtime_manifest_hash, str)
                or not _HEX64_RE.fullmatch(self.runtime_manifest_hash)
                or self.audience != WORKER_AUDIENCE or self.binding_domain != BINDING_DOMAIN):
            raise AttestationError("runtime manifest binding requires the worker role and a 64-hex hash")
        if self.gpu_cc_feature is not None and (
                not isinstance(self.gpu_cc_feature, str) or not self.gpu_cc_feature):
            raise AttestationError("invalid confidential GPU feature policy")
        if type(self.allow_debug) is not bool:
            raise AttestationError("allow_debug must be a boolean")
        if self.min_swversion is not None and (
                type(self.min_swversion) is not int or self.min_swversion <= 0):
            raise AttestationError("min_swversion must be a positive integer")
        if (not isinstance(self.allowed_zone_prefixes, tuple)
                or any(not isinstance(z, str) or not _ZONE_PREFIX_RE.fullmatch(z)
                       for z in self.allowed_zone_prefixes)):
            raise AttestationError("allowed_zone_prefixes must be a tuple of lowercase zone prefixes ending in '-'")


def fetch_jwks() -> dict:
    # Never follow token-controlled jku/x5u/iss URLs, redirects, or proxy env vars.
    try:
        with requests.Session() as session:
            session.trust_env = False
            session.max_redirects = 0
            with session.get(JWKS_URL, timeout=15, allow_redirects=False, stream=True) as response:
                if response.status_code != 200:
                    raise AttestationError("Google signing keys unavailable")
                data = bytearray()
                for chunk in response.iter_content(8192):
                    data.extend(chunk)
                    if len(data) > 256 * 1024:
                        raise AttestationError("Google signing key response too large")
        import json
        return json.loads(data)
    except (requests.RequestException, ValueError) as exc:
        raise AttestationError("Google signing keys unavailable") from exc


def verify_token(token: str, nonce: str, public_key: bytes, policy: Policy,
                 *, jwks: dict | None = None, now: float | None = None,
                 clock_skew_seconds: float = 60) -> dict:
    """The injectable JWKS is for offline unit tests; runtime callers never set it."""
    policy.validate()
    if not isinstance(token, str) or len(token) > 64 * 1024:
        raise AttestationError("invalid token size")
    try:
        header = jwt.get_unverified_header(token)
        kid = header.get("kid")
        if header.get("alg") != "RS256" or not isinstance(kid, str) or not kid or header.get("crit"):
            raise AttestationError("unsupported JWT header")
        jwks_doc = fetch_jwks() if jwks is None else jwks
        if not isinstance(jwks_doc, dict) or not isinstance(jwks_doc.get("keys"), list):
            raise AttestationError("invalid signing key set")
        keys = jwks_doc["keys"]
        matched = [key for key in keys if isinstance(key, dict) and key.get("kid") == kid]
        if len(matched) != 1 or matched[0].get("kty") != "RSA":
            raise AttestationError("missing or ambiguous signing key")
        key = matched[0]
        if key.get("alg", "RS256") != "RS256" or key.get("use", "sig") != "sig":
            raise AttestationError("invalid signing key policy")
        claims = jwt.decode(token, jwt.algorithms.RSAAlgorithm.from_jwk(key),
                            algorithms=["RS256"], issuer=ISSUER,
                            options={"verify_aud": False, "verify_exp": False,
                                     "verify_iat": False, "verify_nbf": False})
    except (jwt.PyJWTError, KeyError, TypeError, ValueError, AttributeError) as exc:
        raise AttestationError("invalid Google attestation signature or document") from exc
    validate_claims(claims, nonce, public_key, policy, now=now, clock_skew_seconds=clock_skew_seconds)
    return claims


def validate_claims(c: dict, nonce: str, key: bytes, p: Policy,
                    *, now: float | None = None, clock_skew_seconds: float = 60) -> None:
    """Only use after signature verification. Strict types, fail closed."""
    if (isinstance(clock_skew_seconds, bool)
            or not isinstance(clock_skew_seconds, (int, float))
            or not math.isfinite(clock_skew_seconds)
            or clock_skew_seconds < 0):
        raise TimeClaimError("invalid clock skew tolerance")
    clock = time.time() if now is None else now
    if any(type(c.get(k)) is not int or c[k] < 0 for k in ("iat", "nbf", "exp")):
        raise TimeClaimError("missing or mistyped temporal claims")
    if (c["exp"] <= clock or c["nbf"] > clock + clock_skew_seconds
            or c["iat"] > clock + clock_skew_seconds
            or clock - c["iat"] > p.max_age or c["exp"] <= max(c["iat"], c["nbf"])):
        raise TimeClaimError("stale or invalid token lifetime")
    if c.get("aud") != p.audience:
        raise TimeClaimError("attestation audience mismatch")
    if any(k in c for k in FAKE_MARKERS):
        raise FakeEvidenceError("fake evidence forbidden")
    # Deliberately select TDX for the initial GCP trust policy (CPU and H100).
    if (c.get("hwmodel") != "GCP_INTEL_TDX" or c.get("swname") != "CONFIDENTIAL_SPACE"
            or c.get("dbgstat") != "disabled-since-boot" or c.get("secboot") is not True):
        raise AttestationError("requires production Confidential Space on Intel TDX")
    if "swversion" in c or p.min_swversion is not None:
        swversion = c.get("swversion")
        if not isinstance(swversion, list) or not swversion:
            raise AttestationError("missing Confidential Space swversion claim")
        raw_ver = swversion[0]
        if type(raw_ver) is int and 0 < raw_ver <= _MAX_SWVERSION:
            parsed_ver = raw_ver
        elif isinstance(raw_ver, str) and re.fullmatch(r"[1-9][0-9]{0,8}", raw_ver):
            parsed_ver = int(raw_ver)
        else:
            raise AttestationError("invalid Confidential Space swversion claim")
        if p.min_swversion is not None and parsed_ver < p.min_swversion:
            raise AttestationError("Confidential Space swversion below minimum policy")
    sub = c.get("submods")
    if not isinstance(sub, dict):
        raise AttestationError("missing workload claims")
    container, space, gce = (sub.get(k) for k in ("container", "confidential_space", "gce"))
    if not all(isinstance(v, dict) for v in (container, space, gce)):
        raise AttestationError("missing workload identity")
    if container.get("image_digest") != p.image_digest:
        raise AttestationError("workload image not approved")
    command = container.get("cmd_override", [])
    environment = container.get("env_override", {})
    if type(command) is not list or command or type(environment) is not dict or environment:
        raise AttestationError("runtime argument/environment overrides forbidden")
    attrs = space.get("support_attributes")
    if not isinstance(attrs, list) or not all(isinstance(a, str) for a in attrs) or "STABLE" not in attrs:
        raise AttestationError("stable Confidential Space image required")
    if not p.allow_debug and any(a.upper() == "DEBUG" for a in attrs):
        raise AttestationError("DEBUG Confidential Space image forbidden")
    monitoring = space.get("monitoring_enabled")
    if (not isinstance(monitoring, dict) or set(monitoring) != {"memory"}
            or monitoring["memory"] is not False):
        raise MonitoringError("memory monitoring must be disabled")
    if (gce.get("project_id") != p.project_id
            or c.get("google_service_accounts") != [p.service_account]):
        raise IdentityError("workload project/service account mismatch")
    if p.allowed_zone_prefixes:
        zone = gce.get("zone")
        if (not isinstance(zone, str) or not re.fullmatch(r"[a-z]+(?:-[a-z]+)+[0-9]+-[a-z]", zone)
                or not any(zone.startswith(prefix) and len(zone) > len(prefix)
                           for prefix in p.allowed_zone_prefixes)):
            raise AttestationError("workload GCE zone not in allowed prefixes")
    if p.require_gpu:
        gpu = sub.get("nvidia_gpu")
        if (not isinstance(gpu, dict) or gpu.get("cc_mode") != "ON"
                or (p.gpu_cc_feature is not None and gpu.get("cc_feature") != p.gpu_cc_feature)):
            raise AttestationError("confidential GPU mode required")
        devices = gpu.get("gpus")
        if (not isinstance(devices, list) or len(devices) != 1
                or not isinstance(devices[0], dict)
                or devices[0].get("hwmodel") != "GCP_NVIDIA_H100"):
            raise AttestationError("one attested H100 required")
    bound = binding_nonce(nonce, key, p.binding_domain)
    if p.tls_spki is None and p.runtime_manifest_hash is None:
        if c.get("eat_nonce") not in (bound, [bound]):
            raise BindingError("client nonce / encryption key binding mismatch")
    else:
        expected_nonces = [bound]
        if p.tls_spki is not None:
            expected_nonces.append(binding_nonce(nonce, p.tls_spki, WORKER_TLS_BINDING_DOMAIN))
        if p.runtime_manifest_hash is not None:
            expected_nonces.append(binding_nonce(
                nonce, bytes.fromhex(p.runtime_manifest_hash), WORKER_MANIFEST_BINDING_DOMAIN))
        if c.get("eat_nonce") != expected_nonces:
            raise BindingError("client nonce / encryption key / TLS key / manifest binding mismatch")
