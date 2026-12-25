"""Attestation and release-policy verification primitives for Confidential Space & Rekor."""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Mapping

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

logger = logging.getLogger("tee_platform.attestation")

from .crypto import (
    AttestationDomainSpec,
    CryptoProtocolError,
    DEFAULT_DOMAIN_SPEC,
    compute_batch_worker_eat_nonces,
    verify_rekor_inclusion_bundle,
    verify_threshold_release_policy,
)

CONFIDENTIAL_SPACE_ISSUER = "https://confidentialcomputing.googleapis.com"
CONFIDENTIAL_SPACE_JWKS_URL = (
    "https://www.googleapis.com/service_accounts/v1/metadata/jwk/"
    "signer@confidentialspace-sign.iam.gserviceaccount.com"
)
MIN_CS_SWVERSION = 261100
MAX_TOKEN_BYTES = 65536
MAX_HEADER_BYTES = 4096
MAX_CLOCK_SKEW_SECONDS = 60
MAX_ATTESTATION_AGE_SECONDS = 900

_FAKE_MARKERS = frozenset({
    "x-ms-local-dev-fake",
    "x-nvidia-local-dev-fake",
    "x-google-local-dev-fake",
    "local_dev_fake",
})
_ZONE_RE = re.compile(r"^[a-z]+(?:-[a-z]+)+[0-9]+-[a-z]$")
_INSTANCE_ID_RE = re.compile(r"^[0-9]{1,64}$")

JwksFetcher = Callable[[], dict[str, Any]]


class BrokerAttestationError(ValueError):
    """Fixed-text failure when verifying worker evidence or release policy."""


@dataclass(frozen=True)
class VerifiedReleasePolicy:
    policy_version: int
    issued_at: int
    expires_at: int
    min_swversion: int
    allowed_zone_prefixes: tuple[str, ...]
    project_id: str
    service_account: str
    allowed_image_digests: tuple[str, ...]
    allowed_weights_hashes: tuple[str, ...]
    policy_sha256_hex: str


@dataclass(frozen=True)
class VerifiedBatchWorkerEvidence:
    oidc_jwt_sha256: str
    hwmodel: str
    swname: str
    swversion: int
    zone: str
    image_digest: str
    project_id: str
    service_account: str
    verified_kid: str
    verified_at_unix: int
    eat_nonces: tuple[str, ...]
    instance_id: str


def _default_cs_jwks_fetcher() -> dict[str, Any]:
    with httpx.Client(timeout=10.0, trust_env=False, follow_redirects=False) as client:
        resp = client.get(CONFIDENTIAL_SPACE_JWKS_URL)
        resp.raise_for_status()
        doc = resp.json()
    if not isinstance(doc, dict):
        raise BrokerAttestationError("invalid JWKS response")
    return doc


def _canonical_jwks_keys(doc: Mapping[str, Any]) -> dict[str, Any]:
    """Parse either ``{"keys": [...]}`` JWK Set or GCP PEM-map ``{kid: pem}``."""
    out: dict[str, Any] = {}
    seen_kids: set[str] = set()
    if isinstance(doc.get("keys"), list):
        for entry in doc["keys"]:
            if not isinstance(entry, dict):
                continue
            kid = entry.get("kid")
            if not isinstance(kid, str) or not kid:
                continue
            if kid in seen_kids:
                raise BrokerAttestationError("duplicate kid in JWKS")
            seen_kids.add(kid)
            if entry.get("kty") != "RSA":
                continue
            alg = entry.get("alg")
            if alg is not None and alg != "RS256":
                continue
            use = entry.get("use")
            if use is not None and use != "sig":
                continue
            key = jwt.PyJWK.from_dict(entry).key
            if not isinstance(key, RSAPublicKey) or key.key_size < 2048:
                raise BrokerAttestationError("JWKS RSA key below 2048 bits")
            out[kid] = key
        return out

    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    for kid, val in doc.items():
        if isinstance(kid, str) and kid and isinstance(val, str) and "BEGIN " in val:
            if "BEGIN CERTIFICATE" in val:
                pub = x509.load_pem_x509_certificate(val.encode("ascii")).public_key()
            else:
                pub = load_pem_public_key(val.encode("ascii"))
            if not isinstance(pub, RSAPublicKey) or pub.key_size < 2048:
                raise BrokerAttestationError("JWKS RSA key below 2048 bits")
            out[kid] = pub
    return out


def _check_fake_markers(claims: Mapping[str, Any]) -> None:
    if any(m in claims for m in _FAKE_MARKERS):
        raise BrokerAttestationError("fake attestation marker present")


def _parse_swversion_elem(elem: Any) -> int:
    if type(elem) is int and 0 < elem <= 999_999_999:
        return elem
    if isinstance(elem, str) and re.fullmatch(r"[1-9][0-9]{0,8}", elem):
        return int(elem)
    raise BrokerAttestationError("malformed swversion")


def _parse_swversion(val: Any) -> int:
    if isinstance(val, list):
        if not val:
            raise BrokerAttestationError("malformed swversion")
        parsed = [_parse_swversion_elem(x) for x in val]
        return parsed[0]
    return _parse_swversion_elem(val)


class BrokerPolicyStore:
    """Holds pinned ``roots-v1.json`` and active Rekor-verified worker release policy."""

    def __init__(
        self,
        *,
        roots_doc: dict[str, Any] | None = None,
        initial_signed_policy: dict[str, Any] | None = None,
        initial_rekor_bundle: dict[str, Any] | None = None,
        static_policy: VerifiedReleasePolicy | None = None,
        clock: Callable[[], float] = time.time,
        enforce_rekor: bool = True,
    ) -> None:
        self._clock = clock
        self._enforce_rekor = enforce_rekor
        self._lock = threading.Lock()
        if static_policy is not None:
            self._roots_doc = None
            self._highest_version = static_policy.policy_version
            self._active = static_policy
            return
        if roots_doc is None:
            raise BrokerAttestationError("roots_doc is required")
        self._roots_doc = roots_doc
        self._highest_version = int(roots_doc.get("min_policy_version", 1))
        if initial_signed_policy is None:
            # Roots-only boot: fail closed (no attest/park/reserve/release) until a
            # threshold-signed + Rekor-included policy is pushed via POST /v1/broker/policy.
            self._active = None
            return
        self._active = self._validate_locked(
            initial_signed_policy, initial_rekor_bundle, stored_min=self._highest_version
        )
        self._highest_version = self._active.policy_version

    @classmethod
    def from_static_policy(
        cls,
        policy: VerifiedReleasePolicy,
        *,
        clock: Callable[[], float] = time.time,
    ) -> "BrokerPolicyStore":
        """Construct a policy store from a pre-validated ``VerifiedReleasePolicy``."""
        return cls(static_policy=policy, clock=clock, enforce_rekor=False)

    def _validate_locked(
        self,
        signed_policy: dict[str, Any],
        rekor_bundle: dict[str, Any] | None,
        *,
        stored_min: int,
    ) -> VerifiedReleasePolicy:
        assert self._roots_doc is not None
        now = int(self._clock())
        try:
            raw_policy = verify_threshold_release_policy(
                self._roots_doc,
                signed_policy,
                now=now,
                stored_min_version=stored_min,
            )
        except CryptoProtocolError as exc:
            raise BrokerAttestationError(str(exc)) from exc

        canonical_bytes = base64.b64decode(signed_policy["canonical_payload_b64"])
        policy_sha = hashlib.sha256(canonical_bytes).hexdigest()
        declared_sha = signed_policy.get("policy_sha256_hex")
        if declared_sha is not None and declared_sha != policy_sha:
            raise BrokerAttestationError("policy_sha256_hex mismatch")

        imgs = tuple(str(x) for x in raw_policy["allowed_image_digests"])
        weights = tuple(str(x) for x in raw_policy["allowed_weights_hashes"])
        if not imgs or not weights:
            raise BrokerAttestationError("policy must allow at least one image and weights hash")

        if self._enforce_rekor:
            if rekor_bundle is None:
                raise BrokerAttestationError("rekor_bundle is required")
            # Rekor subject is bound to the policy SHA-256 ONLY (never image digests).
            try:
                verify_rekor_inclusion_bundle(
                    self._roots_doc,
                    rekor_bundle,
                    expected_subject_substring=policy_sha,
                )
            except Exception as exc:
                raise BrokerAttestationError("Rekor inclusion verification failed") from exc

        return VerifiedReleasePolicy(
            policy_version=int(raw_policy["policy_version"]),
            issued_at=int(raw_policy["issued_at"]),
            expires_at=int(raw_policy["expires_at"]),
            min_swversion=max(MIN_CS_SWVERSION, int(raw_policy["min_swversion"])),
            allowed_zone_prefixes=tuple(str(z) for z in raw_policy["allowed_zone_prefixes"]),
            project_id=str(raw_policy["project_id"]),
            service_account=str(raw_policy["service_account"]),
            allowed_image_digests=imgs,
            allowed_weights_hashes=weights,
            policy_sha256_hex=policy_sha,
        )

    @property
    def current(self) -> VerifiedReleasePolicy:
        with self._lock:
            policy = self._active
        if policy is None:
            raise BrokerAttestationError("no active worker release policy (fail closed)")
        now = int(self._clock())
        if policy.expires_at <= now:
            raise BrokerAttestationError("active worker release policy expired")
        return policy

    @property
    def active_or_none(self) -> VerifiedReleasePolicy | None:
        with self._lock:
            policy = self._active
        if policy is None or policy.expires_at <= int(self._clock()):
            return None
        return policy

    def update_policy(
        self,
        *,
        signed_policy: dict[str, Any],
        rekor_bundle: dict[str, Any],
    ) -> VerifiedReleasePolicy:
        if self._roots_doc is None:
            raise BrokerAttestationError("static policy store does not support policy rotation")
        with self._lock:
            candidate = self._validate_locked(
                signed_policy,
                rekor_bundle,
                stored_min=self._highest_version + (0 if self._active is None else 1),
            )
            self._highest_version = candidate.policy_version
            self._active = candidate
            return candidate


def load_policy_from_json_strings(
    roots_json: str,
    signed_policy_json: str,
    rekor_bundle_json: str | None = None,
    *,
    clock: Callable[[], float] = time.time,
    enforce_rekor: bool = True,
) -> BrokerPolicyStore:
    """Construct a ``BrokerPolicyStore`` from serialized trust/policy JSON documents."""
    return BrokerPolicyStore(
        roots_doc=json.loads(roots_json),
        initial_signed_policy=json.loads(signed_policy_json),
        initial_rekor_bundle=(
            json.loads(rekor_bundle_json) if rekor_bundle_json is not None else None
        ),
        clock=clock,
        enforce_rekor=enforce_rekor,
    )


class ConfidentialSpaceVerifier:
    """Verifies GPU CC worker Confidential Space OIDC JWTs inside the Key-Broker."""

    def __init__(
        self,
        *,
        jwks_fetcher: JwksFetcher | None = None,
        clock: Callable[[], float] = time.time,
        cache_ttl_seconds: float = 300.0,
        refresh_cooldown_seconds: float = 10.0,
        domain_spec: AttestationDomainSpec = DEFAULT_DOMAIN_SPEC,
        gpu_cc_feature: str | None = "SPT",
    ) -> None:
        self._fetcher = jwks_fetcher or _default_cs_jwks_fetcher
        self._clock = clock
        self._cache_ttl = cache_ttl_seconds
        self._cooldown = refresh_cooldown_seconds
        self._domain_spec = domain_spec
        self._gpu_cc_feature = gpu_cc_feature
        self._lock = threading.Lock()
        self._keys: dict[str, Any] = {}
        self._fetched_at: float = 0.0

    def _get_key(self, kid: str) -> Any | None:
        now = self._clock()
        with self._lock:
            if not self._keys or (now - self._fetched_at) >= self._cache_ttl:
                self._keys = _canonical_jwks_keys(self._fetcher())
                self._fetched_at = now
            key = self._keys.get(kid)
            if key is None and (now - self._fetched_at) >= self._cooldown:
                self._keys = _canonical_jwks_keys(self._fetcher())
                self._fetched_at = now
                key = self._keys.get(kid)
            return key

    def verify_batch_worker(
        self,
        *,
        oidc_jwt: str,
        policy: VerifiedReleasePolicy,
        broker_nonce_32b: bytes,
        broker_boot_id: str,
        worker_x25519_pub_32b: bytes,
        worker_ed25519_pub_32b: bytes,
        batch_id: str,
        attempt_id: str,
        batch_commitment_hex: str,
        runtime_manifest_hash_hex: str,
        claimed_image_digest: str,
        claimed_weights_hash: str,
    ) -> VerifiedBatchWorkerEvidence:
        if not isinstance(oidc_jwt, str) or not oidc_jwt or len(oidc_jwt) > MAX_TOKEN_BYTES:
            raise BrokerAttestationError("invalid OIDC JWT size")
        parts = oidc_jwt.split(".")
        if len(parts) != 3 or len(parts[0]) > MAX_HEADER_BYTES:
            raise BrokerAttestationError("malformed JWT structure")

        try:
            header = jwt.get_unverified_header(oidc_jwt)
        except jwt.PyJWTError as exc:
            raise BrokerAttestationError("invalid JWT header") from exc
        if header.get("alg") != "RS256" or header.get("crit") is not None:
            raise BrokerAttestationError("JWT header alg/crit rejected")
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise BrokerAttestationError("JWT header kid missing")

        signing_key = self._get_key(kid)
        if signing_key is None:
            raise BrokerAttestationError("unknown JWKS kid")

        try:
            claims = jwt.decode(
                oidc_jwt,
                signing_key,
                algorithms=["RS256"],
                options={
                    "verify_aud": False,
                    "verify_exp": False,
                    "verify_iat": False,
                    "verify_nbf": False,
                    "require": ["exp", "iat", "iss", "aud"],
                },
            )
        except jwt.PyJWTError as exc:
            raise BrokerAttestationError("JWT RS256 signature verification failed") from exc

        _check_fake_markers(claims)
        if claims.get("iss") != CONFIDENTIAL_SPACE_ISSUER:
            raise BrokerAttestationError("issuer mismatch")
        if claims.get("aud") != self._domain_spec.batch_worker_audience:
            raise BrokerAttestationError("audience mismatch")

        now = int(self._clock())
        for fld in ("iat", "exp", "nbf"):
            if type(claims.get(fld)) is not int or claims[fld] < 0:
                raise BrokerAttestationError(f"invalid integer claim {fld}")
        iat = claims["iat"]
        exp = claims["exp"]
        nbf = claims["nbf"]
        if exp <= now or nbf > now + MAX_CLOCK_SKEW_SECONDS or iat > now + MAX_CLOCK_SKEW_SECONDS:
            raise BrokerAttestationError("attestation timestamp out of bounds")
        if now - iat > MAX_ATTESTATION_AGE_SECONDS or exp <= max(iat, nbf):
            raise BrokerAttestationError("attestation expired or malformed lifetime")

        if claims.get("hwmodel") != "GCP_INTEL_TDX":
            raise BrokerAttestationError("hwmodel must be GCP_INTEL_TDX")
        if claims.get("swname") != "CONFIDENTIAL_SPACE":
            raise BrokerAttestationError("swname must be CONFIDENTIAL_SPACE")
        if claims.get("dbgstat") != "disabled-since-boot":
            raise BrokerAttestationError("dbgstat must be disabled-since-boot")
        if claims.get("secboot") is not True:
            raise BrokerAttestationError("secboot must be true")

        swver_num = _parse_swversion(claims.get("swversion"))
        if swver_num < policy.min_swversion:
            raise BrokerAttestationError("swversion below policy floor")

        expected_nonces = compute_batch_worker_eat_nonces(
            broker_nonce_32b=broker_nonce_32b,
            broker_boot_id=broker_boot_id,
            worker_x25519_pub_32b=worker_x25519_pub_32b,
            worker_ed25519_pub_32b=worker_ed25519_pub_32b,
            batch_id=batch_id,
            attempt_id=attempt_id,
            batch_commitment_hex=batch_commitment_hex,
            runtime_manifest_hash_hex=runtime_manifest_hash_hex,
            domain_spec=self._domain_spec,
        )
        raw_nonces = claims.get("eat_nonce")
        if not isinstance(raw_nonces, list) or raw_nonces != expected_nonces:
            raise BrokerAttestationError("eat_nonce binding mismatch")

        submods = claims.get("submods")
        if not isinstance(submods, dict):
            raise BrokerAttestationError("submods missing")

        container = submods.get("container")
        if not isinstance(container, dict):
            raise BrokerAttestationError("submods.container missing")
        img_digest = container.get("image_digest")
        if not isinstance(img_digest, str) or img_digest != claimed_image_digest:
            raise BrokerAttestationError("container image_digest mismatch")
        if img_digest not in policy.allowed_image_digests:
            raise BrokerAttestationError("container image_digest not approved by release policy")
        if claimed_weights_hash not in policy.allowed_weights_hashes:
            raise BrokerAttestationError("weights_hash not approved by release policy")
        if "cmd_override" in container and container["cmd_override"] != []:
            raise BrokerAttestationError("cmd_override must be empty")
        if "env_override" in container and container["env_override"] != {}:
            raise BrokerAttestationError("env_override must be empty")

        # Observe TDX TCB status across top-level claims["tdx"]
        # ("gcp_attester_tcb_status") and nested submods.{intel_tdx,tdx} ("tcb_status").
        for tdx_obj in (claims.get("tdx"), submods.get("intel_tdx"), submods.get("tdx")):
            if not isinstance(tdx_obj, dict):
                continue
            for tcb_key in ("gcp_attester_tcb_status", "tcb_status"):
                tcb_raw = tdx_obj.get(tcb_key)
                if isinstance(tcb_raw, str) and tcb_raw.strip():
                    tcb_norm = tcb_raw.strip().upper().replace("_", "").replace("-", "")
                    if tcb_norm == "REVOKED":
                        raise BrokerAttestationError("TDX TCB status REVOKED")
                    if tcb_norm != "UPTODATE":
                        logger.warning("worker_tdx_tcb_observe status=%s", tcb_raw.strip()[:32])

        cs = submods.get("confidential_space")
        if not isinstance(cs, dict):
            raise BrokerAttestationError("submods.confidential_space missing")
        attrs = cs.get("support_attributes")
        if not isinstance(attrs, list) or "STABLE" not in attrs:
            raise BrokerAttestationError("confidential_space STABLE attribute required")
        if any(isinstance(a, str) and "debug" in a.lower() for a in attrs):
            raise BrokerAttestationError("confidential_space DEBUG attribute forbidden")
        if cs.get("monitoring_enabled") != {"memory": False}:
            raise BrokerAttestationError("monitoring_enabled.memory must be false")

        gce = submods.get("gce")
        if not isinstance(gce, dict):
            raise BrokerAttestationError("submods.gce missing")
        if gce.get("project_id") != policy.project_id:
            raise BrokerAttestationError("project_id mismatch")
        zone = gce.get("zone")
        if not isinstance(zone, str) or not _ZONE_RE.fullmatch(zone):
            raise BrokerAttestationError("invalid gce zone")
        if not any(zone.startswith(prefix) for prefix in policy.allowed_zone_prefixes):
            raise BrokerAttestationError("zone outside allowed prefixes")
        instance_id = gce.get("instance_id")
        if not (isinstance(instance_id, str) and _INSTANCE_ID_RE.fullmatch(instance_id)):
            raise BrokerAttestationError("missing or non-numeric gce instance_id")
        if claims.get("google_service_accounts") != [policy.service_account]:
            raise BrokerAttestationError("worker service account mismatch")

        gpu = submods.get("nvidia_gpu")
        if not isinstance(gpu, dict):
            raise BrokerAttestationError("submods.nvidia_gpu missing")
        if gpu.get("cc_mode") != "ON" or (
            self._gpu_cc_feature is not None and gpu.get("cc_feature") != self._gpu_cc_feature
        ):
            raise BrokerAttestationError("H100 Confidential Computing mode must be ON")
        gpus = gpu.get("gpus")
        if not isinstance(gpus, list) or len(gpus) != 1 or not isinstance(gpus[0], dict):
            raise BrokerAttestationError("exactly one H100 GPU required")
        if gpus[0].get("hwmodel") != "GCP_NVIDIA_H100":
            raise BrokerAttestationError("GPU hwmodel must be GCP_NVIDIA_H100")

        return VerifiedBatchWorkerEvidence(
            oidc_jwt_sha256=hashlib.sha256(oidc_jwt.encode("utf-8")).hexdigest(),
            hwmodel="GCP_INTEL_TDX",
            swname="CONFIDENTIAL_SPACE",
            swversion=swver_num,
            zone=zone,
            image_digest=img_digest,
            project_id=policy.project_id,
            service_account=policy.service_account,
            verified_kid=kid,
            verified_at_unix=now,
            eat_nonces=tuple(expected_nonces),
            instance_id=instance_id,
        )
