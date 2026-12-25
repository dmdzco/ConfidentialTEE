"""Reusable client SDK for submitting, parking, polling, verifying, and decrypting TEE batches.

Client workflow (Key-Broker v2):
  1. ``attest_key_broker()`` -> verify the signed ``broker-release-v1`` envelope (+ strict Rekor
     inclusion), then verify the CPU-TDX Key-Broker Confidential Space attestation against pins
     derived ONLY from that release, and bind the attested ``identity_doc`` via ``eat_nonce``.
  2. ``submit_brokered_job()`` -> encrypt input bundles, upload ciphertext, sign a Grant v2 with the
     persistent per-client Ed25519 tenant key (``tenant_id = SHA256(tenant_pub)``), HPKE-seal and
     park it, verify the Ed25519 ``park_ack``.
  3. ``get_job_status()`` -> poll the scheduler until the job completes
  4. ``fetch_and_decrypt_result()`` -> verify the Broker v2 ``release_receipt`` (+ Merkle proof),
     the GPU CC worker OIDC attestation (always required), the Ed25519 manifest signature, and
     decrypt ``ArtifactSchema`` outputs.

There is NO signature-verification bypass: JWKS resolution defaults to Google's Confidential
Space endpoint and tests inject a fake *fetcher* (never a boolean flag).
"""
from __future__ import annotations

import base64
import hashlib
import os
import secrets
import time
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..core.attestation import (
    CONFIDENTIAL_SPACE_ISSUER,
    MAX_ATTESTATION_AGE_SECONDS,
    MAX_CLOCK_SKEW_SECONDS,
    MAX_HEADER_BYTES,
    MAX_TOKEN_BYTES,
    ConfidentialSpaceVerifier,
    JwksFetcher,
    VerifiedReleasePolicy,
    _FAKE_MARKERS,
    _default_cs_jwks_fetcher,
    _parse_swversion,
)
from ..core.contracts import ArtifactSchema
from ..core.crypto import (
    ED25519_KEY_LEN,
    X25519_KEY_LEN,
    AttestationDomainSpec,
    CryptoProtocolError,
    DecryptedOutputs,
    ParkGrantPayload,
    canonical_json,
    compute_broker_eat_nonces_v2,
    decrypt_sealed_outputs,
    generate_x25519_keypair,
    normalize_cobatch,
    park_grant_aad,
    resolve_domain_spec,
    seal_input_bundle,
    seal_park_grant,
    sign_park_grant,
    tenant_id_from_pub,
    validate_broker_identity_doc,
    verify_broker_message,
    verify_broker_release,
    verify_release_receipt_v2,
    verify_rekor_inclusion_bundle,
    _require_id,
    broker_identity_sha256_hex,
)


class TEEClientError(RuntimeError):
    """Fixed-text client SDK failure."""


class TEEParkUnresolved(TEEClientError):
    """Park outcome is unknown; retain the token to explicitly abandon recovery."""

    def __init__(self, recovery_token: str) -> None:
        super().__init__("broker_park acknowledgement unresolved")
        self.recovery_token = recovery_token


@dataclass(frozen=True)
class BrokerPins:
    """Broker trust pins. Derived EXCLUSIVELY from a verified ``broker-release-v1`` envelope."""

    release_version: int
    release_sha256_hex: str
    allowed_image_digests: tuple[str, ...]
    project_id: str
    service_account: str
    min_swversion: int
    cobatch_mode: str
    max_grant_ttl_seconds: int
    min_worker_policy_version: int
    multi_tenant_worker_digests: tuple[str, ...] = ()


@dataclass(frozen=True)
class AttestedBrokerSession:
    challenge_id: str
    broker_boot_id: str
    oidc_jwt: str
    broker_x25519_pub: bytes
    broker_ed25519_pub: bytes
    active_policy_sha256_hex: str
    identity_doc: Mapping[str, Any]
    identity_sha256_hex: str
    pins: BrokerPins


@dataclass(frozen=True)
class SubmittedJobHandle:
    job_id: str
    tenant_id: str
    seq: int
    prev_manifest_hash: str | None
    input_manifest_sha256: str
    grant_id: str
    export_priv: Any
    export_pub: bytes
    broker_ed25519_pub: bytes
    batch_id: str | None = None
    broker_boot_id: str = ""
    broker_identity_sha256: str = ""
    approved_worker_policy_sha256: str = ""
    allowed_worker_image_digests: tuple[str, ...] = ()
    allowed_worker_weights_hashes: tuple[str, ...] = ()
    cobatch_mode: str = "none"
    cobatch_max_tenants: int = 1
    multi_tenant_worker_digests: tuple[str, ...] = ()


def _load_or_create_tenant_key(path: Path) -> Ed25519PrivateKey:
    if path.is_symlink():
        raise TEEClientError("tenant key path must not be a symlink")
    if path.exists():
        seed = path.read_bytes()
        if len(seed) != ED25519_KEY_LEN:
            raise TEEClientError("tenant key file malformed")
        return Ed25519PrivateKey.from_private_bytes(seed)
    from ..core.crypto import ed25519_private_seed

    priv = Ed25519PrivateKey.generate()
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(ed25519_private_seed(priv))
    return priv


class TEEBatchClient:
    """Client SDK for CPU-TDX Key-Broker + Batch Scheduler + GPU CC Batch Supervisor."""

    def __init__(
        self,
        scheduler_url: str,
        *,
        bearer_token: str | None = None,
        scheduler_transport: httpx.BaseTransport | None = None,
        domain_spec: AttestationDomainSpec | str | None = None,
        jwks_fetcher: JwksFetcher | None = None,
        wall_clock: Callable[[], float] = time.time,
        timeout: float = 60.0,
        tenant_key: Ed25519PrivateKey | None = None,
        tenant_key_path: str | Path | None = None,
    ) -> None:
        self._base_url = scheduler_url.rstrip("/")
        self._headers = {"Authorization": f"Bearer {bearer_token}"} if bearer_token else {}
        self._transport = scheduler_transport
        self._domain_spec = resolve_domain_spec(domain_spec)
        # Production JWKS source is Google's Confidential Space endpoint; tests inject a fetcher.
        self._jwks_fetcher: JwksFetcher = jwks_fetcher or _default_cs_jwks_fetcher
        self._wall_clock = wall_clock
        self._timeout = timeout
        if tenant_key is not None and tenant_key_path is not None:
            raise TEEClientError("provide tenant_key or tenant_key_path, not both")
        if tenant_key is not None:
            self._tenant_priv = tenant_key
        elif tenant_key_path is not None:
            self._tenant_priv = _load_or_create_tenant_key(Path(tenant_key_path))
        else:
            self._tenant_priv = Ed25519PrivateKey.generate()
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        self._tenant_pub = self._tenant_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self._tenant_id = tenant_id_from_pub(self._tenant_pub)
        self._submission_lock = threading.Lock()
        self._pending_parks: dict[bytes, tuple[dict[str, Any], SubmittedJobHandle, tuple[Any, ...], str]] = {}
        self._ambiguous_parks: set[bytes] = set()

    @property
    def tenant_id(self) -> str:
        """``SHA256(tenant_pub)`` hex — the ONLY tenant identity this client can assert."""
        return self._tenant_id

    @property
    def tenant_pub(self) -> bytes:
        return self._tenant_pub

    def _client(self) -> httpx.Client:
        kwargs: dict[str, Any] = {
            "base_url": self._base_url,
            "headers": dict(self._headers),
            "timeout": self._timeout,
            "trust_env": False,
            "follow_redirects": False,
        }
        if self._transport is not None:
            kwargs["transport"] = self._transport
        return httpx.Client(**kwargs)

    # -- broker-release-v1 -> pins ------------------------------------------------

    def _verify_broker_release_pins(
        self,
        *,
        roots_doc: Mapping[str, Any],
        envelope: Mapping[str, Any],
        rekor_bundle: Mapping[str, Any],
        stored_min_release_version: int,
    ) -> BrokerPins:
        now = int(self._wall_clock())
        try:
            rel = verify_broker_release(
                roots_doc,
                envelope,
                now=now,
                expected_audience=self._domain_spec.broker_audience_v2,
                stored_min_version=stored_min_release_version,
            )
            verify_rekor_inclusion_bundle(
                roots_doc,
                rekor_bundle,
                expected_sha256_hex=str(envelope["release_sha256_hex"]),
            )
        except (CryptoProtocolError, KeyError, ValueError, TypeError) as exc:
            raise TEEClientError("broker release verification failed") from exc
        return BrokerPins(
            release_version=int(rel["release_version"]),
            release_sha256_hex=str(envelope["release_sha256_hex"]),
            allowed_image_digests=tuple(str(d) for d in rel["allowed_image_digests"]),
            project_id=str(rel["project_id"]),
            service_account=str(rel["service_account"]),
            min_swversion=int(rel["min_swversion"]),
            cobatch_mode=str(rel["cobatch_mode"]),
            max_grant_ttl_seconds=int(rel.get("max_grant_ttl_seconds", 86_400)),
            min_worker_policy_version=int(rel.get("min_worker_policy_version", 1)),
            multi_tenant_worker_digests=tuple(str(d) for d in rel.get("multi_tenant_worker_digests", ())),
        )

    # -- broker OIDC --------------------------------------------------------------

    def _verify_broker_oidc(
        self,
        *,
        oidc_jwt: str,
        expected_nonces: list[str],
        pins: BrokerPins,
    ) -> None:
        if not isinstance(oidc_jwt, str) or not oidc_jwt or len(oidc_jwt) > MAX_TOKEN_BYTES:
            raise TEEClientError("broker JWT size invalid")
        parts = oidc_jwt.split(".")
        if len(parts) != 3 or len(parts[0]) > MAX_HEADER_BYTES:
            raise TEEClientError("broker JWT malformed")
        try:
            header = jwt.get_unverified_header(oidc_jwt)
        except jwt.PyJWTError as exc:
            raise TEEClientError("broker JWT header invalid") from exc
        kid = header.get("kid")
        if header.get("alg") != "RS256" or header.get("crit") is not None or not isinstance(kid, str) or not kid:
            raise TEEClientError("broker JWT header invalid")
        verifier = ConfidentialSpaceVerifier(
            jwks_fetcher=self._jwks_fetcher,
            clock=self._wall_clock,
            domain_spec=self._domain_spec,
        )
        signing_key = verifier._get_key(kid)
        if signing_key is None:
            raise TEEClientError("unknown broker JWKS kid")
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
            raise TEEClientError("broker JWT RS256 signature verification failed") from exc

        if any(m in claims for m in _FAKE_MARKERS):
            raise TEEClientError("broker fake attestation marker present")
        if claims.get("iss") != CONFIDENTIAL_SPACE_ISSUER:
            raise TEEClientError("broker issuer mismatch")
        if claims.get("aud") != self._domain_spec.broker_audience_v2:
            raise TEEClientError("broker audience mismatch")

        now = int(self._wall_clock())
        for fld in ("iat", "exp"):
            if type(claims.get(fld)) is not int or claims[fld] < 0:
                raise TEEClientError("broker attestation integer claim invalid")
        iat, exp = claims["iat"], claims["exp"]
        nbf = claims.get("nbf", iat)
        if type(nbf) is not int or nbf < 0:
            raise TEEClientError("broker attestation integer claim invalid")
        if exp <= now or nbf > now + MAX_CLOCK_SKEW_SECONDS or iat > now + MAX_CLOCK_SKEW_SECONDS:
            raise TEEClientError("broker attestation expired or not yet valid")
        if now - iat > MAX_ATTESTATION_AGE_SECONDS or exp <= max(iat, nbf):
            raise TEEClientError("broker attestation lifetime invalid")

        if claims.get("hwmodel") != "GCP_INTEL_TDX" or claims.get("swname") != "CONFIDENTIAL_SPACE":
            raise TEEClientError("broker must run on GCP_INTEL_TDX Confidential Space")
        if claims.get("dbgstat") != "disabled-since-boot" or claims.get("secboot") is not True:
            raise TEEClientError("broker debug must be disabled with secboot=true")
        try:
            swver = _parse_swversion(claims.get("swversion"))
        except Exception as exc:  # noqa: BLE001 - fixed-text re-raise
            raise TEEClientError("broker swversion invalid") from exc
        if swver < pins.min_swversion:
            raise TEEClientError("broker swversion below release floor")
        if claims.get("eat_nonce") != expected_nonces:
            raise TEEClientError("broker eat_nonce binding mismatch")

        submods = claims.get("submods")
        if not isinstance(submods, dict):
            raise TEEClientError("broker submods missing")
        container = submods.get("container")
        if not isinstance(container, dict):
            raise TEEClientError("broker submods.container missing")
        if container.get("image_digest") not in pins.allowed_image_digests:
            raise TEEClientError("broker image_digest not in broker release")
        if container.get("cmd_override") not in (None, []):
            raise TEEClientError("broker cmd_override must be empty")
        if container.get("env_override") not in (None, {}):
            raise TEEClientError("broker env_override must be empty")
        cs = submods.get("confidential_space")
        if not isinstance(cs, dict):
            raise TEEClientError("broker submods.confidential_space missing")
        attrs = cs.get("support_attributes")
        if not isinstance(attrs, list) or "STABLE" not in attrs:
            raise TEEClientError("broker STABLE support attribute required")
        if any(isinstance(a, str) and "debug" in a.lower() for a in attrs):
            raise TEEClientError("broker DEBUG support attribute forbidden")
        if cs.get("monitoring_enabled") != {"memory": False}:
            raise TEEClientError("broker monitoring_enabled.memory must be false")
        gce = submods.get("gce")
        if not isinstance(gce, dict) or gce.get("project_id") != pins.project_id:
            raise TEEClientError("broker project_id mismatch")
        if claims.get("google_service_accounts") != [pins.service_account]:
            raise TEEClientError("broker service account mismatch")

    def attest_key_broker(
        self,
        *,
        roots_doc: Mapping[str, Any],
        broker_release_envelope: Mapping[str, Any],
        broker_release_rekor_bundle: Mapping[str, Any],
        expected_policy_sha256: str,
        stored_min_release_version: int = 0,
    ) -> AttestedBrokerSession:
        """Challenge and verify the CPU-TDX Key-Broker's Confidential Space attestation.

        ALL pins (image digests, project, service account, min swversion, cobatch mode) come from
        the verified ``broker-release-v1`` envelope; ``expected_policy_sha256`` is the client's
        independently verified worker-policy SHA-256 and must equal the broker's attested
        ``identity_doc.active_policy_sha256`` (defeats broker reboot rollback).
        """
        if not isinstance(expected_policy_sha256, str) or len(expected_policy_sha256) != 64:
            raise TEEClientError("expected_policy_sha256 must be a 64-hex worker policy SHA-256")
        pins = self._verify_broker_release_pins(
            roots_doc=roots_doc,
            envelope=broker_release_envelope,
            rekor_bundle=broker_release_rekor_bundle,
            stored_min_release_version=stored_min_release_version,
        )
        client_nonce = os.urandom(32)
        nonce_b64 = base64.b64encode(client_nonce).decode("ascii")
        with self._client() as client:
            resp = client.get("/v1/broker/attestation", params={"client_nonce_b64": nonce_b64})
        if resp.status_code != 200:
            raise TEEClientError(f"broker attestation failed status={resp.status_code}")
        doc = resp.json()

        try:
            identity = validate_broker_identity_doc(doc.get("identity_doc"))
            expected_nonces = compute_broker_eat_nonces_v2(
                client_nonce_32b=client_nonce, identity_doc=identity
            )
        except CryptoProtocolError as exc:
            raise TEEClientError("broker identity_doc invalid") from exc
        self._verify_broker_oidc(oidc_jwt=doc.get("oidc_jwt"), expected_nonces=expected_nonces, pins=pins)

        if identity["cobatch_mode"] != pins.cobatch_mode:
            raise TEEClientError("broker cobatch_mode does not match broker release")
        if identity["active_policy_sha256"] != expected_policy_sha256:
            raise TEEClientError("broker active_policy_sha256 mismatch")
        if identity["active_policy_version"] < pins.min_worker_policy_version:
            raise TEEClientError("broker active_policy_version below broker release floor")
        if identity["max_grant_ttl_seconds"] > pins.max_grant_ttl_seconds:
            raise TEEClientError("broker max_grant_ttl_seconds exceeds broker release")

        return AttestedBrokerSession(
            challenge_id=str(doc["challenge_id"]),
            broker_boot_id=str(identity["boot_id"]),
            oidc_jwt=str(doc["oidc_jwt"]),
            broker_x25519_pub=base64.b64decode(identity["hpke_pub_b64"]),
            broker_ed25519_pub=base64.b64decode(identity["sign_pub_b64"]),
            active_policy_sha256_hex=str(identity["active_policy_sha256"]),
            identity_doc=dict(identity),
            identity_sha256_hex=broker_identity_sha256_hex(identity),
            pins=pins,
        )

    def submit_brokered_job(
        self, *, bundles: Mapping[str, bytes], broker_session: AttestedBrokerSession,
        allowed_worker_image_digests: Sequence[str], allowed_worker_weights_hashes: Sequence[str],
        seq: int = 1, prev_manifest_hash: str | None = None,
        prior_state_key: bytes | None = None, grant_ttl_seconds: int = 3600,
        cobatch: Mapping[str, Any] | None = None,
    ) -> SubmittedJobHandle:
        # A pending park owns its export key and exact encrypted grant until its outcome is known.
        # Bind recovery to every caller-controlled setting and attested identity, but not the
        # challenge, which legitimately changes on re-attestation of the same broker boot.
        try:
            normalized_cobatch = normalize_cobatch(dict(cobatch) if cobatch is not None else None)
        except CryptoProtocolError as exc:
            raise TEEClientError("cobatch invalid") from exc
        identity = canonical_json({
            "bundles": {k: hashlib.sha256(v).hexdigest() for k, v in sorted(bundles.items())},
            "images": list(allowed_worker_image_digests), "weights": list(allowed_worker_weights_hashes),
            "seq": seq, "prev": prev_manifest_hash,
            "prior": hashlib.sha256(prior_state_key).hexdigest() if prior_state_key is not None else None,
            "ttl": grant_ttl_seconds, "cobatch": normalized_cobatch,
        })
        fingerprint = hashlib.sha256(identity).digest()
        with self._submission_lock:
            binding = (broker_session.broker_boot_id, broker_session.identity_sha256_hex,
                       broker_session.broker_x25519_pub, broker_session.broker_ed25519_pub,
                       broker_session.pins)
            if fingerprint in self._pending_parks:
                if self._pending_parks[fingerprint][2] != binding:
                    raise TEEClientError("pending submission broker identity changed")
                return self._finish_pending_park(fingerprint)
            if len(self._pending_parks) >= 16:
                raise TEEClientError("too many unresolved park acknowledgements")
            return self._submit_brokered_job(
                bundles=bundles, broker_session=broker_session,
                allowed_worker_image_digests=allowed_worker_image_digests,
                allowed_worker_weights_hashes=allowed_worker_weights_hashes, seq=seq,
                prev_manifest_hash=prev_manifest_hash, prior_state_key=prior_state_key,
                grant_ttl_seconds=grant_ttl_seconds, cobatch=cobatch, _fingerprint=fingerprint, _binding=binding,
            )

    def discard_pending_park(self, recovery_token: str) -> None:
        """Forget an unresolved submission after the caller accepts its outcome may be lost.

        This never cancels a server job. Retrying its inputs afterwards creates a fresh job.
        """
        with self._submission_lock:
            for fingerprint, pending in self._pending_parks.items():
                if isinstance(recovery_token, str) and secrets.compare_digest(pending[3], recovery_token):
                    del self._pending_parks[fingerprint]
                    self._ambiguous_parks.discard(fingerprint)
                    return
        raise TEEClientError("unknown recovery token")

    def _finish_pending_park(self, fingerprint: bytes) -> SubmittedJobHandle:
        body, handle, _, token = self._pending_parks[fingerprint]
        with self._client() as client:
            for attempt in range(3):
                try:
                    response = client.post(f"/v1/jobs/{handle.job_id}/broker-park", json=body)
                except httpx.TransportError as exc:
                    self._ambiguous_parks.add(fingerprint)
                    if attempt == 2:
                        raise TEEParkUnresolved(token) from exc
                    time.sleep(0.05 * (2 ** attempt))
                    continue
                if response.status_code in (408, 429) or response.status_code >= 500:
                    self._ambiguous_parks.add(fingerprint)
                    if attempt == 2:
                        raise TEEParkUnresolved(token)
                    time.sleep(0.05 * (2 ** attempt))
                    continue
                if response.status_code != 200:
                    if fingerprint in self._ambiguous_parks:
                        raise TEEParkUnresolved(token)
                    del self._pending_parks[fingerprint]
                    raise TEEClientError(f"broker_park failed status={response.status_code}")
                self._ambiguous_parks.add(fingerprint)
                try:
                    park_doc = response.json()
                    park_ack = park_doc["park_ack"]
                    verify_broker_message(
                        self._domain_spec.sig_domain_park_ack, park_ack["ack"],
                        park_ack["signature_b64"], handle.broker_ed25519_pub,
                    )
                    ack = park_ack["ack"]
                    if (ack.get("grant_id") != handle.grant_id or ack.get("tenant_id") != handle.tenant_id
                        or ack.get("job_id") != handle.job_id or ack.get("broker_boot_id") != handle.broker_boot_id
                        or ack.get("broker_identity_sha256") != handle.broker_identity_sha256
                        or ack.get("approved_worker_policy_sha256") != handle.approved_worker_policy_sha256):
                        raise TEEClientError("park_ack binding mismatch")
                except (CryptoProtocolError, KeyError, TypeError, ValueError, AttributeError, TEEClientError) as exc:
                    raise TEEParkUnresolved(token) from exc
                from dataclasses import replace
                result = replace(handle, batch_id=park_doc.get("batch_id"))
                del self._pending_parks[fingerprint]
                self._ambiguous_parks.discard(fingerprint)
                return result
        raise AssertionError("unreachable")

    def _submit_brokered_job(
        self,
        *,
        bundles: Mapping[str, bytes],
        broker_session: AttestedBrokerSession,
        allowed_worker_image_digests: Sequence[str],
        allowed_worker_weights_hashes: Sequence[str],
        seq: int = 1,
        prev_manifest_hash: str | None = None,
        prior_state_key: bytes | None = None,
        grant_ttl_seconds: int = 3600,
        cobatch: Mapping[str, Any] | None = None,
        _fingerprint: bytes,
        _binding: tuple[Any, ...],
    ) -> SubmittedJobHandle:
        """Encrypt input bundles locally, upload ciphertext, and park a signed single-attempt Grant v2.

        ``tenant_id`` is always ``SHA256(tenant_pub)`` of this client's persistent tenant key; the
        approved worker policy is always the session's attested ``active_policy_sha256``.
        """
        if not bundles:
            raise TEEClientError("bundles must be non-empty")
        pins = broker_session.pins
        try:
            cobatch_doc = normalize_cobatch(dict(cobatch) if cobatch is not None else None)
        except CryptoProtocolError as exc:
            raise TEEClientError("cobatch invalid") from exc
        if cobatch_doc["mode"] != "none" and pins.cobatch_mode == "single_tenant":
            raise TEEClientError("broker release is single_tenant; cobatch consent not accepted")
        if cobatch_doc["mode"] == "shared_tee_v1" and pins.cobatch_mode != "opt_in_shared_tee_v1":
            raise TEEClientError("broker is not opted in to shared_tee_v1 co-batching")
        if cobatch_doc["mode"] == "shared_tee_v1" and not pins.multi_tenant_worker_digests:
            raise TEEClientError("broker release has empty multi_tenant_worker_digests; shared_tee_v1 disabled")
        imgs = tuple(allowed_worker_image_digests)
        if not imgs or not tuple(allowed_worker_weights_hashes):
            raise TEEClientError("allowed worker image digests and weights hashes must be non-empty")
        if grant_ttl_seconds > broker_session.identity_doc["max_grant_ttl_seconds"]:
            raise TEEClientError("grant ttl exceeds broker max_grant_ttl_seconds")
        tenant_id = self._tenant_id
        approved_policy = broker_session.active_policy_sha256_hex

        export_priv, export_pub = generate_x25519_keypair()
        bundle_keys: dict[str, bytes] = {}
        encrypted_blobs: dict[str, tuple[bytes, str]] = {}
        compact_manifest: dict[str, str] = {}

        for bid in sorted(bundles.keys()):
            ct, key_32b = seal_input_bundle(bundles[bid])
            ct_sha = hashlib.sha256(ct).hexdigest()
            bundle_keys[bid] = key_32b
            encrypted_blobs[bid] = (ct, ct_sha)
            compact_manifest[bid] = ct_sha

        input_manifest_sha256 = hashlib.sha256(canonical_json(compact_manifest)).hexdigest()
        client_nonce_b64 = base64.b64encode(os.urandom(32)).decode("ascii")

        with self._client() as client:
            create_resp = client.post(
                "/v1/jobs",
                json={
                    "tenant_id": tenant_id,
                    "seq": seq,
                    "prev_manifest_hash": prev_manifest_hash,
                    "input_manifest_sha256": input_manifest_sha256,
                    "bundle_ids": sorted(bundles.keys()),
                    "client_nonce_b64": client_nonce_b64,
                    "mode": "brokered",
                },
            )
            if create_resp.status_code not in (200, 201):
                raise TEEClientError(f"create_job failed status={create_resp.status_code}")
            job_id = str(create_resp.json()["job_id"])
            try:
                _require_id(job_id, "job_id")
            except CryptoProtocolError as exc:
                raise TEEClientError("invalid job_id returned by scheduler") from exc

            for bid in sorted(encrypted_blobs.keys()):
                ct, ct_sha = encrypted_blobs[bid]
                up_resp = client.put(
                    f"/v1/jobs/{job_id}/bundles/{bid}",
                    headers={"X-Bundle-SHA256": ct_sha},
                    content=ct,
                )
                if up_resp.status_code != 200:
                    raise TEEClientError(f"upload_bundle failed status={up_resp.status_code}")

            grant_id = f"grant-{secrets.token_hex(12)}"
            unsigned = ParkGrantPayload(
                grant_id=grant_id,
                tenant_id=tenant_id,
                job_id=job_id,
                seq=seq,
                prev_manifest_hash=prev_manifest_hash,
                input_manifest_sha256=input_manifest_sha256,
                bundle_keys=bundle_keys,
                prior_state_key=prior_state_key,
                client_export_pubkey=export_pub,
                broker_boot_id=broker_session.broker_boot_id,
                approved_worker_policy_sha256=approved_policy,
                allowed_worker_image_digests=imgs,
                allowed_worker_weights_hashes=tuple(allowed_worker_weights_hashes),
                ttl_seconds=grant_ttl_seconds,
                max_attempts=1,
                tenant_pub=self._tenant_pub,
                broker_identity_sha256=broker_session.identity_sha256_hex,
                cobatch_mode=cobatch_doc["mode"],
                cobatch_max_tenants=cobatch_doc["max_tenants"],
                challenge_id=broker_session.challenge_id,
            )
            grant = sign_park_grant(unsigned, self._tenant_priv)
            aad = park_grant_aad(
                grant_id=grant_id,
                broker_boot_id=broker_session.broker_boot_id,
                broker_identity_sha256=broker_session.identity_sha256_hex,
                challenge_id=broker_session.challenge_id,
                tenant_id=tenant_id,
                job_id=job_id,
                approved_worker_policy_sha256=approved_policy,
                cobatch=cobatch_doc,
            )
            sealed_grant = seal_park_grant(
                broker_hpke_pub_32b=broker_session.broker_x25519_pub,
                aad=aad,
                payload=grant,
            )
            park_body = {
                "grant_id": grant_id,
                "challenge_id": broker_session.challenge_id,
                "sealed_grant_b64": base64.b64encode(sealed_grant).decode("ascii"),
                "aad_json": aad.decode("utf-8"),
            }

        handle = SubmittedJobHandle(
            job_id=job_id, tenant_id=tenant_id, seq=seq, prev_manifest_hash=prev_manifest_hash,
            input_manifest_sha256=input_manifest_sha256, grant_id=grant_id,
            export_priv=export_priv, export_pub=export_pub,
            broker_ed25519_pub=broker_session.broker_ed25519_pub,
            broker_boot_id=broker_session.broker_boot_id,
            broker_identity_sha256=broker_session.identity_sha256_hex,
            approved_worker_policy_sha256=approved_policy,
            allowed_worker_image_digests=imgs,
            allowed_worker_weights_hashes=tuple(allowed_worker_weights_hashes),
            cobatch_mode=cobatch_doc["mode"], cobatch_max_tenants=cobatch_doc["max_tenants"],
            multi_tenant_worker_digests=pins.multi_tenant_worker_digests,
        )
        self._pending_parks[_fingerprint] = (park_body, handle, _binding, secrets.token_urlsafe(32))
        return self._finish_pending_park(_fingerprint)

    def get_job_status(self, job_id: str) -> dict[str, Any]:
        try:
            _require_id(job_id, "job_id")
        except CryptoProtocolError as exc:
            raise TEEClientError("invalid job_id") from exc
        with self._client() as client:
            resp = client.get(f"/v1/jobs/{job_id}/status")
        if resp.status_code != 200:
            raise TEEClientError(f"get_job_status failed status={resp.status_code}")
        return resp.json()

    def fetch_and_decrypt_result(
        self,
        handle: SubmittedJobHandle,
        *,
        schema: ArtifactSchema,
        expected_worker_policy: VerifiedReleasePolicy,
        expected_image_digest: str | None = None,
        expected_weights_hash: str | None = None,
    ) -> DecryptedOutputs:
        """Fetch sealed result, verify Broker v2 receipt + GPU CC attestation + manifest, and decrypt.

        The worker OIDC JWT is ALWAYS required and fully verified (RS256 + every claim) against the
        verified worker policy; there is no opt-out.
        """
        try:
            _require_id(handle.job_id, "job_id")
        except CryptoProtocolError as exc:
            raise TEEClientError("invalid job_id") from exc
        with self._client() as client:
            resp = client.get(f"/v1/jobs/{handle.job_id}/result")
        if resp.status_code != 200:
            raise TEEClientError(f"fetch_result failed status={resp.status_code}")
        res_doc = resp.json()

        receipt_wrap = res_doc.get("release_receipt")
        if not isinstance(receipt_wrap, Mapping):
            raise TEEClientError("missing Broker release_receipt")
        try:
            receipt = receipt_wrap["receipt"]
            verify_release_receipt_v2(receipt, receipt_wrap["signature_b64"], handle.broker_ed25519_pub)
        except (CryptoProtocolError, KeyError, TypeError, ValueError) as exc:
            raise TEEClientError("release_receipt signature or merkle proof invalid") from exc
        if (
            receipt.get("job_id") != handle.job_id
            or receipt.get("tenant_id") != handle.tenant_id
            or receipt.get("grant_id") != handle.grant_id
            or receipt.get("seq") != handle.seq
            or receipt.get("prev_manifest_hash") != handle.prev_manifest_hash
            or receipt.get("input_manifest_sha256") != handle.input_manifest_sha256
            or receipt.get("broker_boot_id") != handle.broker_boot_id
        ):
            raise TEEClientError("release_receipt job binding mismatch")
        if (
            expected_worker_policy.policy_sha256_hex != handle.approved_worker_policy_sha256
            or receipt.get("policy_sha256_hex") != expected_worker_policy.policy_sha256_hex
        ):
            raise TEEClientError("release_receipt policy_sha256_hex mismatch")
        n_jobs, n_tenants = receipt.get("n_jobs"), receipt.get("n_tenants")
        if (
            type(n_jobs) is not int
            or type(n_tenants) is not int
            or not (1 <= n_tenants <= n_jobs)
            or n_tenants > handle.cobatch_max_tenants
            or (handle.cobatch_mode == "none" and n_tenants != 1)
        ):
            raise TEEClientError("release_receipt co-batch consent violation")

        worker_att = res_doc.get("worker_attestation")
        if not isinstance(worker_att, Mapping):
            raise TEEClientError("missing worker_attestation")
        oidc_jwt = worker_att.get("oidc_jwt")
        if not isinstance(oidc_jwt, str) or not oidc_jwt:
            raise TEEClientError("missing worker oidc_jwt")
        if hashlib.sha256(oidc_jwt.encode("utf-8")).hexdigest() != receipt.get("worker_jwt_sha256"):
            raise TEEClientError("worker oidc_jwt does not match receipt worker_jwt_sha256")

        try:
            broker_nonce = base64.b64decode(str(receipt["broker_nonce_b64"]).encode("ascii"), validate=True)
            worker_x_pub = base64.b64decode(str(receipt["worker_x25519_pub_b64"]).encode("ascii"), validate=True)
            worker_ed_pub = base64.b64decode(str(receipt["worker_ed25519_pub_b64"]).encode("ascii"), validate=True)
        except (KeyError, ValueError) as exc:
            raise TEEClientError("release_receipt worker binding fields invalid") from exc
        if len(worker_x_pub) != X25519_KEY_LEN or len(worker_ed_pub) != ED25519_KEY_LEN or len(broker_nonce) != 32:
            raise TEEClientError("release_receipt worker binding fields invalid")
        # The scheduler-relayed attestation fields must agree with the signed receipt.
        for att_key, rcpt_key in (
            ("worker_x25519_pub_b64", "worker_x25519_pub_b64"),
            ("worker_ed25519_pub_b64", "worker_ed25519_pub_b64"),
            ("runtime_manifest_hash_hex", "runtime_manifest_hash"),
        ):
            if att_key in worker_att and worker_att[att_key] != receipt.get(rcpt_key):
                raise TEEClientError("worker_attestation disagrees with release_receipt")

        resolved_image_digest = str(receipt.get("worker_image_digest"))
        resolved_weights_hash = str(receipt.get("worker_weights_hash"))
        if expected_image_digest is not None and expected_image_digest != resolved_image_digest:
            raise TEEClientError("worker image_digest mismatch")
        if expected_weights_hash is not None and expected_weights_hash != resolved_weights_hash:
            raise TEEClientError("worker weights_hash mismatch")
        if resolved_image_digest not in handle.allowed_worker_image_digests:
            raise TEEClientError("worker image_digest not allowed by grant")
        if n_tenants > 1 and resolved_image_digest not in handle.multi_tenant_worker_digests:
            raise TEEClientError("worker image_digest not approved for multi-tenant batches")
        if resolved_weights_hash not in handle.allowed_worker_weights_hashes:
            raise TEEClientError("worker weights_hash not allowed by grant")

        verified_at = receipt.get("verified_at_unix")
        if type(verified_at) is not int or verified_at > int(self._wall_clock()) + MAX_CLOCK_SKEW_SECONDS:
            raise TEEClientError("release_receipt verified_at_unix invalid")
        # Verify the worker JWT as of the Broker-signed release time (iat/exp/nbf windows), so a
        # client fetching hours later still validates the *same* evidence the Broker released on.
        verifier = ConfidentialSpaceVerifier(
            jwks_fetcher=self._jwks_fetcher,
            clock=lambda: float(verified_at),
            domain_spec=self._domain_spec,
        )
        try:
            evidence = verifier.verify_batch_worker(
                oidc_jwt=oidc_jwt,
                policy=expected_worker_policy,
                broker_nonce_32b=broker_nonce,
                broker_boot_id=str(receipt["broker_boot_id"]),
                worker_x25519_pub_32b=worker_x_pub,
                worker_ed25519_pub_32b=worker_ed_pub,
                batch_id=str(receipt["batch_id"]),
                attempt_id=str(receipt["attempt_id"]),
                batch_commitment_hex=str(receipt["batch_commitment"]),
                runtime_manifest_hash_hex=str(receipt["runtime_manifest_hash"]),
                claimed_image_digest=resolved_image_digest,
                claimed_weights_hash=resolved_weights_hash,
            )
        except (ValueError, KeyError) as exc:
            raise TEEClientError(f"worker attestation verification failed: {exc}") from exc
        if (
            evidence.oidc_jwt_sha256 != receipt["worker_jwt_sha256"]
            or list(evidence.eat_nonces) != receipt.get("worker_eat_nonces")
        ):
            raise TEEClientError("worker eat_nonce does not match release_receipt")

        return decrypt_sealed_outputs(
            result_doc=res_doc,
            client_export_priv=handle.export_priv,
            job_id=handle.job_id,
            tenant_id=handle.tenant_id,
            seq=handle.seq,
            prev_manifest_hash=handle.prev_manifest_hash,
            image_digest=resolved_image_digest,
            weights_hash=resolved_weights_hash,
            schema=schema,
            worker_ed25519_pub_32b=worker_ed_pub,
            domain_spec=self._domain_spec,
            expected_input_manifest_sha256=handle.input_manifest_sha256,
            expected_runtime_manifest_sha256=str(receipt["runtime_manifest_hash"]),
        )
