"""RAM-only state machine for the CPU-TDX Key-Broker.

All key material, nonces, and grant states live strictly in hardware-encrypted
TDX RAM (`PR_SET_DUMPABLE=0`, zero disk persistence). Expirations use monotonic
clocks so host wall-clock tampering cannot bypass TTLs or revive expired grants.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import os
import re
import secrets
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Mapping, Sequence

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gen_perimeter.protocol import (
    ED25519_KEY_LEN,
    X25519_KEY_LEN,
    KeyReleasePayload,
    canonical_json,
    generate_ed25519_keypair,
    generate_x25519_keypair,
    zeroize_bytearray,
)

from .protocol import (
    COBATCH_MODE,
    ROLLING_BROKER_MODE,
    ROLLING_GRANT_MODE,
    ROLLING_MEMBERS,
    ROLLING_SLOTS,
    ISOLATION_PROFILE_SHARED_TEE,
    DEFAULT_BROKER_BATCH_JOBS,
    ISOLATION_PROFILE_SINGLE_TENANT,
    MAX_BROKER_BATCH_JOBS,
    MAX_GRANT_TTL_SECONDS,
    MAX_SUPERSEDING_RELEASES,
    MIN_SHARED_GRANT_TTL_SECONDS,
    MIN_SHARED_REMAINING_TTL_SECONDS,
    RELEASE_BATCH_SCHEMA_V2,
    RELEASE_RECEIPT_SCHEMA_V2,
    SIG_DOMAIN_BATCH_RELEASE_V2,
    SIG_DOMAIN_BATCH_RESERVE,
    SIG_DOMAIN_PARK_ACK,
    VM_MODE_DISPOSABLE,
    VM_MODE_SHARED_POOL,
    VM_MODES,
    KeyBrokerProtocolError,
    ParkGrantPayload,
    batch_leaf_doc,
    batch_leaf_hash,
    batch_merkle_proof,
    batch_merkle_root,
    broker_identity_doc,
    broker_identity_sha256_hex,
    broker_release_aad,
    build_pool_addendum_v1,
    compute_batch_commitment,
    compute_broker_eat_nonces_v2,
    open_park_grant,
    parse_park_grant_aad,
    seal_broker_job_release,
    sign_broker_message,
    sign_challenge_expired_proof,
    sign_pool_addendum_v1,
    validate_worker_pool_state,
    verify_worker_pool_state,
)

_SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
from .verifier import (
    BrokerAttestationError,
    BrokerPolicyStore,
    ConfidentialSpaceVerifier,
    VerifiedReleasePolicy,
)


class BrokerStateError(RuntimeError):
    """Base error for Broker key state transitions."""


class GrantConflictError(BrokerStateError):
    """Conflicting, replayed, unknown, or already-consumed grant."""


class ChallengeExpiredError(GrantConflictError):
    """Raised on 409 challenge_expired with canonical broker-signed expiry proof."""

    def __init__(self, detail: str, *, expired_challenge_proof: dict[str, str]) -> None:
        super().__init__(detail)
        self.expired_challenge_proof = expired_challenge_proof


class BatchConflictError(BrokerStateError):
    """Invalid batch state, conflicting attempt, or incompatible grants."""


class CapacityLimitError(BrokerStateError):
    """RAM quota exceeded (too many parked grants or challenges)."""


@dataclass
class _ChallengeRecord:
    challenge_id: str
    identity_sha256: str
    policy_sha256: str
    created_monotonic: float
    expires_at_unix: int


@dataclass
class _MutableParkedGrant:
    grant: ParkGrantPayload
    grant_digest: str
    envelope_sha256: str
    aad_sha256: str
    challenge_id: str
    created_monotonic: float
    expires_monotonic: float
    # Plaintext key bytes duplicated into zeroizable bytearrays for explicit erasure.
    bundle_key_bufs: dict[str, bytearray] = field(default_factory=dict)
    prior_state_buf: bytearray | None = None
    status: str = "PARKED"  # PARKED | RESERVED | RELEASED
    reserved_batch_id: str | None = None
    reserved_attempt_id: str | None = None
    park_ack: dict[str, Any] = field(default_factory=dict)

    def zeroize(self) -> None:
        for buf in self.bundle_key_bufs.values():
            zeroize_bytearray(buf)
        self.bundle_key_bufs.clear()
        if self.prior_state_buf is not None:
            zeroize_bytearray(self.prior_state_buf)
            self.prior_state_buf = None
        # Also break references in the immutable ParkGrantPayload.
        self.grant = replace(self.grant, bundle_keys={}, prior_state_key=None)

    def materialize_key_release_payload(self) -> KeyReleasePayload:
        return KeyReleasePayload(
            bundle_keys={bid: bytes(buf) for bid, buf in self.bundle_key_bufs.items()},
            prior_state_key=bytes(self.prior_state_buf) if self.prior_state_buf is not None else None,
            client_export_pubkey=self.grant.client_export_pubkey,
            seq=self.grant.seq,
            prev_manifest_hash=self.grant.prev_manifest_hash,
        )


@dataclass
class _BatchReservation:
    batch_id: str
    attempt_id: str
    batch_commitment: str
    broker_nonce_32b: bytes
    grant_ids: list[str]
    policy_sha256_hex: str
    lease_expires_monotonic: float
    reservation_doc: dict[str, Any]
    vm_mode: str = VM_MODE_DISPOSABLE
    requested_job_ids: tuple[str, ...] | None = None
    requested_max_jobs: int = DEFAULT_BROKER_BATCH_JOBS
    created_monotonic: float = 0.0
    identity_sha256: str = ""
    prior_commitments: set[str] = field(default_factory=set)


@dataclass(frozen=True)
class _CachedBatchRelease:
    batch_id: str
    attempt_id: str
    request_digest: str
    response_doc: dict[str, Any]
    expires_monotonic: float


@dataclass
class _BatchStatusRecord:
    batch_id: str
    attempt_id: str
    vm_mode: str
    status: str  # "released" | "cancelled"
    release_count: int
    expires_monotonic: float


@dataclass
class _VmInstanceRecord:
    """Per-GCE-instance RAM-only security ledger for a single broker epoch."""

    instance_id: str
    mode: str  # "disposable" | "shared_pool"
    boot_nonce: str | None
    release_count: int = 0
    last_release_seq: int = -1
    last_batch_id: str | None = None
    generation: int = 0
    gen_tenants: set[str] = field(default_factory=set)
    gen_min_cobatch_max: int | None = None
    released_job_tenants: dict[str, str] = field(default_factory=dict)
    released_job_max_tenants: dict[str, int] = field(default_factory=dict)
    killed: bool = False
    kill_reason: str | None = None


@dataclass
class _SupersedingGrantEntry:
    """Zeroizable RAM copy of a shared-pool grant for bounded superseding re-release."""

    grant_id: str
    job_id: str
    tenant_id: str
    grant_digest: str
    seq: int
    prev_manifest_hash: str | None
    input_manifest_sha256: str
    client_export_pubkey: bytes
    allowed_worker_image_digests: tuple[str, ...]
    allowed_worker_weights_hashes: tuple[str, ...]
    approved_worker_policy_sha256: str
    broker_identity_sha256: str
    cobatch_mode: str
    cobatch_max_tenants: int
    expires_monotonic: float
    bundle_key_bufs: dict[str, bytearray] = field(default_factory=dict)
    prior_state_buf: bytearray | None = None

    def zeroize(self) -> None:
        for buf in self.bundle_key_bufs.values():
            zeroize_bytearray(buf)
        self.bundle_key_bufs.clear()
        if self.prior_state_buf is not None:
            zeroize_bytearray(self.prior_state_buf)
            self.prior_state_buf = None

    def materialize_key_release_payload(self) -> KeyReleasePayload:
        return KeyReleasePayload(
            bundle_keys={bid: bytes(buf) for bid, buf in self.bundle_key_bufs.items()},
            prior_state_key=bytes(self.prior_state_buf) if self.prior_state_buf is not None else None,
            client_export_pubkey=self.client_export_pubkey,
            seq=self.seq,
            prev_manifest_hash=self.prev_manifest_hash,
        )


@dataclass
class _SupersedingReleaseWindow:
    """Short-lived RAM-only window permitting <=3 superseding re-releases to the same VM boot."""

    batch_id: str
    attempt_id: str
    vm_mode: str
    instance_id: str
    boot_nonce: str
    release_seq: int
    generation: int
    generation_cap: int
    concurrent_cap: int
    broker_nonce_32b: bytes
    batch_commitment: str
    policy_sha256_hex: str
    identity_sha256: str
    release_count: int
    expires_monotonic: float
    entries: list[_SupersedingGrantEntry] = field(default_factory=list)

    def zeroize(self) -> None:
        for entry in self.entries:
            entry.zeroize()
        self.entries.clear()


class BrokerKeyStore:
    """In-RAM cryptographic state for the CPU-TDX Key-Broker."""

    def __init__(
        self,
        *,
        policy_store: BrokerPolicyStore,
        worker_verifier: ConfidentialSpaceVerifier,
        attestation_mint_fn: Callable[[list[str]], str],
        monotonic_clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
        max_parked_grants: int = 4096,
        max_grants_per_tenant: int = 64,
        max_challenges: int = 4096,
        challenge_ttl_seconds: float = 300.0,
        expired_challenge_retention_seconds: float = 900.0,
        reservation_lease_seconds: float = 1800.0,
        release_cache_ttl_seconds: float = 3600.0,
        max_job_tombstones: int = 65536,
        multi_tenant_worker_digests: Sequence[str] | None = None,
        pool_worker_digests: Sequence[str] | None = None,
        rolling_pool: bool = False,
        generation_max_tenants_override: int | None = None,
        supersede_window_seconds: float = 735.0,      # one full retry by the worker; test_shared_pool_broker.py derives it
    ) -> None:
        if type(rolling_pool) is not bool:
            raise ValueError("rolling_pool must be a boolean")
        self._cobatch_mode = ROLLING_BROKER_MODE if rolling_pool else COBATCH_MODE
        self._shared_grant_mode = ROLLING_GRANT_MODE if rolling_pool else "shared_tee_v1"
        self._policy_store = policy_store
        self._worker_verifier = worker_verifier
        self._mint_attestation = attestation_mint_fn
        self._mono = monotonic_clock
        self._wall = wall_clock
        self._max_parked = max_parked_grants
        self._max_per_tenant = max_grants_per_tenant
        self._max_challenges = max_challenges
        self._challenge_ttl = challenge_ttl_seconds
        self._expired_challenge_retention = expired_challenge_retention_seconds
        self._lease_seconds = reservation_lease_seconds
        self._release_cache_ttl = release_cache_ttl_seconds
        self._max_job_tombstones = max_job_tombstones
        self._supersede_window_seconds = max(1.0, float(supersede_window_seconds))

        # Validate multi_tenant_worker_digests format fail-closed at startup.
        mt_cleaned: list[str] = []
        for digest in multi_tenant_worker_digests or ():
            if not isinstance(digest, str) or not _SHA256_DIGEST_RE.fullmatch(digest):
                raise ValueError(f"invalid multi_tenant_worker_digest: {digest!r}")
            mt_cleaned.append(digest)
        # Fail closed when n_tenants > 1: empty allowlist refuses multi-tenant release.
        self._mt_worker_digests: frozenset[str] = frozenset(mt_cleaned)

        # pool_worker_digests defaults to multi_tenant_worker_digests and must be a subset.
        if pool_worker_digests is None:
            self._pool_worker_digests: frozenset[str] = self._mt_worker_digests
        else:
            pool_cleaned: list[str] = []
            for digest in pool_worker_digests:
                if not isinstance(digest, str) or not _SHA256_DIGEST_RE.fullmatch(digest):
                    raise ValueError(f"invalid pool_worker_digest: {digest!r}")
                pool_cleaned.append(digest)
            pool_set = frozenset(pool_cleaned)
            if not (pool_set <= self._mt_worker_digests):
                raise ValueError("pool_worker_digests must be a subset of multi_tenant_worker_digests")
            self._pool_worker_digests = pool_set

        if generation_max_tenants_override is None or generation_max_tenants_override == 0:
            self._generation_max_tenants_override: int | None = None
        elif type(generation_max_tenants_override) is int and generation_max_tenants_override >= 1:
            self._generation_max_tenants_override = generation_max_tenants_override
        else:
            raise ValueError("generation_max_tenants_override must be a positive integer or None")

        self._lock = threading.Lock()
        self._boot_id = secrets.token_hex(32)
        # Fresh random 32-byte broker epoch in TDX RAM only (never persisted).
        self._broker_epoch = secrets.token_hex(32)
        self._x25519_priv, self._x25519_pub = generate_x25519_keypair()
        self._ed25519_priv: Ed25519PrivateKey
        self._ed25519_priv, self._ed25519_pub = generate_ed25519_keypair()

        self._challenges: OrderedDict[str, _ChallengeRecord] = OrderedDict()
        # Retained UNUSED->EXPIRED_UNUSED challenge IDs for 15 min so signed proofs stay accurate.
        self._expired_challenges: OrderedDict[str, tuple[float, int]] = OrderedDict()
        self._grants: dict[str, _MutableParkedGrant] = {}
        self._tombstones: dict[str, float] = {}  # grant_id -> expiry_monotonic
        # Whole-epoch job tombstones prevent 2-release bypass via replacement grant_id.
        self._job_tombstones: set[str] = set()
        self._job_to_grant: dict[str, str] = {}
        self._reservations: dict[str, _BatchReservation] = {}
        self._released_batches: dict[tuple[str, str], _CachedBatchRelease] = {}
        self._instances: dict[str, _VmInstanceRecord] = {}
        self._superseding_windows: dict[tuple[str, str], _SupersedingReleaseWindow] = {}
        self._batch_status_records: dict[str, _BatchStatusRecord] = {}

    @property
    def boot_id(self) -> str:
        return self._boot_id

    @property
    def broker_epoch(self) -> str:
        return self._broker_epoch

    @property
    def pool_worker_digests(self) -> frozenset[str]:
        return self._pool_worker_digests

    @property
    def x25519_pub_32b(self) -> bytes:
        return self._x25519_pub

    @property
    def ed25519_pub_32b(self) -> bytes:
        return self._ed25519_pub

    @property
    def ed25519_pub_b64(self) -> str:
        return base64.b64encode(self._ed25519_pub).decode("ascii")

    def _record_expired_challenge_locked(self, ch: _ChallengeRecord, now_mono: float) -> None:
        retain_until = now_mono + self._expired_challenge_retention
        self._expired_challenges[ch.challenge_id] = (retain_until, ch.expires_at_unix)
        max_retained = max(256, self._max_challenges * 4)
        while len(self._expired_challenges) > max_retained:
            self._expired_challenges.popitem(last=False)

    def _rebuild_reservation_locked(
        self,
        res: _BatchReservation,
        surviving: Sequence[_MutableParkedGrant],
        now_mono: float,
    ) -> None:
        """Shrink an unreleased reservation in place after dropping expired/cancelled member(s)."""
        if res.batch_commitment:
            res.prior_commitments.add(res.batch_commitment)
        job_specs = [
            {
                "job_id": e.grant.job_id,
                "grant_id": e.grant.grant_id,
                "grant_digest": e.grant_digest,
                "tenant_id": e.grant.tenant_id,
                "input_manifest_sha256": e.grant.input_manifest_sha256,
                "seq": e.grant.seq,
                "prev_manifest_hash": e.grant.prev_manifest_hash,
            }
            for e in surviving
        ]
        new_commitment = compute_batch_commitment(
            batch_id=res.batch_id,
            attempt_id=res.attempt_id,
            job_specs=job_specs,
        )
        identity_sha = res.identity_sha256 or str(
            (res.reservation_doc.get("reservation") or {}).get("broker_identity_sha256") or ""
        )
        reserve_body: dict[str, Any] = {
            "attempt_id": res.attempt_id,
            "batch_commitment": new_commitment,
            "batch_id": res.batch_id,
            "broker_boot_id": self._boot_id,
            "broker_ed25519_pub_b64": self.ed25519_pub_b64,
            "broker_epoch": self._broker_epoch,
            "broker_identity_sha256": identity_sha,
            "broker_nonce_b64": base64.b64encode(res.broker_nonce_32b).decode("ascii"),
            "cobatch_mode": self._cobatch_mode,
            "job_ids": sorted(e.grant.job_id for e in surviving),
            "policy_sha256_hex": res.policy_sha256_hex,
            "vm_mode": res.vm_mode,
        }
        reserve_sig = sign_broker_message(
            SIG_DOMAIN_BATCH_RESERVE, reserve_body, self._ed25519_priv
        )
        base_lease = (
            (res.created_monotonic + self._lease_seconds)
            if res.created_monotonic > 0.0
            else res.lease_expires_monotonic
        )
        lease_exp = min(base_lease, min(e.expires_monotonic for e in surviving))
        lease_expires_at = int(self._wall() + max(0.0, lease_exp - now_mono))
        res.batch_commitment = new_commitment
        res.grant_ids = [e.grant.grant_id for e in surviving]
        res.lease_expires_monotonic = lease_exp
        res.reservation_doc = {
            "reservation": reserve_body,
            "signature_b64": reserve_sig,
            "lease_expires_at": lease_expires_at,
            "broker_epoch": self._broker_epoch,
        }

    def sweep(self) -> None:
        """Wipe everything expired. The served app calls this on a timer, because an idle broker gets no request."""
        with self._lock:
            self._sweep_locked(self._mono())

    def _sweep_locked(self, now_mono: float) -> None:
        # Expire stale UNUSED challenges and retain them for signed expiry proofs.
        stale_c = [
            cid
            for cid, ch in self._challenges.items()
            if now_mono - ch.created_monotonic >= self._challenge_ttl
        ]
        for cid in stale_c:
            ch = self._challenges.pop(cid, None)
            if ch is not None:
                self._record_expired_challenge_locked(ch, now_mono)

        expired_ret = [
            cid
            for cid, (retain_until, _exp_unix) in self._expired_challenges.items()
            if now_mono >= retain_until
        ]
        for cid in expired_ret:
            self._expired_challenges.pop(cid, None)

        # Expire reservations whose own lease elapsed, OR prune ONLY expired/missing
        # member(s) from an active multi-grant reservation without wedging siblings.
        for bid in list(self._reservations.keys()):
            res = self._reservations.get(bid)
            if res is None:
                continue
            base_lease = (
                (res.created_monotonic + self._lease_seconds)
                if res.created_monotonic > 0.0
                else res.lease_expires_monotonic
            )
            if now_mono >= base_lease:
                self._reservations.pop(bid, None)
                for gid in res.grant_ids:
                    entry = self._grants.get(gid)
                    if entry is not None and entry.status == "RESERVED":
                        entry.status = "PARKED"
                        entry.reserved_batch_id = None
                        entry.reserved_attempt_id = None
                continue

            surviving: list[_MutableParkedGrant] = []
            dropped_gids: list[str] = []
            for gid in res.grant_ids:
                entry = self._grants.get(gid)
                if entry is None or now_mono >= entry.expires_monotonic:
                    dropped_gids.append(gid)
                else:
                    surviving.append(entry)
            if dropped_gids:
                for gid in dropped_gids:
                    dropped_entry = self._grants.pop(gid, None)
                    if dropped_entry is not None:
                        self._job_to_grant.pop(dropped_entry.grant.job_id, None)
                        self._tombstones[gid] = max(
                            self._tombstones.get(gid, 0.0),
                            now_mono + max(3600.0, float(dropped_entry.grant.ttl_seconds)),
                        )
                        dropped_entry.zeroize()
                if not surviving:
                    self._reservations.pop(bid, None)
                else:
                    self._rebuild_reservation_locked(res, surviving, now_mono)

        # Expire parked grants and zeroize keys. Without an active policy no parked grant can ever be released: the
        # expired policy cannot be installed again and a new one drops them.
        policy_gone = self._policy_store.active_or_none is None
        expired_grants = [
            gid
            for gid, entry in self._grants.items()
            if entry.status == "PARKED" and (policy_gone or now_mono >= entry.expires_monotonic)
        ]
        for gid in expired_grants:
            entry = self._grants.pop(gid)
            self._job_to_grant.pop(entry.grant.job_id, None)
            self._tombstones[gid] = max(
                self._tombstones.get(gid, 0.0),
                now_mono + max(3600.0, float(entry.grant.ttl_seconds)),
            )
            entry.zeroize()

        # Trim old tombstones, release cache, superseding key windows, and status records.
        for gid in [g for g, exp in self._tombstones.items() if now_mono >= exp]:
            self._tombstones.pop(gid, None)
        for key in [k for k, v in self._released_batches.items() if now_mono >= v.expires_monotonic]:
            self._released_batches.pop(key, None)
        for key in [
            k for k, w in self._superseding_windows.items() if now_mono >= w.expires_monotonic
        ]:
            win = self._superseding_windows.pop(key, None)
            if win is not None:
                win.zeroize()
        for bid in [
            b for b, r in self._batch_status_records.items() if now_mono >= r.expires_monotonic
        ]:
            self._batch_status_records.pop(bid, None)

    def _identity_doc_for(self, policy: VerifiedReleasePolicy) -> dict[str, Any]:
        return broker_identity_doc(
            boot_id=self._boot_id,
            hpke_pub_32b=self._x25519_pub,
            sign_pub_32b=self._ed25519_pub,
            active_policy_sha256=policy.policy_sha256_hex,
            active_policy_version=policy.policy_version,
            cobatch_mode=self._cobatch_mode,
            max_grant_ttl_seconds=MAX_GRANT_TTL_SECONDS,
        )

    def on_policy_updated(self, new_policy_sha256: str) -> dict[str, int]:
        """Atomically expire & zeroize grants/reservations/challenges from older policies."""
        now_mono = self._mono()
        expired_grants = 0
        cancelled_reservations = 0
        dropped_challenges = 0
        with self._lock:
            self._sweep_locked(now_mono)
            stale_res = [
                bid
                for bid, res in self._reservations.items()
                if res.policy_sha256_hex != new_policy_sha256
            ]
            for bid in stale_res:
                popped_res = self._reservations.pop(bid, None)
                if popped_res is not None:
                    self._batch_status_records[bid] = _BatchStatusRecord(
                        batch_id=bid,
                        attempt_id=popped_res.attempt_id,
                        vm_mode=popped_res.vm_mode,
                        status="cancelled",
                        release_count=0,
                        expires_monotonic=now_mono + self._release_cache_ttl,
                    )
                cancelled_reservations += 1

            stale_wins = [
                k
                for k, w in self._superseding_windows.items()
                if w.policy_sha256_hex != new_policy_sha256
            ]
            for k in stale_wins:
                win = self._superseding_windows.pop(k, None)
                if win is not None:
                    win.zeroize()

            stale_grants = [
                gid
                for gid, entry in self._grants.items()
                if entry.grant.approved_worker_policy_sha256 != new_policy_sha256
            ]
            for gid in stale_grants:
                entry = self._grants.pop(gid)
                self._job_to_grant.pop(entry.grant.job_id, None)
                self._tombstones[gid] = max(
                    self._tombstones.get(gid, 0.0),
                    now_mono + max(3600.0, float(entry.grant.ttl_seconds)),
                )
                entry.zeroize()
                expired_grants += 1

            stale_ch = [
                cid
                for cid, ch in self._challenges.items()
                if ch.policy_sha256 != new_policy_sha256
            ]
            for cid in stale_ch:
                self._challenges.pop(cid, None)
                dropped_challenges += 1

        return {
            "expired_grants": expired_grants,
            "cancelled_reservations": cancelled_reservations,
            "dropped_challenges": dropped_challenges,
        }

    def health_snapshot(self) -> dict[str, Any]:
        """Return redacted health & policy metadata for /healthz and bootstrap_policy."""
        now_mono = self._mono()
        policy = self._policy_store.active_or_none
        with self._lock:
            self._sweep_locked(now_mono)
            parked_count = sum(1 for e in self._grants.values() if e.status == "PARKED")
            reserved_count = sum(1 for e in self._grants.values() if e.status == "RESERVED")
        return {
            "status": "ok",
            "broker_boot_id": self._boot_id,
            "broker_epoch_id": self._boot_id,
            "broker_epoch": self._broker_epoch,
            "policy_loaded": policy is not None,
            "active_policy_version": policy.policy_version if policy is not None else None,
            "active_policy_sha256": policy.policy_sha256_hex if policy is not None else None,
            "policy_expires_at": policy.expires_at if policy is not None else None,
            "parked_count": parked_count,
            "reserved_count": reserved_count,
        }

    def get_identity(self) -> dict[str, Any]:
        """Return broker identity metadata including RAM-only ``broker_epoch``."""
        policy = self._policy_store.active_or_none
        identity_doc = self._identity_doc_for(policy) if policy is not None else None
        return {
            "broker_boot_id": self._boot_id,
            "broker_epoch": self._broker_epoch,
            "broker_ed25519_pub_b64": self.ed25519_pub_b64,
            "hpke_pub_b64": base64.b64encode(self._x25519_pub).decode("ascii"),
            "sign_pub_b64": self.ed25519_pub_b64,
            "cobatch_mode": self._cobatch_mode,
            "policy_loaded": policy is not None,
            "active_policy_sha256": policy.policy_sha256_hex if policy is not None else None,
            "active_policy_version": policy.policy_version if policy is not None else None,
            "identity_doc": identity_doc,
            "broker_identity_sha256": (
                broker_identity_sha256_hex(identity_doc) if identity_doc is not None else None
            ),
        }

    def issue_attestation(
        self, *, client_nonce_32b: bytes, allocate_challenge: bool = True
    ) -> dict[str, Any]:
        # Fails closed (BrokerAttestationError) until a valid policy is installed.
        policy = self._policy_store.current
        identity_doc = self._identity_doc_for(policy)
        identity_sha = broker_identity_sha256_hex(identity_doc)
        nonces = compute_broker_eat_nonces_v2(
            client_nonce_32b=client_nonce_32b,
            identity_doc=identity_doc,
        )
        oidc_jwt = self._mint_attestation(nonces)
        if not allocate_challenge:
            # Liveness & preflight attestations allocate zero challenge slots.
            return {
                "challenge_id": None,
                "identity_doc": identity_doc,
                "oidc_jwt": oidc_jwt,
            }
        challenge_id = f"chk-{secrets.token_hex(16)}"
        now_mono = self._mono()
        expires_at_unix = int(self._wall() + self._challenge_ttl)

        with self._lock:
            self._sweep_locked(now_mono)
            if len(self._challenges) >= self._max_challenges:
                raise CapacityLimitError("broker challenge table full")
            self._challenges[challenge_id] = _ChallengeRecord(
                challenge_id=challenge_id,
                identity_sha256=identity_sha,
                policy_sha256=policy.policy_sha256_hex,
                created_monotonic=now_mono,
                expires_at_unix=expires_at_unix,
            )

        return {
            "challenge_id": challenge_id,
            "identity_doc": identity_doc,
            "oidc_jwt": oidc_jwt,
        }

    def park_grant(
        self,
        *,
        challenge_id: str,
        sealed_grant_b64: str,
        aad_json: str,
    ) -> dict[str, Any]:
        try:
            sealed = base64.b64decode(sealed_grant_b64.encode("ascii"), validate=True)
        except Exception as exc:
            raise KeyBrokerProtocolError("sealed_grant_b64 invalid base64") from exc
        aad_bytes = aad_json.encode("utf-8")
        envelope_sha = hashlib.sha256(sealed).hexdigest()
        aad_sha = hashlib.sha256(aad_bytes).hexdigest()
        now_mono = self._mono()

        policy = self._policy_store.current  # fail closed: no policy -> no park
        aad_doc = parse_park_grant_aad(aad_bytes)
        if aad_doc["challenge_id"] != challenge_id:
            raise GrantConflictError("aad_challenge_mismatch")
        with self._lock:
            self._sweep_locked(now_mono)
            existing = self._grants.get(aad_doc["grant_id"])
            if existing is not None:
                if (
                    existing.status == "PARKED"
                    and existing.challenge_id == challenge_id
                    and existing.envelope_sha256 == envelope_sha
                    and existing.aad_sha256 == aad_sha
                ):
                    return dict(existing.park_ack)
                if existing.status != "PARKED":
                    raise GrantConflictError("grant_already_consumed")
                raise GrantConflictError("grant_id already exists with different payload or state")
            if aad_doc["grant_id"] in self._tombstones:
                raise GrantConflictError("grant_already_consumed")
            # Whole-epoch job tombstone prevents 2-release bypass via replacement grant_id.
            if aad_doc["job_id"] in self._job_tombstones:
                raise GrantConflictError("job_already_consumed")
            # Check epoch and active policy BEFORE challenge lookup so reboots or
            # policy rotations emit canonical "broker_epoch_mismatch" / "policy_mismatch"
            # rather than "challenge_unknown_or_used".
            if aad_doc["broker_boot_id"] != self._boot_id:
                raise GrantConflictError("broker_epoch_mismatch")
            if aad_doc["approved_worker_policy_sha256"] != policy.policy_sha256_hex:
                raise GrantConflictError("policy_mismatch")
            exp_rec = self._expired_challenges.get(challenge_id)
            if exp_rec is not None:
                proof = sign_challenge_expired_proof(
                    broker_boot_id=self._boot_id,
                    challenge_id=challenge_id,
                    grant_id=aad_doc["grant_id"],
                    job_id=aad_doc["job_id"],
                    expired_at_unix=exp_rec[1],
                    ed25519_priv=self._ed25519_priv,
                )
                raise ChallengeExpiredError("challenge_expired", expired_challenge_proof=proof)
            challenge = self._challenges.get(challenge_id)
            if challenge is None:
                raise GrantConflictError("challenge_unknown_or_used")
            identity_sha = challenge.identity_sha256
            challenge_policy = challenge.policy_sha256
        if challenge_policy != policy.policy_sha256_hex:
            raise GrantConflictError("policy_mismatch")
        if identity_sha != broker_identity_sha256_hex(self._identity_doc_for(policy)):
            raise GrantConflictError("policy_mismatch")

        if aad_doc["broker_boot_id"] != self._boot_id:
            raise GrantConflictError("broker_epoch_mismatch")
        if aad_doc["broker_identity_sha256"] != identity_sha:
            raise GrantConflictError("broker_epoch_mismatch")
        if aad_doc["approved_worker_policy_sha256"] != policy.policy_sha256_hex:
            raise GrantConflictError("policy_mismatch")

        grant, grant_digest = open_park_grant(
            sealed=sealed,
            broker_hpke_priv=self._x25519_priv,
            broker_identity_sha256=identity_sha,
            aad=aad_bytes,
        )

        # Tenant signature + tenant_id derivation were verified inside open_park_grant.
        if grant.challenge_id != challenge_id:
            raise GrantConflictError("aad_challenge_mismatch")
        if grant.broker_boot_id != self._boot_id:
            raise GrantConflictError("broker_epoch_mismatch")
        if grant.broker_identity_sha256 != identity_sha:
            raise GrantConflictError("broker_epoch_mismatch")
        if grant.approved_worker_policy_sha256 != policy.policy_sha256_hex:
            raise GrantConflictError("policy_mismatch")
        if grant.ttl_seconds > MAX_GRANT_TTL_SECONDS:
            raise GrantConflictError("grant ttl exceeds broker maximum")
        # Shared grants require >= 3600s original TTL to prevent batch starvation.
        if grant.cobatch_mode == self._shared_grant_mode and grant.ttl_seconds < MIN_SHARED_GRANT_TTL_SECONDS:
            raise GrantConflictError("shared grant ttl below minimum")
        if grant.max_attempts != 1:
            raise GrantConflictError("max_attempts must equal 1")
        if grant.cobatch_mode not in ("none", self._shared_grant_mode):
            raise GrantConflictError("grant does not match broker sharing policy")
        if grant.cobatch_mode != "none" and self._cobatch_mode == "single_tenant":
            raise GrantConflictError("cobatch mode not permitted by this broker")
        if grant.cobatch_mode == self._shared_grant_mode and not self._mt_worker_digests:
            raise GrantConflictError(
                "shared_tee_v1 consent requires non-empty multi_tenant_worker_digests"
            )
        if not set(grant.allowed_worker_image_digests).intersection(policy.allowed_image_digests):
            raise GrantConflictError("no allowed_worker_image_digests intersect active policy")
        if not set(grant.allowed_worker_weights_hashes).intersection(policy.allowed_weights_hashes):
            raise GrantConflictError("no allowed_worker_weights_hashes intersect active policy")

        bundle_bufs = {bid: bytearray(k) for bid, k in grant.bundle_keys.items()}
        prior_buf = bytearray(grant.prior_state_key) if grant.prior_state_key is not None else None

        def _cleanup_temp_bufs() -> None:
            for b in bundle_bufs.values():
                zeroize_bytearray(b)
            if prior_buf is not None:
                zeroize_bytearray(prior_buf)

        ack_body: dict[str, Any] = {
            "approved_worker_policy_sha256": grant.approved_worker_policy_sha256,
            "broker_boot_id": self._boot_id,
            "broker_ed25519_pub_b64": self.ed25519_pub_b64,
            "broker_identity_sha256": identity_sha,
            "cobatch": grant.cobatch,
            "expires_in_seconds": grant.ttl_seconds,
            "grant_digest": grant_digest,
            "grant_id": grant.grant_id,
            "input_manifest_sha256": grant.input_manifest_sha256,
            "job_id": grant.job_id,
            "max_attempts": 1,
            "prev_manifest_hash": grant.prev_manifest_hash,
            "seq": grant.seq,
            "tenant_id": grant.tenant_id,
        }
        ack_sig = sign_broker_message(SIG_DOMAIN_PARK_ACK, ack_body, self._ed25519_priv)
        ack = {"ack": ack_body, "signature_b64": ack_sig}

        now_mono = self._mono()
        with self._lock:
            self._sweep_locked(now_mono)
            existing = self._grants.get(grant.grant_id)
            if existing is not None:
                _cleanup_temp_bufs()
                if (
                    existing.status == "PARKED"
                    and existing.challenge_id == challenge_id
                    and existing.envelope_sha256 == envelope_sha
                    and existing.aad_sha256 == aad_sha
                ):
                    return dict(existing.park_ack)
                if existing.status != "PARKED":
                    raise GrantConflictError("grant_already_consumed")
                raise GrantConflictError("grant_id already exists with different payload or state")

            if grant.grant_id in self._tombstones:
                _cleanup_temp_bufs()
                raise GrantConflictError("grant_already_consumed")
            if grant.job_id in self._job_tombstones:
                _cleanup_temp_bufs()
                raise GrantConflictError("job_already_consumed")

            if self._policy_store.current.policy_sha256_hex != policy.policy_sha256_hex:
                _cleanup_temp_bufs()
                raise GrantConflictError("policy_mismatch")

            prev_grant_for_job = self._job_to_grant.get(grant.job_id)
            if prev_grant_for_job is not None and prev_grant_for_job != grant.grant_id:
                _cleanup_temp_bufs()
                raise GrantConflictError("job_id already bound to another active grant")

            if len(self._grants) >= self._max_parked:
                _cleanup_temp_bufs()
                raise CapacityLimitError("broker global parked grant limit reached")
            tenant_count = sum(
                1 for e in self._grants.values() if e.grant.tenant_id == grant.tenant_id
            )
            if tenant_count >= self._max_per_tenant:
                _cleanup_temp_bufs()
                raise CapacityLimitError("broker per-tenant parked grant limit reached")

            # Atomically consume one-time challenge_id last, after all validation/caps/signing pass.
            exp_rec2 = self._expired_challenges.get(challenge_id)
            if exp_rec2 is not None:
                _cleanup_temp_bufs()
                proof2 = sign_challenge_expired_proof(
                    broker_boot_id=self._boot_id,
                    challenge_id=challenge_id,
                    grant_id=grant.grant_id,
                    job_id=grant.job_id,
                    expired_at_unix=exp_rec2[1],
                    ed25519_priv=self._ed25519_priv,
                )
                raise ChallengeExpiredError("challenge_expired", expired_challenge_proof=proof2)
            if self._challenges.pop(challenge_id, None) is None:
                _cleanup_temp_bufs()
                raise GrantConflictError("challenge_unknown_or_used")

            entry = _MutableParkedGrant(
                grant=grant,
                grant_digest=grant_digest,
                envelope_sha256=envelope_sha,
                aad_sha256=aad_sha,
                challenge_id=challenge_id,
                created_monotonic=now_mono,
                expires_monotonic=now_mono + float(grant.ttl_seconds),
                bundle_key_bufs=bundle_bufs,
                prior_state_buf=prior_buf,
                status="PARKED",
                park_ack=ack,
            )
            self._grants[grant.grant_id] = entry
            self._job_to_grant[grant.job_id] = grant.grant_id
            return dict(ack)

    def list_parked_summary(self) -> list[dict[str, Any]]:
        now_mono = self._mono()
        active_pol = self._policy_store.active_or_none
        active_sha = active_pol.policy_sha256_hex if active_pol is not None else None
        with self._lock:
            self._sweep_locked(now_mono)
            out = []
            for entry in self._grants.values():
                if entry.status != "PARKED":
                    continue
                # Never advertise grants from a rotated-out policy, nor any grant without an active one.
                if entry.grant.approved_worker_policy_sha256 != active_sha:
                    continue
                rem = max(0.0, entry.expires_monotonic - now_mono)
                out.append({
                    "grant_id": entry.grant.grant_id,
                    "job_id": entry.grant.job_id,
                    "tenant_id": entry.grant.tenant_id,
                    "policy_sha256_hex": entry.grant.approved_worker_policy_sha256,
                    "age_seconds": round(max(0.0, now_mono - entry.created_monotonic), 3),
                    "near_expiry": (
                        entry.grant.cobatch_mode == self._shared_grant_mode
                        and rem < MIN_SHARED_REMAINING_TTL_SECONDS
                    ),
                })
            return out

    def _check_cobatch_consent(self, entries: Sequence[_MutableParkedGrant]) -> None:
        """Multi-tenant batches need attested broker opt-in AND every tenant's signed consent."""
        tenants = {e.grant.tenant_id for e in entries}
        if len(tenants) <= 1:
            return
        if self._cobatch_mode == "single_tenant":
            raise BatchConflictError("mixed-tenant batch refused (single_tenant broker)")
        if any(e.grant.cobatch_mode != self._shared_grant_mode for e in entries):
            raise BatchConflictError("mixed-tenant batch refused: cobatch consent missing")
        if len(tenants) > min(e.grant.cobatch_max_tenants for e in entries):
            raise BatchConflictError("mixed-tenant batch refused: exceeds cobatch max_tenants")

    def reserve_batch(
        self,
        *,
        batch_id: str,
        job_ids: Sequence[str] | None = None,
        max_jobs: int = DEFAULT_BROKER_BATCH_JOBS,
        vm_mode: str = VM_MODE_DISPOSABLE,
    ) -> dict[str, Any]:
        if type(max_jobs) is not int or not (1 <= max_jobs <= MAX_BROKER_BATCH_JOBS):
            raise ValueError(f"max_jobs must be in [1, {MAX_BROKER_BATCH_JOBS}]")
        if vm_mode not in VM_MODES:
            raise KeyBrokerProtocolError("vm_mode must be 'disposable' or 'shared_pool'")
        now_mono = self._mono()

        norm_req_job_ids = tuple(sorted(job_ids)) if job_ids is not None else None
        with self._lock:
            self._sweep_locked(now_mono)
            if batch_id in self._reservations:
                existing_res = self._reservations[batch_id]
                # Idempotent reserve_batch requires request equivalence.
                if (
                    existing_res.requested_job_ids != norm_req_job_ids
                    or existing_res.requested_max_jobs != max_jobs
                    or existing_res.vm_mode != vm_mode
                ):
                    raise BatchConflictError("batch_id already reserved with different request")
                return dict(existing_res.reservation_doc)
            if any(bid == batch_id for (bid, _att) in self._released_batches):
                raise BatchConflictError("batch_id already released")
            prev_st = self._batch_status_records.get(batch_id)
            if prev_st is not None and prev_st.status == "released":
                raise BatchConflictError("batch_id already released")

            policy = self._policy_store.current
            identity_sha = broker_identity_sha256_hex(self._identity_doc_for(policy))
            if vm_mode == VM_MODE_SHARED_POOL:
                if self._cobatch_mode == "single_tenant":
                    raise BatchConflictError("shared_pool refused (single_tenant broker)")
                if not self._pool_worker_digests:
                    raise BatchConflictError("shared_pool requires non-empty pool_worker_digests")
            selected: list[_MutableParkedGrant] = []

            if job_ids is not None:
                if not job_ids or len(job_ids) != len(set(job_ids)):
                    raise BatchConflictError("job_ids must be unique and non-empty")
                for jid in job_ids:
                    gid = self._job_to_grant.get(jid)
                    if gid is None or gid not in self._grants:
                        raise BatchConflictError("requested job_id is not parked")
                    entry = self._grants[gid]
                    if entry.status != "PARKED":
                        raise BatchConflictError("requested job_id is already reserved or released")
                    selected.append(entry)
                if vm_mode == VM_MODE_SHARED_POOL and any(
                    e.grant.cobatch_mode != self._shared_grant_mode for e in selected
                ):
                    raise BatchConflictError(
                        "shared_pool reservation requires shared_tee_v1 consent on every grant"
                    )
                # Cobatch consent is checked BEFORE any state mutation.
                self._check_cobatch_consent(selected)
                if len(selected) > max_jobs:
                    raise BatchConflictError("job_ids exceed max_jobs")
            else:
                parked = sorted(
                    (
                        e
                        for e in self._grants.values()
                        if e.status == "PARKED"
                        and e.grant.approved_worker_policy_sha256 == policy.policy_sha256_hex
                        and e.grant.broker_identity_sha256 == identity_sha
                        and (
                            vm_mode != VM_MODE_SHARED_POOL
                            or e.grant.cobatch_mode == self._shared_grant_mode
                        )
                    ),
                    key=lambda e: e.created_monotonic,
                )
                if not parked:
                    raise BatchConflictError("no parked grants available")
                anchor = parked[0].grant
                if anchor.cobatch_mode == "none":
                    # No co-batching consent: same-tenant grants only.
                    for entry in parked:
                        if entry.grant.tenant_id != anchor.tenant_id:
                            continue
                        selected.append(entry)
                        if len(selected) >= max_jobs:
                            break
                else:
                    # Never let an aging near-expiry shared grant (< 2400s remaining)
                    # stall healthy newer shared grants from forming a multi-tenant batch.
                    healthy_shared = [
                        e
                        for e in parked
                        if e.grant.cobatch_mode == self._shared_grant_mode
                        and (e.expires_monotonic - now_mono) >= MIN_SHARED_REMAINING_TTL_SECONDS
                    ]
                    if healthy_shared:
                        tenants_sel: set[str] = set()
                        cap = healthy_shared[0].grant.cobatch_max_tenants
                        for entry in healthy_shared:
                            g = entry.grant
                            new_tenants = tenants_sel | {g.tenant_id}
                            if len(new_tenants) > min(cap, g.cobatch_max_tenants):
                                continue
                            selected.append(entry)
                            tenants_sel = new_tenants
                            cap = min(cap, g.cobatch_max_tenants)
                            if len(selected) >= max_jobs:
                                break
                    else:
                        selected.append(parked[0])

            if not selected:
                raise BatchConflictError("no eligible parked grants for batch")
            if self._cobatch_mode == ROLLING_BROKER_MODE:
                if vm_mode != VM_MODE_SHARED_POOL and any(
                    e.grant.cobatch_mode != "none" for e in selected
                ):
                    raise BatchConflictError("rolling grants require shared_pool")
                if vm_mode == VM_MODE_SHARED_POOL and len(selected) > ROLLING_SLOTS:
                    raise BatchConflictError("concurrent_job_cap_exceeded")

            if vm_mode == VM_MODE_SHARED_POOL and any(
                e.grant.cobatch_mode != self._shared_grant_mode for e in selected
            ):
                raise BatchConflictError(
                    "shared_pool reservation requires shared_tee_v1 consent on every grant"
                )

            # Near-expiry shared grants (< 2400s remaining) may only run solo
            if len(selected) > 1 and any(
                e.grant.cobatch_mode == self._shared_grant_mode
                and (e.expires_monotonic - now_mono) < MIN_SHARED_REMAINING_TTL_SECONDS
                for e in selected
            ):
                raise BatchConflictError("near-expiry shared grant must run solo")

            self._check_cobatch_consent(selected)
            if any(
                e.grant.approved_worker_policy_sha256 != policy.policy_sha256_hex
                or e.grant.broker_identity_sha256 != identity_sha
                for e in selected
            ):
                raise BatchConflictError("selected grants do not match active policy")

            attempt_id = f"att-{secrets.token_hex(12)}"
            broker_nonce_32b = os.urandom(32)
            job_specs = [
                {
                    "job_id": e.grant.job_id,
                    "grant_id": e.grant.grant_id,
                    "grant_digest": e.grant_digest,
                    "tenant_id": e.grant.tenant_id,
                    "input_manifest_sha256": e.grant.input_manifest_sha256,
                    "seq": e.grant.seq,
                    "prev_manifest_hash": e.grant.prev_manifest_hash,
                }
                for e in selected
            ]
            batch_commitment = compute_batch_commitment(
                batch_id=batch_id,
                attempt_id=attempt_id,
                job_specs=job_specs,
            )

            for entry in selected:
                entry.status = "RESERVED"
                entry.reserved_batch_id = batch_id
                entry.reserved_attempt_id = attempt_id

            reserve_body: dict[str, Any] = {
                "attempt_id": attempt_id,
                "batch_commitment": batch_commitment,
                "batch_id": batch_id,
                "broker_boot_id": self._boot_id,
                "broker_ed25519_pub_b64": self.ed25519_pub_b64,
                "broker_epoch": self._broker_epoch,
                "broker_identity_sha256": identity_sha,
                "broker_nonce_b64": base64.b64encode(broker_nonce_32b).decode("ascii"),
                "cobatch_mode": self._cobatch_mode,
                "job_ids": sorted(e.grant.job_id for e in selected),
                "policy_sha256_hex": policy.policy_sha256_hex,
                "vm_mode": vm_mode,
            }
            reserve_sig = sign_broker_message(
                SIG_DOMAIN_BATCH_RESERVE, reserve_body, self._ed25519_priv
            )
            lease_exp = min(
                now_mono + self._lease_seconds,
                min(e.expires_monotonic for e in selected),
            )
            lease_expires_at = int(self._wall() + max(0.0, lease_exp - now_mono))
            res_doc = {
                "reservation": reserve_body,
                "signature_b64": reserve_sig,
                "lease_expires_at": lease_expires_at,
                "broker_epoch": self._broker_epoch,
            }
            self._batch_status_records.pop(batch_id, None)
            self._reservations[batch_id] = _BatchReservation(
                batch_id=batch_id,
                attempt_id=attempt_id,
                batch_commitment=batch_commitment,
                broker_nonce_32b=broker_nonce_32b,
                grant_ids=[e.grant.grant_id for e in selected],
                policy_sha256_hex=policy.policy_sha256_hex,
                lease_expires_monotonic=lease_exp,
                reservation_doc=res_doc,
                vm_mode=vm_mode,
                requested_job_ids=norm_req_job_ids,
                requested_max_jobs=max_jobs,
                created_monotonic=now_mono,
                identity_sha256=identity_sha,
            )
            return dict(res_doc)

    def cancel_batch(self, batch_id: str) -> dict[str, Any]:
        """Cancel an unreleased reservation and return its grants to PARKED."""
        now_mono = self._mono()
        with self._lock:
            self._sweep_locked(now_mono)
            if any(bid == batch_id for (bid, _att) in self._released_batches):
                raise BatchConflictError("batch_already_released")
            prev_st = self._batch_status_records.get(batch_id)
            if prev_st is not None and prev_st.status == "released":
                raise BatchConflictError("batch_already_released")
            res = self._reservations.pop(batch_id, None)
            if res is None:
                return {"batch_id": batch_id, "cancelled": False, "re_parked_grants": 0}
            re_parked = 0
            for gid in res.grant_ids:
                entry = self._grants.get(gid)
                if entry is not None and entry.status == "RESERVED":
                    entry.status = "PARKED"
                    entry.reserved_batch_id = None
                    entry.reserved_attempt_id = None
                    re_parked += 1
            self._batch_status_records[batch_id] = _BatchStatusRecord(
                batch_id=batch_id,
                attempt_id=res.attempt_id,
                vm_mode=res.vm_mode,
                status="cancelled",
                release_count=0,
                expires_monotonic=now_mono + self._release_cache_ttl,
            )
            return {"batch_id": batch_id, "cancelled": True, "re_parked_grants": re_parked}

    def cancel_grant(self, grant_id: str, *, job_id: str | None = None) -> dict[str, Any]:
        """Cancel an unreleased grant and zeroize its keys."""
        now_mono = self._mono()
        with self._lock:
            self._sweep_locked(now_mono)
            if job_id is not None and job_id in self._job_tombstones:
                raise GrantConflictError("grant_already_released")
            entry = self._grants.get(grant_id)
            if entry is None:
                if grant_id in self._tombstones:
                    return {"grant_id": grant_id, "cancelled": False}
                return {"grant_id": grant_id, "cancelled": False}
            if entry.status == "RELEASED":
                raise GrantConflictError("grant_already_released")
            updated_res_doc: dict[str, Any] | None = None
            remaining_job_ids: list[str] | None = None
            affected_batch_id: str | None = None
            if entry.status == "RESERVED" and entry.reserved_batch_id:
                affected_batch_id = entry.reserved_batch_id
                res = self._reservations.get(affected_batch_id)
                if res is not None:
                    # Drop ONLY the cancelled member from the reservation; keep sibling
                    # grants RESERVED under an updated commitment/signature instead of wedging the batch.
                    surviving = [
                        sib
                        for sib_gid in res.grant_ids
                        if sib_gid != grant_id
                        and (sib := self._grants.get(sib_gid)) is not None
                        and sib.status == "RESERVED"
                        and now_mono < sib.expires_monotonic
                    ]
                    if surviving:
                        self._rebuild_reservation_locked(res, surviving, now_mono)
                        updated_res_doc = dict(res.reservation_doc)
                        remaining_job_ids = sorted(e.grant.job_id for e in surviving)
                    else:
                        popped = self._reservations.pop(affected_batch_id, None)
                        if popped is not None:
                            self._batch_status_records[affected_batch_id] = _BatchStatusRecord(
                                batch_id=affected_batch_id,
                                attempt_id=popped.attempt_id,
                                vm_mode=popped.vm_mode,
                                status="cancelled",
                                release_count=0,
                                expires_monotonic=now_mono + self._release_cache_ttl,
                            )
                        remaining_job_ids = []
            self._grants.pop(grant_id, None)
            self._job_to_grant.pop(entry.grant.job_id, None)
            self._tombstones[grant_id] = max(
                self._tombstones.get(grant_id, 0.0),
                now_mono + max(3600.0, float(entry.grant.ttl_seconds)),
            )
            entry.zeroize()
            out: dict[str, Any] = {"grant_id": grant_id, "cancelled": True}
            if affected_batch_id is not None:
                out["batch_id"] = affected_batch_id
                out["remaining_job_ids"] = remaining_job_ids or []
                if updated_res_doc is not None:
                    out["updated_reservation"] = updated_res_doc
            return out

    def get_batch_status(self, batch_id: str) -> dict[str, Any]:
        """Return broker-authoritative batch state (GET /v1/broker/batches/{batch_id})."""
        now_mono = self._mono()
        with self._lock:
            self._sweep_locked(now_mono)
            for bid, att_id in self._released_batches:
                if bid == batch_id:
                    return {"batch_id": batch_id, "status": "RELEASED", "attempt_id": att_id}
            res = self._reservations.get(batch_id)
            if res is not None:
                return {
                    "batch_id": batch_id,
                    "status": "RESERVED",
                    "attempt_id": res.attempt_id,
                    "vm_mode": res.vm_mode,
                    "broker_epoch": self._broker_epoch,
                    "job_ids": list((res.reservation_doc.get("reservation") or {}).get("job_ids") or []),
                    "reservation": dict(res.reservation_doc),
                    "remaining_lease_seconds": round(max(0.0, res.lease_expires_monotonic - now_mono), 3),
                }
            return {"batch_id": batch_id, "status": "UNKNOWN"}

    def get_batch_pool_status(self, batch_id: str) -> dict[str, Any]:
        """Return batch status (GET /v1/broker/batches/{batch_id}/status)."""
        now_mono = self._mono()
        with self._lock:
            self._sweep_locked(now_mono)
            res = self._reservations.get(batch_id)
            if res is not None:
                return {
                    "batch_id": batch_id,
                    "attempt_id": res.attempt_id,
                    "vm_mode": res.vm_mode,
                    "status": "reserved",
                    "release_count": 0,
                    "broker_epoch": self._broker_epoch,
                }
            rec = self._batch_status_records.get(batch_id)
            if rec is not None:
                return {
                    "batch_id": batch_id,
                    "attempt_id": rec.attempt_id,
                    "vm_mode": rec.vm_mode,
                    "status": rec.status,
                    "release_count": rec.release_count,
                    "broker_epoch": self._broker_epoch,
                }
            return {
                "batch_id": batch_id,
                "attempt_id": None,
                "vm_mode": None,
                "status": "unknown",
                "release_count": 0,
                "broker_epoch": self._broker_epoch,
            }

    def _clear_instance_superseding_windows_locked(self, instance_id: str) -> None:
        stale_keys = [
            k for k, w in self._superseding_windows.items() if w.instance_id == instance_id
        ]
        for k in stale_keys:
            win = self._superseding_windows.pop(k, None)
            if win is not None:
                win.zeroize()

    def _seal_and_build_release_response_locked(
        self,
        *,
        batch_id: str,
        attempt_id: str,
        snapshot_commitment: str,
        snapshot_nonce: bytes,
        policy: VerifiedReleasePolicy,
        evidence: Any,
        worker_jwt_bytes: bytes,
        worker_x25519_pub: bytes,
        worker_x25519_pub_b64: str,
        worker_ed25519_pub_b64: str,
        runtime_manifest_hash_hex: str,
        weights_hash: str,
        vm_mode: str,
        seal_items: Sequence[dict[str, Any]],
        pool_addendum_meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Seal envelopes, mint byte-frozen 29-field Receipt v2, and optional pool_addenda."""
        sealed_rows: list[dict[str, Any]] = []
        for item in sorted(seal_items, key=lambda r: r["job_id"]):
            aad_bytes = broker_release_aad(
                broker_boot_id=self._boot_id,
                batch_id=batch_id,
                attempt_id=attempt_id,
                batch_commitment_hex=snapshot_commitment,
                job_id=item["job_id"],
                tenant_id=item["tenant_id"],
                grant_id=item["grant_id"],
                grant_digest_hex=item["grant_digest"],
                input_manifest_sha256=item["input_manifest_sha256"],
                seq=item["seq"],
                prev_manifest_hash=item["prev_manifest_hash"],
                worker_jwt_sha256=evidence.oidc_jwt_sha256,
                worker_ed25519_pub_b64=worker_ed25519_pub_b64,
            )
            sealed_bytes = seal_broker_job_release(
                worker_x25519_pub_32b=worker_x25519_pub,
                worker_oidc_jwt_utf8=worker_jwt_bytes,
                broker_ed25519_pub_32b=self._ed25519_pub,
                aad=aad_bytes,
                payload=item["kr_payload"],
            )
            sealed_rows.append({
                "item": item,
                "aad_bytes": aad_bytes,
                "sealed_bytes": sealed_bytes,
                "envelope_hash": hashlib.sha256(sealed_bytes).hexdigest(),
            })

        leaf_hashes = [
            batch_leaf_hash(
                batch_leaf_doc(
                    job_id=r["item"]["job_id"],
                    tenant_id=r["item"]["tenant_id"],
                    grant_id=r["item"]["grant_id"],
                    grant_digest=r["item"]["grant_digest"],
                    released_envelope_sha256=r["envelope_hash"],
                )
            )
            for r in sealed_rows
        ]
        merkle_root_hex = batch_merkle_root(leaf_hashes).hex()
        n_jobs = len(sealed_rows)
        n_tenants = len({r["item"]["tenant_id"] for r in sealed_rows})
        if vm_mode == VM_MODE_SHARED_POOL:
            # Always stamp shared profile for warm pool VMs (even when n_jobs==1, n_tenants==1).
            isolation_profile = ISOLATION_PROFILE_SHARED_TEE
        else:
            isolation_profile = (
                ISOLATION_PROFILE_SINGLE_TENANT if n_tenants == 1 else ISOLATION_PROFILE_SHARED_TEE
            )
        worker_eat_nonces = list(evidence.eat_nonces)

        job_envelopes: list[dict[str, Any]] = []
        per_job_receipts: dict[str, dict[str, Any]] = {}
        pool_addenda: dict[str, dict[str, Any]] = {}
        instance_id_sha256 = hashlib.sha256(evidence.instance_id.encode("utf-8")).hexdigest()

        for idx, row in enumerate(sealed_rows):
            item = row["item"]
            # Per-job 29-field ReleaseReceipt v2 stays byte-frozen.
            receipt_body: dict[str, Any] = {
                "schema": RELEASE_RECEIPT_SCHEMA_V2,
                "attempt_id": attempt_id,
                "batch_commitment": snapshot_commitment,
                "batch_id": batch_id,
                "batch_merkle_proof": batch_merkle_proof(leaf_hashes, idx),
                "batch_merkle_root": merkle_root_hex,
                "broker_boot_id": self._boot_id,
                "broker_ed25519_pub_b64": self.ed25519_pub_b64,
                "broker_nonce_b64": base64.b64encode(snapshot_nonce).decode("ascii"),
                "grant_digest": item["grant_digest"],
                "grant_id": item["grant_id"],
                "input_manifest_sha256": item["input_manifest_sha256"],
                "isolation_profile": isolation_profile,
                "job_id": item["job_id"],
                "n_jobs": n_jobs,
                "n_tenants": n_tenants,
                "policy_sha256_hex": policy.policy_sha256_hex,
                "prev_manifest_hash": item["prev_manifest_hash"],
                "released_envelope_sha256": row["envelope_hash"],
                "runtime_manifest_hash": runtime_manifest_hash_hex,
                "seq": item["seq"],
                "tenant_id": item["tenant_id"],
                "verified_at_unix": evidence.verified_at_unix,
                "worker_eat_nonces": worker_eat_nonces,
                "worker_ed25519_pub_b64": worker_ed25519_pub_b64,
                "worker_image_digest": evidence.image_digest,
                "worker_jwt_sha256": evidence.oidc_jwt_sha256,
                "worker_weights_hash": weights_hash,
                "worker_x25519_pub_b64": worker_x25519_pub_b64,
            }
            receipt_sig = sign_broker_message(
                SIG_DOMAIN_BATCH_RELEASE_V2, receipt_body, self._ed25519_priv
            )
            per_job_receipts[item["job_id"]] = {
                "receipt": receipt_body,
                "signature_b64": receipt_sig,
            }
            if pool_addendum_meta is not None:
                receipt_sha256 = hashlib.sha256(canonical_json(receipt_body)).hexdigest()
                addendum = build_pool_addendum_v1(
                    receipt_sha256=receipt_sha256,
                    vm_mode=VM_MODE_SHARED_POOL,
                    instance_id_sha256=instance_id_sha256,
                    generation=pool_addendum_meta["generation"],
                    release_seq=pool_addendum_meta["release_seq"],
                    concurrent_tenants=pool_addendum_meta["concurrent_tenants"],
                    gen_tenant_count=pool_addendum_meta["gen_tenant_count"],
                    generation_cap=pool_addendum_meta["generation_cap"],
                    broker_epoch=self._broker_epoch,
                )
                pool_addenda[item["job_id"]] = sign_pool_addendum_v1(addendum, self._ed25519_priv)
            job_envelopes.append({
                "job_id": item["job_id"],
                "tenant_id": item["tenant_id"],
                "grant_id": item["grant_id"],
                "grant_digest": item["grant_digest"],
                "seq": item["seq"],
                "prev_manifest_hash": item["prev_manifest_hash"],
                "input_manifest_sha256": item["input_manifest_sha256"],
                "sealed_key_release_b64": base64.b64encode(row["sealed_bytes"]).decode("ascii"),
                "aad_json": row["aad_bytes"].decode("utf-8"),
                "envelope_sha256": row["envelope_hash"],
            })

        batch_header: dict[str, Any] = {
            "schema": RELEASE_BATCH_SCHEMA_V2,
            "attempt_id": attempt_id,
            "batch_commitment": snapshot_commitment,
            "batch_id": batch_id,
            "batch_merkle_root": merkle_root_hex,
            "broker_boot_id": self._boot_id,
            "broker_ed25519_pub_b64": self.ed25519_pub_b64,
            "envelopes_sha256": [e["envelope_sha256"] for e in job_envelopes],
            "isolation_profile": isolation_profile,
            "n_jobs": n_jobs,
            "n_tenants": n_tenants,
            "policy_sha256_hex": policy.policy_sha256_hex,
            "worker_ed25519_pub_b64": worker_ed25519_pub_b64,
            "worker_jwt_sha256": evidence.oidc_jwt_sha256,
        }
        header_sig = sign_broker_message(
            SIG_DOMAIN_BATCH_RELEASE_V2, batch_header, self._ed25519_priv
        )
        response_doc: dict[str, Any] = {
            "batch_header": batch_header,
            "batch_header_signature_b64": header_sig,
            "job_envelopes": job_envelopes,
            "release_receipts": per_job_receipts,
            "verified_worker": {
                "image_digest": evidence.image_digest,
                "weights_hash": weights_hash,
                "zone": evidence.zone,
                "swversion": evidence.swversion,
                "verified_kid": evidence.verified_kid,
                "verified_at_unix": evidence.verified_at_unix,
                "worker_jwt_sha256": evidence.oidc_jwt_sha256,
            },
        }
        if pool_addendum_meta is not None:
            response_doc["pool_addenda"] = pool_addenda
        return response_doc

    def release_batch(
        self,
        *,
        batch_id: str,
        attempt_id: str,
        oidc_jwt: str,
        worker_x25519_pub_b64: str,
        worker_ed25519_pub_b64: str,
        runtime_manifest_hash_hex: str,
        image_digest: str,
        weights_hash: str,
        worker_pool_state: Mapping[str, Any] | None = None,
        worker_pool_state_sig_b64: str | None = None,
    ) -> dict[str, Any]:
        # Malformed base64 worker keys return 400 (KeyBrokerProtocolError), never 500.
        try:
            worker_x25519_pub = base64.b64decode(worker_x25519_pub_b64.encode("ascii"), validate=True)
            worker_ed25519_pub = base64.b64decode(worker_ed25519_pub_b64.encode("ascii"), validate=True)
        except (ValueError, UnicodeEncodeError, binascii.Error) as exc:
            raise KeyBrokerProtocolError("worker ephemeral public keys invalid base64") from exc
        if len(worker_x25519_pub) != X25519_KEY_LEN or len(worker_ed25519_pub) != ED25519_KEY_LEN:
            raise KeyBrokerProtocolError("worker ephemeral public keys must be 32 bytes")

        validated_wps: dict[str, Any] | None = None
        if worker_pool_state is not None or worker_pool_state_sig_b64 is not None:
            if worker_pool_state is None or worker_pool_state_sig_b64 is None:
                raise KeyBrokerProtocolError(
                    "worker_pool_state and worker_pool_state_sig_b64 must both be provided"
                )
            validate_worker_pool_state(worker_pool_state)
            try:
                validated_wps = verify_worker_pool_state(
                    worker_pool_state, worker_pool_state_sig_b64, worker_ed25519_pub
                )
            except KeyBrokerProtocolError as exc:
                if "signature" in str(exc).lower():
                    raise BrokerAttestationError("worker_pool_state signature invalid") from exc
                raise

        req_hash_payload: dict[str, Any] = {
            "attempt_id": attempt_id,
            "batch_id": batch_id,
            "image_digest": image_digest,
            "oidc_jwt": oidc_jwt,
            "runtime_manifest_hash_hex": runtime_manifest_hash_hex,
            "weights_hash": weights_hash,
            "worker_ed25519_pub_b64": worker_ed25519_pub_b64,
            "worker_x25519_pub_b64": worker_x25519_pub_b64,
        }
        if validated_wps is not None:
            req_hash_payload["worker_pool_state"] = validated_wps
            req_hash_payload["worker_pool_state_sig_b64"] = worker_pool_state_sig_b64
        request_digest = hashlib.sha256(canonical_json(req_hash_payload)).hexdigest()

        now_mono = self._mono()
        with self._lock:
            self._sweep_locked(now_mono)
            cached = self._released_batches.get((batch_id, attempt_id))
            if cached is not None and cached.request_digest == request_digest:
                return dict(cached.response_doc)

            res = self._reservations.get(batch_id)
            srec = self._superseding_windows.get((batch_id, attempt_id))
            if res is not None:
                if res.attempt_id != attempt_id:
                    raise BatchConflictError("attempt_id mismatch for batch reservation")
                policy = self._policy_store.current
                if res.policy_sha256_hex != policy.policy_sha256_hex:
                    raise BatchConflictError("policy rotated since reservation")
                identity_sha = broker_identity_sha256_hex(self._identity_doc_for(policy))
                snapshot_nonce = res.broker_nonce_32b
                snapshot_commitment = res.batch_commitment
                snapshot_grant_ids = list(res.grant_ids)
                snapshot_prior_commitments = set(res.prior_commitments)
            elif srec is not None:
                if srec.release_count >= MAX_SUPERSEDING_RELEASES:
                    raise BatchConflictError("batch_supersede_limit_exceeded")
                if now_mono >= srec.expires_monotonic:
                    raise BatchConflictError("batch supersede window expired")
                policy = self._policy_store.current
                if srec.policy_sha256_hex != policy.policy_sha256_hex:
                    raise BatchConflictError("policy rotated since reservation")
                identity_sha = broker_identity_sha256_hex(self._identity_doc_for(policy))
                snapshot_nonce = srec.broker_nonce_32b
                snapshot_commitment = srec.batch_commitment
                snapshot_grant_ids = []
                snapshot_prior_commitments = set()
            else:
                if cached is not None:
                    raise BatchConflictError("batch attempt already released with different request")
                if any(bid == batch_id for (bid, _att) in self._released_batches):
                    raise BatchConflictError("batch_id already consumed")
                prev_st = self._batch_status_records.get(batch_id)
                if prev_st is not None and prev_st.status == "released":
                    raise BatchConflictError("batch_id already consumed")
                raise BatchConflictError("unknown or expired batch reservation")

        # Verify worker hardware attestation OUTSIDE any destructive mutation
        # so invalid/forged worker tokens never burn parked grants!
        try:
            evidence = self._worker_verifier.verify_batch_worker(
                oidc_jwt=oidc_jwt,
                policy=policy,
                broker_nonce_32b=snapshot_nonce,
                broker_boot_id=self._boot_id,
                worker_x25519_pub_32b=worker_x25519_pub,
                worker_ed25519_pub_32b=worker_ed25519_pub,
                batch_id=batch_id,
                attempt_id=attempt_id,
                batch_commitment_hex=snapshot_commitment,
                runtime_manifest_hash_hex=runtime_manifest_hash_hex,
                claimed_image_digest=image_digest,
                claimed_weights_hash=weights_hash,
            )
        except BrokerAttestationError:
            # If a sibling expired/cancelled after worker fetched /worker/batch,
            # detect attestation against a pre-shrink commitment and return 409 so worker
            # refreshes membership and re-attests cleanly without burning any grant.
            for prior_commit in snapshot_prior_commitments:
                try:
                    self._worker_verifier.verify_batch_worker(
                        oidc_jwt=oidc_jwt,
                        policy=policy,
                        broker_nonce_32b=snapshot_nonce,
                        broker_boot_id=self._boot_id,
                        worker_x25519_pub_32b=worker_x25519_pub,
                        worker_ed25519_pub_32b=worker_ed25519_pub,
                        batch_id=batch_id,
                        attempt_id=attempt_id,
                        batch_commitment_hex=prior_commit,
                        runtime_manifest_hash_hex=runtime_manifest_hash_hex,
                        claimed_image_digest=image_digest,
                        claimed_weights_hash=weights_hash,
                    )
                except BrokerAttestationError:
                    continue
                raise BatchConflictError("batch_membership_changed") from None
            raise

        # Atomic per-instance & per-batch critical section (strictly synchronous, zero await).
        worker_jwt_bytes = oidc_jwt.encode("utf-8")
        now_mono = self._mono()
        with self._lock:
            self._sweep_locked(now_mono)
            cached = self._released_batches.get((batch_id, attempt_id))
            if cached is not None and cached.request_digest == request_digest:
                return dict(cached.response_doc)

            if self._policy_store.current.policy_sha256_hex != policy.policy_sha256_hex:
                raise BatchConflictError("policy rotated during release")
            if image_digest != evidence.image_digest:
                raise BrokerAttestationError("image_digest mismatch")

            res = self._reservations.get(batch_id)
            srec = self._superseding_windows.get((batch_id, attempt_id)) if res is None else None
            if res is not None:
                if res.attempt_id != attempt_id:
                    raise BatchConflictError("batch reservation lost or expired")
                if res.batch_commitment != snapshot_commitment:
                    raise BatchConflictError("batch_membership_changed")
                vm_mode = res.vm_mode
                is_superseding = False
            elif srec is not None:
                if srec.batch_commitment != snapshot_commitment:
                    raise BatchConflictError("batch_membership_changed")
                if srec.release_count >= MAX_SUPERSEDING_RELEASES:
                    raise BatchConflictError("batch_supersede_limit_exceeded")
                if now_mono >= srec.expires_monotonic:
                    raise BatchConflictError("batch supersede window expired")
                vm_mode = srec.vm_mode
                is_superseding = True
            else:
                if cached is not None:
                    raise BatchConflictError("batch attempt already released")
                raise BatchConflictError("batch reservation lost or expired")

            instance_id = evidence.instance_id
            inst = self._instances.get(instance_id)
            if inst is not None and inst.killed:
                raise BatchConflictError(inst.kill_reason or "instance_permanently_killed")

            # ---- DISPOSABLE MODE ----
            if vm_mode == VM_MODE_DISPOSABLE:
                if is_superseding:
                    raise BatchConflictError("disposable batch does not allow superseding re-release")
                if validated_wps is not None:
                    if validated_wps["worker_mode"] != VM_MODE_DISPOSABLE:
                        raise BatchConflictError("vm_mode_mismatch")
                    if validated_wps["release_seq"] != 0:
                        raise BatchConflictError("disposable_requires_release_seq_zero")
                    if validated_wps["active_job_ids"]:
                        raise BatchConflictError("disposable_requires_no_active_jobs")
                    wps_epoch = validated_wps.get("pinned_broker_epoch") or ""
                    if wps_epoch and wps_epoch != self._broker_epoch:
                        raise BatchConflictError("stale_epoch")
                if inst is not None:
                    if (
                        validated_wps is not None
                        and inst.boot_nonce is not None
                        and inst.boot_nonce != validated_wps["boot_nonce"]
                    ):
                        inst.killed = True
                        inst.kill_reason = "instance_boot_nonce_mismatch"
                        self._clear_instance_superseding_windows_locked(instance_id)
                        raise BatchConflictError("instance_boot_nonce_mismatch")
                    raise BatchConflictError("instance_already_used")

                entries: list[_MutableParkedGrant] = []
                for gid in snapshot_grant_ids:
                    entry = self._grants.get(gid)
                    if (
                        entry is None
                        or entry.status != "RESERVED"
                        or entry.reserved_batch_id != batch_id
                        or entry.reserved_attempt_id != attempt_id
                    ):
                        raise BatchConflictError("reserved grant state inconsistent")
                    if now_mono >= entry.expires_monotonic:
                        raise BatchConflictError("reserved grant expired before release")
                    if evidence.image_digest not in entry.grant.allowed_worker_image_digests:
                        raise BrokerAttestationError("worker image_digest rejected by Mac grant policy")
                    if weights_hash not in entry.grant.allowed_worker_weights_hashes:
                        raise BrokerAttestationError("worker weights_hash rejected by Mac grant policy")
                    if entry.grant.approved_worker_policy_sha256 != policy.policy_sha256_hex:
                        raise BrokerAttestationError("grant policy hash mismatch")
                    if entry.grant.broker_identity_sha256 != identity_sha:
                        raise BrokerAttestationError("grant broker identity mismatch (policy rotated)")
                    entries.append(entry)
                self._check_cobatch_consent(entries)
                n_tenants_pre = len({e.grant.tenant_id for e in entries})
                if n_tenants_pre > 1 and evidence.image_digest not in self._mt_worker_digests:
                    raise BrokerAttestationError("worker image_digest not approved for multi-tenant batches")

                seal_items = [
                    {
                        "job_id": e.grant.job_id,
                        "tenant_id": e.grant.tenant_id,
                        "grant_id": e.grant.grant_id,
                        "grant_digest": e.grant_digest,
                        "input_manifest_sha256": e.grant.input_manifest_sha256,
                        "seq": e.grant.seq,
                        "prev_manifest_hash": e.grant.prev_manifest_hash,
                        "kr_payload": e.materialize_key_release_payload(),
                    }
                    for e in entries
                ]
                response_doc = self._seal_and_build_release_response_locked(
                    batch_id=batch_id,
                    attempt_id=attempt_id,
                    snapshot_commitment=snapshot_commitment,
                    snapshot_nonce=snapshot_nonce,
                    policy=policy,
                    evidence=evidence,
                    worker_jwt_bytes=worker_jwt_bytes,
                    worker_x25519_pub=worker_x25519_pub,
                    worker_x25519_pub_b64=worker_x25519_pub_b64,
                    worker_ed25519_pub_b64=worker_ed25519_pub_b64,
                    runtime_manifest_hash_hex=runtime_manifest_hash_hex,
                    weights_hash=weights_hash,
                    vm_mode=VM_MODE_DISPOSABLE,
                    seal_items=seal_items,
                    pool_addendum_meta=None,
                )

                if len(self._job_tombstones) + len(entries) > self._max_job_tombstones:
                    raise CapacityLimitError("broker job tombstone table full")
                self._reservations.pop(batch_id, None)
                for entry in entries:
                    entry.status = "RELEASED"
                    self._grants.pop(entry.grant.grant_id, None)
                    self._job_to_grant.pop(entry.grant.job_id, None)
                    self._job_tombstones.add(entry.grant.job_id)
                    self._tombstones[entry.grant.grant_id] = max(
                        self._tombstones.get(entry.grant.grant_id, 0.0),
                        now_mono + 86_400.0,
                    )
                    entry.zeroize()

                self._instances[instance_id] = _VmInstanceRecord(
                    instance_id=instance_id,
                    mode=VM_MODE_DISPOSABLE,
                    boot_nonce=validated_wps["boot_nonce"] if validated_wps is not None else None,
                    release_count=1,
                    last_release_seq=0,
                    last_batch_id=batch_id,
                )
                self._batch_status_records[batch_id] = _BatchStatusRecord(
                    batch_id=batch_id,
                    attempt_id=attempt_id,
                    vm_mode=VM_MODE_DISPOSABLE,
                    status="released",
                    release_count=1,
                    expires_monotonic=now_mono + self._release_cache_ttl,
                )
                self._released_batches[(batch_id, attempt_id)] = _CachedBatchRelease(
                    batch_id=batch_id,
                    attempt_id=attempt_id,
                    request_digest=request_digest,
                    response_doc=response_doc,
                    expires_monotonic=now_mono + self._release_cache_ttl,
                )
                return dict(response_doc)

            # ---- SHARED POOL MODE ----
            if validated_wps is None:
                raise BatchConflictError("shared_pool_requires_worker_pool_state")
            if validated_wps["worker_mode"] != VM_MODE_SHARED_POOL:
                raise BatchConflictError("vm_mode_mismatch")
            if (
                evidence.image_digest not in self._pool_worker_digests
                or evidence.image_digest not in self._mt_worker_digests
            ):
                raise BrokerAttestationError("worker image_digest not approved for shared_pool batches")

            wps_boot_nonce = validated_wps["boot_nonce"]
            wps_seq = validated_wps["release_seq"]
            wps_gen = validated_wps["generation"]
            wps_gen_tenants = set(validated_wps["gen_tenant_ids"])
            wps_active_jobs = list(validated_wps["active_job_ids"])
            wps_epoch = validated_wps.get("pinned_broker_epoch") or ""

            # Broker restart / epoch defense.
            if wps_seq > 0:
                if inst is None or wps_epoch != self._broker_epoch:
                    raise BatchConflictError("stale_epoch")
            else:
                if wps_epoch and wps_epoch != self._broker_epoch:
                    raise BatchConflictError("stale_epoch")

            # Instance mode & boot_nonce pinning (mismatch permanently kills instance).
            if inst is not None:
                if inst.mode != VM_MODE_SHARED_POOL:
                    raise BatchConflictError("instance_already_used_disposable")
                if inst.boot_nonce != wps_boot_nonce:
                    inst.killed = True
                    inst.kill_reason = "instance_boot_nonce_mismatch"
                    self._clear_instance_superseding_windows_locked(instance_id)
                    raise BatchConflictError("instance_boot_nonce_mismatch")

            if is_superseding:
                assert srec is not None
                if inst is None or instance_id != srec.instance_id:
                    raise BatchConflictError("superseding_release_instance_mismatch")
                if wps_boot_nonce != srec.boot_nonce:
                    inst.killed = True
                    inst.kill_reason = "instance_boot_nonce_mismatch"
                    self._clear_instance_superseding_windows_locked(instance_id)
                    raise BatchConflictError("instance_boot_nonce_mismatch")
                if wps_seq != srec.release_seq:
                    raise BatchConflictError("release_seq_mismatch")
                if wps_gen != srec.generation:
                    raise BatchConflictError("generation_mismatch")

                for jid in wps_active_jobs:
                    if jid not in inst.released_job_tenants:
                        raise BatchConflictError("unknown_active_job_id")
                for se in srec.entries:
                    if now_mono >= se.expires_monotonic:
                        raise BatchConflictError("reserved grant expired before superseding release")
                    if evidence.image_digest not in se.allowed_worker_image_digests:
                        raise BrokerAttestationError("worker image_digest rejected by Mac grant policy")
                    if weights_hash not in se.allowed_worker_weights_hashes:
                        raise BrokerAttestationError("worker weights_hash rejected by Mac grant policy")
                    if se.approved_worker_policy_sha256 != policy.policy_sha256_hex:
                        raise BrokerAttestationError("grant policy hash mismatch")
                    if se.broker_identity_sha256 != identity_sha:
                        raise BrokerAttestationError("grant broker identity mismatch (policy rotated)")
                    if se.cobatch_mode != self._shared_grant_mode:
                        raise BatchConflictError("shared_pool requires shared_tee_v1 consent on every grant")

                if self._cobatch_mode == ROLLING_BROKER_MODE and (
                    len(wps_active_jobs) + len(srec.entries) > ROLLING_SLOTS
                ):
                    raise BatchConflictError("concurrent_job_cap_exceeded")
                new_grant_tenants = {se.tenant_id for se in srec.entries}
                active_tenants = {inst.released_job_tenants[jid] for jid in wps_active_jobs}
                union_gen_tenants = wps_gen_tenants | inst.gen_tenants | new_grant_tenants
                concurrent_tenants_set = active_tenants | new_grant_tenants
                if len(union_gen_tenants) > srec.generation_cap:
                    raise BatchConflictError("generation_tenant_cap_exceeded")
                if len(concurrent_tenants_set) > srec.concurrent_cap:
                    raise BatchConflictError("concurrent_tenant_cap_exceeded")

                seal_items = [
                    {
                        "job_id": se.job_id,
                        "tenant_id": se.tenant_id,
                        "grant_id": se.grant_id,
                        "grant_digest": se.grant_digest,
                        "input_manifest_sha256": se.input_manifest_sha256,
                        "seq": se.seq,
                        "prev_manifest_hash": se.prev_manifest_hash,
                        "kr_payload": se.materialize_key_release_payload(),
                    }
                    for se in srec.entries
                ]
                response_doc = self._seal_and_build_release_response_locked(
                    batch_id=batch_id,
                    attempt_id=attempt_id,
                    snapshot_commitment=snapshot_commitment,
                    snapshot_nonce=snapshot_nonce,
                    policy=policy,
                    evidence=evidence,
                    worker_jwt_bytes=worker_jwt_bytes,
                    worker_x25519_pub=worker_x25519_pub,
                    worker_x25519_pub_b64=worker_x25519_pub_b64,
                    worker_ed25519_pub_b64=worker_ed25519_pub_b64,
                    runtime_manifest_hash_hex=runtime_manifest_hash_hex,
                    weights_hash=weights_hash,
                    vm_mode=VM_MODE_SHARED_POOL,
                    seal_items=seal_items,
                    pool_addendum_meta={
                        "generation": srec.generation,
                        "release_seq": srec.release_seq,
                        "concurrent_tenants": len(concurrent_tenants_set),
                        "gen_tenant_count": len(union_gen_tenants),
                        "generation_cap": srec.generation_cap,
                    },
                )
                srec.release_count += 1
                inst.gen_tenants |= union_gen_tenants
                status_rec = self._batch_status_records.get(batch_id)
                if status_rec is not None:
                    status_rec.release_count = srec.release_count
                else:
                    self._batch_status_records[batch_id] = _BatchStatusRecord(
                        batch_id=batch_id,
                        attempt_id=attempt_id,
                        vm_mode=VM_MODE_SHARED_POOL,
                        status="released",
                        release_count=srec.release_count,
                        expires_monotonic=now_mono + self._release_cache_ttl,
                    )
                if srec.release_count >= MAX_SUPERSEDING_RELEASES:
                    self._superseding_windows.pop((batch_id, attempt_id), None)
                    srec.zeroize()
                self._released_batches[(batch_id, attempt_id)] = _CachedBatchRelease(
                    batch_id=batch_id,
                    attempt_id=attempt_id,
                    request_digest=request_digest,
                    response_doc=response_doc,
                    expires_monotonic=now_mono + self._release_cache_ttl,
                )
                return dict(response_doc)

            # ---- NORMAL SHARED-POOL RELEASE ----
            if inst is None:
                if wps_seq != 0:
                    raise BatchConflictError("stale_epoch")
                if wps_active_jobs:
                    raise BatchConflictError("active_job_ids must be empty on first release")
            else:
                if wps_seq != inst.last_release_seq + 1:
                    raise BatchConflictError("release_seq_not_monotonic")

            entries = []
            for gid in snapshot_grant_ids:
                entry = self._grants.get(gid)
                if (
                    entry is None
                    or entry.status != "RESERVED"
                    or entry.reserved_batch_id != batch_id
                    or entry.reserved_attempt_id != attempt_id
                ):
                    raise BatchConflictError("reserved grant state inconsistent")
                if now_mono >= entry.expires_monotonic:
                    raise BatchConflictError("reserved grant expired before release")
                if evidence.image_digest not in entry.grant.allowed_worker_image_digests:
                    raise BrokerAttestationError("worker image_digest rejected by Mac grant policy")
                if weights_hash not in entry.grant.allowed_worker_weights_hashes:
                    raise BrokerAttestationError("worker weights_hash rejected by Mac grant policy")
                if entry.grant.approved_worker_policy_sha256 != policy.policy_sha256_hex:
                    raise BrokerAttestationError("grant policy hash mismatch")
                if entry.grant.broker_identity_sha256 != identity_sha:
                    raise BrokerAttestationError("grant broker identity mismatch (policy rotated)")
                if entry.grant.cobatch_mode != self._shared_grant_mode:
                    raise BatchConflictError("shared_pool requires shared_tee_v1 consent on every grant")
                entries.append(entry)
            self._check_cobatch_consent(entries)

            # Derive new tenants SOLELY from user-signed grants.
            new_grant_tenants = {e.grant.tenant_id for e in entries}
            batch_min_cobatch_max = min(e.grant.cobatch_max_tenants for e in entries)

            if inst is None:
                tracked_gen_tenants: set[str] = set()
                prev_gen_min_cobatch: int | None = None
                active_tenants = set()
                concurrent_cap = batch_min_cobatch_max
            else:
                if wps_gen < inst.generation:
                    raise BatchConflictError("generation_regression")
                if wps_gen > inst.generation:
                    if wps_active_jobs:
                        raise BatchConflictError("generation_rollover_requires_no_active_jobs")
                    tracked_gen_tenants = set()
                    prev_gen_min_cobatch = None
                else:
                    tracked_gen_tenants = set(inst.gen_tenants)
                    prev_gen_min_cobatch = inst.gen_min_cobatch_max
                for jid in wps_active_jobs:
                    if jid not in inst.released_job_tenants:
                        raise BatchConflictError("unknown_active_job_id")
                active_tenants = {inst.released_job_tenants[jid] for jid in wps_active_jobs}
                active_caps = [inst.released_job_max_tenants[jid] for jid in wps_active_jobs]
                concurrent_cap = min([batch_min_cobatch_max, *active_caps])

            # Only a signed rolling grant authorizes membership after four.
            # An operator ceiling can narrow either policy, never widen it.
            rolling = self._cobatch_mode == ROLLING_BROKER_MODE
            if rolling and len(wps_active_jobs) + len(entries) > ROLLING_SLOTS:
                raise BatchConflictError("concurrent_job_cap_exceeded")
            signed_cap = ROLLING_MEMBERS if rolling else batch_min_cobatch_max
            effective_gen_cobatch = min(signed_cap, prev_gen_min_cobatch or signed_cap)
            generation_cap = min(
                effective_gen_cobatch, self._generation_max_tenants_override or signed_cap
            )
            union_gen_tenants = wps_gen_tenants | tracked_gen_tenants | new_grant_tenants
            concurrent_tenants_set = active_tenants | new_grant_tenants
            if len(concurrent_tenants_set) > concurrent_cap:
                raise BatchConflictError("concurrent_tenant_cap_exceeded")
            if len(union_gen_tenants) > generation_cap:
                raise BatchConflictError("generation_tenant_cap_exceeded")

            seal_items = [
                {
                    "job_id": e.grant.job_id,
                    "tenant_id": e.grant.tenant_id,
                    "grant_id": e.grant.grant_id,
                    "grant_digest": e.grant_digest,
                    "input_manifest_sha256": e.grant.input_manifest_sha256,
                    "seq": e.grant.seq,
                    "prev_manifest_hash": e.grant.prev_manifest_hash,
                    "kr_payload": e.materialize_key_release_payload(),
                }
                for e in entries
            ]
            response_doc = self._seal_and_build_release_response_locked(
                batch_id=batch_id,
                attempt_id=attempt_id,
                snapshot_commitment=snapshot_commitment,
                snapshot_nonce=snapshot_nonce,
                policy=policy,
                evidence=evidence,
                worker_jwt_bytes=worker_jwt_bytes,
                worker_x25519_pub=worker_x25519_pub,
                worker_x25519_pub_b64=worker_x25519_pub_b64,
                worker_ed25519_pub_b64=worker_ed25519_pub_b64,
                runtime_manifest_hash_hex=runtime_manifest_hash_hex,
                weights_hash=weights_hash,
                vm_mode=VM_MODE_SHARED_POOL,
                seal_items=seal_items,
                pool_addendum_meta={
                    "generation": wps_gen,
                    "release_seq": wps_seq,
                    "concurrent_tenants": len(concurrent_tenants_set),
                    "gen_tenant_count": len(union_gen_tenants),
                    "generation_cap": generation_cap,
                },
            )

            if len(self._job_tombstones) + len(entries) > self._max_job_tombstones:
                raise CapacityLimitError("broker job tombstone table full")

            # Prepare bounded superseding re-release copy BEFORE zeroizing original grant entries.
            supersede_entries = [
                _SupersedingGrantEntry(
                    grant_id=e.grant.grant_id,
                    job_id=e.grant.job_id,
                    tenant_id=e.grant.tenant_id,
                    grant_digest=e.grant_digest,
                    seq=e.grant.seq,
                    prev_manifest_hash=e.grant.prev_manifest_hash,
                    input_manifest_sha256=e.grant.input_manifest_sha256,
                    client_export_pubkey=e.grant.client_export_pubkey,
                    allowed_worker_image_digests=e.grant.allowed_worker_image_digests,
                    allowed_worker_weights_hashes=e.grant.allowed_worker_weights_hashes,
                    approved_worker_policy_sha256=e.grant.approved_worker_policy_sha256,
                    broker_identity_sha256=e.grant.broker_identity_sha256,
                    cobatch_mode=e.grant.cobatch_mode,
                    cobatch_max_tenants=e.grant.cobatch_max_tenants,
                    expires_monotonic=e.expires_monotonic,
                    bundle_key_bufs={bid: bytearray(buf) for bid, buf in e.bundle_key_bufs.items()},
                    prior_state_buf=(
                        bytearray(e.prior_state_buf) if e.prior_state_buf is not None else None
                    ),
                )
                for e in entries
            ]
            supersede_exp = min(
                now_mono + self._supersede_window_seconds,
                min(e.expires_monotonic for e in entries),
            )

            # Worker advanced to a new release_seq -> wipe any previous batch's superseding keys.
            self._clear_instance_superseding_windows_locked(instance_id)

            self._reservations.pop(batch_id, None)
            for entry in entries:
                entry.status = "RELEASED"
                self._grants.pop(entry.grant.grant_id, None)
                self._job_to_grant.pop(entry.grant.job_id, None)
                self._job_tombstones.add(entry.grant.job_id)
                self._tombstones[entry.grant.grant_id] = max(
                    self._tombstones.get(entry.grant.grant_id, 0.0),
                    now_mono + 86_400.0,
                )
                entry.zeroize()

            if inst is None:
                inst = _VmInstanceRecord(
                    instance_id=instance_id,
                    mode=VM_MODE_SHARED_POOL,
                    boot_nonce=wps_boot_nonce,
                )
                self._instances[instance_id] = inst
            inst.release_count += 1
            inst.last_release_seq = wps_seq
            inst.last_batch_id = batch_id
            inst.generation = wps_gen
            inst.gen_tenants = set(union_gen_tenants)
            inst.gen_min_cobatch_max = effective_gen_cobatch
            for se in supersede_entries:
                inst.released_job_tenants[se.job_id] = se.tenant_id
                inst.released_job_max_tenants[se.job_id] = se.cobatch_max_tenants

            self._superseding_windows[(batch_id, attempt_id)] = _SupersedingReleaseWindow(
                batch_id=batch_id,
                attempt_id=attempt_id,
                vm_mode=VM_MODE_SHARED_POOL,
                instance_id=instance_id,
                boot_nonce=wps_boot_nonce,
                release_seq=wps_seq,
                generation=wps_gen,
                generation_cap=generation_cap,
                concurrent_cap=concurrent_cap,
                broker_nonce_32b=snapshot_nonce,
                batch_commitment=snapshot_commitment,
                policy_sha256_hex=policy.policy_sha256_hex,
                identity_sha256=identity_sha,
                release_count=1,
                expires_monotonic=supersede_exp,
                entries=supersede_entries,
            )
            self._batch_status_records[batch_id] = _BatchStatusRecord(
                batch_id=batch_id,
                attempt_id=attempt_id,
                vm_mode=VM_MODE_SHARED_POOL,
                status="released",
                release_count=1,
                expires_monotonic=now_mono + self._release_cache_ttl,
            )
            self._released_batches[(batch_id, attempt_id)] = _CachedBatchRelease(
                batch_id=batch_id,
                attempt_id=attempt_id,
                request_digest=request_digest,
                response_doc=response_doc,
                expires_monotonic=now_mono + self._release_cache_ttl,
            )
            return dict(response_doc)
