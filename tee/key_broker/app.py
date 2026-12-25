"""FastAPI ASGI service for the attested CPU-TDX Key-Broker VM.

Runs inside a tiny always-on Confidential Space Intel TDX VM (`c3-standard-4`)
with zero external IP and ingress restricted to the Cloud Run scheduler subnet.
Exposes only ciphertext / signed-receipt routes and never persists keys to disk.
"""
from __future__ import annotations

import base64
import binascii
import hmac
import logging
import os
import threading
import time
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, Callable, Literal, Sequence

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from gen_perimeter.decryptor import LAUNCHER_SOCKET, harden_process, install_logging_policy

from .protocol import (
    BROKER_AUDIENCE_V2,
    DEFAULT_BROKER_BATCH_JOBS,
    MAX_BROKER_BATCH_JOBS,
    KeyBrokerProtocolError,
)
from .state import (
    BatchConflictError,
    BrokerKeyStore,
    CapacityLimitError,
    ChallengeExpiredError,
    GrantConflictError,
)
from .verifier import (
    BrokerAttestationError,
    BrokerPolicyStore,
    ConfidentialSpaceVerifier,
    JwksFetcher,
)

logger = logging.getLogger("tl_key_broker")


class NoContentBrokerFilter(logging.Filter):
    """No-content log filter: strips exceptions and drops long records."""

    MAX = 320

    def filter(self, record: logging.LogRecord) -> bool:
        record.exc_info = None
        record.exc_text = None
        record.stack_info = None
        try:
            msg = record.getMessage()
        except Exception:
            return False
        return isinstance(msg, str) and len(msg) <= self.MAX


def _default_launcher_attestation(nonces: list[str]) -> str:
    body = {
        "audience": BROKER_AUDIENCE_V2,
        "token_type": "OIDC",
        "nonces": list(nonces),
    }
    with httpx.Client(
        transport=httpx.HTTPTransport(uds=LAUNCHER_SOCKET),
        timeout=15.0,
        trust_env=False,
    ) as client:
        resp = client.post("http://localhost/v1/token", json=body)
    if resp.status_code != 200 or not resp.text.strip():
        raise BrokerAttestationError("Confidential Space teeserver.sock token request failed")
    return resp.text.strip()


class _TokenBucketLimiter:
    """Rate limiter protecting Confidential Space attestation API from client_nonce floods."""

    def __init__(
        self,
        *,
        rate_per_sec: float = 25.0,
        burst: float = 100.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._rate = max(0.1, rate_per_sec)
        self._burst = max(1.0, burst)
        self._tokens = self._burst
        self._clock = clock
        self._last = clock()
        self._lock = threading.Lock()

    def allow(self) -> bool:
        now = self._clock()
        with self._lock:
            elapsed = max(0.0, now - self._last)
            self._last = now
            self._tokens = min(self._burst, self._tokens + elapsed * self._rate)
            if self._tokens < 1.0:
                return False
            self._tokens -= 1.0
            return True


def _sweep_until(stop: threading.Event, store: BrokerKeyStore, interval_seconds: float) -> None:
    """Wipe expired keys on a timer, so an idle broker does not hold them until the next request."""
    while not stop.wait(interval_seconds):
        try:
            store.sweep()
        except Exception as exc:  # the next pass must still run
            logger.error("broker_sweep_failed exc=%s", type(exc).__name__)


class ParkGrantRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    challenge_id: str = Field(min_length=1, max_length=128)
    sealed_grant_b64: str = Field(min_length=1, max_length=131072)
    aad_json: str = Field(min_length=2, max_length=16384)


class ReserveBatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    job_ids: list[str] | None = Field(default=None, min_length=1, max_length=MAX_BROKER_BATCH_JOBS)
    max_jobs: int = Field(default=DEFAULT_BROKER_BATCH_JOBS, ge=1, le=MAX_BROKER_BATCH_JOBS)
    vm_mode: Literal["disposable", "shared_pool"] = "disposable"


class ReleaseBatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    attempt_id: str = Field(min_length=1, max_length=128)
    oidc_jwt: str = Field(min_length=1, max_length=65536)
    worker_x25519_pub_b64: str = Field(min_length=1, max_length=256)
    worker_ed25519_pub_b64: str = Field(min_length=1, max_length=256)
    runtime_manifest_hash_hex: str = Field(min_length=64, max_length=64)
    image_digest: str = Field(min_length=1, max_length=256)
    weights_hash: str = Field(min_length=64, max_length=256)
    worker_pool_state: dict[str, Any] | None = None
    worker_pool_state_sig_b64: str | None = Field(default=None, min_length=1, max_length=256)


class PolicyUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    signed_policy: dict[str, Any]
    rekor_bundle: dict[str, Any]


class CancelGrantRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    job_id: str | None = Field(default=None, min_length=1, max_length=128)


def create_broker_app(
    *,
    policy_store: BrokerPolicyStore,
    jwks_fetcher: JwksFetcher | None = None,
    attestation_mint_fn: Callable[[list[str]], str] | None = None,
    relay_bearer_token: str | None = None,
    fail_closed_hardening: bool = False,
    wall_clock: Callable[[], float] = time.time,
    monotonic_clock: Callable[[], float] = time.monotonic,
    attest_rate_per_sec: float = 25.0,
    attest_burst: float = 100.0,
    max_challenges: int = 4096,
    multi_tenant_worker_digests: Sequence[str] | None = None,
    pool_worker_digests: Sequence[str] | None = None,
    rolling_pool: bool = False,
    generation_max_tenants_override: int | None = None,
    supersede_window_seconds: float = 735.0,      # one full retry by the worker: see state.py
    sweep_interval_seconds: float = 30.0,
) -> FastAPI:
    """Create the CPU-TDX Key-Broker ASGI app."""
    if fail_closed_hardening:
        harden_process(fail_closed=True)
    install_logging_policy(("tl_key_broker",))
    flt = NoContentBrokerFilter()
    for name in ("tl_key_broker", "uvicorn", "uvicorn.error", "fastapi", "starlette"):
        lg = logging.getLogger(name)
        if not any(isinstance(f, NoContentBrokerFilter) for f in lg.filters):
            lg.addFilter(flt)
    for name in ("uvicorn.access", "httpx", "httpcore"):
        lg = logging.getLogger(name)
        lg.disabled = True
        lg.propagate = False

    verifier = ConfidentialSpaceVerifier(jwks_fetcher=jwks_fetcher, clock=wall_clock)
    store = BrokerKeyStore(
        policy_store=policy_store,
        worker_verifier=verifier,
        attestation_mint_fn=attestation_mint_fn or _default_launcher_attestation,
        monotonic_clock=monotonic_clock,
        wall_clock=wall_clock,
        max_challenges=max_challenges,
        multi_tenant_worker_digests=multi_tenant_worker_digests,
        pool_worker_digests=pool_worker_digests,
        rolling_pool=rolling_pool,
        generation_max_tenants_override=generation_max_tenants_override,
        supersede_window_seconds=supersede_window_seconds,
    )
    limiter = _TokenBucketLimiter(
        rate_per_sec=attest_rate_per_sec,
        burst=attest_burst,
        clock=monotonic_clock,
    )

    def _relay_auth(
        authorization: str | None = Header(default=None),
        x_broker_relay_token: str | None = Header(default=None, alias="X-Broker-Relay-Token"),
    ) -> None:
        if relay_bearer_token is None:
            return
        bearer: str | None = None
        if authorization and authorization.lower().startswith("bearer "):
            bearer = authorization[7:].strip() or None

        cand_tok = (x_broker_relay_token or "").strip() or bearer or ""
        if not cand_tok or not hmac.compare_digest(cand_tok, relay_bearer_token):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="unauthorized")

    relay_dep = Depends(_relay_auth)

    @asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
        stop = threading.Event()
        sweeper = threading.Thread(
            target=_sweep_until, args=(stop, store, sweep_interval_seconds), name="tl-broker-sweep", daemon=True
        )
        sweeper.start()
        try:
            yield
        finally:
            stop.set()
            sweeper.join(timeout=5.0)

    app = FastAPI(
        title="Threadline CPU-TDX Key-Broker",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=_lifespan,
    )
    app.state.broker_store = store
    app.state.policy_store = policy_store

    @app.exception_handler(Exception)
    async def _catch_all(_request: Request, exc: Exception) -> JSONResponse:
        logger.error("broker_unhandled exc=%s", type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "internal_error"},
        )

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return store.health_snapshot()

    @app.get("/v1/broker/identity", dependencies=[relay_dep])
    def get_identity() -> dict[str, Any]:
        return store.get_identity()

    @app.get("/v1/broker/attestation", dependencies=[relay_dep])
    def get_attestation(
        client_nonce_b64: str = Query(..., min_length=1, max_length=256),
        allocate_challenge: bool = Query(default=True),
    ) -> Any:
        if not limiter.allow():
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={"detail": "attestation_rate_limited"},
                headers={"Retry-After": "1"},
            )
        try:
            client_nonce = base64.b64decode(client_nonce_b64.encode("ascii"), validate=True)
        except (ValueError, UnicodeEncodeError, binascii.Error):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="bad_nonce") from None
        if len(client_nonce) != 32:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="bad_nonce_length")
        if policy_store.active_or_none is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="broker_policy_not_loaded",
            )
        try:
            doc = store.issue_attestation(
                client_nonce_32b=client_nonce,
                allocate_challenge=allocate_challenge,
            )
        except CapacityLimitError as exc:
            raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc)) from None
        except BrokerAttestationError:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="broker_unavailable"
            ) from None
        # Everything security-relevant lives inside the attested ``identity_doc``.
        doc["broker_epoch_id"] = store.boot_id
        return doc

    @app.post("/v1/broker/park", dependencies=[relay_dep])
    def park_grant(req: ParkGrantRequest) -> Any:
        try:
            res = store.park_grant(
                challenge_id=req.challenge_id,
                sealed_grant_b64=req.sealed_grant_b64,
                aad_json=req.aad_json,
            )
            return {**res, "broker_epoch_id": store.boot_id}
        except KeyBrokerProtocolError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from None
        except ChallengeExpiredError as exc:
            # Canonical top-level expired_challenge_proof on 409 challenge_expired.
            return JSONResponse(
                status_code=status.HTTP_409_CONFLICT,
                content={
                    "detail": "challenge_expired",
                    "expired_challenge_proof": exc.expired_challenge_proof,
                },
            )
        except GrantConflictError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from None
        except CapacityLimitError as exc:
            raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc)) from None
        except BrokerAttestationError:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="broker_policy_not_loaded"
            ) from None

    @app.get("/v1/broker/parked", dependencies=[relay_dep])
    def list_parked() -> dict[str, Any]:
        return {"parked": store.list_parked_summary()}

    @app.post("/v1/broker/grants/{grant_id}/cancel", dependencies=[relay_dep])
    def cancel_grant(grant_id: str, req: CancelGrantRequest | None = None) -> dict[str, Any]:
        try:
            return store.cancel_grant(grant_id, job_id=req.job_id if req is not None else None)
        except GrantConflictError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from None

    @app.post("/v1/broker/batches/{batch_id}/reserve", dependencies=[relay_dep])
    def reserve_batch(batch_id: str, req: ReserveBatchRequest) -> dict[str, Any]:
        try:
            return store.reserve_batch(
                batch_id=batch_id,
                job_ids=req.job_ids,
                max_jobs=req.max_jobs,
                vm_mode=req.vm_mode,
            )
        except KeyBrokerProtocolError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from None
        except BatchConflictError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from None
        except BrokerAttestationError:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="broker_policy_not_loaded"
            ) from None

    @app.post("/v1/broker/batches/{batch_id}/cancel", dependencies=[relay_dep])
    def cancel_batch(batch_id: str) -> dict[str, Any]:
        try:
            return store.cancel_batch(batch_id)
        except BatchConflictError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from None

    @app.get("/v1/broker/batches/{batch_id}/status", dependencies=[relay_dep])
    def get_batch_pool_status(batch_id: str) -> dict[str, Any]:
        return store.get_batch_pool_status(batch_id)

    @app.get("/v1/broker/batches/{batch_id}", dependencies=[relay_dep])
    def get_batch_status(batch_id: str) -> dict[str, Any]:
        return store.get_batch_status(batch_id)

    @app.post("/v1/broker/batches/{batch_id}/release", dependencies=[relay_dep])
    def release_batch(batch_id: str, req: ReleaseBatchRequest) -> dict[str, Any]:
        try:
            return store.release_batch(
                batch_id=batch_id,
                attempt_id=req.attempt_id,
                oidc_jwt=req.oidc_jwt,
                worker_x25519_pub_b64=req.worker_x25519_pub_b64,
                worker_ed25519_pub_b64=req.worker_ed25519_pub_b64,
                runtime_manifest_hash_hex=req.runtime_manifest_hash_hex,
                image_digest=req.image_digest,
                weights_hash=req.weights_hash,
                worker_pool_state=req.worker_pool_state,
                worker_pool_state_sig_b64=req.worker_pool_state_sig_b64,
            )
        except BrokerAttestationError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from None
        except KeyBrokerProtocolError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from None
        except BatchConflictError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from None
        except CapacityLimitError as exc:
            raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc)) from None

    @app.post("/v1/broker/policy", dependencies=[relay_dep])
    def update_policy(req: PolicyUpdateRequest) -> dict[str, Any]:
        try:
            updated = policy_store.update_policy(
                signed_policy=req.signed_policy,
                rekor_bundle=req.rekor_bundle,
            )
        except Exception as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from None
        # Atomically expire & zeroize old-policy grants/reservations/challenges.
        rotated = store.on_policy_updated(updated.policy_sha256_hex)
        return {
            "policy_version": updated.policy_version,
            "policy_sha256_hex": updated.policy_sha256_hex,
            "expires_at": updated.expires_at,
            **rotated,
        }

    return app


def create_app_from_env() -> FastAPI:
    """Factory entrypoint for container deployment (`uvicorn key_broker.app:create_app_from_env --factory`)."""
    from pathlib import Path
    from .verifier import load_policy_from_json_strings

    # Scheduler-SA OIDC relay auth is not supported. Refuse its env instead of silently serving the relay
    # routes without it.
    removed = [k for k in ("TL_SCHEDULER_RELAY_SA", "TL_SCHEDULER_RELAY_SA_ID", "TL_SCHEDULER_RELAY_AUDIENCE") if os.environ.get(k)]
    if removed:
        raise RuntimeError(f"{', '.join(removed)}: scheduler OIDC relay auth no longer exists; use TL_KEY_BROKER_RELAY_TOKEN")

    trust_dir = Path(os.environ.get("TL_BROKER_TRUST_DIR", "/opt/threadline/trust"))
    roots_json = (trust_dir / "roots-v1.json").read_text(encoding="utf-8")
    # Fail closed: only the pinned roots are baked in. No policy is active (park /
    # reserve / release / attestation all refuse) until one is pushed via
    # ``POST /v1/broker/policy`` and verified (threshold sigs + strict Rekor).
    policy_store = load_policy_from_json_strings(
        roots_json=roots_json,
        enforce_rekor=os.environ.get("TL_BROKER_ENFORCE_REKOR", "1") != "0",
    )
    raw_mt = os.environ.get("TL_BROKER_MT_WORKER_DIGESTS", "")
    mt_digests = [d.strip() for d in raw_mt.split(",") if d.strip()]
    raw_pool = os.environ.get("TL_BROKER_POOL_WORKER_DIGESTS", "").strip()
    pool_digests = [d.strip() for d in raw_pool.split(",") if d.strip()] if raw_pool else None
    raw_gen_cap = os.environ.get("TL_POOL_GENERATION_MAX_TENANTS", "").strip()
    gen_cap_override = int(raw_gen_cap) if raw_gen_cap else None
    # TL_KEY_BROKER_RELAY_TOKEN, with TL_BROKER_RELAY_TOKEN as the fallback name.
    relay_tok = (
        os.environ.get("TL_KEY_BROKER_RELAY_TOKEN")
        or os.environ.get("TL_BROKER_RELAY_TOKEN")
        or None
    )
    return create_broker_app(
        policy_store=policy_store,
        relay_bearer_token=relay_tok,
        fail_closed_hardening=os.environ.get("TL_BROKER_HARDEN", "1") == "1",
        multi_tenant_worker_digests=mt_digests,
        pool_worker_digests=pool_digests,
        generation_max_tenants_override=gen_cap_override,
    )
