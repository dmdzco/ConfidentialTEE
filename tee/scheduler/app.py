"""App factory. The image serves ``uvicorn tee.scheduler.app:app`` (see ``Dockerfile``)."""

from __future__ import annotations

import json
import logging
import os
import time
from collections.abc import Callable
from typing import Any

from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, StrictBool

from . import client_api, worker_api
from .auth import AuthError, WorkerIdentity, audiences_for, tokens_equal
from .blobs import Blobs
from .broker import BrokerError
from .config import ROUTE_PREFIX, Settings, settings_from_env
from .core import Ctx, body_reader, http
from .reconcile import drain_worker, fleet_state, pause_launches, reconcile, reconcile_quietly
from .store import Busy, Store

log = logging.getLogger("scheduler")


class LaunchControl(BaseModel):
    paused: StrictBool


def _bearer(request: Request) -> str:
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("bearer ") or not header[7:].strip():
        raise http(401, "unauthorized")
    return header[7:].strip()


def create_app(settings: Settings, *, store: Store, bundles: Blobs, results: Blobs, broker: Any, launcher: Any,
               client_verifier: Any, worker_verifier: Any, clock: Callable[[], float] = time.time) -> FastAPI:
    settings.validate()
    ctx = Ctx(settings, store, bundles, results, broker, launcher, client_verifier, worker_verifier, clock)
    audiences = audiences_for(settings.base_url)

    def client(request: Request) -> str:
        try:
            return client_verifier.verify(_bearer(request))
        except AuthError as exc:
            raise http(exc.status, exc.detail) from None

    def worker(request: Request) -> WorkerIdentity:
        try:
            return worker_verifier.verify(_bearer(request), audiences=audiences,
                                          service_account=settings.worker_service_account,
                                          service_account_id=settings.worker_service_account_id)
        except AuthError as exc:
            raise http(exc.status, exc.detail) from None

    def operator(request: Request) -> None:
        if not tokens_equal(_bearer(request), settings.operator_token):
            raise http(401, "unauthorized")

    def cron(request: Request) -> None:
        token = _bearer(request)
        if tokens_equal(token, settings.operator_token):
            return
        if not settings.cron_service_account:
            raise http(401, "unauthorized")
        try:
            worker_verifier.verify(token, audiences=audiences, service_account=settings.cron_service_account)
        except AuthError as exc:
            raise http(exc.status, exc.detail) from None

    app = FastAPI(title="Threadline graph scheduler", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.ctx = ctx

    @app.exception_handler(Busy)
    async def busy(_: Request, __: Busy) -> JSONResponse:
        return JSONResponse({"detail": "scheduler_busy"}, status_code=503, headers={"Retry-After": "1"})

    @app.exception_handler(Exception)
    async def crashed(_: Request, exc: Exception) -> JSONResponse:
        if isinstance(exc, HTTPException):
            raise exc
        log.exception("unhandled_error")
        return JSONResponse({"detail": "internal_error"}, status_code=500)

    @app.get("/health")
    @app.get("/healthz")
    async def health() -> dict[str, str]:  # on the event loop: answers even when the thread pool is full
        return {"status": "ok"}

    @app.post(f"{ROUTE_PREFIX}/tick", dependencies=[Depends(cron)])
    def tick() -> dict[str, int]:
        return reconcile(ctx)

    @app.get(f"{ROUTE_PREFIX}/broker/health", dependencies=[Depends(operator)])
    def broker_health() -> Any:
        try:
            return broker.healthz()
        except BrokerError as exc:
            return JSONResponse({"detail": exc.detail}, status_code=exc.status)

    @app.post(f"{ROUTE_PREFIX}/broker/policy", dependencies=[Depends(operator)])
    def broker_policy(raw: bytes = Depends(body_reader(worker_api.MAX_JSON_BYTES, "request_too_large"))) -> Any:
        try:
            body = json.loads(raw)
        except ValueError:
            raise http(422, "invalid policy request") from None
        try:
            return broker.policy(body)
        except BrokerError as exc:
            return JSONResponse({"detail": exc.detail}, status_code=exc.status)

    @app.get(f"{ROUTE_PREFIX}/operator/state", dependencies=[Depends(operator)])
    def operator_state() -> dict[str, Any]:
        return fleet_state(ctx)

    @app.post(f"{ROUTE_PREFIX}/operator/launches", dependencies=[Depends(operator)])
    def operator_launches(req: LaunchControl) -> dict[str, bool]:
        pause_launches(ctx, req.paused)
        if not req.paused:
            reconcile_quietly(ctx, launch_only=True)
        return {"launches_paused": req.paused}

    @app.post(f"{ROUTE_PREFIX}/operator/workers/{{worker_id}}/drain", dependencies=[Depends(operator)])
    def operator_drain(worker_id: str) -> dict[str, str]:
        state = drain_worker(ctx, worker_id)
        if state is None:
            raise http(404, "worker_not_found")
        reconcile_quietly(ctx)
        return {"worker_id": worker_id, "state": state}

    app.include_router(client_api.router(ctx, client), prefix=ROUTE_PREFIX)
    app.include_router(worker_api.router(ctx, worker), prefix=ROUTE_PREFIX)
    return app


def app_from_env() -> FastAPI:
    """Build the production app from the environment (Cloud Run)."""
    from google.cloud import firestore, storage

    from .auth import GoogleOidcVerifier, HostedJwtClientVerifier, StaticClientTokens
    from .blobs import GcsBlobs
    from .broker import BrokerClient
    from .launcher import GceLauncher
    from .store import FirestoreStore

    env = os.environ
    s = settings_from_env()
    gcs = storage.Client(project=s.gcp_project or None)
    return create_app(
        s,
        store=FirestoreStore(firestore.Client(project=s.gcp_project or None, database=env.get("TL_FIRESTORE_DATABASE", "(default)")),
                             prefix=env.get("TL_FIRESTORE_PREFIX", "rs_")),
        bundles=GcsBlobs(gcs.bucket(env["TL_BUNDLES_BUCKET"])),
        results=GcsBlobs(gcs.bucket(env["TL_RESULTS_BUCKET"])),
        broker=BrokerClient(s.broker_url, relay_token=s.broker_relay_token),
        launcher=GceLauncher(s.gcp_project, s.instance_templates,
                             flex_start_wait_seconds=s.flex_start_wait_seconds),
        client_verifier=(StaticClientTokens(env["TL_STATIC_CLIENT_TOKENS"])
                         if env.get("TL_ALLOW_STATIC_CLIENT_TOKENS_DEV") == "1" else HostedJwtClientVerifier(
                             jwks_url=env["TL_CLIENT_JWKS_URL"], expected_issuer=env["TL_CLIENT_JWT_ISSUER"],
                             expected_audiences=[a for a in env["TL_CLIENT_JWT_AUDIENCE"].split(",") if a])),
        worker_verifier=GoogleOidcVerifier(),
    )


class _BuildOnStartup:
    """``app`` for ``uvicorn tee.scheduler.app:app``: importable without the environment, built at server start."""

    def __init__(self) -> None:
        self._app: FastAPI | None = None

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if self._app is None:
            self._app = app_from_env()
        await self._app(scope, receive, send)


app = _BuildOnStartup()
