"""HTTP client from the untrusted scheduler to the CPU-TDX key broker.

The scheduler forwards these calls and never originates a key release. No retries and no redirects: every
caller already treats a failed call as "outcome unknown" and re-drives it from saved state.
"""

from __future__ import annotations

import re
from typing import Any

import httpx

_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
SHORT_TIMEOUT = httpx.Timeout(16.0, connect=4.0)  # to be tried again; the broker may take 15 s to get an attestation


class BrokerError(Exception):
    """The broker refused or could not be reached. ``status`` is the HTTP status or 503/504 for transport."""

    def __init__(
        self, status: int, detail: str, payload: dict[str, Any] | None = None, retry_after: str | None = None
    ) -> None:
        super().__init__(f"{status} {detail}")
        self.status = status
        self.detail = detail
        self.payload = payload
        self.retry_after = retry_after


def _id(value: str) -> str:
    """A path segment we are willing to put in a URL."""
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise ValueError(f"invalid broker id: {value!r}")
    return value


class BrokerClient:
    def __init__(
        self,
        base_url: str,
        *,
        relay_token: str = "",
        timeout: float = 20.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._base = base_url.rstrip("/")
        self._http = httpx.Client(
            transport=transport,
            timeout=timeout,
            trust_env=False,
            follow_redirects=False,
            headers={"Authorization": f"Bearer {relay_token}"} if relay_token else None,
        )

    def _call(
        self, method: str, path: str, *, params: dict[str, str] | None = None, body: Any = None,
        timeout: Any = httpx.USE_CLIENT_DEFAULT
    ) -> dict[str, Any]:
        try:
            resp = self._http.request(method, f"{self._base}{path}", params=params, json=body, timeout=timeout)
        except httpx.TimeoutException as exc:
            raise BrokerError(504, "broker_timeout") from exc
        except httpx.RequestError as exc:
            raise BrokerError(503, "broker_unavailable") from exc
        if resp.status_code >= 400:
            detail, payload = "broker_error", None
            try:
                data = resp.json()
            except ValueError:
                data = None
            if isinstance(data, dict):
                payload = data
                if isinstance(data.get("detail"), str):
                    detail = data["detail"][:128]
            raise BrokerError(resp.status_code, detail, payload, resp.headers.get("retry-after"))
        try:
            data = resp.json()
        except ValueError:
            data = None
        if not isinstance(data, dict):
            raise BrokerError(502, "broker_bad_response")
        return data

    # Attestation and parking (Mac grants reach the broker through the scheduler).

    def attestation(self, client_nonce_b64: str, *, allocate_challenge: bool = True,
                    timeout: Any = httpx.USE_CLIENT_DEFAULT) -> dict[str, Any]:
        params = {"client_nonce_b64": client_nonce_b64}
        if not allocate_challenge:
            params["allocate_challenge"] = "false"
        return self._call("GET", "/v1/broker/attestation", params=params, timeout=timeout)

    def park(self, challenge_id: str, sealed_grant_b64: str, aad_json: str) -> dict[str, Any]:
        body = {"challenge_id": challenge_id, "sealed_grant_b64": sealed_grant_b64, "aad_json": aad_json}
        return self._call("POST", "/v1/broker/park", body=body)

    def cancel_grant(self, grant_id: str, job_id: str) -> dict[str, Any]:
        return self._call("POST", f"/v1/broker/grants/{_id(grant_id)}/cancel", body={"job_id": job_id})

    def parked(self) -> list[dict[str, Any]]:
        parked = self._call("GET", "/v1/broker/parked").get("parked")
        return list(parked) if isinstance(parked, list) else []

    # Identity and health.

    def healthz(self) -> dict[str, Any]:
        return self._call("GET", "/healthz")

    def identity(self) -> dict[str, Any]:
        try:
            return self._call("GET", "/v1/broker/identity")
        except BrokerError as exc:
            if exc.status == 404:  # an older broker has no identity route; healthz carries the epoch
                return self.healthz()
            raise

    def policy(self, body: dict[str, Any]) -> dict[str, Any]:
        return self._call("POST", "/v1/broker/policy", body=body)

    # Batches.

    def reserve(
        self, batch_id: str, job_ids: list[str], *, max_jobs: int, vm_mode: str = "shared_pool"
    ) -> dict[str, Any]:
        body = {"job_ids": list(job_ids), "max_jobs": max_jobs, "vm_mode": vm_mode}
        return self._call("POST", f"/v1/broker/batches/{_id(batch_id)}/reserve", body=body)

    def cancel_batch(self, batch_id: str) -> dict[str, Any]:
        return self._call("POST", f"/v1/broker/batches/{_id(batch_id)}/cancel")

    def release(self, batch_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return self._call("POST", f"/v1/broker/batches/{_id(batch_id)}/release", body=payload)
