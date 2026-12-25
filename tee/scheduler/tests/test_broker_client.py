"""The broker client sends exactly the calls the broker routes expect and maps every failure the same way."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from scheduler.broker import SHORT_TIMEOUT, BrokerClient, BrokerError

BASE = "http://broker.internal:8080"


class Wire:
    """A MockTransport that records requests and answers from a queue of responses or exceptions."""

    def __init__(self, *replies: Any) -> None:
        self.requests: list[httpx.Request] = []
        self.replies = list(replies) or [httpx.Response(200, json={"ok": True})]

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        reply = self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]
        if isinstance(reply, Exception):
            raise reply
        return reply

    def client(self, **kwargs: Any) -> BrokerClient:
        return BrokerClient(BASE + "/", transport=httpx.MockTransport(self), **kwargs)

    def sent(self, i: int = 0) -> tuple[str, str, dict[str, str], Any]:
        r = self.requests[i]
        return r.method, r.url.path, dict(r.url.params), (json.loads(r.content) if r.content else None)


def _json(status: int, body: Any, **headers: str) -> httpx.Response:
    return httpx.Response(status, json=body, headers=headers)


# (name, call, method, path, query, body, reply, expected return)
CASES: list[tuple[str, Callable[[BrokerClient], Any], str, str, dict, Any, dict, Any]] = [
    ("attestation", lambda c: c.attestation("AA+/=="), "GET", "/v1/broker/attestation",
     {"client_nonce_b64": "AA+/=="}, None, {"identity_doc": "d"}, {"identity_doc": "d"}),
    ("attestation_no_challenge", lambda c: c.attestation("n", allocate_challenge=False), "GET",
     "/v1/broker/attestation", {"client_nonce_b64": "n", "allocate_challenge": "false"}, None, {"a": 1}, {"a": 1}),
    ("park", lambda c: c.park("ch1", "sealed", '{"a":1}'), "POST", "/v1/broker/park", {},
     {"challenge_id": "ch1", "sealed_grant_b64": "sealed", "aad_json": '{"a":1}'}, {"grant_id": "g"}, {"grant_id": "g"}),
    ("parked", lambda c: c.parked(), "GET", "/v1/broker/parked", {}, None,
     {"parked": [{"grant_id": "g1"}]}, [{"grant_id": "g1"}]),
    ("parked_missing_key", lambda c: c.parked(), "GET", "/v1/broker/parked", {}, None, {}, []),
    ("identity", lambda c: c.identity(), "GET", "/v1/broker/identity", {}, None, {"broker_epoch": 3}, {"broker_epoch": 3}),
    ("healthz", lambda c: c.healthz(), "GET", "/healthz", {}, None, {"active_policy_sha256": "p"}, {"active_policy_sha256": "p"}),
    ("reserve", lambda c: c.reserve("b-1", ["j1", "j2"], max_jobs=4), "POST", "/v1/broker/batches/b-1/reserve", {},
     {"job_ids": ["j1", "j2"], "max_jobs": 4, "vm_mode": "shared_pool"}, {"reservation": {}}, {"reservation": {}}),
    ("reserve_vm_mode", lambda c: c.reserve("b-1", ["j1"], max_jobs=1, vm_mode="disposable"), "POST",
     "/v1/broker/batches/b-1/reserve", {}, {"job_ids": ["j1"], "max_jobs": 1, "vm_mode": "disposable"}, {"r": 1}, {"r": 1}),
    ("cancel_batch", lambda c: c.cancel_batch("b-1"), "POST", "/v1/broker/batches/b-1/cancel", {}, None,
     {"cancelled": True}, {"cancelled": True}),
    ("release", lambda c: c.release("b-1", {"attempt_id": "a", "worker_pool_state": {"x": [1]}}), "POST",
     "/v1/broker/batches/b-1/release", {}, {"attempt_id": "a", "worker_pool_state": {"x": [1]}}, {"released": 1}, {"released": 1}),
    ("policy", lambda c: c.policy({"signed_policy": {"a": 1}, "rekor_bundle": {"b": 2}}), "POST", "/v1/broker/policy", {},
     {"signed_policy": {"a": 1}, "rekor_bundle": {"b": 2}}, {"updated": True}, {"updated": True}),
]


@pytest.mark.parametrize("token", ["", "relay-secret"])
@pytest.mark.parametrize("case", CASES, ids=[c[0] for c in CASES])
def test_each_method_sends_the_expected_request(case, token) -> None:
    _, call, method, path, query, body, reply, expected = case
    wire = Wire(_json(200, reply))
    assert call(wire.client(relay_token=token)) == expected
    assert len(wire.requests) == 1
    assert wire.sent() == (method, path, query, body)
    auth = wire.requests[0].headers.get("authorization")
    assert auth == (f"Bearer {token}" if token else None)
    assert "x-broker-relay-token" not in wire.requests[0].headers


def test_base_url_trailing_slash_is_dropped() -> None:
    wire = Wire()
    wire.client().healthz()
    assert str(wire.requests[0].url) == f"{BASE}/healthz"


ID_CALLS: list[Callable[[BrokerClient, str], Any]] = [
    lambda c, i: c.reserve(i, ["j"], max_jobs=1),
    lambda c, i: c.cancel_batch(i),
    lambda c, i: c.release(i, {}),
]


@pytest.mark.parametrize("call", ID_CALLS)
def test_path_ids_are_validated_before_any_request(call) -> None:
    wire = Wire()
    client = wire.client()
    for bad in ["", "../x", "a/b", "-x", ".x", "a b", "a?b", "a\n", "x" * 129, "\u00e9"]:
        with pytest.raises(ValueError):
            call(client, bad)
    assert wire.requests == []
    for good in ["x" * 128, "A1._-z", "b-0123456789abcdef"]:
        call(client, good)
    assert [r.url.path.split("/")[4] for r in wire.requests] == ["x" * 128, "A1._-z", "b-0123456789abcdef"]


def test_timeout_maps_to_504() -> None:
    wire = Wire(httpx.ReadTimeout("slow"))
    with pytest.raises(BrokerError) as err:
        wire.client().healthz()
    assert (err.value.status, err.value.detail, err.value.payload, err.value.retry_after) == (504, "broker_timeout", None, None)


def test_only_an_attestation_that_is_tried_again_has_the_short_timeout() -> None:
    wire = Wire()
    client = wire.client()
    client.attestation("n", allocate_challenge=False, timeout=SHORT_TIMEOUT)
    client.attestation("n")
    client.park("ch1", "sealed", "{}")
    limits = [r.extensions["timeout"] for r in wire.requests]
    assert (limits[0]["connect"], limits[0]["read"]) == (4, 16)
    assert [(t["connect"], t["read"]) for t in limits[1:]] == [(20, 20)] * 2


@pytest.mark.parametrize("exc", [httpx.ConnectError("refused"), httpx.ReadError("reset"), httpx.RemoteProtocolError("bad")])
def test_transport_errors_map_to_503(exc) -> None:
    wire = Wire(exc)
    with pytest.raises(BrokerError) as err:
        wire.client().parked()
    assert (err.value.status, err.value.detail) == (503, "broker_unavailable")


def test_http_error_keeps_status_detail_payload_and_retry_after() -> None:
    body = {"detail": "batch_id already reserved with different request", "extra": [1, 2]}
    wire = Wire(_json(409, body, **{"Retry-After": "7"}))
    with pytest.raises(BrokerError) as err:
        wire.client().reserve("b-1", ["j"], max_jobs=1)
    e = err.value
    assert (e.status, e.detail, e.payload, e.retry_after) == (409, body["detail"], body, "7")
    assert "409" in str(e)


def test_detail_is_truncated_to_128_characters() -> None:
    wire = Wire(_json(400, {"detail": "d" * 500}))
    with pytest.raises(BrokerError) as err:
        wire.client().healthz()
    assert err.value.detail == "d" * 128


def test_non_json_error_body_is_a_generic_broker_error() -> None:
    wire = Wire(httpx.Response(500, text="<html>upstream exploded</html>"))
    with pytest.raises(BrokerError) as err:
        wire.client().healthz()
    assert (err.value.status, err.value.detail, err.value.payload, err.value.retry_after) == (500, "broker_error", None, None)


@pytest.mark.parametrize(
    "body, payload",
    [
        ({"detail": [{"loc": ["body"], "msg": "bad"}]}, {"detail": [{"loc": ["body"], "msg": "bad"}]}),  # FastAPI 422
        ({"error": "x"}, {"error": "x"}),
        (["not", "a", "dict"], None),
    ],
)
def test_error_bodies_without_a_string_detail(body, payload) -> None:
    wire = Wire(_json(422, body))
    with pytest.raises(BrokerError) as err:
        wire.client().healthz()
    assert (err.value.status, err.value.detail, err.value.payload) == (422, "broker_error", payload)


def test_a_success_that_is_not_a_json_object_is_a_bad_response() -> None:
    for reply in (httpx.Response(200, text="ok"), _json(200, ["x"])):
        with pytest.raises(BrokerError) as err:
            Wire(reply).client().healthz()
        assert (err.value.status, err.value.detail) == (502, "broker_bad_response")


def test_redirects_are_not_followed() -> None:
    wire = Wire(httpx.Response(307, headers={"Location": "http://elsewhere.example/healthz"}))
    with pytest.raises(BrokerError) as err:
        wire.client().healthz()
    assert err.value.status == 502
    assert len(wire.requests) == 1


def test_identity_falls_back_to_healthz_on_404() -> None:
    wire = Wire(_json(404, {"detail": "Not Found"}), _json(200, {"broker_epoch_id": "boot-1"}))
    assert wire.client(relay_token="t").identity() == {"broker_epoch_id": "boot-1"}
    assert [(r.method, r.url.path) for r in wire.requests] == [("GET", "/v1/broker/identity"), ("GET", "/healthz")]
    assert all(r.headers["authorization"] == "Bearer t" for r in wire.requests)


def test_identity_does_not_fall_back_on_other_errors() -> None:
    wire = Wire(_json(503, {"detail": "broker_unavailable"}), _json(200, {"unused": True}))
    with pytest.raises(BrokerError) as err:
        wire.client().identity()
    assert err.value.status == 503
    assert len(wire.requests) == 1
