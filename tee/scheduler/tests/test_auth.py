"""Authentication: Mac client JWTs, Google worker/cron tokens, worker slot-done signatures, shared secrets.

Keys are generated here (Ed25519 for the hosted client JWKS, RSA for Google) and the JWKS fetchers are
injected, so nothing touches the network and the fake clock makes cache and expiry rules exact.
"""

from __future__ import annotations

import base64
import copy
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from tee_platform.core.crypto import generate_ed25519_keypair, sign_broker_message

from scheduler import auth
from scheduler.auth import (
    AuthError,
    GoogleOidcVerifier,
    HostedJwtClientVerifier,
    WorkerIdentity,
    audiences_for,
    tokens_equal,
    verify_slot_done,
)

NOW = 1_800_000_000.0
DROP = object()  # in an override dict: remove this key


class Clock:
    def __init__(self, now: float = NOW) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


class Jwks:
    """A JWKS fetcher the test controls: the document, an outage switch and a call counter."""

    def __init__(self, *keys: dict) -> None:
        self.keys = list(keys)
        self.down = False
        self.calls = 0

    def __call__(self) -> dict:
        self.calls += 1
        if self.down:
            raise OSError("jwks unreachable")
        return copy.deepcopy({"keys": self.keys})


def _overridden(base: dict, overrides: dict | None) -> dict:
    merged = {**base, **(overrides or {})}
    return {k: v for k, v in merged.items() if v is not DROP}


# --------------------------------------------------------------------------------------------
# Mac client: hosted EdDSA JWT
# --------------------------------------------------------------------------------------------

ISS = "https://hosted.example.com"
AUD = "https://scheduler.example.com"
JWKS_URL = "https://hosted.example.com/.well-known/jwks.json"
ACCOUNT = "acct_1234567"


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _ed_jwk(priv: Ed25519PrivateKey, kid: str) -> dict:
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    x = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": kid, "x": _b64u(x)}


def _client_claims(overrides: dict | None = None) -> dict:
    base = {
        "iss": ISS, "aud": AUD, "sub": ACCOUNT, "scope": "kg:tee-generate", "client_id": "mac-1",
        "jti": "jti-1", "iat": int(NOW), "exp": int(NOW) + 300,
    }
    return _overridden(base, overrides)


def mint(priv: Ed25519PrivateKey, kid: str = "k1", *, claims: dict | None = None, header: dict | None = None,
         payload_json: str | None = None) -> str:
    hdr = _overridden({"alg": "EdDSA", "typ": "JWT", "kid": kid}, header)
    payload = payload_json if payload_json is not None else json.dumps(_client_claims(claims))
    h, p = _b64u(json.dumps(hdr).encode()), _b64u(payload.encode())
    return f"{h}.{p}.{_b64u(priv.sign(f'{h}.{p}'.encode()))}"


@pytest.fixture
def ed() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def jwks(ed) -> Jwks:
    return Jwks(_ed_jwk(ed, "k1"))


@pytest.fixture
def verifier(jwks, clock) -> HostedJwtClientVerifier:
    return HostedJwtClientVerifier(
        jwks_url=JWKS_URL, expected_issuer=ISS, expected_audiences=[AUD], jwks_fetcher=jwks, clock=clock
    )


def _status(exc: pytest.ExceptionInfo[AuthError]) -> tuple[int, str]:
    return exc.value.status, exc.value.detail


def test_valid_client_token_returns_the_account_id(verifier, ed) -> None:
    assert verifier.verify(mint(ed)) == ACCOUNT


def test_issuer_and_audience_match_with_or_without_a_trailing_slash(verifier, ed) -> None:
    assert verifier.verify(mint(ed, claims={"iss": ISS + "/", "aud": AUD + "/"})) == ACCOUNT


@pytest.mark.parametrize(
    "header",
    [{"alg": "HS256"}, {"alg": "none"}, {"typ": "at+jwt"}, {"typ": DROP}, {"jku": "https://evil.example/k"},
     {"crit": ["exp"]}, {"kid": None}, {"kid": ""}],
    ids=["hs256", "none", "bad-typ", "no-typ", "jku", "crit", "null-kid", "empty-kid"],
)
def test_bad_headers_are_unauthorized(verifier, ed, header) -> None:
    with pytest.raises(AuthError) as exc:
        verifier.verify(mint(ed, header=header))
    assert _status(exc) == (401, "unauthorized")


@pytest.mark.parametrize(
    "claims",
    [{"aud": "https://other.example.com"}, {"iss": "https://evil.example.com"}, {"scope": "kg:admin"},
     {"scope": "kg:tee-generate extra"}, {"sub": "x"}, {"sub": "acct 1"}, {"client_id": ""}, {"jti": DROP},
     {"aud": [AUD]}, {"exp": int(NOW) + 3000}, {"iat": True}, {"exp": float(int(NOW) + 300)},
     {"iat": int(NOW) + 31}, {"nbf": int(NOW) + 31}, {"nbf": "soon"}],
    ids=["aud", "iss", "scope", "scope-list", "short-sub", "bad-sub", "empty-client", "no-jti", "aud-array",
         "ttl-too-long", "bool-iat", "float-exp", "iat-future", "nbf-future", "nbf-string"],
)
def test_bad_claims_are_unauthorized(verifier, ed, claims) -> None:
    with pytest.raises(AuthError) as exc:
        verifier.verify(mint(ed, claims=claims))
    assert _status(exc) == (401, "unauthorized")


def test_expiry_allows_thirty_seconds_of_skew_and_no_more(verifier, ed, clock) -> None:
    token = mint(ed, claims={"iat": int(NOW) - 600, "exp": int(NOW) - 600 + 300})
    clock.now = NOW - 600 + 300 + 29  # 29 s past exp: inside the skew
    assert verifier.verify(token) == ACCOUNT
    clock.now = NOW - 600 + 300 + 30  # 30 s past exp: out
    with pytest.raises(AuthError) as exc:
        verifier.verify(token)
    assert _status(exc) == (401, "unauthorized")


def test_signature_from_another_key_or_a_changed_payload_is_unauthorized(verifier, ed) -> None:
    other = Ed25519PrivateKey.generate()
    forged = mint(other)  # right kid, wrong key
    h, p, s = mint(ed).split(".")
    tampered = f"{h}.{_b64u(json.dumps(_client_claims({'sub': 'acct_other'})).encode())}.{s}"
    for token in (forged, tampered):
        with pytest.raises(AuthError) as exc:
            verifier.verify(token)
        assert _status(exc) == (401, "unauthorized")


@pytest.mark.parametrize(
    "make",
    [lambda ed: "", lambda ed: "a.b", lambda ed: mint(ed) + " ", lambda ed: "x" * 9000,
     lambda ed: mint(ed).replace(".", "=.", 1), lambda ed: mint(ed, payload_json='{"sub":"a","sub":"b"}'),
     lambda ed: mint(ed, payload_json="[1]")],
    ids=["empty", "two-parts", "whitespace", "oversize", "padded-base64", "duplicate-json-key", "array-payload"],
)
def test_malformed_tokens_are_unauthorized(verifier, ed, make) -> None:
    with pytest.raises(AuthError) as exc:
        verifier.verify(make(ed))
    assert _status(exc) == (401, "unauthorized")


def test_unknown_kid_is_unauthorized_not_unavailable(verifier, ed) -> None:
    with pytest.raises(AuthError) as exc:
        verifier.verify(mint(ed, kid="nope"))
    assert _status(exc) == (401, "unauthorized")


def test_jwks_outage_with_no_keys_is_503_auth_unavailable(verifier, ed, jwks) -> None:
    jwks.down = True
    with pytest.raises(AuthError) as exc:
        verifier.verify(mint(ed))
    assert _status(exc) == (503, "auth_unavailable")


@pytest.mark.parametrize(
    "doc",
    [{"keys": []}, {"keys": "x"}, [], {"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "k", "x": "AA", "d": "AA"}]},
     {"keys": [{"kty": "RSA", "kid": "k"}, {"kty": "RSA", "kid": "k"}]}],
    ids=["empty", "not-a-list", "not-an-object", "private-key", "duplicate-kid"],
)
def test_an_unusable_jwks_document_is_503_not_a_free_pass(ed, clock, doc) -> None:
    v = HostedJwtClientVerifier(jwks_url=JWKS_URL, expected_issuer=ISS, expected_audiences=[AUD],
                                jwks_fetcher=lambda: doc, clock=clock)
    with pytest.raises(AuthError) as exc:
        v.verify(mint(ed))
    assert _status(exc) == (503, "auth_unavailable")


def test_stale_keys_serve_through_an_outage_for_a_day_then_503(verifier, ed, jwks, clock) -> None:
    assert verifier.verify(mint(ed)) == ACCOUNT
    jwks.down = True
    clock.now = NOW + 3600  # cache expired, outage on: the last good keys still verify
    fresh = mint(ed, claims={"iat": int(clock.now), "exp": int(clock.now) + 300})
    assert verifier.verify(fresh) == ACCOUNT
    assert jwks.calls == 2
    clock.now = NOW + 86_400 + 1
    with pytest.raises(AuthError) as exc:
        verifier.verify(mint(ed, claims={"iat": int(clock.now), "exp": int(clock.now) + 300}))
    assert _status(exc) == (503, "auth_unavailable")


def test_unknown_kid_refreshes_once_per_cooldown_and_picks_up_a_rotated_key(verifier, ed, jwks, clock) -> None:
    rotated = Ed25519PrivateKey.generate()
    new_token = mint(rotated, kid="k2")
    assert verifier.verify(mint(ed)) == ACCOUNT and jwks.calls == 1
    for _ in range(2):  # the second attempt is inside the 10 s cooldown: no second fetch
        with pytest.raises(AuthError) as exc:
            verifier.verify(new_token)
        assert _status(exc) == (401, "unauthorized")
    assert jwks.calls == 2
    jwks.keys.append(_ed_jwk(rotated, "k2"))
    clock.now = NOW + 11
    assert verifier.verify(new_token) == ACCOUNT
    assert jwks.calls == 3


def test_unknown_kid_while_the_jwks_is_down_is_503(verifier, ed, jwks) -> None:
    assert verifier.verify(mint(ed)) == ACCOUNT
    jwks.down = True
    with pytest.raises(AuthError) as exc:
        verifier.verify(mint(ed, kid="k2"))
    assert _status(exc) == (503, "auth_unavailable")
    assert verifier.verify(mint(ed)) == ACCOUNT  # the known kid still verifies from the cache


class HeldJwks(Jwks):
    """While ``hold`` is set, a fetch announces itself and then waits for ``release``."""

    def __init__(self, *keys: dict) -> None:
        super().__init__(*keys)
        self.hold, self.entered, self.release = False, threading.Event(), threading.Event()

    def __call__(self) -> dict:
        if self.hold:
            self.entered.set()
            assert self.release.wait(10)
        return super().__call__()


def _client_verifier(fetcher, clock, **kwargs) -> HostedJwtClientVerifier:
    return HostedJwtClientVerifier(jwks_url=JWKS_URL, expected_issuer=ISS, expected_audiences=[AUD],
                                   jwks_fetcher=fetcher, clock=clock, **kwargs)


def test_a_rotated_kid_is_503_during_an_outage_never_401_until_the_jwks_answers(verifier, ed, jwks, clock) -> None:
    assert verifier.verify(mint(ed)) == ACCOUNT
    jwks.down = True
    rotated = mint(Ed25519PrivateKey.generate(), kid="k2")
    for _ in range(3):  # one failed fetch, then answers from inside the backoff
        with pytest.raises(AuthError) as exc:
            verifier.verify(rotated)
        assert _status(exc) == (503, "auth_unavailable")
    assert jwks.calls == 2
    jwks.down = False
    clock.now = NOW + 10
    with pytest.raises(AuthError) as exc:
        verifier.verify(rotated)  # the JWKS answered and does not list it: now it is a bad token
    assert _status(exc) == (401, "unauthorized")
    assert jwks.calls == 3


def test_concurrent_requests_for_a_rotated_kid_in_an_outage_are_all_503(ed, clock) -> None:
    held = HeldJwks(_ed_jwk(ed, "k1"))
    v = _client_verifier(held, clock)
    assert v.verify(mint(ed)) == ACCOUNT
    held.down, held.hold = True, True
    rotated = mint(Ed25519PrivateKey.generate(), kid="k2")

    def status() -> int:
        with pytest.raises(AuthError) as exc:
            v.verify(rotated)
        return exc.value.status

    with ThreadPoolExecutor(4) as pool:
        first = pool.submit(status)
        assert held.entered.wait(5)
        others = [pool.submit(status) for _ in range(3)]
        time.sleep(0.05)  # let them reach the refresh lock
        held.release.set()
        assert [f.result(5) for f in [first, *others]] == [503] * 4
    assert held.calls == 2


def test_an_expired_cache_serves_its_keys_without_waiting_for_a_slow_fetch_and_backs_off(ed, clock) -> None:
    held = HeldJwks(_ed_jwk(ed, "k1"))
    v = _client_verifier(held, clock)
    assert v.verify(mint(ed)) == ACCOUNT
    held.down, held.hold = True, True
    clock.now = NOW + 301
    token = mint(ed, claims={"iat": int(clock.now), "exp": int(clock.now) + 300})
    with ThreadPoolExecutor(2) as pool:
        refreshing = pool.submit(v.verify, token)
        assert held.entered.wait(5)
        assert pool.submit(v.verify, token).result(5) == ACCOUNT  # the fetch is still held
        assert not refreshing.done()
        held.release.set()
        assert refreshing.result(5) == ACCOUNT
    assert v.verify(token) == ACCOUNT and held.calls == 2  # backed off
    clock.now += 10
    assert v.verify(token) == ACCOUNT and held.calls == 3


def test_a_cold_start_failure_is_retried_after_a_second(verifier, ed, jwks, clock) -> None:
    jwks.down = True
    for _ in range(2):
        with pytest.raises(AuthError) as exc:
            verifier.verify(mint(ed))
        assert _status(exc) == (503, "auth_unavailable")
    assert jwks.calls == 1
    jwks.down = False
    clock.now = NOW + 1
    assert verifier.verify(mint(ed)) == ACCOUNT


def test_the_cache_is_reused_until_its_ttl_then_refetched(verifier, ed, jwks, clock) -> None:
    verifier.verify(mint(ed))
    verifier.verify(mint(ed))
    assert jwks.calls == 1
    clock.now = NOW + 301
    verifier.verify(mint(ed))
    assert jwks.calls == 2


@pytest.mark.parametrize(
    "kwargs",
    [{"jwks_url": "http://hosted.example.com/jwks"}, {"expected_issuer": "http://hosted.example.com"},
     {"expected_audiences": []}, {"required_scope": "two scopes"}, {"max_ttl_seconds": 0},
     {"max_ttl_seconds": 7200}],
    ids=["http-jwks", "http-issuer", "no-audience", "scope-list", "zero-ttl", "huge-ttl"],
)
def test_constructor_rejects_unsafe_settings(kwargs) -> None:
    base = {"jwks_url": JWKS_URL, "expected_issuer": ISS, "expected_audiences": [AUD]}
    with pytest.raises(ValueError):
        HostedJwtClientVerifier(**{**base, **kwargs})


@pytest.mark.parametrize(
    "response, expected",
    [(httpx.Response(200, json=None), 200), (httpx.Response(500, text="no"), 503),
     (httpx.Response(200, content=b'{"keys":[]}' + b" " * 20_000), 503)],
    ids=["ok", "http-500", "oversize"],
)
def test_default_fetcher_reads_https_with_a_size_cap(monkeypatch, ed, clock, response, expected) -> None:
    doc = {"keys": [_ed_jwk(ed, "k1")]}
    if expected == 200:
        response = httpx.Response(200, json=doc)
    real_client = httpx.Client
    monkeypatch.setattr(
        auth.httpx, "Client",
        lambda **kw: real_client(transport=httpx.MockTransport(lambda request: response), **kw),
    )
    v = HostedJwtClientVerifier(jwks_url=JWKS_URL, expected_issuer=ISS, expected_audiences=[AUD], clock=clock)
    if expected == 200:
        assert v.verify(mint(ed)) == ACCOUNT
    else:
        with pytest.raises(AuthError) as exc:
            v.verify(mint(ed))
        assert _status(exc) == (503, "auth_unavailable")


# --------------------------------------------------------------------------------------------
# Worker VMs and Cloud Scheduler: Google OIDC
# --------------------------------------------------------------------------------------------

BASE_URL = "https://scheduler.example.com"
WORKER_SA = "worker@proj-1.iam.gserviceaccount.com"
WORKER_SA_ID = "104567890123456789012"
GOOGLE_ISS = "https://accounts.google.com"


@pytest.fixture(scope="module")
def rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="module")
def other_rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _rsa_jwk(priv: rsa.RSAPrivateKey, kid: str) -> dict:
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(priv.public_key()))
    return {**jwk, "kid": kid, "alg": "RS256", "use": "sig"}


def _google_claims(overrides: dict | None = None) -> dict:
    base = {
        # No iat: PyJWT checks iat against the real clock, which these fake-clock tests do not control.
        "iss": GOOGLE_ISS, "aud": BASE_URL, "exp": int(NOW) + 3600,
        "email": WORKER_SA, "email_verified": True, "sub": WORKER_SA_ID, "azp": WORKER_SA_ID,
        "google": {"compute_engine": {
            "instance_id": "1234567890", "instance_name": "tl-teegen-pool-abc", "zone": "us-central1-a",
            "project_id": "proj-1", "project_number": 42,
        }},
    }
    return _overridden(base, overrides)


def google_token(priv, overrides: dict | None = None, *, kid: str = "g1", algorithm: str = "RS256") -> str:
    key = priv if algorithm != "none" else None
    return jwt.encode(_google_claims(overrides), key, algorithm=algorithm, headers={"kid": kid})


@pytest.fixture
def google_jwks(rsa_key) -> Jwks:
    return Jwks(_rsa_jwk(rsa_key, "g1"))


@pytest.fixture
def google(google_jwks, clock) -> GoogleOidcVerifier:
    return GoogleOidcVerifier(jwks_fetcher=google_jwks, clock=clock)


def _verify(google, token, **overrides):
    kwargs = {"audiences": audiences_for(BASE_URL), "service_account": WORKER_SA, "service_account_id": WORKER_SA_ID}
    return google.verify(token, **{**kwargs, **overrides})


def _rejected(google, token, reason: str, caplog, **overrides) -> None:
    """Assert a 401 for exactly this reason (the verifier logs it), so a test cannot pass for the wrong cause."""
    caplog.clear()
    with pytest.raises(AuthError) as exc:
        _verify(google, token, **overrides)
    assert _status(exc) == (401, "unauthorized")
    assert f"reason={reason}" in caplog.text


def test_worker_token_returns_the_signed_identity(google, rsa_key) -> None:
    ident = _verify(google, google_token(rsa_key))
    assert ident == WorkerIdentity(
        instance_id="1234567890", instance_name="tl-teegen-pool-abc", zone="us-central1-a",
        project_id="proj-1", email=WORKER_SA, sub=WORKER_SA_ID,
    )


def test_cron_token_without_compute_engine_claims_has_empty_vm_fields(google, rsa_key) -> None:
    token = google_token(rsa_key, {"google": DROP, "azp": DROP})
    ident = _verify(google, token, service_account_id="")  # bound by email only
    assert (ident.instance_id, ident.instance_name, ident.zone, ident.project_id) == ("", "", "", "")
    assert (ident.email, ident.sub) == (WORKER_SA, WORKER_SA_ID)


def test_email_matches_case_insensitively_and_numeric_instance_ids_become_strings(google, rsa_key) -> None:
    gce = {"instance_id": 99, "instance_name": "vm", "zone": "z", "project_id": "p"}
    ident = _verify(google, google_token(rsa_key, {"email": WORKER_SA.upper(), "google": {"compute_engine": gce}}))
    assert ident.instance_id == "99" and ident.email == WORKER_SA.upper()


def test_a_token_with_no_email_binds_on_the_numeric_service_account_id(google, rsa_key) -> None:
    ident = _verify(google, google_token(rsa_key, {"email": DROP, "email_verified": DROP}), service_account="")
    assert (ident.email, ident.sub) == ("", WORKER_SA_ID)


@pytest.mark.parametrize(
    "overrides, reason",
    [({"iss": "https://evil.example.com"}, "iss_mismatch"), ({"aud": "https://other.example.com"}, "aud_mismatch"),
     ({"aud": [BASE_URL]}, "aud_mismatch"), ({"exp": int(NOW) - 31}, "expired"), ({"exp": True}, "expired"),
     ({"exp": DROP}, "jwt_decode"), ({"nbf": int(NOW) + 31}, "nbf"), ({"email_verified": False}, "email_unverified"),
     ({"email_verified": DROP}, "email_unverified"),
     ({"email": "intruder@proj-1.iam.gserviceaccount.com"}, "email_mismatch"), ({"sub": "999"}, "sub_mismatch")],
    ids=["iss", "aud", "aud-array", "expired", "bool-exp", "no-exp", "nbf-future", "unverified-email",
         "no-email-verified", "email", "sub"],
)
def test_bad_worker_claims_are_unauthorized(google, rsa_key, caplog, overrides, reason) -> None:
    _rejected(google, google_token(rsa_key, overrides), reason, caplog)


def test_expiry_and_not_before_allow_thirty_seconds_of_skew(google, rsa_key, clock, caplog) -> None:
    clock.now = NOW + 3600 + 29
    assert _verify(google, google_token(rsa_key)).sub == WORKER_SA_ID
    clock.now = NOW + 3600 + 31
    _rejected(google, google_token(rsa_key), "expired", caplog)
    clock.now = NOW
    assert _verify(google, google_token(rsa_key, {"nbf": int(NOW) + 29})).sub == WORKER_SA_ID


@pytest.mark.parametrize("issuer", ["accounts.google.com", GOOGLE_ISS])
def test_both_google_issuer_spellings_are_accepted(google, rsa_key, issuer) -> None:
    assert _verify(google, google_token(rsa_key, {"iss": issuer})).email == WORKER_SA


def test_bad_algorithm_key_or_kid_is_unauthorized(google, rsa_key, other_rsa_key, caplog) -> None:
    _rejected(google, google_token(rsa_key, algorithm="RS384"), "bad_alg", caplog)
    _rejected(google, google_token(None, algorithm="none"), "bad_alg", caplog)
    _rejected(google, google_token(other_rsa_key), "jwt_decode", caplog)  # right kid, wrong key
    _rejected(google, google_token(rsa_key, kid="unknown"), "unknown_kid", caplog)
    _rejected(google, "not-a-jwt", "bad_header", caplog)


def test_identity_binding_rules(google, rsa_key, caplog) -> None:
    token = google_token(rsa_key)
    _rejected(google, token, "missing_args", caplog, service_account="", service_account_id="")
    _rejected(google, token, "missing_args", caplog, audiences=set())
    _rejected(google, token, "email_mismatch", caplog, service_account="")  # the token has an email nobody expects
    no_email = {"email": DROP, "email_verified": DROP}
    _rejected(google, google_token(rsa_key, no_email), "no_identity_claim", caplog, service_account_id="")
    _rejected(google, google_token(rsa_key, {**no_email, "azp": "someone-else"}), "azp_mismatch", caplog)
    assert _verify(google, google_token(rsa_key, {**no_email, "azp": WORKER_SA})).sub == WORKER_SA_ID


def test_google_jwks_is_cached_and_refetched_on_unknown_kid_only_after_the_cooldown(
    google, google_jwks, rsa_key, clock, caplog
) -> None:
    _verify(google, google_token(rsa_key))
    _verify(google, google_token(rsa_key))
    assert google_jwks.calls == 1
    for _ in range(2):  # one fetch for the unknown kid, none inside the 10 s cooldown after it
        _rejected(google, google_token(rsa_key, kid="g2"), "unknown_kid", caplog)
    assert google_jwks.calls == 2
    clock.now = NOW + 11
    _rejected(google, google_token(rsa_key, kid="g2"), "unknown_kid", caplog)
    assert google_jwks.calls == 3


def test_a_google_jwks_outage_fails_closed(google, google_jwks, rsa_key, clock) -> None:
    google_jwks.down = True
    with pytest.raises(AuthError) as exc:
        _verify(google, google_token(rsa_key))
    assert _status(exc) == (503, "auth_unavailable")


def test_iat_is_checked_against_our_clock_with_thirty_seconds_of_skew(google, rsa_key, clock, caplog) -> None:
    clock.now = time.time()  # a real clock: PyJWT's own iat check, with no leeway, would refuse a token 2 s ahead
    exp = int(clock.now) + 3600
    assert _verify(google, google_token(rsa_key, {"iat": int(clock.now) + 2, "exp": exp})).sub == WORKER_SA_ID
    _rejected(google, google_token(rsa_key, {"iat": int(clock.now) + 32, "exp": exp}), "iat", caplog)
    _rejected(google, google_token(rsa_key, {"iat": "now", "exp": exp}), "iat", caplog)


def test_an_empty_google_jwks_keeps_the_keys_we_have(google, google_jwks, rsa_key, clock) -> None:
    _verify(google, google_token(rsa_key))
    google_jwks.keys = []
    clock.now = NOW + 301
    assert _verify(google, google_token(rsa_key)).sub == WORKER_SA_ID
    assert google_jwks.calls == 2


def test_one_malformed_google_key_is_skipped(google, google_jwks, rsa_key, caplog) -> None:
    google_jwks.keys.insert(0, {"kty": "RSA", "kid": "broken", "n": "!!", "e": "AQAB"})
    assert _verify(google, google_token(rsa_key)).sub == WORKER_SA_ID
    assert "google_jwk_skipped kid=broken" in caplog.text


def test_a_rotated_google_kid_in_an_outage_is_503_then_401_once_the_jwks_answers(google, google_jwks, rsa_key, clock,
                                                                                 caplog) -> None:
    _verify(google, google_token(rsa_key))
    google_jwks.down = True
    clock.now = NOW + 11
    for _ in range(2):
        with pytest.raises(AuthError) as exc:
            _verify(google, google_token(rsa_key, kid="g2"))
        assert _status(exc) == (503, "auth_unavailable")
    google_jwks.down = False
    clock.now = NOW + 21
    _rejected(google, google_token(rsa_key, kid="g2"), "unknown_kid", caplog)


def test_a_cached_google_key_serves_an_outage_without_waiting(rsa_key, clock) -> None:
    held = HeldJwks(_rsa_jwk(rsa_key, "g1"))
    google = GoogleOidcVerifier(jwks_fetcher=held, clock=clock)
    _verify(google, google_token(rsa_key))
    held.down, held.hold = True, True
    clock.now = NOW + 301
    with ThreadPoolExecutor(2) as pool:
        refreshing = pool.submit(_verify, google, google_token(rsa_key))
        assert held.entered.wait(5)
        assert pool.submit(_verify, google, google_token(rsa_key)).result(5).sub == WORKER_SA_ID
        assert not refreshing.done()
        held.release.set()
        assert refreshing.result(5).sub == WORKER_SA_ID


def test_audiences_for_covers_the_origin_and_the_url_without_a_trailing_slash() -> None:
    assert audiences_for("https://Scheduler.Example.com/") == {"https://scheduler.example.com", "https://Scheduler.Example.com"}
    assert audiences_for("https://scheduler.example.com/") == {"https://scheduler.example.com"}
    assert audiences_for("https://scheduler.example.com/v1/") == {"https://scheduler.example.com", "https://scheduler.example.com/v1"}
    assert audiences_for("http://scheduler.example.com") == set()
    assert audiences_for("") == set()


# --------------------------------------------------------------------------------------------
# Worker slot-done signature and shared secrets
# --------------------------------------------------------------------------------------------

SLOT_DONE = {"worker_id": "w-1", "job_id": "job-1", "batch_id": "batch-1", "attempt_id": "att-1", "outcome": "completed"}
WORKER_SOURCE = Path(__file__).resolve().parents[2] / "gen_perimeter" / "batch_supervisor.py"
DOMAIN = b"threadline/worker-slot-done/v1\x00"


def _worker_signs(fields: dict) -> tuple[str, str]:
    """What ``batch_supervisor._send_slot_done`` does: a fresh boot key, ``sign_broker_message`` on the five fields."""
    priv, pub = generate_ed25519_keypair()
    return base64.b64encode(pub).decode("ascii"), sign_broker_message(DOMAIN, fields, priv)


def test_the_domain_matches_the_one_the_worker_signs_with() -> None:
    if not WORKER_SOURCE.exists():
        pytest.skip("worker source not in this checkout")
    assert auth.WORKER_SLOT_DONE_SIG_DOMAIN == DOMAIN
    assert 'SIG_DOMAIN_WORKER_SLOT_DONE = b"threadline/worker-slot-done/v1\\x00"' in WORKER_SOURCE.read_text()


def test_a_worker_signature_verifies_and_extra_request_fields_are_ignored() -> None:
    pub, sig = _worker_signs(SLOT_DONE)
    assert verify_slot_done(pub, sig, dict(SLOT_DONE))
    assert verify_slot_done(pub, sig, {**SLOT_DONE, "sig_b64": sig, "extra": 1})


def test_non_ascii_values_sign_and_verify_the_same_way() -> None:
    fields = {**SLOT_DONE, "job_id": "job-é中"}
    pub, sig = _worker_signs(fields)
    assert verify_slot_done(pub, sig, fields)


@pytest.mark.parametrize("name", sorted(SLOT_DONE))
def test_a_changed_field_fails(name) -> None:
    pub, sig = _worker_signs(SLOT_DONE)
    assert not verify_slot_done(pub, sig, {**SLOT_DONE, name: SLOT_DONE[name] + "x"})


def test_wrong_key_or_bad_input_fails() -> None:
    pub, sig = _worker_signs(SLOT_DONE)
    other_pub, _ = _worker_signs(SLOT_DONE)
    assert not verify_slot_done(other_pub, sig, dict(SLOT_DONE))
    short_sig = base64.b64encode(b"\x00" * 63).decode()
    short_pub = base64.b64encode(b"\x00" * 31).decode()
    missing = {k: v for k, v in SLOT_DONE.items() if k != "attempt_id"}
    for args in [(pub, "!!not-base64!!", SLOT_DONE), ("", sig, SLOT_DONE), (pub, short_sig, SLOT_DONE),
                 (short_pub, sig, SLOT_DONE), (pub, sig, missing), (pub, sig, {}), (None, sig, SLOT_DONE),
                 (pub, sig, {**SLOT_DONE, "outcome": None})]:
        assert verify_slot_done(*args) is False  # type: ignore[arg-type]


def test_tokens_equal_is_exact_and_false_for_empty_values() -> None:
    assert tokens_equal("s3cret", "s3cret")
    assert not tokens_equal("s3cret", "s3cret ")
    assert not tokens_equal("s3cre", "s3cret")
    assert not tokens_equal(None, "s3cret")
    assert not tokens_equal("", "")
    assert not tokens_equal("s3cret", "")
    assert tokens_equal("töken", "töken") and not tokens_equal("töken", "token")  # non-ASCII is safe


def test_static_client_tokens_map_tokens_to_accounts_and_refuse_others() -> None:
    from scheduler.auth import StaticClientTokens

    tokens = StaticClientTokens("tok-a=acct-a, tok-b=acct-b")
    assert tokens.verify("tok-a") == "acct-a" and tokens.verify("tok-b") == "acct-b"
    with pytest.raises(AuthError) as err:
        tokens.verify("tok-c")
    assert err.value.status == 401
    with pytest.raises(ValueError):
        StaticClientTokens("no-pairs")
