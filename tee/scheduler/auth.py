"""Authentication for the rolling scheduler.

``HostedJwtClientVerifier`` checks the Mac's hosted EdDSA JWT. ``GoogleOidcVerifier`` checks Google RS256 tokens
from worker VMs and Cloud Scheduler. For both, a JWKS outage is ``503 auth_unavailable``, never ``401``.
``verify_slot_done`` checks a worker's Ed25519 slot-done signature. Every failure raises ``AuthError(status, detail)``.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import re
import threading
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any, Callable, Sequence

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

logger = logging.getLogger("scheduler.auth")

DEFAULT_CLIENT_JWT_SCOPE = "kg:tee-generate"
MAX_JWT_COMPACT_BYTES = 8192
GOOGLE_OIDC_JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs"
GOOGLE_OIDC_ISSUERS = ("https://accounts.google.com", "accounts.google.com")
WORKER_SLOT_DONE_SIG_DOMAIN = b"threadline/worker-slot-done/v1\x00"
_SLOT_DONE_FIELDS = ("worker_id", "job_id", "batch_id", "attempt_id", "outcome")
_SUB_RE = re.compile(r"^[A-Za-z0-9_-]{3,128}$")
_KID_MAX_LEN = 128
_FORBIDDEN_HEADER_KEYS = frozenset({"jku", "x5u", "jwk", "crit"})

JwksFetcher = Callable[[], dict[str, Any]]


class AuthError(Exception):
    """An authentication failure: 401 ``unauthorized`` (bad token) or 503 ``auth_unavailable`` (no keys)."""

    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail


def _unauthorized() -> AuthError:
    return AuthError(401, "unauthorized")


# ---- Signing keys ---------------------------------------------------------------------------


class _JwksCache:
    """Signing keys by kid: one fetch at a time, the last good keys through an outage, and 503 rather than 401
    whenever a failed refresh leaves it unknown whether the kid is good. A request whose key is cached never waits."""

    def __init__(
        self,
        *,
        fetcher: JwksFetcher,
        parser: Callable[[Any], dict[str, Any]],
        clock: Callable[[], float],
        cache_ttl_seconds: float,
        stale_max_seconds: float = 86_400.0,
        unknown_kid_cooldown_seconds: float = 10.0,
        failure_backoff_seconds: float | None = None,
        empty_failure_backoff_seconds: float = 1.0,
        label: str = "jwks",
    ) -> None:
        self._fetcher, self._parser, self._clock, self._label = fetcher, parser, clock, label
        self._cache_ttl_seconds, self._stale_max_seconds = float(cache_ttl_seconds), float(stale_max_seconds)
        self._unknown_kid_cooldown_seconds = float(unknown_kid_cooldown_seconds)
        self._failure_backoff_seconds = float(
            unknown_kid_cooldown_seconds if failure_backoff_seconds is None else failure_backoff_seconds)
        self._empty_failure_backoff_seconds = float(empty_failure_backoff_seconds)
        self._state_lock = threading.Lock()
        self._refresh_lock = threading.Lock()  # single flight: one fetch at a time; the only writer of the keys
        self._keys: dict[str, Any] = {}
        self._fetched_at = 0.0
        self._last_unknown_kid_refresh_at: float | None = None
        self._last_refresh_failed = False
        self._last_refresh_failed_at: float | None = None

    def _stale_usable(self, now: float) -> bool:
        return bool(self._keys) and (now - self._fetched_at) <= self._stale_max_seconds

    def _lookup(self, kid: str, now: float) -> tuple[Any | None, bool, bool, bool]:
        """Under the state lock: (fresh cached key, whether a refresh is due, cache is fresh, cache is usable)."""
        fresh = bool(self._keys) and (now - self._fetched_at) < self._cache_ttl_seconds
        stale_usable = self._stale_usable(now)
        if fresh and kid in self._keys:
            return self._keys[kid], False, fresh, stale_usable
        backoff = self._failure_backoff_seconds if stale_usable else self._empty_failure_backoff_seconds
        backed_off = (self._last_refresh_failed and self._last_refresh_failed_at is not None
                      and (now - self._last_refresh_failed_at) < backoff)
        cooled = (self._last_unknown_kid_refresh_at is None
                  or (now - self._last_unknown_kid_refresh_at) >= self._unknown_kid_cooldown_seconds)
        need_refresh = not backed_off and (not fresh or (kid not in self._keys and cooled))
        return None, need_refresh, fresh, stale_usable

    def get(self, kid: str) -> Any:
        with self._state_lock:
            key, need_refresh, _, stale_usable = self._lookup(kid, self._clock())
            stale_key = self._keys.get(kid) if stale_usable else None
        if key is not None:
            return key

        failed_here = False
        if need_refresh:
            if not self._refresh_lock.acquire(blocking=stale_key is None):
                return stale_key  # someone is already fetching and this key still verifies: do not wait
            try:
                with self._state_lock:
                    key, need_refresh, fresh, _ = self._lookup(kid, self._clock())
                if key is not None:
                    return key  # another thread refreshed while this one waited
                if need_refresh:
                    failed_here = not self._refresh(unknown_kid=fresh)
            finally:
                self._refresh_lock.release()

        now = self._clock()
        with self._state_lock:
            stale_usable = self._stale_usable(now)
            if stale_usable and kid in self._keys:
                return self._keys[kid]  # a failed refresh falls back to the last good keys
            if not stale_usable or failed_here or self._last_refresh_failed:
                raise AuthError(503, "auth_unavailable")
        raise _unauthorized()

    def _refresh(self, *, unknown_kid: bool) -> bool:
        """Under the refresh lock. ``unknown_kid``: the cache was fresh, so only the missing kid caused this fetch."""
        try:
            parsed = self._parser(self._fetcher())
        except Exception as exc:
            logger.warning("%s_refresh_failed err=%s", self._label, type(exc).__name__)
            with self._state_lock:  # the unknown-kid cooldown stays: a failed fetch says nothing about the kid
                self._last_refresh_failed, self._last_refresh_failed_at = True, self._clock()
            return False
        done_at = self._clock()
        with self._state_lock:
            self._keys, self._fetched_at = parsed, done_at
            self._last_refresh_failed, self._last_refresh_failed_at = False, None
            if unknown_kid:
                self._last_unknown_kid_refresh_at = done_at
        return True


# ---- Mac client: hosted EdDSA JWT -----------------------------------------------------------


def _strict_json_loads(raw: bytes | str) -> Any:
    """Parse JSON and reject duplicate object keys, which would let two parsers disagree."""

    def _no_dupes(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw
    return json.loads(text, object_pairs_hook=_no_dupes)


def _b64url_decode_strict(segment: str) -> bytes:
    if not segment or any(c.isspace() for c in segment) or "=" in segment:
        raise ValueError("invalid base64url segment")
    raw = base64.urlsafe_b64decode((segment + "=" * ((4 - len(segment) % 4) % 4)).encode("ascii"))
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != segment:  # canonical unpadded form only
        raise ValueError("non-canonical base64url segment")
    return raw


def _is_genuine_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _bounded_text(value: Any, max_len: int = 256) -> bool:
    return isinstance(value, str) and bool(value.strip()) and len(value) <= max_len


def _normalize_origin(url: str) -> str:
    cleaned = url.strip().rstrip("/")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
        raise ValueError(f"invalid https URL: {url!r}")
    if parsed.query or parsed.fragment:
        raise ValueError(f"URL must not contain query or fragment: {url!r}")
    return cleaned


def _validate_jwks_url(url: str, *, allow_insecure_http: bool = False) -> str:
    cleaned = url.strip()
    parsed = urllib.parse.urlparse(cleaned)
    if not parsed.netloc or parsed.username or parsed.password:
        raise ValueError("JWKS URL must not contain userinfo and must have a host")
    if parsed.scheme == "https" or (allow_insecure_http and parsed.scheme == "http"):
        return cleaned
    raise ValueError("JWKS URL must use https://")


def parse_strict_ed25519_jwks(doc: Any) -> dict[str, Ed25519PublicKey]:
    """Parse an Ed25519-only OKP JWKS document, rejecting duplicate kids and private key material."""
    if not isinstance(doc, dict) or not isinstance(doc.get("keys"), list):
        raise ValueError("invalid JWKS document")
    parsed: dict[str, Ed25519PublicKey] = {}
    seen_kids: set[str] = set()
    for entry in doc["keys"]:
        if not isinstance(entry, dict):
            raise ValueError("invalid JWKS key entry")
        kid = entry.get("kid")
        if not isinstance(kid, str) or not kid or len(kid) > _KID_MAX_LEN:
            raise ValueError("invalid or missing kid in JWKS")
        if kid in seen_kids:
            raise ValueError(f"duplicate kid in JWKS: {kid!r}")
        seen_kids.add(kid)
        if "d" in entry:
            raise ValueError("JWKS entry must not contain private key material")
        if entry.get("kty") != "OKP" or entry.get("crv") != "Ed25519":
            continue
        if entry.get("alg") not in (None, "EdDSA") or entry.get("use") not in (None, "sig"):
            continue  # not a signing key we use
        x_val = entry.get("x")
        if not isinstance(x_val, str) or not x_val:
            raise ValueError("missing Ed25519 x coordinate")
        if len(_b64url_decode_strict(x_val)) != 32:
            raise ValueError("Ed25519 key must be exactly 32 bytes")
        key = jwt.PyJWK.from_dict(entry).key
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError("JWKS key is not Ed25519PublicKey")
        parsed[kid] = key
    if not parsed:
        raise ValueError("JWKS document contains no usable Ed25519 signing keys")
    return parsed


class HostedJwtClientVerifier:
    """Verifies the short-lived hosted EdDSA JWTs minted for Mac clients; ``verify`` returns the account id."""

    def __init__(
        self,
        *,
        jwks_url: str,
        expected_issuer: str,
        expected_audiences: Sequence[str],
        required_scope: str = DEFAULT_CLIENT_JWT_SCOPE,
        max_ttl_seconds: int = 900,
        clock_skew_seconds: int = 30,
        jwks_timeout_seconds: float = 5.0,
        jwks_max_bytes: int = 16 * 1024,
        cache_ttl_seconds: float = 300.0,
        stale_max_seconds: float = 86_400.0,
        unknown_kid_cooldown_seconds: float = 10.0,
        failure_backoff_seconds: float | None = None,
        empty_failure_backoff_seconds: float = 1.0,
        jwks_fetcher: JwksFetcher | None = None,
        clock: Callable[[], float] = time.time,
        allow_insecure_http: bool = False,
    ) -> None:
        self._jwks_url = _validate_jwks_url(jwks_url, allow_insecure_http=allow_insecure_http)
        self._issuer = _normalize_origin(expected_issuer)
        audiences = tuple(dict.fromkeys(_normalize_origin(a) for a in expected_audiences if a and a.strip()))
        if not audiences:
            raise ValueError("expected_audiences must contain at least one https origin")
        self._audiences: frozenset[str] = frozenset(audiences)
        self._required_scope = required_scope.strip()
        if not self._required_scope or len(self._required_scope.split()) != 1:
            raise ValueError("required_scope must be a single non-empty scope token")
        if max_ttl_seconds <= 0 or max_ttl_seconds > 3600:
            raise ValueError("max_ttl_seconds must be in 1..3600")
        self._max_ttl_seconds, self._clock_skew_seconds = int(max_ttl_seconds), int(clock_skew_seconds)
        self._jwks_timeout_seconds, self._jwks_max_bytes = float(jwks_timeout_seconds), int(jwks_max_bytes)
        self._clock = clock
        self._cache = _JwksCache(
            fetcher=jwks_fetcher or self._default_jwks_fetcher, parser=parse_strict_ed25519_jwks, clock=clock,
            cache_ttl_seconds=cache_ttl_seconds, stale_max_seconds=stale_max_seconds,
            unknown_kid_cooldown_seconds=unknown_kid_cooldown_seconds, failure_backoff_seconds=failure_backoff_seconds,
            empty_failure_backoff_seconds=empty_failure_backoff_seconds, label="client_jwks",
        )

    def _default_jwks_fetcher(self) -> dict[str, Any]:
        chunks: list[bytes] = []
        total = 0
        with httpx.Client(timeout=self._jwks_timeout_seconds, follow_redirects=False, trust_env=False) as client:
            with client.stream("GET", self._jwks_url, headers={"Accept": "application/json"}) as resp:
                if resp.status_code != 200:
                    raise RuntimeError(f"JWKS endpoint returned HTTP {resp.status_code}")
                for chunk in resp.iter_bytes():
                    total += len(chunk)
                    if total > self._jwks_max_bytes:
                        raise RuntimeError("JWKS response exceeds maximum size")
                    chunks.append(chunk)
        doc = _strict_json_loads(b"".join(chunks))
        if not isinstance(doc, dict):
            raise ValueError("JWKS response must be a JSON object")
        return doc

    def verify(self, token: str) -> str:
        """Verify a compact EdDSA JWT and return the account id (its ``sub``)."""
        if not isinstance(token, str) or not token or len(token) > MAX_JWT_COMPACT_BYTES:
            raise _unauthorized()
        if any(c.isspace() for c in token) or token.count(".") != 2:
            raise _unauthorized()
        hdr_b64, pay_b64, sig_b64 = token.split(".")
        try:
            header = _strict_json_loads(_b64url_decode_strict(hdr_b64))
            payload = _strict_json_loads(_b64url_decode_strict(pay_b64))
            sig_bytes = _b64url_decode_strict(sig_b64)
        except Exception as exc:
            raise _unauthorized() from exc
        if not isinstance(header, dict) or not isinstance(payload, dict) or len(sig_bytes) != 64:
            raise _unauthorized()

        # Header: EdDSA only, typ JWT, a kid, and no key-injection fields.
        kid = header.get("kid")
        if header.get("alg") != "EdDSA" or header.get("typ") != "JWT" or _FORBIDDEN_HEADER_KEYS.intersection(header):
            raise _unauthorized()
        if not isinstance(kid, str) or not kid or len(kid) > _KID_MAX_LEN:
            raise _unauthorized()
        try:
            self._cache.get(kid).verify(sig_bytes, f"{hdr_b64}.{pay_b64}".encode("ascii"))
        except InvalidSignature as exc:
            raise _unauthorized() from exc

        # Claims.
        iss, aud, sub, scope = (payload.get(name) for name in ("iss", "aud", "sub", "scope"))
        iat, exp = payload.get("iat"), payload.get("exp")
        if not (
            isinstance(iss, str) and iss.rstrip("/") == self._issuer
            and isinstance(aud, str) and aud.rstrip("/") in self._audiences
            and isinstance(sub, str) and _SUB_RE.fullmatch(sub)
            and scope == self._required_scope
            and _bounded_text(payload.get("client_id"))
            and _bounded_text(payload.get("jti"))
            and _is_genuine_int(iat)
            and _is_genuine_int(exp)
            and 0 < exp - iat <= self._max_ttl_seconds
        ):
            raise _unauthorized()
        now = self._clock()
        if iat > now + self._clock_skew_seconds or exp <= now - self._clock_skew_seconds:
            raise _unauthorized()
        if "nbf" in payload:
            nbf = payload["nbf"]
            if not _is_genuine_int(nbf) or nbf > now + self._clock_skew_seconds:
                raise _unauthorized()
        return sub


# ---- Worker VMs and Cloud Scheduler: Google OIDC --------------------------------------------


@dataclass(frozen=True)
class WorkerIdentity:
    """The signed identity of a verified Google token. Empty strings mean the claim was absent."""

    instance_id: str
    instance_name: str
    zone: str
    project_id: str
    email: str
    sub: str


def _default_google_jwks_fetcher() -> dict[str, Any]:
    with httpx.Client(timeout=10.0, trust_env=False, follow_redirects=False) as client:
        resp = client.get(GOOGLE_OIDC_JWKS_URL)
        resp.raise_for_status()
        return resp.json()


def _parse_google_jwks(doc: Any) -> dict[str, Any]:
    """The usable RSA signing keys by kid. One bad entry is skipped; none at all fails the refresh, keeping the old keys."""
    if not isinstance(doc, dict) or not isinstance(doc.get("keys"), list):
        raise ValueError("invalid google jwks document")
    parsed: dict[str, Any] = {}
    for entry in doc["keys"]:
        if not isinstance(entry, dict) or entry.get("kty") != "RSA":
            continue
        if entry.get("alg") not in (None, "RS256") or entry.get("use") not in (None, "sig"):
            continue
        kid = entry.get("kid")
        if isinstance(kid, str) and kid:
            try:
                parsed[kid] = jwt.PyJWK.from_dict(entry).key
            except Exception:  # noqa: BLE001 - whatever is wrong with this key, the others still verify
                logger.warning("google_jwk_skipped kid=%s", kid)
    if not parsed:
        raise ValueError("google jwks document contains no usable RSA signing keys")
    return parsed


def audiences_for(base_url: str) -> set[str]:
    """Audiences a Google token for this service may carry: ``https://host`` (lowercased) and the URL without a trailing slash."""
    if not base_url:
        return set()
    parsed = urllib.parse.urlsplit(base_url.strip())
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        return set()
    origin = f"https://{parsed.netloc.lower()}"
    stripped = base_url.strip().rstrip("/")
    if stripped.lower().startswith(origin):
        return {origin, stripped}
    return {origin, f"{origin}{parsed.path}".rstrip("/")}


class GoogleOidcVerifier:
    """Verifies Google RS256 OIDC ID tokens against cached Google JWKS."""

    def __init__(
        self,
        *,
        jwks_fetcher: JwksFetcher | None = None,
        clock: Callable[[], float] = time.time,
        cache_ttl_seconds: float = 300.0,
        refresh_cooldown_seconds: float = 10.0,
        stale_max_seconds: float = 86_400.0,
        failure_backoff_seconds: float | None = None,
        empty_failure_backoff_seconds: float = 1.0,
    ) -> None:
        self._clock = clock
        self._cache = _JwksCache(
            fetcher=jwks_fetcher or _default_google_jwks_fetcher, parser=_parse_google_jwks, clock=clock,
            cache_ttl_seconds=cache_ttl_seconds, stale_max_seconds=stale_max_seconds,
            unknown_kid_cooldown_seconds=refresh_cooldown_seconds, failure_backoff_seconds=failure_backoff_seconds,
            empty_failure_backoff_seconds=empty_failure_backoff_seconds, label="google_jwks",
        )

    @staticmethod
    def _reject(reason: str) -> AuthError:
        logger.warning("worker_oidc_rejected reason=%s", reason)
        return _unauthorized()

    def verify(
        self,
        token: str,
        *,
        audiences: set[str],
        service_account: str = "",
        service_account_id: str = "",
    ) -> WorkerIdentity:
        """Verify a Google OIDC JWT bound to the expected service account (email) and/or numeric id (sub)."""
        expected_email = service_account or None
        expected_sub = service_account_id or None
        if not token or len(token) > 32768 or not audiences or (not expected_email and not expected_sub):
            raise self._reject("missing_args")
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError:
            raise self._reject("bad_header") from None
        if header.get("alg") != "RS256" or header.get("crit") is not None:
            raise self._reject("bad_alg")
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise self._reject("missing_kid")
        try:
            signing_key = self._cache.get(kid)
        except AuthError as exc:
            if exc.status != 401:
                raise  # no keys to judge by: 503, so the worker or cron retries
            raise self._reject("unknown_kid") from None
        try:
            claims = jwt.decode(
                token,
                signing_key,
                algorithms=["RS256"],
                # The time claims are checked below against our clock, with 30 s of skew; PyJWT allows none on iat.
                options={"verify_aud": False, "verify_exp": False, "verify_nbf": False, "verify_iat": False,
                         "require": ["exp", "iss", "aud"]},
            )
        except jwt.PyJWTError:
            raise self._reject("jwt_decode") from None

        now = self._clock()
        exp = claims.get("exp")
        if isinstance(exp, bool) or not isinstance(exp, (int, float)) or now > float(exp) + 30.0:
            raise self._reject("expired")
        nbf = claims.get("nbf")
        if nbf is not None and (isinstance(nbf, bool) or not isinstance(nbf, (int, float)) or now + 30.0 < float(nbf)):
            raise self._reject("nbf")
        iat = claims.get("iat")
        if iat is not None and (isinstance(iat, bool) or not isinstance(iat, (int, float)) or float(iat) > now + 30.0):
            raise self._reject("iat")
        if claims.get("iss") not in GOOGLE_OIDC_ISSUERS:
            raise self._reject("iss_mismatch")
        aud = claims.get("aud")
        if not isinstance(aud, str) or aud not in audiences:
            raise self._reject("aud_mismatch")

        verified_email = verified_sub = ""
        sub = claims.get("sub")
        if "email" in claims:
            # A token carrying an email must carry a verified one that matches the expected account.
            if claims.get("email_verified") is not True:
                raise self._reject("email_unverified")
            email = claims.get("email")
            if not expected_email or not isinstance(email, str) or not hmac.compare_digest(email.lower(), expected_email.lower()):
                raise self._reject("email_mismatch")
            verified_email = email
            if sub is not None:
                if expected_sub is not None and (not isinstance(sub, str) or not hmac.compare_digest(sub, expected_sub)):
                    raise self._reject("sub_mismatch")
                verified_sub = sub if isinstance(sub, str) else ""
        else:
            # No email claim: the numeric service account id (sub) is the identity.
            if not expected_sub:
                raise self._reject("no_identity_claim")
            if not isinstance(sub, str) or not hmac.compare_digest(sub, expected_sub):
                raise self._reject("sub_mismatch")
            verified_sub = sub
            azp = claims.get("azp")
            if azp is not None and not (
                isinstance(azp, str)
                and (
                    hmac.compare_digest(azp, expected_sub)
                    or (expected_email is not None and hmac.compare_digest(azp.lower(), expected_email.lower()))
                )
            ):
                raise self._reject("azp_mismatch")

        google_claim = claims.get("google")
        gce = google_claim.get("compute_engine") if isinstance(google_claim, dict) else None
        gce = gce if isinstance(gce, dict) else {}
        raw_iid = gce.get("instance_id")
        instance_id = ""
        if isinstance(raw_iid, int) and not isinstance(raw_iid, bool) and raw_iid > 0:
            instance_id = str(raw_iid)
        elif isinstance(raw_iid, str) and raw_iid.isdigit():
            instance_id = raw_iid

        def _text(name: str) -> str:
            value = gce.get(name)
            return value if isinstance(value, str) else ""

        return WorkerIdentity(
            instance_id=instance_id,
            instance_name=_text("instance_name"),
            zone=_text("zone"),
            project_id=_text("project_id"),
            email=verified_email,
            sub=verified_sub,
        )


# ---- Worker slot-done signature and shared secrets ------------------------------------------


def verify_slot_done(pub_b64: str, sig_b64: str, fields: dict) -> bool:
    """Check the worker's per-boot Ed25519 signature over a slot-done message.

    ``fields`` carries ``worker_id, job_id, batch_id, attempt_id, outcome``. The worker signs
    ``WORKER_SLOT_DONE_SIG_DOMAIN + canonical_json(fields)`` (``batch_supervisor._send_slot_done``).
    Malformed input, a wrong key or a changed field returns False.
    """
    try:
        pub_raw = base64.b64decode(pub_b64.encode("ascii"), validate=True)
        sig_raw = base64.b64decode(sig_b64.encode("ascii"), validate=True)
        if len(pub_raw) != 32 or len(sig_raw) != 64:
            return False
        body = {name: fields[name] for name in _SLOT_DONE_FIELDS}
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
        Ed25519PublicKey.from_public_bytes(pub_raw).verify(sig_raw, WORKER_SLOT_DONE_SIG_DOMAIN + canonical.encode("utf-8"))
        return True
    except Exception:  # noqa: BLE001 - every failure, including bad base64 and missing fields, means "not valid"
        return False


def unverified_iat(token: str) -> int | None:
    """The issue time in a JWT, not checked here: only for putting tokens the key broker has accepted in order."""
    try:
        iat = _strict_json_loads(_b64url_decode_strict(token.split(".")[1]))["iat"]
    except (ValueError, LookupError, TypeError):
        return None
    return iat if _is_genuine_int(iat) else None


def tokens_equal(presented: str | None, expected: str) -> bool:
    """Constant-time secret comparison; False when either side is empty."""
    if not presented or not expected:
        return False
    return hmac.compare_digest(
        hashlib.sha256(presented.encode("utf-8")).digest(),
        hashlib.sha256(expected.encode("utf-8")).digest(),
    )


class StaticClientTokens:
    """Dev and beta only (``TL_ALLOW_STATIC_CLIENT_TOKENS_DEV=1``): fixed bearer tokens mapped to accounts."""

    def __init__(self, spec: str) -> None:
        pairs = [p.split("=", 1) for p in spec.split(",") if "=" in p]
        self._tokens = [(t.strip(), a.strip()) for t, a in pairs if t.strip() and a.strip()]
        if not self._tokens:
            raise ValueError("TL_STATIC_CLIENT_TOKENS must list token=account pairs")

    def verify(self, token: str) -> str:
        for expected, account in self._tokens:
            if tokens_equal(token, expected):
                return account
        raise AuthError(401, "unauthorized")
