"""Verify a published brokered-mode release offline, from its five public trust files.

    python3 -m tee.verify.verify_public_release \\
      --trust-dir macapp/Resources/TEE \\
      --roots-lock-swift macapp/Sources/ThreadlineTEECore

The five files are ``roots-v1.json``, ``signed-policy.json`` and ``rekor-bundle.json`` (the worker release
policy), and ``signed-broker-release.json`` and ``broker-release-rekor-bundle.json`` (the key broker release).
The tool makes no network calls. It checks the roots file against a pinned SHA-256, the threshold signatures,
validity windows and version floors, the Rekor inclusion proofs, and that the two signed documents agree.
Optionally it compares image digests you rebuilt yourself, and a ``closed-pins.json`` manifest. Warnings name what a
pass does not show; they do not change the verdict.

A roots pin (``--expected-roots-sha256`` or ``--roots-lock-swift``) is required, because whoever supplied the
files also supplied the root keys. ``--allow-unpinned-roots`` waives it; a pass then only shows that the files
agree with each other.

Exit codes: 0 every check passed, 1 a check failed (including a malformed digest or an unreadable file),
2 the command line itself is invalid.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import re
import sys
import time
from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from tee.verify import release_sign, trust_bundle

REPORT_SCHEMA = "threadline-public-release-verification-v1"
CLOSED_PINS_SCHEMA = "threadline-closed-pins-v1"
CLOSED_CODE_FORMAT = "ustar-py-v1"
WEIGHTS_FORMAT = "files-v1"

# Same value as policy_audit.PROD_REKOR_LOG_IDS (a test keeps them equal). The ID is the SHA-256 of the DER public
# key of the public-good Sigstore log, https://rekor.sigstore.dev/api/v1/log/publicKey.
PROD_REKOR_LOG_IDS = frozenset({
    "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d",
})
PROD_REKOR_ALGORITHM = "ecdsa-p256-sha256"
# DER SubjectPublicKeyInfo header of a P-256 key; the 65-byte uncompressed point follows it.
_P256_SPKI_HEADER = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
_PROD_REKOR_ORIGIN = re.compile(r"rekor\.sigstore\.dev(?: - [0-9]+)?")

# (argument, file name inside --trust-dir)
TRUST_FILES = (
    ("roots", "roots-v1.json"),
    ("signed_policy", "signed-policy.json"),
    ("policy_rekor_bundle", "rekor-bundle.json"),
    ("signed_broker_release", "signed-broker-release.json"),
    ("broker_rekor_bundle", "broker-release-rekor-bundle.json"),
)

# The Mac app accepts grant lifetimes in this range only (BrokerProtocol.swift).
MIN_GRANT_TTL_SECONDS = 60
MAX_GRANT_TTL_SECONDS = 86_400

_HEX64 = re.compile(r"[0-9a-f]{64}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


class CheckFailed(ValueError):
    """A verification check did not hold. The message is safe to show."""


class _Skipped(Exception):
    def __init__(self, reason: str, detail: str):
        super().__init__(detail)
        self.reason = reason  # "not_requested", or "blocked" by an earlier failure


def _require(condition: Any, message: str) -> None:
    if not condition:
        raise CheckFailed(message)


# ---- Field validation ----------------------------------------------------

def _is_int(value: Any, minimum: int) -> bool:
    return type(value) is int and value >= minimum  # type(), because bool is an int


def _int_field(doc: dict, name: str, minimum: int = 0) -> int:
    _require(_is_int(doc.get(name), minimum), f"{name} must be an integer >= {minimum}")
    return doc[name]


def _str_field(doc: dict, name: str) -> str:
    _require(isinstance(doc.get(name), str) and doc[name], f"{name} must be a non-empty string")
    return doc[name]


def _list_field(doc: dict, name: str) -> list:
    _require(isinstance(doc.get(name), list) and doc[name], f"{name} must be a non-empty list")
    return doc[name]


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and _HEX64.fullmatch(value) is not None


def _is_digest(value: Any) -> bool:
    return isinstance(value, str) and _DIGEST.fullmatch(value) is not None


def _digest_list(doc: dict, name: str) -> list[str]:
    values = _list_field(doc, name)
    _require(all(map(_is_digest, values)), f"{name} must contain only sha256:<64 lowercase hex> values")
    return values


def _zone_prefixes(doc: dict) -> list[str]:
    zones = _list_field(doc, "allowed_zone_prefixes")
    _require(all(isinstance(z, str) and z for z in zones), "allowed_zone_prefixes must contain only non-empty strings")
    return zones


def _same(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("ascii"), b.encode("ascii"))


# ---- Files and errors ----------------------------------------------------

_BUNDLE_REASONS = {
    "file_unavailable": "the file is missing or cannot be read",
    "file_too_large": "the file is larger than 1 MiB",
    "invalid_json": "not strict JSON (malformed, a duplicate key, a non-integer number, or nested too deeply)",
}


def _explain(exc: Exception) -> str:
    if isinstance(exc, trust_bundle.BundleError):
        return _BUNDLE_REASONS.get(exc.reason, exc.reason)
    if isinstance(exc, release_sign.InvalidSignature):
        return "the signature is invalid"
    if isinstance(exc, KeyError):
        return f"missing field {exc.args[0] if exc.args else ''}"
    if isinstance(exc, ValueError) and str(exc):
        return str(exc)
    return f"malformed document ({type(exc).__name__})"


def _read(path: Path, label: str) -> bytes:
    try:
        return trust_bundle.bounded_read(path, trust_bundle.MAX_BYTES)
    except ValueError as exc:
        raise CheckFailed(f"{label}: {_explain(exc)}") from exc


def _json_object(raw: bytes, label: str) -> dict:
    try:
        doc = trust_bundle.strict_json(raw)
    except ValueError as exc:
        raise CheckFailed(f"{label}: {_explain(exc)}") from exc
    _require(isinstance(doc, dict), f"{label}: expected a JSON object")
    return doc


# ---- Roots pin in the Swift sources --------------------------------------

_SWIFT_TOKEN = re.compile(r'//[^\n]*|/\*|"""|"(?:[^"\\\n]|\\.)*"')
_SWIFT_DIRECTIVE = re.compile(r"[ \t]*#[ \t]*(if|elseif|else|endif)\b(.*)")
_SWIFT_PIN = re.compile(
    r"\b(?:let|var)\s+(expectedProductionRootsSHA256|productionRootsSHA256)\b\s*(?::[^=\n]+)?=\s*([^\n;]*)"
)
# What a production build defines. Any other compilation condition is unknown, and both of its branches are read.
_SWIFT_FLAGS = {"BACKSTORY_BETA": False, "DEBUG": False, "true": True, "false": False}


def _swift_code(text: str) -> str:
    """Blank comments (which nest) and multi-line strings; keep ordinary strings and line breaks."""
    out: list[str] = []
    pos = 0
    while match := _SWIFT_TOKEN.search(text, pos):
        out.append(text[pos:match.start()])
        token, end = match.group(), match.end()
        if token == "/*":
            depth = 1
            while depth:
                mark = re.compile(r"/\*|\*/").search(text, end)
                _require(mark, "unterminated comment in the Swift source")
                depth += 1 if mark.group() == "/*" else -1
                end = mark.end()
        elif token == '"""':
            close = text.find('"""', end)
            _require(close >= 0, "unterminated string in the Swift source")
            end = close + 3
        elif token.startswith('"'):
            out.append(token)
            pos = end
            continue
        out.append(" " + "\n" * text.count("\n", match.start(), end))
        pos = end
    out.append(text[pos:])
    return "".join(out)


def _swift_condition(text: str) -> bool | None:
    """Evaluate an ``#if`` condition for a production build; None when it depends on something unknown."""
    tokens = re.findall(r"&&|\|\||!|\(|\)|[^\s()!&|]+", text)

    def primary() -> bool | None:
        token = tokens.pop(0) if tokens else ""
        if token == "!":
            value = primary()
            return None if value is None else not value
        if token == "(":
            value = either()
            _require(tokens and tokens.pop(0) == ")", "unreadable #if condition in the Swift source")
            return value
        _require(token and token not in (")", "&&", "||"), "unreadable #if condition in the Swift source")
        if tokens and tokens[0] == "(":  # os(macOS), canImport(X), swift(>=6)
            while tokens and tokens.pop(0) != ")":
                pass
            return None
        return _SWIFT_FLAGS.get(token)

    def both() -> bool | None:
        value = primary()
        while tokens and tokens[0] == "&&":
            tokens.pop(0)
            other = primary()
            value = False if False in (value, other) else None if None in (value, other) else True
        return value

    def either() -> bool | None:
        value = both()
        while tokens and tokens[0] == "||":
            tokens.pop(0)
            other = both()
            value = True if True in (value, other) else None if None in (value, other) else False
        return value

    result = either()
    _require(not tokens, "unreadable #if condition in the Swift source")
    return result


def _swift_production_code(text: str) -> str:
    """The source lines a production (non-beta, non-debug) build can compile."""
    kept: list[str] = []
    stack: list[list[bool]] = []  # [parent active, an earlier branch was certainly taken, this branch active]
    for line in _swift_code(text).split("\n"):
        active = stack[-1][2] if stack else True
        match = _SWIFT_DIRECTIVE.match(line)
        if not match:
            if active:
                kept.append(line)
            continue
        kind, condition = match.groups()
        if kind == "if":
            value = _swift_condition(condition)
            stack.append([active, value is True, active and value is not False])
            continue
        _require(stack, f"#{kind} without #if in the Swift source")
        if kind == "endif":
            stack.pop()
            continue
        parent, taken, _ = stack[-1]
        value = True if kind == "else" else _swift_condition(condition)
        stack[-1] = [parent, taken or value is True, parent and not taken and value is not False]
    _require(not stack, "#if without #endif in the Swift source")
    return "\n".join(kept)


def _swift_pins(path: Path, names: tuple[str, ...]) -> tuple[set[str | None], bool]:
    """Pins a production build assigns to ``names`` (None for nil), and whether one defers to ``AppFlavor``."""
    try:
        text = _read(path, path.name).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CheckFailed(f"{path.name}: not UTF-8 text") from exc
    pins: set[str | None] = set()
    delegated = False
    for name, value in _SWIFT_PIN.findall(_swift_production_code(text)):
        if name not in names:
            continue
        value = value.strip()
        if value == "nil":
            pins.add(None)
        elif value == "AppFlavor.productionRootsSHA256":
            delegated = True
        else:
            literal = re.fullmatch(r'"([0-9a-fA-F]{64})"\s*\}?', value)
            _require(literal, f"{path.name}: {name} is not a 64-hex string literal")
            pins.add(literal.group(1).lower())
    return pins, delegated


def extract_roots_sha256_from_swift(path: Path) -> str:
    """Return the roots SHA-256 (lowercase hex) that a production build of the Mac app pins.

    ``path`` is ``ProductionRootsLock.swift``, ``AppFlavor.swift`` or the directory holding them. Comments and the
    beta and debug branches are ignored. Raises ``ValueError`` when there is no pin or the source is ambiguous.
    """
    path = Path(path)
    if path.is_dir():
        path = path / "ProductionRootsLock.swift"
    pins, delegated = _swift_pins(path, ("expectedProductionRootsSHA256", "productionRootsSHA256"))
    if delegated:
        sibling = path.with_name("AppFlavor.swift")
        if sibling != path and (sibling.exists() or not pins):
            pins |= _swift_pins(sibling, ("productionRootsSHA256",))[0]
    _require(pins - {None}, f"{path.name}: no 64-hex production roots pin found")
    _require(len(pins) == 1, f"{path.name}: conflicting production roots pins")
    return pins.pop()  # type: ignore[return-value]


# ---- Verification --------------------------------------------------------

class _Verifier:
    def __init__(self, paths: dict[str, Path], options: dict[str, Any]):
        self.paths = paths
        self.opt = options
        self.checks: list[dict[str, Any]] = []
        self.warnings: list[str] = []
        # Filled in only once the matching check has passed (documents and envelopes: once they parse).
        self.docs: dict[str, dict] = {}
        self.roots_raw: bytes | None = None
        self.roots: dict | None = None
        self.signed_sha256: dict[str, str] = {}
        self.policy: dict | None = None
        self.release: dict | None = None
        self.summary: dict[str, Any] = {
            "roots_sha256": None,
            "roots_pin": {"status": "unpinned", "expected_sha256": None, "swift_sha256": None},
            "root_keys": [],
            "signature_threshold": None,
            "worker_policy": None,
            "broker_release": None,
            "rekor": {
                "production_log_required": not options["allow_staging_rekor"],
                "worker_policy": None,
                "broker_release": None,
            },
            "reproduced_digests": {"worker": [], "broker": []},
            "closed_pins": None,
            "warnings": self.warnings,
        }

    def check(self, name: str, step: Callable[[], str]) -> None:
        """Run one check. Whatever a hostile file makes it raise becomes a failed check, never a traceback."""
        try:
            result = {"name": name, "status": "pass", "detail": step()}
        except _Skipped as exc:
            result = {"name": name, "status": "skipped", "reason": exc.reason, "detail": str(exc)}
        except Exception as exc:  # noqa: BLE001
            result = {"name": name, "status": "fail", "detail": _explain(exc)}
        self.checks.append(result)

    def needed(self, value: Any, what: str) -> Any:
        if value is None:
            raise _Skipped("blocked", f"not run: {what} did not verify")
        return value

    def load(self, key: str) -> dict:
        label = dict(TRUST_FILES)[key]
        self.docs[key] = _json_object(_read(self.paths[key], label), label)
        return self.docs[key]

    def run(self) -> dict[str, Any]:
        self.note_default_floors()
        self.check("roots_document", self.roots_document)
        self.check("roots_sha256_pin", self.roots_pin)
        self.check("worker_policy", self.worker_policy)
        self.check("worker_policy_rekor", lambda: self.rekor("policy_rekor_bundle", "signed_policy", "worker_policy"))
        self.check("broker_release", self.broker_release)
        self.check("broker_release_rekor",
                   lambda: self.rekor("broker_rekor_bundle", "signed_broker_release", "broker_release"))
        self.check("worker_policy_meets_broker_floor", self.policy_floor)
        self.check("multi_tenant_workers_allowed", self.multi_tenant_workers)
        self.check("project_id_match", self.project_match)
        self.check("rekor_production_log", self.production_rekor)
        self.check("reproduced_worker_digests", self.reproduced_workers)
        self.check("reproduced_broker_digests", self.reproduced_brokers)
        self.check("closed_pins", self.closed_pins)
        failed = [c for c in self.checks if c["status"] == "fail"]
        # A blocked check always follows a failed one; counting it too means a gap can never read as a pass.
        ok = not failed and not any(c.get("reason") == "blocked" for c in self.checks)
        return {
            "schema_version": REPORT_SCHEMA,
            "ok": ok,
            "verified_at": self.opt["now"],
            "checks": self.checks,
            "errors": [f"{c['name']}: {c['detail']}" for c in failed],
            "summary": self.summary,
        }

    # Check 1: the roots file

    def roots_document(self) -> str:
        self.roots_raw = _read(self.paths["roots"], "roots-v1.json")
        self.summary["roots_sha256"] = hashlib.sha256(self.roots_raw).hexdigest()
        roots = _json_object(self.roots_raw, "roots-v1.json")
        _require(_is_int(roots.get("schema_version"), 1) and roots["schema_version"] == 1,
                 "unsupported roots schema_version")
        threshold = _int_field(roots, "signature_threshold", 1)
        _int_field(roots, "min_policy_version", 1)
        if "min_broker_release_version" in roots:
            _int_field(roots, "min_broker_release_version", 1)
        for entry in _list_field(roots, "root_keys"):
            _require(isinstance(entry, dict), "root_keys must contain only objects")
            _str_field(entry, "key_id")
        keys = release_sign.parse_root_keys(roots)
        _require(len(keys) >= threshold, f"fewer root keys ({len(keys)}) than signature_threshold ({threshold})")
        log_ids = set()
        for log in _list_field(roots, "rekor_logs"):
            _require(isinstance(log, dict) and _is_hex64(log.get("log_id_hex")),
                     "every rekor_logs entry needs a 64-hex log_id_hex")
            _require(log["log_id_hex"] not in log_ids, "duplicate log_id_hex in rekor_logs")
            log_ids.add(log["log_id_hex"])
            for field in ("origin", "algorithm", "pubkey_b64"):
                _str_field(log, field)
        self.roots = roots
        self.summary["root_keys"] = [{"key_id": kid, "algorithm": key.algorithm} for kid, key in keys.items()]
        self.summary["signature_threshold"] = threshold
        return f"{threshold} of {len(keys)} root signatures required"

    def roots_pin(self) -> str:
        expected, swift = self.opt["expected_roots_sha256"], self.opt["roots_lock_swift"]
        pin = self.summary["roots_pin"]
        if expected is None and swift is None:
            _require(self.opt["allow_unpinned_roots"],
                     "UNPINNED: no expected SHA-256 was given for roots-v1.json, so its root keys cannot be trusted. "
                     "Pass --expected-roots-sha256 or --roots-lock-swift, or opt out with --allow-unpinned-roots")
            self.warnings.append(
                "roots-v1.json is not pinned, so this result only shows that the files agree with each other. "
                "Pass --expected-roots-sha256 or --roots-lock-swift."
            )
            raise _Skipped("not_requested", "UNPINNED: no expected SHA-256 was given for roots-v1.json")
        pin["status"] = "failed"
        actual = self.summary["roots_sha256"]
        problems, matched = [], []
        if expected is not None:
            if re.fullmatch(r"[0-9a-fA-F]{64}", expected):
                pin["expected_sha256"] = expected.lower()
                matched.append(("--expected-roots-sha256", expected.lower()))
            else:
                problems.append("--expected-roots-sha256 must be 64 hex characters")
        if swift is not None:
            try:
                pin["swift_sha256"] = extract_roots_sha256_from_swift(swift)
                matched.append(("the Swift source pin", pin["swift_sha256"]))
            except (OSError, ValueError) as exc:
                problems.append(f"--roots-lock-swift: {_explain(exc)}")
        if len({value for _, value in matched}) > 1:
            problems.append("--expected-roots-sha256 and the Swift source pin differ")
        if actual is None:
            problems.append("roots-v1.json could not be read")
        else:
            problems += [f"roots-v1.json does not match {source}: expected {value}, found {actual}"
                         for source, value in matched if not _same(value, actual)]
        _require(not problems, "; ".join(problems))
        pin["status"] = "matched"
        return "roots-v1.json matches " + " and ".join(source for source, _ in matched)

    # Checks 2 and 3: the two signed documents and their Rekor proofs

    def envelope(self, key: str, hash_field: str) -> tuple[dict, bytes]:
        envelope = self.load(key)
        for field in ("canonical_payload_b64", hash_field):
            _str_field(envelope, field)
        _list_field(envelope, "signatures")
        try:
            payload = release_sign.b64dec(envelope["canonical_payload_b64"])
        except ValueError as exc:
            raise CheckFailed("canonical_payload_b64 is not valid base64") from exc
        declared = envelope[hash_field]
        _require(_is_hex64(declared), f"{hash_field} must be 64 lowercase hex characters")
        _require(_same(declared, hashlib.sha256(payload).hexdigest()), f"{hash_field} does not match the signed payload")
        self.signed_sha256[key] = declared
        return envelope, payload

    def note_default_floors(self) -> None:
        unset = [flag for flag, floor in (("--min-policy-version", self.opt["min_policy_version"]),
                                          ("--min-broker-release-version", self.opt["min_broker_release_version"]))
                 if floor == 0]
        if unset:
            self.warnings.append(
                f"No {' or '.join(unset)} floor was given, so rollback protection there is enforced only against the "
                "static floor in roots-v1.json. An older signed release that has not expired can still pass. Pass the "
                "highest version you have observed before."
            )

    def note_unreproduced(self, role: str, document: str, allowed: list[str], reproduced: list[str]) -> None:
        extra = len(set(allowed) - set(reproduced))
        if extra:
            self.warnings.append(
                f"The signed {document} allows {extra} additional {role} digest(s) that were not reproduced in this run.")

    def note_issued_at(self, name: str, doc: dict) -> None:
        # The app and the reference verifier accept a future issued_at, so this is a warning and not a failure.
        if doc["issued_at"] > self.opt["now"]:
            self.warnings.append(f"The {name} has an issued_at later than the verification time.")

    def worker_policy(self) -> str:
        envelope, payload = self.envelope("signed_policy", "policy_sha256_hex")
        roots = self.needed(self.roots, "roots-v1.json")
        policy = release_sign.verify_mac_release_policy(
            roots, envelope, now=self.opt["now"], stored_min_version=self.opt["min_policy_version"])
        _require(release_sign.canonical_json(policy) == payload, "the signed payload is not canonical JSON")
        _int_field(policy, "policy_version", 1)
        _int_field(policy, "issued_at")
        _int_field(policy, "expires_at")
        _int_field(policy, "min_swversion", 1)
        _str_field(policy, "project_id")
        _str_field(policy, "service_account")
        _zone_prefixes(policy)
        _digest_list(policy, "allowed_image_digests")
        _digest_list(policy, "allowed_weights_hashes")
        self.note_issued_at("worker policy", policy)
        self.policy = policy
        self.summary["worker_policy"] = {
            "policy_sha256_hex": envelope["policy_sha256_hex"],
            **{field: policy[field] for field in (
                "policy_version", "issued_at", "expires_at", "min_swversion", "project_id", "service_account",
                "allowed_zone_prefixes", "allowed_image_digests", "allowed_weights_hashes")},
        }
        return f"policy version {policy['policy_version']}: signatures, validity and fields verified"

    def broker_release(self) -> str:
        envelope, _ = self.envelope("signed_broker_release", "release_sha256_hex")
        roots = self.needed(self.roots, "roots-v1.json")
        release = release_sign.verify_broker_release(
            roots, envelope, now=self.opt["now"], stored_min_version=self.opt["min_broker_release_version"])
        _int_field(release, "release_version", 1)
        _int_field(release, "issued_at")
        _int_field(release, "expires_at")
        _int_field(release, "min_swversion", 1)
        _int_field(release, "min_worker_policy_version", 1)
        ttl = _int_field(release, "max_grant_ttl_seconds", MIN_GRANT_TTL_SECONDS)
        _require(ttl <= MAX_GRANT_TTL_SECONDS, f"max_grant_ttl_seconds must be <= {MAX_GRANT_TTL_SECONDS}")
        _str_field(release, "project_id")
        _str_field(release, "service_account")
        _digest_list(release, "allowed_image_digests")
        if "allowed_zone_prefixes" in release:
            _zone_prefixes(release)
        self.note_issued_at("broker release", release)
        self.release = release
        self.summary["broker_release"] = {
            "release_sha256_hex": envelope["release_sha256_hex"],
            **{field: release[field] for field in (
                "release_version", "issued_at", "expires_at", "min_swversion", "min_worker_policy_version",
                "max_grant_ttl_seconds", "project_id", "service_account", "cobatch_mode", "allowed_image_digests",
                "multi_tenant_worker_digests")},
        }
        return f"release version {release['release_version']}: signatures, validity and fields verified"

    def rekor(self, bundle_key: str, envelope_key: str, summary_key: str) -> str:
        bundle = self.load(bundle_key)
        _str_field(bundle, "log_id_hex")
        _str_field(bundle, "checkpoint_body")
        _int_field(bundle, "log_index")
        _int_field(bundle, "tree_size", 1)
        _require(isinstance(bundle.get("inclusion_proof_hashes_b64"), list), "inclusion_proof_hashes_b64 must be a list")
        roots = self.needed(self.roots, "roots-v1.json")
        subject = self.needed(self.signed_sha256.get(envelope_key), f"the payload hash in {dict(TRUST_FILES)[envelope_key]}")
        try:
            result = release_sign.verify_mac_rekor_inclusion_bundle(roots, bundle, expected_sha256_hex=subject)
        except release_sign.InvalidSignature as exc:
            raise CheckFailed("the Rekor checkpoint signature is invalid") from exc
        # The app parses the log entry strictly, so a duplicate key must not hide a second subject here either.
        _json_object(release_sign.b64dec(bundle["entry_bytes_b64"]), "Rekor entry")
        self.summary["rekor"][summary_key] = {**result, "origin": bundle["checkpoint_body"].split("\n", 1)[0]}
        return f"included at index {result['log_index']} of {result['tree_size']} in the signed checkpoint"

    # Check 4: the two documents agree, and the log is the production one

    def both_documents(self) -> tuple[dict, dict]:
        return self.needed(self.policy, "the worker policy"), self.needed(self.release, "the broker release")

    def policy_floor(self) -> str:
        policy, release = self.both_documents()
        found, floor = policy["policy_version"], release["min_worker_policy_version"]
        _require(found >= floor, f"worker policy_version {found} is below the broker's min_worker_policy_version {floor}")
        return f"policy_version {found} >= min_worker_policy_version {floor}"

    def multi_tenant_workers(self) -> str:
        policy, release = self.both_documents()
        shared = set(release["multi_tenant_worker_digests"])
        extra = sorted(shared - set(policy["allowed_image_digests"]))
        _require(not extra, "multi_tenant_worker_digests not allowed by the worker policy: " + ", ".join(extra))
        return f"{len(shared)} multi-tenant worker digest(s), all allowed by the worker policy"

    def project_match(self) -> str:
        policy, release = self.both_documents()
        _require(release["project_id"] == policy["project_id"], "the broker release and worker policy name different project_ids")
        return "both documents name the same project_id"

    def production_rekor(self) -> str:
        if self.opt["allow_staging_rekor"]:
            self.warnings.append("--allow-staging-rekor is on: the transparency log was not required to be Sigstore's.")
            raise _Skipped("not_requested", "production log not required (--allow-staging-rekor)")
        roots = self.needed(self.roots, "roots-v1.json")
        for log in roots["rekor_logs"]:
            log_id = log["log_id_hex"]
            _require(log_id in PROD_REKOR_LOG_IDS, f"roots-v1.json trusts a log that is not the production Sigstore log: {log_id}")
            _require(_PROD_REKOR_ORIGIN.fullmatch(log["origin"]), "the Rekor log origin is not rekor.sigstore.dev")
            _require(log["algorithm"] == PROD_REKOR_ALGORITHM, f"the Rekor log algorithm is not {PROD_REKOR_ALGORITHM}")
            # The ID is a hash of the key. Without this, a roots file could put the production ID beside its own key.
            der = _P256_SPKI_HEADER + release_sign.b64dec(log["pubkey_b64"])
            _require(_same(hashlib.sha256(der).hexdigest(), log_id), "the Rekor public key does not hash to its log_id_hex")
        for key_name in ("policy_rekor_bundle", "broker_rekor_bundle"):
            bundle = self.needed(self.docs.get(key_name), dict(TRUST_FILES)[key_name])
            _require(bundle.get("log_id_hex") in PROD_REKOR_LOG_IDS,
                     f"{dict(TRUST_FILES)[key_name]} is not from the production Sigstore log")
        return "both proofs come from the production Sigstore log"

    # Check 5: optional comparisons

    def reproduced_workers(self) -> str:
        digests = self.opt["reproduced_worker_digests"]
        if not digests:
            raise _Skipped("not_requested", "no --reproduced-worker-digest was given")
        _require(all(map(_is_digest, digests)), "--reproduced-worker-digest must be sha256:<64 lowercase hex>")
        allowed = self.needed(self.policy, "the worker policy")["allowed_image_digests"]
        shared = self.release["multi_tenant_worker_digests"] if self.release else None
        rows = [{"digest": d, "in_worker_policy": d in allowed,
                 "in_broker_multi_tenant": None if shared is None else d in shared} for d in digests]
        self.summary["reproduced_digests"]["worker"] = rows
        self.note_unreproduced("worker", "worker policy", allowed, digests)
        missing = [r["digest"] for r in rows if not r["in_worker_policy"]]
        _require(not missing, "not in the worker policy's allowed_image_digests: " + ", ".join(missing))
        return f"{len(rows)} rebuilt worker digest(s) allowed by the worker policy"

    def reproduced_brokers(self) -> str:
        digests = self.opt["reproduced_broker_digests"]
        if not digests:
            raise _Skipped("not_requested", "no --reproduced-broker-digest was given")
        _require(all(map(_is_digest, digests)), "--reproduced-broker-digest must be sha256:<64 lowercase hex>")
        allowed = self.needed(self.release, "the broker release")["allowed_image_digests"]
        rows = [{"digest": d, "in_broker_release": d in allowed} for d in digests]
        self.summary["reproduced_digests"]["broker"] = rows
        self.note_unreproduced("broker", "broker release", allowed, digests)
        missing = [r["digest"] for r in rows if not r["in_broker_release"]]
        _require(not missing, "not in the broker release's allowed_image_digests: " + ", ".join(missing))
        return f"{len(rows)} rebuilt broker digest(s) allowed by the broker release"

    def closed_pins(self) -> str:
        if self.opt["closed_pins"] is None:
            raise _Skipped("not_requested", "no --closed-pins was given")
        raw = _read(self.opt["closed_pins"], "closed-pins.json")
        pins = _json_object(raw, "closed-pins.json")
        _reject_forbidden(pins)
        _require(pins.get("schema") == CLOSED_PINS_SCHEMA, f"schema must be {CLOSED_PINS_SCHEMA}")
        for field in ("model_family", "served_model_name"):
            _str_field(pins, field)
        unified = pins.get("unified_0lora")
        _require(isinstance(unified, bool), "unified_0lora must be true or false")
        weights_hash = pins.get("weights_hash")
        _require(_is_digest(weights_hash), "weights_hash must be sha256:<64 lowercase hex>")

        code = pins.get("closed_code")
        _require(isinstance(code, dict), "closed_code must be an object")
        _require(code.get("format") == CLOSED_CODE_FORMAT, f"closed_code.format must be {CLOSED_CODE_FORMAT}")
        _str_field(code, "entrypoint")
        _pinned_file(code, "closed_code")

        weights = pins.get("weights")
        _require(isinstance(weights, dict), "weights must be an object")
        _require(weights.get("format") == WEIGHTS_FORMAT, f"weights.format must be {WEIGHTS_FORMAT}")
        _require(weights.get("weights_hash") == weights_hash, "weights.weights_hash differs from the top-level weights_hash")
        paths = set()
        for entry in _list_field(weights, "files"):
            _require(isinstance(entry, dict), "weights.files must contain only objects")
            path = entry.get("path")
            _require(_is_safe_path(path), "weights.files has an unsafe path")
            _require(path.startswith(("base/", "adapters/")), "weights.files paths must start with base/ or adapters/")
            _require(not (unified and path.startswith("adapters/")),
                     "weights.files must not list adapters/ files when unified_0lora is true")
            _require(path not in paths, "weights.files has a duplicate path")
            paths.add(path)
            _pinned_file(entry, "weights.files")

        policy = self.needed(self.policy, "the worker policy")
        _require(weights_hash in policy["allowed_weights_hashes"], "weights_hash is not in the worker policy's allowed_weights_hashes")
        sha256 = hashlib.sha256(raw).hexdigest()
        self.summary["closed_pins"] = {
            "closed_pins_sha256": sha256,
            "runtime_manifest_hash_hex": sha256,  # the name this hash has in the worker's attestation
            "model_family": pins["model_family"],
            "served_model_name": pins["served_model_name"],
            "unified_0lora": unified,
            "weights_hash": weights_hash,
            "closed_code": {field: code[field] for field in ("format", "sha256", "size", "entrypoint")},
            "weights_format": weights["format"],
            "weights_files": len(paths),
        }
        self.note_closed_pins_binding()
        return "the manifest is well formed and its weights_hash is allowed by the worker policy"

    def note_closed_pins_binding(self) -> None:
        rebuilt = any(c["name"] == "reproduced_worker_digests" and c["status"] == "pass" for c in self.checks)
        self.warnings.append(
            "closed_code.sha256 and weights.files in closed-pins.json are not signed directly in signed-policy.json. "
            "They bind to the attested worker only through the reproduced worker image digest, because the image holds "
            "the manifest at /opt/threadline/closed-pins.json. "
            + ("This tool does not open the image: check that your rebuilt image holds this exact file." if rebuilt else
               "No --reproduced-worker-digest was verified in this run, so nothing here ties this manifest to an "
               "allowed worker image.")
        )


def _pinned_file(doc: dict, label: str) -> None:
    _require(_is_hex64(doc.get("sha256")), f"{label}: sha256 must be 64 lowercase hex characters")
    _require(_is_int(doc.get("size"), 1), f"{label}: size must be a positive integer")


def _is_safe_path(value: Any) -> bool:
    """A relative POSIX path in printable ASCII. An empty segment is a leading, trailing or double slash."""
    return (isinstance(value, str) and re.fullmatch(r"[ -~]+", value) is not None and "\\" not in value
            and not any(segment in ("", ".", "..") for segment in value.split("/")))


def _reject_forbidden(value: Any) -> None:
    """Refuse gs:// URLs and image_digest keys at any depth.

    Nothing attests an image digest in this manifest, so a consumer must never find one here. This walks the parsed
    document, so an escaped spelling in the raw JSON is caught too.
    """
    if isinstance(value, dict):
        _require("image_digest" not in value, "a closed-pins manifest must not contain an image_digest key")
        for key, child in value.items():
            _reject_forbidden(key)
            _reject_forbidden(child)
    elif isinstance(value, list):
        for child in value:
            _reject_forbidden(child)
    elif isinstance(value, str):
        _require("gs://" not in value.lower(), "a public manifest must not contain a gs:// URL")


def verify_public_release(
    *,
    trust_dir: Path | None = None,
    roots: Path | None = None,
    signed_policy: Path | None = None,
    policy_rekor_bundle: Path | None = None,
    signed_broker_release: Path | None = None,
    broker_rekor_bundle: Path | None = None,
    now: int | None = None,
    min_policy_version: int = 0,
    min_broker_release_version: int = 0,
    allow_staging_rekor: bool = False,
    expected_roots_sha256: str | None = None,
    roots_lock_swift: Path | None = None,
    allow_unpinned_roots: bool = False,
    reproduced_worker_digests: Sequence[str] = (),
    reproduced_broker_digests: Sequence[str] = (),
    closed_pins: Path | None = None,
) -> dict[str, Any]:
    """Run every check and return the report that ``--json`` prints. ``report["ok"]`` is the verdict.

    Bad files and digests are reported as failed checks, and so is a missing roots pin unless ``allow_unpinned_roots``
    is set. ``ValueError`` is raised only when an input path is not given.
    """
    given = dict(roots=roots, signed_policy=signed_policy, policy_rekor_bundle=policy_rekor_bundle,
                 signed_broker_release=signed_broker_release, broker_rekor_bundle=broker_rekor_bundle)
    paths = {}
    for key, filename in TRUST_FILES:
        if given[key] is not None:
            paths[key] = Path(given[key])
        elif trust_dir is not None:
            paths[key] = Path(trust_dir) / filename
        else:
            raise ValueError(f"no path for {filename}: pass trust_dir or {key}")
    return _Verifier(paths, dict(
        now=int(time.time()) if now is None else now,
        min_policy_version=min_policy_version,
        min_broker_release_version=min_broker_release_version,
        allow_staging_rekor=allow_staging_rekor,
        expected_roots_sha256=expected_roots_sha256,
        roots_lock_swift=roots_lock_swift,
        allow_unpinned_roots=allow_unpinned_roots,
        reproduced_worker_digests=list(reproduced_worker_digests),
        reproduced_broker_digests=list(reproduced_broker_digests),
        closed_pins=closed_pins,
    )).run()


# ---- Command line --------------------------------------------------------

def _printable(text: Any) -> str:
    """ASCII only, control characters escaped: text from the files must not drive the reader's terminal."""
    return "".join(c if " " <= c <= "~" else c.encode("unicode_escape", "backslashreplace").decode("ascii")
                   for c in str(text))


def _when(epoch: int) -> str:
    try:
        return f"{datetime.fromtimestamp(epoch, timezone.utc):%Y-%m-%d %H:%M:%S} UTC ({epoch})"
    except (OSError, OverflowError, ValueError):
        return str(epoch)


def render_text(report: dict[str, Any]) -> str:
    """The human-readable form of a report."""
    summary = report["summary"]
    lines = ["Public release verification", f"Verified at: {_when(report['verified_at'])}", "", "Checks"]
    lines += [f"  {c['status'].upper():<8}{c['name']}: {c['detail']}" for c in report["checks"]]

    def section(title: str, rows: list[tuple[str, Any]]) -> None:
        lines.extend(["", title])
        for label, value in rows:
            for item in value if isinstance(value, list) else [value]:
                lines.append(f"  {label + ':':<27}{item}")

    section("Roots", [
        ("SHA-256", summary["roots_sha256"] or "unavailable"),
        ("Pin", summary["roots_pin"]["status"].upper()),
        ("Signatures required", summary["signature_threshold"] or "unavailable"),
        ("Root key", [f"{k['key_id']} ({k['algorithm']})" for k in summary["root_keys"]]),
    ])
    if policy := summary["worker_policy"]:
        section("Worker policy", [
            ("Version", policy["policy_version"]),
            ("Payload SHA-256", policy["policy_sha256_hex"]),
            ("Issued", _when(policy["issued_at"])),
            ("Expires", _when(policy["expires_at"])),
            ("Project", policy["project_id"]),
            ("Worker image", policy["allowed_image_digests"]),
            ("Weights hash", policy["allowed_weights_hashes"]),
        ])
    if release := summary["broker_release"]:
        section("Broker release", [
            ("Version", release["release_version"]),
            ("Payload SHA-256", release["release_sha256_hex"]),
            ("Issued", _when(release["issued_at"])),
            ("Expires", _when(release["expires_at"])),
            ("Minimum worker policy", release["min_worker_policy_version"]),
            ("Broker image", release["allowed_image_digests"]),
            ("Multi-tenant worker image", release["multi_tenant_worker_digests"]),
        ])
    proofs = [(label, f"index {p['log_index']}, tree size {p['tree_size']}, log {p['log_id_hex']} ({p['origin']})")
              for label, key in (("Worker policy", "worker_policy"), ("Broker release", "broker_release"))
              if (p := summary["rekor"][key])]
    if proofs:
        section("Rekor", proofs)
    rebuilt = summary["reproduced_digests"]
    rows = []
    for row in rebuilt["worker"]:
        shared = {True: "yes", False: "no", None: "unknown"}[row["in_broker_multi_tenant"]]
        rows.append(("Worker", f"{row['digest']} {'MATCH' if row['in_worker_policy'] else 'NO MATCH'}, multi-tenant: {shared}"))
    rows += [("Broker", f"{row['digest']} {'MATCH' if row['in_broker_release'] else 'NO MATCH'}") for row in rebuilt["broker"]]
    if rows:
        section("Rebuilt images", rows)
    if pins := summary["closed_pins"]:
        section("Closed pins", [
            ("Manifest SHA-256", pins["closed_pins_sha256"]),
            ("Weights hash", pins["weights_hash"]),
            ("Closed code SHA-256", pins["closed_code"]["sha256"]),
            ("Weights files", pins["weights_files"]),
        ])
    lines.append("")
    lines += [f"WARNING: {warning}" for warning in summary["warnings"]]
    lines.append("VERIFICATION PASSED" if report["ok"] else "VERIFICATION FAILED")
    return "\n".join(map(_printable, lines))


def _non_negative(text: str) -> int:
    if not re.fullmatch(r"[0-9]{1,16}", text):
        raise argparse.ArgumentTypeError("must be a non-negative integer")
    return int(text)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="verify_public_release", description=__doc__, allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    files = parser.add_argument_group("trust files", "Pass --trust-dir, or all five paths. A path overrides the directory.")
    files.add_argument("--trust-dir", type=Path, metavar="DIR", help="directory holding the five files")
    for key, filename in TRUST_FILES:
        files.add_argument("--" + key.replace("_", "-"), type=Path, metavar="FILE", help=filename)
    pin = parser.add_argument_group("roots pin", "Give at least one, or the check fails. With both, they must agree.")
    pin.add_argument("--expected-roots-sha256", metavar="HEX", help="SHA-256 of the exact roots-v1.json bytes")
    pin.add_argument("--roots-lock-swift", type=Path, metavar="PATH",
                     help="ProductionRootsLock.swift, AppFlavor.swift or the ThreadlineTEECore directory")
    pin.add_argument("--allow-unpinned-roots", action="store_true",
                     help="accept a roots file that nothing pins; a pin given as well is still checked")
    policy = parser.add_argument_group("policy")
    policy.add_argument("--now", type=_non_negative, metavar="EPOCH", help="verify as of this Unix time (default: now)")
    policy.add_argument("--min-policy-version", type=_non_negative, default=0, metavar="N",
                        help="refuse a worker policy older than this")
    policy.add_argument("--min-broker-release-version", type=_non_negative, default=0, metavar="N",
                        help="refuse a broker release older than this")
    policy.add_argument("--allow-staging-rekor", action="store_true",
                        help="do not require the production Sigstore log; proofs are still fully verified")
    compare = parser.add_argument_group("optional comparisons")
    compare.add_argument("--reproduced-worker-digest", action="append", default=[], metavar="sha256:HEX",
                         help="a worker image digest you rebuilt (repeatable)")
    compare.add_argument("--reproduced-broker-digest", action="append", default=[], metavar="sha256:HEX",
                         help="a key broker image digest you rebuilt (repeatable)")
    compare.add_argument("--closed-pins", type=Path, metavar="FILE", help="closed-pins.json to check against the worker policy")
    parser.add_argument("--json", action="store_true", help="print the report as one JSON object")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _parser()
    try:
        args = parser.parse_args(argv)
        missing = [f"--{key.replace('_', '-')}" for key, _ in TRUST_FILES if getattr(args, key) is None]
        if args.trust_dir is None and missing:
            parser.error("pass --trust-dir, or also pass " + ", ".join(missing))
    except SystemExit as exc:  # argparse exits by itself: 0 for --help, 2 for a bad command line
        return int(exc.code or 0)
    report = verify_public_release(
        trust_dir=args.trust_dir,
        **{key: getattr(args, key) for key, _ in TRUST_FILES},
        now=args.now,
        min_policy_version=args.min_policy_version,
        min_broker_release_version=args.min_broker_release_version,
        allow_staging_rekor=args.allow_staging_rekor,
        expected_roots_sha256=args.expected_roots_sha256,
        roots_lock_swift=args.roots_lock_swift,
        allow_unpinned_roots=args.allow_unpinned_roots,
        reproduced_worker_digests=args.reproduced_worker_digest,
        reproduced_broker_digests=args.reproduced_broker_digest,
        closed_pins=args.closed_pins,
    )
    if args.json:
        print(json.dumps(report, sort_keys=True, allow_nan=False, indent=2))
    else:
        print(render_text(report))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
