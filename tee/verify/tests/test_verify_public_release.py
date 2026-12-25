"""Tests for the offline public release verifier. Every key, document and log here is synthetic."""
from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from tee.verify import policy_audit
from tee.verify import release_sign as rs
from tee.verify import verify_public_release as vpr

THREADLINE_ROOT = Path(__file__).resolve().parents[3]
SWIFT_DIR = THREADLINE_ROOT / "macapp" / "Sources" / "ThreadlineTEECore"
NOW = rs.FIXTURE_NOW
WORKER = "sha256:" + "a1" * 32
WORKER_2 = "sha256:" + "a2" * 32
BROKER = "sha256:" + "b1" * 32
WEIGHTS = "sha256:" + "c1" * 32
OTHER = "sha256:" + "ee" * 32
FILES = {key: name for key, name in vpr.TRUST_FILES}
# The versions in _policy() and _release(), given as floors so that a clean run has no warnings.
FLOORS = dict(min_policy_version=3, min_broker_release_version=2)
FLOOR_ARGS = ("--min-policy-version", 3, "--min-broker-release-version", 2)


# ---- Synthetic release ---------------------------------------------------

def _p256_log(label: str, origin: str) -> rs.MacRekorLogMaterial:
    priv, spki, x963 = rs.derive_deterministic_p256_key(label)
    return rs.MacRekorLogMaterial(hashlib.sha256(spki).hexdigest(), origin, "ecdsa-p256-sha256", priv, x963)


PROD_LOG = _p256_log("public-release-test-log", "rekor.sigstore.dev - 1193050959916656506")


def _ed25519_roots() -> list[rs.MacRootKeyMaterial]:
    return rs.load_or_create_mac_root_keys(None)


def _p256_roots() -> list[rs.MacRootKeyMaterial]:
    return [rs.derive_deterministic_p256_root(f"yubikey-{i}", f"public-release-root-{i}") for i in (1, 2, 3)]


def _entry(sha256_hex: str, **data) -> bytes:
    return rs.canonical_json({"apiVersion": "0.0.1", "kind": "hashedrekord",
                              "spec": {"data": {"hash": {"algorithm": "sha256", "value": sha256_hex}, **data}}})


def _policy(**over) -> dict:
    return {**rs.build_mac_release_policy(
        policy_version=3, issued_at=NOW - 60, expires_at=NOW + 86_400, min_swversion=261100,
        allowed_zone_prefixes=["us-"], project_id="example-project",
        service_account="worker@example-project.iam.gserviceaccount.com",
        allowed_image_digests=[WORKER, WORKER_2], allowed_weights_hashes=[WEIGHTS]), **over}


def _release(**over) -> dict:
    return {**rs.build_broker_release(
        release_version=2, issued_at=NOW - 60, expires_at=NOW + 86_400, allowed_image_digests=[BROKER],
        min_swversion=261100, project_id="example-project",
        service_account="broker@example-project.iam.gserviceaccount.com", min_worker_policy_version=3,
        multi_tenant_worker_digests=[WORKER]), **over}


class World:
    """The five documents as mutable dicts, plus the keys to sign them again."""

    def __init__(self, directory: Path, keys=None, log: rs.MacRekorLogMaterial = PROD_LOG,
                 policy: dict | None = None, release: dict | None = None):
        self.dir = directory
        self.keys = keys or _ed25519_roots()
        self.log = log
        self.docs = {
            "roots": rs.build_mac_root_trust_anchor(root_keys=self.keys, rekor_logs=[log]),
            "signed_policy": rs.sign_mac_release_policy(policy or _policy(), self.keys[:2]),
            "signed_broker_release": rs.sign_broker_release(release or _release(), self.keys[:2]),
        }
        self.log_policy()
        self.log_release()

    def log_policy(self, entry: bytes | None = None) -> None:
        self.docs["policy_rekor_bundle"] = rs.build_mac_rekor_inclusion_bundle(
            rekor_log=self.log, entry_bytes=entry or _entry(self.docs["signed_policy"]["policy_sha256_hex"]),
            log_index=2, tree_size=5)

    def log_release(self, entry: bytes | None = None) -> None:
        self.docs["broker_rekor_bundle"] = rs.build_mac_rekor_inclusion_bundle(
            rekor_log=self.log, entry_bytes=entry or _entry(self.docs["signed_broker_release"]["release_sha256_hex"]),
            log_index=5, tree_size=8)

    def write(self) -> Path:
        self.dir.mkdir(parents=True, exist_ok=True)
        for key, doc in self.docs.items():
            (self.dir / FILES[key]).write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return self.dir

    @property
    def roots_sha256(self) -> str:
        return hashlib.sha256((self.dir / FILES["roots"]).read_bytes()).hexdigest()

    def verify(self, **options) -> dict:
        """Verify with the right roots pin, unless the test says something about the pin itself."""
        self.write()
        if not options.keys() & {"expected_roots_sha256", "roots_lock_swift", "allow_unpinned_roots"}:
            options["expected_roots_sha256"] = self.roots_sha256
        return vpr.verify_public_release(trust_dir=self.dir, **{"now": NOW, **options})


@pytest.fixture(autouse=True)
def _synthetic_production_log(monkeypatch: pytest.MonkeyPatch) -> None:
    """Treat the synthetic P-256 log as the production one; nobody can sign as the real log in a test."""
    monkeypatch.setattr(vpr, "PROD_REKOR_LOG_IDS", frozenset({PROD_LOG.log_id_hex}))


@pytest.fixture
def world(tmp_path: Path) -> World:
    return World(tmp_path / "trust")


def _checks(report: dict) -> dict[str, dict]:
    return {c["name"]: c for c in report["checks"]}


def _failed(report: dict) -> set[str]:
    return {c["name"] for c in report["checks"] if c["status"] == "fail"}


def _assert_fails(report: dict, check: str, match: str) -> None:
    result = _checks(report)[check]
    assert report["ok"] is False
    assert result["status"] == "fail", result
    assert re.search(match, result["detail"]), result["detail"]
    assert any(e.startswith(f"{check}: ") for e in report["errors"])


def _flip(b64_text: str) -> str:
    raw = bytearray(rs.b64dec(b64_text))
    raw[len(raw) // 2] ^= 0x01
    return rs.b64(bytes(raw))


def _run(capsys, *argv) -> tuple[int, str]:
    code = vpr.main([str(a) for a in argv])
    return code, capsys.readouterr().out


# ---- 1. Valid releases ---------------------------------------------------

@pytest.mark.parametrize("make_keys", [_ed25519_roots, _p256_roots], ids=["ed25519", "p256"])
@pytest.mark.parametrize("explicit_paths", [False, True], ids=["trust-dir", "paths"])
def test_valid_release_human_and_json(tmp_path, capsys, make_keys, explicit_paths) -> None:
    world = World(tmp_path / "trust", keys=make_keys())
    world.write()
    if explicit_paths:
        where = [part for key, name in FILES.items() for part in ("--" + key.replace("_", "-"), world.dir / name)]
    else:
        where = ["--trust-dir", world.dir]
    argv = [*where, "--now", NOW, "--expected-roots-sha256", world.roots_sha256, *FLOOR_ARGS]

    code, out = _run(capsys, *argv, "--json")
    report = json.loads(out)
    assert code == 0 and report["ok"] is True and report["errors"] == []
    assert report["verified_at"] == NOW and report["schema_version"] == vpr.REPORT_SCHEMA
    assert out == json.dumps(report, sort_keys=True, indent=2) + "\n"
    assert {c["name"] for c in report["checks"] if c["status"] == "skipped"} == {
        "reproduced_worker_digests", "reproduced_broker_digests", "closed_pins"}
    summary = report["summary"]
    assert summary["roots_sha256"] == world.roots_sha256 and summary["roots_pin"]["status"] == "matched"
    assert summary["signature_threshold"] == 2
    assert [k["key_id"] for k in summary["root_keys"]] == [k.key_id for k in world.keys]
    assert summary["worker_policy"]["allowed_weights_hashes"] == [WEIGHTS]
    assert summary["broker_release"]["allowed_image_digests"] == [BROKER]
    assert (summary["rekor"]["worker_policy"]["log_index"], summary["rekor"]["broker_release"]["tree_size"]) == (2, 8)
    assert summary["warnings"] == []

    code, out = _run(capsys, *argv)
    assert code == 0 and out.rstrip().endswith("VERIFICATION PASSED")
    for expected in (WORKER, BROKER, WEIGHTS, world.roots_sha256, "index 2, tree size 5", "2027-01-"):
        assert expected in out


def test_single_path_overrides_trust_dir(world, tmp_path) -> None:
    world.write()
    moved = tmp_path / "elsewhere.json"
    (world.dir / FILES["signed_policy"]).rename(moved)
    options = dict(trust_dir=world.dir, now=NOW, expected_roots_sha256=world.roots_sha256)
    assert not vpr.verify_public_release(**options)["ok"]
    assert vpr.verify_public_release(**options, signed_policy=moved)["ok"]


@pytest.mark.parametrize("entry", ["module", "script"])
def test_runs_as_module_and_script(tmp_path, entry) -> None:
    log = rs.load_or_create_staging_rekor_log(None)
    world = World(tmp_path / "trust", log=log)
    world.write()
    target = ["-m", "tee.verify.verify_public_release"] if entry == "module" else [vpr.__file__]
    done = subprocess.run(
        [sys.executable, *target, "--trust-dir", str(world.dir), "--now", str(NOW), "--allow-staging-rekor", "--json",
         "--expected-roots-sha256", world.roots_sha256],
        cwd=tmp_path, env={**os.environ, "PYTHONPATH": str(THREADLINE_ROOT)}, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)["ok"] is True


def test_now_defaults_to_the_clock(world, monkeypatch) -> None:
    monkeypatch.setattr(vpr.time, "time", lambda: NOW + 0.9)
    assert world.verify(now=None)["verified_at"] == NOW


def test_future_issued_at_warns_but_passes_like_the_app(tmp_path) -> None:
    report = World(tmp_path / "t", policy=_policy(issued_at=NOW + 60)).verify()
    assert report["ok"] and any("issued_at" in w for w in report["summary"]["warnings"])


# ---- 2 and 3. Roots pin --------------------------------------------------

APP_FLAVOR = """
public enum AppFlavor {{
    // static let productionRootsSHA256: String? = "{decoy}"
    #if BACKSTORY_BETA
    static let productionRootsSHA256: String? = nil
    public static let fixedAccountIssuer: URL? = URL(string: "https://beta.invalid")
    #else
    static let productionRootsSHA256: String? = "{pin}"
    #endif
}}
"""
DELEGATING_LOCK = """
/// Compared with `expectedProductionRootsSHA256`.
public enum ProductionRootsLock {
    public static let expectedProductionRootsSHA256: String? = AppFlavor.productionRootsSHA256
    public static func evaluate(expected: String? = ProductionRootsLock.expectedProductionRootsSHA256) {}
}
"""


def _swift(directory: Path, lock: str | None = None, flavor: str | None = None) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    if lock is not None:
        (directory / "ProductionRootsLock.swift").write_text(lock, encoding="utf-8")
    if flavor is not None:
        (directory / "AppFlavor.swift").write_text(flavor, encoding="utf-8")
    return directory / "ProductionRootsLock.swift"


def _direct(value: str) -> str:
    return f"    public static let expectedProductionRootsSHA256: String? = {value}\n"


def test_unpinned_roots_fail_by_default(world, capsys) -> None:
    world.write()
    report = vpr.verify_public_release(trust_dir=world.dir, now=NOW)
    assert _failed(report) == {"roots_sha256_pin"}
    for option in ("--expected-roots-sha256", "--roots-lock-swift", "--allow-unpinned-roots"):
        _assert_fails(report, "roots_sha256_pin", option)
    assert report["summary"]["roots_pin"]["status"] == "unpinned"
    assert report["summary"]["roots_sha256"] == world.roots_sha256
    code, out = _run(capsys, "--trust-dir", world.dir, "--now", NOW)
    assert code == 1 and "UNPINNED" in out and out.rstrip().endswith("VERIFICATION FAILED")


def test_allow_unpinned_roots_passes_with_a_warning(world, capsys) -> None:
    report = world.verify(allow_unpinned_roots=True)
    check = _checks(report)["roots_sha256_pin"]
    assert report["ok"] and (check["status"], check["reason"]) == ("skipped", "not_requested")
    assert report["summary"]["roots_pin"]["status"] == "unpinned"
    assert any("not pinned" in w for w in report["summary"]["warnings"])
    argv = ("--trust-dir", world.dir, "--now", NOW, "--allow-unpinned-roots")
    code, out = _run(capsys, *argv)
    assert code == 0 and "UNPINNED" in out and "WARNING: roots-v1.json is not pinned" in out
    # The flag waives only a missing pin, never a wrong one.
    assert _run(capsys, *argv, "--expected-roots-sha256", "0" * 64)[0] == 1
    report = world.verify(allow_unpinned_roots=True, expected_roots_sha256=world.roots_sha256, **FLOORS)
    assert _checks(report)["roots_sha256_pin"]["status"] == "pass" and report["summary"]["warnings"] == []


def test_roots_pin_matches(world, tmp_path) -> None:
    world.write()
    pin = world.roots_sha256
    lock = _swift(tmp_path / "direct", _direct(f'"{pin.upper()}"'))
    delegated = _swift(tmp_path / "app", DELEGATING_LOCK, APP_FLAVOR.format(pin=pin, decoy="0" * 64))
    for options in (
        dict(expected_roots_sha256=pin), dict(expected_roots_sha256=pin.upper()),
        dict(roots_lock_swift=lock), dict(roots_lock_swift=delegated), dict(roots_lock_swift=delegated.parent),
        dict(roots_lock_swift=delegated.with_name("AppFlavor.swift")),
        dict(roots_lock_swift=delegated, expected_roots_sha256=pin),
    ):
        report = world.verify(**options)
        assert report["ok"], report["errors"]
        assert _checks(report)["roots_sha256_pin"]["status"] == "pass"


def test_roots_pin_covers_the_exact_bytes(world) -> None:
    world.write()
    pin = world.roots_sha256
    path = world.dir / FILES["roots"]
    path.write_bytes(path.read_bytes() + b"\n")
    report = vpr.verify_public_release(trust_dir=world.dir, now=NOW, expected_roots_sha256=pin)
    assert _failed(report) == {"roots_sha256_pin"}


def test_roots_pin_mismatches(world, tmp_path, capsys) -> None:
    world.write()
    pin, wrong = world.roots_sha256, "0" * 64
    good_lock = _swift(tmp_path / "good", _direct(f'"{pin}"'))
    wrong_lock = _swift(tmp_path / "wrong", _direct(f'"{wrong}"'))
    for options, match in (
        (dict(expected_roots_sha256=wrong), "does not match"),
        (dict(roots_lock_swift=wrong_lock), "does not match the Swift source pin"),
        (dict(expected_roots_sha256=pin, roots_lock_swift=wrong_lock), "differ"),
        (dict(expected_roots_sha256=wrong, roots_lock_swift=good_lock), "differ"),
        (dict(expected_roots_sha256="xyz"), "64 hex"),
        (dict(expected_roots_sha256=pin + "\n"), "64 hex"),
        (dict(expected_roots_sha256="", roots_lock_swift=good_lock), "64 hex"),
        (dict(roots_lock_swift=tmp_path / "absent.swift"), "missing or cannot be read"),
    ):
        report = world.verify(**options)
        _assert_fails(report, "roots_sha256_pin", match)
        assert report["summary"]["roots_pin"]["status"] == "failed"
    code, out = _run(capsys, "--trust-dir", world.dir, "--now", NOW, "--expected-roots-sha256", "xyz")
    assert code == 1 and out.rstrip().endswith("VERIFICATION FAILED")


def test_extract_pin_from_the_real_sources() -> None:
    pin = vpr.extract_roots_sha256_from_swift(SWIFT_DIR / "ProductionRootsLock.swift")
    assert re.fullmatch(r"[0-9a-f]{64}", pin)
    production = (SWIFT_DIR / "AppFlavor.swift").read_text(encoding="utf-8").split("#else", 1)[1]
    assert f'productionRootsSHA256: String? = "{pin}"' in production
    assert vpr.extract_roots_sha256_from_swift(SWIFT_DIR) == pin
    assert vpr.extract_roots_sha256_from_swift(SWIFT_DIR / "AppFlavor.swift") == pin


A, B = "aa" * 32, "bb" * 32


@pytest.mark.parametrize("source, expected", [
    (_direct(f'"{A}"'), A),
    (f'#if !BACKSTORY_BETA\n{_direct(chr(34) + A + chr(34))}#else\n{_direct("nil")}#endif\n', A),
    (f'#if BACKSTORY_BETA && !DEBUG\n{_direct(chr(34) + B + chr(34))}#elseif DEBUG || BACKSTORY_BETA\n'
     f'{_direct("nil")}#else\n{_direct(chr(34) + A + chr(34))}#endif\n', A),
    (f'#if os(macOS)\n{_direct(chr(34) + A + chr(34))}#else\n{_direct(chr(34) + A + chr(34))}#endif\n', A),
    (f'/* old /* nested */ {_direct(chr(34) + B + chr(34))} */\n{_direct(chr(34) + A + chr(34))}', A),
    (f'let doc = """\n{_direct(chr(34) + B + chr(34))}"""\n{_direct(chr(34) + A + chr(34))}', A),
    (f'let u = "https://x.invalid" // {_direct(chr(34) + B + chr(34))}{_direct(chr(34) + A + chr(34))}', A),
])
def test_extract_pin_reads_only_production_code(tmp_path, source, expected) -> None:
    assert vpr.extract_roots_sha256_from_swift(_swift(tmp_path, source)) == expected


@pytest.mark.parametrize("source, match", [
    ("public enum ProductionRootsLock {}\n", "no 64-hex"),
    (_direct("nil"), "no 64-hex"),
    (f'// {_direct(chr(34) + A + chr(34))}', "no 64-hex"),
    (f'#if BACKSTORY_BETA\n{_direct(chr(34) + A + chr(34))}#endif\n', "no 64-hex"),
    (_direct('"abc"'), "not a 64-hex"),
    (_direct("loadPin()"), "not a 64-hex"),
    (_direct(f'"{A}"') + _direct(f'"{B}"'), "conflicting"),
    (f'#if canImport(X)\n{_direct(chr(34) + A + chr(34))}#else\n{_direct(chr(34) + B + chr(34))}#endif\n', "conflicting"),
    (f'#if canImport(X)\n{_direct(chr(34) + A + chr(34))}#else\n{_direct("nil")}#endif\n', "conflicting"),
    (_direct(f'"{A}"') + "#if DEBUG\n", "without #endif"),
    ("#endif\n", "without #if"),
    ("#if (DEBUG\n#endif\n", "unreadable"),
    ("/* open", "unterminated"),
    (DELEGATING_LOCK, "missing or cannot be read"),
])
def test_extract_pin_fails_clearly(tmp_path, source, match) -> None:
    with pytest.raises(ValueError, match=match):
        vpr.extract_roots_sha256_from_swift(_swift(tmp_path, source))


def test_extract_pin_never_uses_the_beta_branch(tmp_path) -> None:
    beta_only = APP_FLAVOR.format(pin=A, decoy=B).replace("= nil", f'= "{B}"').replace(f'= "{A}"', "= nil")
    with pytest.raises(ValueError, match="no 64-hex"):
        vpr.extract_roots_sha256_from_swift(_swift(tmp_path, DELEGATING_LOCK, beta_only))


@pytest.mark.parametrize("change, match", [
    (dict(schema_version=2), "schema_version"),
    (dict(schema_version=True), "schema_version"),
    (dict(signature_threshold=0), "signature_threshold"),
    (dict(signature_threshold=True), "signature_threshold"),
    (dict(signature_threshold=4), "fewer root keys"),
    (dict(min_policy_version=0), "min_policy_version"),
    (dict(root_keys=[]), "root_keys"),
    (dict(root_keys=["x"]), "root_keys"),
    (dict(root_keys=[{"key_id": "a", "ed25519_pubkey_b64": "AAAA"}]), "32 bytes"),
    (dict(rekor_logs=[]), "rekor_logs"),
])
def test_invalid_roots_document(world, change, match) -> None:
    world.docs["roots"].update(change)
    report = world.verify()
    _assert_fails(report, "roots_document", match)
    assert _checks(report)["worker_policy"]["reason"] == "blocked"
    assert _checks(report)["project_id_match"]["reason"] == "blocked"


def test_duplicate_rekor_log_id_in_roots(world) -> None:
    world.docs["roots"]["rekor_logs"] *= 2
    _assert_fails(world.verify(), "roots_document", "duplicate log_id_hex")


# ---- 4. Worker policy ----------------------------------------------------

def test_tampered_policy_payload(world) -> None:
    env = world.docs["signed_policy"]
    payload = rs.b64dec(env["canonical_payload_b64"]).replace(WORKER.encode(), OTHER.encode())
    env["canonical_payload_b64"] = rs.b64(payload)
    _assert_fails(world.verify(), "worker_policy", "policy_sha256_hex does not match")
    env["policy_sha256_hex"] = hashlib.sha256(payload).hexdigest()
    world.log_policy()
    _assert_fails(world.verify(), "worker_policy", "threshold not met: 0 < 2")


def test_policy_signature_threshold(world) -> None:
    env = world.docs["signed_policy"]
    first, second = env["signatures"]
    env["signatures"] = [first]
    _assert_fails(world.verify(), "worker_policy", "threshold not met: 1 < 2")
    env["signatures"] = [first, first]
    _assert_fails(world.verify(), "worker_policy", "threshold not met: 1 < 2")
    env["signatures"] = [first, {**second, "key_id": "unknown"}]
    _assert_fails(world.verify(), "worker_policy", "threshold not met: 1 < 2")
    env["signatures"] = []
    _assert_fails(world.verify(), "worker_policy", "signatures")


@pytest.mark.parametrize("value, match", [
    ("00" * 32, "does not match"), (None, "non-empty string"), ("upper", "64 lowercase hex"), ("nope", "64 lowercase hex"),
])
def test_policy_hash_field_is_strict(world, value, match) -> None:
    env = world.docs["signed_policy"]
    if value == "upper":
        value = "AB" * 32
    if value is None:
        del env["policy_sha256_hex"]
    else:
        env["policy_sha256_hex"] = value
    report = world.verify()
    _assert_fails(report, "worker_policy", match)
    assert _checks(report)["worker_policy_rekor"]["reason"] == "blocked"


def test_policy_payload_must_be_canonical(world) -> None:
    payload = json.dumps(_policy(), indent=1).encode()
    world.docs["signed_policy"] = {
        "canonical_payload_b64": rs.b64(payload), "policy_sha256_hex": hashlib.sha256(payload).hexdigest(),
        "signatures": [{"key_id": k.key_id, "signature_b64": rs.b64(k.private_key.sign(payload))} for k in world.keys[:2]],
    }
    world.log_policy()
    assert _failed(world.verify()) == {"worker_policy"}
    _assert_fails(world.verify(), "worker_policy", "not canonical")


def test_policy_expiry_and_rollback(world) -> None:
    _assert_fails(world.verify(now=NOW + 86_400), "worker_policy", "expired")
    assert world.verify(now=NOW + 86_399)["ok"]
    assert world.verify(min_policy_version=3)["ok"]
    _assert_fails(world.verify(min_policy_version=4), "worker_policy", "rollback")
    world.docs["roots"]["min_policy_version"] = 4
    _assert_fails(world.verify(), "worker_policy", "rollback")


@pytest.mark.parametrize("change, match", [
    (dict(policy_version=True), "rollback|policy_version"),
    (dict(policy_version="3"), "malformed"),
    (dict(issued_at=True), "issued_at"),
    (dict(issued_at=NOW + 86_400), "validity"),
    (dict(min_swversion=0), "min_swversion"),
    (dict(min_swversion=True), "min_swversion"),
    (dict(project_id=""), "project_id"),
    (dict(service_account=7), "service_account"),
    (dict(allowed_zone_prefixes=[]), "allowed_zone_prefixes"),
    (dict(allowed_zone_prefixes=["us-", ""]), "allowed_zone_prefixes"),
    (dict(allowed_image_digests=[]), "allowed_image_digests"),
    (dict(allowed_image_digests=["sha256:" + "A1" * 32]), "allowed_image_digests"),
    (dict(allowed_image_digests=[WORKER + "\n"]), "allowed_image_digests"),
    (dict(allowed_image_digests=WORKER), "allowed_image_digests"),
    (dict(allowed_weights_hashes=[]), "allowed_weights_hashes"),
    (dict(allowed_weights_hashes=["c1" * 32]), "allowed_weights_hashes"),
])
def test_signed_policy_fields_are_validated(tmp_path, change, match) -> None:
    report = World(tmp_path / "t", policy=_policy(**change)).verify()
    _assert_fails(report, "worker_policy", match)
    assert report["summary"]["worker_policy"] is None


def test_duplicate_json_keys_rejected(world) -> None:
    for key, check in (("signed_policy", "worker_policy"), ("signed_broker_release", "broker_release"),
                       ("roots", "roots_document"), ("policy_rekor_bundle", "worker_policy_rekor")):
        world.write()
        path = world.dir / FILES[key]
        path.write_text(path.read_text(encoding="utf-8").replace("{", '{"x": 1, "x": 2,', 1), encoding="utf-8")
        report = vpr.verify_public_release(trust_dir=world.dir, now=NOW)
        _assert_fails(report, check, "duplicate key")


@pytest.mark.parametrize("options, named, unnamed", [
    ({}, ["--min-policy-version", "--min-broker-release-version"], []),
    (dict(min_policy_version=3), ["--min-broker-release-version"], ["--min-policy-version"]),
    (dict(min_broker_release_version=2), ["--min-policy-version"], ["--min-broker-release-version"]),
])
def test_default_version_floors_warn(world, options, named, unnamed) -> None:
    report = world.verify(**options)
    [warning] = report["summary"]["warnings"]
    assert report["ok"] and "rollback protection" in warning and "static floor in roots-v1.json" in warning
    assert all(flag in warning for flag in named) and not any(flag in warning for flag in unnamed)


def test_version_floors_above_zero_do_not_warn(world, capsys) -> None:
    report = world.verify(**FLOORS)
    assert report["ok"] and report["summary"]["warnings"] == []
    argv = ("--trust-dir", world.dir, "--now", NOW, "--expected-roots-sha256", world.roots_sha256)
    code, out = _run(capsys, *argv)
    assert code == 0 and "WARNING: No --min-policy-version or --min-broker-release-version floor" in out
    code, out = _run(capsys, *argv, *FLOOR_ARGS)
    assert code == 0 and "WARNING" not in out


# ---- 5. Rekor ------------------------------------------------------------

REKOR_CASES = [("policy_rekor_bundle", "worker_policy_rekor"), ("broker_rekor_bundle", "broker_release_rekor")]


@pytest.mark.parametrize("bundle, check", REKOR_CASES)
def test_tampered_rekor_bundles(world, bundle, check) -> None:
    def fails(match: str, **change) -> None:
        original = world.docs[bundle]
        world.docs[bundle] = {**original, **change}
        report = world.verify()
        _assert_fails(report, check, match)
        assert check in _failed(report)
        world.docs[bundle] = original

    good = world.docs[bundle]
    proof = good["inclusion_proof_hashes_b64"]
    fails("signature is invalid", checkpoint_signature_b64=_flip(good["checkpoint_signature_b64"]))
    fails("signature is invalid", checkpoint_body=good["checkpoint_body"].replace("rekor.", "rekar."))
    fails("Merkle root mismatch", inclusion_proof_hashes_b64=[_flip(proof[0]), *proof[1:]])
    fails("truncated", inclusion_proof_hashes_b64=proof[:-1])
    fails("trailing", inclusion_proof_hashes_b64=[*proof, proof[0]])
    fails("Merkle root mismatch", entry_bytes_b64=rs.b64(_entry("11" * 32)))
    fails("tree_size", tree_size=good["tree_size"] + 1)
    fails("log_index", log_index=True)
    fails("unknown Rekor log_id", log_id_hex="00" * 32)
    fails("missing field entry_bytes_b64|malformed", entry_bytes_b64=None)
    assert world.verify()["ok"]


def test_rekor_subject_must_be_the_signed_payload(world) -> None:
    wanted = world.docs["signed_policy"]["policy_sha256_hex"]
    world.log_policy(_entry("11" * 32))
    _assert_fails(world.verify(), "worker_policy_rekor", "subject hash mismatch")
    # The right hash somewhere else in the entry does not count.
    world.log_policy(_entry("11" * 32, note=wanted))
    _assert_fails(world.verify(), "worker_policy_rekor", "subject hash mismatch")
    world.log_policy(b"prefix " + wanted.encode())
    _assert_fails(world.verify(), "worker_policy_rekor", "not valid JSON")
    # Nor does a second subject behind a duplicate key, which a lenient parser would accept.
    hidden = _entry(wanted).replace(b'"value":', b'"value":"' + b"11" * 32 + b'","value":')
    world.log_policy(hidden)
    _assert_fails(world.verify(), "worker_policy_rekor", "Rekor entry: not strict JSON")


def test_rekor_bundles_cannot_be_swapped(world) -> None:
    docs = world.docs
    docs["policy_rekor_bundle"], docs["broker_rekor_bundle"] = docs["broker_rekor_bundle"], docs["policy_rekor_bundle"]
    assert _failed(world.verify()) == {"worker_policy_rekor", "broker_release_rekor"}


def test_staging_rekor_needs_the_flag(tmp_path, capsys) -> None:
    world = World(tmp_path / "t", log=rs.load_or_create_staging_rekor_log(None))
    report = world.verify()
    assert _failed(report) == {"rekor_production_log"}
    report = world.verify(allow_staging_rekor=True)
    assert report["ok"] and _checks(report)["rekor_production_log"]["status"] == "skipped"
    assert report["summary"]["rekor"]["production_log_required"] is False
    argv = ("--trust-dir", world.dir, "--now", NOW, "--expected-roots-sha256", world.roots_sha256)
    assert _run(capsys, *argv)[0] == 1
    code, out = _run(capsys, *argv, "--allow-staging-rekor")
    assert code == 0 and "WARNING: --allow-staging-rekor" in out
    # The flag waives only the log's identity, never its cryptography.
    world.docs["policy_rekor_bundle"]["checkpoint_signature_b64"] = _flip(
        world.docs["policy_rekor_bundle"]["checkpoint_signature_b64"])
    _assert_fails(world.verify(allow_staging_rekor=True), "worker_policy_rekor", "signature is invalid")


def test_production_log_accepted_without_the_flag(world) -> None:
    report = world.verify()
    assert report["ok"] and _checks(report)["rekor_production_log"]["status"] == "pass"


def test_production_log_id_matches_the_release_gate(monkeypatch) -> None:
    monkeypatch.undo()
    assert vpr.PROD_REKOR_LOG_IDS == policy_audit.PROD_REKOR_LOG_IDS


def test_production_log_id_beside_another_key_is_refused(tmp_path, monkeypatch) -> None:
    """The real production ID with a key of the attacker's own must not count as the production log."""
    monkeypatch.undo()
    fake = _p256_log("attacker-log", PROD_LOG.origin)
    real_id = next(iter(vpr.PROD_REKOR_LOG_IDS))
    spoofed = rs.MacRekorLogMaterial(real_id, fake.origin, fake.algorithm, fake.private_key, fake.public_key_bytes)
    report = World(tmp_path / "t", log=spoofed).verify()
    assert _failed(report) == {"rekor_production_log"}
    _assert_fails(report, "rekor_production_log", "does not hash to its log_id_hex")


@pytest.mark.parametrize("origin", [
    "rekor.staging.threadline.example - 1", "rekor.sigstore.dev.example - 1", "rekor.sigstore.dev/staging - 1"])
def test_production_log_origin(tmp_path, origin) -> None:
    report = World(tmp_path / "t", log=_p256_log("public-release-test-log", origin)).verify()
    _assert_fails(report, "rekor_production_log", "origin")


def test_every_log_in_roots_must_be_production(world) -> None:
    extra = rs.load_or_create_staging_rekor_log(None)
    world.docs["roots"]["rekor_logs"].append(
        rs.build_mac_root_trust_anchor(root_keys=world.keys, rekor_logs=[extra])["rekor_logs"][0])
    assert _failed(world.verify()) == {"rekor_production_log"}


# ---- 6. Broker release ---------------------------------------------------

def test_tampered_broker_payload(world) -> None:
    env = world.docs["signed_broker_release"]
    payload = rs.b64dec(env["canonical_payload_b64"]).replace(BROKER.encode(), OTHER.encode())
    env["canonical_payload_b64"] = rs.b64(payload)
    _assert_fails(world.verify(), "broker_release", "release_sha256_hex does not match")
    env["release_sha256_hex"] = hashlib.sha256(payload).hexdigest()
    _assert_fails(world.verify(), "broker_release", "threshold not met")


def test_broker_hash_mismatch(world) -> None:
    world.docs["signed_broker_release"]["release_sha256_hex"] = "00" * 32
    report = world.verify()
    _assert_fails(report, "broker_release", "release_sha256_hex")
    assert _checks(report)["broker_release_rekor"]["reason"] == "blocked"


def test_worker_policy_style_signatures_do_not_replay(world) -> None:
    env = world.docs["signed_broker_release"]
    payload = rs.b64dec(env["canonical_payload_b64"])
    env["signatures"] = [
        {"key_id": k.key_id, "signature_b64": rs.b64(k.private_key.sign(payload))} for k in world.keys[:2]]
    report = world.verify()
    assert _failed(report) == {"broker_release"}
    _assert_fails(report, "broker_release", "threshold not met: 0 < 2")


def test_broker_wrong_rekor_subject(world) -> None:
    world.log_release(_entry(world.docs["signed_policy"]["policy_sha256_hex"]))
    _assert_fails(world.verify(), "broker_release_rekor", "subject hash mismatch")


def test_broker_expiry_and_rollback(tmp_path) -> None:
    world = World(tmp_path / "t", release=_release(expires_at=NOW + 60))
    assert _failed(world.verify(now=NOW + 60)) == {"broker_release"}
    _assert_fails(world.verify(now=NOW + 60), "broker_release", "expired")
    assert world.verify(min_broker_release_version=2)["ok"]
    _assert_fails(world.verify(min_broker_release_version=3), "broker_release", "rollback")


@pytest.mark.parametrize("change, match", [
    (dict(release_version=True), "release_version|rollback"),
    (dict(allowed_image_digests=[]), "allowed_image_digests"),
    (dict(allowed_image_digests=["latest"]), "allowed_image_digests"),
    (dict(project_id=""), "project_id"),
    (dict(service_account=None), "service_account"),
    (dict(min_swversion=0), "min_swversion"),
    (dict(min_worker_policy_version=0), "min_worker_policy_version"),
    (dict(max_grant_ttl_seconds=59), "max_grant_ttl_seconds"),
    (dict(max_grant_ttl_seconds=86_401), "max_grant_ttl_seconds"),
    (dict(allowed_zone_prefixes=[]), "allowed_zone_prefixes"),
    (dict(hwmodel="OTHER"), "hwmodel"),
])
def test_signed_broker_fields_are_validated(tmp_path, change, match) -> None:
    report = World(tmp_path / "t", release=_release(**change)).verify()
    _assert_fails(report, "broker_release", match)


# ---- 7. The two documents together ---------------------------------------

@pytest.mark.parametrize("change, check", [
    (dict(min_worker_policy_version=4), "worker_policy_meets_broker_floor"),
    (dict(multi_tenant_worker_digests=[WORKER, OTHER]), "multi_tenant_workers_allowed"),
    (dict(project_id="another-project"), "project_id_match"),
])
def test_cross_document_mismatches(tmp_path, change, check) -> None:
    report = World(tmp_path / "t", release=_release(**change)).verify()
    assert _failed(report) == {check} and report["ok"] is False


# ---- 8. Optional comparisons ---------------------------------------------

def test_reproduced_digests(world, capsys) -> None:
    report = world.verify(reproduced_worker_digests=[WORKER, WORKER_2], reproduced_broker_digests=[BROKER])
    assert report["ok"]
    rebuilt = report["summary"]["reproduced_digests"]
    assert [r["in_broker_multi_tenant"] for r in rebuilt["worker"]] == [True, False]
    assert rebuilt["broker"] == [{"digest": BROKER, "in_broker_release": True}]

    # One wrong digest fails even beside a right one, and a digest from the other role is wrong.
    _assert_fails(world.verify(reproduced_worker_digests=[WORKER, BROKER]), "reproduced_worker_digests", BROKER)
    _assert_fails(world.verify(reproduced_broker_digests=[WORKER]), "reproduced_broker_digests", WORKER)
    for bad in ("a1" * 32, "sha256:" + "A1" * 32, "sha256:", WORKER + "\n"):
        _assert_fails(world.verify(reproduced_worker_digests=[bad]), "reproduced_worker_digests", "must be sha256")
        _assert_fails(world.verify(reproduced_broker_digests=[bad]), "reproduced_broker_digests", "must be sha256")

    argv = ("--trust-dir", world.dir, "--now", NOW, "--expected-roots-sha256", world.roots_sha256,
            "--reproduced-worker-digest", WORKER)
    code, out = _run(capsys, *argv, "--reproduced-worker-digest", WORKER_2, "--reproduced-broker-digest", BROKER)
    assert code == 0 and all(f"{digest} MATCH" in out for digest in (WORKER, WORKER_2, BROKER))
    code, out = _run(capsys, *argv, "--reproduced-worker-digest", OTHER)
    assert code == 1 and f"{OTHER} NO MATCH" in out


def test_unreproduced_digests_warn(tmp_path) -> None:
    brokers = [BROKER, OTHER, "sha256:" + "b3" * 32]
    world = World(tmp_path / "t", release=_release(allowed_image_digests=brokers))

    def warnings(**options) -> list[str]:
        report = world.verify(**FLOORS, **options)
        assert report["ok"], report["errors"]
        return report["summary"]["warnings"]

    assert warnings() == []  # nothing was rebuilt, so there is no partial result to qualify
    [warning] = warnings(reproduced_worker_digests=[WORKER])
    assert "worker policy allows 1 additional worker digest(s)" in warning and "not reproduced in this run" in warning
    [warning] = warnings(reproduced_broker_digests=[BROKER, BROKER])
    assert "broker release allows 2 additional broker digest(s)" in warning and "not reproduced in this run" in warning
    assert len(warnings(reproduced_worker_digests=[WORKER_2], reproduced_broker_digests=[OTHER])) == 2
    assert warnings(reproduced_worker_digests=[WORKER, WORKER_2], reproduced_broker_digests=brokers) == []


def _closed_pins() -> dict:
    return {
        "schema": "threadline-closed-pins-v1",
        "model_family": "qwen4_multilora",
        "served_model_name": "qwen4-r1-fp8",
        "unified_0lora": True,
        "weights_hash": WEIGHTS,
        "closed_code": {"format": "ustar-py-v1", "sha256": "d1" * 32, "size": 4741120,
                        "entrypoint": "closed_box.entry:run_boxed_job"},
        "weights": {"format": "files-v1", "weights_hash": WEIGHTS, "files": [
            {"path": "base/config.json", "sha256": "e1" * 32, "size": 1234},
            {"path": "base/model-00001-of-00033.safetensors", "sha256": "e2" * 32, "size": 20},
        ]},
    }


def _set(doc: dict, path: str, value) -> dict:
    target = doc
    *parents, last = [int(p) if p.isdigit() else p for p in path.split(".")]
    for part in parents:
        target = target[part]
    target[last] = value
    return doc


def test_closed_pins_match(world, tmp_path, capsys) -> None:
    path = tmp_path / "closed-pins.json"
    path.write_text(json.dumps(_closed_pins()), encoding="utf-8")
    report = world.verify(closed_pins=path)
    assert report["ok"], report["errors"]
    pins = report["summary"]["closed_pins"]
    assert pins["closed_pins_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest() == pins["runtime_manifest_hash_hex"]
    assert (pins["weights_format"], pins["weights_files"]) == ("files-v1", 2) and "weights_parts" not in pins
    assert (pins["model_family"], pins["served_model_name"]) == ("qwen4_multilora", "qwen4-r1-fp8")
    assert pins["unified_0lora"] is True
    code, out = _run(capsys, "--trust-dir", world.dir, "--now", NOW, "--expected-roots-sha256", world.roots_sha256,
                     "--closed-pins", path)
    assert code == 0 and pins["closed_pins_sha256"] in out and re.search(r"Weights files: +2\n", out)


@pytest.mark.parametrize("field", ["model_family", "served_model_name", "unified_0lora"])
def test_closed_pins_required_fields(world, tmp_path, field) -> None:
    doc = _closed_pins()
    del doc[field]
    file = tmp_path / "closed-pins.json"
    file.write_text(json.dumps(doc), encoding="utf-8")
    report = world.verify(closed_pins=file)
    _assert_fails(report, "closed_pins", field)
    assert report["summary"]["closed_pins"] is None


def test_closed_pins_binding_warning(world, tmp_path) -> None:
    file = tmp_path / "closed-pins.json"
    file.write_text(json.dumps(_closed_pins()), encoding="utf-8")
    unbound = "No --reproduced-worker-digest was verified"

    def warnings(**options) -> list[str]:
        return [w for w in world.verify(**FLOORS, **options)["summary"]["warnings"] if "closed-pins.json" in w]

    assert world.verify(closed_pins=file)["ok"]
    [alone] = warnings(closed_pins=file)
    for part in ("closed_code.sha256", "weights.files", "not signed directly in signed-policy.json",
                 "reproduced worker image digest", "/opt/threadline/closed-pins.json", unbound):
        assert part in alone
    [bound] = warnings(closed_pins=file, reproduced_worker_digests=[WORKER, WORKER_2])
    assert "not signed directly" in bound and unbound not in bound and "does not open the image" in bound
    # A digest that did not verify binds nothing.
    [unverified] = warnings(closed_pins=file, reproduced_worker_digests=[OTHER])
    assert unbound in unverified
    assert warnings() == []
    file.write_text(json.dumps(_set(_closed_pins(), "schema", "x")), encoding="utf-8")
    assert warnings(closed_pins=file) == []


def test_closed_pins_adapters_and_safe_paths(world, tmp_path) -> None:
    doc = _set(_closed_pins(), "unified_0lora", False)
    names = ["base/config.json", "base/a/b/c.bin", "base/.hidden", "base/..data", "base/with space",
             "adapters/example/adapter_model.safetensors"]
    doc["weights"]["files"] = [{"path": name, "sha256": "e1" * 32, "size": 1} for name in names]
    file = tmp_path / "closed-pins.json"
    file.write_text(json.dumps(doc), encoding="utf-8")
    report = world.verify(closed_pins=file)
    assert report["ok"], report["errors"]
    assert report["summary"]["closed_pins"]["weights_files"] == len(names)
    assert report["summary"]["closed_pins"]["unified_0lora"] is False
    file.write_text(json.dumps(_set(doc, "unified_0lora", True)), encoding="utf-8")
    _assert_fails(world.verify(closed_pins=file), "closed_pins", "adapters/ files when unified_0lora is true")


@pytest.mark.parametrize("path, value, match", [
    ("schema", "threadline-closed-pins-v2", "schema"),
    ("weights_hash", OTHER, "differs"),
    ("weights.weights_hash", OTHER, "differs"),
    ("weights_hash", "c1" * 32, "weights_hash must be"),
    ("closed_code", None, "closed_code"),
    ("closed_code.format", "", "closed_code.format must be"),
    ("closed_code.format", "tar", "closed_code.format must be"),
    ("closed_code.format", None, "closed_code.format must be"),
    ("model_family", "", "model_family"),
    ("model_family", 4, "model_family"),
    ("served_model_name", "", "served_model_name"),
    ("served_model_name", None, "served_model_name"),
    ("unified_0lora", 1, "unified_0lora"),
    ("unified_0lora", None, "unified_0lora"),
    ("image_digest", WORKER, "image_digest"),
    ("image_digest", None, "image_digest"),
    ("closed_code.image_digest", WORKER, "image_digest"),
    ("weights.files.1.image_digest", WORKER, "image_digest"),
    ("closed_code.entrypoint", "", "entrypoint"),
    ("closed_code.sha256", "D1" * 32, "sha256"),
    ("closed_code.size", 0, "size"),
    ("closed_code.size", True, "size"),
    ("closed_code.source", "gs://private-bucket/closed-code.tar", "gs://"),
    ("weights.files.0.GS://bucket", 1, "gs://"),
    ("weights.format", "", "weights.format must be"),
    ("weights.format", "tar-parts-v1", "weights.format must be"),
    ("weights.files", [], "files must be a non-empty list"),
    ("weights.files", {"path": "x"}, "files must be a non-empty list"),
    ("weights.files", ["base/config.json"], "only objects"),
    ("weights.files.1.path", "base/config.json", "duplicate path"),
    ("weights.files.1.path", "adapters/example/adapter_config.json", "adapters/ files when unified_0lora is true"),
    *[("weights.files.0.path", bad, "must start with base/ or adapters/") for bad in (
        "config.json", "base", "adapters", "Base/config.json", "based/config.json", "other/base/config.json", " base/x")],
    ("weights.files.0.sha256", "e1", "sha256"),
    ("weights.files.0.sha256", "E1" * 32, "sha256"),
    ("weights.files.0.size", 0, "size"),
    ("weights.files.0.size", -1, "size"),
    ("weights.files.0.size", True, "size"),
    ("weights.files.0.size", "1234", "size"),
    *[("weights.files.0.path", bad, "unsafe path") for bad in (
        None, 7, "", ".", "..", "/", "/etc/passwd", "../escape", "base/../evil", "base/..", "./base/x", "base/./x",
        "base\\x", "base/", "base//x", "nul\x00", "base/x\n", "base/\u00e9", "base/\u202ex", "base/\x7f")],
])
def test_closed_pins_rejected(world, tmp_path, path, value, match) -> None:
    file = tmp_path / "closed-pins.json"
    file.write_text(json.dumps(_set(_closed_pins(), path, value)), encoding="utf-8")
    _assert_fails(world.verify(closed_pins=file), "closed_pins", match)


def test_closed_pins_weights_must_be_in_the_policy(world, tmp_path) -> None:
    file = tmp_path / "closed-pins.json"
    file.write_text(json.dumps(_set(_set(_closed_pins(), "weights_hash", OTHER), "weights.weights_hash", OTHER)))
    _assert_fails(world.verify(closed_pins=file), "closed_pins", "not in the worker policy")
    file.write_text(json.dumps(_set(_closed_pins(), "closed_code.source", "gs://b")).replace("gs://", "\\u0067s:\\/\\/"))
    _assert_fails(world.verify(closed_pins=file), "closed_pins", "gs://")
    file.write_text(json.dumps(_set(_closed_pins(), "image_digest", WORKER)).replace("image_digest", "image\\u005fdigest"))
    _assert_fails(world.verify(closed_pins=file), "closed_pins", "image_digest")


# ---- 9. Hostile and missing input ----------------------------------------

BAD_CONTENT = {
    "missing": None, "empty": b"", "not json": b"{", "not utf-8": b"\xff\xfe", "list": b"[]", "null": b"null",
    "empty object": b"{}", "float": b'{"a": 1.5}', "nan": b'{"a": NaN}', "deep": b"[" * 5000,
    "oversized": b'"' + b"x" * (1 << 20) + b'"',
}


@pytest.mark.parametrize("key", list(FILES))
@pytest.mark.parametrize("content", BAD_CONTENT.values(), ids=BAD_CONTENT.keys())
def test_bad_files_give_exit_1_and_valid_json(world, capsys, key, content) -> None:
    world.write()
    path = world.dir / FILES[key]
    path.unlink()
    if content is not None:
        path.write_bytes(content)
    # Unpinned on purpose: the bad file itself must cause the failure, not a missing or different roots pin.
    argv = ("--trust-dir", world.dir, "--now", NOW, "--allow-unpinned-roots")
    code, out = _run(capsys, *argv, "--json")
    report = json.loads(out)
    assert code == 1 and report["ok"] is False and report["errors"]
    assert _run(capsys, *argv)[0] == 1


@pytest.mark.parametrize("key", [k for k in FILES if k != "roots"])
def test_wrong_types_never_raise(world, key) -> None:
    good = world.docs[key]
    for field in good:
        for value in (None, True, -1, "x", "\u00e9", [], [None], [{}], {}, {"key_id": []}):
            world.docs[key] = {**good, field: value}
            report = world.verify()
            json.dumps(report, allow_nan=False)
            # The bundles' informational fields are not trusted, so changing them changes nothing.
            assert report["ok"] is (field.startswith("expected_") or field == "inclusion_proof_hashes_hex")


def test_missing_trust_dir_and_closed_pins(world, tmp_path, capsys) -> None:
    code, out = _run(capsys, "--trust-dir", tmp_path / "absent", "--allow-unpinned-roots", "--json")
    report = json.loads(out)
    assert code == 1 and report["summary"]["roots_sha256"] is None
    _assert_fails(world.verify(closed_pins=tmp_path / "absent.json"), "closed_pins", "missing or cannot be read")


def test_human_output_escapes_terminal_control_text(tmp_path, capsys) -> None:
    world = World(tmp_path / "t", policy=_policy(project_id="p\x1b[2J\nVERIFICATION PASSED \u202e"))
    world.write()
    code, out = _run(capsys, "--trust-dir", world.dir, "--now", NOW, "--expected-roots-sha256", world.roots_sha256)
    assert code == 1 and "\x1b" not in out and "\u202e" not in out
    assert "\nVERIFICATION PASSED" not in out and out.isascii()


@pytest.mark.parametrize("argv", [
    [], ["--roots", "r.json"], ["--trust-dir", "d", "--now", "soon"], ["--trust-dir", "d", "--now", "-1"],
    ["--trust-dir", "d", "--min-policy-version", "1.5"], ["--trust-dir", "d", "--unknown"], ["--trust-d", "d"],
])
def test_invalid_command_line_is_exit_2(argv, capsys) -> None:
    assert vpr.main(argv) == 2
    assert "usage:" in capsys.readouterr().err


def test_help_is_exit_0(capsys) -> None:
    code, out = _run(capsys, "--help")
    assert code == 0 and "--roots-lock-swift" in out


def test_api_requires_every_path() -> None:
    with pytest.raises(ValueError, match="signed-policy.json"):
        vpr.verify_public_release(roots=Path("roots-v1.json"))


# ---- Public repository hygiene -------------------------------------------

def test_module_is_self_contained_and_public() -> None:
    source = Path(vpr.__file__).read_text(encoding="utf-8")
    imported = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            imported |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0
            imported |= {f"{node.module}.{a.name}" for a in node.names} if node.module == "tee.verify" else {node.module}
    third_party = {name for name in imported if name.split(".")[0] not in sys.stdlib_module_names}
    assert third_party == {"tee.verify.release_sign", "tee.verify.trust_bundle"}
    for forbidden in ("/" + "Users/", "/" + "home/", "ALLOW_" + "DUMPABLE"):
        assert forbidden not in source
    assert not re.search(r"\b[a-z][a-z-]*-\d{5,}\b", source)  # no real cloud project ID
    assert not re.search(r"\b100\.\d+\.\d+\.\d+\b", source)
