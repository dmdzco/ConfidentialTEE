"""Phase 1 of temporal process separation: the attested decryptor.

Runs under rootless ``10001:10001`` while the model server is stopped and before
the closed extraction code starts:

  1. Applies ``PR_SET_DUMPABLE=0`` + ``RLIMIT_CORE=0`` + no-content logging.
  2. Verifies baked weights directory & runtime manifest SHA-256 digests.
  3. Generates ephemeral X25519 (decryption) + Ed25519 (manifest signing) keys.
  4. Requests Confidential Space OIDC JWT bound to
     ``{eph_x25519, eph_ed25519, job_id, manifest_hash}`` (and optional TLS SPKI).
  5. Opens Mac's HPKE key-release envelope (verifying ``seq``, ``prev_manifest_hash``,
     and ``input_manifest_sha256``; rejecting any reusable root key).
  6. Verifies input bundle ciphertext digests and decrypts bundles (and optional
     prior state) into ``/dev/shm/job/in``.
  7. Writes public ``sealer_context.json`` (zero decryption keys) and the
     ephemeral Ed25519 signing seed (mode 0600) for Phase 3 ``sealer.py``.
  8. Zeroizes all decryption key buffers in memory and EXITS so the OS reclaims
     the entire decryptor address space before untrusted text is processed.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from tee_platform.core.crypto import open_input_bundle
from tee_platform.core.hardening import (
    LAUNCHER_SOCKET,
    LauncherError,
    check_launcher_nonces,
    directory_digest_sha256 as _hardening_directory_digest_sha256,
    harden_process,
    hash_file_sha256 as _hardening_hash_file_sha256,
    install_logging_policy,
    request_launcher_oidc_token,
    write_private_bytes,
    zeroize_bytearray,
)
from tee_platform.perimeter.supervisor import (
    BatchSupervisorError,
    verify_runtime_and_weights as _supervisor_verify_runtime_and_weights,
)

from .protocol import (
    TEEGEN_AUDIENCE,
    KeyReleasePayload,
    PerimeterProtocolError,
    artifact_member_aad,
    canonical_json,
    compute_eat_nonces,
    ed25519_private_seed,
    generate_ed25519_keypair,
    generate_x25519_keypair,
    key_release_aad,
    open_artifact_member,
    open_key_release,
)

log = logging.getLogger("gen_perimeter.decryptor")

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

DEFAULT_JOB_DIR = Path("/dev/shm/job")
DEFAULT_IN_DIR = DEFAULT_JOB_DIR / "in"
DEFAULT_SEALER_CONTEXT_PATH = DEFAULT_JOB_DIR / "sealer_context.json"
DEFAULT_SEALER_SIGN_KEY_PATH = DEFAULT_JOB_DIR / ".sealer_sign.key"
# Confidential Space gives a container a 64 MiB /dev/shm; the decrypted bundles of a long history are
# larger than that. What the decryptor writes into /dev/shm/job/in stays under half of it, the rest goes to `spill_dir` on disk.
DEFAULT_SHM_BUNDLE_BUDGET_BYTES = 32 * 1024 * 1024


class DecryptorError(RuntimeError):
    """Fixed-text decryptor failure; never leaks keys, plaintext, or tokens."""


def hash_file_sha256(path: Path) -> str:
    """Stream SHA-256 hex digest of a regular file (refuses symlinks)."""
    try:
        return _hardening_hash_file_sha256(path)
    except ValueError:
        raise DecryptorError("expected regular file for digest verification") from None


def directory_digest_sha256(root: Path) -> str:
    """Deterministic SHA-256 digest of a baked weights directory tree."""
    try:
        return _hardening_directory_digest_sha256(root)
    except ValueError:
        raise DecryptorError("weights directory missing or invalid") from None


def verify_runtime_and_weights(
    *,
    runtime_manifest_path: Path,
    weights_dir: Path,
    expected_runtime_manifest_sha256: str | None = None,
) -> tuple[dict[str, Any], bytes, str]:
    """Verify runtime manifest and baked weights SHA-256s before attestation.

    Returns ``(manifest_dict, runtime_manifest_hash_32b, weights_hash_str)``.
    """
    try:
        manifest, manifest_hash_bytes, _manifest_digest = _supervisor_verify_runtime_and_weights(
            runtime_manifest_path=runtime_manifest_path,
            weights_dir=weights_dir,
            expected_runtime_manifest_sha256=expected_runtime_manifest_sha256,
        )
    except BatchSupervisorError as exc:
        raise DecryptorError(str(exc)) from None
    return manifest, manifest_hash_bytes, str(manifest["weights_hash"])


def request_teegen_oidc_token(
    *,
    nonces: list[str],
    audience: str = TEEGEN_AUDIENCE,
    socket_path: str = LAUNCHER_SOCKET,
) -> bytes:
    """Request a Confidential Space OIDC JWT from the local launcher socket."""
    if audience != TEEGEN_AUDIENCE:
        raise DecryptorError("unsupported tee-gen attestation audience")
    try:
        check_launcher_nonces(nonces)
        return request_launcher_oidc_token(
            audience=audience,
            nonces=nonces,
            socket_path=socket_path,
            timeout=30.0,
        )
    except LauncherError as exc:
        raise DecryptorError(str(exc)) from None


@dataclass(frozen=True)
class DecryptorJobSpec:
    job_id: str
    tenant_id: str
    seq: int
    prev_manifest_hash: str | None
    image_digest: str
    client_nonce_32b: bytes
    input_manifest_path: Path
    encrypted_bundles_dir: Path
    runtime_manifest_path: Path
    weights_dir: Path
    out_in_dir: Path = DEFAULT_IN_DIR
    sealer_context_path: Path = DEFAULT_SEALER_CONTEXT_PATH
    sealer_sign_key_path: Path = DEFAULT_SEALER_SIGN_KEY_PATH
    prior_state_enc_path: Path | None = None
    prior_image_digest: str | None = None
    prior_weights_hash: str | None = None
    prior_job_id: str | None = None
    prior_prev_manifest_hash: str | None = None
    tls_spki_sha256_32b: bytes | None = None
    expected_runtime_manifest_sha256: str | None = None
    expected_input_manifest_sha256: str | None = None
    # With a `spill_dir`, a decrypted bundle (or the prior state) that would take `out_in_dir` past `shm_budget_bytes` is written there instead,
    # on disk, as `<bundle id>.bin`, so a whole-history upload cannot fill /dev/shm (ENOSPC after attestation and key release). None: everything goes to
    # `out_in_dir`, as before.
    spill_dir: Path | None = None
    shm_budget_bytes: int = DEFAULT_SHM_BUNDLE_BUDGET_BYTES


@dataclass(frozen=True)
class DecryptorResult:
    job_id: str
    decrypted_bundle_ids: tuple[str, ...]
    decrypted_prior_state: bool
    oidc_jwt_sha256: str
    eph_ed25519_pub_b64: str
    sealer_context_path: Path
    spilled_bundle_ids: tuple[str, ...] = ()
    spilled_prior_state: bool = False


def _decrypt_input_bundle(ciphertext: bytes, header_bytes: bytes, key_32b: bytes) -> bytes:
    try:
        return open_input_bundle(ciphertext, key_32b=key_32b, aad=header_bytes)
    except PerimeterProtocolError as exc:
        raise DecryptorError(str(exc)) from None


def _write_private_file(path: Path, data: bytes) -> None:
    write_private_bytes(path, data)


def run_decryptor(
    spec: DecryptorJobSpec,
    *,
    exchange_key_release: Callable[[bytes, bytes, bytes, list[str]], bytes],
    request_oidc: Callable[[list[str]], bytes] | None = None,
    fail_closed_hardening: bool = True,
    seed_out_fd: int | None = None,
    seed_out_buf: bytearray | None = None,
) -> DecryptorResult:
    """Execute Phase 1 decryption and zeroize all private decryption keys before returning.

    ``exchange_key_release(oidc_jwt, eph_x25519_pub_32b, eph_ed25519_pub_32b, eat_nonces)``
    delivers the attestation token to the Mac (via untrusted scheduler relay) and
    returns Mac's HPKE-sealed key-release envelope bytes.
    """
    harden_process(fail_closed=fail_closed_hardening)
    install_logging_policy(("gen_perimeter",))

    # 1. Verify runtime manifest & baked weights before attesting.
    _, runtime_manifest_hash_32b, weights_hash = verify_runtime_and_weights(
        runtime_manifest_path=spec.runtime_manifest_path,
        weights_dir=spec.weights_dir,
        expected_runtime_manifest_sha256=spec.expected_runtime_manifest_sha256,
    )

    # 2. Read, parse & verify input manifest + bundle ciphertext digests before attesting.
    if spec.input_manifest_path.is_symlink() or not spec.input_manifest_path.is_file():
        raise DecryptorError("input manifest missing or invalid")
    input_manifest_raw = spec.input_manifest_path.read_bytes()
    try:
        input_manifest = json.loads(input_manifest_raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DecryptorError("input manifest is not valid JSON") from exc
    if not isinstance(input_manifest, dict):
        raise DecryptorError("input manifest must be a JSON object")

    if isinstance(input_manifest.get("bundles"), list):
        input_manifest_sha256 = hashlib.sha256(input_manifest_raw).hexdigest()
        if input_manifest.get("prev_manifest_hash") != spec.prev_manifest_hash:
            raise DecryptorError("input manifest prev_manifest_hash mismatch")
        expected_bundles = input_manifest["bundles"]
    else:
        if not input_manifest or not all(
            isinstance(bid, str)
            and bool(bid)
            and isinstance(sha_hex, str)
            and _HEX64_RE.fullmatch(sha_hex)
            for bid, sha_hex in input_manifest.items()
        ):
            raise DecryptorError("input manifest missing bundles list")
        input_manifest_sha256 = hashlib.sha256(canonical_json(input_manifest)).hexdigest()
        expected_bundles = [
            {"bundle_id": bid, "ciphertext_sha256": sha_hex}
            for bid, sha_hex in sorted(input_manifest.items())
        ]

    if spec.expected_input_manifest_sha256 is not None:
        if not isinstance(spec.expected_input_manifest_sha256, str) or not _HEX64_RE.fullmatch(
            spec.expected_input_manifest_sha256
        ):
            raise DecryptorError("invalid expected_input_manifest_sha256")
        if input_manifest_sha256 != spec.expected_input_manifest_sha256:
            raise DecryptorError("input manifest SHA-256 mismatch")

    manifest_bundle_ids: set[str] = set()
    for entry in expected_bundles:
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("bundle_id"), str)
            or not entry["bundle_id"]
            or not isinstance(entry.get("ciphertext_sha256"), str)
            or not _HEX64_RE.fullmatch(entry["ciphertext_sha256"])
        ):
            raise DecryptorError("invalid bundle entry in input manifest")
        bid = entry["bundle_id"]
        if bid in manifest_bundle_ids:
            raise DecryptorError("duplicate bundle_id in input manifest")
        manifest_bundle_ids.add(bid)

        ct_path = spec.encrypted_bundles_dir / f"{bid}.enc"
        hdr_path = spec.encrypted_bundles_dir / f"{bid}.header.json"
        if hdr_path.is_symlink():
            raise DecryptorError("input bundle header must not be a symlink")
        if hash_file_sha256(ct_path) != entry["ciphertext_sha256"]:
            raise DecryptorError("input bundle ciphertext SHA-256 mismatch")
        if "header_sha256" in entry:
            header_bytes = hdr_path.read_bytes() if hdr_path.is_file() else b""
            if hashlib.sha256(header_bytes).hexdigest() != entry["header_sha256"]:
                raise DecryptorError("input bundle header SHA-256 mismatch")

    # 3. Generate ephemeral X25519 (decryption) + Ed25519 (signing) keypairs.
    x25519_priv, eph_x25519_pub = generate_x25519_keypair()
    ed25519_priv, eph_ed25519_pub = generate_ed25519_keypair()

    mutable_key_buffers: list[bytearray] = []
    try:
        # 4. Compute ordered eat_nonces and request Confidential Space OIDC JWT.
        nonces = compute_eat_nonces(
            client_nonce_32b=spec.client_nonce_32b,
            eph_x25519_pub_32b=eph_x25519_pub,
            eph_ed25519_pub_32b=eph_ed25519_pub,
            job_id=spec.job_id,
            manifest_hash_32b=runtime_manifest_hash_32b,
            tls_spki_sha256_32b=spec.tls_spki_sha256_32b,
        )
        oidc_fn = request_oidc or (lambda ns: request_teegen_oidc_token(nonces=ns))
        oidc_jwt = oidc_fn(nonces)
        if type(oidc_jwt) is not bytes or not oidc_jwt:
            raise DecryptorError("empty OIDC attestation token")

        # 5. Exchange attestation for Mac's HPKE key-release envelope and open it.
        sealed_envelope = exchange_key_release(oidc_jwt, eph_x25519_pub, eph_ed25519_pub, nonces)
        aad = key_release_aad(
            input_manifest_sha256=input_manifest_sha256,
            job_id=spec.job_id,
            prev_manifest_hash=spec.prev_manifest_hash,
            seq=spec.seq,
            tenant_id=spec.tenant_id,
        )
        payload: KeyReleasePayload = open_key_release(
            sealed=sealed_envelope,
            recipient_x25519_priv=x25519_priv,
            oidc_jwt_utf8=oidc_jwt,
            aad=aad,
            expected_seq=spec.seq,
            expected_prev_manifest_hash=spec.prev_manifest_hash,
        )

        # Track mutable copies for deterministic zeroization on exit.
        for k in payload.bundle_keys.values():
            mutable_key_buffers.append(bytearray(k))
        if payload.prior_state_key is not None:
            mutable_key_buffers.append(bytearray(payload.prior_state_key))

        # 6. Verify input bundle digests & decrypt into /dev/shm/job/in.
        spec.out_in_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(spec.out_in_dir, stat.S_IRWXU)

        if manifest_bundle_ids != set(payload.bundle_keys.keys()):
            raise DecryptorError("bundle key set does not match input manifest")

        decrypted_ids: list[str] = []
        spilled_ids: list[str] = []
        shm_bytes = 0

        def destination(size: int) -> tuple[Path, bool]:
            """Where a decrypted file of `size` bytes goes: `out_in_dir` while it fits the budget, `spill_dir` (when there is one) after."""
            nonlocal shm_bytes
            if spec.spill_dir is not None and shm_bytes + size > spec.shm_budget_bytes:
                return spec.spill_dir, True
            shm_bytes += size
            return spec.out_in_dir, False

        for entry in expected_bundles:
            bid = entry["bundle_id"]
            expected_ct_sha256 = entry["ciphertext_sha256"]
            ct_path = spec.encrypted_bundles_dir / f"{bid}.enc"
            hdr_path = spec.encrypted_bundles_dir / f"{bid}.header.json"

            actual_ct_sha256 = hash_file_sha256(ct_path)
            if actual_ct_sha256 != expected_ct_sha256:
                raise DecryptorError("input bundle ciphertext SHA-256 mismatch")
            if hdr_path.is_symlink():
                raise DecryptorError("input bundle header must not be a symlink")
            header_bytes = hdr_path.read_bytes() if hdr_path.is_file() else b""
            if "header_sha256" in entry:
                if hashlib.sha256(header_bytes).hexdigest() != entry["header_sha256"]:
                    raise DecryptorError("input bundle header SHA-256 mismatch")

            plaintext = _decrypt_input_bundle(ct_path.read_bytes(), header_bytes, payload.bundle_keys[bid])
            target_dir, spilled = destination(len(plaintext))
            _write_private_file(target_dir / f"{bid}.bin", plaintext)
            decrypted_ids.append(bid)
            if spilled:
                spilled_ids.append(bid)

        # Optional prior state decryption (seq > 1).
        decrypted_prior = False
        spilled_prior = False
        if spec.seq > 1:
            if payload.prior_state_key is None or spec.prior_state_enc_path is None:
                raise DecryptorError("seq > 1 requires prior_state_key and prior_state_enc_path")
            prior_aad = artifact_member_aad(
                image_digest=spec.prior_image_digest or spec.image_digest,
                job_id=spec.prior_job_id or spec.job_id,
                member="graph-state.json",
                prev_manifest_hash=spec.prior_prev_manifest_hash,
                seq=spec.seq - 1,
                tenant_id=spec.tenant_id,
                weights_hash=spec.prior_weights_hash or weights_hash,
            )
            prior_pt = open_artifact_member(
                key_32b=payload.prior_state_key,
                sealed=spec.prior_state_enc_path.read_bytes(),
                aad=prior_aad,
            )
            prior_dir, spilled_prior = destination(len(prior_pt))
            _write_private_file(prior_dir / "prior-graph-state.json", prior_pt)
            decrypted_prior = True

        # 7. Write public sealer context (NO decryption keys!) and Ed25519 signing seed.
        eph_ed25519_pub_b64 = base64.b64encode(eph_ed25519_pub).decode("ascii")
        sealer_ctx = {
            "job_id": spec.job_id,
            "tenant_id": spec.tenant_id,
            "seq": spec.seq,
            "prev_manifest_hash": spec.prev_manifest_hash,
            "image_digest": spec.image_digest,
            "weights_hash": weights_hash,
            "runtime_manifest_sha256": runtime_manifest_hash_32b.hex(),
            "input_manifest_sha256": input_manifest_sha256,
            "client_export_pubkey_b64": base64.b64encode(payload.client_export_pubkey).decode("ascii"),
            "eph_ed25519_pub_b64": eph_ed25519_pub_b64,
            "client_nonce_b64": base64.b64encode(spec.client_nonce_32b).decode("ascii"),
            "attestation_jwt": oidc_jwt.decode("ascii"),
        }
        _write_private_file(spec.sealer_context_path, canonical_json(sealer_ctx))

        ed_seed = bytearray(ed25519_private_seed(ed25519_priv))
        try:
            if seed_out_fd is not None:
                view = memoryview(ed_seed)
                written = 0
                try:
                    while written < len(view):
                        n = os.write(seed_out_fd, view[written:])
                        if n <= 0:
                            raise DecryptorError("failed writing signing seed to pipe")
                        written += n
                finally:
                    os.close(seed_out_fd)
            elif seed_out_buf is not None:
                seed_out_buf[:] = ed_seed
            else:
                _write_private_file(spec.sealer_sign_key_path, bytes(ed_seed))
        finally:
            zeroize_bytearray(ed_seed)

        log.info("decryptor complete job=%s bundles=%d spilled=%d prior=%s", spec.job_id, len(decrypted_ids), len(spilled_ids), decrypted_prior)
        return DecryptorResult(
            job_id=spec.job_id,
            decrypted_bundle_ids=tuple(decrypted_ids),
            decrypted_prior_state=decrypted_prior,
            oidc_jwt_sha256=hashlib.sha256(oidc_jwt).hexdigest(),
            eph_ed25519_pub_b64=eph_ed25519_pub_b64,
            sealer_context_path=spec.sealer_context_path,
            spilled_bundle_ids=tuple(spilled_ids),
            spilled_prior_state=spilled_prior,
        )
    except PerimeterProtocolError as exc:
        raise DecryptorError(str(exc)) from None
    finally:
        # 8. Zeroize all decryption key material before process exit.
        for buf in mutable_key_buffers:
            zeroize_bytearray(buf)
        del x25519_priv
        del ed25519_priv
