"""Phase 3 of temporal process separation: the output sealer and manifest signer.

Thin Threadline wrapper that embeds the TEE Ed25519 graph provenance verification
code in ``graph_manifest`` row ``id = 2`` and delegates ChaCha20Poly1305
artifact sealing, canonical ``manifest.json`` Ed25519 signing, HPKE
``{K_graph, S_next}`` wrapping, and immutable ``0o444`` bundle emission to
``tee_platform.core.crypto.seal_job_outputs`` with ``THREADLINE_ARTIFACT_SCHEMA``
and ``THREADLINE_COMPAT_DOMAIN``.
"""
from __future__ import annotations

import base64
import json
import logging
from pathlib import Path
from typing import Any, Mapping

from tee_platform.core.crypto import (
    CryptoProtocolError,
    ED25519_KEY_LEN,
    X25519_KEY_LEN,
    SealedAttemptBundle,
    ed25519_from_seed,
    seal_job_outputs as _platform_seal_job_outputs,
)
from tee_platform.core.hardening import harden_process, install_logging_policy, zeroize_bytearray

from .protocol import THREADLINE_ARTIFACT_SCHEMA, THREADLINE_COMPAT_DOMAIN
from .provenance import stamp_tee_graph_db

log = logging.getLogger("gen_perimeter.sealer")

DEFAULT_OUT_DIR = Path("/dev/shm/job/out")
DEFAULT_SEALER_CONTEXT_PATH = Path("/dev/shm/job/sealer_context.json")
DEFAULT_SEALER_SIGN_KEY_PATH = Path("/dev/shm/job/.sealer_sign.key")


class SealerError(RuntimeError):
    """Fixed-text sealer failure; never leaks keys or plaintext."""


def _maybe_stamp_graph_db(
    *,
    out_dir: Path,
    sealer_context_path: Path | None = None,
    sealer_context: Mapping[str, Any] | None = None,
    sealer_sign_key_path: Path | None = None,
    sealer_sign_seed: bytes | bytearray | None = None,
    stamp_provenance: bool | None,
) -> None:
    """Embed `tl_gv1` TEE provenance verification code into `graph.db` BEFORE manifest hashing and sealing."""
    if stamp_provenance is False:
        return
    graph_db_path = out_dir / "graph.db"
    if graph_db_path.is_symlink() or not graph_db_path.is_file():
        return

    ctx: Any
    if sealer_context is not None:
        ctx = dict(sealer_context)
    else:
        if sealer_context_path is None or sealer_context_path.is_symlink() or not sealer_context_path.is_file():
            return
        try:
            ctx = json.loads(sealer_context_path.read_bytes().decode("utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SealerError("invalid sealer_context.json") from exc
    if not isinstance(ctx, dict):
        raise SealerError("invalid sealer_context.json")

    if sealer_sign_seed is None:
        if sealer_sign_key_path is None or sealer_sign_key_path.is_symlink() or not sealer_sign_key_path.is_file():
            return

    with graph_db_path.open("rb") as fh:
        head = fh.read(16)
    is_sqlite_db = graph_db_path.stat().st_size >= 100 and head == b"SQLite format 3\x00"

    has_attest_ctx = isinstance(ctx.get("attestation_jwt"), str) and isinstance(ctx.get("client_nonce_b64"), str)
    should_stamp = stamp_provenance is True or (stamp_provenance is None and is_sqlite_db and has_attest_ctx)
    if not should_stamp:
        return
    if not has_attest_ctx:
        raise SealerError("sealer_context.json missing attestation_jwt or client_nonce_b64 for provenance stamp")

    seed_buf = bytearray(sealer_sign_seed if sealer_sign_seed is not None else sealer_sign_key_path.read_bytes())  # type: ignore[union-attr]
    try:
        if len(seed_buf) != ED25519_KEY_LEN:
            raise SealerError("invalid Ed25519 signing seed length")
        ed_priv, ed_pub_raw = ed25519_from_seed(bytes(seed_buf))
        if base64.b64encode(ed_pub_raw).decode("ascii") != ctx.get("eph_ed25519_pub_b64"):
            raise SealerError("Ed25519 signing key does not match attested public key")
        client_export_pubkey = base64.b64decode(ctx["client_export_pubkey_b64"].encode("ascii"), validate=True)
        if len(client_export_pubkey) != X25519_KEY_LEN:
            raise SealerError("invalid client_export_pubkey length")
        client_nonce_raw = base64.b64decode(ctx["client_nonce_b64"].encode("ascii"), validate=True)
        stamp_tee_graph_db(
            graph_db_path,
            eph_signing_key=ed_priv,
            client_export_pubkey_raw=client_export_pubkey,
            job_id=ctx["job_id"],
            attestation_jwt=ctx["attestation_jwt"],
            client_nonce_raw=client_nonce_raw,
            runtime_manifest_hash=ctx["runtime_manifest_sha256"],
        )
    except SealerError:
        raise
    except Exception as exc:
        raise SealerError("failed to embed TEE graph provenance verification code") from exc
    finally:
        zeroize_bytearray(seed_buf)


def seal_job_outputs(
    *,
    out_dir: Path = DEFAULT_OUT_DIR,
    sealer_context_path: Path = DEFAULT_SEALER_CONTEXT_PATH,
    sealer_context: Mapping[str, Any] | None = None,
    sealer_sign_key_path: Path = DEFAULT_SEALER_SIGN_KEY_PATH,
    sealer_sign_seed: bytes | bytearray | None = None,
    attempt_dir: Path,
    fail_closed_hardening: bool = True,
    stamp_provenance: bool | None = None,
) -> SealedAttemptBundle:
    """Seal finalized Schema v2 outputs into an immutable encrypted attempt bundle (in-memory seed/context supported)."""
    harden_process(fail_closed=fail_closed_hardening)
    install_logging_policy(("gen_perimeter",))

    # Stamp graph.db (graph_manifest row id=2) BEFORE platform sealer hashes graph.db and wipes .sealer_sign.key.
    # Refuse early if attempt_dir already exists so we never mutate out_dir on an immutable-target retry.
    if not attempt_dir.exists():
        _maybe_stamp_graph_db(
            out_dir=out_dir,
            sealer_context_path=sealer_context_path,
            sealer_context=sealer_context,
            sealer_sign_key_path=sealer_sign_key_path,
            sealer_sign_seed=sealer_sign_seed,
            stamp_provenance=stamp_provenance,
        )

    try:
        bundle = _platform_seal_job_outputs(
            out_dir=out_dir,
            sealer_context=sealer_context if sealer_context is not None else sealer_context_path,
            sealer_sign_key=bytes(sealer_sign_seed) if sealer_sign_seed is not None else sealer_sign_key_path,
            attempt_dir=attempt_dir,
            schema=THREADLINE_ARTIFACT_SCHEMA,
            domain_spec=THREADLINE_COMPAT_DOMAIN,
        )
    except CryptoProtocolError as exc:
        raise SealerError(str(exc)) from None
    except FileExistsError:
        raise SealerError("attempt bundle target already exists (immutable)") from None
    except OSError:
        raise SealerError("attempt bundle sealing failed") from None

    log.info("sealer complete job=%s", bundle.job_id)
    return bundle
