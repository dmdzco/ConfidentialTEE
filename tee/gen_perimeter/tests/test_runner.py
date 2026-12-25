"""What the worker shares (`gen_perimeter.runner`): the scheduler's address and token, the owner's record, staging of the uploads."""
from __future__ import annotations

from datetime import date
import gzip
import hashlib
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
import httpx
import pytest

from gen_perimeter import batch_supervisor, runner as runner_mod
from gen_perimeter.decryptor import directory_digest_sha256
from gen_perimeter.protocol import KeyReleasePayload, canonical_json, key_release_aad, seal_key_release
from gen_perimeter.runner import RunnerError, RunnerPaths, _read_owner_metadata, fetch_scheduler_identity_token

IMAGE_DIGEST = "sha256:" + "cc" * 32


def _make_runtime(tmp_path: Path) -> tuple[Path, Path, str]:
    weights_dir = tmp_path / "weights"
    weights_dir.mkdir()
    (weights_dir / "config.json").write_text('{"model_type":"synthetic"}\n', encoding="utf-8")
    (weights_dir / "model.safetensors").write_bytes(b"PHASE_Q_WEIGHTS_001")
    weights_hash = directory_digest_sha256(weights_dir)
    rm_path = tmp_path / "runtime-manifest.json"
    rm_path.write_text(
        json.dumps(
            {
                "model": "example/model",
                "quantization": "fp8",
                "weights_hash": weights_hash,
            }
        ),
        encoding="utf-8",
    )
    return weights_dir, rm_path, weights_hash


def _make_paths(tmp_path: Path, weights_dir: Path, rm_path: Path) -> RunnerPaths:
    shm = tmp_path / "shm"
    job_dir = shm / "job"
    return RunnerPaths(
        job_dir=job_dir,
        in_dir=job_dir / "in",
        out_shm_dir=job_dir / "out",
        out_tmp_dir=tmp_path / "job_out",
        sealer_context_path=job_dir / "sealer_context.json",
        sealer_sign_key_path=job_dir / ".sealer_sign.key",
        enc_dir=tmp_path / "job_enc",
        work_dir=tmp_path / "job_work",
        attempt_dir=tmp_path / "job_attempt",
        vllm_uds_path=str(shm / "vllm.sock"),
        runtime_manifest_path=rm_path,
        weights_dir=weights_dir,
    )


@pytest.mark.parametrize("value", [None, True, False, "1987", 1987.0, 0, -1, date.today().year + 1])
def test_decrypted_owner_metadata_rejects_invalid_birth_year(tmp_path: Path, value):
    upload = tmp_path / "upload-0.jsonl"
    upload.write_text(
        json.dumps({"stream": "meta", "record": {"owner_name": "Mara Quill", "owner_birth_year": value}}) + "\n",
        encoding="utf-8",
    )
    with pytest.raises(RunnerError, match=r"^invalid owner birth year$"):
        _read_owner_metadata([upload])


@pytest.mark.parametrize("year", [None, 1, date.today().year])
def test_decrypted_owner_metadata_accepts_legacy_and_year_bounds(tmp_path: Path, year):
    upload = tmp_path / "upload-0.jsonl"
    rec = {"owner_name": "Mara Quill", "time_zone": "Asia/Manila"}
    if year is not None:
        rec["owner_birth_year"] = year
    upload.write_text(json.dumps({"stream": "meta", "record": rec}) + "\n", encoding="utf-8")
    assert _read_owner_metadata([upload]) == ("Mara Quill", "Asia/Manila", year)
    assert _read_owner_metadata([]) == ("Owner", "America/Chicago", None)


def test_the_seed_pipe_never_writes_a_sign_key_file(tmp_path: Path) -> None:
    """Phase 1 -> Phase 3 seed piping leaves zero .sealer_sign.key file on disk."""
    from gen_perimeter.decryptor import DecryptorJobSpec, run_decryptor
    from gen_perimeter.protocol import (
        KeyReleasePayload,
        canonical_json,
        generate_x25519_keypair,
        key_release_aad,
        seal_key_release,
    )
    from gen_perimeter.sealer import seal_job_outputs

    weights_dir, rm_path, weights_hash = _make_runtime(tmp_path)
    paths = _make_paths(tmp_path, weights_dir, rm_path)
    enc_dir = tmp_path / "enc_bundles"
    enc_dir.mkdir()
    k_in = os.urandom(32)
    b_nonce = os.urandom(12)
    ct = b_nonce + ChaCha20Poly1305(k_in).encrypt(b_nonce, b'{"stream":"chat","text":"hi"}\n', b"")
    (enc_dir / "b0.enc").write_bytes(ct)
    in_manifest_path = tmp_path / "input-manifest.json"
    in_manifest = {"b0": hashlib.sha256(ct).hexdigest()}
    in_manifest_path.write_bytes(canonical_json(in_manifest))
    client_nonce = os.urandom(32)
    _, export_pub = generate_x25519_keypair()

    spec = DecryptorJobSpec(
        job_id="job-pipe-1",
        tenant_id="tenant-pipe-1",
        seq=1,
        prev_manifest_hash=None,
        image_digest=IMAGE_DIGEST,
        client_nonce_32b=client_nonce,
        input_manifest_path=in_manifest_path,
        encrypted_bundles_dir=enc_dir,
        runtime_manifest_path=rm_path,
        weights_dir=weights_dir,
        out_in_dir=paths.in_dir,
        sealer_context_path=paths.sealer_context_path,
        sealer_sign_key_path=paths.sealer_sign_key_path,
    )

    def _exchange(oidc_jwt: bytes, x_pub: bytes, _ed_pub: bytes, _nonces: list[str]) -> bytes:
        aad = key_release_aad(
            input_manifest_sha256=hashlib.sha256(canonical_json(in_manifest)).hexdigest(),
            job_id="job-pipe-1",
            prev_manifest_hash=None,
            seq=1,
            tenant_id="tenant-pipe-1",
        )
        return seal_key_release(
            recipient_x25519_pub_32b=x_pub,
            oidc_jwt_utf8=oidc_jwt,
            aad=aad,
            payload=KeyReleasePayload(
                bundle_keys={"b0": k_in},
                prior_state_key=None,
                client_export_pubkey=export_pub,
                seq=1,
                prev_manifest_hash=None,
            ),
        )

    r_fd, w_fd = os.pipe()
    run_decryptor(
        spec,
        exchange_key_release=_exchange,
        request_oidc=lambda _ns: b"hdr.pay.sig",
        fail_closed_hardening=False,
        seed_out_fd=w_fd,
    )
    # ZERO .sealer_sign.key file exists on /dev/shm/job/ during Phase 2!
    assert not paths.sealer_sign_key_path.exists()
    seed = os.read(r_fd, 64)
    os.close(r_fd)
    assert len(seed) == 32

    out_dir = tmp_path / "out"
    out_dir.mkdir()
    (out_dir / "graph.db").write_bytes(b"SQLite-bytes")
    (out_dir / "graph-state.json").write_bytes(b"{}")
    bundle = seal_job_outputs(
        out_dir=out_dir,
        sealer_context_path=paths.sealer_context_path,
        sealer_sign_key_path=paths.sealer_sign_key_path,
        sealer_sign_seed=seed,
        attempt_dir=paths.attempt_dir,
        fail_closed_hardening=False,
    )
    assert bundle.job_id == "job-pipe-1"
    assert not paths.sealer_sign_key_path.exists()


# ---- the uploads of one job have one size limit, applied before anything is written past it ------------------------------------


def _bundles(in_dir: Path, **sizes: int) -> None:
    """Write decrypted bundles; a name that starts with `gz` is compressed (a few bytes that expand to the given size)."""
    in_dir.mkdir(parents=True, exist_ok=True)
    for name, size in sizes.items():
        data = b"\n" * size
        (in_dir / f"{name}.bin").write_bytes(gzip.compress(data) if name.startswith("gz") else data)


def _staging_record(monkeypatch) -> tuple[list[int], list[int]]:
    """The size of every file written, and the limit every bundle was expanded under."""
    written: list[int] = []
    limits: list[int] = []
    write, gunzip = runner_mod._write_private_bytes, runner_mod._gunzip_bounded
    monkeypatch.setattr(runner_mod, "_write_private_bytes", lambda path, data: (written.append(len(data)), write(path, data))[1])
    monkeypatch.setattr(runner_mod, "_gunzip_bounded", lambda raw, *, max_bytes=512 << 20: (limits.append(max_bytes), gunzip(raw, max_bytes=max_bytes))[1])
    return written, limits


def test_the_job_upload_limit():
    """Verify the per-job decrypted upload ceiling matches the 512 MiB protocol limit."""
    assert runner_mod.MAX_JOB_UPLOAD_BYTES == 512 * 1024 * 1024


def test_staging_stops_before_the_bundle_that_crosses_the_job_limit_and_leaves_nothing(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(runner_mod, "MAX_JOB_UPLOAD_BYTES", 1000, raising=False)
    written, limits = _staging_record(monkeypatch)
    _bundles(tmp_path / "in", gz0=400, gz1=400, gz2=400, gz3=400)
    with pytest.raises(RunnerError, match="too large"):
        runner_mod._stage_uploads_from_in_dir(tmp_path / "in", tmp_path / "uploads")
    assert written == [400, 400]
    assert limits == [1000, 600, 200], "a bundle was expanded past the room that was left"
    assert list((tmp_path / "uploads").iterdir()) == []


def test_a_job_exactly_at_the_limit_is_accepted_and_staging_it_again_counts_it_once(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(runner_mod, "MAX_JOB_UPLOAD_BYTES", 1000, raising=False)
    for _ in range(2):
        _bundles(tmp_path / "in", gz0=600, plain1=400)
        staged = runner_mod._stage_uploads_from_in_dir(tmp_path / "in", tmp_path / "uploads")
        assert sorted(f.stat().st_size for f in staged) == [400, 600]


def test_an_uncompressed_bundle_counts_against_the_job_limit(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(runner_mod, "MAX_JOB_UPLOAD_BYTES", 1000, raising=False)
    written, _ = _staging_record(monkeypatch)
    _bundles(tmp_path / "in", gz0=600, plain1=401)
    with pytest.raises(RunnerError, match="too large"):
        runner_mod._stage_uploads_from_in_dir(tmp_path / "in", tmp_path / "uploads")
    assert written == [600]


def test_one_bundle_over_its_own_limit_fails_as_before(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(runner_mod, "MAX_JOB_UPLOAD_BYTES", 1000, raising=False)
    monkeypatch.setattr(runner_mod, "MAX_DECOMPRESSED_BUNDLE_BYTES", 1000)
    _bundles(tmp_path / "in", gz0=1001)
    with pytest.raises(RunnerError, match="decompressed bundle exceeds byte limit") as err:
        runner_mod._stage_uploads_from_in_dir(tmp_path / "in", tmp_path / "uploads")
    assert batch_supervisor._classify_phase2_failure(err.value) == "worker_extract_failed"


def test_the_pool_path_refuses_an_expanding_upload_with_the_same_failure_code_as_the_later_limit(tmp_path: Path, monkeypatch):
    class ConfinementError(Exception):
        """The extraction's own error for the later limit: the supervisor knows it by name only."""

    monkeypatch.setattr(runner_mod, "MAX_JOB_UPLOAD_BYTES", 1000, raising=False)
    _bundles(tmp_path / "job-1" / "in", gz0=800, gz1=800)
    with pytest.raises(RunnerError) as err:
        batch_supervisor._run_injected_extraction(
            batch_root=tmp_path, item={"job_id": "job-1"}, proxy_uds="/nonexistent", per_job_workers=1, proxy_auth_token=None,
            extract_callable=lambda **_kw: pytest.fail("the extraction started"))
    assert batch_supervisor._classify_phase2_failure(err.value) == "input_too_large"
    assert batch_supervisor._classify_phase2_failure(ConfinementError("x")) == "input_too_large"
    assert list((tmp_path / "job-1" / "uploads").iterdir()) == []


def _metadata(answers: dict[str, str], seen: list[httpx.Request] | None = None) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(request)
        answer = answers.get(request.url.path.rsplit("/", 1)[-1])
        return httpx.Response(404) if answer is None else httpx.Response(200, text=answer)

    return httpx.MockTransport(handler)


def test_the_identity_token_is_asked_for_the_scheduler_only(monkeypatch):
    monkeypatch.delenv("TL_SCHEDULER_BEARER_TOKEN", raising=False)
    seen: list[httpx.Request] = []
    assert fetch_scheduler_identity_token("https://sched.internal", metadata_transport=_metadata({"identity": "jwt"}, seen)) == "jwt"
    assert seen[0].headers["Metadata-Flavor"] == "Google" and seen[0].url.params["audience"] == "https://sched.internal"
    with pytest.raises(RunnerError, match="unavailable"):
        fetch_scheduler_identity_token("https://sched.internal", metadata_transport=_metadata({}))


@pytest.mark.parametrize("url", ["http://evil.example.com", "ftp://sched.internal", ""])
def test_a_scheduler_address_that_is_not_https_is_refused(url: str):
    with pytest.raises(RunnerError):
        fetch_scheduler_identity_token(url, metadata_transport=_metadata({"identity": "jwt"}))


def test_the_prior_graph_is_moved_into_the_job_and_a_link_is_refused(tmp_path: Path):
    (tmp_path / "in").mkdir()
    assert runner_mod._stage_prior_state_if_present(tmp_path / "in", tmp_path / "work") is None
    prior = tmp_path / "in" / "prior-graph-state.json"
    prior.write_bytes(b"{}")
    assert (runner_mod._stage_prior_state_if_present(tmp_path / "in", tmp_path / "work") / "graph-state.json").read_bytes() == b"{}"
    assert not prior.exists()
    prior.symlink_to("/etc/hosts")
    with pytest.raises(RunnerError):
        runner_mod._stage_prior_state_if_present(tmp_path / "in", tmp_path / "work")
