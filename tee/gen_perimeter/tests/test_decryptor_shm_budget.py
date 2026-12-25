"""The decryptor keeps what it writes into /dev/shm under a budget and spills the rest to disk.

Confidential Space gives a container a 64 MiB /dev/shm, which the bundles of a long history outgrow. The
tests give /dev/shm a small size (a write that would pass it raises ENOSPC) and use synthetic bundles.
"""
from __future__ import annotations

import errno
import hashlib
import json
import os
import stat
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from test_decryptor_and_sealer import IMAGE_DIGEST, _make_encrypted_input_bundle, _make_weights_and_manifest

import gen_perimeter.decryptor as decryptor_mod
from gen_perimeter.decryptor import DecryptorJobSpec, run_decryptor
from gen_perimeter.protocol import KeyReleasePayload, key_release_aad, seal_key_release

SHM_SIZE = 64 * 1024            # the pretend /dev/shm
BUDGET = 40 * 1024              # what the decryptor may put in it
BUNDLE = 20 * 1024


def _plain(i: int) -> bytes:
    return (f'{{"stream":"messages","record":{{"guid":"G{i}"}}}}\n'.encode() * (BUNDLE // 40))[:BUNDLE]


def _decrypt(tmp_path: Path, count: int, *, spill: bool, budget: int = BUDGET):
    weights_dir, manifest_path, _ = _make_weights_and_manifest(tmp_path)
    bundles_dir = tmp_path / "encrypted_bundles"
    keys, entries, ids = {}, [], []
    for i in range(count):
        bid = f"b-{i:03d}"
        keys[bid], entry = _make_encrypted_input_bundle(bundles_dir, bid, _plain(i))
        entries.append(entry)
        ids.append(bid)
    raw = json.dumps({"prev_manifest_hash": None, "bundles": entries}, sort_keys=True, separators=(",", ":")).encode("utf-8")
    input_manifest_path = tmp_path / "input-manifest.json"
    input_manifest_path.write_bytes(raw)
    mac_pub = X25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    job_dir = tmp_path / "shm_job"
    spec = DecryptorJobSpec(
        job_id="job-seq1-0001", tenant_id="tenant-alice", seq=1, prev_manifest_hash=None, image_digest=IMAGE_DIGEST, client_nonce_32b=os.urandom(32),
        input_manifest_path=input_manifest_path, encrypted_bundles_dir=bundles_dir, runtime_manifest_path=manifest_path, weights_dir=weights_dir,
        out_in_dir=job_dir / "in", sealer_context_path=job_dir / "sealer_context.json", sealer_sign_key_path=job_dir / ".sealer_sign.key",
        **({"spill_dir": tmp_path / "work" / "spill_in", "shm_budget_bytes": budget} if spill else {}),
    )

    def exchange(oidc_jwt, eph_x25519_pub, eph_ed25519_pub, nonces):
        aad = key_release_aad(input_manifest_sha256=hashlib.sha256(raw).hexdigest(), job_id=spec.job_id, prev_manifest_hash=None, seq=1, tenant_id=spec.tenant_id)
        return seal_key_release(recipient_x25519_pub_32b=eph_x25519_pub, oidc_jwt_utf8=oidc_jwt, aad=aad,
                                payload=KeyReleasePayload(bundle_keys=keys, prior_state_key=None, client_export_pubkey=mac_pub, seq=1, prev_manifest_hash=None))

    return spec, ids, run_decryptor, exchange


@pytest.fixture
def small_shm(monkeypatch):
    """/dev/shm of SHM_SIZE bytes: a write into the job's `in` dir that takes its total past it raises ENOSPC, as tmpfs does."""
    used = {"bytes": 0}
    real = decryptor_mod._write_private_file

    def write(path: Path, data: bytes) -> None:
        if path.parent.name == "in" and path.parent.parent.name == "shm_job":
            if used["bytes"] + len(data) > SHM_SIZE:
                raise OSError(errno.ENOSPC, "No space left on device")
            used["bytes"] += len(data)
        real(path, data)

    monkeypatch.setattr(decryptor_mod, "_write_private_file", write)
    return used


def _go(spec, run, exchange):
    return run(spec, exchange_key_release=exchange, request_oidc=lambda _ns: b"hdr.pay.sig", fail_closed_hardening=False)


def test_without_a_spill_dir_a_whole_history_upload_fills_shm_after_key_release(tmp_path, small_shm):
    """What happened before: five 20 KiB bundles into a 64 KiB /dev/shm. The same call, with no `spill_dir`, still writes them all there."""
    spec, _, run, exchange = _decrypt(tmp_path, 5, spill=False)
    with pytest.raises(OSError) as err:
        _go(spec, run, exchange)
    assert err.value.errno == errno.ENOSPC


def test_a_bundle_that_would_pass_the_budget_goes_to_disk_and_shm_never_fills(tmp_path, small_shm):
    spec, ids, run, exchange = _decrypt(tmp_path, 5, spill=True)
    result = _go(spec, run, exchange)
    assert result.decrypted_bundle_ids == tuple(ids)
    assert result.spilled_bundle_ids == tuple(ids[2:])                      # two 20 KiB bundles fit the 40 KiB budget, the next three do not
    in_dir, spill_dir = spec.out_in_dir, spec.spill_dir
    assert sorted(f.name for f in in_dir.glob("*.bin")) == [f"{b}.bin" for b in ids[:2]]
    assert sorted(f.name for f in spill_dir.glob("*.bin")) == [f"{b}.bin" for b in ids[2:]]
    assert sum(f.stat().st_size for f in in_dir.glob("*.bin")) <= BUDGET and small_shm["bytes"] <= SHM_SIZE
    for i, bid in enumerate(ids):                                           # every bundle is whole, wherever it went
        where = in_dir if bid in ids[:2] else spill_dir
        assert (where / f"{bid}.bin").read_bytes() == _plain(i)
    assert stat.S_IMODE(spill_dir.stat().st_mode) == 0o700
    assert all(stat.S_IMODE(f.stat().st_mode) == 0o600 for f in spill_dir.glob("*.bin"))


def test_an_upload_that_fits_the_budget_never_touches_the_spill_dir(tmp_path, small_shm):
    spec, ids, run, exchange = _decrypt(tmp_path, 2, spill=True)
    result = _go(spec, run, exchange)
    assert result.spilled_bundle_ids == () and not spec.spill_dir.exists()
    assert sorted(f.name for f in spec.out_in_dir.glob("*.bin")) == [f"{b}.bin" for b in ids]


def test_one_bundle_larger_than_the_whole_budget_is_spilled(tmp_path, small_shm):
    spec, ids, run, exchange = _decrypt(tmp_path, 1, spill=True, budget=BUNDLE - 1)
    result = _go(spec, run, exchange)
    assert result.spilled_bundle_ids == tuple(ids) and list(spec.out_in_dir.glob("*.bin")) == []


