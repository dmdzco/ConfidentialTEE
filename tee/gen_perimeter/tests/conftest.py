from __future__ import annotations

import sys
from pathlib import Path

TEE_DIR = Path(__file__).resolve().parents[2]
THREADLINE_DIR = TEE_DIR.parent
SHARED_DIR = TEE_DIR / "shared"
DIAL_RENDER_DIR = TEE_DIR / "dial_render"
TEE_PLATFORM_SRC = THREADLINE_DIR / "tee_platform" / "src"

for p in (THREADLINE_DIR, SHARED_DIR, DIAL_RENDER_DIR, TEE_DIR, TEE_PLATFORM_SRC, *sorted(THREADLINE_DIR.glob("*/src"))):
    if p.is_dir() and str(p) not in sys.path:
        sys.path.insert(0, str(p))

import pytest


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "real_broker_proof: run the worker's real broker verification (no stand-in)")


@pytest.fixture(autouse=True)
def _trust_the_fake_broker(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Tests about other behavior use a fake broker with no signed release: take its identity from its reservation.

    The shipped worker never does this. Its real check is covered by the ``real_broker_proof`` tests here and, end to end,
    by ``tee/scheduler/tests`` (ACCEPTANCE=1), where real workers check a real broker's proof.
    """
    if request.node.get_closest_marker("real_broker_proof"):
        return
    from gen_perimeter import batch_supervisor as bs

    def trust(batch_doc, **_kw):
        body = batch_doc["reservation"]["reservation"]
        return str(body["broker_ed25519_pub_b64"]), str(body["broker_boot_id"])

    monkeypatch.setattr(bs, "_verify_broker_identity_from_batch_doc", trust)
