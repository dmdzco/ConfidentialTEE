"""Test setup for ``scheduler``: import paths and the ``acceptance`` marker.

``acceptance`` tests start real processes (key broker, pool workers) and run only with ``ACCEPTANCE=1``.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

TEE_DIR = Path(__file__).resolve().parents[2]
THREADLINE_DIR = TEE_DIR.parent

# The harness imports the shipped key broker (``key_broker``), ``gen_perimeter`` crypto, ``tee.verify`` and
# ``tee_platform.core``; the same roots serve the pool-worker subprocesses (the launcher builds their own PYTHONPATH).
for p in (
    THREADLINE_DIR / "tee_platform" / "src",
    TEE_DIR / "shared",
    TEE_DIR,
    THREADLINE_DIR,
):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers", "acceptance: real key broker and pool-worker subprocesses; runs only with ACCEPTANCE=1"
    )


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    if os.environ.get("ACCEPTANCE") == "1":
        return
    skip = pytest.mark.skip(reason="acceptance test: set ACCEPTANCE=1")
    here = Path(__file__).resolve().parent
    for item in items:  # this hook sees the whole session; only touch tests under this directory
        if "acceptance" in item.keywords and here in Path(str(item.path)).resolve().parents:
            item.add_marker(skip)
