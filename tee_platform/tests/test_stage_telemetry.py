"""Unit tests for generic zero-PII per-stage LLM latency & pipeline sub-step telemetry."""
from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from tee_platform.perimeter.stage_telemetry import (
    MAX_DURATION_MS,
    MAX_DURATION_SECONDS,
    MAX_STAGE_CALLS,
    MAX_STAGE_TOKENS,
    StageTelemetryTracker,
    extract_pipeline_counters,
    extract_pipeline_substeps,
    normalize_stage_name,
    read_sanitized_stage_telemetry,
    sanitize_stage_telemetry,
    unlink_stale_sidecar,
)

_TEST_STAGES = frozenset({"stage_a", "stage_b", "stage_c", "stage_d", "other"})
_TEST_STEPS = frozenset({"step_a", "step_b", "step_c", "step_d"})
_TEST_PREFIX_MAP = (
    ("1 ", "sub_1"),
    ("2 ", "sub_2"),
    ("3 ", "sub_3"),
    ("4 ", "sub_4"),
    ("5 ", "sub_5"),
)
_TEST_SUBSTEPS_BY_STEP = {
    "step_a": frozenset({"step_a", "sub_1", "sub_2", "sub_3", "sub_4", "sub_5", "sub_6", "sub_7"}),
    "step_c": frozenset(v for _, v in _TEST_PREFIX_MAP),
    "step_d": frozenset({"part_1", "part_2", "part_3", "part_4", "part_5"}),
}
_TEST_SECTIONS = {"steps": _TEST_STEPS, **_TEST_SUBSTEPS_BY_STEP}


def test_normalize_stage_name_enforces_strict_allowlist() -> None:
    assert normalize_stage_name("stage_a", allowed_stages=_TEST_STAGES) == "stage_a"
    assert normalize_stage_name("  STAGE_B ", allowed_stages=_TEST_STAGES) == "stage_b"
    assert normalize_stage_name("stage_c", allowed_stages=_TEST_STAGES) == "stage_c"
    canary = "CANARY_USER_SECRET_9f3a7c1d"
    assert normalize_stage_name(canary, allowed_stages=_TEST_STAGES) == "other"
    assert normalize_stage_name("../etc/passwd") == "other"
    assert normalize_stage_name("UPPER_NOT_ALLOWED_WITH_DASH-1") == "other"
    assert normalize_stage_name("") == "other"
    assert normalize_stage_name(None) == "other"
    assert normalize_stage_name(12345) == "other"


def test_stage_telemetry_tracker_exact_percentiles_and_tokens() -> None:
    tracker = StageTelemetryTracker(allowed_stages=_TEST_STAGES)
    for i in range(1, 101):
        tracker.record(
            "stage_a",
            float(i * 10),
            in_tok=100,
            out_tok=50,
            cached_tok=25,
        )
    tracker.record("stage_b", 120.0, in_tok=500, out_tok=40, cached_tok=0)
    tracker.record("stage_b", 240.0, error=True)
    tracker.record("CANARY_PII_NAME_SHOULD_NOT_LEAK", 50.0, in_tok=10, out_tok=5)

    snap = tracker.snapshot()
    assert set(snap.keys()) == {"stage_a", "stage_b", "other"}
    assert "CANARY" not in json.dumps(snap)

    a = snap["stage_a"]
    assert a["calls"] == 100
    assert a["errors"] == 0
    assert a["in_tok"] == 10_000
    assert a["out_tok"] == 5_000
    assert a["cached_tok"] == 2_500
    assert a["total_ms"] == 50_500.0
    assert a["mean_ms"] == 505.0
    assert a["p50_ms"] == 505.0
    assert a["p90_ms"] == 901.0
    assert a["p99_ms"] == 990.1
    assert a["max_ms"] == 1000.0

    b = snap["stage_b"]
    assert b["calls"] == 2
    assert b["errors"] == 1
    assert b["in_tok"] == 500
    assert b["out_tok"] == 40
    assert b["max_ms"] == 240.0


def test_stage_telemetry_tracker_bounded_reservoir_and_thread_safety() -> None:
    tracker = StageTelemetryTracker(allowed_stages=_TEST_STAGES, max_samples_per_stage=64)

    def _worker(offset: int) -> None:
        for i in range(1, 101):
            tracker.record("stage_d", float(offset + i), in_tok=10, out_tok=2)

    threads = [threading.Thread(target=_worker, args=(t * 100,)) for t in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    snap = tracker.snapshot()
    p = snap["stage_d"]
    assert p["calls"] == 500
    assert p["in_tok"] == 5000
    assert p["out_tok"] == 1000
    assert p["max_ms"] == 500.0
    assert 100.0 <= p["p50_ms"] <= 400.0
    assert len(tracker._buckets["stage_d"].samples_ms) == 64


def test_extract_pipeline_substeps_maps_sums_and_drops_pii(tmp_path: Path) -> None:
    canary = "CANARY_OWNER_NAME_SECRET_42"
    manifest = {
        "name": canary,
        "settings": {"user_field": canary},
        "steps": {
            "step_a": {
                "seconds": 1000,
                "counts": [
                    {"seconds_by_substep": {"sub_1": 10.0, "step_a": 500.0}},
                    {
                        "items_total": 100,
                        "seconds_by_substep": {
                            "sub_1": 2.3456,  # summed with row 1 -> 12.346
                            "step_a": 100.5,
                            "sub_2": 20.0,
                            "sub_3": 30.0,
                            "sub_4": 40.0,
                            "sub_5": 50.0,
                            "sub_6": 1.0,
                            "sub_7": 5.0,
                            canary: 999.0,
                            "bad_bool": True,
                        },
                    },
                ],
            },
            "step_b": {"seconds": 200, "counts": []},
            "step_c": {
                "seconds": 400,
                "counts": [
                    {
                        "merge_telemetry": {
                            "seconds_by_step": {
                                "1 step_a": 10.0,
                                "2 step_b": 20.0,
                                "3 step_c": 30.0,
                                "4 step_d": 40.0,
                                "5 step_e": 50.0,
                                f"99 {canary}": 123.4,
                            }
                        }
                    }
                ],
            },
            "step_d": {
                "seconds": 300,
                "counts": [
                    {
                        "label": "out.bin",
                        "seconds_by_substep": {
                            "part_1": 10.0,
                            "part_2": 20.0,
                            "part_3": 30.0,
                            "part_4": 40.0,
                            "part_5": 50.0,
                            canary: 1.0,
                        },
                    }
                ],
            },
            canary: {"seconds": 123},
        },
    }
    mpath = tmp_path / "manifest.json"
    mpath.write_text(json.dumps(manifest), encoding="utf-8")

    extracted = extract_pipeline_substeps(
        mpath,
        allowed_steps=_TEST_STEPS,
        allowed_substeps_by_step=_TEST_SUBSTEPS_BY_STEP,
        build_step_prefix_map=_TEST_PREFIX_MAP,
    )
    assert canary not in json.dumps(extracted)
    assert extracted["steps"] == {"step_a": 1000.0, "step_b": 200.0, "step_c": 400.0, "step_d": 300.0}
    assert extracted["step_a"]["sub_1"] == 12.346
    assert extracted["step_a"]["step_a"] == 600.5
    assert extracted["step_c"]["sub_4"] == 40.0
    assert set(extracted["step_d"]) == _TEST_SUBSTEPS_BY_STEP["step_d"]


def test_read_sanitized_stage_telemetry_rejects_symlinks_fifos_and_group_readable_modes(tmp_path: Path) -> None:
    real = tmp_path / "real.json"
    real.write_text(json.dumps({"llm_by_stage": {"stage_a": {"calls": 1}}}), encoding="utf-8")
    os.chmod(real, 0o600)

    # 1) Reject symlink
    link = tmp_path / "link.json"
    link.symlink_to(real)
    assert read_sanitized_stage_telemetry(link) == {}

    # 2) Reject FIFO (non-blocking, never stalls)
    fifo = tmp_path / "fifo.json"
    os.mkfifo(fifo, 0o600)
    assert read_sanitized_stage_telemetry(fifo) == {}

    # 3) Reject non-0600 permissions
    wide = tmp_path / "wide.json"
    wide.write_text(json.dumps({"llm_by_stage": {"stage_a": {"calls": 1}}}), encoding="utf-8")
    os.chmod(wide, 0o644)
    assert read_sanitized_stage_telemetry(wide) == {}

    # 4) Valid 0600 regular file succeeds, and unlink_stale_sidecar removes it cleanly
    assert read_sanitized_stage_telemetry(real)["llm_by_stage"]["stage_a"]["calls"] == 1
    unlink_stale_sidecar(real)
    assert not real.exists()


def test_sanitize_drops_digit_canary_giant_ints_and_strips_multitenant_percentiles(tmp_path: Path) -> None:
    """Reject out-of-range numeric covert channels and strip latency percentiles when multi-tenant."""
    canary = "CANARY_SECRET_MARKER"
    phone_digit_canary = 15555550100  # > MAX_STAGE_TOKENS (10B)
    giant_int = 10**60
    dirty = {
        "llm_by_stage": {
            "stage_a": {
                "calls": 5,
                "errors": MAX_STAGE_CALLS + 1,  # out of range -> dropped
                "in_tok": phone_digit_canary,  # > 10B -> dropped!
                "out_tok": giant_int,  # giant int -> dropped!
                "cached_tok": True,  # bool -> dropped!
                "mean_ms": 12.34,
                "p50_ms": float("nan"),  # NaN -> dropped
                "p90_ms": MAX_DURATION_MS + 10.0,  # > 7 days -> dropped
                "max_ms": -5.0,  # negative -> dropped
                "extra_pii": canary,
            },
            canary: {"calls": 1, "mean_ms": 1.0},
            "stage_d": {"calls": 0, "errors": 0},  # empty stage dropped
        },
        "pipeline_substeps": {
            "steps": {"step_a": 10.5, "step_c": MAX_DURATION_SECONDS + 1.0, canary: 1.0, "step_d": True},
            "step_d": {"part_2": 9.1, "part_4": -1.0, canary: 2.0},
            "evil_section": {"foo": 1.0},
        },
        "arbitrary_top_key": canary,
    }
    clean = sanitize_stage_telemetry(dirty, allowed_stages=_TEST_STAGES, allowed_sections=_TEST_SECTIONS)
    serialized = json.dumps(clean)
    assert canary not in serialized
    assert str(phone_digit_canary) not in serialized
    assert str(giant_int) not in serialized
    assert list(clean["llm_by_stage"].keys()) == ["stage_a"]
    assert clean["llm_by_stage"]["stage_a"] == {"calls": 5, "mean_ms": 12.3}
    assert clean["pipeline_substeps"] == {
        "steps": {"step_a": 10.5},
        "step_d": {"part_2": 9.1},
    }

    # Multi-tenant mode strips all fine-grained latency stats while preserving counts
    mt_clean = sanitize_stage_telemetry(
        dirty,
        allowed_stages=_TEST_STAGES,
        allowed_sections=_TEST_SECTIONS,
        strip_latency_percentiles=True,
    )
    assert mt_clean["llm_by_stage"]["stage_a"] == {"calls": 5}
    assert "mean_ms" not in mt_clean["llm_by_stage"]["stage_a"]
    assert "pipeline_substeps" not in mt_clean

    p = tmp_path / "stage_telemetry.json"
    p.write_text(json.dumps(dirty), encoding="utf-8")
    os.chmod(p, 0o600)
    assert read_sanitized_stage_telemetry(p, allowed_stages=_TEST_STAGES, allowed_sections=_TEST_SECTIONS) == clean


_TEST_COUNTERS = {
    "step_a": {"items_capped": ("items_capped",), "items_condensed": ("items_condensed",)},
    "step_c": {"rows_over_budget": ("nested", "rows_over_budget")},
}


def test_pipeline_counters_are_summed_from_the_run_manifest_rows_and_only_the_allowlisted_counts_pass(tmp_path: Path) -> None:
    """A count a step prints (a row of its `counts`) reaches the sealed telemetry as a bounded integer under its step; nothing else does."""
    canary = "CANARY_SECRET_MARKER"
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"steps": {
        "step_a": {"seconds": 3.0, "counts": [{"items": 12}, {"items_capped": 2, "items_condensed": 5, "text": canary},
                                              {"items_capped": 1}]},
        "step_c": {"counts": [{"after": {}}, {"nested": {"rows_over_budget": 3, "written": 99}}]},
        "step_d": {"counts": [{"items_capped": 7}]},                             # a step with no allowlisted counter
        canary: {"counts": [{"items_capped": 8}]},
    }}), encoding="utf-8")
    got = extract_pipeline_counters(manifest, allowed_counters=_TEST_COUNTERS)
    assert got == {"step_a": {"items_capped": 3, "items_condensed": 5}, "step_c": {"rows_over_budget": 3}}
    assert extract_pipeline_counters(tmp_path / "missing.json", allowed_counters=_TEST_COUNTERS) == {}
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"steps": {"step_a": {"counts": [{"items_capped": True}, {"items_capped": -1},
                                                               {"items_capped": 10**9}, {"items_capped": "5"},
                                                               {"items_capped": 4.0}]}}}), encoding="utf-8")
    assert extract_pipeline_counters(bad, allowed_counters=_TEST_COUNTERS) == {"step_a": {"items_capped": 4}}, "bool, negative, huge and text are dropped"
    clean = sanitize_stage_telemetry({"pipeline_counters": {**got, "step_d": {"items_capped": 7}, "step_a": {**got["step_a"], "extra": 9, canary: 1}}},
                                     allowed_counters=_TEST_COUNTERS)
    assert clean == {"pipeline_counters": {"step_a": {"items_capped": 3, "items_condensed": 5}, "step_c": {"rows_over_budget": 3}}}
    assert canary not in json.dumps(clean)
    assert sanitize_stage_telemetry({"pipeline_counters": {**got, "Bad-Step": {"x": 1}, "step_d": {"Bad Name": 1, "ok_name": 2, "huge": 10**12}}}) == {
        "pipeline_counters": {**got, "step_d": {"ok_name": 2}}}, "a generic plugin (no allowlist) keeps bounded identifiers and integers only"
    mt = sanitize_stage_telemetry({"pipeline_counters": got}, allowed_counters=_TEST_COUNTERS, strip_latency_percentiles=True)
    assert mt == {"pipeline_counters": got}, "counts are not timing: a shared batch keeps them"
    side = tmp_path / "stage_telemetry.json"
    side.write_text(json.dumps({"pipeline_counters": got}), encoding="utf-8")
    os.chmod(side, 0o600)
    assert read_sanitized_stage_telemetry(side, allowed_counters=_TEST_COUNTERS, strip_latency_percentiles=True) == {"pipeline_counters": got}
    assert read_sanitized_stage_telemetry(side) == {"pipeline_counters": got}
