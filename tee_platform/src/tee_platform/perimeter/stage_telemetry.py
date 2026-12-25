"""Zero-PII per-stage LLM latency & pipeline sub-step telemetry helpers.

Security invariants:
  - Strict fixed allowlists (or bounded `[a-z][a-z0-9_]{0,31}` identifier validation
    when a generic workload plugin does not supply an explicit allowlist) for EVERY
    emitted key. Arbitrary strings, prompt fragments, entity names, file paths, or
    canary markers can NEVER appear in stage keys or values.
  - Strict finite numeric bounds on EVERY leaf value (`MAX_STAGE_CALLS`,
    `MAX_STAGE_TOKENS`, `MAX_DURATION_MS`, `MAX_DURATION_SECONDS`) with
    out-of-range values dropped (rejects `bool`, `NaN`/`Inf`, negative values,
    and oversized digit-encoded covert channels).
  - Hardened private-file reader (`O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`,
    fail-closed if `O_NOFOLLOW` is unsupported, `fstat` verifying regular file,
    current UID ownership, owner-only mode `0o077 == 0`, and bounded size).
  - Multi-tenant mode (`strip_latency_percentiles=True` when `n_jobs > 1`) strips
    high-resolution latency percentiles (`p50_ms`, `p90_ms`, `p99_ms`, `max_ms`,
    `total_ms`, `mean_ms`) from tenant-visible telemetry to prevent co-tenant
    load/timing side channels while retaining per-stage call/token counts.
  - Bounded memory via deterministic reservoir sampling beyond
    `max_samples_per_stage` while keeping exact `calls`, `errors`, token sums,
    `total_ms`, and `max_ms`.
"""
from __future__ import annotations

import json
import logging
import math
import os
import random
import re
import stat
import threading
from pathlib import Path
from typing import Any, Mapping

log = logging.getLogger(__name__)

STAGE_TELEMETRY_FILENAME = "stage_telemetry.json"
_MAX_MANIFEST_READ_BYTES = 16 * 1024 * 1024
_MAX_STAGE_BUCKETS = 64
_SAFE_STAGE_KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")

# Strict upper bounds to prevent numeric covert channels (e.g. phone numbers / digit canaries).
MAX_STAGE_CALLS = 10_000_000
MAX_STAGE_TOKENS = 10_000_000_000  # 10B tokens per stage
MAX_DURATION_MS = 7.0 * 86_400.0 * 1000.0  # 7 days in ms
MAX_DURATION_SECONDS = 7.0 * 86_400.0  # 7 days in seconds

_LLM_STAGE_INT_BOUNDS: dict[str, int] = {
    "calls": MAX_STAGE_CALLS,
    "errors": MAX_STAGE_CALLS,
    "in_tok": MAX_STAGE_TOKENS,
    "out_tok": MAX_STAGE_TOKENS,
    "cached_tok": MAX_STAGE_TOKENS,
}
_LLM_STAGE_LATENCY_FIELDS: tuple[str, ...] = (
    "total_ms",
    "mean_ms",
    "p50_ms",
    "p90_ms",
    "p99_ms",
    "max_ms",
)
_MAX_TOTAL_MS = MAX_DURATION_MS * 100.0  # Allows up to 100x concurrent worker-time over 7d


def normalize_stage_name(
    raw: Any,
    *,
    allowed_stages: frozenset[str] | None = None,
) -> str:
    """Map a stage/schema label onto a strict allowlist (or bounded safe identifier)."""
    if not isinstance(raw, str):
        return "other"
    key = raw.strip().lower()
    if not key:
        return "other"
    if allowed_stages is not None:
        return key if key in allowed_stages else "other"
    if _SAFE_STAGE_KEY_RE.fullmatch(key):
        return key
    return "other"


def _is_finite_number(val: Any) -> bool:
    if isinstance(val, bool):
        return False
    if isinstance(val, int):
        return True
    if isinstance(val, float):
        return math.isfinite(val)
    return False


def _bounded_int(val: Any, *, max_val: int) -> int | None:
    if isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val if 0 <= val <= max_val else None
    if isinstance(val, float) and math.isfinite(val) and val.is_integer():
        iv = int(val)
        return iv if 0 <= iv <= max_val else None
    return None


def _bounded_float(val: Any, *, max_val: float, digits: int = 3) -> float | None:
    if not _is_finite_number(val):
        return None
    fv = float(val)
    if fv < 0.0 or fv > max_val:
        return None
    return round(fv, digits)


def safe_int(val: Any, *, default: int = 0, max_val: int = MAX_STAGE_TOKENS) -> int:
    """Total, exception-free non-negative integer coercion for telemetry usage counters."""
    if isinstance(val, bool) or val is None:
        return default
    try:
        if isinstance(val, float) and not math.isfinite(val):
            return default
        iv = int(val)
    except (TypeError, ValueError, OverflowError):
        return default
    if iv < 0 or iv > max_val:
        return default
    return iv


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    rank = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = int(math.floor(rank))
    hi = min(len(sorted_vals) - 1, lo + 1)
    frac = rank - lo
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac


class _StageBucket:
    __slots__ = (
        "calls",
        "errors",
        "in_tok",
        "out_tok",
        "cached_tok",
        "total_ms",
        "max_ms",
        "samples_ms",
        "sample_seen",
    )

    def __init__(self) -> None:
        self.calls: int = 0
        self.errors: int = 0
        self.in_tok: int = 0
        self.out_tok: int = 0
        self.cached_tok: int = 0
        self.total_ms: float = 0.0
        self.max_ms: float = 0.0
        self.samples_ms: list[float] = []
        self.sample_seen: int = 0


class StageTelemetryTracker:
    """Thread-safe per-transport accumulator for zero-PII per-stage LLM metrics."""

    def __init__(
        self,
        *,
        allowed_stages: frozenset[str] | None = None,
        max_samples_per_stage: int = 10_000,
    ) -> None:
        self._lock = threading.Lock()
        self._allowed_stages = allowed_stages
        self._max_samples = max(64, int(max_samples_per_stage))
        self._rng = random.Random(0x5EED7E1E)
        self._buckets: dict[str, _StageBucket] = {}

    def record(
        self,
        stage: Any,
        duration_ms: float,
        *,
        in_tok: int = 0,
        out_tok: int = 0,
        cached_tok: int = 0,
        error: bool = False,
    ) -> None:
        key = normalize_stage_name(stage, allowed_stages=self._allowed_stages)
        dur = _bounded_float(duration_ms, max_val=MAX_DURATION_MS, digits=3)
        if dur is None:
            dur = 0.0
        inc_in = safe_int(in_tok)
        inc_out = safe_int(out_tok)
        inc_cached = safe_int(cached_tok)
        with self._lock:
            b = self._buckets.get(key)
            if b is None:
                if len(self._buckets) >= _MAX_STAGE_BUCKETS:
                    key = "other"
                    b = self._buckets.get(key)
                if b is None:
                    b = _StageBucket()
                    self._buckets[key] = b
            b.calls = min(MAX_STAGE_CALLS, b.calls + 1)
            if error:
                b.errors = min(MAX_STAGE_CALLS, b.errors + 1)
            b.in_tok = min(MAX_STAGE_TOKENS, b.in_tok + inc_in)
            b.out_tok = min(MAX_STAGE_TOKENS, b.out_tok + inc_out)
            b.cached_tok = min(MAX_STAGE_TOKENS, b.cached_tok + inc_cached)
            b.total_ms = min(_MAX_TOTAL_MS, b.total_ms + dur)
            if dur > b.max_ms:
                b.max_ms = dur
            b.sample_seen += 1
            if len(b.samples_ms) < self._max_samples:
                b.samples_ms.append(dur)
            else:
                slot = self._rng.randrange(b.sample_seen)
                if slot < self._max_samples:
                    b.samples_ms[slot] = dur

    def snapshot(self) -> dict[str, dict[str, int | float]]:
        with self._lock:
            out: dict[str, dict[str, int | float]] = {}
            for key in sorted(self._buckets):
                b = self._buckets[key]
                svals = sorted(b.samples_ms)
                mean_ms = (b.total_ms / b.calls) if b.calls else 0.0
                out[key] = {
                    "calls": b.calls,
                    "errors": b.errors,
                    "in_tok": b.in_tok,
                    "out_tok": b.out_tok,
                    "cached_tok": b.cached_tok,
                    "total_ms": round(b.total_ms, 1),
                    "mean_ms": round(mean_ms, 1),
                    "p50_ms": round(_percentile(svals, 50.0), 1),
                    "p90_ms": round(_percentile(svals, 90.0), 1),
                    "p99_ms": round(_percentile(svals, 99.0), 1),
                    "max_ms": round(b.max_ms, 1),
                }
            return out


def unlink_stale_sidecar(path: Path) -> None:
    """Remove any pre-existing sidecar file before an extraction attempt (fail-soft)."""
    try:
        os.unlink(path)
    except OSError:
        pass


def _read_json_nofollow(
    path: Path,
    *,
    max_bytes: int = _MAX_MANIFEST_READ_BYTES,
    require_owner_only_mode: bool = False,
) -> dict[str, Any] | None:
    """Hardened private JSON reader: O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC + fstat checks."""
    o_nofollow = getattr(os, "O_NOFOLLOW", None)
    if o_nofollow is None:
        return None
    flags = os.O_RDONLY | o_nofollow
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            log.debug("stage_telemetry_rejected reason=not_regular_file")
            return None
        if st.st_uid != os.getuid():
            log.debug("stage_telemetry_rejected reason=uid_mismatch")
            return None
        if require_owner_only_mode and (st.st_mode & 0o077) != 0:
            log.debug("stage_telemetry_rejected reason=mode_too_wide")
            return None
        if st.st_size < 0 or st.st_size > max_bytes:
            log.debug("stage_telemetry_rejected reason=size_exceeded")
            return None
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None
            chunks.append(chunk)
    except OSError:
        return None
    finally:
        os.close(fd)
    try:
        parsed = json.loads(b"".join(chunks).decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _filter_numeric_substeps(
    raw: Any,
    *,
    allowed_keys: frozenset[str] | None = None,
    key_mapper: Any = None,
) -> dict[str, float]:
    if not isinstance(raw, Mapping):
        return {}
    out: dict[str, float] = {}
    for k, v in raw.items():
        fv = _bounded_float(v, max_val=MAX_DURATION_SECONDS, digits=3)
        if fv is None:
            continue
        mapped = key_mapper(k) if key_mapper is not None else (k if isinstance(k, str) else None)
        if not isinstance(mapped, str):
            continue
        if allowed_keys is not None:
            if mapped not in allowed_keys:
                continue
        elif not _SAFE_STAGE_KEY_RE.fullmatch(mapped):
            continue
        if mapped not in out and len(out) >= _MAX_STAGE_BUCKETS:
            continue
        out[mapped] = round(min(MAX_DURATION_SECONDS, out.get(mapped, 0.0) + fv), 3)
    return dict(sorted(out.items()))


def _merge_sum_substeps(target: dict[str, float], incoming: Mapping[str, float]) -> None:
    for k, v in incoming.items():
        if k not in target and len(target) >= _MAX_STAGE_BUCKETS:
            continue
        target[k] = round(min(MAX_DURATION_SECONDS, target.get(k, 0.0) + v), 3)


def extract_pipeline_substeps(
    manifest_path: Path,
    *,
    allowed_steps: frozenset[str] | None = None,
    allowed_substeps_by_step: Mapping[str, frozenset[str]] | None = None,
    build_step_prefix_map: tuple[tuple[str, str], ...] = (),
) -> dict[str, dict[str, float]]:
    """Extract strictly allowlisted bounded numeric step & sub-step timings from a manifest JSON."""
    doc = _read_json_nofollow(manifest_path, require_owner_only_mode=False)
    if not isinstance(doc, Mapping):
        return {}
    steps_raw = doc.get("steps")
    if not isinstance(steps_raw, Mapping):
        return {}

    def _map_prefixed_label(raw_label: Any, allowed_for_step: frozenset[str] | None) -> str | None:
        if not isinstance(raw_label, str):
            return None
        low = raw_label.strip().lower()
        if allowed_for_step is not None and low in allowed_for_step:
            return low
        for prefix, canonical in build_step_prefix_map:
            if low.startswith(prefix):
                return canonical
        return low if (allowed_for_step is None and _SAFE_STAGE_KEY_RE.fullmatch(low)) else None

    steps_sec: dict[str, float] = {}
    substeps_out: dict[str, dict[str, float]] = {}

    candidate_steps = (
        sorted(allowed_steps)
        if allowed_steps is not None
        else sorted(k for k in steps_raw if isinstance(k, str) and _SAFE_STAGE_KEY_RE.fullmatch(k))[:_MAX_STAGE_BUCKETS]
    )

    for step_name in candidate_steps:
        entry = steps_raw.get(step_name)
        if not isinstance(entry, Mapping):
            continue
        sec = _bounded_float(entry.get("seconds"), max_val=MAX_DURATION_SECONDS, digits=3)
        if sec is not None:
            steps_sec[step_name] = sec
        counts = entry.get("counts")
        if not isinstance(counts, list):
            continue
        step_allow = allowed_substeps_by_step.get(step_name) if allowed_substeps_by_step is not None else None
        acc: dict[str, float] = {}
        for row in counts:
            if not isinstance(row, Mapping):
                continue
            if isinstance(row.get("seconds_by_substep"), Mapping):
                _merge_sum_substeps(
                    acc,
                    _filter_numeric_substeps(row["seconds_by_substep"], allowed_keys=step_allow),
                )
            mt = row.get("merge_telemetry")
            if isinstance(mt, Mapping) and isinstance(mt.get("seconds_by_step"), Mapping):
                _merge_sum_substeps(
                    acc,
                    _filter_numeric_substeps(
                        mt["seconds_by_step"],
                        allowed_keys=step_allow,
                        key_mapper=lambda k, sa=step_allow: _map_prefixed_label(k, sa),
                    ),
                )
            if isinstance(row.get("seconds_by_step"), Mapping):
                _merge_sum_substeps(
                    acc,
                    _filter_numeric_substeps(
                        row["seconds_by_step"],
                        allowed_keys=step_allow,
                        key_mapper=lambda k, sa=step_allow: _map_prefixed_label(k, sa),
                    ),
                )
        if acc:
            substeps_out[step_name] = dict(sorted(acc.items()))

    result: dict[str, dict[str, float]] = {}
    if steps_sec:
        result["steps"] = dict(sorted(steps_sec.items()))
    for step_name in sorted(substeps_out):
        result[step_name] = substeps_out[step_name]
    return result


def _counter_at(row: Any, path: tuple[str, ...]) -> int | None:
    """The bounded non-negative integer at `path` inside nested mappings of a step's counts row, or None."""
    node: Any = row
    for key in path:
        if not isinstance(node, Mapping):
            return None
        node = node.get(key)
    return _bounded_int(node, max_val=MAX_STAGE_CALLS)


def extract_pipeline_counters(
    manifest_path: Path,
    *,
    allowed_counters: Mapping[str, Mapping[str, tuple[str, ...]]],
) -> dict[str, dict[str, int]]:
    """Extract strictly allowlisted bounded integer COUNTS from a run manifest JSON: `allowed_counters = {step: {counter name: key path inside a
    row of that step's `counts`}}`. A counter is summed over the rows that carry it and appears only when some row did. Counts, never text."""
    doc = _read_json_nofollow(manifest_path, require_owner_only_mode=False)
    steps_raw = doc.get("steps") if isinstance(doc, Mapping) else None
    if not isinstance(steps_raw, Mapping):
        return {}
    out: dict[str, dict[str, int]] = {}
    for step in sorted(allowed_counters):
        entry = steps_raw.get(step)
        rows = entry.get("counts") if isinstance(entry, Mapping) else None
        if not isinstance(rows, list):
            continue
        acc: dict[str, int] = {}
        for name, path in sorted(allowed_counters[step].items()):
            for row in rows:
                v = _counter_at(row, tuple(path))
                if v is not None:
                    acc[name] = min(MAX_STAGE_CALLS, acc.get(name, 0) + v)
        if acc:
            out[step] = acc
    return out


def sanitize_stage_telemetry(
    raw: Any,
    *,
    allowed_stages: frozenset[str] | None = None,
    allowed_sections: Mapping[str, frozenset[str]] | None = None,
    allowed_counters: Mapping[str, Any] | None = None,
    strip_latency_percentiles: bool = False,
) -> dict[str, Any]:
    """Defense-in-depth bounded numeric sanitizer for `stage_telemetry.json`.

    When `strip_latency_percentiles=True` (shared multi-tenant TEE batch `n_jobs > 1`),
    high-resolution LLM latency stats and wall-clock `pipeline_substeps` timings are omitted
    so co-tenant GPU load cannot leak via tenant-visible timing telemetry.
    """
    if not isinstance(raw, Mapping):
        return {}
    clean: dict[str, Any] = {}

    llm_raw = raw.get("llm_by_stage")
    if isinstance(llm_raw, Mapping):
        llm_clean: dict[str, dict[str, int | float]] = {}
        for k, v in llm_raw.items():
            if not isinstance(k, str) or not isinstance(v, Mapping):
                continue
            if allowed_stages is not None:
                if k not in allowed_stages:
                    continue
            elif not _SAFE_STAGE_KEY_RE.fullmatch(k):
                continue
            if len(llm_clean) >= _MAX_STAGE_BUCKETS:
                break
            entry: dict[str, int | float] = {}
            for fld, bound in _LLM_STAGE_INT_BOUNDS.items():
                if fld in v:
                    iv = _bounded_int(v[fld], max_val=bound)
                    if iv is not None:
                        entry[fld] = iv
            if not strip_latency_percentiles:
                for fld in _LLM_STAGE_LATENCY_FIELDS:
                    if fld in v:
                        fbound = _MAX_TOTAL_MS if fld == "total_ms" else MAX_DURATION_MS
                        fv = _bounded_float(v[fld], max_val=fbound, digits=1)
                        if fv is not None:
                            entry[fld] = fv
            if entry.get("calls", 0) > 0 or entry.get("errors", 0) > 0:
                llm_clean[k] = entry
        if llm_clean:
            clean["llm_by_stage"] = dict(sorted(llm_clean.items()))

    pipe_raw = raw.get("pipeline_substeps")
    if not strip_latency_percentiles and isinstance(pipe_raw, Mapping):
        pipe_clean: dict[str, dict[str, float]] = {}
        if allowed_sections is not None:
            for sec_name, allow in allowed_sections.items():
                sub = _filter_numeric_substeps(pipe_raw.get(sec_name), allowed_keys=allow)
                if sub:
                    pipe_clean[sec_name] = sub
        else:
            for sec_name, sec_val in sorted(pipe_raw.items()):
                if not isinstance(sec_name, str) or not _SAFE_STAGE_KEY_RE.fullmatch(sec_name):
                    continue
                if len(pipe_clean) >= _MAX_STAGE_BUCKETS:
                    break
                sub = _filter_numeric_substeps(sec_val, allowed_keys=None)
                if sub:
                    pipe_clean[sec_name] = sub
        if pipe_clean:
            clean["pipeline_substeps"] = pipe_clean

    # Counts of the tenant's own run (how many items a limit affected): no timing, so a shared batch keeps them. With `allowed_counters` (per step, the
    # names) only those; without one (a generic workload plugin) any bounded `[a-z][a-z0-9_]{0,31}` step and name, as stages and sections are. Each is a
    # bounded non-negative integer.
    cnt_raw = raw.get("pipeline_counters")
    if isinstance(cnt_raw, Mapping):
        cnt_clean: dict[str, dict[str, int]] = {}
        steps = sorted(allowed_counters) if allowed_counters is not None else sorted(k for k in cnt_raw if isinstance(k, str) and _SAFE_STAGE_KEY_RE.fullmatch(k))
        for step in steps[:_MAX_STAGE_BUCKETS]:
            sub_raw = cnt_raw.get(step)
            if not isinstance(sub_raw, Mapping):
                continue
            names = sorted(allowed_counters[step]) if allowed_counters is not None else sorted(k for k in sub_raw if isinstance(k, str) and _SAFE_STAGE_KEY_RE.fullmatch(k))
            sub: dict[str, int] = {}
            for name in names[:_MAX_STAGE_BUCKETS]:
                iv = _bounded_int(sub_raw.get(name), max_val=MAX_STAGE_CALLS)
                if iv is not None:
                    sub[name] = iv
            if sub:
                cnt_clean[step] = sub
        if cnt_clean:
            clean["pipeline_counters"] = cnt_clean

    return clean


def read_sanitized_stage_telemetry(
    path: Path,
    *,
    allowed_stages: frozenset[str] | None = None,
    allowed_sections: Mapping[str, frozenset[str]] | None = None,
    allowed_counters: Mapping[str, Any] | None = None,
    strip_latency_percentiles: bool = False,
) -> dict[str, Any]:
    """Read and sanitize a private `0600` `stage_telemetry.json` sidecar written by an extraction job."""
    doc = _read_json_nofollow(path, require_owner_only_mode=True)
    if doc is None:
        return {}
    return sanitize_stage_telemetry(
        doc,
        allowed_stages=allowed_stages,
        allowed_sections=allowed_sections,
        allowed_counters=allowed_counters,
        strip_latency_percentiles=strip_latency_percentiles,
    )
