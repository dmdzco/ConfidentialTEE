"""Scheduler settings, read from the environment."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any

STANDARD_GRANT_MODE = "shared_tee_v1"
ROLLING_GRANT_MODE = "shared_tee_rolling_4x16_v1"
ROUTE_PREFIX = "/v1/teegen"
REQUIRED_MEMBERS = frozenset({"graph.db", "graph-state.json", "manifest.json"})
OPTIONAL_MEMBERS = frozenset({"graph.html", "telemetry.json", "answers.bin"})
RESULT_TTL_SECONDS = 30 * 86400
UNPARKED_IDLE_SECONDS = 600  # at create, an older unparked job of the same account idle this long is replaced
ABANDONED_UPLOAD_SECONDS = 3600  # the tick fails an unparked job idle this long (a single bundle can be slow)
UPDATE_OPEN_HOURS = 20  # how long before a run updates are taken; the broker holds their keys at most 24 hours
UPDATE_GROUP_SECONDS = 480  # planned time for one worker's slots of updates, with the model restart (170 s) after them; not measured yet
WEEKDAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
FAILURE_CODES = frozenset({
    "worker_vllm_failed", "worker_decrypt_failed", "worker_extract_failed", "worker_seal_failed",
    "worker_timeout", "worker_vm_lost", "grant_expired", "broker_rebooted",
    "zone_stockout", "entitlement_rejected", "saved_build_unusable", "input_too_large", "internal_error", "worker_upload_failed",
})


@dataclass(frozen=True)
class Settings:
    # Sharing. One mode per deployment, matching the broker: standard (4 distinct people per model
    # generation) or rolling (up to 16 with signed 4x16 opt-in). A future solo offering is
    # slots_per_worker=1, members_per_generation=1 on its own deployment, not new code.
    rolling: bool = False
    slots_per_worker: int = 4
    members_per_generation: int = 0  # 0 = the consent ceiling: 4 standard, 16 rolling

    # Fleet.
    max_workers: int = 1
    worker_max_run_seconds: int = 86400
    worker_drain_headroom_seconds: int = 21600
    worker_admission_window_seconds: int = 12600
    worker_idle_timeout_seconds: int = 900
    worker_heartbeat_timeout_seconds: int = 600
    worker_registration_timeout_seconds: int = 3080
    min_grant_remaining_seconds: int = 2400
    flex_start_wait_seconds: int = 0  # how long Compute Engine may queue a VM request before giving up
    gcp_project: str = ""
    gpu_zones: tuple[str, ...] = ()
    instance_templates: dict[str, str] = field(default_factory=dict)  # zone -> template self link
    vm_name_prefix: str = "tl-teegen-pool-"

    # Client limits.
    max_active_jobs_per_account: int = 1
    max_jobs_per_account_per_day: int = 3
    max_queued_jobs: int = 100  # builds; updates have their own limit, so waiting ones never shut a new person out
    max_queued_updates: int = 500
    max_bundle_bytes: int = 32 * 1024 * 1024  # Cloud Run refuses larger HTTP/1 requests
    max_total_input_bytes: int = 512 * 1024 * 1024
    max_bundle_count: int = 64
    max_result_bytes: int = 512 * 1024 * 1024
    max_result_part_bytes: int = 16 * 1024 * 1024

    # Background updates (updates.py): the UTC days (0 is Monday) and hour of the run. No day means the feature is off.
    update_weekdays: frozenset[int] = frozenset()
    update_hour_utc: int = 9

    # Peers and identity.
    base_url: str = ""  # where workers reach the scheduler
    broker_url: str = ""
    broker_relay_token: str = ""
    # The signed broker release and its Rekor bundle (public JSON documents). Every worker checks the broker against them.
    broker_release: dict[str, Any] = field(default_factory=dict)
    broker_release_rekor: dict[str, Any] = field(default_factory=dict)
    worker_service_account: str = ""
    worker_service_account_id: str = ""
    cron_service_account: str = ""
    operator_token: str = ""

    @property
    def grant_mode(self) -> str:
        return ROLLING_GRANT_MODE if self.rolling else STANDARD_GRANT_MODE

    @property
    def generation_cap(self) -> int:
        ceiling = 16 if self.rolling else 4
        return min(ceiling, self.members_per_generation) if self.members_per_generation > 0 else ceiling

    def validate(self) -> Settings:
        if self.rolling and self.slots_per_worker != 4:
            raise ValueError("rolling sharing requires exactly four slots per worker")
        if self.rolling and self.generation_cap != 16:
            raise ValueError("rolling sharing requires members_per_generation to be 0 or 16")
        if not 1 <= self.slots_per_worker <= 4:
            raise ValueError("slots_per_worker must be between 1 and 4")
        if self.worker_drain_headroom_seconds + 3600 > self.worker_max_run_seconds:
            raise ValueError("drain headroom plus one hour must fit inside the VM run limit")
        if bool(self.broker_release) != bool(self.broker_release_rekor):
            raise ValueError("the broker release and its Rekor bundle must be set together")
        if self.max_workers < 1:
            raise ValueError("max_workers must be at least 1")
        if self.max_queued_updates < 0:
            raise ValueError("max_queued_updates must not be negative")
        if not 0 <= self.update_hour_utc <= 23:
            raise ValueError("update_hour_utc must be between 0 and 23")
        return self


def _int(env: dict[str, str], name: str, default: int) -> int:
    raw = env.get(name, "").strip()
    return int(raw) if raw else default


def _json_object(env: dict[str, str], name: str) -> dict[str, Any]:
    raw = env.get(name, "").strip()
    try:
        value = json.loads(raw) if raw else {}
    except ValueError:
        value = None
    if not isinstance(value, dict):
        raise ValueError(f"{name} must be a JSON object")
    return value


def settings_from_env(env: dict[str, str] | None = None) -> Settings:
    e = dict(os.environ if env is None else env)
    zones = tuple(z.strip() for z in e.get("TL_GPU_ZONES", "").split(",") if z.strip())
    templates: dict[str, str] = {}
    for pair in e.get("TL_INSTANCE_TEMPLATES", "").split(","):
        if "=" in pair:
            zone, link = pair.split("=", 1)
            templates[zone.strip()] = link.strip()
    return Settings(
        rolling=e.get("TL_ROLLING_SHARING", "0").strip() == "1",
        slots_per_worker=_int(e, "TL_SLOTS_PER_WORKER", 4),
        members_per_generation=_int(e, "TL_MEMBERS_PER_GENERATION", 0),
        max_workers=_int(e, "TL_MAX_WORKERS", 1),
        worker_max_run_seconds=_int(e, "TL_WORKER_MAX_RUN_SECONDS", 86400),
        worker_drain_headroom_seconds=_int(e, "TL_WORKER_DRAIN_HEADROOM_SECONDS", 21600),
        worker_admission_window_seconds=_int(e, "TL_WORKER_ADMISSION_WINDOW_SECONDS", 12600),
        worker_idle_timeout_seconds=_int(e, "TL_WORKER_IDLE_TIMEOUT_SECONDS", 900),
        worker_heartbeat_timeout_seconds=_int(e, "TL_WORKER_HEARTBEAT_TIMEOUT_SECONDS", 600),
        flex_start_wait_seconds=_int(e, "TL_FLEX_START_WAIT_SECONDS", 0),
        gcp_project=e.get("TL_GCP_PROJECT_ID", ""),
        gpu_zones=zones,
        instance_templates=templates,
        max_active_jobs_per_account=_int(e, "TL_MAX_ACTIVE_JOBS_PER_ACCOUNT", 1),
        max_jobs_per_account_per_day=_int(e, "TL_MAX_JOBS_PER_ACCOUNT_PER_DAY", 3),
        max_queued_jobs=_int(e, "TL_MAX_QUEUED_JOBS", 100),
        max_queued_updates=_int(e, "TL_MAX_QUEUED_UPDATES", 500),
        update_weekdays=frozenset(WEEKDAYS.index(d.strip().lower()) for d in e.get("TL_UPDATE_WEEKDAYS", "").split(",") if d.strip()),
        update_hour_utc=_int(e, "TL_UPDATE_HOUR_UTC", 9),
        max_result_bytes=_int(e, "TL_MAX_RESULT_BYTES", 512 * 1024 * 1024),
        base_url=e.get("TL_SCHEDULER_BASE_URL", "").rstrip("/"),
        broker_url=e.get("TL_KEY_BROKER_URL", "").rstrip("/"),
        broker_relay_token=e.get("TL_KEY_BROKER_RELAY_TOKEN", ""),
        broker_release=_json_object(e, "TL_BROKER_RELEASE_JSON"),
        broker_release_rekor=_json_object(e, "TL_BROKER_RELEASE_REKOR_JSON"),
        worker_service_account=e.get("TL_WORKER_SERVICE_ACCOUNT", ""),
        worker_service_account_id=e.get("TL_WORKER_SERVICE_ACCOUNT_ID", ""),
        cron_service_account=e.get("TL_CRON_INVOKER_SA", ""),
        operator_token=e.get("TL_SCHEDULER_OPERATOR_TOKEN", ""),
    ).validate()
