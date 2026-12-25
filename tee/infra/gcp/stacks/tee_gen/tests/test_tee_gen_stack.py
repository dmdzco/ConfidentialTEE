"""Static invariant tests for the consolidated gcp-tee-gen Terraform stack (tee_gen/)."""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

STACK_DIR = Path(__file__).resolve().parents[1]


def _strip_comments(text: str) -> str:
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


def _all_tf() -> str:
    return "\n".join(_strip_comments(p.read_text(encoding="utf-8")) for p in sorted(STACK_DIR.glob("*.tf")))


def test_required_files_present() -> None:
    expected = {
        "main.tf",
        "variables.tf",
        "vpc_firewall.tf",
        "storage.tf",
        "scheduler.tf",
        "firestore.tf",
        "h100_cc_template.tf",
        "outputs.tf",
        "README.md",
    }
    present = {p.name for p in STACK_DIR.iterdir()}
    assert expected.issubset(present)


def test_zero_coordinator_cpu_worker_or_kms_resources() -> None:
    tf = _all_tf()
    assert "c3-standard-4" not in tf
    assert "c3-standard-8" not in tf
    assert "google_kms_" not in tf


def test_vpc_firewall_zero_internet_egress_invariants() -> None:
    fw = (STACK_DIR / "vpc_firewall.tf").read_text(encoding="utf-8")
    assert 'name                    = "tl-deny-egress"' in fw
    assert 'destination_ranges      = ["0.0.0.0/0"]' in fw
    assert 'name                    = "tl-google-apis"' in fw
    assert 'destination_ranges      = ["199.36.153.8/30"]' in fw
    assert 'stack_type               = "IPV4_ONLY"' in fw
    # Must NOT have an allow rule to 0.0.0.0/0
    assert fw.count('destination_ranges      = ["0.0.0.0/0"]') == 1


def test_h100_cc_template_invariants() -> None:
    tpl = _strip_comments((STACK_DIR / "h100_cc_template.tf").read_text(encoding="utf-8"))
    assert 'machine_type = "a3-highgpu-1g"' in tpl
    assert 'type  = "nvidia-h100-80gb"' in tpl
    assert 'confidential_instance_type = "TDX"' in tpl
    assert 'tee-image-reference          = var.tee_gen_image' in tpl
    assert 'tee-install-gpu-driver       = "true"' in tpl
    assert 'disk_type    = var.boot_disk_type' in tpl
    variables = (STACK_DIR / "variables.tf").read_text(encoding="utf-8")
    assert 'default     = "pd-ssd"' in variables.split('variable "boot_disk_type"', 1)[1].split("\n}\n", 1)[0]
    boot_disk = _variable_block(_strip_comments(variables), "boot_disk_size_gb")
    assert _default_number(boot_disk) == 200
    assert "var.boot_disk_size_gb >= 200" in boot_disk
    assert 'automatic_restart           = false' in tpl
    assert 'instance_termination_action = "DELETE"' in tpl
    assert '"tl-cs-min-version"      = "261100"' in tpl
    assert "access_config" not in tpl


def test_private_dns_for_run_app_and_scheduler_auth_wiring() -> None:
    fw = _strip_comments((STACK_DIR / "vpc_firewall.tf").read_text(encoding="utf-8"))
    assert 'dns_name    = "run.app."' in fw
    assert 'name         = "*.run.app."' in fw
    assert 'rrdatas      = ["private.googleapis.com."]' in fw

    sched = _strip_comments((STACK_DIR / "scheduler.tf").read_text(encoding="utf-8"))
    assert 'name  = "TL_WORKER_SERVICE_ACCOUNT"' in sched
    assert 'name  = "TL_WORKER_SERVICE_ACCOUNT_ID"' in sched
    assert "google_service_account.teegen_worker.email" in sched
    assert "google_service_account.teegen_worker.unique_id" in sched
    assert 'resource "google_cloud_run_v2_service_iam_member" "worker_invoker"' in sched
    assert 'resource "google_cloud_run_v2_service_iam_member" "public_invoker"' in sched
    assert 'member   = "allUsers"' in sched
    # The legacy static bearer and the old auth switches are gone.
    for gone in ("TL_SCHEDULER_BEARER_TOKEN", "TL_REQUIRE_AUTH", "TL_LEGACY_STATIC_BEARER_UNTIL", "TL_ALLOW_STATIC_CLIENT_BEARER_DEV",
                 "TL_SCHEDULER_EXTRA_AUDIENCES", "TL_CRON_INVOKER_SA_ID"):
        assert gone not in sched, gone

    vars_tf = _strip_comments((STACK_DIR / "variables.tf").read_text(encoding="utf-8"))
    assert 'variable "scheduler_operator_token"' in vars_tf
    assert "sensitive   = true" in vars_tf
    assert 'variable "scheduler_allow_unauthenticated"' in vars_tf
    assert 'name                = "tl-teegen-scheduler"' in sched  # fixed: renaming it in place would delete the live service
    assert "scheduler_service_name" not in _all_tf()
    assert 'variable "scheduler_base_url"' in vars_tf
    assert 'name  = "TL_SCHEDULER_BASE_URL"' in sched
    assert "scheduler_audience" not in _all_tf() and "TL_SCHEDULER_AUDIENCE" not in sched


def test_storage_least_privilege_and_ephemeral_versioning() -> None:
    """Worker has zero GCS IAM on the ciphertext buckets; bundles/state disable versioning; base URL wired."""
    stor = _strip_comments((STACK_DIR / "storage.tf").read_text(encoding="utf-8"))
    assert "worker_bundles_viewer" not in stor
    assert "worker_results_creator" not in stor
    assert "versioning_enabled = false" in stor
    assert "enabled = each.value.versioning_enabled" in stor
    # ARCHIVED lifecycle rule must remain unconditional so pre-existing noncurrent versions purge
    assert 'with_state                 = "ARCHIVED"' in stor
    assert "for_each = each.value.versioning_enabled" not in stor
    sched = _strip_comments((STACK_DIR / "scheduler.tf").read_text(encoding="utf-8"))
    assert 'name  = "TL_SCHEDULER_BASE_URL"' in sched
    vars_tf = _strip_comments((STACK_DIR / "variables.tf").read_text(encoding="utf-8"))
    assert 'variable "scheduler_base_url"' in vars_tf


def test_probe_timeouts_and_rolling_generation_precondition() -> None:
    sched = _strip_comments((STACK_DIR / "scheduler.tf").read_text(encoding="utf-8"))
    for probe in ("startup_probe", "liveness_probe"):
        block = sched.split(f"{probe} {{", 1)[1].split("\n      }\n", 1)[0]
        assert re.search(r"timeout_seconds\s+= 5\n", block), probe
    service = sched.split('resource "google_cloud_run_v2_service" "scheduler"', 1)[1].split("\nresource ", 1)[0]
    lifecycle = service.split("lifecycle {", 1)[1]
    assert "!var.rolling_sharing || var.members_per_generation == 0 || var.members_per_generation == 16" in lifecycle


def test_results_bucket_gains_create_and_read_grants_and_keeps_object_user() -> None:
    """Step 1 of 2: the narrow grants are added before anything is taken away."""
    stor = _strip_comments((STACK_DIR / "storage.tf").read_text(encoding="utf-8"))

    def binding(name: str) -> str:
        return stor.split(f'resource "google_storage_bucket_iam_member" "{name}"', 1)[1].split("\n}\n", 1)[0]

    everywhere = binding("scheduler_object_user")
    assert "for_each = google_storage_bucket.ciphertext\n" in everywhere  # all three buckets, results included
    assert 'role     = "roles/storage.objectUser"' in everywhere
    for name, role in (("scheduler_results_creator", "roles/storage.objectCreator"), ("scheduler_results_viewer", "roles/storage.objectViewer")):
        block = binding(name)
        assert 'bucket = google_storage_bucket.ciphertext["results"].name' in block, name
        assert f'role   = "{role}"' in block, name
        assert 'member = "serviceAccount:${google_service_account.teegen_scheduler.email}"' in block, name


def _storage_blocks(kind: str) -> dict[str, str]:
    """name -> body of every resource of one type in the whole stack."""
    return dict(re.findall(r'^resource "%s" "([^"]+)" \{\n(.*?)^\}' % re.escape(kind), _all_tf(), re.M | re.S))


def test_the_artifacts_bucket_is_private_and_only_created_without_a_named_one() -> None:
    stor = _strip_comments((STACK_DIR / "storage.tf").read_text(encoding="utf-8"))
    buckets = _storage_blocks("google_storage_bucket")
    assert set(buckets) == {"ciphertext", "artifacts"}
    bucket = buckets["artifacts"]
    for name, value in (
        ("count", "local.create_artifacts_bucket ? 1 : 0"),
        ("name", '"${var.project_id}-tl-teegen-artifacts"'),
        ("location", "var.region"),
        ("storage_class", '"STANDARD"'),
        ("uniform_bucket_level_access", "true"),
        ("public_access_prevention", '"enforced"'),
        ("force_destroy", "var.bucket_force_destroy"),
        ("depends_on", "[google_project_service.apis]"),
    ):
        assert re.search(r"^  %s\s+= %s$" % (name, re.escape(value)), bucket, re.M), name
    assert re.search(r"versioning \{\s+enabled = false\s+\}", bucket)
    assert re.search(r"soft_delete_policy \{\s+retention_duration_seconds = 0\s+\}", bucket)
    assert "lifecycle_rule" not in bucket  # nothing may delete the artifacts by age
    # The artifacts are not one of the scheduler's buckets: its object grant covers every ciphertext bucket.
    assert "artifacts" not in stor.split("ciphertext_buckets = {", 1)[1].split("\nresource ", 1)[0]
    assert re.search(r'create_artifacts_bucket\s+= var\.artifacts_bucket_name == ""\n', stor)
    assert 'local.create_artifacts_bucket ? "${var.project_id}-tl-teegen-artifacts" : var.artifacts_bucket_name\n' in stor


def test_the_worker_reads_the_artifacts_bucket_and_no_other() -> None:
    grants = _storage_blocks("google_storage_bucket_iam_member")
    assert set(grants) == {"scheduler_object_user", "scheduler_results_creator", "scheduler_results_viewer", "worker_artifacts_viewer"}
    viewer = grants.pop("worker_artifacts_viewer")
    assert "bucket = local.create_artifacts_bucket ? google_storage_bucket.artifacts[0].name : var.artifacts_bucket_name\n" in viewer
    assert 'role   = "roles/storage.objectViewer"\n' in viewer
    assert 'member = "serviceAccount:${google_service_account.teegen_worker.email}"\n' in viewer
    assert "ciphertext" not in viewer and "for_each" not in viewer
    for name, block in grants.items():
        assert "teegen_worker" not in block and "artifacts" not in block, name
        assert "google_storage_bucket.ciphertext" in block and "teegen_scheduler" in block, name
    # No other way to a bucket: no authoritative policy, binding or ACL, and no storage role on the project.
    tf = _all_tf()
    assert set(re.findall(r'"(google_storage_[a-z_]+)"', tf)) == {"google_storage_bucket", "google_storage_bucket_iam_member"}
    for name, block in _storage_blocks("google_project_iam_member").items():
        assert "roles/storage." not in block, name


def test_the_templates_tell_the_worker_where_its_artifacts_are() -> None:
    tpl = _strip_comments((STACK_DIR / "h100_cc_template.tf").read_text(encoding="utf-8"))
    metadata = tpl.split("cs_launcher_metadata = {", 1)[1].split("\n  }\n", 1)[0]
    assert re.search(r"^    tl-artifacts-gcs-prefix\s+= local\.artifacts_gcs_prefix\b", metadata, re.M)
    assert "metadata = local.cs_launcher_metadata" in tpl
    stor = _strip_comments((STACK_DIR / "storage.tf").read_text(encoding="utf-8"))
    assert ('var.artifacts_bucket_prefix == "" ? "gs://${local.artifacts_bucket_name}" : '
            '"gs://${local.artifacts_bucket_name}/${var.artifacts_bucket_prefix}"\n') in stor


@pytest.mark.parametrize(
    "name,good,bad",
    [
        ("artifacts_bucket_name", ["abc", "demo-tl-teegen-artifacts", "a" * 63], ["ab", "a" * 64, "Upper-case", "-abc", "abc-", "gs://abc", "abc/def"]),
        ("artifacts_bucket_prefix", ["v1", "closed/v1.2/a_b-c"], ["/v1", "v1/", "a//b", "a b", "gs://x"]),
    ],
)
def test_artifacts_variables_are_empty_by_default_and_validated(name: str, good: list[str], bad: list[str]) -> None:
    block = _variable_block(_strip_comments((STACK_DIR / "variables.tf").read_text(encoding="utf-8")), name)
    assert "type        = string" in block and _default_literal(block) == '""'
    found = re.search(r'condition\s+= var\.%s == "" \|\| can\(regex\("([^"]+)", var\.%s\)\)\n' % (name, name), block)
    assert found, block
    pattern = re.compile(found.group(1))
    assert [v for v in good if not pattern.search(v)] == [] and [v for v in bad if pattern.search(v)] == []


@pytest.mark.skipif(shutil.which("terraform") is None, reason="terraform is not installed")
def test_terraform_files_are_formatted() -> None:
    out = subprocess.run(["terraform", f"-chdir={STACK_DIR}", "fmt", "-check", "-diff"], capture_output=True, text=True)
    assert out.returncode == 0, out.stdout + out.stderr


def test_scheduler_result_cap_and_broker_trust_boundary() -> None:
    """Verify TL_MAX_RESULT_BYTES (512 MiB), the broker URL, and that the optional relay token is not set."""
    sched_raw = (STACK_DIR / "scheduler.tf").read_text(encoding="utf-8")
    sched = _strip_comments(sched_raw)
    vars_tf = _strip_comments((STACK_DIR / "variables.tf").read_text(encoding="utf-8"))

    # 512 MiB result cap matches BrokeredJobClient.swift
    assert 'variable "max_result_bytes"' in vars_tf
    assert "default     = 536870912" in vars_tf
    assert 'name  = "TL_MAX_RESULT_BYTES"' in sched
    assert "value = tostring(var.max_result_bytes)" in sched

    # The old batching, entitlement and mode switches do not exist any more.
    for gone in ("batch_min_jobs", "batch_max_jobs", "batch_max_wait_seconds", "max_active_batches", "allow_direct_mode", "allow_shared_mode",
                 "allow_sponsored_dedicated_beta", "dedicated_entitlement_required", "dedicated_entitlement_jwks_url",
                 "dedicated_entitlement_issuer", "dedicated_entitlement_audience", "key_release_timeout_seconds", "max_bundle_bytes",
                 "max_total_input_bytes", "max_bundle_count", "broker_release_path", "broker_release_rekor_path", "scheduler_bearer_token",
                 "scheduler_extra_audiences", "legacy_static_bearer_until", "worker_pool_mode", "worker_capacity_slots",
                 "pool_generation_max_tenants", "enable_retry_cron", "retry_cron_schedule", "allow_static_client_bearer_dev"):
        assert f'variable "{gone}"' not in vars_tf, gone
    for gone in ("TL_BATCH_", "TL_DEFAULT_MODE", "TL_ALLOW_DIRECT_MODE", "TL_ALLOW_SHARED_MODE", "TL_ALLOW_SPONSORED", "TL_REQUIRE_DEDICATED",
                 "TL_DEDICATED_", "TL_KEY_RELEASE_TIMEOUT", "TL_MAX_BUNDLE", "TL_MAX_TOTAL_INPUT", "TL_BROKER_RELEASE_PATH", "TL_BROKER_RELEASE_REKOR_PATH", "TL_WORKER_POOL_MODE",
                 "TL_WORKER_CAPACITY_SLOTS", "TL_POOL_GENERATION", "TL_MAX_ACTIVE_BATCHES", "TL_RESULT_TTL_DAYS", "TL_STATE_BUCKET", "TL_GPU_ZONE\"",
                 "TL_GPU_FALLBACK_ZONES", "TL_H100_INSTANCE_TEMPLATE"):
        assert gone not in sched, gone

    # VPC-internal Key-Broker trust boundary documented; the optional relay token is not set in active HCL
    assert 'name  = "TL_KEY_BROKER_URL"' in sched
    assert "var.key_broker_url" in sched
    # Workers refuse a broker they cannot check, so a broker URL without the signed release must not apply.
    assert "value = var.broker_release_json" in sched and "value = var.broker_release_rekor_json" in sched
    assert 'var.key_broker_url == "" || (can(jsondecode(var.broker_release_json).signatures)' in sched
    assert "TL_KEY_BROKER_RELAY_TOKEN" not in sched
    assert "(TL_KEY_BROKER_RELAY_TOKEN) is optional" in sched_raw
    assert "10.87.0.2:8443" in sched_raw


def test_disposable_gpu_provisioning_model_defaults_to_flex_start() -> None:
    """The disposable H100 CC worker stack defaults to FLEX_START with NO_RESERVATION affinity."""
    vars_tf = _strip_comments((STACK_DIR / "variables.tf").read_text(encoding="utf-8"))
    marker = 'variable "provisioning_model"'
    assert marker in vars_tf
    block = vars_tf.split(marker, 1)[1].split("variable ", 1)[0]
    assert 'default     = "FLEX_START"' in block
    tpl = _strip_comments((STACK_DIR / "h100_cc_template.tf").read_text(encoding="utf-8"))
    assert 'for_each = var.provisioning_model == "FLEX_START" ? [1] : []' in tpl
    assert 'type = "NO_RESERVATION"' in tpl

    sched = _strip_comments((STACK_DIR / "scheduler.tf").read_text(encoding="utf-8"))
    assert 'name  = "TL_FLEX_START_WAIT_SECONDS"' in sched
    assert 'value = var.provisioning_model == "FLEX_START" ? tostring(var.flex_start_wait_seconds) : "0"' in sched


def test_prelaunch_hardening_auth_cron_oidc_and_prefix_scoped_lifecycle() -> None:
    """Auth, cron OIDC and prefix-scoped lifecycle invariants."""
    main_tf = _strip_comments((STACK_DIR / "main.tf").read_text(encoding="utf-8"))
    sched = _strip_comments((STACK_DIR / "scheduler.tf").read_text(encoding="utf-8"))
    stor = _strip_comments((STACK_DIR / "storage.tf").read_text(encoding="utf-8"))
    vars_tf = _strip_comments((STACK_DIR / "variables.tf").read_text(encoding="utf-8"))

    # Cloud Scheduler API & dedicated cron SA with OIDC (zero plaintext bearer headers)
    assert '"cloudscheduler.googleapis.com"' in main_tf
    assert 'account_id   = "tl-teegen-cron"' in main_tf
    assert 'resource "google_cloud_run_v2_service_iam_member" "cron_invoker"' in sched
    assert "oidc_token {" in sched
    assert '"Authorization" = "Bearer' not in sched

    # Strict JWT + operator role split env wiring & preconditions
    for env_name in (
        "TL_CLIENT_JWKS_URL",
        "TL_CLIENT_JWT_ISSUER",
        "TL_CLIENT_JWT_AUDIENCE",
        "TL_CRON_INVOKER_SA",
        "TL_MAX_ACTIVE_JOBS_PER_ACCOUNT",
        "TL_MAX_JOBS_PER_ACCOUNT_PER_DAY",
        "TL_MAX_QUEUED_JOBS",
    ):
        assert f'name  = "{env_name}"' in sched
    assert "max_instance_request_concurrency = var.scheduler_max_instance_request_concurrency" in sched
    assert "var.client_jwks_url != \"\" && var.client_jwt_issuer != \"\" && var.client_jwt_audience != \"\"" in sched
    assert "var.scheduler_operator_token != \"\"" in sched
    # The operator token may not double as a static client token.
    assert 'var.scheduler_operator_token == "" || !contains(local.static_client_token_values, var.scheduler_operator_token)' in sched
    assert "validation {" not in _variable_block(vars_tf, "scheduler_operator_token")  # a failed one prints the token's line of a var file

    # Results lifecycle: 30 d by default. The state bucket belongs to the old scheduler: it is kept (nothing is destroyed by this change),
    # keeps exempting entitlements/, and is no longer passed to the service.
    assert "matches_prefix" in stor
    assert '"jobs/"' in stor
    assert '"batches/"' in stor
    assert '"entitlements/"' not in stor
    assert "age_days           = var.results_ttl_days" in stor
    assert 'variable "results_ttl_days"' in vars_tf
    assert "default     = 30" in vars_tf
    assert "    state = {" in stor
    assert 'google_storage_bucket.ciphertext["bundles"].name' in sched and 'google_storage_bucket.ciphertext["results"].name' in sched
    assert 'ciphertext["state"]' not in sched and "TL_STATE_BUCKET" not in sched


def test_state_bucket_is_kept_for_a_later_removal_not_destroyed_by_this_change() -> None:
    """The old scheduler's state bucket stays (no data is destroyed on apply); only the service stops using it."""
    stor_raw = (STACK_DIR / "storage.tf").read_text(encoding="utf-8")
    stor = _strip_comments(stor_raw)
    assert "    state = {" in stor
    assert "for_each                    = local.ciphertext_buckets" in stor
    assert 'variable "state_metadata_ttl_days"' in _strip_comments((STACK_DIR / "variables.tf").read_text(encoding="utf-8"))
    assert "LEGACY" in stor_raw and "Remove it" in stor_raw  # the note that says why and when it goes


def test_warm_pool_scheduler_variables_and_env_wiring() -> None:
    """Sharing, fleet and timing variables exist with the scheduler's own defaults and are wired to their environment names."""
    sched = _strip_comments((STACK_DIR / "scheduler.tf").read_text(encoding="utf-8"))
    vars_tf = _strip_comments((STACK_DIR / "variables.tf").read_text(encoding="utf-8"))
    for var_name, env_name in (
        ("rolling_sharing", "TL_ROLLING_SHARING"),
        ("slots_per_worker", "TL_SLOTS_PER_WORKER"),
        ("members_per_generation", "TL_MEMBERS_PER_GENERATION"),
        ("max_workers", "TL_MAX_WORKERS"),
        ("max_run_seconds", "TL_WORKER_MAX_RUN_SECONDS"),
        ("worker_idle_timeout_seconds", "TL_WORKER_IDLE_TIMEOUT_SECONDS"),
        ("worker_drain_headroom_seconds", "TL_WORKER_DRAIN_HEADROOM_SECONDS"),
        ("worker_admission_window_seconds", "TL_WORKER_ADMISSION_WINDOW_SECONDS"),
        ("worker_heartbeat_timeout_seconds", "TL_WORKER_HEARTBEAT_TIMEOUT_SECONDS"),
    ):
        assert f'variable "{var_name}"' in vars_tf
        assert f'name  = "{env_name}"' in sched, env_name
        assert f"var.{var_name}" in sched.split(f'name  = "{env_name}"', 1)[1].split("}", 1)[0], env_name

    # Standard sharing, one worker and the consent ceiling by default (a future solo offering is configuration, not code).
    assert _default_literal(_variable_block(vars_tf, "rolling_sharing")) == "false"
    assert _default_number(_variable_block(vars_tf, "slots_per_worker")) == 4
    assert _default_number(_variable_block(vars_tf, "members_per_generation")) == 0
    assert _default_number(_variable_block(vars_tf, "max_workers")) == 1
    assert "var.slots_per_worker >= 1 && var.slots_per_worker <= 4" in vars_tf
    assert "!var.rolling_sharing || var.slots_per_worker == 4" in sched
    assert 'value = var.rolling_sharing ? "1" : "0"' in sched
    # Refused until the broker and worker entry points can run the rolling mode; the scheduler alone cannot.
    assert re.search(r"condition\s+= !var\.rolling_sharing\n", _variable_block(vars_tf, "rolling_sharing"))


def test_the_update_settings_are_set_only_while_updates_are_on() -> None:
    sched = _strip_comments((STACK_DIR / "scheduler.tf").read_text(encoding="utf-8"))
    for env_name in ("TL_UPDATE_WEEKDAYS", "TL_UPDATE_HOUR_UTC", "TL_MAX_QUEUED_UPDATES"):
        block = sched.split(f'name  = "{env_name}"', 1)[0].rsplit('dynamic "env" {', 1)[1]
        assert 'for_each = var.update_weekdays == "" ? [] : [1]' in block, env_name
    assert "value = tostring(var.max_queued_updates)" in sched


def test_zones_and_templates_reach_the_scheduler_as_comma_lists() -> None:
    sched = _strip_comments((STACK_DIR / "scheduler.tf").read_text(encoding="utf-8"))
    assert 'name  = "TL_GPU_ZONES"\n        value = join(",", var.gpu_zones)' in sched
    assert 'name  = "TL_INSTANCE_TEMPLATES"\n        value = join(",", local.instance_templates_by_zone)' in sched
    # zone=template_self_link, one per zone, from the per-region templates of h100_cc_template.tf
    assert 'for z in var.gpu_zones : "${z}=${google_compute_instance_template.h100_cc[substr(z, 0, length(z) - 2)].self_link}"' in sched
    assert "google_compute_instance_template.h100_cc[" in sched


def test_scheduler_environment_is_exactly_what_the_service_reads() -> None:
    """Every TL_ variable the service reads is set (or deliberately left unset); nothing else is set. The service is tee/scheduler/."""
    import re

    sched_dir = STACK_DIR.parents[3] / "scheduler"
    read = set()
    for name in ("config.py", "app.py"):
        read |= set(re.findall(r'"(TL_[A-Z0-9_]+)"', (sched_dir / name).read_text(encoding="utf-8")))
    assert {"TL_ROLLING_SHARING", "TL_BUNDLES_BUCKET", "TL_STATIC_CLIENT_TOKENS"} <= read  # the extraction found the settings
    set_by_terraform = set(re.findall(r'name\s+=\s+"(TL_[A-Z0-9_]+)"', _strip_comments((STACK_DIR / "scheduler.tf").read_text(encoding="utf-8"))))
    unset_on_purpose = {"TL_KEY_BROKER_RELAY_TOKEN"}  # see the trust-boundary comment in scheduler.tf
    assert set_by_terraform == read - unset_on_purpose, (sorted(set_by_terraform - read), sorted(read - unset_on_purpose - set_by_terraform))


def _load_scheduler_settings() -> type:
    import importlib.util
    import sys

    path = STACK_DIR.parents[3] / "scheduler" / "config.py"
    spec = importlib.util.spec_from_file_location("tee_gen_stack_test_scheduler_config", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses resolve their module by name
    try:
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop(spec.name, None)
    return module.Settings


def test_variable_defaults_match_the_services_own_defaults() -> None:
    """The scheduler's defaults and the stack's defaults are one set of numbers (they were compared by the old test_worker_pool.py)."""
    s = _load_scheduler_settings()()
    vars_tf = _strip_comments((STACK_DIR / "variables.tf").read_text(encoding="utf-8"))
    pairs = {
        "slots_per_worker": s.slots_per_worker,
        "members_per_generation": s.members_per_generation,
        "max_workers": s.max_workers,
        "max_run_seconds": s.worker_max_run_seconds,
        "worker_drain_headroom_seconds": s.worker_drain_headroom_seconds,
        "worker_admission_window_seconds": s.worker_admission_window_seconds,
        "worker_idle_timeout_seconds": s.worker_idle_timeout_seconds,
        "worker_heartbeat_timeout_seconds": s.worker_heartbeat_timeout_seconds,
        "max_active_jobs_per_account": s.max_active_jobs_per_account,
        "max_jobs_per_account_per_day": s.max_jobs_per_account_per_day,
        "max_queued_jobs": s.max_queued_jobs,
        "max_queued_updates": s.max_queued_updates,
        "max_result_bytes": s.max_result_bytes,
    }
    for name, expected in pairs.items():
        assert _default_number(_variable_block(vars_tf, name)) == expected, name
    assert (s.rolling is False) and _default_literal(_variable_block(vars_tf, "rolling_sharing")) == "false"
    assert s.max_result_bytes == 512 * 1024 * 1024
    assert s.vm_name_prefix == "tl-teegen-pool-"  # the beta's VM watch and teardown match this prefix


def test_firestore_state_database_and_scheduler_access() -> None:
    fs = _strip_comments((STACK_DIR / "firestore.tf").read_text(encoding="utf-8"))
    main_tf = _strip_comments((STACK_DIR / "main.tf").read_text(encoding="utf-8"))
    sched = _strip_comments((STACK_DIR / "scheduler.tf").read_text(encoding="utf-8"))
    vars_tf = _strip_comments((STACK_DIR / "variables.tf").read_text(encoding="utf-8"))

    assert '"firestore.googleapis.com"' in main_tf
    assert 'resource "google_firestore_database" "scheduler"' in fs
    assert 'type        = "FIRESTORE_NATIVE"' in fs
    assert "name        = var.firestore_database_id" in fs
    assert "location_id = var.region" in fs
    assert "depends_on = [google_project_service.apis]" in fs
    # delete protection is the production default; the beta turns it off through one variable
    assert 'var.firestore_deletion_protection ? "DELETE_PROTECTION_ENABLED" : "DELETE_PROTECTION_DISABLED"' in fs
    assert 'var.firestore_deletion_protection ? "ABANDON" : "DELETE"' in fs
    assert _default_literal(_variable_block(vars_tf, "firestore_deletion_protection")) == "true"
    # least privilege: documents only, on the scheduler's own service account
    assert 'resource "google_project_iam_member" "scheduler_firestore_user"' in fs
    assert 'role    = "roles/datastore.user"' in fs
    assert 'member  = "serviceAccount:${google_service_account.teegen_scheduler.email}"' in fs
    assert "datastore.owner" not in fs and "roles/owner" not in fs
    # the service learns the database and the collection prefix
    assert 'name  = "TL_FIRESTORE_DATABASE"\n        value = google_firestore_database.scheduler.name' in sched
    assert 'name  = "TL_FIRESTORE_PREFIX"\n        value = var.firestore_collection_prefix' in sched
    assert 'default     = "tl-teegen-scheduler"' in _variable_block(vars_tf, "firestore_database_id")
    assert 'default     = "rs_"' in _variable_block(vars_tf, "firestore_collection_prefix")
    assert "terraform_data.scheduler_access_wait" in sched.split("depends_on", 1)[1]
    # a project role, so only the condition keeps it to the scheduler's own database
    assert 'expression  = "resource.name == \\"projects/${var.project_id}/databases/${google_firestore_database.scheduler.name}\\""' in fs


def test_the_operator_token_is_a_secret_only_the_scheduler_reads() -> None:
    """A plain setting of the service would be readable by anyone who may view it, and be in every plan and the state."""
    tf = {p.name: _strip_comments(p.read_text(encoding="utf-8")) for p in STACK_DIR.glob("*.tf")}
    sec, sched = tf["secrets.tf"], tf["scheduler.tf"]
    env = sched.split('name = "TL_SCHEDULER_OPERATOR_TOKEN"', 1)[1].split("env {", 1)[0]
    assert "secret  = google_secret_manager_secret.operator_token.secret_id" in env
    assert "version = google_secret_manager_secret_version.operator_token.version" in env  # one version, so a new token makes a new revision
    # The value itself appears only as the write-only argument, and the variable never reaches a plan or the state.
    uses = [line.strip() for name, text in tf.items() for line in text.splitlines() if "var.scheduler_operator_token" in line and "condition " not in line]
    assert uses == ["secret_data_wo         = var.scheduler_operator_token", "secret_data_wo_version = var.scheduler_operator_token_version"]
    token = _variable_block(tf["variables.tf"], "scheduler_operator_token")
    assert "ephemeral   = true" in token and "sensitive   = true" in token
    assert '"secretmanager.googleapis.com"' in tf["main.tf"] and 'required_version = ">= 1.11, < 2.0"' in tf["main.tf"]
    assert sec.count("google_secret_manager_secret_iam_member") == 2 and 'role      = "roles/secretmanager.secretAccessor"' in sec
    assert 'member    = "serviceAccount:${google_service_account.teegen_scheduler.email}"' in sec
    # The service waits until the new grants work, or an apply could stop half done.
    wait = sec.split('resource "terraform_data" "scheduler_access_wait"', 1)[1]
    assert "scheduler_operator_token.id" in wait and "scheduler_firestore_user.id" in wait and "sleep 420" in wait
    assert "google_project_iam_member.scheduler_compute.id" in wait and "create_before_destroy = true" in wait
    # A rotated-out token version can be enabled again for a rollback.
    version = sec.split('resource "google_secret_manager_secret_version" "operator_token"', 1)[1].split("\n}\n", 1)[0]
    assert 'deletion_policy = "DISABLE"' in version and "create_before_destroy = true" in version


def test_tick_job_replaces_the_batch_retry_cron() -> None:
    sched = _strip_comments((STACK_DIR / "scheduler.tf").read_text(encoding="utf-8"))
    vars_tf = _strip_comments((STACK_DIR / "variables.tf").read_text(encoding="utf-8"))
    assert "batches/flush" not in sched and "retry_batches" not in sched and "tl-teegen-batch-retry" not in sched
    job = sched.split('resource "google_cloud_scheduler_job" "tick"', 1)[1]
    assert "count       = var.enable_tick_cron ? 1 : 0" in job
    assert 'name        = "tl-teegen-tick"' in job
    assert "schedule    = var.tick_cron_schedule" in job
    assert 'http_method = "POST"' in job
    assert 'uri         = "${trimsuffix(local.resolved_scheduler_base_url, "/")}/v1/teegen/tick"' in job
    # OIDC from the dedicated cron service account, audience = the scheduler base URL (the only one the service accepts)
    assert "service_account_email = google_service_account.teegen_cron.email" in job
    assert 'audience              = trimsuffix(local.resolved_scheduler_base_url, "/")' in job
    assert "body" not in job and "Authorization" not in job
    assert "google_cloud_run_v2_service_iam_member.cron_invoker" in job
    assert 'attempt_deadline = "300s"' in job  # as long as the service's request timeout
    # every minute, on by default
    assert _default_literal(_variable_block(vars_tf, "enable_tick_cron")) == "true"
    assert 'default     = "* * * * *"' in _variable_block(vars_tf, "tick_cron_schedule")
    assert 'variable "enable_retry_cron"' not in vars_tf and 'variable "retry_cron_schedule"' not in vars_tf


# ---- the pool rule: ceiling, headroom, admission window ----------------------------------------------


def _variable_block(vars_tf: str, name: str) -> str:
    return vars_tf.split(f'variable "{name}"', 1)[1].split("\nvariable ", 1)[0]


def _default_number(block: str) -> int:
    import re

    m = re.search(r"^\s*default\s*=\s*(\d+)\s*$", block, re.MULTILINE)
    assert m is not None, block
    return int(m.group(1))


def test_pool_rule_defaults_validations_and_wiring() -> None:
    vars_tf = _strip_comments((STACK_DIR / "variables.tf").read_text(encoding="utf-8"))
    sched = _strip_comments((STACK_DIR / "scheduler.tf").read_text(encoding="utf-8"))

    max_run = _variable_block(vars_tf, "max_run_seconds")
    headroom = _variable_block(vars_tf, "worker_drain_headroom_seconds")
    window = _variable_block(vars_tf, "worker_admission_window_seconds")
    idle = _variable_block(vars_tf, "worker_idle_timeout_seconds")

    # Ceiling: 24 h by default; Google allows a flex-start VM up to 7 days (604800 s).
    assert _default_number(max_run) == 86400
    assert "var.max_run_seconds >= 300 && var.max_run_seconds <= 604800" in max_run
    assert "between 300 and 604800" in max_run

    # Headroom: a VM takes a new job only if it has this much life left. 6 h; at most max_run_seconds - 3600.
    assert _default_number(headroom) == 21600
    assert "var.worker_drain_headroom_seconds >= 600" in headroom
    assert "var.worker_drain_headroom_seconds <= var.max_run_seconds - 3600" in headroom

    # Admission window: keep accepting new people 3.5 h after the latest one joined; 600..86400.
    assert _default_number(window) == 12600
    assert "var.worker_admission_window_seconds >= 600 && var.worker_admission_window_seconds <= 86400" in window
    assert "between 600 and 86400" in window
    assert 'name  = "TL_WORKER_ADMISSION_WINDOW_SECONDS"' in sched
    assert "tostring(var.worker_admission_window_seconds)" in sched

    # Idle shutdown is unchanged: 15 minutes after the machine went idle.
    assert _default_number(idle) == 900

    # The pool is the only mode now, so the headroom must always leave an admission window (the service refuses it too).
    assert "var.worker_drain_headroom_seconds + 3600 <= var.max_run_seconds" in sched
    assert "worker_pool_mode" not in sched and "worker_pool_mode" not in vars_tf
    assert "worker_drain_headroom_seconds + 3600 must not exceed max_run_seconds" in sched


def test_pool_rule_precondition_sits_in_the_scheduler_lifecycle_block() -> None:
    sched = _strip_comments((STACK_DIR / "scheduler.tf").read_text(encoding="utf-8"))
    lifecycle = sched.split("lifecycle {", 1)[1]
    assert "worker_drain_headroom_seconds + 3600 <= var.max_run_seconds" in lifecycle
    # The instance template takes its VM ceiling from the same variable as the scheduler's TL_WORKER_MAX_RUN_SECONDS.
    tpl = _strip_comments((STACK_DIR / "h100_cc_template.tf").read_text(encoding="utf-8"))
    assert "seconds = var.max_run_seconds" in tpl


def test_a_scheduler_revision_that_is_not_ready_stops_terraform() -> None:
    """Terraform records a revision Cloud Run refused; the next plan would only remove what the serving revision still uses."""
    lifecycle = _strip_comments((STACK_DIR / "scheduler.tf").read_text(encoding="utf-8")).split("lifecycle {", 1)[1]
    check = lifecycle.split("postcondition {", 1)[1].split("}", 1)[0]
    assert 'try(self.terminal_condition[0].state, "") == "CONDITION_SUCCEEDED"' in check


# ---- beta (non-production) switches: each defaults to what production runs today ---------------------------------


def _default_literal(block: str) -> str:
    import re

    m = re.search(r"^\s*default\s*=\s*(\S+)\s*$", block, re.MULTILINE)
    assert m is not None, block
    return m.group(1)


def test_beta_switches_default_to_the_production_values() -> None:
    vars_tf = _strip_comments((STACK_DIR / "variables.tf").read_text(encoding="utf-8"))
    safe_defaults = {
        # An attribute the stack never set before. true is the Cloud Run provider's own default, so a plan shows no diff.
        "cloud_run_deletion_protection": "true",
        # Buckets were force_destroy = false.
        "bucket_force_destroy": "false",
        # The client JWT precondition was always enforced.
        "require_client_jwt": "true",
        # TL_ALLOW_STATIC_CLIENT_TOKENS_DEV is never set in production.
        "allow_static_client_tokens_dev": "false",
        # The Firestore database: production keeps delete protection on.
        "firestore_deletion_protection": "true",
    }
    for name, expected in safe_defaults.items():
        block = _variable_block(vars_tf, name)
        assert 'type        = bool' in block, name
        assert _default_literal(block) == expected, name


def test_beta_switches_are_wired_to_the_resources_they_name() -> None:
    sched = _strip_comments((STACK_DIR / "scheduler.tf").read_text(encoding="utf-8"))
    storage = _strip_comments((STACK_DIR / "storage.tf").read_text(encoding="utf-8"))
    assert "force_destroy               = var.bucket_force_destroy" in storage
    assert "force_destroy               = false" not in storage
    service = sched.split('resource "google_cloud_run_v2_service" "scheduler"', 1)[1].split("\nresource ", 1)[0]
    assert "deletion_protection = var.cloud_run_deletion_protection" in service
    # The dev token opt-in and the tokens themselves are env vars that exist only when the switch is on.
    for env_name in ("TL_ALLOW_STATIC_CLIENT_TOKENS_DEV", "TL_STATIC_CLIENT_TOKENS"):
        assert f'name  = "{env_name}"' in service
        off = service.split(f'name  = "{env_name}"', 1)[0].rsplit("dynamic", 1)[1]
        assert "for_each = var.allow_static_client_tokens_dev ? [1] : []" in off, env_name
    assert 'name  = "TL_ALLOW_STATIC_CLIENT_TOKENS_DEV"\n          value = "1"' in service
    assert "value = var.static_client_tokens" in service
    # The database and the tokens: the stack tells the Firestore delete protection from the beta.
    fs = _strip_comments((STACK_DIR / "firestore.tf").read_text(encoding="utf-8"))
    assert "var.firestore_deletion_protection" in fs
    vars_tf = _strip_comments((STACK_DIR / "variables.tf").read_text(encoding="utf-8"))
    tokens = _variable_block(vars_tf, "static_client_tokens")
    assert "sensitive   = true" in tokens and 'default     = ""' in tokens
    assert 'variable "scheduler_bearer_token"' not in vars_tf


def test_client_jwt_precondition_only_yields_to_its_switch() -> None:
    sched = _strip_comments((STACK_DIR / "scheduler.tf").read_text(encoding="utf-8"))
    lifecycle = sched.split("lifecycle {", 1)[1]
    assert (
        '!var.require_client_jwt || (var.client_jwks_url != "" && var.client_jwt_issuer != "" && var.client_jwt_audience != "")'
        in lifecycle
    )
    assert "must all be set in production." in lifecycle
    # Static client tokens (beta only) are refused unless the explicit dev switch is on, and the switch needs tokens of the right shape.
    assert 'var.static_client_tokens == "" || var.allow_static_client_tokens_dev' in lifecycle
    assert '!var.allow_static_client_tokens_dev || can(regex("^[^=,]+=[^=,]+(,[^=,]+=[^=,]+)*$", var.static_client_tokens))' in lifecycle
    assert "static_client_tokens is accepted only with allow_static_client_tokens_dev = true" in lifecycle
    # With the JWT requirement off, static tokens must be the credential that replaces it: never a service nobody can call.
    assert "var.require_client_jwt || var.allow_static_client_tokens_dev" in lifecycle
    # Production authentication is hosted JWTs: the JWT settings are always passed on, the dev tokens never are.
    assert 'name  = "TL_CLIENT_JWKS_URL"' in sched and 'name  = "TL_CLIENT_JWT_ISSUER"' in sched and 'name  = "TL_CLIENT_JWT_AUDIENCE"' in sched


def test_the_scheduler_may_only_create_read_and_delete_its_own_vms() -> None:
    """The scheduler is untrusted: no predefined compute role, nothing that copies a disk, and only pool workers in reach."""
    sched = _strip_comments((STACK_DIR / "scheduler.tf").read_text(encoding="utf-8"))
    assert "roles/compute." not in _all_tf()
    role = sched.split('resource "google_project_iam_custom_role" "scheduler_compute"', 1)[1].split("\n}\n", 1)[0]
    granted = set(re.findall(r'"(compute\.[A-Za-z.]+)"', role))
    assert granted == {
        "compute.disks.create", "compute.instanceTemplates.get", "compute.instanceTemplates.useReadOnly", "compute.instances.create",
        "compute.instances.delete", "compute.instances.get", "compute.instances.setLabels", "compute.instances.setMetadata",
        "compute.instances.setServiceAccount", "compute.subnetworks.use", "compute.zoneOperations.get"}
    binding = sched.split('resource "google_project_iam_member" "scheduler_compute"', 1)[1].split("\n}\n", 1)[0]
    from scheduler.config import Settings
    for kind in ("instances", "disks"):
        assert f'extract(\\"/{kind}/{{name}}\\").startsWith(\\"{Settings.vm_name_prefix}\\")' in binding, kind
    assert binding.count("startsWith(") == 2
    assert "create_before_destroy = true" in binding  # a changed condition never leaves the scheduler without its grant
    assert 'for s in google_compute_subnetwork.worker : "resource.name.extract(\\"/subnetworks/{name}\\") == \\"${s.name}\\""' in binding
    # nothing of the key broker's may fall under the prefix
    broker_names = re.findall(r'"(tl-teegen-[a-z-]*)', "".join(p.read_text(encoding="utf-8") for p in (STACK_DIR.parent / "key_broker").glob("*.tf")))
    assert broker_names and not [n for n in broker_names if n.startswith(Settings.vm_name_prefix)]


def test_firestore_documents_expire_except_the_fleet_record() -> None:
    from scheduler.store import COLLECTIONS, TTL_FIELD
    ttl = _strip_comments((STACK_DIR / "firestore.tf").read_text(encoding="utf-8")).split('"google_firestore_field" "ttl"', 1)[1]
    listed = re.search(r"toset\(\[(.*?)\]\)", ttl).group(1)
    assert {c.strip(' "') for c in listed.split(",")} == set(COLLECTIONS) - {"fleet"}
    assert f'field      = "{TTL_FIELD}"' in ttl and "ttl_config {}" in ttl


def test_scheduler_and_broker_images_install_only_hash_locked_packages() -> None:
    root = STACK_DIR.parents[4]
    for dockerfile, folder in (("tee/scheduler/Dockerfile", "scheduler"), ("tee/infra/gcp/images/Dockerfile.key-broker", "key_broker")):
        code = _strip_comments((root / dockerfile).read_text(encoding="utf-8"))
        installs = re.findall(r"pip install[^\n]*", code)
        assert installs and all("--require-hashes --no-deps --only-binary=:all:" in i for i in installs), (dockerfile, installs)
        assert f"COPY tee/{folder}/requirements.lock " in code
        lock = (root / f"tee/{folder}/requirements.lock").read_text(encoding="utf-8")
        locked = set(re.findall(r"^([a-z0-9][a-z0-9._-]*)(?:\[[^\]]*\])?==", lock, re.M))
        wanted = {re.split(r"[\[<>=]", line, maxsplit=1)[0].lower() for line in
                  (root / f"tee/{folder}/requirements.txt").read_text(encoding="utf-8").splitlines() if line and not line.startswith("#")}
        assert wanted <= locked, wanted - locked
