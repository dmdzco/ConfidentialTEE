"""Static security invariant tests for the CPU-TDX Key-Broker Terraform stack & Dockerfile."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

STACK_DIR = Path(__file__).resolve().parents[1]
IMAGES_DIR = STACK_DIR.parents[1] / "images"


def _strip_comments(text: str) -> str:
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


def _all_tf() -> str:
    return "\n".join(
        _strip_comments(p.read_text(encoding="utf-8")) for p in sorted(STACK_DIR.glob("*.tf"))
    )


def test_required_files_present() -> None:
    expected = {"main.tf", "variables.tf", "network.tf", "broker_vm.tf", "outputs.tf", "README.md"}
    assert expected.issubset({p.name for p in STACK_DIR.iterdir()})


def test_tdx_cpu_broker_vm_and_zero_kms() -> None:
    tf = _all_tf()
    assert "google_kms_" not in tf
    assert "access_config" not in tf
    assert 'default     = "c3-standard-4"' in tf
    assert 'confidential_instance_type = "TDX"' in tf
    assert 'tee-restart-policy           = "Always"' in tf
    assert 'tee-container-log-redirect   = "false"' in tf
    assert 'tee-monitoring-memory-enable = "false"' in tf
    assert '"tl-cs-min-version"      = "261100"' in tf


@pytest.mark.skipif(shutil.which("terraform") is None, reason="terraform is not installed")
def test_stack_is_terraform_fmt_clean() -> None:
    res = subprocess.run(["terraform", f"-chdir={STACK_DIR}", "fmt", "-check", "-diff"], capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"terraform fmt failed:\n{res.stdout}\n{res.stderr}"


def test_key_broker_network_isolation() -> None:
    net = _strip_comments((STACK_DIR / "network.tf").read_text(encoding="utf-8"))
    assert 'name                    = "tl-broker-deny-egress"' in net
    assert 'name                    = "tl-broker-google-apis"' in net
    assert 'destination_ranges      = ["199.36.153.8/30"]' in net
    assert 'name                    = "tl-broker-deny-ingress"' in net
    assert 'name                    = "tl-broker-allow-scheduler"' in net
    assert 'ports    = ["8443"]' in net
    # Zero 0.0.0.0/0 allow rules; only 2 deny rules reference 0.0.0.0/0 (egress + ingress).
    assert net.count('["0.0.0.0/0"]') == 2


def test_dockerfile_key_broker_invariants() -> None:
    df = (IMAGES_DIR / "Dockerfile.key-broker").read_text(encoding="utf-8")
    assert '"tee.launch_policy.allow_cmd_override"="false"' in df
    assert '"tee.launch_policy.allow_env_override"=""' in df
    assert '"tee.launch_policy.log_redirect"="never"' in df
    assert '"tee.launch_policy.monitoring_memory_allow"="never"' in df
    assert "EXPOSE 8443" in df
    assert "USER ${TL_RUN_AS}" in df
    assert 'ARG TL_BROKER_POOL_WORKER_DIGESTS=""' in df
    assert 'ARG TL_POOL_GENERATION_MAX_TENANTS=""' in df
    assert "TL_BROKER_POOL_WORKER_DIGESTS=${TL_BROKER_POOL_WORKER_DIGESTS}" in df
    assert "TL_POOL_GENERATION_MAX_TENANTS=${TL_POOL_GENERATION_MAX_TENANTS}" in df


def test_stack_creates_no_cron_job_and_the_flush_route_is_gone() -> None:
    """The scheduler has no flush route: the stack must not create a job that would only get 404s."""
    tf = _all_tf()
    assert "google_cloud_scheduler_job" not in tf
    assert "batches/flush" not in tf
    assert "oidc_token" not in tf
