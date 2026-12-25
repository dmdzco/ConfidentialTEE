"""The model-server start-up budget leaves a wide margin over a cold boot, and the other limits agree with it."""
from __future__ import annotations

import pytest

from gen_perimeter import batch_supervisor as bs
from tee_platform.perimeter import supervisor as plat_supervisor
from tee_platform.perimeter import vllm as plat_vllm
from scheduler.config import Settings

COLD_BOOT_ALLOWANCE_SECONDS = 360.0
MARGIN = 2.0
SMOKE_AND_CACHE_PROBE_SECONDS = 120.0


def test_the_budget_is_twice_the_cold_boot_allowance():
    assert plat_supervisor.DEFAULT_VLLM_STARTUP_TIMEOUT_SECONDS == 720.0
    assert plat_supervisor.DEFAULT_VLLM_STARTUP_TIMEOUT_SECONDS >= MARGIN * COLD_BOOT_ALLOWANCE_SECONDS


def test_the_worker_and_the_platform_state_the_same_budget():
    assert bs.DEFAULT_VLLM_STARTUP_TIMEOUT_SECONDS == plat_supervisor.DEFAULT_VLLM_STARTUP_TIMEOUT_SECONDS


def test_the_platform_wait_default_is_the_same_number():
    import inspect

    assert inspect.signature(plat_vllm.wait_for_vllm_ready).parameters["timeout_s"].default == plat_supervisor.DEFAULT_VLLM_STARTUP_TIMEOUT_SECONDS


def test_a_second_attempt_starts_only_when_the_lease_left_covers_a_whole_budget_and_the_smoke():
    """With 600 s left a 720 s attempt could end past the reservation: the floor is the budget plus the smoke and cache proof."""
    assert bs.MIN_VLLM_RESTART_LEASE_REMAINING_SECONDS == plat_supervisor.DEFAULT_VLLM_STARTUP_TIMEOUT_SECONDS + SMOKE_AND_CACHE_PROBE_SECONDS == 840.0


def test_the_scheduler_waits_for_a_worker_to_register_for_at_least_the_whole_start_up_budget():
    """The scheduler reaps a VM that has not registered after ``worker_registration_timeout_seconds`` (scheduler/reconcile.py). That default must
    outlast a VM that boots, hashes the weights and takes both model-server attempts."""
    vm_cold_boot, weight_hash, attempts, margin = 800.0, 300.0, 2, 120.0   # allowances
    budget = vm_cold_boot + weight_hash + attempts * plat_supervisor.DEFAULT_VLLM_STARTUP_TIMEOUT_SECONDS + SMOKE_AND_CACHE_PROBE_SECONDS + margin
    assert budget == 2780.0
    assert Settings().worker_registration_timeout_seconds >= budget
