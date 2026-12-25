"""Claim planner: FIFO admission, generation membership, drains."""

from __future__ import annotations

import pytest

from scheduler.config import ROLLING_GRANT_MODE, STANDARD_GRANT_MODE, Settings
from scheduler.planner import consent_cap, plan_claim

NOW = 1_000_000
STD = Settings()
ROLL = Settings(rolling=True)


def job(jid: str, tenant: str, *, mode: str = STANDARD_GRANT_MODE, cap: int = 4, parked: int = NOW - 60,
        ttl: int = 86400) -> dict:
    return {"job_id": jid, "tenant_id": tenant, "parked_at": parked,
            "park_ack": {"ack": {"cobatch": {"mode": mode, "max_tenants": cap}, "expires_in_seconds": ttl}}}


def worker(**kw) -> dict:
    base = {"state": "ready", "vm_deadline_unix": NOW + 80000, "capacity_slots": 4, "slots": {},
            "members": [], "closed": False, "cap": None, "last_admission_at": None, "idle_since": None}
    base.update(kw)
    return base


def slots(*tenants: str) -> dict:
    return {f"run-{t}": {"tenant_id": t} for t in tenants}


def test_four_people_fill_an_empty_worker_in_fifo_order() -> None:
    q = [job(f"j{i}", t) for i, t in enumerate("ABCDE")]
    plan = plan_claim(worker(), q, now=NOW, free_slots=4, settings=STD)
    assert plan.action == "claim" and plan.job_ids == ("j0", "j1", "j2", "j3") and not plan.close


def test_a_freed_slot_refills_from_the_same_four_people() -> None:
    plan = plan_claim(worker(slots=slots("B", "C", "D"), members=list("ABCD")), [job("a2", "A")],
                      now=NOW, free_slots=1, settings=STD)
    assert plan.action == "claim" and plan.job_ids == ("a2",)


def test_standard_sharing_holds_a_fifth_person_and_closes_the_generation() -> None:
    plan = plan_claim(worker(slots=slots("B", "C", "D"), members=list("ABCD")), [job("e", "E"), job("a2", "A")],
                      now=NOW, free_slots=1, settings=STD)
    assert plan.action == "wait" and plan.close and plan.reason == "generation_full"


def test_a_closed_generation_rolls_over_once_empty_and_admits_nobody_before() -> None:
    busy = plan_claim(worker(closed=True, slots=slots("D"), members=list("ABCD")), [job("e", "E")],
                      now=NOW, free_slots=3, settings=STD)
    assert busy.action == "wait"
    empty = plan_claim(worker(closed=True, members=list("ABCD")), [job("e", "E")], now=NOW, free_slots=4,
                       settings=STD)
    assert empty.action == "rollover"


def test_rolling_sharing_admits_e_into_a_freed_slot_while_b_to_d_run() -> None:
    q = [job("e", "E", mode=ROLLING_GRANT_MODE)]
    plan = plan_claim(worker(slots=slots("B", "C", "D"), members=list("ABCD")), q, now=NOW, free_slots=1,
                      settings=ROLL)
    assert plan.action == "claim" and plan.job_ids == ("e",)


def test_rolling_stops_at_sixteen_distinct_people() -> None:
    members = [f"t{i}" for i in range(16)]
    plan = plan_claim(worker(slots=slots("t13", "t14", "t15"), members=members),
                      [job("x", "new", mode=ROLLING_GRANT_MODE)], now=NOW, free_slots=1, settings=ROLL)
    assert plan.action == "wait" and plan.close


def test_the_other_sharing_mode_is_never_admitted() -> None:
    plan = plan_claim(worker(), [job("r", "R", mode=ROLLING_GRANT_MODE)], now=NOW, free_slots=4, settings=STD)
    assert plan.action == "wait" and plan.reason == "empty_queue"
    plan = plan_claim(worker(), [job("s", "S")], now=NOW, free_slots=4, settings=ROLL)
    assert plan.action == "wait"


def test_a_tighter_consent_lowers_the_generation_cap() -> None:
    q = [job("a", "A", cap=2), job("b", "B"), job("c", "C")]
    plan = plan_claim(worker(), q, now=NOW, free_slots=4, settings=STD)
    assert plan.job_ids == ("a", "b") and plan.cap == 2 and plan.close


def test_a_configured_member_limit_applies() -> None:
    plan = plan_claim(worker(), [job(f"j{t}", t) for t in "ABCD"], now=NOW, free_slots=4,
                      settings=Settings(members_per_generation=3))
    assert plan.job_ids == ("jA", "jB", "jC") and plan.close


def test_solo_settings_run_one_person_per_generation() -> None:
    solo = Settings(slots_per_worker=1, members_per_generation=1)
    plan = plan_claim(worker(capacity_slots=1), [job("a", "A"), job("b", "B")], now=NOW, free_slots=1,
                      settings=solo)
    assert plan.job_ids == ("a",)
    after = plan_claim(worker(capacity_slots=1, members=["A"]), [job("b", "B")], now=NOW, free_slots=1,
                       settings=solo)
    assert after.action == "rollover"


def test_free_slots_reported_by_the_worker_bound_the_claim() -> None:
    plan = plan_claim(worker(), [job(f"j{t}", t) for t in "AB"], now=NOW, free_slots=1, settings=STD)
    assert plan.job_ids == ("jA",)
    full = plan_claim(worker(slots=slots(*"ABCD"), members=list("ABCD")), [job("x", "A")], now=NOW,
                      free_slots=0, settings=STD)
    assert full.action == "wait" and full.reason == "no_free_slots"


def test_grants_near_expiry_are_not_claimed() -> None:
    q = [job("old", "A", parked=NOW - 86400 + 600)]
    assert plan_claim(worker(), q, now=NOW, free_slots=4, settings=STD).action == "wait"


@pytest.mark.parametrize("kw, reason", [
    ({"state": "draining", "drain_reason": "stale_epoch"}, "stale_epoch"),
    ({"vm_deadline_unix": NOW + 21600}, "vm_deadline_headroom"),
    ({"last_admission_at": NOW - 12600}, "admission_window_closed"),
])
def test_drain_conditions(kw, reason) -> None:
    plan = plan_claim(worker(**kw), [job("a", "A")], now=NOW, free_slots=4, settings=STD)
    assert plan.action == "drain" and plan.reason == reason


def test_an_idle_empty_worker_drains_after_the_idle_timeout() -> None:
    assert plan_claim(worker(idle_since=NOW - 899), [], now=NOW, free_slots=4, settings=STD).action == "wait"
    plan = plan_claim(worker(idle_since=NOW - 900), [], now=NOW, free_slots=4, settings=STD)
    assert plan.action == "drain" and plan.reason == "idle_timeout"


def test_rolling_requires_four_slots() -> None:
    with pytest.raises(ValueError):
        Settings(rolling=True, slots_per_worker=2).validate()


def test_a_consent_for_one_person_is_refused_where_people_share_a_model() -> None:
    assert consent_cap(job("a", "A", cap=1), STD) is None
    assert consent_cap(job("a", "A", cap=1, mode=ROLLING_GRANT_MODE), ROLL) is None
    assert consent_cap(job("a", "A", cap=2), STD) == 2
    assert consent_cap(job("a", "A", cap=1), Settings(slots_per_worker=1, members_per_generation=1)) == 1


@pytest.mark.parametrize("kw", [{}, {"vm_deadline_unix": NOW + 60}, {"last_admission_at": NOW - 12600}])
def test_a_leaving_worker_waits_and_is_never_drained_for_it(kw) -> None:
    plan = plan_claim(worker(leaving=True, **kw), [job("a", "A")], now=NOW, free_slots=4, settings=STD)
    assert (plan.action, plan.reason, plan.close) == ("wait", "worker_leaving", False)
