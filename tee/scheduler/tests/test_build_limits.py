"""How often one account, and all of them together, may create and park builds. Before these limits one account with one queued
build could send refused grants without end: each one listed the build's files and went to the broker."""

# ruff: noqa: F811  (a test that takes an imported fixture names it again)
from __future__ import annotations

import json
import re
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from scheduler.app import create_app
from scheduler.broker import BrokerError
from scheduler.client_api import BUILD_LIMIT, INSTANCE_BUILD_LIMIT
from scheduler.config import STANDARD_GRANT_MODE
from scheduler.tests.test_launch_pause import _job, _upload
from scheduler.tests.test_routes import _attest, env, put  # noqa: F401  (env is a fixture)
from scheduler.tests.test_updates import _ack, _call, _new

LIMITED = (429, {"detail": "build_rate_limited"})
THREADLINE = Path(__file__).parents[3]


def _answers(env: Any, *broken: BrokerError) -> list[str]:
    """The broker takes every grant except "junk", after it has answered the first ones with ``broken``. Returns the calls it gets."""
    left, calls = list(broken), []

    def park(challenge_id: str, sealed: str, aad_json: str) -> dict[str, Any]:
        if sealed == "junk":
            raise BrokerError(400, "park grant HPKE decryption failed")
        calls.append(challenge_id)
        if left:
            raise left.pop(0)
        return _ack(env[1], json.loads(aad_json))
    env[1].park = park
    return calls


def _park(env: Any, jid: str, account: str = "A", sealed: str = "eA==") -> Any:
    aad = {"aad_version": "tl.park-aad/v2", "job_id": jid, "grant_id": f"g-{jid}", "tenant_id": account,
           "cobatch": {"mode": STANDARD_GRANT_MODE, "max_tenants": 4}}
    return _call(env[2], "POST", f"/jobs/{jid}/broker-park", account, json={
        "grant_id": f"g-{jid}", "challenge_id": "c", "sealed_grant_b64": sealed, "aad_json": json.dumps(aad)})


def _queued(env: Any, account: str = "A") -> str:
    jid = _job(env, account)
    assert _upload(env, jid, "b1", b"sealed", account) == 200
    return jid


def _use_up(env: Any, account: str, jid: str | None = None) -> int:
    """Create builds, or send junk grants for ``jid``, until the limit refuses one. Returns how many it did not refuse."""
    for sent in range(2 * BUILD_LIMIT[0]):
        r = _park(env, jid, account, "junk") if jid else _new(env[2], account, kind="build")
        if r.status_code == 429:
            return sent
    raise AssertionError("no limit")


def _multi_user_account(env: Any) -> Any:
    """The same deployment configured for a shared account with higher concurrency and daily caps."""
    old = env[2].app.state.ctx
    app = create_app(replace(old.settings, max_active_jobs_per_account=8, max_jobs_per_account_per_day=50), store=old.store,
                     bundles=old.bundles, results=old.results, broker=old.broker, launcher=old.launcher,
                     client_verifier=old.client_verifier, worker_verifier=old.worker_verifier, clock=old.clock)
    return (env[0], env[1], TestClient(app), env[3])


def _count(target: Any, name: str) -> list[Any]:
    real, calls = getattr(target, name), []
    setattr(target, name, lambda *a, **kw: (calls.append(a), real(*a, **kw))[1])
    return calls


def test_refused_grants_do_not_reach_the_bucket_and_the_broker_without_end(env) -> None:
    clock = env[3]
    asked = _answers(env, *[BrokerError(400, "park grant HPKE decryption failed")] * 1000)
    jid, other = _queued(env), _queued(env, "B")
    listed = _count(env[2].app.state.ctx.bundles, "list_prefix")
    answers = [_park(env, jid, sealed="x" * 131072) for _ in range(160)]
    assert [r.status_code for r in answers] == [400] * 12 + [429] * 148
    assert ((r := answers[-1]).status_code, r.json()) == LIMITED and r.headers["retry-after"] == "30"
    assert len(asked) == len(listed) == 12
    assert _park(env, other, "B").status_code == 400  # nobody else is refused
    clock["now"] += 29
    assert _park(env, jid).headers["retry-after"] == "1"
    clock["now"] += 1
    assert [_park(env, jid).status_code for _ in range(2)] == [400, 429]


def test_the_answer_for_a_parked_build_is_not_limited(env) -> None:
    """The client may have lost the first one, and needs it to go on."""
    asked, jid = _answers(env), _queued(env)
    assert _use_up(env, "A", jid) == BUILD_LIMIT[0]
    env[3]["now"] += BUILD_LIMIT[1]
    first = _park(env, jid)  # with the last call it has
    assert first.status_code == 200
    assert all((r := _park(env, jid)).status_code == 200 and r.json() == first.json() for _ in range(40))
    assert len(asked) == 1


def test_creates_do_not_read_the_queue_without_end(env) -> None:
    """A create counts the waiting builds before it looks at the account, so a refused one costs as much."""
    _queued(env)
    read = _count(env[0], "query")
    answers = [_new(env[2], kind="build") for _ in range(50)]
    assert [r.status_code for r in answers] == [409] * 11 + [429] * 39 and (answers[-1].status_code, answers[-1].json()) == LIMITED
    assert len(read) == 11 * 4  # one for each status a waiting build may have


def test_an_update_that_comes_while_none_are_taken_does_not_read_the_queue(env) -> None:
    read = _count(env[0], "query")
    assert _new(env[2]).json() == {"detail": "updates_disabled"} and read == []


# What honest clients do at worst. None of them may be refused: a client retries a park up to three times within two seconds.

LOST = (BrokerError(504, "broker_timeout"), BrokerError(503, "broker_unavailable"))


def _retried_client(env: Any, account: str = "A") -> str:
    """One build whose grant arrives at the third and last try (e.g. tee_platform's Python client)."""
    _answers(env, *LOST)
    jid = _queued(env, account)
    assert [_park(env, jid, account).status_code for _ in range(3)] == [504, 503, 200]
    return jid


def test_four_builds_in_a_row_that_each_need_every_try_are_not_refused(env) -> None:
    for _ in range(4):  # each ends at once, and the person starts the next
        jid = _retried_client(env)
        put(env[0], "jobs", jid, {**env[0].get("jobs", jid), "status": "failed"})


def _press(env: Any, account: str = "A") -> bool:
    """One client attempt from attestation through its last park retry. After any refusal the person retries."""
    if _attest(env[2], account).status_code != 200 or (r := _new(env[2], account, kind="build")).status_code != 201:
        return False
    jid = r.json()["job_id"]
    assert _upload(env, jid, "b1", b"sealed", account) == 200
    for wait in (0.5, 1, 0):
        if _park(env, jid, account).status_code == 200:
            return True
        env[3]["now"] += wait
    return False


@pytest.mark.parametrize(("people", "every"), [(1, 5), (1, 10), (1, 20), (1, 30), (8, 10)])
def test_who_keeps_pressing_after_a_failed_build_gets_the_next_one_as_soon_as_there_is_room(env, people, every) -> None:
    """A build whose three parks failed keeps its place for ten minutes, and until then every press is a refused create. With one count
    for both, those used up the parks of the build after it, and that one then kept the place for the next ten minutes."""
    env = _multi_user_account(env) if people > 1 else env
    _answers(env, *[BrokerError(503, "broker_unavailable")] * 3 * people)
    start, waiting = env[3]["now"], people
    assert not any([_press(env) for _ in range(people)])
    while waiting and env[3]["now"] < start + 1200:
        env[3]["now"] += every
        waiting -= sum([_press(env) for _ in range(waiting)])
    assert not waiting and 600 <= env[3]["now"] - start <= 660


def test_a_mac_that_replaces_its_challenge_twice_and_loses_answers_is_not_refused(env) -> None:
    """BrokeredJobClient.swift: one park for each challenge, two replacements once the broker has signed that one is too old, and one
    more each time the app looks again."""
    expired = BrokerError(409, "challenge_expired", {"expired_challenge_proof": {}})
    _answers(env, expired, expired, *LOST * 6)
    jid = _queued(env)
    assert [_park(env, jid, sealed=s).status_code for s in ("a", "b")] == [409, 409]
    seen = []
    for _ in range(12):  # the person presses "Try again" every ten seconds while the broker is away
        env[3]["now"] += 10
        seen.append(_park(env, jid, sealed="c").status_code)
    assert seen == [504, 503] * 6
    env[3]["now"] += 10
    assert _park(env, jid, sealed="c").status_code == 200


def test_the_multi_user_account_is_not_refused(env) -> None:
    env = _multi_user_account(env)
    for _ in range(4):
        jobs = [_retried_client(env) for _ in range(8)]
        for jid in jobs:
            put(env[0], "jobs", jid, {**env[0].get("jobs", jid), "status": "failed"})


def test_twenty_accounts_that_use_up_their_calls_leave_room_for_everybody_else(env) -> None:
    _answers(env)
    evil = {f"evil{n}": _queued(env, f"evil{n}") for n in range(20)}

    def flood() -> int:
        return sum(_use_up(env, account) + _use_up(env, account, jid) for account, jid in evil.items())
    assert flood() == 20 * (2 * BUILD_LIMIT[0] - 1)  # the create of the build itself was one
    _answers(env, *LOST)
    jid = _queued(env)
    for status in (504, 503, 200):
        assert _park(env, jid).status_code == status
        env[3]["now"] += 1
        flood()
    for minute in range(10):  # and it stays so while they go on
        env[3]["now"] += 60
        flood()
        _retried_client(env, f"person{minute}")


def test_all_accounts_together_have_a_limit_for_parks_too(env) -> None:
    _answers(env)
    evil = {f"evil{n}": _queued(env, f"evil{n}") for n in range(26)}
    assert sum(_use_up(env, account, jid) for account, jid in evil.items()) == INSTANCE_BUILD_LIMIT[0] < 26 * BUILD_LIMIT[0]


def test_a_refusal_because_of_other_people_does_not_use_up_a_persons_own_calls(env) -> None:
    burst = INSTANCE_BUILD_LIMIT[0]
    for n in range(burst):
        assert _new(env[2], f"other{n}", kind="build").status_code != 429 or n >= 100  # 100 builds fill the queue
    answers = [_new(env[2], kind="build") for _ in range(2 * BUILD_LIMIT[0])]
    assert {(r.status_code, r.json()["detail"], r.headers["retry-after"]) for r in answers} == {(429, "build_rate_limited", "1")}
    env[3]["now"] += BUILD_LIMIT[0]
    answers = [_new(env[2], kind="build").json()["detail"] for _ in range(BUILD_LIMIT[0] + 1)]
    assert answers == ["queue_full"] * BUILD_LIMIT[0] + ["build_rate_limited"]


def test_the_limits_fit_the_clients_the_broker_and_the_number_of_instances() -> None:
    """If one of these numbers changes, the others must be looked at again."""
    mac = (THREADLINE / "macapp/Sources/ThreadlineTEECore/BrokeredJobClient.swift").read_text()
    challenges = 1 + int(re.search(r"maxChallengeReplacements = (\d+)", mac)[1])
    (burst, period), (all_burst, all_period) = BUILD_LIMIT, INSTANCE_BUILD_LIMIT
    assert burst >= 4 * challenges
    assert all_burst >= 20 * burst + 60 and 1 / all_period >= 2 * 20 / period  # twenty accounts at their limits
    stack = THREADLINE / "tee/infra/gcp/stacks/tee_gen"
    instances = int(re.search(r"max_instance_count\s*=\s*(\d+)", (stack / "scheduler.tf").read_text())[1])
    at_once = int(re.search(r'_request_concurrency" \{[^}]*?default\s*=\s*(\d+)', (stack / "variables.tf").read_text())[1])
    assert instances / all_period * 0.004 <= 0.1  # seconds of the broker's one process that parks can take in each second
    assert instances * at_once * 0.004 <= 1  # and how long a worker's call can wait behind all that are under way, whatever the burst
