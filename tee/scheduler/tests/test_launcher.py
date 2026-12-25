"""GceLauncher against fake Compute clients: merging, idempotent create, capacity detection, confirmed delete."""

from __future__ import annotations

import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from typing import Any

import pytest
from google.api_core import exceptions as gax

from scheduler.launcher import CapacityError, GceLauncher

PROJECT = "proj-1"
ZONE = "us-central1-a"
LINK = "https://www.googleapis.com/compute/v1/projects/proj-1/global/instanceTemplates/tpl-a"
NAME = "tl-teegen-pool-w-0123456789abcdef"


class FakeOp:
    name = "op-1"

    def __init__(self, calls: list, error: Exception | None = None) -> None:
        self.calls, self.error = calls, error

    def result(self, timeout: float | None = None) -> None:
        self.calls.append(("op.result", timeout))
        if self.error:
            raise self.error


class FakeInstances:
    """``vms`` maps (zone, name) to a status. A delete removes the VM unless ``delete_keeps`` is set."""

    def __init__(self) -> None:
        self.calls: list[tuple] = []
        self.vms: dict[tuple[str, str], str] = {}
        self.insert_error: Exception | None = None
        self.delete_error: Exception | None = None
        self.op_error: Exception | None = None
        self.get_error: Exception | None = None
        self.delete_keeps = False

    def insert(self, request: dict[str, Any]) -> FakeOp:
        self.calls.append(("insert", request))
        if self.insert_error:
            raise self.insert_error
        return FakeOp(self.calls)  # waiting on this op would be recorded as ("op.result", ...)

    def get(self, request: dict[str, Any]) -> Any:
        self.calls.append(("get", request["zone"], request["instance"]))
        if self.get_error:
            raise self.get_error
        status = self.vms.get((request["zone"], request["instance"]))
        if status is None:
            raise gax.NotFound("instance not found")
        return SimpleNamespace(status=status)

    def delete(self, request: dict[str, Any]) -> FakeOp:
        self.calls.append(("delete", request["zone"], request["instance"]))
        if self.delete_error:
            raise self.delete_error
        if (request["zone"], request["instance"]) not in self.vms:
            raise gax.NotFound("instance not found")
        if not self.delete_keeps:
            del self.vms[(request["zone"], request["instance"])]
        return FakeOp(self.calls, self.op_error)

    def kinds(self) -> list[str]:
        return [c[0] for c in self.calls]


class FakeTemplates:
    def __init__(self, items: list[tuple[str, str]] = (), labels: dict[str, str] | None = None) -> None:
        self.calls: list[dict[str, str]] = []
        self.items, self.labels = list(items), labels or {}
        self.error: Exception | None = None

    def get(self, project: str, instance_template: str) -> Any:
        self.calls.append({"project": project, "instance_template": instance_template})
        if self.error:
            raise self.error
        meta = SimpleNamespace(items=[SimpleNamespace(key=k, value=v) for k, v in self.items])
        return SimpleNamespace(properties=SimpleNamespace(metadata=meta, labels=self.labels))


def make(items=(), labels=None, **kwargs) -> tuple[GceLauncher, FakeInstances, FakeTemplates]:
    inst, tpl = FakeInstances(), FakeTemplates(items, labels)
    launcher = GceLauncher(PROJECT, {ZONE: LINK, "us-east4-c": LINK.replace("tpl-a", "tpl-b")},
                           instances_client=inst, templates_client=tpl, **kwargs)
    return launcher, inst, tpl


def inserted(inst: FakeInstances) -> dict[str, Any]:
    [(_, request)] = [c for c in inst.calls if c[0] == "insert"]
    return request


# ---- create ---------------------------------------------------------------------------------------


def test_create_merges_template_metadata_and_labels_and_inserts_from_the_template() -> None:
    launcher, inst, tpl = make(
        items=[("tl-worker-id", "stale"), ("keep-me", "1"), ("tl-scheduler-url", "http://old"), ("other", "2")],
        labels={"env": "prod", "tl-role": "old-role", "team": "tee"},
    )
    given = {"tl-worker-id": "w-0123456789abcdef", "tl-worker-mode": "shared_pool", "tl-scheduler-url": "https://s"}
    assert launcher.create(NAME, ZONE, given, {"tl-role": "tee-gen-pool", "tl-disposable": "false"}) == "op-1"

    assert tpl.calls == [{"project": PROJECT, "instance_template": "tpl-a"}]
    request = inserted(inst)
    assert request["project"] == PROJECT
    assert request["zone"] == ZONE
    assert request["source_instance_template"] == LINK
    resource = request["instance_resource"]
    assert resource["name"] == NAME
    assert resource["metadata"]["items"] == [
        {"key": "keep-me", "value": "1"},
        {"key": "other", "value": "2"},
        {"key": "tl-worker-id", "value": "w-0123456789abcdef"},
        {"key": "tl-worker-mode", "value": "shared_pool"},
        {"key": "tl-scheduler-url", "value": "https://s"},
    ]
    assert resource["labels"] == {
        "env": "prod", "team": "tee", "tl-role": "tee-gen-pool", "tl-disposable": "false",
    }
    assert set(resource) == {"name", "metadata", "labels"}  # no params unless flex start is on


def test_create_uses_the_template_of_the_requested_zone() -> None:
    launcher, inst, tpl = make()
    launcher.create(NAME, "us-east4-c", {}, {})
    assert tpl.calls[0]["instance_template"] == "tpl-b"
    assert inserted(inst)["zone"] == "us-east4-c"
    assert inserted(inst)["source_instance_template"].endswith("/tpl-b")


def test_create_without_template_metadata_or_labels() -> None:
    launcher, inst, _ = make()
    launcher.create(NAME, ZONE, {"k": "v"}, {"l": "1"})
    resource = inserted(inst)["instance_resource"]
    assert resource["metadata"] == {"items": [{"key": "k", "value": "v"}]}
    assert resource["labels"] == {"l": "1"}


def test_create_does_not_wait_for_the_operation() -> None:
    launcher, inst, _ = make()
    launcher.create(NAME, ZONE, {}, {})
    assert inst.kinds() == ["insert"]  # no ("op.result", ...) and no get


def test_create_returns_the_operation_name_or_none_when_the_vm_already_exists() -> None:
    launcher, inst, _ = make()
    assert launcher.create(NAME, ZONE, {}, {}) == "op-1"
    inst.insert_error = gax.Conflict("already exists")
    assert launcher.create(NAME, ZONE, {}, {}) is None


@pytest.mark.parametrize(("status", "errors", "expected"), [
    ("RUNNING", [{"code": "QUOTA_EXCEEDED"}], None),
    ("DONE", [], None),
    ("DONE", [{"code": "ZONE_RESOURCE_POOL_EXHAUSTED"}], "stockout"),
    ("DONE", [{"code": "OTHER", "message": "Quota 'NVIDIA_H100_GPUS' exceeded.  Limit: 0.0"}], "stockout"),
    ("DONE", [{"code": "RESOURCE_NOT_FOUND", "message": "The resource was not found"}], "failed"),
])
def test_create_operation_error_tells_a_stockout_from_other_failures(status, errors, expected, caplog) -> None:
    from google.cloud import compute_v1 as c

    op = c.Operation(status=c.Operation.Status[status], error=c.Error(errors=[c.Errors(**e) for e in errors]))
    asked: list[dict[str, Any]] = []
    launcher, _, _ = make(operations_client=SimpleNamespace(get=lambda **k: asked.append(k) or op))
    assert launcher.create_operation_error("op-1", ZONE) == expected
    assert asked == [{"project": PROJECT, "zone": ZONE, "operation": "op-1"}]
    levels = {r.levelno for r in caplog.records}
    assert levels == {"stockout": {logging.WARNING}, "failed": {logging.ERROR}}.get(expected, set())


def test_create_operation_error_tolerates_an_operation_without_an_error() -> None:
    op = SimpleNamespace(status=SimpleNamespace(name="DONE"), error=None)
    launcher, _, _ = make(operations_client=SimpleNamespace(get=lambda **k: op))
    assert launcher.create_operation_error("op-1", ZONE) is None


@pytest.mark.parametrize(("method", "class_name"), [
    ("_instances", "InstancesClient"), ("_template_client", "InstanceTemplatesClient"),
    ("_operations", "ZoneOperationsClient")])
def test_concurrent_first_calls_build_one_client(monkeypatch, method: str, class_name: str) -> None:
    from google.cloud import compute_v1

    built: list[object] = []

    class Slow:
        def __init__(self) -> None:
            time.sleep(0.05)
            built.append(self)

    monkeypatch.setattr(compute_v1, class_name, Slow)
    launcher = GceLauncher(PROJECT, {ZONE: LINK})
    start = threading.Barrier(8)

    def first(_: int) -> object:
        start.wait()
        return getattr(launcher, method)()

    with ThreadPoolExecutor(8) as pool:
        got = list(pool.map(first, range(8)))
    assert len(built) == 1 and all(g is built[0] for g in got)


def test_flex_start_wait_sets_the_request_valid_duration() -> None:
    launcher, inst, _ = make(flex_start_wait_seconds=300)
    launcher.create(NAME, ZONE, {}, {})
    assert inserted(inst)["instance_resource"]["params"] == {"request_valid_for_duration": {"seconds": 300}}


@pytest.mark.parametrize("seconds", [1, 89, 7201, -5])
def test_flex_start_wait_outside_the_supported_range_is_refused(seconds) -> None:
    with pytest.raises(ValueError):
        make(flex_start_wait_seconds=seconds)


@pytest.mark.parametrize("seconds", [0, 90, 7200])
def test_flex_start_wait_at_the_edges_is_accepted(seconds) -> None:
    make(flex_start_wait_seconds=seconds)


def test_an_existing_instance_counts_as_created() -> None:
    for error in (gax.AlreadyExists("exists"), gax.Conflict("The resource already exists")):  # REST raises Conflict
        launcher, inst, _ = make()
        inst.insert_error = error
        assert launcher.create(NAME, ZONE, {}, {}) is None
        assert inst.kinds() == ["insert"]


@pytest.mark.parametrize(
    "error",
    [
        gax.ServiceUnavailable("Operation failed: ZONE_RESOURCE_POOL_EXHAUSTED: no a3-highgpu-1g in zone"),
        gax.Forbidden("Quota 'NVIDIA_H100_GPUS' exceeded. QUOTA_EXCEEDED"),
        gax.GoogleAPICallError("code: STOCKOUT"),
        gax.ServiceUnavailable("zone_resource_pool_exhausted"),  # case does not matter
        RuntimeError("wrapped: QUOTA_EXCEEDED"),
        gax.Forbidden("Quota 'PREEMPTIBLE_NVIDIA_H100_GPUS' exceeded.  Limit: 0.0 in region us-east5."),
        gax.Forbidden("quotaExceeded"),
    ],
)
def test_a_confirmed_stockout_or_quota_denial_raises_capacity_error(error) -> None:
    launcher, inst, _ = make()
    inst.insert_error = error
    with pytest.raises(CapacityError) as err:
        launcher.create(NAME, ZONE, {}, {})
    assert err.value.__cause__ is error
    assert inst.kinds() == ["insert"]


@pytest.mark.parametrize(
    "error",
    [
        gax.DeadlineExceeded("timed out"),
        gax.ServiceUnavailable("backend error"),
        gax.PermissionDenied("caller lacks compute.instances.create"),
        gax.BadRequest("invalid metadata"),
        ConnectionError("reset by peer"),
        RuntimeError("boom"),
    ],
)
def test_any_other_insert_error_propagates_unchanged(error) -> None:
    launcher, inst, _ = make()
    inst.insert_error = error
    with pytest.raises(type(error)) as err:
        launcher.create(NAME, ZONE, {}, {})
    assert err.value is error
    assert not isinstance(err.value, CapacityError)


def test_a_template_lookup_error_propagates_before_any_insert() -> None:
    launcher, inst, tpl = make()
    tpl.error = gax.ServiceUnavailable("templates down")
    with pytest.raises(gax.ServiceUnavailable):
        launcher.create(NAME, ZONE, {}, {})
    assert inst.calls == []


def test_a_zone_without_a_template_is_a_configuration_error() -> None:
    launcher, inst, tpl = make()
    with pytest.raises(ValueError, match="us-west1-b"):
        launcher.create(NAME, "us-west1-b", {}, {})
    assert inst.calls == [] and tpl.calls == []


BAD_NAMES = ["", "Upper", "1-starts-with-digit", "ends-with-dash-", "has_underscore", "a" * 64, "has space", "x\n"]


@pytest.mark.parametrize("name", BAD_NAMES)
def test_invalid_instance_names_are_refused_before_any_call(name) -> None:
    launcher, inst, tpl = make()
    for call in (
        lambda: launcher.create(name, ZONE, {}, {}),
        lambda: launcher.status(name, ZONE),
        lambda: launcher.delete(name, ZONE),
    ):
        with pytest.raises(ValueError):
            call()
    assert inst.calls == [] and tpl.calls == []


def test_valid_instance_names_include_the_63_character_limit() -> None:
    launcher, inst, _ = make()
    launcher.create("a" + "b" * 62, ZONE, {}, {})
    launcher.create("a", ZONE, {}, {})
    assert len([c for c in inst.calls if c[0] == "insert"]) == 2


# ---- status ---------------------------------------------------------------------------------------


def test_status_returns_the_instance_status_string() -> None:
    launcher, inst, _ = make()
    for status in ("PROVISIONING", "RUNNING", "STOPPING", "TERMINATED"):
        inst.vms[(ZONE, NAME)] = status
        assert launcher.status(NAME, ZONE) == status
    inst.vms[(ZONE, NAME)] = "running"
    assert launcher.status(NAME, ZONE) == "RUNNING"
    inst.vms[(ZONE, NAME)] = ""
    assert launcher.status(NAME, ZONE) == "UNKNOWN"


def test_status_is_none_when_not_found_and_is_per_zone() -> None:
    launcher, inst, _ = make()
    assert launcher.status(NAME, ZONE) is None
    inst.vms[("us-east4-c", NAME)] = "RUNNING"
    assert launcher.status(NAME, ZONE) is None
    assert launcher.status(NAME, "us-east4-c") == "RUNNING"


def test_status_treats_a_bare_404_code_as_not_found() -> None:
    launcher, inst, _ = make()
    error = Exception("gone")
    error.code = 404  # type: ignore[attr-defined]
    inst.get_error = error
    assert launcher.status(NAME, ZONE) is None


@pytest.mark.parametrize("error", [gax.ServiceUnavailable("down"), gax.PermissionDenied("no"), RuntimeError("x")])
def test_status_propagates_other_errors(error) -> None:
    launcher, inst, _ = make()
    inst.get_error = error
    with pytest.raises(type(error)):
        launcher.status(NAME, ZONE)


# ---- delete ---------------------------------------------------------------------------------------


def test_delete_returns_true_only_after_a_follow_up_get_is_404() -> None:
    launcher, inst, _ = make()
    inst.vms[(ZONE, NAME)] = "RUNNING"
    assert launcher.delete(NAME, ZONE) is True
    assert inst.kinds() == ["delete", "op.result", "get"]  # the confirming get comes last
    assert inst.calls[1] == ("op.result", 30)


def test_delete_returns_false_while_the_instance_is_still_there() -> None:
    launcher, inst, _ = make()
    inst.vms[(ZONE, NAME)] = "STOPPING"
    inst.delete_keeps = True
    assert launcher.delete(NAME, ZONE) is False
    assert inst.kinds()[-1] == "get"


def test_delete_of_an_absent_instance_tolerates_not_found() -> None:
    launcher, inst, _ = make()
    assert launcher.delete(NAME, ZONE) is True
    assert inst.kinds() == ["delete", "get"]


def test_delete_tolerates_not_found_raised_while_waiting_for_the_operation() -> None:
    launcher, inst, _ = make()
    inst.vms[(ZONE, NAME)] = "RUNNING"
    inst.op_error = gax.NotFound("operation target vanished")
    assert launcher.delete(NAME, ZONE) is True


@pytest.mark.parametrize("error", [gax.ServiceUnavailable("down"), gax.PermissionDenied("no"), TimeoutError()])
def test_a_failed_delete_is_judged_by_the_follow_up_get(error) -> None:
    launcher, inst, _ = make()
    inst.vms[(ZONE, NAME)] = "RUNNING"
    inst.delete_error = error
    assert launcher.delete(NAME, ZONE) is False  # still there: not confirmed, nothing raised
    assert inst.kinds() == ["delete", "get"]


def test_a_slow_delete_operation_that_still_ends_in_404_is_confirmed() -> None:
    launcher, inst, _ = make()
    inst.vms[(ZONE, NAME)] = "RUNNING"
    inst.op_error = TimeoutError("operation still running")
    assert launcher.delete(NAME, ZONE) is True  # the instance is gone by the time the get runs


@pytest.mark.parametrize("error", [gax.ServiceUnavailable("down"), RuntimeError("x")])
def test_delete_is_false_when_the_confirming_get_fails(error) -> None:
    launcher, inst, _ = make()
    inst.get_error = error
    assert launcher.delete(NAME, ZONE) is False


def test_delete_only_touches_the_named_zone() -> None:
    launcher, inst, _ = make()
    inst.vms[("us-east4-c", NAME)] = "RUNNING"
    assert launcher.delete(NAME, ZONE) is True
    assert inst.vms == {("us-east4-c", NAME): "RUNNING"}
