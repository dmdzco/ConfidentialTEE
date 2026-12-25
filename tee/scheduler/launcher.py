"""Compute Engine launcher for pool-worker VMs.

Only ``reconcile`` creates or deletes VMs, and it names each VM before the call, so a lost reply is safe:
``create`` is idempotent by name and the caller re-checks with ``status``. Only a zone-confirmed stockout
or quota denial raises ``CapacityError``; every other failure leaves the outcome unknown.
"""

from __future__ import annotations

import logging
import re
import threading
from typing import Any, Protocol

from google.api_core import exceptions as gax

logger = logging.getLogger("scheduler.launcher")

_NAME_RE = re.compile(r"[a-z]([-a-z0-9]{0,61}[a-z0-9])?")  # RFC 1035, at most 63 characters
# Quota wordings differ between the REST error and the operation; an API rate limit must not match.
_CAPACITY_RE = re.compile(r"ZONE_RESOURCE_POOL_EXHAUSTED|STOCKOUT|QUOTA_?EXCEEDED|QUOTA '[^']*' EXCEEDED", re.I)
DELETE_WAIT_SECONDS = 30  # how long delete waits for the delete operation before checking the instance


class CapacityError(Exception):
    """The zone has no capacity (or no quota) for this VM, so no VM was created; try the next zone."""


class Launcher(Protocol):
    def create(self, name: str, zone: str, metadata: dict[str, str], labels: dict[str, str]) -> str | None:
        """Insert the VM unless one with this name already exists in the zone (None). Does not wait: returns the
        operation name for ``create_operation_error``."""

    def create_operation_error(self, operation: str, zone: str) -> str | None:
        """None until the insert operation has finished with an error; then ``"stockout"`` (no capacity or quota in
        the zone) or ``"failed"`` (anything else)."""

    def status(self, name: str, zone: str) -> str | None:
        """The instance status (``PROVISIONING``, ``RUNNING``, ``TERMINATED``...), or None if not found."""

    def delete(self, name: str, zone: str) -> bool:
        """Delete the VM if present; True only once a follow-up get confirms it is gone."""


def _is_not_found(exc: BaseException) -> bool:
    return isinstance(exc, gax.NotFound) or getattr(exc, "code", None) == 404


def _check_name(name: str) -> str:
    if not isinstance(name, str) or not _NAME_RE.fullmatch(name):
        raise ValueError(f"invalid instance name: {name!r}")
    return name


def _template_parts(template: Any) -> tuple[list[dict[str, str]], dict[str, str]]:
    props = getattr(template, "properties", None)
    items = getattr(getattr(props, "metadata", None), "items", None) or []
    metadata = [
        {"key": str(i.key), "value": str(i.value)}
        for i in items
        if getattr(i, "key", None) is not None and getattr(i, "value", None) is not None
    ]
    labels = {str(k): str(v) for k, v in dict(getattr(props, "labels", None) or {}).items()}
    return metadata, labels


class GceLauncher(Launcher):
    def __init__(
        self,
        project_id: str,
        templates: dict[str, str],
        *,
        instances_client: Any = None,
        templates_client: Any = None,
        operations_client: Any = None,
        flex_start_wait_seconds: int = 0,
    ) -> None:
        if flex_start_wait_seconds != 0 and not 90 <= flex_start_wait_seconds <= 7200:
            raise ValueError("flex_start_wait_seconds must be 0 or between 90 and 7200")
        self._project = project_id
        self._templates = dict(templates)  # zone -> instance template self link
        self._flex_wait = flex_start_wait_seconds
        self._instances_client = instances_client
        self._templates_client = templates_client
        self._operations_client = operations_client
        self._client_lock = threading.Lock()  # requests run in a thread pool: build each client once

    def _client(self, attr: str, class_name: str) -> Any:
        if getattr(self, attr) is None:
            with self._client_lock:
                if getattr(self, attr) is None:
                    from google.cloud import compute_v1

                    setattr(self, attr, getattr(compute_v1, class_name)())
        return getattr(self, attr)

    def _instances(self) -> Any:
        return self._client("_instances_client", "InstancesClient")

    def _template_client(self) -> Any:
        return self._client("_templates_client", "InstanceTemplatesClient")

    def _operations(self) -> Any:
        return self._client("_operations_client", "ZoneOperationsClient")

    def create(self, name: str, zone: str, metadata: dict[str, str], labels: dict[str, str]) -> str | None:
        _check_name(name)
        link = self._templates.get(zone)
        if not link:
            raise ValueError(f"no instance template configured for zone {zone!r}")
        template_name = link.rstrip("/").rsplit("/", 1)[-1]
        template = self._template_client().get(project=self._project, instance_template=template_name)
        base_items, base_labels = _template_parts(template)
        items = [i for i in base_items if i["key"] not in metadata]
        items.extend({"key": k, "value": v} for k, v in metadata.items())
        resource: dict[str, Any] = {
            "name": name,
            "metadata": {"items": items},
            "labels": {**base_labels, **labels},
        }
        if self._flex_wait > 0:
            resource["params"] = {"request_valid_for_duration": {"seconds": self._flex_wait}}
        try:
            # Not awaited: reconcile polls the operation for a stockout that only it reports.
            op = self._instances().insert(
                request={
                    "project": self._project,
                    "zone": zone,
                    "source_instance_template": link,
                    "instance_resource": resource,
                }
            )
        except gax.Conflict:  # REST maps 409 (alreadyExists) to Conflict; AlreadyExists is a subclass
            logger.info("launcher_create_exists name=%s zone=%s", name, zone)
            return None
        except Exception as exc:
            if _CAPACITY_RE.search(str(exc)):
                raise CapacityError(f"zone {zone} has no capacity for {name}") from exc
            raise  # timeouts and transport errors: the VM may exist, the caller re-checks with status()
        return str(op.name) if getattr(op, "name", None) else None

    def create_operation_error(self, operation: str, zone: str) -> str | None:
        op = self._operations().get(project=self._project, zone=zone, operation=operation)
        errors = list(getattr(getattr(op, "error", None), "errors", None) or [])
        if getattr(op.status, "name", "") != "DONE" or not errors:
            return None
        codes = ",".join(str(e.code) for e in errors if getattr(e, "code", None))
        if _CAPACITY_RE.search(" ".join(f"{getattr(e, 'code', '')} {getattr(e, 'message', '')}" for e in errors)):
            logger.warning("launcher_create_stockout zone=%s codes=%s", zone, codes)
            return "stockout"
        logger.error("launcher_create_failed zone=%s codes=%s", zone, codes)
        return "failed"

    def status(self, name: str, zone: str) -> str | None:
        _check_name(name)
        try:
            inst = self._instances().get(request={"project": self._project, "zone": zone, "instance": name})
        except Exception as exc:
            if _is_not_found(exc):
                return None
            raise
        return str(getattr(inst, "status", "") or "UNKNOWN").upper()

    def delete(self, name: str, zone: str) -> bool:
        _check_name(name)
        try:
            op = self._instances().delete(request={"project": self._project, "zone": zone, "instance": name})
            wait = getattr(op, "result", None)
            if callable(wait):
                wait(timeout=DELETE_WAIT_SECONDS)
        except Exception as exc:
            if not _is_not_found(exc):  # a failed or slow delete is judged by the get below
                logger.warning("launcher_delete_failed name=%s zone=%s %s", name, zone, type(exc).__name__)
        try:
            return self.status(name, zone) is None
        except Exception as exc:
            logger.warning("launcher_delete_unconfirmed name=%s zone=%s %s", name, zone, type(exc).__name__)
            return False
