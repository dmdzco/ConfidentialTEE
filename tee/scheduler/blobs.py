"""Ciphertext objects (input bundles, result parts) in Cloud Storage, with an in-memory twin for tests.

The scheduler never sees plaintext. Every write is create-only (``if_generation_match=0``): an object, once
written, is never replaced, so a retried upload either finds identical bytes or fails loudly.
"""

from __future__ import annotations

import hashlib
import threading
from typing import Any, Protocol


class BlobExists(Exception):
    """An object already exists at that name."""


class Blobs(Protocol):
    def create(self, name: str, data: bytes) -> None: ...
    def read(self, name: str) -> bytes | None: ...
    def delete(self, name: str) -> None: ...  # this object only; one that is not there is no error
    def delete_prefix(self, prefix: str) -> int: ...
    def list_prefix(self, prefix: str) -> dict[str, int]: ...
    def same(self, name: str, data: bytes) -> bool: ...


class MemoryBlobs:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.objects: dict[str, bytes] = {}

    def create(self, name: str, data: bytes) -> None:
        with self._lock:
            if name in self.objects:
                raise BlobExists(name)
            self.objects[name] = bytes(data)

    def read(self, name: str) -> bytes | None:
        with self._lock:
            return self.objects.get(name)

    def delete(self, name: str) -> None:
        with self._lock:
            self.objects.pop(name, None)

    def delete_prefix(self, prefix: str) -> int:
        with self._lock:
            names = [n for n in self.objects if n.startswith(prefix)]
            for n in names:
                del self.objects[n]
            return len(names)

    def list_prefix(self, prefix: str) -> dict[str, int]:
        with self._lock:
            return {n: len(d) for n, d in self.objects.items() if n.startswith(prefix)}

    def same(self, name: str, data: bytes) -> bool:
        with self._lock:
            return self.objects.get(name) == data


class GcsBlobs:
    def __init__(self, bucket: Any) -> None:
        self._bucket = bucket

    def create(self, name: str, data: bytes) -> None:
        from google.api_core.exceptions import PreconditionFailed

        blob = self._bucket.blob(name)
        blob.metadata = {"sha256": hashlib.sha256(data).hexdigest()}  # part of the upload: no object is ever there without it
        try:
            blob.upload_from_string(data, content_type="application/octet-stream", if_generation_match=0)
        except PreconditionFailed as exc:
            raise BlobExists(name) from exc

    def read(self, name: str) -> bytes | None:
        from google.api_core.exceptions import NotFound

        try:
            return self._bucket.blob(name).download_as_bytes()
        except NotFound:
            return None

    def delete(self, name: str) -> None:
        self._bucket.delete_blobs([name], on_error=lambda _missing: None)

    def delete_prefix(self, prefix: str) -> int:
        blobs = list(self._bucket.list_blobs(prefix=prefix))
        self._bucket.delete_blobs(blobs, on_error=lambda _missing: None, preserve_generation=True)
        return len(blobs)

    def list_prefix(self, prefix: str) -> dict[str, int]:
        return {b.name: int(b.size or 0) for b in self._bucket.list_blobs(prefix=prefix)}

    def same(self, name: str, data: bytes) -> bool:
        """Compare by the SHA-256 kept with the object, or by its bytes if an older scheduler wrote it without one.
        Never by the MD5 the service keeps: anybody can make two files with the same one."""
        from google.api_core.exceptions import NotFound

        blob = self._bucket.blob(name)
        try:
            blob.reload()
            if kept := (blob.metadata or {}).get("sha256"):
                return kept == hashlib.sha256(data).hexdigest()
            return blob.size == len(data) and blob.download_as_bytes() == data
        except NotFound:
            return False


def put_once(blobs: Blobs, name: str, data: bytes) -> None:
    """Create ``name``; succeed quietly if identical bytes are already there (a retried upload)."""
    try:
        blobs.create(name, data)
    except BlobExists:
        if not blobs.same(name, data):
            raise
