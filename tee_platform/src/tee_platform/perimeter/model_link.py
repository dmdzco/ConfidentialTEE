"""The jailed box's one connection to the outside: the supervisor connects to the job's own model proxy and hands the connection over.

The box cannot make a socket (``jail``). It asks for one with a single byte on a pair of sockets it was started with; ``ModelLink``, in the
supervisor, connects to the one path it was built with and passes the connected socket back. The box cannot name a path, so it cannot
reach the attestation socket, the model server itself or another job's proxy, all of which are Unix sockets in the same container.
"""
from __future__ import annotations

import select
import socket
import threading
from pathlib import Path
from typing import Any

import httpcore
import httpx

_ASK, _GIVEN, _FAILED, _TAKEN = b"C", b"K", b"E", b"T"
_CONNECT_TIMEOUT_SECONDS = 30.0


class ModelLink:
    """Supervisor side. ``child_fd`` goes to the box (``pass_fds`` and the jail's ``keep_fds``)."""

    def __init__(self, proxy_path: Path | str) -> None:
        self._path = str(proxy_path)
        self._ours, self._theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self._thread = threading.Thread(target=self._serve, name="tl-model-link", daemon=True)
        self._thread.start()

    @property
    def child_fd(self) -> int:
        return self._theirs.fileno()

    def close(self) -> None:
        self._theirs.close()
        try:
            self._ours.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self._thread.join(timeout=_CONNECT_TIMEOUT_SECONDS + 5)
        self._ours.close()

    def _serve(self) -> None:
        # recv, not recvmsg: a descriptor that the box might attach is never taken. A byte that is not the question ends the link.
        try:
            while self._ours.recv(1) == _ASK:
                self._answer()
        except OSError:
            pass
        finally:
            try:
                self._ours.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def _answer(self) -> None:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(_CONNECT_TIMEOUT_SECONDS)
            try:
                conn.connect(self._path)
            except OSError:
                self._ours.sendall(_FAILED)
                return
            conn.setblocking(True)
            socket.send_fds(self._ours, [_GIVEN], [conn.fileno()])
            # Our copy stays open until the box has its own: closing it while the connection is still on its way can cut the connection
            # (seen on macOS, about 1 in 300). It also means that at most one connection is ever on its way.
            if self._ours.recv(1) != _TAKEN:
                raise ConnectionError("the box did not take the connection")


class _GivenStream(httpcore.NetworkStream):
    """A connected socket the box was given. Uses only send, recv and poll, which the jail allows."""

    def __init__(self, sock: socket.socket) -> None:
        self._sock = sock

    def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        try:
            self._sock.settimeout(timeout)
            return self._sock.recv(max_bytes)
        except TimeoutError as exc:
            raise httpcore.ReadTimeout(str(exc)) from exc
        except OSError as exc:
            raise httpcore.ReadError(str(exc)) from exc

    def write(self, buffer: bytes, timeout: float | None = None) -> None:
        try:
            self._sock.settimeout(timeout)
            self._sock.sendall(buffer)
        except TimeoutError as exc:
            raise httpcore.WriteTimeout(str(exc)) from exc
        except OSError as exc:
            raise httpcore.WriteError(str(exc)) from exc

    def close(self) -> None:
        self._sock.close()

    def get_extra_info(self, info: str) -> Any:
        if info == "is_readable":                 # httpcore asks this before it reuses an idle connection: readable means the proxy hung up
            if self._sock.fileno() < 0:
                return True
            poller = select.poll()
            poller.register(self._sock.fileno(), select.POLLIN)
            return bool(poller.poll(0))
        return None


class _GivenConnections(httpcore.NetworkBackend):
    """Box side: every new connection of the HTTP client is asked for over the link."""

    def __init__(self, link_fd: int) -> None:
        self._link = socket.socket(fileno=link_fd)
        self._lock = threading.Lock()

    def connect_unix_socket(self, path: str, timeout: float | None = None, socket_options: Any = None) -> httpcore.NetworkStream:
        with self._lock:                          # one question and its answer at a time
            try:
                self._link.settimeout(_CONNECT_TIMEOUT_SECONDS + 5)
                self._link.sendall(_ASK)
                answer, fds, _flags, _addr = socket.recv_fds(self._link, 1, 1)
                if answer == _GIVEN:
                    self._link.sendall(_TAKEN)
            except OSError as exc:
                raise httpcore.ConnectError("the model link is closed") from exc
        if answer != _GIVEN or len(fds) != 1:
            raise httpcore.ConnectError("the model proxy did not answer")
        return _GivenStream(socket.socket(fileno=fds[0]))

    def connect_tcp(self, *args: Any, **kwargs: Any) -> httpcore.NetworkStream:
        raise httpcore.ConnectError("the box has no network")


def box_transport(link_fd: int, limits: httpx.Limits) -> httpx.HTTPTransport:
    """An httpx transport for the jailed box whose connections all come over the link."""
    transport = httpx.HTTPTransport(limits=limits, trust_env=False)
    transport._pool.close()
    transport._pool = httpcore.ConnectionPool(
        uds="given-by-the-supervisor",
        network_backend=_GivenConnections(link_fd),
        max_connections=limits.max_connections,
        max_keepalive_connections=limits.max_keepalive_connections,
        keepalive_expiry=limits.keepalive_expiry,
    )
    return transport
