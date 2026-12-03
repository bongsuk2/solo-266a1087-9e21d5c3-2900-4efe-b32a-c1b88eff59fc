"""Controllable local TLS endpoints used to rehearse dual-stack dialing.

Each endpoint listens on one address family and accepts TCP connections.  A
per-endpoint profile can delay or fail the TLS handshake, present an
untrusted certificate, or refuse connections altogether.  The endpoint counts
the events it was asked to exercise and, most importantly, the download
requests it actually received.  Endpoints have no Flask request context and
run entirely in their own threads.
"""

from __future__ import annotations

import select
import socket
import ssl
import struct
import threading
import time
from dataclasses import dataclass, field

# Connection stages as seen by the server.
STAGE_ACCEPTED = "accepted"
STAGE_HANDSHAKE = "handshake"
STAGE_READY = "ready"


@dataclass
class EndpointProfile:
    """Per-endpoint behaviour.  Zero delays mean "behave normally"."""

    handshake_delay: float = 0.0  # seconds to wait before starting TLS
    fail_handshake: bool = False  # abort the TLS handshake
    bad_certificate: bool = False  # present a certificate the client cannot trust
    refuse_connections: bool = False  # stop listening, so TCP connects are refused

    def describe(self) -> dict:
        return {
            "handshake_delay": round(self.handshake_delay, 3),
            "fail_handshake": self.fail_handshake,
            "bad_certificate": self.bad_certificate,
            "refuse_connections": self.refuse_connections,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "EndpointProfile":
        return cls(
            handshake_delay=max(0.0, float(data.get("handshake_delay", 0.0) or 0.0)),
            fail_handshake=bool(data.get("fail_handshake")),
            bad_certificate=bool(data.get("bad_certificate")),
            refuse_connections=bool(data.get("refuse_connections")),
        )


@dataclass
class ConnectionRecord:
    """Server-side view of one accepted connection."""

    seq: int
    peer: str
    accepted_at: float
    stage: str = STAGE_ACCEPTED
    handshake_delay: float = 0.0
    tls_ms: float | None = None
    handshake_ok: bool = False
    requests: int = 0
    note: str = ""

    def as_dict(self) -> dict:
        return {
            "seq": self.seq,
            "peer": self.peer,
            "stage": self.stage,
            "handshake_delay": round(self.handshake_delay, 3),
            "tls_ms": self.tls_ms,
            "handshake_ok": self.handshake_ok,
            "requests": self.requests,
            "note": self.note,
        }

    # The live socket is not serialised; it is attached at runtime.
    sock: socket.socket | None = field(default=None, repr=False, compare=False)


@dataclass
class EndpointState:
    dials_issued: int = 0
    connections_accepted: int = 0
    handshakes_started: int = 0
    handshakes_ok: int = 0
    handshakes_failed: int = 0
    requests: int = 0
    last_error: str = ""

    def summary(self) -> dict:
        return {
            "dials_issued": self.dials_issued,
            "connections_accepted": self.connections_accepted,
            "handshakes_started": self.handshakes_started,
            "handshakes_ok": self.handshakes_ok,
            "handshakes_failed": self.handshakes_failed,
            "requests": self.requests,
            "last_error": self.last_error,
        }


class TLSEndpoint:
    """A TCP + TLS endpoint bound to a single address family."""

    def __init__(
        self,
        name: str,
        family: int,
        host: str,
        port: int,
        ssl_context: ssl.SSLContext,
        untrusted_ssl_context: ssl.SSLContext | None = None,
        profile: EndpointProfile | None = None,
    ) -> None:
        self.name = name
        self.family = family
        self.bind_host = host
        self.requested_port = port
        self.port = port
        self.ssl_context = ssl_context
        self.untrusted_ssl_context = untrusted_ssl_context
        self.profile = profile or EndpointProfile()
        self.state = EndpointState()
        self._lock = threading.RLock()
        self._listener_cv = threading.Condition(self._lock)
        self._stop = threading.Event()
        self._listener: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self._connect_error = ""
        self._connections: list[ConnectionRecord] = []
        self._next_seq = 0

    # -- lifecycle ---------------------------------------------------------
    def start(self) -> None:
        with self._lock:
            if self._accept_thread is None:
                self._accept_thread = threading.Thread(
                    target=self._accept_loop, name=f"{self.name}-accept", daemon=True
                )
                self._accept_thread.start()
            self._apply_listener_locked()

    def stop(self) -> None:
        self._stop.set()
        with self._lock:
            self._close_listener_locked()
            self._listener_cv.notify_all()
            connections = list(self._connections)
        for record in connections:
            if record.sock is not None:
                _shut_down(record.sock)

    def apply_profile(self, profile: EndpointProfile) -> None:
        with self._lock:
            self.profile = profile
            self._apply_listener_locked()
            self._listener_cv.notify_all()

    @property
    def address(self) -> tuple[str, int]:
        """Address the dialer connects to (loopback of this endpoint's family)."""
        return (self.connect_host, self.port)

    @property
    def connect_host(self) -> str:
        return "::1" if self.family == socket.AF_INET6 else "127.0.0.1"

    @property
    def family_name(self) -> str:
        return "IPv6" if self.family == socket.AF_INET6 else "IPv4"

    def note_dial(self) -> None:
        """Record a TCP connect issued by the client towards this endpoint."""
        with self._lock:
            self.state.dials_issued += 1

    def reset_counters(self) -> None:
        with self._lock:
            self.state = EndpointState()
            self._connections.clear()
            self._next_seq = 0

    def snapshot(self) -> dict:
        with self._lock:
            data = self.state.summary()
            data.update(
                {
                    "name": self.name,
                    "family": self.family_name,
                    "bind_host": self.bind_host,
                    "host": self.connect_host,
                    "port": self.port,
                    "listening": self._listener is not None,
                    "bind_error": self._connect_error,
                    "profile": self.profile.describe(),
                    "connections": [c.as_dict() for c in self._connections[-20:]],
                }
            )
            return data

    # -- listener ----------------------------------------------------------
    def _apply_listener_locked(self) -> None:
        if self.profile.refuse_connections:
            self._close_listener_locked()
        elif self._listener is None:
            try:
                self._open_listener_locked()
                self._connect_error = ""
            except OSError as exc:
                # Keep the endpoint visible on the page instead of aborting
                # application startup (e.g. a host without IPv6 support).
                self._connect_error = f"{type(exc).__name__}: {exc}"
                self._close_listener_locked()

    def _open_listener_locked(self) -> None:
        listener = socket.socket(self.family, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if self.family == socket.AF_INET6:
            # An IPv6 endpoint must not silently accept IPv4-mapped clients.
            listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        listener.bind((self.bind_host, self.requested_port))
        listener.listen(32)
        listener.settimeout(0.2)
        self._listener = listener
        self.port = listener.getsockname()[1]

    def _close_listener_locked(self) -> None:
        listener = self._listener
        self._listener = None
        if listener is not None:
            # shutdown() wakes a thread blocked in accept(); close() alone does
            # not on Linux, which would leave the endpoint reachable from the
            # kernel backlog for up to one poll interval.
            try:
                listener.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                listener.close()
            except OSError:
                pass

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            with self._lock:
                listener = self._listener
                if listener is None:
                    self._listener_cv.wait(0.1)
                    continue
            try:
                client, peer = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                # Listener was closed while blocked in accept().
                continue
            with self._lock:
                record = ConnectionRecord(
                    seq=self._next_seq, peer=_format_peer(peer), accepted_at=time.monotonic()
                )
                self._next_seq += 1
                record.sock = client
                self.state.connections_accepted += 1
                self._connections.append(record)
                del self._connections[:-50]
                profile = self.profile
            thread = threading.Thread(
                target=self._handle_connection,
                args=(client, record, profile),
                name=f"{self.name}-conn-{record.seq}",
                daemon=True,
            )
            thread.start()

    # -- connection --------------------------------------------------------
    def _handle_connection(
        self, client: socket.socket, record: ConnectionRecord, profile: EndpointProfile
    ) -> None:
        record.handshake_delay = profile.handshake_delay
        try:
            if profile.handshake_delay > 0:
                if not self._wait_handshake_delay(client, record, profile.handshake_delay):
                    return  # client gave up while we were delaying
            if profile.fail_handshake:
                record.note = "TLS handshake failure injected"
                with self._lock:
                    self.state.handshakes_started += 1
                    self.state.handshakes_failed += 1
                    self.state.last_error = "injected TLS handshake failure"
                _shut_down(client, reset=True)
                return
            context = self.ssl_context
            if profile.bad_certificate:
                context = self.untrusted_ssl_context or self.ssl_context
                record.note = "presenting untrusted certificate"
            self._handshake(client, record, context)
        finally:
            record.sock = None
            _close_quietly(client)

    def _wait_handshake_delay(
        self, client: socket.socket, record: ConnectionRecord, delay: float
    ) -> bool:
        """Wait before starting TLS; give up early if the peer disconnects."""
        deadline = time.monotonic() + delay
        while not self._stop.is_set():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return True
            try:
                readable, _, _ = select.select([client], [], [], min(remaining, 0.05))
            except (OSError, ValueError):
                record.note = "socket closed during handshake delay"
                return False
            if readable:
                try:
                    if client.recv(1, socket.MSG_PEEK) == b"":
                        record.stage = STAGE_ACCEPTED
                        record.note = "client closed during handshake delay"
                        return False
                except (BlockingIOError, InterruptedError):
                    continue
                except OSError:
                    record.note = "client reset during handshake delay"
                    return False
        return False

    def _handshake(
        self, client: socket.socket, record: ConnectionRecord, context: ssl.SSLContext
    ) -> None:
        record.stage = STAGE_HANDSHAKE
        started = time.monotonic()
        with self._lock:
            self.state.handshakes_started += 1
        client.setblocking(False)
        tls: ssl.SSLSocket | None = None
        try:
            try:
                tls = context.wrap_socket(
                    client, server_side=True, do_handshake_on_connect=False
                )
            except (ssl.SSLError, OSError) as exc:
                self._record_tls_failure(record, started, exc)
                return
            with self._lock:
                record.sock = tls
            while not self._stop.is_set():
                try:
                    tls.do_handshake()
                    break
                except ssl.SSLWantReadError:
                    select.select([tls], [], [], 0.05)
                except (ssl.SSLWantWriteError, BlockingIOError):
                    select.select([], [tls], [], 0.05)
                except (ssl.SSLError, OSError) as exc:
                    self._record_tls_failure(record, started, exc)
                    return
            else:
                return  # endpoint stopped
            with self._lock:
                record.stage = STAGE_READY
                record.handshake_ok = True
                record.tls_ms = round((time.monotonic() - started) * 1000, 1)
                self.state.handshakes_ok += 1
            self._serve_request(tls, record)
        finally:
            if tls is not None:
                _close_quietly(tls)

    def _record_tls_failure(
        self, record: ConnectionRecord, started: float, exc: BaseException
    ) -> None:
        with self._lock:
            self.state.handshakes_failed += 1
            self.state.last_error = f"{type(exc).__name__}: {exc}"
            record.tls_ms = round((time.monotonic() - started) * 1000, 1)
            if not record.note:
                record.note = "TLS handshake failed (client closed or rejected)"

    def _serve_request(self, tls: ssl.SSLSocket, record: ConnectionRecord) -> None:
        """Read exactly the request the client chose to send, then answer it."""
        buffer = b""
        deadline = time.monotonic() + 5.0
        while not self._stop.is_set() and time.monotonic() < deadline:
            try:
                chunk = tls.recv(4096)
            except (ssl.SSLWantReadError, ssl.SSLWantWriteError, BlockingIOError):
                select.select([tls], [], [], 0.05)
                continue
            except (ssl.SSLError, OSError):
                record.note = "connection closed before a request arrived"
                return
            if not chunk:
                break
            buffer += chunk
            if b"\r\n\r\n" in buffer or b"\n\n" in buffer:
                break
        if not buffer:
            record.note = "connection closed without a download request"
            return
        with self._lock:
            self.state.requests += 1
            record.requests += 1
            record.note = "download request received"
        body = b"sample-artifact:rehearsal-ok\n"
        payload = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Connection: close\r\n"
            b"Content-Length: "
            + str(len(body)).encode()
            + b"\r\n\r\n"
            + body
        )
        sent = 0
        deadline = time.monotonic() + 2.0
        while sent < len(payload) and time.monotonic() < deadline:
            try:
                sent += tls.send(payload[sent:])
            except (ssl.SSLWantWriteError, BlockingIOError):
                select.select([], [tls], [], 0.05)
            except (ssl.SSLError, OSError):
                return


def _format_peer(peer) -> str:
    if isinstance(peer, tuple) and peer:
        return str(peer[0])
    return str(peer)


def _close_quietly(sock: socket.socket) -> None:
    try:
        sock.close()
    except OSError:
        pass


def _shut_down(sock: socket.socket, reset: bool = False) -> None:
    if reset:
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        except OSError:
            pass
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    _close_quietly(sock)
