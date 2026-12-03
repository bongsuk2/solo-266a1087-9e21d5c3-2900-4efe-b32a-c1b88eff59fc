"""Controllable local TLS endpoints used to rehearse dual-stack dialing.

Each endpoint listens on one address family and accepts TCP connections.  A
per-endpoint profile can delay or fail the TLS handshake, present an
untrusted certificate, or refuse connections altogether.  The endpoint counts
the events it was asked to exercise and, most importantly, the download
requests it actually received.  Endpoints have no Flask request context and
run entirely in their own threads.

A client that disconnects during the pre-handshake delay is recorded as
*cancelled*: the wait ends as soon as the close is seen, the TLS handshake is
not started, and the connection is not counted as a handshake failure.
"""

from __future__ import annotations

import select
import socket
import ssl
import struct
import sys
import threading
import time
from dataclasses import dataclass, field

# Connection stages as seen by the server.
STAGE_ACCEPTED = "accepted"
STAGE_HANDSHAKE = "handshake"
STAGE_READY = "ready"
STAGE_CANCELLED = "cancelled"

# Linux ``tcpi_state`` for TCP_ESTABLISHED (socket.TCP_INFO byte 0).
_TCP_ESTABLISHED = 1


def _tcp_info_available() -> bool:
    tcp_info = getattr(socket, "TCP_INFO", None)
    if tcp_info is None:
        return False
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.bind(("127.0.0.1", 0))
        probe.getsockopt(socket.IPPROTO_TCP, tcp_info, 1)
        return True
    except (OSError, TypeError):
        return False
    finally:
        probe.close()


_TCP_INFO_SUPPORTED = sys.platform.startswith("linux") and _tcp_info_available()

# Portable close signal: select.poll (POSIX only).  POLLRDHUP marks a FIN that
# has not been consumed yet; POLLHUP/POLLERR mark a fully closed or reset
# socket.  All are independent of whether bytes are still buffered, which
# select() and MSG_PEEK cannot see through.
_POLL_AVAILABLE = hasattr(select, "poll")
_POLL_CLOSE_FLAGS = (
    select.POLLHUP | select.POLLERR | getattr(select, "POLLRDHUP", 0)
)
_POLL_CLOSE_MASK = select.POLLIN | _POLL_CLOSE_FLAGS

# Quiet window used by TLSEndpoint.wait_quiet() before reporting round counts.
_SETTLE_QUIET = 0.06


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
    handshakes_cancelled: int = 0
    requests: int = 0
    last_error: str = ""

    def summary(self) -> dict:
        return {
            "dials_issued": self.dials_issued,
            "connections_accepted": self.connections_accepted,
            "handshakes_started": self.handshakes_started,
            "handshakes_ok": self.handshakes_ok,
            "handshakes_failed": self.handshakes_failed,
            "handshakes_cancelled": self.handshakes_cancelled,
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
        self._active_handlers = 0
        self._last_accept_at = 0.0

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

    def wait_settled(self, timeout: float = 0.5) -> bool:
        """Wait until every accepted connection has finished its handler.

        A client close is noticed by the connection's own thread, so the
        cancellation counter can trail the dialer's round result by up to one
        poll interval.  The page calls this before showing the round's endpoint
        counters so "取消" and handshake records are complete.
        """
        deadline = time.monotonic() + timeout
        while True:
            with self._lock:
                if self._active_handlers == 0 or self._stop.is_set():
                    return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            time.sleep(min(remaining, 0.02))

    def wait_quiet(self, timeout: float = 0.5) -> bool:
        """Wait until no new connection has been accepted for a short window.

        A TCP connect can still be in the listener's or the kernel's backlog
        when a round ends; waiting for the handler count alone would miss it.
        The accept loop stamps :attr:`_last_accept_at` before it records a
        connection, so requiring a quiet window catches that straggler.
        """
        deadline = time.monotonic() + timeout
        quiet_since = time.monotonic()
        while True:
            now = time.monotonic()
            with self._lock:
                if self._last_accept_at > quiet_since:
                    quiet_since = self._last_accept_at
            if now - quiet_since >= _SETTLE_QUIET:
                return self.wait_settled(min(0.2, max(deadline - now, 0.05)))
            if now >= deadline:
                return self.wait_settled(0.0)
            time.sleep(min(0.02, max(deadline - now, 0.01)))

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
                self._last_accept_at = time.monotonic()
                record = ConnectionRecord(
                    seq=self._next_seq, peer=_format_peer(peer), accepted_at=time.monotonic()
                )
                self._next_seq += 1
                record.sock = client
                self.state.connections_accepted += 1
                self._connections.append(record)
                del self._connections[:-50]
                self._active_handlers += 1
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
            elif _peer_closed(client):
                # Accepted late or closed right away: no TLS was attempted.
                self._record_cancelled(record, "client closed before the TLS handshake started")
                return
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
            with self._lock:
                self._active_handlers -= 1

    def _wait_handshake_delay(
        self, client: socket.socket, record: ConnectionRecord, delay: float
    ) -> bool:
        """Wait before starting TLS; give up early if the peer disconnects.

        A dialer that loses the race (or hits its own timeout) closes the
        connection while the ClientHello is already sitting in our receive
        buffer.  ``select``/``MSG_PEEK`` only report the buffered ClientHello,
        so this also polls ``TCP_INFO``; Linux exposes the connection state
        even when unread data remains, which turns a late "handshake failure"
        into a prompt cancellation.  No TLS handshake is started and no
        handshake counters are touched for a cancelled connection.
        """
        deadline = time.monotonic() + delay
        while not self._stop.is_set():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                # Check once more before starting TLS: the client may have
                # given up during the last poll interval.
                if _peer_closed(client):
                    self._record_cancelled(record, "client closed during handshake delay")
                    return False
                return True
            if _peer_closed(client):
                self._record_cancelled(record, "client closed during handshake delay")
                return False
            try:
                readable, _, _ = select.select([client], [], [], min(remaining, 0.05))
            except (OSError, ValueError):
                self._record_cancelled(record, "socket closed during handshake delay")
                return False
            if readable and not _peer_closed(client):
                try:
                    if client.recv(1, socket.MSG_PEEK) == b"":
                        self._record_cancelled(record, "client closed during handshake delay")
                        return False
                except (BlockingIOError, InterruptedError):
                    continue
                except OSError:
                    self._record_cancelled(record, "client reset during handshake delay")
                    return False
        return False

    def _record_cancelled(self, record: ConnectionRecord, note: str) -> None:
        """Count a pre-handshake disconnect as cancelled, not failed."""
        with self._lock:
            self._record_cancelled_locked(record, note)

    def _record_cancelled_locked(self, record: ConnectionRecord, note: str = "") -> None:
        record.stage = STAGE_CANCELLED
        if note:
            record.note = note
        self.state.handshakes_cancelled += 1

    def _handshake(
        self,
        client: socket.socket,
        record: ConnectionRecord,
        context: ssl.SSLContext,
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
            except (ssl.SSLError, OSError):
                # wrap_socket() does not read or write TLS yet, so this only
                # fails on a socket-level problem (usually the peer is gone).
                self.state.handshakes_started -= 1
                self._record_cancelled_locked(
                    record, "client closed before the TLS handshake started"
                )
                return
            with self._lock:
                # A client that sent only its ClientHello and never read the
                # server's answer can already be in CLOSE_WAIT here.  ssl would
                # call that an EOF failure; for this endpoint it is a
                # pre-handshake cancellation: no TLS bytes were written, so the
                # handshake never really started.  A client that did receive
                # handshake output and closed anyway is handled by do_handshake
                # below and reported as a normal TLS failure.
                if _peer_closed_socket(tls):
                    self.state.handshakes_started -= 1
                    self._record_cancelled_locked(
                        record, "client closed before the TLS handshake started"
                    )
                    return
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


def _peer_closed(sock: socket.socket) -> bool:
    """True once the peer sent FIN or RST, even if unread data is buffered.

    ``MSG_PEEK`` cannot see a half-close behind buffered data, so this checks
    faster, non-destructive close signals first:

    * Linux ``TCP_INFO.tcpi_state``: CLOSE_WAIT/CLOSED or a reset socket.
    * poll's ``POLLRDHUP`` (a FIN in the receive queue) and ``POLLERR``.

    Only then falls back to ``select`` + ``MSG_PEEK``.  ``POLLRDHUP`` needs
    ``select.poll``, which is unavailable on Windows, hence the guarded setup.
    """
    state = _tcp_state(sock)
    if state is not None:
        return state != _TCP_ESTABLISHED
    if _polled_close_hint(sock):
        return True
    try:
        readable, _, _ = select.select([sock], [], [], 0)
    except (OSError, ValueError):
        return True
    if not readable:
        return False
    try:
        return sock.recv(1, socket.MSG_PEEK) == b""
    except (BlockingIOError, InterruptedError):
        return False
    except OSError:
        return True


def _peer_closed_socket(sock: socket.socket) -> bool:
    """Same as :func:`_peer_closed`, for a socket that is already wrapped.

    ``SSLSocket.recv`` does not accept ``MSG_PEEK``, so this uses only the
    state/close-signal checks and lets TLS error handling cover the rest.
    """
    state = _tcp_state(sock)
    if state is not None:
        return state != _TCP_ESTABLISHED
    return bool(_polled_close_hint(sock))


def _polled_close_hint(sock: socket.socket) -> bool | None:
    """``True`` if poll reports an unresumed FIN or a socket error.

    ``None`` means the platform has no ``select.poll``; ``False`` means no
    close signal was visible this way.
    """
    if not _POLL_AVAILABLE:
        return None
    poller = select.poll()
    try:
        poller.register(sock, _POLL_CLOSE_MASK)
        events = poller.poll(0)
    except (OSError, ValueError, TypeError):
        return True
    for _, mask in events:
        if mask & _POLL_CLOSE_FLAGS:
            return True
    return False


def _tcp_state(sock: socket.socket) -> int | None:
    if not _TCP_INFO_SUPPORTED:
        return None
    try:
        return sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)[0]
    except (OSError, IndexError):
        return None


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
