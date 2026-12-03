"""Dual-stack dialing rehearsal (Happy Eyeballs with a hard deadline).

Rules implemented per round:

1. Dial IPv6 first.
2. If the IPv6 TCP connect *or* TLS handshake/certificate check fails, dial
   IPv4 immediately.
3. If IPv6 is still working at ``backup_delay``, dial IPv4 in parallel.
4. At most one IPv4 dial per round.
5. The first connection whose TLS handshake *and* certificate verification
   succeed sends exactly one download request; every losing connection is
   closed right away.  A dial whose client-side timeout expires while the
   endpoint is still in its pre-handshake delay is closed and recorded as
   abandoned, never as a handshake failure.
6. If no usable connection exists at ``total_deadline``, both connections are
   closed and the round ends without any download request.

A dial that is still in progress when another dial provides the winner is
aborted: its socket is shut down, which also breaks any blocking call.
"""

from __future__ import annotations

import select
import socket
import ssl
import threading
import time
from dataclasses import dataclass, field

# Attempt verdicts.
PENDING = "pending"
CONNECTING = "connecting"
HANDSHAKING = "handshaking"
DIAL_FAILED = "dial_failed"
CERT_FAILED = "cert_failed"
HANDSHAKE_FAILED = "handshake_failed"
ABANDONED = "abandoned"
TIMEOUT = "timeout"
NOT_DIALED = "not_dialed"
WON = "won"

# Round verdicts.
WINNER_IPV6 = "ipv6"
WINNER_IPV4 = "ipv4"
NO_CONNECTION = "none"

POLL = 0.01


def _ms(start: float | None, end: float | None) -> float | None:
    if start is None or end is None:
        return None
    return round((end - start) * 1000, 1)


@dataclass
class Attempt:
    """One address family's dial inside a round (page-facing record)."""

    family: str
    label: str
    scheduled: bool = False
    trigger: str = ""
    started_at: float | None = None
    connect_started_at: float | None = None
    connect_done_at: float | None = None
    handshake_started_at: float | None = None
    handshake_done_at: float | None = None
    finished_at: float | None = None
    verdict: str = NOT_DIALED
    detail: str = ""
    cert_errors: list[str] = field(default_factory=list)

    def as_dict(self, round_start: float) -> dict:
        return {
            "family": self.family,
            "label": self.label,
            "scheduled": self.scheduled,
            "trigger": self.trigger,
            "started_after_ms": _ms(round_start, self.started_at),
            "connect_ms": _ms(self.connect_started_at, self.connect_done_at),
            "handshake_ms": _ms(self.handshake_started_at, self.handshake_done_at),
            "finished_after_ms": _ms(round_start, self.finished_at),
            "verdict": self.verdict,
            "detail": self.detail,
            "cert_errors": list(self.cert_errors),
        }


@dataclass
class RoundResult:
    verdict: str
    winner: str | None
    request_sent: bool
    response_bytes: int
    duration_ms: float
    attempts: list[dict]
    timeline: list[dict]

    def as_dict(self) -> dict:
        return {
            "verdict": self.verdict,
            "winner": self.winner,
            "request_sent": self.request_sent,
            "response_bytes": self.response_bytes,
            "duration_ms": self.duration_ms,
            "attempts": self.attempts,
            "timeline": self.timeline,
        }


class _Session:
    """A single TCP+TLS dial.  Owns its sockets; abort() is thread-safe."""

    def __init__(self, round_: "DialRound", attempt: Attempt, target: tuple[str, int], family: int):
        self.round = round_
        self.attempt = attempt
        self.target = target
        self.family = family
        self.sock: socket.socket | None = None
        self._lock = threading.Lock()
        self._aborted = threading.Event()
        self._finished = threading.Event()

    # -- public ------------------------------------------------------------
    def run(self) -> None:
        try:
            sock = self._connect()
            if sock is None:
                return
            tls = self._handshake(sock)
            if tls is None:
                return
            self._win(tls)
        except OSError as exc:
            # Defensive: a socket closed by a concurrent abort() must never
            # propagate out of the dial thread.
            self._fail(ABANDONED, f"connection aborted: {type(exc).__name__}")
        finally:
            self._finished.set()

    def abort(self, reason: str) -> None:
        """Close the connection; wakes any blocked call in run()."""
        if self._finished.is_set():
            return
        self._aborted.set()
        attempt = self.attempt
        if attempt.verdict in (PENDING, CONNECTING, HANDSHAKING):
            attempt.verdict = ABANDONED
            attempt.detail = attempt.detail or reason
            attempt.finished_at = time.monotonic()
        with self._lock:
            sock = self.sock
        if sock is not None:
            _shutdown(sock)

    @property
    def aborted(self) -> bool:
        return self._aborted.is_set() or self.round.has_winner()

    def wait(self, timeout: float | None = None) -> bool:
        """Block until this dial reaches a terminal state."""
        return self._finished.wait(timeout)

    # -- stages ------------------------------------------------------------
    def _set_sock(self, sock: socket.socket) -> None:
        with self._lock:
            old, self.sock = self.sock, sock
        if old is not None and old is not sock:
            _shutdown(old)

    def _connect(self) -> socket.socket | None:
        attempt = self.attempt
        attempt.verdict = CONNECTING
        attempt.started_at = time.monotonic()
        attempt.connect_started_at = attempt.started_at
        self.round.log(f"{attempt.label} dialing {self.target[0]}:{self.target[1]}")
        self.round.on_dial(attempt.family)

        sock = socket.socket(self.family, socket.SOCK_STREAM)
        sock.setblocking(False)
        self._set_sock(sock)
        error: str | None = None
        while True:
            if self.aborted:
                self._fail(ABANDONED, "aborted before TCP connect completed")
                return None
            try:
                sock.connect(self.target)
                break
            except BlockingIOError:
                pass
            except InterruptedError:
                continue
            except OSError as exc:
                error = f"{type(exc).__name__}: {exc}"
                break
            if not self.round.wait_for_connectable(sock):
                continue
        attempt.connect_done_at = time.monotonic()
        if error is not None:
            self._fail(DIAL_FAILED, error, extra_event="dial_failed")
            return None
        self.round.log(
            f"{attempt.label} TCP connected in "
            f"{_ms(attempt.connect_started_at, attempt.connect_done_at)} ms"
        )
        return sock

    def _handshake(self, sock: socket.socket) -> ssl.SSLSocket | None:
        attempt = self.attempt
        attempt.verdict = HANDSHAKING
        attempt.handshake_started_at = time.monotonic()
        context = self.round.client_context()
        hostname = self.round.server_name or (
            "::1" if self.family == socket.AF_INET6 else "127.0.0.1"
        )
        try:
            tls = context.wrap_socket(
                sock, server_hostname=hostname, do_handshake_on_connect=False
            )
        except (ssl.SSLError, OSError) as exc:
            self._fail(DIAL_FAILED, f"TLS setup failed: {type(exc).__name__}: {exc}")
            return None
        self._set_sock(tls)
        tls.setblocking(False)
        self.round.log(f"{attempt.label} TLS handshake started")
        while True:
            if self.aborted:
                self._fail(ABANDONED, "aborted while TLS handshaking")
                return None
            try:
                tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                select.select([tls], [], [], POLL)
            except ssl.SSLWantWriteError:
                select.select([], [tls], [], POLL)
            except ssl.SSLCertVerificationError as exc:
                attempt.cert_errors.append(exc.verify_message)
                self._fail(
                    CERT_FAILED,
                    f"certificate verification failed: {exc.verify_message}",
                    extra_event="cert_failed",
                )
                return None
            except (ssl.SSLError, OSError) as exc:
                verdict = ABANDONED if self.aborted else HANDSHAKE_FAILED
                self._fail(
                    verdict, _handshake_failure_text(exc), extra_event="handshake_failed"
                )
                return None
        attempt.handshake_done_at = time.monotonic()
        attempt.verdict = HANDSHAKING  # still may lose the race until claimed
        self.round.log(
            f"{attempt.label} TLS handshake + certificate verification OK in "
            f"{_ms(attempt.handshake_started_at, attempt.handshake_done_at)} ms"
        )
        try:
            tls.setblocking(True)
            tls.settimeout(2.0)
        except (OSError, ValueError):
            # Another dial won in the meantime and this socket was closed.
            self._fail(ABANDONED, "connection closed before it could be used")
            return None
        return tls

    def _win(self, tls: ssl.SSLSocket) -> None:
        attempt = self.attempt
        if not self.round.claim(attempt.family):
            # Another connection completed first: close this one immediately.
            self._fail(ABANDONED, "lost the race to another connection")
            return
        attempt.verdict = WON
        self.round.log(f"{attempt.label} won; sending the single download request")
        # Requirement: close the losing connection as soon as the winner has
        # completed its handshake and certificate check.
        self.round.abort_losers(attempt.family)
        response = b""
        request_sent = False
        try:
            tls.sendall(self.round.request_bytes())
            request_sent = True
            response = _read_response(tls)
        except OSError as exc:
            attempt.detail = f"download request failed: {type(exc).__name__}"
            self.round.log(attempt.detail)
        finally:
            attempt.finished_at = time.monotonic()
            _shutdown(tls)
        self.round.set_winner(attempt.family, response, request_sent)

    def _fail(self, verdict: str, detail: str, extra_event: str | None = None) -> None:
        # Do not overwrite a verdict already finalised by the round (winner or
        # the total-deadline timeout).
        if self.attempt.verdict in (WON, TIMEOUT):
            return
        self.attempt.verdict = verdict
        self.attempt.detail = detail
        self.attempt.finished_at = time.monotonic()
        if (
            self.attempt.handshake_started_at is not None
            and self.attempt.handshake_done_at is None
        ):
            self.attempt.handshake_done_at = self.attempt.finished_at
        self._aborted.set()
        with self._lock:
            sock = self.sock
        if sock is not None:
            _shutdown(sock)
        if extra_event:
            self.round.log(f"{self.attempt.label} {verdict}: {detail}")
        else:
            self.round.log(f"{self.attempt.label} aborted: {detail}")


class DialRound:
    """Coordinates one IPv6-first dual-stack race."""

    def __init__(
        self,
        ipv6_target: tuple[str, int],
        ipv4_target: tuple[str, int],
        ca_file: str,
        backup_delay: float,
        total_deadline: float,
        request_path: str = "/artifact:sample",
        on_dial=None,
        server_name: str | None = None,
    ) -> None:
        self.ipv6_target = ipv6_target
        self.ipv4_target = ipv4_target
        self.backup_delay = max(0.0, float(backup_delay))
        self.total_deadline = max(0.05, float(total_deadline))
        self.request_path = request_path
        self.on_dial_callback = on_dial
        # The certificate is issued for localhost/::1/127.0.0.1.  Container or
        # other deployments can point both dials at a shared name.
        self.server_name = server_name
        self._ca_file = ca_file
        self._started = time.monotonic()
        self._timeline: list[dict] = []
        self._timeline_lock = threading.Lock()
        self._winner_lock = threading.Lock()
        self._winner_family: str | None = None
        self._winner_response: bytes = b""
        self._winner_request_sent = False
        self._winner_claimed = False

        self.ipv6_attempt = Attempt(family="ipv6", label="IPv6")
        self.ipv4_attempt = Attempt(family="ipv4", label="IPv4")
        self._sessions: list[_Session] = []

    # -- shared state ------------------------------------------------------
    def log(self, message: str) -> None:
        with self._timeline_lock:
            self._timeline.append(
                {"at_ms": round((time.monotonic() - self._started) * 1000, 1), "message": message}
            )

    def has_winner(self) -> bool:
        return self._winner_claimed

    def claim(self, family: str) -> bool:
        with self._winner_lock:
            if self._winner_claimed:
                return False
            self._winner_claimed = True
            self._winner_family = family
            return True

    def set_winner(self, family: str, response: bytes, request_sent: bool) -> None:
        with self._winner_lock:
            self._winner_response = response
            self._winner_request_sent = request_sent

    def abort_losers(self, winning_family: str) -> None:
        """Close every other dial the moment a winner is known."""
        for session in list(self._sessions):
            if session.attempt.family != winning_family:
                session.abort("closed after another dial completed its handshake")

    def client_context(self) -> ssl.SSLContext:
        context = ssl.create_default_context(cafile=self._ca_file)
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        return context

    def wait_for_connectable(self, sock: socket.socket) -> bool:
        """Wait until a non-blocking connect() can make progress."""
        try:
            _, writable, errored = select.select([], [sock], [sock], POLL)
        except (OSError, ValueError):
            return False
        return bool(writable or errored)

    def request_bytes(self) -> bytes:
        return (
            f"GET {self.request_path} HTTP/1.1\r\n"
            "Host: rehearsal.local\r\n"
            "Connection: close\r\n\r\n"
        ).encode()

    def on_dial(self, family: str) -> None:
        if self.on_dial_callback is not None:
            self.on_dial_callback(family)

    # -- main --------------------------------------------------------------
    def run(self) -> RoundResult:
        started = self._started
        deadline = started + self.total_deadline
        backup_at = started + self.backup_delay

        self.log("round started: dial IPv6 first")
        v6 = self._start_session(self.ipv6_attempt, self.ipv6_target, socket.AF_INET6, "initial")
        v4: _Session | None = None
        v4_thread: threading.Thread | None = None

        def start_ipv4(trigger: str) -> None:
            nonlocal v4, v4_thread
            if v4 is not None or self._winner_claimed:
                return
            self.ipv4_attempt.trigger = trigger
            v4 = self._start_session(self.ipv4_attempt, self.ipv4_target, socket.AF_INET, trigger)
            v4_thread = threading.Thread(target=v4.run, name="dial-ipv4", daemon=True)
            v4_thread.start()

        v6_thread = threading.Thread(target=v6.run, name="dial-ipv6", daemon=True)
        v6_thread.start()

        while True:
            now = time.monotonic()
            if self._winner_claimed:
                break
            if now >= deadline:
                break
            if v4 is None and v6.wait(0):
                # IPv6 finished without producing a winner: dial IPv4 at once.
                if not self._winner_claimed:
                    start_ipv4(f"ipv6_{self.ipv6_attempt.verdict}")
            if v4 is None and now >= backup_at:
                start_ipv4("backup_delay")
            if v4 is not None and v6.wait(0) and v4.wait(0) and not self._winner_claimed:
                # Both dials finished and neither produced a winner.
                break
            if v4 is None:
                self._sleep_until(min(backup_at, deadline))
            else:
                self._sleep_until(deadline)

        if self._winner_claimed:
            family = self._winner_family
            winner_session = v6 if family == "ipv6" else v4
            # Close every losing connection immediately.  The winner keeps its
            # socket long enough to finish the single download request.
            for session in (v6, v4):
                if session is not None and session is not winner_session:
                    session.abort("closed after another dial completed its handshake")
            if winner_session is not None:
                winner_session.wait(3.0)
            for thread in (v6_thread, v4_thread):
                if thread is not None:
                    thread.join(0.5)
            return self._result(
                verdict=WINNER_IPV6 if family == "ipv6" else WINNER_IPV4,
                winner="IPv6" if family == "ipv6" else "IPv4",
                request_sent=self._winner_request_sent,
                response_bytes=len(self._winner_response),
                started=started,
            )

        self.log("total deadline reached with no usable connection; closing both dials")
        for attempt in (self.ipv6_attempt, self.ipv4_attempt):
            if attempt.verdict in (PENDING, CONNECTING, HANDSHAKING):
                attempt.verdict = TIMEOUT
                attempt.detail = "no successful handshake before the total deadline"
            elif attempt.verdict == NOT_DIALED:
                attempt.detail = attempt.detail or "not dialed"
            attempt.finished_at = attempt.finished_at or time.monotonic()
        for session in (v6, v4):
            if session is not None:
                session.abort("closed at the total deadline")
        v6_thread.join(0.5)
        if v4_thread is not None:
            v4_thread.join(0.5)
        return self._result(
            verdict=NO_CONNECTION,
            winner=None,
            request_sent=False,
            response_bytes=0,
            started=started,
        )

    # -- helpers -----------------------------------------------------------
    def _start_session(
        self, attempt: Attempt, target: tuple[str, int], family: int, trigger: str
    ) -> _Session:
        attempt.scheduled = True
        attempt.trigger = trigger
        session = _Session(self, attempt, target, family)
        self._sessions.append(session)
        self.log(f"{attempt.label} dial scheduled ({trigger})")
        return session

    def _sleep_until(self, when: float) -> None:
        remaining = when - time.monotonic()
        if remaining > 0:
            time.sleep(min(remaining, POLL))

    def _result(self, **kwargs) -> RoundResult:
        started = kwargs.pop("started")
        return RoundResult(
            duration_ms=round((time.monotonic() - started) * 1000, 1),
            attempts=[
                self.ipv6_attempt.as_dict(started),
                self.ipv4_attempt.as_dict(started),
            ],
            timeline=list(self._timeline),
            **kwargs,
        )


def _handshake_failure_text(exc: BaseException) -> str:
    if isinstance(exc, ssl.SSLEOFError):
        return "peer closed the connection during the TLS handshake"
    if isinstance(exc, ssl.SSLError):
        return f"TLS handshake failed: {exc.reason or type(exc).__name__}: {exc}"
    if isinstance(exc, OSError):
        # The peer reset/closed the TCP connection before completing TLS.
        return (
            "peer reset or closed the connection during the TLS handshake "
            f"({exc.strerror or exc})"
        )
    return f"TLS handshake failed: {type(exc).__name__}: {exc}"


def _read_response(sock: socket.socket) -> bytes:
    chunks = bytearray()
    while True:
        try:
            chunk = sock.recv(4096)
        except (socket.timeout, ssl.SSLError, OSError):
            break
        if not chunk:
            break
        chunks.extend(chunk)
    return bytes(chunks)


def _shutdown(sock: socket.socket) -> None:
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass
