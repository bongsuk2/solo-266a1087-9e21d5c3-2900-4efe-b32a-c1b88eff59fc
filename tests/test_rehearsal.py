"""End-to-end tests for the dual-stack rehearsal.

These tests use real sockets on loopback (``::1`` and ``127.0.0.1``) and real
TLS handshakes, so they exercise the same code path the page does.
"""

from __future__ import annotations

import socket
import ssl
import time

import pytest

from app import create_app, _untrusted_ssl_context
from certs import ensure_certificates
from dialer import DialRound, HANDSHAKE_FAILED, WINNER_IPV4, WINNER_IPV6, NO_CONNECTION
from tls_endpoint import EndpointProfile, TLSEndpoint


@pytest.fixture(scope="module")
def certs(tmp_path_factory):
    return ensure_certificates(str(tmp_path_factory.mktemp("certs")))


@pytest.fixture
def endpoints(certs):
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(certs.cert_path, certs.key_path)
    untrusted = _untrusted_ssl_context(certs)
    ipv6 = TLSEndpoint("ipv6", socket.AF_INET6, "::1", 0, server_context, untrusted)
    ipv4 = TLSEndpoint("ipv4", socket.AF_INET, "127.0.0.1", 0, server_context, untrusted)
    ipv6.start()
    ipv4.start()
    try:
        yield ipv6, ipv4
    finally:
        ipv6.stop()
        ipv4.stop()


def run_round(ipv6, ipv4, certs, *, backup=0.2, deadline=1.5, profiles=None):
    profiles = profiles or {}
    # Always apply both profiles (defaulting to normal behaviour) so one test
    # cannot inherit another test's endpoint settings.
    ipv6.apply_profile(EndpointProfile.from_dict(profiles.get("ipv6", {})))
    ipv4.apply_profile(EndpointProfile.from_dict(profiles.get("ipv4", {})))
    ipv6.reset_counters()
    ipv4.reset_counters()
    round_ = DialRound(
        ipv6.address,
        ipv4.address,
        certs.ca_path,
        backup,
        deadline,
        on_dial=lambda family: (ipv6 if family == "ipv6" else ipv4).note_dial(),
    )
    result = round_.run()
    # Endpoint threads record a client close on their own poll interval; wait
    # for them so the snapshots below are complete.
    ipv6.wait_quiet(0.4)
    ipv4.wait_quiet(0.4)
    return result, ipv6.snapshot(), ipv4.snapshot()


def test_ipv6_wins_without_dialing_ipv4(endpoints, certs):
    ipv6, ipv4 = endpoints
    result, v6, v4 = run_round(ipv6, ipv4, certs)

    assert result.verdict == WINNER_IPV6
    assert result.request_sent is True
    assert v6["requests"] == 1 and v4["requests"] == 0
    assert v6["dials_issued"] == 1 and v4["dials_issued"] == 0
    assert result.attempts[1]["verdict"] == "not_dialed"
    assert v6["connections"][0]["requests"] == 1


def test_handshake_failure_dials_ipv4_immediately(endpoints, certs):
    ipv6, ipv4 = endpoints
    result, v6, v4 = run_round(
        ipv6, ipv4, certs, backup=10.0, profiles={"ipv6": {"fail_handshake": True}}
    )

    assert result.verdict == WINNER_IPV4
    # The IPv4 dial must not wait for the 10s backup timer.
    assert result.duration_ms < 1000
    assert result.attempts[1]["trigger"] == "ipv6_handshake_failed"
    assert v6["requests"] == 0 and v4["requests"] == 1
    assert v6["dials_issued"] == 1 and v4["dials_issued"] == 1


def test_certificate_failure_counts_as_failure(endpoints, certs):
    ipv6, ipv4 = endpoints
    result, v6, v4 = run_round(
        ipv6, ipv4, certs, backup=10.0, profiles={"ipv6": {"bad_certificate": True}}
    )

    assert result.verdict == WINNER_IPV4
    assert result.attempts[0]["verdict"] == "cert_failed"
    assert result.attempts[0]["cert_errors"]
    assert v6["requests"] == 0 and v4["requests"] == 1


def test_backup_dial_runs_in_parallel_and_loser_is_closed(endpoints, certs):
    ipv6, ipv4 = endpoints
    result, v6, v4 = run_round(
        ipv6, ipv4, certs, backup=0.15,
        profiles={"ipv6": {"handshake_delay": 0.8}},
    )

    assert result.verdict == WINNER_IPV4
    assert result.attempts[0]["verdict"] == "abandoned"
    assert result.attempts[1]["trigger"] == "backup_delay"
    assert v6["requests"] == 0 and v4["requests"] == 1
    # The losing IPv6 connection reached the endpoint but never the app layer.
    assert v6["connections_accepted"] == 1
    assert v6["connections"][0]["requests"] == 0


def test_loser_aborts_delayed_handshake_without_counting_failure(endpoints, certs):
    """The delayed handshake must not run to completion after the loser closes.

    IPv6 waits 0.8s before starting TLS and is configured to fail; the IPv4
    backup wins well before that.  The closed IPv6 connection must be parked as
    cancelled immediately: no handshake is started, no failure is counted, and
    the configured delay is not waited out.
    """
    ipv6, ipv4 = endpoints
    delay = 0.8
    result, v6, v4 = run_round(
        ipv6, ipv4, certs, backup=0.15, deadline=2.0,
        profiles={"ipv6": {"handshake_delay": delay, "fail_handshake": True}},
    )

    assert result.verdict == WINNER_IPV4
    assert result.attempts[0]["verdict"] == "abandoned"
    assert v6["handshakes_cancelled"] == 1
    assert v6["handshakes_started"] == 0
    assert v6["handshakes_failed"] == 0
    assert v6["requests"] == 0 and v4["requests"] == 1
    connection = v6["connections"][0]
    assert connection["stage"] == "cancelled"
    assert connection["requests"] == 0
    assert "closed during handshake delay" in connection["note"]


def test_deadline_can_cancel_delayed_handshakes_before_they_start(endpoints, certs):
    """Total-deadline closes both: still-early delayed connections are not failures."""
    ipv6, ipv4 = endpoints
    result, v6, v4 = run_round(
        ipv6, ipv4, certs, backup=0.1, deadline=0.4,
        profiles={"ipv6": {"handshake_delay": 5, "fail_handshake": True},
                  "ipv4": {"handshake_delay": 5, "fail_handshake": True}},
    )
    assert result.verdict == NO_CONNECTION
    assert result.request_sent is False
    for endpoint in (v6, v4):
        assert endpoint["handshakes_started"] == 0
        assert endpoint["handshakes_failed"] == 0
        assert endpoint["handshakes_cancelled"] == 1
        assert endpoint["requests"] == 0


def test_delayed_endpoint_still_handshakes_when_client_stays(endpoints, certs):
    """A still-connected dial keeps its configured delay and then handshakes."""
    ipv6, ipv4 = endpoints
    delay = 0.3
    result, v6, v4 = run_round(
        ipv6, ipv4, certs, backup=10.0, deadline=2.0,
        profiles={"ipv6": {"handshake_delay": delay}},
    )
    assert result.verdict == WINNER_IPV6
    # The dial (and the round) genuinely waited for the endpoint's delay.
    assert result.duration_ms >= delay * 1000
    details = v6["connections"][0]
    assert details["stage"] == "ready"
    assert details["handshake_ok"] is True
    assert v6["handshakes_started"] == 1 and v6["handshakes_failed"] == 0
    assert v6["handshakes_cancelled"] == 0
    assert v6["requests"] == 1 and v4["requests"] == 0


def test_endpoint_does_not_handshake_after_pre_handshake_disconnect(endpoints, certs):
    """A raw client that closes right after its ClientHello is a cancellation.

    This bypasses the dialer: it reproduces "ClientHello received, handshake
    not started, client gone" directly and checks the endpoint reacts without
    waiting out the delay or starting TLS.
    """
    ipv6, _ = endpoints
    ipv6.apply_profile(EndpointProfile(handshake_delay=0.5, fail_handshake=True))
    ipv6.reset_counters()
    raw = socket.create_connection(ipv6.address)
    raw.sendall(b"\x16\x03\x01\x00\x00")  # look like the start of a ClientHello
    time.sleep(0.03)
    raw.shutdown(socket.SHUT_RDWR)
    raw.close()

    started_at = time.monotonic()
    while time.monotonic() - started_at < 0.5 and not ipv6.snapshot()["handshakes_cancelled"]:
        time.sleep(0.02)
    snapshot = ipv6.snapshot()
    assert snapshot["handshakes_cancelled"] == 1
    assert snapshot["handshakes_started"] == 0
    assert snapshot["handshakes_failed"] == 0
    assert snapshot["requests"] == 0
    assert snapshot["connections"][0]["stage"] == "cancelled"
    # Cancellation was noticed promptly, not after the 0.5s delay.
    assert time.monotonic() - started_at < 0.4


def test_ipv6_can_win_after_backup_dial_started(endpoints, certs):
    ipv6, ipv4 = endpoints
    result, v6, v4 = run_round(
        ipv6, ipv4, certs, backup=0.1,
        profiles={
            "ipv6": {"handshake_delay": 0.45},
            "ipv4": {"handshake_delay": 0.9},
        },
    )

    assert result.verdict == WINNER_IPV6
    assert result.attempts[1]["scheduled"] is True
    assert v6["requests"] == 1 and v4["requests"] == 0


def test_deadline_closes_both_and_sends_no_request(endpoints, certs):
    ipv6, ipv4 = endpoints
    result, v6, v4 = run_round(
        ipv6, ipv4, certs, backup=0.15, deadline=0.5,
        profiles={"ipv6": {"handshake_delay": 3}, "ipv4": {"handshake_delay": 3}},
    )

    assert result.verdict == NO_CONNECTION
    assert result.request_sent is False
    assert 450 <= result.duration_ms < 1200
    assert result.attempts[0]["verdict"] == "timeout"
    assert result.attempts[1]["verdict"] == "timeout"
    assert v6["requests"] == 0 and v4["requests"] == 0


def test_at_most_one_ipv4_dial_per_round(endpoints, certs):
    ipv6, ipv4 = endpoints
    result, v6, v4 = run_round(
        ipv6, ipv4, certs, backup=0.05, deadline=0.5,
        profiles={"ipv6": {"handshake_delay": 3}, "ipv4": {"handshake_delay": 3}},
    )
    assert v6["dials_issued"] == 1
    assert v4["dials_issued"] == 1
    assert len(v6["connections"]) == 1
    assert len(v4["connections"]) == 1


def test_both_failing_makes_no_request_and_only_one_dial_each(endpoints, certs):
    ipv6, ipv4 = endpoints
    result, v6, v4 = run_round(
        ipv6, ipv4, certs, backup=0.2,
        profiles={"ipv6": {"fail_handshake": True}, "ipv4": {"fail_handshake": True}},
    )
    assert result.verdict == NO_CONNECTION
    assert v6["requests"] == 0 and v4["requests"] == 0
    assert v6["dials_issued"] == 1 and v4["dials_issued"] == 1
    # Handshake failure is reported distinctly from a TCP failure.
    assert result.attempts[0]["verdict"] == HANDSHAKE_FAILED


def test_refusing_connections_fails_fast(endpoints, certs):
    ipv6, ipv4 = endpoints
    ipv6.apply_profile(EndpointProfile(refuse_connections=True))
    assert ipv6.snapshot()["listening"] is False
    result, v6, v4 = run_round(
        ipv6, ipv4, certs, backup=10.0,
        profiles={"ipv6": {"refuse_connections": True}},
    )
    assert result.verdict == WINNER_IPV4
    assert result.attempts[0]["verdict"] == "dial_failed"
    assert result.duration_ms < 1000
    assert v4["requests"] == 1


@pytest.fixture
def client(tmp_path):
    app = create_app(
        {"instance_dir": str(tmp_path), "ipv6_port": 0, "ipv4_port": 0}
    )
    return app.test_client(), app


def test_page_renders(client):
    test_client, _ = client
    response = test_client.get("/")
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "制品站 IPv6 开通演练" in body
    assert "IPv6" in body and "IPv4" in body
    assert "收到的下载请求" in body


def test_run_endpoint_returns_attempts_and_counts(client):
    test_client, _ = client
    response = test_client.post(
        "/run", json={"backup_delay": 0.2, "total_deadline": 1.5}
    )
    assert response.status_code == 200
    data = response.get_json()
    assert data["ok"] is True
    assert data["result"]["verdict"] == "ipv6"
    assert {a["family"] for a in data["result"]["attempts"]} == {"ipv6", "ipv4"}
    assert data["ipv6"]["requests"] + data["ipv4"]["requests"] == 1
    assert "handshakes_cancelled" in data["ipv6"] and "handshakes_cancelled" in data["ipv4"]


def test_page_shows_cancellation_and_handshake_counts(client):
    """The page must show both endpoints' cancellation/handshake records."""
    test_client, _ = client
    body = test_client.get("/").get_data(as_text=True)
    assert "取消" in body
    assert "握手失败" in body
    assert "收到的下载请求" in body


def test_run_with_losing_delayed_handshake_reports_cancellation(client):
    """A losing IPv6 delay is cancelled at the endpoint, not failed."""
    test_client, _ = client
    response = test_client.post(
        "/run",
        json={
            "backup_delay": 0.15,
            "total_deadline": 2.0,
            "ipv6": {"handshake_delay": 0.8, "fail_handshake": True},
            "ipv4": {},
        },
    )
    assert response.status_code == 200
    data = response.get_json()
    assert data["result"]["verdict"] == "ipv4"
    assert data["result"]["request_sent"] is True
    assert data["ipv6"]["handshakes_cancelled"] == 1
    assert data["ipv6"]["handshakes_started"] == 0
    assert data["ipv6"]["handshakes_failed"] == 0
    assert data["ipv6"]["requests"] == 0
    assert data["ipv4"]["requests"] == 1
    assert data["ipv4"]["handshakes_ok"] == 1


def test_run_endpoint_rejects_bad_timing(client):
    test_client, _ = client
    response = test_client.post("/run", json={"total_deadline": "soon"})
    assert response.status_code == 400


def test_reset_clears_counters(client):
    test_client, _ = client
    test_client.post("/run", json={"backup_delay": 0.2, "total_deadline": 1.5})
    response = test_client.post("/reset")
    data = response.get_json()
    assert data["ipv6"]["requests"] == 0
    assert data["ipv4"]["requests"] == 0
    assert test_client.get("/state").get_json()["result"] is None


@pytest.mark.parametrize("_iteration", range(12))
def test_simultaneous_dials_send_exactly_one_request(endpoints, certs, _iteration):
    """Both dials complete their handshake at nearly the same moment."""
    ipv6, ipv4 = endpoints
    result, v6, v4 = run_round(
        ipv6, ipv4, certs, backup=0.0, deadline=1.5,
        profiles={"ipv6": {"handshake_delay": 0.03}, "ipv4": {"handshake_delay": 0.03}},
    )
    assert result.request_sent is True
    assert result.verdict in (WINNER_IPV6, WINNER_IPV4)
    assert v6["requests"] + v4["requests"] == 1
    assert v6["dials_issued"] == 1 and v4["dials_issued"] == 1


def test_invalid_profile_is_rejected(client):
    test_client, _ = client
    response = test_client.post("/profiles", json={"ipv6": {"handshake_delay": "slow"}})
    assert response.status_code == 400
    assert "profile" in response.get_json()["error"]


def test_negative_backup_delay_is_rejected(client):
    test_client, _ = client
    response = test_client.post("/run", json={"backup_delay": -1})
    assert response.status_code == 400
    # A rejected round must not leave the page stuck in "running".
    assert test_client.get("/state").get_json()["running"] is False
    assert test_client.post("/run", json={"backup_delay": 0.2, "total_deadline": 1.5}).status_code == 200


def test_ipv4_failure_does_not_abort_ongoing_ipv6(endpoints, certs):
    """IPv4 exhausting first must not end the round while IPv6 can still win."""
    ipv6, ipv4 = endpoints
    result, v6, v4 = run_round(
        ipv6, ipv4, certs, backup=0.15, deadline=2.0,
        profiles={"ipv6": {"handshake_delay": 0.6}, "ipv4": {"fail_handshake": True}},
    )
    assert result.verdict == WINNER_IPV6
    assert 550 <= result.duration_ms < 1500
    assert v6["requests"] == 1 and v4["requests"] == 0


def test_unknown_profile_keys_are_ignored(client):
    test_client, _ = client
    response = test_client.post("/profiles", json={"ipv6": {"unknown": 1}})
    assert response.status_code == 200
    assert response.get_json()["ipv6"]["profile"]["handshake_delay"] == 0.0
