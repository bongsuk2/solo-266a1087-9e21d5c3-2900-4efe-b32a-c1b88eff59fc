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
    # Let endpoint worker threads settle before reading counters.
    time.sleep(0.05)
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
