"""Artifact-site IPv6 cutover rehearsal page.

The operator opens the page, sets per-endpoint behaviour for two local TLS
endpoints (one IPv6, one IPv4), runs a round and sees what each connection
did and how many download requests each endpoint actually received.
"""

from __future__ import annotations

import os
import socket
import ssl
import threading
from dataclasses import dataclass

from flask import Flask, jsonify, render_template, request

from certs import CertificateInfo, ensure_certificates, make_self_signed
from dialer import DialRound
from tls_endpoint import EndpointProfile, TLSEndpoint

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_INSTANCE = os.path.join(BASE_DIR, "instance")


def default_settings() -> dict:
    """Settings that can be overridden through the environment."""
    return {
        "ipv6_host": os.environ.get("REHEARSAL_IPV6_HOST", "::1"),
        "ipv4_host": os.environ.get("REHEARSAL_IPV4_HOST", "127.0.0.1"),
        "ipv6_port": int(os.environ.get("REHEARSAL_IPV6_PORT", "0")),
        "ipv4_port": int(os.environ.get("REHEARSAL_IPV4_PORT", "0")),
        "backup_delay": float(os.environ.get("REHEARSAL_BACKUP_DELAY", "0.30")),
        "total_deadline": float(os.environ.get("REHEARSAL_TOTAL_DEADLINE", "3.0")),
        "instance_dir": os.environ.get("REHEARSAL_INSTANCE_DIR", DEFAULT_INSTANCE),
        "host": os.environ.get("REHEARSAL_HOST", "127.0.0.1"),
        "port": int(os.environ.get("REHEARSAL_PORT", "5000")),
    }


def _endpoint_ssl_context(cert: CertificateInfo) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert.cert_path, cert.key_path)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def _untrusted_ssl_context(cert: CertificateInfo) -> ssl.SSLContext:
    """A server context presenting a certificate the client cannot verify."""
    directory = os.path.join(cert.directory, "untrusted")
    self_signed_cert, self_signed_key = make_self_signed(directory)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(self_signed_cert, self_signed_key)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


@dataclass
class RehearsalState:
    cert: CertificateInfo
    ipv6: TLSEndpoint
    ipv4: TLSEndpoint
    lock: threading.Lock
    last_result: dict | None = None
    running: bool = False


def create_app(settings: dict | None = None) -> Flask:
    settings = {**default_settings(), **(settings or {})}
    app = Flask(__name__)
    app.config["SETTINGS"] = settings

    cert = ensure_certificates(os.path.join(settings["instance_dir"], "certs"))
    server_context = _endpoint_ssl_context(cert)
    untrusted_context = _untrusted_ssl_context(cert)
    cert_info = cert.as_dict()

    ipv6 = TLSEndpoint(
        name="ipv6",
        family=socket.AF_INET6,
        host=settings["ipv6_host"],
        port=settings["ipv6_port"],
        ssl_context=server_context,
        untrusted_ssl_context=untrusted_context,
    )
    ipv4 = TLSEndpoint(
        name="ipv4",
        family=socket.AF_INET,
        host=settings["ipv4_host"],
        port=settings["ipv4_port"],
        ssl_context=server_context,
        untrusted_ssl_context=untrusted_context,
    )
    ipv6.start()
    ipv4.start()

    state = RehearsalState(cert=cert, ipv6=ipv6, ipv4=ipv4, lock=threading.Lock())
    app.extensions["rehearsal"] = state
    app.config["CERT_INFO"] = cert_info

    @app.get("/")
    def index():
        return render_template(
            "index.html",
            settings=settings,
            cert=cert_info,
            ipv6=ipv6.snapshot(),
            ipv4=ipv4.snapshot(),
            result=state.last_result,
        )

    @app.get("/state")
    def get_state():
        return jsonify(
            {
                "ipv6": ipv6.snapshot(),
                "ipv4": ipv4.snapshot(),
                "running": state.running,
                "result": state.last_result,
                "cert": cert_info,
            }
        )

    @app.post("/profiles")
    def set_profiles():
        payload = request.get_json(silent=True) or {}
        try:
            profiles = {
                name: EndpointProfile.from_dict(payload[name])
                for name in ("ipv6", "ipv4")
                if name in payload
            }
        except (TypeError, ValueError) as exc:
            return jsonify({"ok": False, "error": f"invalid endpoint profile: {exc}"}), 400
        for name, endpoint in (("ipv6", ipv6), ("ipv4", ipv4)):
            if name in profiles:
                endpoint.apply_profile(profiles[name])
        return jsonify({"ok": True, "ipv6": ipv6.snapshot(), "ipv4": ipv4.snapshot()})

    @app.post("/reset")
    def reset():
        with state.lock:
            if state.running:
                return jsonify({"ok": False, "error": "a round is still running"}), 409
            ipv6.reset_counters()
            ipv4.reset_counters()
            state.last_result = None
        return jsonify({"ok": True, "ipv6": ipv6.snapshot(), "ipv4": ipv4.snapshot()})

    @app.post("/run")
    def run_round():
        payload = request.get_json(silent=True) or {}
        with state.lock:
            if state.running:
                return jsonify({"ok": False, "error": "a round is already running"}), 409
            state.running = True
        try:
            backup_delay = float(
                payload.get("backup_delay", settings["backup_delay"])
            )
            total_deadline = float(
                payload.get("total_deadline", settings["total_deadline"])
            )
            if backup_delay < 0 or total_deadline <= 0:
                raise ValueError("候补等待不能为负，总连接时限必须大于 0")
            profiles = {
                name: EndpointProfile.from_dict(payload[name])
                for name in ("ipv6", "ipv4")
                if name in payload
            }
        except (TypeError, ValueError) as exc:
            with state.lock:
                state.running = False
            return jsonify({"ok": False, "error": f"参数无效：{exc}"}), 400

        ipv6.reset_counters()
        ipv4.reset_counters()
        for name, endpoint in (("ipv6", ipv6), ("ipv4", ipv4)):
            if name in profiles:
                endpoint.apply_profile(profiles[name])

        try:
            round_ = DialRound(
                ipv6_target=ipv6.address,
                ipv4_target=ipv4.address,
                ca_file=cert.ca_path,
                backup_delay=backup_delay,
                total_deadline=total_deadline,
                on_dial=_dial_recorder(ipv6, ipv4),
            )
            result = round_.run().as_dict()
            # Let endpoint worker threads record a client close as a
            # cancellation before the page reads the round's counters.
            ipv6.wait_quiet(0.5)
            ipv4.wait_quiet(0.5)
            state.last_result = result
            return jsonify(
                {
                    "ok": True,
                    "result": result,
                    "ipv6": ipv6.snapshot(),
                    "ipv4": ipv4.snapshot(),
                }
            )
        finally:
            with state.lock:
                state.running = False

    @app.get("/healthz")
    def healthz():
        return jsonify({"ok": True, "cert": cert_info})

    return app


def _dial_recorder(ipv6: TLSEndpoint, ipv4: TLSEndpoint):
    def record(family: str) -> None:
        (ipv6 if family == "ipv6" else ipv4).note_dial()

    return record


def main() -> None:
    settings = default_settings()
    app = create_app(settings)
    print(
        f"IPv6 endpoint: [{settings['ipv6_host']}]:{app.extensions['rehearsal'].ipv6.port}"
    )
    print(
        f"IPv4 endpoint: [{settings['ipv4_host']}]:{app.extensions['rehearsal'].ipv4.port}"
    )
    print(f"Rehearsal page: http://{settings['host']}:{settings['port']}/")
    app.run(host=settings["host"], port=settings["port"], threaded=True)


if __name__ == "__main__":
    main()
