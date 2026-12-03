"""Local CA and server certificate for the rehearsal endpoints.

The certificates are generated once and cached under ``instance/certs``.  The
server certificate is valid for ``localhost``, ``::1`` and ``127.0.0.1`` so the
dialer can verify the peer name for both address families.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import os
from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

CA_FILE = "ca.pem"
CERT_FILE = "server.pem"
KEY_FILE = "server-key.pem"


@dataclass(frozen=True)
class CertificateInfo:
    directory: str
    ca_path: str
    cert_path: str
    key_path: str

    @property
    def subject(self) -> str:
        return "CN=rehearsal.local"

    def as_dict(self) -> dict:
        cert = _load_certificate(self.cert_path)
        san = []
        try:
            extension = cert.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            )
            for name in extension.value:
                san.append(str(name.value))
        except x509.ExtensionNotFound:
            pass
        return {
            "directory": self.directory,
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "san": san,
            "not_before": cert.not_valid_before_utc.isoformat(),
            "not_after": cert.not_valid_after_utc.isoformat(),
            "fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(":"),
        }


def ensure_certificates(directory: str) -> CertificateInfo:
    """Create the CA and leaf certificate if they are missing or stale."""
    os.makedirs(directory, exist_ok=True)
    info = CertificateInfo(
        directory=directory,
        ca_path=os.path.join(directory, CA_FILE),
        cert_path=os.path.join(directory, CERT_FILE),
        key_path=os.path.join(directory, KEY_FILE),
    )
    if _certificates_usable(info):
        return info
    _generate(info)
    return info


def _certificates_usable(info: CertificateInfo) -> bool:
    paths = (info.ca_path, info.cert_path, info.key_path)
    if not all(os.path.exists(path) for path in paths):
        return False
    try:
        cert = _load_certificate(info.cert_path)
        _load_certificate(info.ca_path)
    except (ValueError, OSError):
        return False
    now = dt.datetime.now(dt.timezone.utc)
    # Refresh a day before expiry so a long-lived deployment never breaks.
    return cert.not_valid_after_utc - now > dt.timedelta(days=1)


def _load_certificate(path: str) -> x509.Certificate:
    with open(path, "rb") as handle:
        return x509.load_pem_x509_certificate(handle.read())


def _generate(info: CertificateInfo) -> None:
    now = dt.datetime.now(dt.timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Artifact Rehearsal"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Artifact Rehearsal Local CA"),
        ]
    )
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=90))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_name = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Artifact Rehearsal"),
            x509.NameAttribute(NameOID.COMMON_NAME, "rehearsal.local"),
        ]
    )
    san = x509.SubjectAlternativeName(
        [
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.IPv6Address("::1")),
            x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
        ]
    )
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=60))
        .add_extension(san, critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    _write(info.ca_path, ca_cert.public_bytes(serialization.Encoding.PEM))
    _write(info.cert_path, leaf_cert.public_bytes(serialization.Encoding.PEM))
    _write(
        info.key_path,
        leaf_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        ),
    )
    os.chmod(info.key_path, 0o600)


def make_self_signed(directory: str) -> tuple[str, str]:
    """Return a (cert, key) pair that leaf-certificate verification rejects.

    Used by the "bad certificate" endpoint mode: the certificate is perfectly
    valid TLS material, it simply is not signed by the rehearsal CA.
    """
    os.makedirs(directory, exist_ok=True)
    cert_path = os.path.join(directory, "untrusted.pem")
    key_path = os.path.join(directory, "untrusted-key.pem")
    if os.path.exists(cert_path) and os.path.exists(key_path):
        try:
            cert = _load_certificate(cert_path)
            if cert.not_valid_after_utc > dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1):
                return cert_path, key_path
        except (ValueError, OSError):
            pass
    now = dt.datetime.now(dt.timezone.utc)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "not-the-rehearsal-ca")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.IPv6Address("::1")),
                    x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    _write(cert_path, cert.public_bytes(serialization.Encoding.PEM))
    _write(
        key_path,
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        ),
    )
    os.chmod(key_path, 0o600)
    return cert_path, key_path


def _write(path: str, data: bytes) -> None:
    tmp = f"{path}.tmp"
    with open(tmp, "wb") as handle:
        handle.write(data)
    os.replace(tmp, path)
