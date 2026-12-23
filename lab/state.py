"""What one run of the lab invents: certificates, passwords and people. Never leaves lab/.state."""

from __future__ import annotations

import datetime as dt
import json
import os
import secrets
import shutil
from dataclasses import asdict, dataclass, field
from pathlib import Path

import pyotp
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

HOME = Path(__file__).resolve().parent
STATE = HOME / ".state"
FILE = STATE / "lab.json"
VALID_DAYS = 30
NAMES = ("idp.localhost", "mail.lab.test", "webhook.lab.test")


@dataclass
class Person:
    username: str
    group: str  # "" = in no group
    second_factor: bool
    password: str = field(default_factory=lambda: secrets.token_urlsafe(12))
    totp_secret: str = field(default_factory=pyotp.random_base32)


@dataclass
class Lab:
    keycloak_password: str = field(default_factory=lambda: secrets.token_urlsafe(24))
    client_secret: str = field(default_factory=lambda: secrets.token_urlsafe(32))
    smtp_password: str = field(default_factory=lambda: secrets.token_urlsafe(16))
    admin_password: str = ""  # the local administrator, created through /setup
    admin_totp_secret: str = ""
    people: list[Person] = field(
        default_factory=lambda: [
            Person("ana", "audidash-admins", True),
            Person("bruno", "audidash-analysts", True),
            Person("carla", "", True),
            Person("davi", "audidash-admins", False),
        ]
    )

    def person(self, username: str) -> Person:
        return next(p for p in self.people if p.username == username)

    def save(self) -> None:
        STATE.mkdir(mode=0o700, exist_ok=True)
        temp = FILE.with_suffix(".tmp")
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(asdict(self), handle, indent=2)
        os.replace(temp, FILE)


def load() -> Lab | None:
    if not FILE.is_file():
        return None
    data = json.loads(FILE.read_text(encoding="utf-8"))
    data["people"] = [Person(**p) for p in data["people"]]
    return Lab(**data)


def _builder(subject: str, issuer: str, key: ec.EllipticCurvePublicKey) -> x509.CertificateBuilder:
    now = dt.datetime.now(dt.UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)]))
        .public_key(key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(hours=1))
        .not_valid_after(now + dt.timedelta(days=VALID_DAYS))
    )


def make_certificates() -> None:
    """A throwaway CA (its key is not kept) and one certificate for the three lab services."""
    ca_key, key = (ec.generate_private_key(ec.SECP256R1()) for _ in range(2))
    ca = (
        _builder("AudiDashboard lab", "AudiDashboard lab", ca_key.public_key())
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), False)
        .add_extension(_usage(sign_certificates=True), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    names = x509.SubjectAlternativeName([x509.DNSName(name) for name in NAMES])
    cert = (
        _builder("lab services", "AudiDashboard lab", key.public_key())
        .add_extension(names, critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False
        )
        .add_extension(_usage(sign_certificates=False), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    tls = STATE / "tls"
    tls.mkdir(parents=True, exist_ok=True)
    pem = serialization.Encoding.PEM
    (tls / "ca.pem").write_bytes(ca.public_bytes(pem))
    (tls / "server.pem").write_bytes(cert.public_bytes(pem))
    (tls / "server.key").write_bytes(
        key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    shutil.copyfile(HOME / "webhook_sink.py", tls / "webhook_sink.py")
    if os.name == "posix":  # other users read them inside the containers; good for this lab only
        tls.chmod(0o755)
        for path in tls.iterdir():
            path.chmod(0o644)


def certificates_are_good() -> bool:
    """All there, and valid for another week."""
    tls = STATE / "tls"
    names = ("ca.pem", "server.pem", "server.key", "webhook_sink.py")
    if not all((tls / name).is_file() for name in names):
        return False
    cert = x509.load_pem_x509_certificate((tls / "server.pem").read_bytes())
    return cert.not_valid_after_utc > dt.datetime.now(dt.UTC) + dt.timedelta(days=7)


def _usage(*, sign_certificates: bool) -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=not sign_certificates,
        key_cert_sign=sign_certificates,
        crl_sign=sign_certificates,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        encipher_only=False,
        decipher_only=False,
    )
