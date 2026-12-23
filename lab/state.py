"""What one run of the lab invents: certificates, passwords and people. Never leaves lab/.state."""

from __future__ import annotations

import datetime as dt
import json
import os
import secrets
import shutil
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path

import pyotp
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

HOME = Path(__file__).resolve().parent
STATE = HOME / ".state"
FILE = STATE / "lab.json"
VALID_DAYS = 30
NAMES = ("idp.localhost", "mail.lab.test", "webhook.lab.test")
CLOUD_NAMES = (
    "management.azure.com",
    "graph.microsoft.com",
    "login.microsoftonline.com",
    "oauth2.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "storage.googleapis.com",
    "compute.googleapis.com",
    "iam.googleapis.com",
)
AWS_NAMES = (
    "sts.amazonaws.com",
    "iam.amazonaws.com",
    "ec2.us-east-1.amazonaws.com",
    "s3.us-east-1.amazonaws.com",
    "rds.us-east-1.amazonaws.com",
    "cloudtrail.us-east-1.amazonaws.com",
)
# Scripts the containers run, copied next to the certificates so that they can read them.
SCRIPTS = ("webhook_sink.py", "clouds.py", "analyst.py", "aws_seed.py")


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
    clouds: dict[str, dict[str, dict[str, str]]] = field(default_factory=lambda: _cloud_customers())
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


def _cloud_customers() -> dict[str, dict[str, dict[str, str]]]:
    """Two customers per cloud. The weak ones have the ids that the recorded answers mention."""
    weak_subscription = "00000000-0000-0000-0000-000000000001"
    azure, gcp = {}, {}
    for name in ("weak", "hardened"):
        azure[name] = {
            "subscription": weak_subscription if name == "weak" else str(uuid.uuid4()),
            "tenant": str(uuid.uuid4()),
            "client_id": str(uuid.uuid4()),
            "client_secret": secrets.token_urlsafe(24),
        }
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        project = "audit-project" if name == "weak" else "careful-project"
        gcp[name] = {
            "project": project,
            "client_email": f"audidash@{project}.iam.gserviceaccount.com",
            "private_key": key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ).decode(),
            "public_key": key.public_key()
            .public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            .decode(),
        }
    return {"azure": azure, "gcp": gcp}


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


def make_certificates(lab: Lab) -> None:
    """A throwaway CA (its key is not kept), a certificate for the services and one for the clouds.

    The CA is only trusted inside the lab's containers, never by this computer.
    """
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = (
        _builder("AudiDashboard lab", "AudiDashboard lab", ca_key.public_key())
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), False)
        .add_extension(_usage(sign_certificates=True), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    tls = STATE / "tls"
    tls.mkdir(parents=True, exist_ok=True)
    (tls / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    _certificate(tls, "server", NAMES, ca_key)
    _certificate(tls, "clouds", CLOUD_NAMES, ca_key)
    _certificate(tls, "aws", AWS_NAMES, ca_key)
    known = {
        cloud: {
            name: {k: v for k, v in customer.items() if k != "private_key"}
            for name, customer in customers.items()
        }
        for cloud, customers in lab.clouds.items()
    }
    (tls / "clouds.json").write_text(json.dumps(known), encoding="utf-8")
    copy_scripts()


def copy_scripts() -> None:
    tls = STATE / "tls"
    for name in SCRIPTS:
        shutil.copyfile(HOME / name, tls / name)
    if os.name == "posix":  # other users read them inside the containers; good for this lab only
        tls.chmod(0o755)
        for path in tls.iterdir():
            path.chmod(0o644)


def _certificate(
    tls: Path, name: str, hosts: tuple[str, ...], ca_key: ec.EllipticCurvePrivateKey
) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    names = x509.SubjectAlternativeName([x509.DNSName(host) for host in hosts])
    cert = (
        _builder(f"lab {name}", "AudiDashboard lab", key.public_key())
        .add_extension(names, critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False
        )
        .add_extension(_usage(sign_certificates=False), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    (tls / f"{name}.pem").write_bytes(cert.public_bytes(pem))
    (tls / f"{name}.key").write_bytes(
        key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )


def certificates_are_good() -> bool:
    """All there, and valid for another week."""
    tls = STATE / "tls"
    names = [f"{n}.{kind}" for n in ("server", "clouds", "aws") for kind in ("pem", "key")]
    if not all((tls / name).is_file() for name in ("ca.pem", "clouds.json", *names)):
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
