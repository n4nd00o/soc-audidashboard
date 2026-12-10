# ruff: noqa: E501  (the fictitious findings read best as one row each)
"""Maintainer tool: a local dashboard full of fictitious data, for the README screenshots.

Creates a throwaway SQLite database with seven fictitious assets and a month of audit runs
(findings that appear and get fixed over time), then serves the dashboard on this machine only:

    uv run python tools/screenshots/seed_server.py --port 8765

It asks for the admin password (hidden) and prints no secret: the dashboard sets up the TOTP on the
first login. Nothing here touches a real server, a real asset or the analyst's own configuration.
"""

import argparse
import ipaddress
import secrets
import sys
import tempfile
import uuid
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from audidash_core.findings import Category, Finding, Severity
from audidash_core.manifest import TargetType
from audidash_core.runner import RunResult, RunStatus
from audidash_core.scoring import Criticality
from audidash_server import clock
from audidash_server.app import create_app
from audidash_server.auth.passwords import hash_password
from audidash_server.auth.totp import encrypt_totp_secret, totp_secret_new
from audidash_server.db import init_db, make_engine, make_sessionmaker
from audidash_server.models import Asset, Device, Role, User
from audidash_server.services.ingest import ingest_run
from audidash_server.settings import Settings
from pydantic import SecretStr
from sqlalchemy.orm import Session as DbSession

DAYS = 30
RUN_EVERY_DAYS = 3
USERNAME = "demo-admin"


@dataclass(frozen=True)
class DemoAsset:
    name: str
    address: str
    kind: TargetType
    criticality: Criticality


@dataclass(frozen=True)
class DemoFinding:
    """One finding on one asset, open from ``first`` to ``fixed`` (days ago; None = still open)."""

    asset: str
    plugin: str
    id: str
    title: str
    severity: Severity
    category: Category
    first: int
    fixed: int | None = None
    key: str | None = None
    evidence: str = ""


@dataclass(frozen=True)
class Login:
    username: str
    password: str
    totp_secret: str | None


ASSETS = (
    DemoAsset("loja-web", "loja.example.test", TargetType.web, Criticality.high),
    DemoAsset("portal-tls", "portal.example.test", TargetType.web, Criticality.medium),
    DemoAsset("srv-db-01", "db01.example.test", TargetType.linux, Criticality.high),
    DemoAsset("win-ad-01", "ad01.example.test", TargetType.windows, Criticality.high),
    DemoAsset("prod-aws", "123456789012", TargetType.aws, Criticality.high),
    DemoAsset(
        "prod-azure", "00000000-0000-0000-0000-000000000001", TargetType.azure, Criticality.medium
    ),
    DemoAsset("dados-gcp", "demo-analytics-123", TargetType.gcp, Criticality.medium),
)

S, C = Severity, Category
FINDINGS = (
    DemoFinding("loja-web", "http-security-headers", "HTTP-NO-HSTS", "Cabeçalho HSTS ausente", S.medium, C.misconfiguration, 29),
    DemoFinding("loja-web", "http-security-headers", "HTTP-NO-CSP", "Content-Security-Policy ausente", S.low, C.misconfiguration, 29),
    DemoFinding("loja-web", "http-security-headers", "HTTP-SERVER-BANNER", "Servidor revela a versão no banner", S.low, C.misconfiguration, 29, 12),
    DemoFinding("portal-tls", "tls-certificate-check", "TLS-EXPIRING", "Certificado TLS expira em 12 dias", S.high, C.misconfiguration, 8),
    DemoFinding("portal-tls", "tls-certificate-check", "TLS-WEAK-PROTOCOL", "TLS 1.0 ainda aceito", S.medium, C.vulnerability, 29, 15),
    DemoFinding("srv-db-01", "linux-ssh-hardening", "LNX-SSH-ROOT-LOGIN", "Login SSH como root permitido", S.high, C.misconfiguration, 29, 20),
    DemoFinding("srv-db-01", "linux-ssh-hardening", "LNX-SSH-PASSWORD-AUTH", "Autenticação SSH por senha habilitada", S.medium, C.misconfiguration, 29),
    DemoFinding("srv-db-01", "linux-pending-updates", "LNX-UPD-SECURITY", "14 atualizações de segurança pendentes", S.high, C.vulnerability, 29, 6),
    DemoFinding("srv-db-01", "linux-pending-updates", "LNX-UPD-SECURITY", "3 atualizações de segurança pendentes", S.medium, C.vulnerability, 4),
    DemoFinding("win-ad-01", "windows-smbv1-rdp-nla", "WIN-SMB1-ENABLED", "SMBv1 habilitado", S.critical, C.vulnerability, 29, 24, evidence="EnableSMB1Protocol=True"),
    DemoFinding("win-ad-01", "windows-smbv1-rdp-nla", "WIN-RDP-NO-NLA", "RDP sem autenticação em nível de rede (NLA)", S.high, C.misconfiguration, 29, 13),
    DemoFinding("portal-tls", "tls-certificate-check", "TLS-EXPIRED", "Certificado TLS expirado", S.critical, C.misconfiguration, 29, 21, evidence="notAfter=2026-11-15"),
    DemoFinding("prod-aws", "aws-s3-public-buckets", "S3-ACL-PUBLIC", "A ACL do bucket S3 concede acesso público: fotos-antigas", S.critical, C.misconfiguration, 29, 14, key="fotos-antigas"),
    DemoFinding("prod-aws", "aws-security-groups-open", "SG-OPEN-PORT-22", "Security group aberto à Internet em SSH (22): sg-0a1b2c3d", S.high, C.misconfiguration, 29, 10, key="us-east-1:sg-0a1b2c3d"),
    DemoFinding("srv-db-01", "linux-accounts-sudoers", "LNX-ACC-UID0", "Conta extra com UID 0: backup2", S.critical, C.suspicious, 5, evidence="/etc/passwd: backup2:x:0:0"),
    DemoFinding("win-ad-01", "windows-password-lockout-policy", "WIN-PWD-MIN-LENGTH", "Senha mínima com 7 caracteres", S.medium, C.compliance, 29),
    DemoFinding("prod-aws", "aws-s3-public-buckets", "S3-POLICY-PUBLIC", "A política do bucket S3 o torna público: export-relatorios", S.high, C.misconfiguration, 18, key="export-relatorios", evidence="bucket=export-relatorios; policyStatus.IsPublic=true"),
    DemoFinding("prod-aws", "aws-iam-mfa-and-keys", "IAM-CONSOLE-USER-NO-MFA", "Usuário IAM com acesso ao console e sem MFA: m***@example.test", S.high, C.misconfiguration, 29, key="id-demo-0001"),
    DemoFinding("prod-aws", "aws-iam-mfa-and-keys", "IAM-ACCESS-KEY-OLD-1", "Chave de acesso 1 com mais de 90 dias sem rotação", S.medium, C.misconfiguration, 29, 9, key="deploy-ci"),
    DemoFinding("prod-aws", "aws-cloudtrail", "CLOUDTRAIL-NO-MULTIREGION", "Nenhuma trilha multirregião está registrando eventos", S.high, C.misconfiguration, 29, 17),
    DemoFinding("prod-azure", "azure-nsg-open", "NSG-OPEN-PORT-3389", "NSG aberto à Internet em RDP (3389): nsg-jump", S.high, C.misconfiguration, 11, key="nsg-jump"),
    DemoFinding("prod-azure", "azure-storage-public", "STORAGE-WEAK-TLS", "A conta de armazenamento aceita versões antigas do TLS: stdemo", S.medium, C.misconfiguration, 29, key="stdemo"),
    DemoFinding("dados-gcp", "gcp-firewall-open", "GCP-FW-OPEN-PORT-22", "Regra de firewall aberta à Internet em SSH (22): allow-ssh", S.high, C.misconfiguration, 29, 3, key="allow-ssh"),
    DemoFinding("dados-gcp", "gcp-service-account-keys", "SA-KEY-OLD", "Chave de conta de serviço com mais de 90 dias: etl", S.medium, C.misconfiguration, 29, key="etl:k1"),
)  # fmt: skip


def dev_settings(directory: Path) -> Settings:
    """Dev-mode settings on a SQLite file in ``directory`` (created if needed). The secret key
    is derived from the directory, so a second call on the same database can read it."""
    data = directory / "data"
    data.mkdir(parents=True, exist_ok=True)
    key_file = directory / "secret.key"
    if not key_file.exists():
        key_file.write_text(secrets.token_urlsafe(48), encoding="ascii")
    return Settings(
        dev_mode=True,
        data_dir=data,
        database_url=f"sqlite:///{(directory / 'demo.db').as_posix()}",
        secret_key=SecretStr(key_file.read_text(encoding="ascii")),
    )


@contextmanager
def frozen_at(moment: datetime) -> Iterator[None]:
    """Make the server believe it is ``moment`` (ingestion and history use ``clock.now``)."""
    original = clock.now
    clock.now = lambda: moment
    try:
        yield
    finally:
        clock.now = original


def _people(
    db: DbSession, settings: Settings, now: datetime, password: str | None, with_totp: bool
) -> tuple[User, Device, Login]:
    login = Login(
        USERNAME, password or secrets.token_urlsafe(24), totp_secret_new() if with_totp else None
    )
    created = now - timedelta(days=DAYS + 1)
    user = User(
        id=uuid.uuid4(),
        username=login.username,
        password_hash=hash_password(login.password),
        totp_secret_enc=(
            encrypt_totp_secret(login.totp_secret, settings.secret_key.get_secret_value())
            if login.totp_secret
            else None  # set up by the dashboard on the first login
        ),
        role=Role.admin,
        failed_logins=0,
        created_at=created,
    )
    device = Device(
        id=uuid.uuid4(), name="notebook-analista", owner_user_id=user.id, created_at=created
    )
    assets = [
        Asset(id=uuid.uuid4(), name=a.name, address=a.address, asset_type=a.kind,
              criticality=a.criticality, tags=["demo"], created_at=created)
        for a in ASSETS
    ]  # fmt: skip
    db.add(user)
    db.flush()  # the device and the runs reference the user
    db.add_all([device, *assets])
    db.commit()
    return user, device, login


def _open_on(finding: DemoFinding, days_ago: int) -> bool:
    return finding.first >= days_ago and (finding.fixed is None or finding.fixed < days_ago)


def _result(asset: DemoAsset, plugin: str, days_ago: int, at: datetime) -> RunResult:
    found = [
        Finding(id=f.id, title=f.title, severity=f.severity, category=f.category,
                target=asset.address, item_key=f.key,
                evidence=f.evidence or f"alvo={asset.address}; verificação={f.id}",
                recommendation="Corrija a configuração conforme a referência CIS e audite de novo.",
                references=["CIS Benchmarks", "ISO27002:2022 8.9"])
        for f in FINDINGS
        if f.asset == asset.name and f.plugin == plugin and _open_on(f, days_ago)
    ]  # fmt: skip
    return RunResult(plugin_id=plugin, plugin_version="0.1.0", target=asset.address,
                     status=RunStatus.ok, reason=None, findings=found, warnings=[],
                     started_at=at - timedelta(seconds=40), finished_at=at, stderr_tail="",
                     manifest_sha256="0" * 64, trust="official")  # fmt: skip


def _plugins_of(asset: DemoAsset) -> list[str]:
    return sorted({f.plugin for f in FINDINGS if f.asset == asset.name})


def seed(
    settings: Settings,
    *,
    now: datetime | None = None,
    password: str | None = None,
    with_totp: bool = True,
) -> Login:
    """Fill a new database with the fictitious assets and a month of runs; the admin login.

    ``password`` defaults to a random one. Without ``with_totp`` the dashboard asks for the TOTP
    set-up on the first login, so no secret has to be shown here.
    """
    now = now or datetime.now(UTC)
    engine = make_engine(settings.database_url)
    init_db(engine)
    with make_sessionmaker(engine)() as db:
        user, device, login = _people(db, settings, now, password, with_totp)
        for days_ago in sorted({*range(0, DAYS, RUN_EVERY_DAYS), DAYS - 1}, reverse=True):
            for hour, asset in enumerate(ASSETS):
                at = now - timedelta(days=days_ago, hours=len(ASSETS) - hour)
                for plugin in _plugins_of(asset):
                    with frozen_at(at):
                        ingest_run(db, run_id=uuid.uuid4(), asset_name=asset.name,
                                   result=_result(asset, plugin, days_ago, at),
                                   device=device, user=user)  # fmt: skip
    engine.dispose()
    return login


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Local dashboard with fictitious data.")
    parser.add_argument("--host", default="127.0.0.1", help="loopback only (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--dry-run", action="store_true", help="check the options and stop")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        loopback = ipaddress.ip_address(args.host).is_loopback
    except ValueError:
        loopback = False
    if not loopback:
        raise SystemExit("--host must be a loopback address: this data is for screenshots only")
    if args.dry_run:
        return 0
    import getpass

    import uvicorn  # only needed to serve

    password = getpass.getpass(f"Senha para o usuário {USERNAME} (mínimo 12 caracteres): ")
    if len(password) < 12:
        raise SystemExit("a senha precisa ter pelo menos 12 caracteres")
    host = f"[{args.host}]" if ":" in args.host else args.host
    with tempfile.TemporaryDirectory(prefix="audidash-demo-", ignore_cleanup_errors=True) as tmp:
        settings = dev_settings(Path(tmp))
        seed(settings, password=password, with_totp=False)
        print(f"dashboard: http://{host}:{args.port}/login  usuário: {USERNAME}", flush=True)
        print("No primeiro login, o dashboard mostra como configurar o autenticador.", flush=True)
        app = create_app(settings)
        try:
            uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
        finally:
            app.state.engine.dispose()  # let the temporary folder be removed (Windows)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
