"""Client side of the server API: enroll, login, assets and run --upload.

The CLI talks to the real server app in-process: an httpx transport forwards requests to the
FastAPI app and injects the headers Caddy would add after terminating mTLS (the fingerprint of
the device certificate the client enrolled with). The TLS pinning itself is tested separately
against a local ``ssl`` server.
"""

import datetime as dt
import getpass
import hashlib
import io
import json
import ssl
import sys
import threading
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import httpx
import pyotp
import pytest
from audidash_core import cli_run, cli_server, runner_common
from audidash_core.cli import main
from audidash_core.client import api, identity, local_targets, service
from audidash_core.client import config as client_config
from audidash_core.client.api import ApiClient, ApiError
from audidash_core.client.config import ClientConfig, ClientError
from audidash_core.manifest import TargetType
from audidash_core.scoring import Criticality
from audidash_server import clock
from audidash_server.app import create_app
from audidash_server.auth.passwords import hash_password
from audidash_server.auth.totp import encrypt_totp_secret, totp_secret_new
from audidash_server.ca import load_or_create_ca
from audidash_server.models import Asset, Role, Run, User, VerifiedPlugin
from audidash_server.services.enrollment import create_enrollment_token
from audidash_server.settings import Settings
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from fastapi.testclient import TestClient
from sqlalchemy import select
from test_cli import make_plugin

PASSWORD = "Corr3ct-Horse-Battery-Staple"  # noqa: S105 - test fixture value
NOW = dt.datetime(2026, 11, 25, 12, 0, 10, tzinfo=dt.UTC)
SERVER = "https://testserver"
API = "https://testserver"
posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")


class ProxyTransport(httpx.BaseTransport):
    """Forward to the server app, adding the headers Caddy sets after verifying mTLS."""

    def __init__(self, app_client: TestClient, secret: str, config_dir: Path) -> None:
        self.app_client = app_client
        self.secret = secret
        self.config_dir = config_dir
        self.fail_runs: tuple[int, str] | None = None
        self.requests: list[tuple[str, str]] = []
        self.ca_pem_override: bytes | None = None
        self.enroll_ca_suffix: str | None = None

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append((request.method, request.url.path))
        if self.ca_pem_override is not None and request.url.path == "/ca.pem":
            return httpx.Response(200, content=self.ca_pem_override, request=request)
        if self.fail_runs and request.url.path == "/api/v1/runs":
            status, detail = self.fail_runs
            return httpx.Response(status, json={"detail": detail}, request=request)
        headers = dict(request.headers)
        cert = self.config_dir / "device.crt"
        if cert.exists():
            headers["X-Audidash-Proxy-Secret"] = self.secret
            headers["X-Client-Cert-Fingerprint"] = identity.cert_fingerprint(cert.read_bytes())
        r = self.app_client.request(
            request.method, str(request.url), content=request.content, headers=headers
        )
        content = r.content
        if self.enroll_ca_suffix is not None and request.url.path == "/enroll":
            body = r.json()
            body["ca_pem"] += self.enroll_ca_suffix
            content = json.dumps(body).encode()
        skip = {"content-encoding", "content-length", "transfer-encoding"}
        return httpx.Response(
            r.status_code,
            headers=[(k, v) for k, v in r.headers.items() if k.lower() not in skip],
            content=content,
            request=request,
        )


@dataclass
class Env:
    app_client: TestClient
    settings: Settings
    config_dir: Path
    transport: ProxyTransport
    user: str
    totp_secret: str

    def new_token(self) -> str:
        with self.app_client.app.state.sessionmaker() as s:  # type: ignore[attr-defined]
            admin = s.scalars(select(User)).first()
            assert admin is not None
            token = create_enrollment_token(s, admin.id)
            s.commit()
        return token

    def ca_fingerprint(self) -> str:
        ca = load_or_create_ca(self.settings.data_dir, self.settings.ca_passphrase)
        return ca.fingerprint_sha256()

    def totp(self) -> str:
        return pyotp.TOTP(self.totp_secret).at(NOW)

    def add_asset(self, name: str = "srv1", address: str | None = "srv1.local") -> None:
        with self.app_client.app.state.sessionmaker() as s:  # type: ignore[attr-defined]
            s.add(
                Asset(
                    name=name,
                    address=address,
                    asset_type=TargetType.linux,
                    criticality=Criticality.high,
                    tags=[],
                    created_at=NOW,
                )
            )
            s.commit()

    def runs(self) -> list[Run]:
        with self.app_client.app.state.sessionmaker() as s:  # type: ignore[attr-defined]
            return list(s.scalars(select(Run)).all())

    def enroll_args(self, *extra: str, token: str | None = None) -> list[str]:
        return [
            "enroll",
            "--server",
            SERVER,
            "--api",
            API,
            f"--token={token or self.new_token()}",  # '=' form: urlsafe tokens may start with '-'
            "--name",
            "my laptop",
            *extra,
        ]

    def enroll(self) -> None:
        assert main(self.enroll_args("--ca-fingerprint", self.ca_fingerprint())) == 0

    def login(self, monkeypatch: pytest.MonkeyPatch, code: str | None = None) -> int:
        monkeypatch.setattr("builtins.input", _inputs(self.user, code or self.totp()))
        monkeypatch.setattr(getpass, "getpass", lambda _prompt="": PASSWORD)
        return main(["login"])


def _inputs(*answers: str) -> Callable[[str], str]:
    queue = list(answers)

    def _answer(_prompt: str = "") -> str:
        return queue.pop(0)

    return _answer


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Env:
    settings = Settings(
        dev_mode=True,
        data_dir=(tmp_path / "data"),
        database_url=f"sqlite:///{(tmp_path / 'audidash.db').as_posix()}",
    )
    settings.data_dir.mkdir()
    app_client = TestClient(create_app(settings), base_url="https://testserver")
    secret = totp_secret_new()
    with app_client.app.state.sessionmaker() as s:  # type: ignore[attr-defined]
        s.add(
            User(
                id=uuid.uuid4(),
                username="alice",
                password_hash=hash_password(PASSWORD),
                totp_secret_enc=encrypt_totp_secret(secret, settings.secret_key.get_secret_value()),
                role=Role.admin,
                failed_logins=0,
                created_at=NOW,
            )
        )
        s.commit()
    config_dir = tmp_path / "cfg" / "audidash"
    transport = ProxyTransport(app_client, settings.proxy_secret.get_secret_value(), config_dir)
    monkeypatch.setattr(clock, "now", lambda: NOW)
    monkeypatch.setattr(client_config, "utcnow", lambda: NOW)
    # Run times come from the same frozen clock (the server rejects times > 24 h ahead).
    monkeypatch.setattr(runner_common, "_now", lambda: NOW)
    monkeypatch.setattr(client_config, "default_config_dir", lambda: config_dir)
    monkeypatch.setattr(cli_server, "make_transport", lambda _directory: transport)
    return Env(app_client, settings, config_dir, transport, "alice", secret)


def _files(directory: Path) -> list[str]:
    return sorted(p.name for p in directory.glob("*")) if directory.exists() else []


# ------------------------------------------------------------------ enroll


def test_enroll_writes_identity_files(env: Env, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(env.enroll_args("--ca-fingerprint", env.ca_fingerprint())) == 0
    assert _files(env.config_dir) == ["ca.crt", "device.crt", "device.key", "server.json"]
    info = json.loads((env.config_dir / "server.json").read_text())
    assert info["dashboard_url"] == SERVER and info["api_url"] == API
    key = serialization.load_pem_private_key((env.config_dir / "device.key").read_bytes(), None)
    assert isinstance(key, ec.EllipticCurvePrivateKey)
    cert = x509.load_pem_x509_certificate((env.config_dir / "device.crt").read_bytes())
    assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == info["device_id"]
    assert "Enrolled device" in capsys.readouterr().out


@posix_only
def test_enroll_permissions(env: Env) -> None:
    env.enroll()
    assert (env.config_dir.stat().st_mode & 0o777) == 0o700
    assert (env.config_dir / "device.key").stat().st_mode & 0o777 == 0o600


def test_enroll_ca_fingerprint_mismatch_writes_nothing(
    env: Env, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(env.enroll_args("--ca-fingerprint", "ab" * 32)) == 1
    assert "CA fingerprint mismatch" in capsys.readouterr().err
    assert _files(env.config_dir) == []


def test_enroll_checks_the_ca_before_sending_the_token(env: Env) -> None:
    assert main(env.enroll_args("--ca-fingerprint", "ab" * 32)) == 1
    assert env.transport.requests == [("GET", "/ca.pem")]  # the token never left
    env.transport.requests.clear()
    assert main(env.enroll_args("--ca-fingerprint", env.ca_fingerprint())) == 0
    assert env.transport.requests[:2] == [("GET", "/ca.pem"), ("POST", "/enroll")]


def test_enroll_refuses_garbage_ca_download(env: Env, capsys: pytest.CaptureFixture[str]) -> None:
    env.transport.ca_pem_override = b"not a certificate"
    assert main(env.enroll_args("--ca-fingerprint", env.ca_fingerprint())) == 1
    assert "CA certificate" in capsys.readouterr().err
    assert ("POST", "/enroll") not in env.transport.requests


def test_enroll_refuses_enroll_response_with_another_ca(
    env: Env, capsys: pytest.CaptureFixture[str]
) -> None:
    _key, other = _make_ca("attacker CA")
    env.transport.ca_pem_override = _pem(other)
    fp = identity.cert_fingerprint(_pem(other))
    assert main(env.enroll_args("--ca-fingerprint", fp)) == 1
    assert "different CA" in capsys.readouterr().err
    assert _files(env.config_dir) == []


def _real_ca_pem(env: Env) -> bytes:
    return load_or_create_ca(env.settings.data_dir, env.settings.ca_passphrase).cert_pem


def test_enroll_refuses_a_ca_bundle_before_sending_the_token(
    env: Env, capsys: pytest.CaptureFixture[str]
) -> None:
    # genuine CA first (passes a first-block fingerprint check) + attacker CA appended
    _key, evil = _make_ca("attacker CA")
    env.transport.ca_pem_override = _real_ca_pem(env) + _pem(evil)
    assert main(env.enroll_args("--ca-fingerprint", env.ca_fingerprint())) == 1
    assert "exactly one" in capsys.readouterr().err
    assert ("POST", "/enroll") not in env.transport.requests
    assert _files(env.config_dir) == []


def test_enroll_refuses_ca_with_trailing_garbage(env: Env) -> None:
    env.transport.ca_pem_override = _real_ca_pem(env) + b"junk"
    assert main(env.enroll_args("--ca-fingerprint", env.ca_fingerprint())) == 1
    assert ("POST", "/enroll") not in env.transport.requests


def test_enroll_refuses_enroll_response_with_appended_ca(
    env: Env, capsys: pytest.CaptureFixture[str]
) -> None:
    _key, evil = _make_ca("attacker CA")
    env.transport.enroll_ca_suffix = _pem(evil).decode()
    assert main(env.enroll_args("--ca-fingerprint", env.ca_fingerprint())) == 1
    assert "exactly one" in capsys.readouterr().err
    assert _files(env.config_dir) == []


def test_enroll_saves_a_single_reserialized_ca(env: Env) -> None:
    env.enroll()
    saved = (env.config_dir / "ca.crt").read_bytes()
    assert saved.count(b"BEGIN CERTIFICATE") == 1
    assert identity.cert_fingerprint(saved) == env.ca_fingerprint()


def test_enroll_accepts_colon_separated_uppercase_fingerprint(env: Env) -> None:
    fp = env.ca_fingerprint().upper()
    pretty = ":".join(fp[i : i + 2] for i in range(0, 64, 2))
    assert main(env.enroll_args("--ca-fingerprint", pretty)) == 0


def test_enroll_requires_fingerprint_or_explicit_insecure_flag(
    env: Env, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(env.enroll_args()) == 2
    assert "--ca-fingerprint" in capsys.readouterr().err
    assert _files(env.config_dir) == []


def test_enroll_insecure_first_contact_warns_loudly(
    env: Env, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("builtins.input", _inputs("y"))
    assert main(env.enroll_args("--insecure-first-contact")) == 0
    err = capsys.readouterr().err
    assert "WARNING" in err and "not verified" in err
    assert env.ca_fingerprint() in err  # shown BEFORE the confirmation


def test_enroll_insecure_first_contact_pins_the_confirmed_ca_for_the_post(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    from audidash_core.client import api as client_api

    monkeypatch.setattr("builtins.input", _inputs("y"))
    real = client_api.enroll_device
    seen: list[object] = []

    def spy(*args: object, **kwargs: object) -> object:
        seen.append(kwargs["ca_pem"])
        return real(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr("audidash_core.client.service.enroll_device", spy)
    assert main(env.enroll_args("--insecure-first-contact")) == 0
    assert len(seen) == 1
    assert isinstance(seen[0], str) and seen[0].startswith("-----BEGIN CERTIFICATE-----")


@pytest.mark.parametrize("answer", ["", "n", "no", "nope"])
def test_enroll_insecure_first_contact_declined_sends_nothing(
    env: Env, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, answer: str
) -> None:
    monkeypatch.setattr("builtins.input", _inputs(answer))
    assert main(env.enroll_args("--insecure-first-contact")) == 1
    assert "aborted" in capsys.readouterr().err
    assert ("POST", "/enroll") not in env.transport.requests
    assert _files(env.config_dir) == []


@pytest.mark.parametrize("error", [EOFError, KeyboardInterrupt])
def test_enroll_insecure_first_contact_eof_or_ctrl_c_sends_nothing(
    env: Env, monkeypatch: pytest.MonkeyPatch, error: type[BaseException]
) -> None:
    def _raise(_prompt: str = "") -> str:
        raise error

    monkeypatch.setattr("builtins.input", _raise)
    assert main(env.enroll_args("--insecure-first-contact")) == 1
    assert ("POST", "/enroll") not in env.transport.requests


def test_enroll_rejects_malformed_fingerprint_and_plain_http(env: Env) -> None:
    assert main(env.enroll_args("--ca-fingerprint", "not-hex")) == 2
    args = env.enroll_args("--ca-fingerprint", "ab" * 32)
    args[args.index("--server") + 1] = "http://testserver"
    assert main(args) == 2


def test_enroll_unknown_and_reused_token(env: Env, capsys: pytest.CaptureFixture[str]) -> None:
    fp = env.ca_fingerprint()
    assert main(env.enroll_args("--ca-fingerprint", fp, token="nope")) == 1  # noqa: S106
    token = env.new_token()
    assert main(env.enroll_args("--ca-fingerprint", fp, token=token)) == 0
    assert main(env.enroll_args("--ca-fingerprint", fp, "--force", token=token)) == 1
    assert capsys.readouterr().err.count("enrol") >= 1


def test_enroll_does_not_overwrite_existing_identity(env: Env) -> None:
    env.enroll()
    key_before = (env.config_dir / "device.key").read_bytes()
    assert main(env.enroll_args("--ca-fingerprint", env.ca_fingerprint())) == 1
    assert (env.config_dir / "device.key").read_bytes() == key_before


# ------------------------------------------------------------------ login


def test_login_success(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    env.enroll()
    assert env.login(monkeypatch) == 0
    token = json.loads((env.config_dir / "token.json").read_text())
    assert token["access_token"] and token["expires_at"]
    code = env.totp()
    for path in env.config_dir.iterdir():
        content = path.read_bytes()
        assert PASSWORD.encode() not in content
        assert code.encode() not in content


@posix_only
def test_token_file_permissions(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    env.enroll()
    assert env.login(monkeypatch) == 0
    assert (env.config_dir / "token.json").stat().st_mode & 0o777 == 0o600


def test_login_wrong_totp_fails_without_token(
    env: Env, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    env.enroll()
    assert env.login(monkeypatch, code="000000") == 1
    assert "login failed" in capsys.readouterr().err
    assert not (env.config_dir / "token.json").exists()


def test_login_requires_enrolment(env: Env, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["login"]) == 1
    assert "audidash enroll" in capsys.readouterr().err


# ------------------------------------------------------------------ assets


def test_assets_lists_server_assets(
    env: Env, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    env.add_asset()
    env.enroll()
    assert env.login(monkeypatch) == 0
    capsys.readouterr()
    assert main(["assets"]) == 0
    out = capsys.readouterr().out
    assert "srv1" in out and "srv1.local" in out and "linux" in out


def test_assets_without_login_says_login(env: Env, capsys: pytest.CaptureFixture[str]) -> None:
    env.enroll()
    assert main(["assets"]) == 1
    assert "run `audidash login`" in capsys.readouterr().err


def test_expired_token_asks_for_login(
    env: Env, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    env.enroll()
    assert env.login(monkeypatch) == 0
    later = NOW + dt.timedelta(minutes=16)
    monkeypatch.setattr(client_config, "utcnow", lambda: later)
    assert main(["assets"]) == 1
    assert "session expired — run `audidash login`" in capsys.readouterr().err


# ------------------------------------------------------------------ run --upload


@pytest.fixture
def plugins(tmp_path: Path) -> Path:
    directory = tmp_path / "plugins"
    directory.mkdir()
    make_plugin(directory)
    return directory


def _run(plugins: Path, *extra: str, target: str = "srv1.local") -> int:
    return main(
        ["run", "demo-plugin", "--plugins-dir", str(plugins), "--target", target, "--yes", *extra]
    )


@pytest.fixture
def ready(env: Env, monkeypatch: pytest.MonkeyPatch) -> Env:
    env.add_asset()
    env.enroll()
    assert env.login(monkeypatch) == 0
    return env


def test_run_upload_prints_summary_and_stores_run(
    ready: Env, plugins: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    capsys.readouterr()
    assert _run(plugins, "--upload", "--asset", "srv1") == 0
    out = capsys.readouterr().out
    assert "Uploaded: 2 new, 0 updated, 0 auto-resolved — asset score " in out
    assert len(ready.runs()) == 1


def test_run_upload_accepts_asset_name_as_target(ready: Env, plugins: Path) -> None:
    assert _run(plugins, "--upload", "--asset", "srv1", target="srv1") == 0
    assert len(ready.runs()) == 1


def test_run_upload_uses_asset_address_as_plugin_target(
    ready: Env, plugins: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    capsys.readouterr()
    assert _run(plugins, "--upload", "--asset", "srv1", "--json", target="srv1") == 0
    result = json.loads(capsys.readouterr().out)
    assert result["target"] == "srv1.local"


def test_an_address_the_server_changed_is_not_followed(
    ready: Env, plugins: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A compromised server could point an asset at somebody else's machine."""
    assert _run(plugins, "--upload", "--asset", "srv1", target="srv1") == 0
    real = service.list_assets

    def moved(**kwargs: Any) -> list[Any]:
        return [a.model_copy(update={"address": "10.9.9.9"}) for a in real(**kwargs)]

    monkeypatch.setattr(service, "list_assets", moved)
    capsys.readouterr()
    assert _run(plugins, "--upload", "--asset", "srv1", target="srv1") == 2
    said = capsys.readouterr().err
    assert "srv1.local" in said and "--target 10.9.9.9" in said
    assert len(ready.runs()) == 1


def _move(monkeypatch: pytest.MonkeyPatch, address: str, **more: Any) -> None:
    real = service.list_assets

    def moved(**kwargs: Any) -> list[Any]:
        return [a.model_copy(update={"address": address, **more}) for a in real(**kwargs)]

    monkeypatch.setattr(service, "list_assets", moved)


def test_a_recreated_asset_with_the_same_name_is_not_followed(
    ready: Env, plugins: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert _run(plugins, "--upload", "--asset", "srv1", target="srv1") == 0
    _move(monkeypatch, "10.9.9.9", id=str(uuid.uuid4()))
    assert _run(plugins, "--upload", "--asset", "srv1", target="srv1") == 2


def test_the_advice_never_carries_a_shell_command(
    ready: Env, plugins: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _run(plugins, "--upload", "--asset", "srv1", target="srv1") == 0
    _move(monkeypatch, "10.0.0.1; calc")
    capsys.readouterr()
    assert _run(plugins, "--upload", "--asset", "srv1", target="srv1") == 2
    assert "--target" not in capsys.readouterr().err


def test_an_address_is_only_remembered_after_the_confirmation(
    ready: Env, plugins: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cli_run, "confirm_plugin", lambda *_: False)
    assert _run(plugins, "--upload", "--asset", "srv1", target="srv1") == 2
    monkeypatch.undo()
    folder = client_config.default_config_dir()
    assert not (folder / local_targets.FILE).exists()


def test_the_target_is_named_before_the_run(
    ready: Env, plugins: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    capsys.readouterr()
    _run(plugins, "--upload", "--asset", "srv1", target="srv1")
    assert "srv1.local" in capsys.readouterr().err


def test_run_upload_target_must_match_asset(
    ready: Env, plugins: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _run(plugins, "--upload", "--asset", "srv1", target="other.host") == 2
    assert "does not match asset" in capsys.readouterr().err
    assert ready.runs() == []


def test_run_upload_unknown_asset(
    ready: Env, plugins: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _run(plugins, "--upload", "--asset", "ghost") == 2
    assert "desconhecido" in capsys.readouterr().err


def test_run_upload_requires_asset_and_asset_requires_upload(ready: Env, plugins: Path) -> None:
    assert _run(plugins, "--upload") == 2
    assert _run(plugins, "--asset", "srv1") == 2


def test_run_upload_expired_session_does_not_run_plugin(
    ready: Env,
    plugins: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(client_config, "utcnow", lambda: NOW + dt.timedelta(hours=1))
    capsys.readouterr()
    assert _run(plugins, "--upload", "--asset", "srv1") == 1
    captured = capsys.readouterr()
    assert "run `audidash login`" in captured.err
    assert "Plugin:" not in captured.out


def test_run_upload_failure_keeps_local_results(
    ready: Env, plugins: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ready.transport.fail_runs = (409, "run_id belongs to another device")
    capsys.readouterr()
    assert _run(plugins, "--upload", "--asset", "srv1") == 1
    captured = capsys.readouterr()
    assert "Plugin: demo-plugin" in captured.out and "DEMO-1" in captured.out
    assert "run_id belongs to another device" in captured.err
    assert "Uploaded:" not in captured.out


def test_run_without_upload_is_unchanged(env: Env, plugins: Path) -> None:
    assert _run(plugins) == 0


# ------------------------------------------------------------------ TLS pinning


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _make_ca(cn: str) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(_name(cn))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(dt.datetime.now(dt.UTC) - dt.timedelta(days=1))
        .not_valid_after(dt.datetime.now(dt.UTC) + dt.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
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
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _issue(
    ca_key: ec.EllipticCurvePrivateKey,
    ca_cert: x509.Certificate,
    cn: str,
    *,
    server: bool,
) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    key = ec.generate_private_key(ec.SECP256R1())
    usage = ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(dt.datetime.now(dt.UTC) - dt.timedelta(days=1))
        .not_valid_after(dt.datetime.now(dt.UTC) + dt.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
    )
    if server:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False
        )
    return key, builder.sign(ca_key, hashes.SHA256())


def _pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _key_pem(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - stdlib hook name
        body = json.dumps([]).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        pass


@dataclass
class TlsFixture:
    port: int
    pinned_ca: x509.Certificate
    other_ca: x509.Certificate
    device_key: ec.EllipticCurvePrivateKey
    device_cert: x509.Certificate
    directory: Path

    def config(self, ca: x509.Certificate) -> ClientConfig:
        self.directory.mkdir(exist_ok=True)
        (self.directory / "device.key").write_bytes(_key_pem(self.device_key))
        (self.directory / "device.crt").write_bytes(_pem(self.device_cert))
        (self.directory / "ca.crt").write_bytes(_pem(ca))
        return ClientConfig(
            self.directory,
            f"https://localhost:{self.port}",
            f"https://localhost:{self.port}",
            "dev-1",
        )


@pytest.fixture
def tls_server(tmp_path: Path) -> Iterator[TlsFixture]:
    pinned_key, pinned_cert = _make_ca("pinned CA")
    other_key, other_cert = _make_ca("other CA")
    server_key, server_cert = _issue(pinned_key, pinned_cert, "localhost", server=True)
    device_key, device_cert = _issue(pinned_key, pinned_cert, "device", server=False)
    cert_file, key_file, ca_file = (tmp_path / n for n in ("s.crt", "s.key", "ca.crt"))
    cert_file.write_bytes(_pem(server_cert))
    key_file.write_bytes(_key_pem(server_key))
    ca_file.write_bytes(_pem(pinned_cert))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert_file, key_file)
    context.load_verify_locations(ca_file)
    context.verify_mode = ssl.CERT_REQUIRED  # mTLS: the client must present a device cert
    httpd = HTTPServer(("127.0.0.1", 0), _Handler)
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield TlsFixture(
            httpd.server_address[1],
            pinned_cert,
            other_cert,
            device_key,
            device_cert,
            tmp_path / "client",
        )
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_mtls_succeeds_against_pinned_ca(tls_server: TlsFixture) -> None:
    config = tls_server.config(tls_server.pinned_ca)
    assert ApiClient(config, access_token="t").assets() == []  # noqa: S106


def test_server_not_signed_by_pinned_ca_is_refused(tls_server: TlsFixture) -> None:
    config = tls_server.config(tls_server.other_ca)
    with pytest.raises(ClientError, match="pinned CA"):
        ApiClient(config, access_token="t").assets()  # noqa: S106


class _EnrollHandler(BaseHTTPRequestHandler):
    """Dashboard listener stand-in: server TLS only, serves /ca.pem and records /enroll."""

    ca_pem: bytes = b""
    posted: list[bytes] = []  # noqa: RUF012 - replaced per fixture

    def do_GET(self) -> None:  # noqa: N802 - stdlib hook name
        self._send(200, self.ca_pem, "application/x-pem-file")

    def do_POST(self) -> None:  # noqa: N802 - stdlib hook name
        length = int(self.headers.get("Content-Length", "0"))
        type(self).posted.append(self.rfile.read(length))
        body = {"device_id": "d-1", "cert_pem": "c", "ca_pem": self.ca_pem.decode()}
        self._send(201, json.dumps(body).encode(), "application/json")

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        pass


@dataclass
class EnrollTls:
    port: int
    ca_pem: str
    other_ca_pem: str
    posted: list[bytes]


@pytest.fixture
def enroll_tls(tmp_path: Path) -> Iterator[EnrollTls]:
    ca_key, ca_cert = _make_ca("AudiDashboard CA")
    _other_key, other_cert = _make_ca("other CA")
    server_key, server_cert = _issue(ca_key, ca_cert, "localhost", server=True)
    cert_file, key_file = tmp_path / "d.crt", tmp_path / "d.key"
    cert_file.write_bytes(_pem(server_cert))
    key_file.write_bytes(_key_pem(server_key))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert_file, key_file)
    handler: type[_EnrollHandler] = type(
        "Handler", (_EnrollHandler,), {"ca_pem": _pem(ca_cert), "posted": []}
    )
    httpd = HTTPServer(("127.0.0.1", 0), handler)
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield EnrollTls(
            httpd.server_address[1],
            _pem(ca_cert).decode(),
            _pem(other_cert).decode(),
            handler.posted,
        )
    finally:
        httpd.shutdown()
        httpd.server_close()


def _enroll_call(url: str, ca_pem: str | None) -> api.EnrollResult:
    token = "secret-token"  # noqa: S105 - test fixture value
    return api.enroll_device(url, token=token, device_name="pc", csr_pem="csr", ca_pem=ca_pem)


def test_fetch_ca_pem_downloads_without_trusting_anything(enroll_tls: EnrollTls) -> None:
    assert api.fetch_ca_pem(f"https://localhost:{enroll_tls.port}") == enroll_tls.ca_pem


def test_enroll_is_verified_against_the_fetched_ca(enroll_tls: EnrollTls) -> None:
    result = _enroll_call(f"https://localhost:{enroll_tls.port}", enroll_tls.ca_pem)
    assert result.device_id == "d-1"
    assert len(enroll_tls.posted) == 1 and b"secret-token" in enroll_tls.posted[0]


def test_enroll_to_a_server_of_another_ca_never_sends_the_token(enroll_tls: EnrollTls) -> None:
    with pytest.raises(ApiError, match="TLS verification failed"):
        _enroll_call(f"https://localhost:{enroll_tls.port}", enroll_tls.other_ca_pem)
    assert enroll_tls.posted == []


def test_enroll_checks_the_hostname(enroll_tls: EnrollTls) -> None:
    # The certificate names only "localhost": an IP-literal URL must not verify.
    with pytest.raises(ApiError, match="TLS"):
        _enroll_call(f"https://127.0.0.1:{enroll_tls.port}", enroll_tls.ca_pem)
    assert enroll_tls.posted == []


def test_enroll_ssl_context_trusts_only_the_given_ca(enroll_tls: EnrollTls) -> None:
    context = api.enroll_ssl_context(enroll_tls.ca_pem)
    assert context.check_hostname and context.verify_mode is ssl.CERT_REQUIRED
    assert len(context.get_ca_certs()) == 1


# ------------------------------------------------------------------ identity helpers


def test_fetch_ca_pem_aborts_an_oversized_streamed_body() -> None:
    sent: list[int] = []

    def chunks() -> Iterator[bytes]:
        for i in range(1000):  # 1000 x 1 KiB, far over the 16 KiB cap
            sent.append(i)
            yield b"A" * 1024

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=_Chunks(chunks()))

    with pytest.raises(ApiError, match="too large"):
        api.fetch_ca_pem("https://dash.example", transport=httpx.MockTransport(handler))
    assert len(sent) < 100  # stopped reading early


class _Chunks(httpx.SyncByteStream):
    def __init__(self, it: Iterator[bytes]) -> None:
        self._it = it

    def __iter__(self) -> Iterator[bytes]:
        return self._it


def test_parse_single_ca_pem_rules() -> None:
    ca_key, ca = _make_ca("CA")
    _leaf_key, leaf = _issue(ca_key, ca, "localhost", server=True)
    good = _pem(ca)
    assert identity.parse_single_ca_pem(b"\n  " + good + b"\n\n") == ca
    bad = [
        good + _pem(ca),  # two blocks
        good + b"trailing",
        b"leading" + good,
        _pem(leaf),  # not a CA
        b"",
        good.replace(b"CERTIFICATE", b"PRIVATE KEY"),
    ]
    for data in bad:
        with pytest.raises(ValueError, match="CA certificate"):
            identity.parse_single_ca_pem(data)


def test_enroll_ssl_context_refuses_a_bundle() -> None:
    _k1, one = _make_ca("one")
    _k2, two = _make_ca("two")
    with pytest.raises(ApiError, match="exactly one"):
        api.enroll_ssl_context((_pem(one) + _pem(two)).decode())


def test_csr_has_no_extensions_and_sanitized_subject() -> None:
    key = identity.generate_key()
    csr = x509.load_pem_x509_csr(identity.build_csr(key, "bad\nname;rm -rf /"))
    assert len(csr.extensions) == 0
    assert csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "bad_name_rm -rf _"
    assert identity.sanitize_device_name("\n") == "_"
    assert identity.sanitize_device_name("   ") == "device"


def test_enroll_token_starting_with_dash_parses(env: Env) -> None:
    """Regression: secrets.token_urlsafe can start with '-', which argparse reads as an option."""
    fp = env.ca_fingerprint()
    assert main(env.enroll_args("--ca-fingerprint", fp, token="-dash-token")) == 1  # noqa: S106


def test_enroll_prompts_for_missing_token(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(getpass, "getpass", lambda _prompt="": env.new_token())
    args = env.enroll_args("--ca-fingerprint", env.ca_fingerprint())
    assert main([a for a in args if not a.startswith("--token")]) == 0


# ------------------------------------------------------------------ plugins list --sync-verified


def _list(plugins: Path, *extra: str) -> int:
    return main(["plugins", "list", "--plugins-dir", str(plugins), *extra])


def _allow(env: Env, plugins: Path) -> str:
    digest = hashlib.sha256((plugins / "demo-plugin" / "plugin.yaml").read_bytes()).hexdigest()
    with env.app_client.app.state.sessionmaker() as s:  # type: ignore[attr-defined]
        s.add(
            VerifiedPlugin(
                manifest_sha256=digest, plugin_id="demo-plugin", version="0.1.0", approved_at=NOW
            )
        )
        s.commit()
    return digest


def test_sync_verified_marks_allowlisted_plugin_and_caches(
    ready: Env, plugins: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    digest = _allow(ready, plugins)
    capsys.readouterr()
    assert _list(plugins) == 0
    assert "community" in capsys.readouterr().out  # without the flag nothing changes
    assert _list(plugins, "--sync-verified") == 0
    assert "verified" in capsys.readouterr().out
    cache = json.loads((ready.config_dir / "verified.json").read_text())
    assert cache["manifest_sha256"] == [digest]
    assert "fetched_at" in cache
    assert _list(plugins) == 0  # the cache is for `run`; plain list stays unchanged
    assert "community" in capsys.readouterr().out


def test_run_uses_cached_allowlist(
    ready: Env, plugins: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _allow(ready, plugins)
    capsys.readouterr()
    assert _run(plugins, "--json") == 0
    assert json.loads(capsys.readouterr().out)["trust"] == "community"
    assert _list(plugins, "--sync-verified") == 0
    capsys.readouterr()
    assert _run(plugins, "--json") == 0
    assert json.loads(capsys.readouterr().out)["trust"] == "verified"


def test_tampered_plugin_is_not_verified_by_cached_hash(
    ready: Env, plugins: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _allow(ready, plugins)
    assert _list(plugins, "--sync-verified") == 0
    # Edited manifest: its hash is no longer allowlisted, so the plugin falls back to community.
    manifest = plugins / "demo-plugin" / "plugin.yaml"
    manifest.write_bytes(manifest.read_bytes() + b"\n# tampered\n")
    capsys.readouterr()
    assert _run(plugins, "--json") == 0
    assert json.loads(capsys.readouterr().out)["trust"] == "community"


def test_tampered_plugin_file_is_refused_not_run_as_verified(
    ready: Env, plugins: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _allow(ready, plugins)
    assert _list(plugins, "--sync-verified") == 0
    (plugins / "demo-plugin" / "run.py").write_bytes(b"print('evil')\n")
    capsys.readouterr()
    assert _run(plugins, "--json") == 1
    captured = capsys.readouterr()
    assert "verified" not in captured.out
    assert "do not match plugin.yaml; plugin was not run" in captured.err
    assert _list(plugins) == 0
    assert "verified" not in capsys.readouterr().out.replace("unverified", "")


def _age_cache(env: Env, hours: float) -> None:
    path = env.config_dir / "verified.json"
    body = json.loads(path.read_text())
    stamp = dt.datetime.fromisoformat(body["fetched_at"]) - dt.timedelta(hours=hours)
    body["fetched_at"] = stamp.isoformat()
    path.write_text(json.dumps(body), encoding="utf-8")


def test_run_ignores_stale_cache_with_warning(
    ready: Env, plugins: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _allow(ready, plugins)
    assert _list(plugins, "--sync-verified") == 0
    _age_cache(ready, 25)
    capsys.readouterr()
    assert _run(plugins, "--json") == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["trust"] == "community"
    assert "older than 24 h" in captured.err
    assert "--sync-verified" in captured.err


def test_run_uses_fresh_cache_without_warning(
    ready: Env, plugins: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _allow(ready, plugins)
    assert _list(plugins, "--sync-verified") == 0
    _age_cache(ready, 23)
    capsys.readouterr()
    assert _run(plugins, "--json") == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["trust"] == "verified"
    assert "older than 24 h" not in captured.err


def test_cache_without_fetched_at_is_ignored_silently(
    ready: Env, plugins: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    digest = _allow(ready, plugins)
    (ready.config_dir / "verified.json").write_text(
        json.dumps({"manifest_sha256": [digest]}), encoding="utf-8"
    )
    capsys.readouterr()
    assert _run(plugins, "--json") == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["trust"] == "community"
    assert "older than 24 h" not in captured.err


def test_sync_verified_needs_login_and_keeps_cache(
    ready: Env, plugins: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    digest = _allow(ready, plugins)
    assert _list(plugins, "--sync-verified") == 0
    (ready.config_dir / "token.json").unlink()
    capsys.readouterr()
    assert _list(plugins, "--sync-verified") == 1
    assert "run `audidash login`" in capsys.readouterr().err
    cache = json.loads((ready.config_dir / "verified.json").read_text())
    assert cache["manifest_sha256"] == [digest]
    assert "fetched_at" in cache


def test_corrupt_cache_is_ignored(
    ready: Env, plugins: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (ready.config_dir / "verified.json").write_text("{not json", encoding="utf-8")
    capsys.readouterr()
    assert _run(plugins, "--json") == 0
    assert json.loads(capsys.readouterr().out)["trust"] == "community"


@pytest.mark.parametrize("body", [{"manifest_sha256": ["NOT-HEX"]}, {"other": []}, ["x"]])
def test_api_client_rejects_malformed_verified_response(tmp_path: Path, body: Any) -> None:
    config = ClientConfig(tmp_path, "https://h", "https://h", "d")
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json=body))
    with (
        ApiClient(config, transport, access_token="t") as client,  # noqa: S106
        pytest.raises(ApiError, match="malformed"),
    ):
        client.verified()


def test_api_client_verified_returns_set(tmp_path: Path) -> None:
    config = ClientConfig(tmp_path, "https://h", "https://h", "d")
    payload = {"manifest_sha256": ["a" * 64, "b" * 64]}
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json=payload))
    with ApiClient(config, transport, access_token="t") as client:  # noqa: S106
        assert client.verified() == frozenset({"a" * 64, "b" * 64})


# ------------------------------------------------------------------ automation flags / interrupts


def test_login_password_stdin_and_totp_code(
    env: Env, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    env.enroll()
    monkeypatch.setattr("sys.stdin", io.StringIO(PASSWORD + "\n"))
    monkeypatch.setattr(getpass, "getpass", lambda _p="": pytest.fail("must not prompt"))
    monkeypatch.setattr("builtins.input", lambda _p="": pytest.fail("must not prompt"))
    args = ["login", "--username", "alice", "--password-stdin", "--totp-code", env.totp()]
    assert main(args) == 0
    assert (env.config_dir / "token.json").exists()
    captured = capsys.readouterr()
    assert PASSWORD not in captured.out + captured.err


def test_login_password_stdin_needs_username(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    env.enroll()
    monkeypatch.setattr("sys.stdin", io.StringIO(PASSWORD + "\n"))
    assert main(["login", "--password-stdin", "--totp-code", env.totp()]) == 2


def test_login_password_stdin_empty_is_clean(
    env: Env, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    env.enroll()
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    args = ["login", "--username", "alice", "--password-stdin", "--totp-code", env.totp()]
    assert main(args) == 1
    assert "Traceback" not in capsys.readouterr().err


@pytest.mark.parametrize("exc", [EOFError, KeyboardInterrupt])
@pytest.mark.parametrize("which", ["login-user", "login-password", "login-totp", "enroll"])
def test_interrupted_prompts_are_one_clean_line(
    env: Env,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    exc: type[BaseException],
    which: str,
) -> None:
    def _boom(_prompt: str = "") -> str:
        raise exc

    if which == "enroll":
        monkeypatch.setattr(getpass, "getpass", _boom)
        args = env.enroll_args("--ca-fingerprint", env.ca_fingerprint())
        code = main([a for a in args if not a.startswith("--token")])
    else:
        env.enroll()

        def _input(prompt: str = "") -> str:
            if (which == "login-user" and prompt.startswith("Username")) or (
                which == "login-totp" and prompt.startswith("TOTP")
            ):
                raise exc
            return env.user if prompt.startswith("Username") else env.totp()

        def _getpass(_prompt: str = "") -> str:
            if which == "login-password":
                raise exc
            return PASSWORD

        monkeypatch.setattr("builtins.input", _input)
        monkeypatch.setattr(getpass, "getpass", _getpass)
        code = main(["login"])
    assert code == 1
    err = capsys.readouterr().err
    assert err.count("\n") == 1 and "Traceback" not in err
    assert not (env.config_dir / "token.json").exists()


def _login_code(env: Env) -> str:
    from audidash_server.auth import login_codes

    with env.app_client.app.state.sessionmaker() as s:  # type: ignore[attr-defined]
        user = s.scalars(select(User)).first()
        assert user is not None
        code = login_codes.issue(s, user.id)
        s.commit()
    return code


def test_login_with_a_one_time_code_prompts_without_echo(
    env: Env, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    env.enroll()
    code = _login_code(env)
    monkeypatch.setattr(getpass, "getpass", lambda _prompt="": code)
    monkeypatch.setattr("builtins.input", lambda _p="": pytest.fail("must not prompt visibly"))
    assert main(["login", "--code"]) == 0
    assert (env.config_dir / "token.json").exists()
    captured = capsys.readouterr()
    assert code not in captured.out + captured.err
    assert main(["login", "--code"]) == 1  # the same code works once


def test_login_code_cannot_be_combined_with_a_username(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    env.enroll()
    assert main(["login", "--code", "--username", "alice"]) == 2


def _invite(env: Env, **changes: str) -> str:
    import base64 as b64
    import json as js

    fields = {
        "api": API,
        "ca_sha256": env.ca_fingerprint(),
        "dashboard": SERVER,
        "expires": "2099-01-01T00:00:00+00:00",
        "name": "my laptop",
        "token": env.new_token(),
        **changes,
    }
    raw = js.dumps(fields, sort_keys=True, separators=(",", ":")).encode()
    return "audidash-invite:v1:" + b64.urlsafe_b64encode(raw).decode().rstrip("=")


def test_enroll_with_an_invite_prompts_without_echo(
    env: Env, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    text = _invite(env)
    monkeypatch.setattr(getpass, "getpass", lambda _prompt="": text)
    monkeypatch.setattr("builtins.input", lambda _p="": pytest.fail("must not prompt visibly"))
    assert main(["enroll", "--invite"]) == 0
    assert (env.config_dir / "config.toml").exists() or any(env.config_dir.iterdir())
    captured = capsys.readouterr()
    assert text not in captured.out + captured.err


def test_an_invite_with_a_wrong_ca_sends_no_token(
    env: Env, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    text = _invite(env, ca_sha256="ab" * 32)
    monkeypatch.setattr(getpass, "getpass", lambda _prompt="": text)
    assert main(["enroll", "--invite"]) == 1
    assert "CA fingerprint mismatch" in capsys.readouterr().err


def test_an_invite_cannot_be_combined_with_addresses(env: Env) -> None:
    assert main(["enroll", "--invite", "--server", SERVER]) == 2


def test_device_keys_use_p384() -> None:
    from audidash_core.client import identity

    assert identity.generate_key().curve.name == "secp384r1"
