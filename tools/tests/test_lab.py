"""The test lab stays on this machine, by itself, and `down` can only delete the lab."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from lab import __main__ as lab_cli  # noqa: E402
from lab import keycloak, state, web  # noqa: E402


class _Loader(yaml.SafeLoader):
    """Understands Compose's !override."""


def _override(loader: yaml.SafeLoader, node: yaml.SequenceNode) -> list[Any]:
    return list(loader.construct_sequence(node))


_Loader.add_constructor("!override", _override)


def _stack() -> dict[str, Any]:
    text = (ROOT / "lab" / "docker-compose.yml").read_text(encoding="utf-8")
    data: dict[str, Any] = yaml.load(text, Loader=_Loader)  # noqa: S506 - a SafeLoader
    return data


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    folder = tmp_path / ".state"
    monkeypatch.setattr(state, "STATE", folder)
    monkeypatch.setattr(state, "FILE", folder / "lab.json")
    monkeypatch.setattr(lab_cli, "STATE", folder)
    monkeypatch.setattr(lab_cli, "FILE", folder / "lab.json")
    return folder


def test_every_port_is_on_loopback_and_every_image_is_pinned() -> None:
    services = _stack()["services"]
    ports = [port for service in services.values() for port in service.get("ports", [])]
    assert len(ports) == 5
    assert all(port.startswith("127.0.0.1:28") or port.startswith("127.0.0.1:29") for port in ports)
    for name, service in services.items():
        if "image" in service and "AUDIDASH_IMAGE" not in service["image"]:
            assert re.search(r":[\w.]+@sha256:[0-9a-f]{64}$", service["image"]), name
        if "image" in service:
            assert service["cap_drop"] == ["ALL"], name
            assert "no-new-privileges:true" in service["security_opt"], name


def test_the_lab_never_loosens_the_install_it_tests() -> None:
    server = _stack()["services"]["server"]
    assert set(server) == {"environment", "volumes", "networks"}
    assert set(server["environment"]) == {"SSL_CERT_FILE", "AUDIDASH_ALERTS_ALLOW_PRIVATE_WEBHOOKS"}
    assert "AUDIDASH_OIDC_REQUIRE_MFA" not in lab_cli.SETTINGS
    assert not any("SECRET" in key or "PASSWORD" in key for key in lab_cli.SETTINGS)


def test_compose_always_names_the_project_and_ignores_the_users_settings(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[tuple[list[str], dict[str, str]]] = []

    def run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append((command, kwargs.get("env") or {}))
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setenv("AUDIDASH_BIND_ADDRESS", "0.0.0.0")  # noqa: S104 - must not get in
    monkeypatch.setenv("COMPOSE_PROJECT_NAME", "audidash")
    state.Lab().save()
    assert lab_cli.main(["down"]) == 0
    command, env = calls[-1]
    assert command[:4] == ["docker", "compose", "-p", "audidash-lab"]
    assert command[-3:] == ["down", "-v", "--remove-orphans"]
    assert "AUDIDASH_BIND_ADDRESS" not in env and "COMPOSE_PROJECT_NAME" not in env
    assert not (home / "lab.json").exists()


def test_each_run_invents_its_secrets_and_keeps_them_private(home: Path) -> None:
    first, second = state.Lab(), state.Lab()
    assert first.client_secret != second.client_secret
    assert {p.password for p in first.people}.isdisjoint(p.password for p in second.people)
    first.save()
    assert state.load() == first
    ignored = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert "lab/.state/" in ignored


def test_the_ca_key_is_not_kept_and_the_certificate_is_only_for_lab_names(home: Path) -> None:
    from cryptography import x509

    state.make_certificates()
    assert sorted(p.name for p in (home / "tls").iterdir()) == [
        "ca.pem",
        "server.key",
        "server.pem",
    ]
    cert = x509.load_pem_x509_certificate((home / "tls" / "server.pem").read_bytes())
    names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert all(
        n.endswith((".localhost", ".lab.test")) for n in names.get_values_for_type(x509.DNSName)
    )


def test_only_the_person_without_a_second_factor_has_none() -> None:
    realm = keycloak.realm(state.Lab())
    kinds = {u["username"]: [c["type"] for c in u["credentials"]] for u in realm["users"]}
    assert kinds.pop("davi") == ["password"]
    assert all(k == ["password", "otp"] for k in kinds.values())
    assert realm["clients"][0]["redirectUris"] == [f"{web.PANEL}/login/sso/callback"]
    json.dumps(realm)


def test_commands_explain_what_is_missing(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def down(command: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(command, 1, "", "")

    monkeypatch.setattr(subprocess, "run", down)
    assert lab_cli.main(["check"]) == 2
    assert "Docker Desktop" in capsys.readouterr().err


def test_the_sign_in_limit_restarts_the_lab_panel_once(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from lab import checks

    calls: list[str] = []

    def limited_once(_lab: state.Lab) -> None:
        if "restart" not in calls:
            raise checks.TooManyAttempts

    def always_limited(_lab: state.Lab) -> None:
        raise checks.TooManyAttempts

    def broken(_lab: state.Lab) -> None:
        raise checks.Failed("motivo")

    cases = (("limitado", limited_once), ("sempre", always_limited), ("quebrado", broken))
    monkeypatch.setattr(checks, "CHECKS", cases)
    assert checks.run(state.Lab(), lambda: calls.append("restart")) == 1
    printed = capsys.readouterr().out
    assert calls == ["restart"]
    assert "[ok]     limitado" in printed and "[FALHOU] quebrado: motivo" in printed
    assert "[FALHOU] sempre: o painel limitou" in printed and "1 de 3" in printed
