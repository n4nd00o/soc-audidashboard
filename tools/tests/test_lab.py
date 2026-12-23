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
from lab import checks, keycloak, state, web, windows_checks  # noqa: E402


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
    monkeypatch.setattr(lab_cli, "PEOPLE", folder / "pessoas.txt")
    monkeypatch.setattr(windows_checks, "TARGET", folder / "windows" / "out" / "target.json")
    monkeypatch.setattr(windows_checks, "STATE", folder)
    monkeypatch.setattr(checks, "REPORT", folder / "relatorio.md")
    monkeypatch.setattr(web, "use_lab_names", lambda: None)  # it changes the whole process
    return folder


def test_every_port_is_on_loopback_and_every_image_is_pinned() -> None:
    services = _stack()["services"]
    ports = [port for service in services.values() for port in service.get("ports", [])]
    assert len(ports) == 5
    assert all(port.startswith("127.0.0.1:28") or port.startswith("127.0.0.1:29") for port in ports)
    for name, service in services.items():
        if "image" in service and "_IMAGE" not in service["image"]:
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


def test_the_ca_key_is_not_kept_and_each_certificate_is_only_for_its_names(home: Path) -> None:
    from cryptography import x509

    lab = state.Lab()
    state.make_certificates(lab)
    assert sorted(p.name for p in (home / "tls").iterdir()) == [
        "analyst.py", "aws.key", "aws.pem", "aws_seed.py", "ca.pem", "clouds.json",
        "clouds.key", "clouds.pem", "clouds.py",
        "server.key", "server.pem", "webhook_sink.py",
    ]  # fmt: skip
    for name, expected in (
        ("server", state.NAMES),
        ("clouds", state.CLOUD_NAMES),
        ("aws", state.AWS_NAMES),
    ):
        cert = x509.load_pem_x509_certificate((home / "tls" / f"{name}.pem").read_bytes())
        found = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        assert tuple(found.get_values_for_type(x509.DNSName)) == expected
    # The clouds check the analyst's key; they never hold it.
    assert "PRIVATE KEY" not in (home / "tls" / "clouds.json").read_text(encoding="utf-8")


def test_the_real_cloud_names_mean_the_lab_only_for_the_analyst() -> None:
    stack = _stack()
    clouds, analyst = stack["services"]["clouds"], stack["services"]["analyst"]
    assert tuple(clouds["networks"]["cloud"]["aliases"]) == state.CLOUD_NAMES
    assert stack["networks"]["cloud"] == {"internal": True}
    assert "ports" not in clouds and "ports" not in analyst
    on_it = {n for n, s in stack["services"].items() if "cloud" in (s.get("networks") or [])}
    assert on_it == {"clouds", "aws", "analyst"}
    assert tuple(stack["services"]["aws"]["networks"]["cloud"]["aliases"]) == state.AWS_NAMES
    # Only the analyst lets go of Docker's own filter: the plugin sandbox needs it.
    assert analyst["security_opt"][1:] == ["seccomp=unconfined"] and analyst["cap_drop"] == ["ALL"]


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
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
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
    state.Lab().save()
    assert checks.run(state.Lab(), lambda: calls.append("restart")) == 1
    printed = capsys.readouterr().out
    assert calls == ["restart"]
    assert "[ok]     limitado" in printed and "[FALHOU] quebrado: motivo" in printed
    assert "[FALHOU] sempre: o painel limitou" in printed and "1 de 3" in printed


def test_certificates_are_made_again_when_missing_or_about_to_expire(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert not state.certificates_are_good()
    state.make_certificates(state.Lab())
    assert state.certificates_are_good()
    (home / "tls" / "ca.pem").unlink()
    assert not state.certificates_are_good()
    monkeypatch.setattr(state, "VALID_DAYS", 6)
    state.make_certificates(state.Lab())
    assert not state.certificates_are_good()


def test_the_lab_does_not_share_cookies_or_names_with_a_real_install() -> None:
    assert "panel.localhost" in web.PANEL
    assert lab_cli.SETTINGS["AUDIDASH_DASHBOARD_HOSTS"] == "panel.localhost"
    receiver = _stack()["services"]["webhook"]["networks"]["lab"]["aliases"]
    assert set(receiver) - set(state.NAMES) == {"untrusted.lab.test"}


def test_the_webhook_page_answers_only_to_its_own_address() -> None:
    import http.client
    import threading
    from http.server import ThreadingHTTPServer

    from lab import webhook_sink

    server = ThreadingHTTPServer(("127.0.0.1", 0), webhook_sink.Show)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    answers = {}
    for host in ("127.0.0.1:28080", "evil.example:28080"):
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
        connection.request("GET", "/received", headers={"Host": host})
        answers[host] = connection.getresponse().status
        connection.close()
    server.shutdown()
    server.server_close()
    assert answers == {"127.0.0.1:28080": 200, "evil.example:28080": 403}


def test_passwords_go_to_a_private_file_never_to_the_screen(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    lab = state.Lab(admin_password="senha-do-admin", admin_totp_secret="JBSWY3DPEHPK3PXP")  # noqa: S106
    lab.save()
    monkeypatch.setattr(lab_cli, "require_docker", lambda: None)
    assert lab_cli.main(["status"]) == 0
    printed = "".join(capsys.readouterr())
    saved = (home / "pessoas.txt").read_text(encoding="utf-8")
    for password in (lab.admin_password, lab.keycloak_password, *(p.password for p in lab.people)):
        assert password in saved and password not in printed


def test_the_disposable_windows_gets_no_device_and_one_writable_folder(home: Path) -> None:
    from xml.etree import ElementTree

    root = ElementTree.fromstring(windows_checks.configuration())  # noqa: S314 - our own text
    off = {e.tag for e in root if e.text == "Disable"}
    assert off == {"VGpu", "AudioInput", "VideoInput", "ClipboardRedirection", "PrinterRedirection"}
    folders = {f.findtext("HostFolder"): f.findtext("ReadOnly") for f in root.iter("MappedFolder")}
    assert folders == {
        str(ROOT / "lab" / "windows"): "true",
        str(home / "windows" / "out"): "false",
    }
    script = (ROOT / "lab" / "windows" / "setup.ps1").read_text(encoding="utf-8")
    guard, change = script.index("WDAGUtilityAccount"), script.index("New-LocalUser")
    assert guard < change  # it refuses any other Windows before touching anything
    assert "-Transport HTTPS" in script and "Transport HTTP " not in script


def test_a_closed_sandbox_is_skipped_not_failed(home: Path) -> None:
    assert not windows_checks.reachable()
    windows_checks.TARGET.parent.mkdir(parents=True)
    windows_checks.TARGET.write_text('{"ready": true, "address": "127.0.0.1"}', encoding="utf-8")
    if sys.platform != "win32":  # a Windows computer may have its own WinRM there
        assert not windows_checks.reachable()


def test_the_report_has_names_and_results_but_never_a_reason(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def leaks(_lab: state.Lab) -> None:
        raise checks.Failed("motivo com senha-do-admin")

    monkeypatch.setattr(checks, "CHECKS", (("passa", lambda _lab: None), ("quebra", leaks)))
    state.Lab().save()
    assert checks.run(state.Lab(), lambda: None) == 1
    text = (home / "relatorio.md").read_text(encoding="utf-8")
    assert "[ok] passa" in text and "[FALHOU] quebra" in text
    assert "senha-do-admin" not in text and "motivo com" in capsys.readouterr().out


def test_the_guide_only_names_people_and_commands_that_exist() -> None:
    text = (ROOT / "docs" / "lab.md").read_text(encoding="utf-8")
    commands = set(re.findall(r"python -m lab (\w+)", text))
    assert commands == {"up", "windows", "check", "down"}
    names = {p.username for p in state.Lab().people}
    assert {"ana", "davi"} <= names
    assert str(checks.REPORT.name) in text and lab_cli.PEOPLE.name in text
