"""E-mail delivery: TLS always (STARTTLS or implicit), login only with the env password."""

from typing import Any

import pytest
from audidash_server.alerts import smtp
from audidash_server.alerts.smtp import EmailConfig, EmailError, send_email
from pydantic import SecretStr


class _FakeSMTP:
    instances: list["_FakeSMTP"] = []

    def __init__(self, host: str, port: int, timeout: float, **kwargs: Any) -> None:
        self.host, self.port, self.timeout, self.kwargs = host, port, timeout, kwargs
        self.calls: list[str] = []
        self.sent: list[Any] = []
        _FakeSMTP.instances.append(self)

    def __enter__(self) -> "_FakeSMTP":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.calls.append("quit")

    def ehlo(self) -> None:
        self.calls.append("ehlo")

    def starttls(self, context: Any) -> None:
        self.calls.append("starttls")
        self.context = context

    def login(self, user: str, password: str) -> None:
        self.calls.append(f"login:{user}:{password}")

    def send_message(self, message: Any) -> None:
        self.calls.append("send")
        self.sent.append(message)


@pytest.fixture(autouse=True)
def fake_smtp(monkeypatch: pytest.MonkeyPatch) -> None:
    _FakeSMTP.instances = []
    monkeypatch.setattr(smtp.smtplib, "SMTP", _FakeSMTP)
    monkeypatch.setattr(smtp.smtplib, "SMTP_SSL", _FakeSMTP)


def _config(**over: Any) -> EmailConfig:
    values: dict[str, Any] = {
        "host": "smtp.example.com",
        "port": 587,
        "tls": "starttls",
        "sender": "audidash@example.com",
        "username": "audidash",
        "password": SecretStr("s3cr3t-pw"),
    }
    values.update(over)
    return EmailConfig(**values)


def test_starttls_comes_before_login_and_send() -> None:
    send_email(_config(), ["ana@example.com", "bia@example.com"], "Assunto", "Corpo")
    (conn,) = _FakeSMTP.instances
    assert conn.calls[:4] == ["ehlo", "starttls", "ehlo", "login:audidash:s3cr3t-pw"]
    assert "send" in conn.calls
    (message,) = conn.sent
    assert message["To"] == "ana@example.com, bia@example.com"
    assert message["From"] == "audidash@example.com"
    assert message["Subject"] == "Assunto"
    assert message.get_content().strip() == "Corpo"
    assert conn.context.verify_mode.name == "CERT_REQUIRED"
    assert conn.context.check_hostname


def test_implicit_tls_uses_smtp_ssl_with_a_verifying_context() -> None:
    send_email(_config(tls="implicit", port=465), ["ana@example.com"], "A", "B")
    (conn,) = _FakeSMTP.instances
    assert "starttls" not in conn.calls
    assert conn.kwargs["context"].check_hostname


def test_without_a_username_there_is_no_login() -> None:
    send_email(_config(username="", password=SecretStr("")), ["ana@example.com"], "A", "B")
    assert not any(call.startswith("login") for call in _FakeSMTP.instances[0].calls)


def test_an_unconfigured_server_is_an_error() -> None:
    with pytest.raises(EmailError, match="SMTP"):
        send_email(_config(host=""), ["ana@example.com"], "A", "B")


@pytest.mark.parametrize("bad", ["not-an-address", "a@b\r\nBcc: x@y.z", "", "a@@b.c"])
def test_bad_recipients_are_refused(bad: str) -> None:
    with pytest.raises(EmailError):
        send_email(_config(), [bad], "A", "B")


def test_a_failure_never_shows_the_password(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(self: _FakeSMTP, user: str, password: str) -> None:
        raise smtp.smtplib.SMTPAuthenticationError(535, f"bad {password}".encode())

    monkeypatch.setattr(_FakeSMTP, "login", boom)
    with pytest.raises(EmailError) as caught:
        send_email(_config(), ["ana@example.com"], "A", "B")
    assert "s3cr3t-pw" not in str(caught.value)
