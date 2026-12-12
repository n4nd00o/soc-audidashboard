"""Send the alert e-mail over SMTP, always with verified TLS.

``starttls`` upgrades a plain connection before anything is sent (the default, port 587);
``implicit`` opens TLS from the start (port 465). The password comes only from the
environment (``AUDIDASH_SMTP_PASSWORD``) and never appears in an error.
"""

from __future__ import annotations

import re
import smtplib
import ssl
from collections.abc import Sequence
from dataclasses import dataclass
from email.message import EmailMessage
from typing import Literal

from pydantic import SecretStr

TIMEOUT_S = 15.0
MAX_ADDRESS = 254
_LOCAL_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.!#$%&'*+/=?^_`{|}~-"
)
_LABEL = re.compile(r"[A-Za-z0-9-]{1,63}")


class EmailError(RuntimeError):
    """The e-mail could not be sent (the message never holds the password)."""


@dataclass(frozen=True)
class EmailConfig:
    host: str
    port: int
    tls: Literal["starttls", "implicit"]
    sender: str
    username: str
    password: SecretStr


def valid_address(address: str) -> bool:
    """A plain ``local@domain.tld`` address: linear checks, no backtracking regex."""
    if not 0 < len(address) <= MAX_ADDRESS or address.count("@") != 1:
        return False
    local, domain = address.split("@")
    labels = domain.split(".")
    return (
        0 < len(local) <= 64
        and all(char in _LOCAL_CHARS for char in local)
        and len(labels) >= 2
        and all(_LABEL.fullmatch(label) for label in labels)
    )


def _message(
    config: EmailConfig, recipients: Sequence[str], subject: str, body: str
) -> EmailMessage:
    message = EmailMessage()
    message["From"] = config.sender
    message["To"] = ", ".join(recipients)
    message["Subject"] = subject
    message.set_content(body)
    return message


def send_email(config: EmailConfig, recipients: Sequence[str], subject: str, body: str) -> None:
    """Send one message to ``recipients``; raises :class:`EmailError` on any failure."""
    if not config.host or not config.sender:
        raise EmailError("SMTP is not configured (AUDIDASH_SMTP_HOST and AUDIDASH_SMTP_FROM)")
    if not recipients or not all(valid_address(r) for r in recipients):
        raise EmailError("invalid e-mail recipient")
    if not valid_address(config.sender):
        raise EmailError("invalid AUDIDASH_SMTP_FROM")
    message = _message(config, recipients, subject, body)
    context = ssl.create_default_context()
    try:
        if config.tls == "implicit":
            client: smtplib.SMTP = smtplib.SMTP_SSL(
                config.host, config.port, timeout=TIMEOUT_S, context=context
            )
        else:
            client = smtplib.SMTP(config.host, config.port, timeout=TIMEOUT_S)
        with client:
            if config.tls == "starttls":
                client.ehlo()
                client.starttls(context=context)
                client.ehlo()
            if config.username:
                client.login(config.username, config.password.get_secret_value())
            client.send_message(message)
    except (OSError, smtplib.SMTPException) as exc:
        raise EmailError(f"cannot send through {config.host}: {type(exc).__name__}") from None
