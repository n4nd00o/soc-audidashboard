"""At-rest encryption and display masking of alert channel targets (webhook URLs, recipients)."""

from __future__ import annotations

from urllib.parse import urlsplit

from cryptography.fernet import InvalidToken

from audidash_server.auth.totp import derived_fernet

_INFO = b"audidash-alerts"


class TargetUnreadable(ValueError):
    """The stored target cannot be decrypted (the secret key changed)."""


def encrypt_target(value: str, secret_key: str) -> str:
    return derived_fernet(secret_key, _INFO).encrypt(value.encode("utf-8")).decode("ascii")


def decrypt_target(token: str, secret_key: str) -> str:
    try:
        return derived_fernet(secret_key, _INFO).decrypt(token.encode("ascii")).decode("utf-8")
    except InvalidToken as exc:
        raise TargetUnreadable("the alert channel target cannot be decrypted") from exc


def mask_target(value: str) -> str:
    """What the dashboard shows: the host of a URL (its path holds the token), or masked e-mails."""
    if value.startswith(("https://", "http://")):
        host = urlsplit(value).hostname or "?"
        return f"https://{host}/…/****"
    masked = []
    for address in value.split(","):
        local, _, domain = address.strip().partition("@")
        masked.append(f"{local[:1]}***@{domain}" if domain else "***")
    return ", ".join(masked)
