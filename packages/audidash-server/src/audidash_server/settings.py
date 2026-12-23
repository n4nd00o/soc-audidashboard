"""Server settings loaded from the environment (prefix ``AUDIDASH_``)."""

from __future__ import annotations

import logging
import re
import secrets
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, PrivateAttr, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from audidash_server.secrets_files import (
    OPTIONAL_SECRETS,
    read_secret,
    secret_key_files,
    with_password,
)

logger = logging.getLogger(__name__)

MIN_SECRET_LENGTH = 32
# RFC 3986 unreserved + the sub-delims/gen-delims legitimately used in host, port and path.
# Excludes shell metacharacters such as $ ` ; ' " ( ) & | < > \ and whitespace.
_URL_SAFE = re.compile(r"[A-Za-z0-9\-._~:/\[\]@%+=,]*")
_SECRET_FIELDS = ("secret_key", "proxy_secret", "ca_passphrase")
# Static field -> env var names: log lines reference only these constants, never secret values.
_ENV_NAMES = {
    "secret_key": "AUDIDASH_SECRET_KEY",  # nosec B105 - env var name, not a secret
    "proxy_secret": "AUDIDASH_PROXY_SECRET",  # nosec B105 - env var name, not a secret
    "ca_passphrase": "AUDIDASH_CA_PASSPHRASE",  # nosec B105 - env var name, not a secret
}


class Settings(BaseSettings):
    """Runtime configuration. Secrets come only from env / Docker secrets."""

    model_config = SettingsConfigDict(env_prefix="AUDIDASH_", extra="ignore")

    database_url: str = Field(default="", repr=False)
    secret_key: SecretStr = SecretStr("")
    # Only while replacing the key kept in the environment (docs/backup.md); files need nothing.
    secret_key_previous: SecretStr = SecretStr("")
    _older_keys: tuple[SecretStr, ...] = PrivateAttr(default=())
    proxy_secret: SecretStr = SecretStr("")
    ca_passphrase: SecretStr = SecretStr("")
    # Single-file install: the secrets above (and the database password) as files in this
    # directory, created once by `audidash-server init-secrets`. The environment wins.
    secrets_dir: Path | None = None
    database_password: SecretStr = SecretStr("")
    dev_mode: bool = False
    data_dir: Path = Path("./data")
    session_idle_minutes: int = 30
    session_absolute_hours: int = 12
    # SSO sessions re-check the identity provider (groups, removal) at least this often.
    sso_session_hours: int = 8
    retention_days: int = Field(default=365, ge=1)
    # The server purges by itself once a day; off leaves it to `audidash-server purge`.
    retention_auto: bool = True
    # Public URLs shown in the device-enrolment command; empty = derive from the request.
    public_dashboard_url: str = ""
    public_api_url: str = ""
    # Alerts: the e-mail channel's SMTP server (the password only from the environment) and
    # whether webhooks may target private addresses (off: blocks SSRF into the local network).
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_tls: Literal["starttls", "implicit"] = "starttls"
    smtp_from: str = ""
    smtp_username: str = ""
    smtp_password: SecretStr = SecretStr("")
    alerts_allow_private_webhooks: bool = False
    alerts_poll_seconds: float = 5.0  # 0 disables the delivery worker
    # SSO (OpenID Connect): on when the issuer is set; the client secret only from the env.
    oidc_issuer: str = ""
    oidc_client_id: str = ""
    oidc_client_secret: SecretStr = SecretStr("")
    oidc_scopes: str = "openid profile email"
    oidc_groups_claim: str = "groups"
    oidc_admin_groups: str = ""
    oidc_analyst_groups: str = ""
    oidc_viewer_groups: str = ""
    # The provider must state that a second factor was used: `amr`, or one of these `acr` values.
    oidc_require_mfa: bool = True
    oidc_mfa_acr_values: str = ""

    @field_validator("oidc_issuer")
    @classmethod
    def _oidc_issuer_https(cls, value: str) -> str:
        if not value:
            return value
        parts = urlsplit(value)
        if parts.scheme != "https" or not parts.hostname or parts.username or parts.query:
            raise ValueError("AUDIDASH_OIDC_ISSUER must be an https:// URL without credentials")
        return value.rstrip("/")

    @property
    def sso_enabled(self) -> bool:
        return bool(self.oidc_issuer)

    @field_validator("public_dashboard_url", "public_api_url")
    @classmethod
    def _https_url_or_empty(cls, value: str) -> str:
        if not value:
            return value
        parts = urlsplit(value)
        if (
            parts.scheme != "https"
            or not parts.hostname
            or parts.username
            or parts.password
            or parts.query
            or parts.fragment
            or _URL_SAFE.fullmatch(value) is None
        ):
            raise ValueError(
                "must be an https:// URL without credentials, query, whitespace or shell characters"
            )
        return value.rstrip("/")

    @model_validator(mode="after")
    def _read_secret_files(self) -> Settings:
        """Fill empty secrets from ``secrets_dir`` and put the database password in the URL."""
        if self.secrets_dir is None:
            return self
        for name in (*_SECRET_FIELDS, "database_password", *OPTIONAL_SECRETS):
            if getattr(self, name).get_secret_value():
                continue
            if name == "secret_key":
                self._read_key_files(self.secrets_dir)
                continue
            value = read_secret(self.secrets_dir, name)
            if value is not None:
                setattr(self, name, SecretStr(value))
        password = self.database_password.get_secret_value()
        if password and self.database_url:
            self.database_url = with_password(self.database_url, password)
        return self

    def _read_key_files(self, directory: Path) -> None:
        """The newest server key file is the key; the older ones only open older data."""
        values = [read_secret(directory, name) for name in secret_key_files(directory)]
        found = [SecretStr(value) for value in values if value is not None]
        if found:
            self.secret_key, self._older_keys = found[0], tuple(found[1:])

    @property
    def previous_keys(self) -> tuple[SecretStr, ...]:
        """Replaced server keys, newest first (services/key_rotation.py)."""
        given = self.secret_key_previous
        return (given, *self._older_keys) if given.get_secret_value() else self._older_keys

    @model_validator(mode="after")
    def _fill_dev_secrets(self) -> Settings:
        """In dev mode replace missing secrets with random per-process values."""
        if not self.dev_mode:
            return self
        for name in _SECRET_FIELDS:
            if not getattr(self, name).get_secret_value():
                setattr(self, name, SecretStr(secrets.token_urlsafe(48)))
                logger.warning(
                    "%s not set: using a random per-process value (dev mode)",
                    _ENV_NAMES[name],
                )
        return self

    def validate_for_production(self) -> None:
        """Raise ValueError naming every missing or too-short secret (never its value)."""
        if self.dev_mode:
            return
        problems: list[str] = []
        if not self.database_url:
            problems.append("AUDIDASH_DATABASE_URL is missing")
        for name in _SECRET_FIELDS:
            value = getattr(self, name).get_secret_value()
            env = _ENV_NAMES[name]
            if not value:
                problems.append(f"{env} is missing")
            elif len(value) < MIN_SECRET_LENGTH:
                problems.append(f"{env} is shorter than {MIN_SECRET_LENGTH} characters")
        if problems:
            raise ValueError("Invalid production configuration: " + "; ".join(problems))
