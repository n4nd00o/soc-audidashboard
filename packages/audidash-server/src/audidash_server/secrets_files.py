"""Secrets kept as files: read at start-up and generated once by ``init-secrets``.

The single-file install keeps the four secrets in a private volume instead of an ``.env`` file,
so nobody has to generate or paste them. Values never reach argv, logs or the environment.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path
from urllib.parse import quote, urlsplit, urlunsplit

# File name -> what it protects. Names only: values are never printed.
SECRET_FILES = ("secret_key", "proxy_secret", "ca_passphrase", "database_password")
MAX_SECRET_BYTES = 4096
TOKEN_BYTES = 48  # token_urlsafe(48) -> 64 characters, above MIN_SECRET_LENGTH


class SecretFileError(ValueError):
    """A secret file exists but cannot be used (empty, too large, unreadable)."""


def read_secret(directory: Path, name: str) -> str | None:
    """The secret in ``directory/name`` without its trailing newline; None when absent."""
    path = directory / name
    if not path.is_file():
        return None
    with path.open("rb") as handle:
        data = handle.read(MAX_SECRET_BYTES + 1)
    if len(data) > MAX_SECRET_BYTES:
        raise SecretFileError(f"secret file {name} is larger than {MAX_SECRET_BYTES} bytes")
    try:
        value = data.decode("utf-8").rstrip("\r\n")
    except UnicodeDecodeError:
        raise SecretFileError(f"secret file {name} is not UTF-8 text") from None
    if not value:
        raise SecretFileError(f"secret file {name} is empty")
    return value


def with_password(url: str, password: str) -> str:
    """``url`` with ``password`` added to its user info, unless the URL already has one."""
    parts = urlsplit(url)
    if not parts.username or parts.password is not None or "@" not in parts.netloc:
        return url
    userinfo, host = parts.netloc.rsplit("@", 1)
    netloc = f"{userinfo}:{quote(password, safe='')}@{host}"
    return urlunsplit(parts._replace(netloc=netloc))


def init_secrets(directory: Path) -> list[tuple[str, bool]]:
    """Create every missing secret file (mode 0400); return (name, created) for each."""
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    outcome: list[tuple[str, bool]] = []
    for name in SECRET_FILES:
        if read_secret(directory, name) is not None:  # raises on an empty or huge file
            outcome.append((name, False))
            continue
        fd = os.open(directory / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(secrets.token_urlsafe(TOKEN_BYTES))
        outcome.append((name, True))
    return outcome
