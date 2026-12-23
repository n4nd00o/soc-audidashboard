"""Secrets kept as files: read at start-up and generated once by ``init-secrets``.

The single-file install keeps the four secrets in a private volume instead of an ``.env`` file,
so nobody has to generate or paste them. Values never reach argv, logs or the environment.
"""

from __future__ import annotations

import os
import re
import secrets
from pathlib import Path
from urllib.parse import quote, urlsplit, urlunsplit

# File name -> what it protects. Names only: values are never printed.
SECRET_FILES = (
    "secret_key",
    "proxy_secret",
    "ca_passphrase",
    "database_password",
    "database_app_password",
)
# Typed by the operator, only when the feature is used.
OPTIONAL_SECRETS = ("oidc_client_secret", "smtp_password")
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


def secret_key_files(directory: Path) -> list[str]:
    """Names of the server key files, newest first: secret_key.N, ..., secret_key.2, secret_key."""
    numbers = [
        int(path.name.removeprefix("secret_key."))
        for path in directory.glob("secret_key.*")
        if re.fullmatch(r"secret_key\.[1-9][0-9]{0,5}", path.name)
    ]
    return [f"secret_key.{n}" for n in sorted(numbers, reverse=True)] + ["secret_key"]


def add_secret_key(directory: Path) -> str:
    """Create the next server key; the older files stay, so no stored data is ever orphaned."""
    newest = secret_key_files(directory)[0]
    if read_secret(directory, newest) is None:
        raise SecretFileError("there is no secret_key to replace")
    number = int(newest.partition(".")[2] or 1) + 1
    _create(directory, f"secret_key.{number}")
    return f"secret_key.{number}"


def _create(directory: Path, name: str, value: str = "") -> None:
    """A new secret (random by default): on disk before it gets its name, never overwriting."""
    temp = directory / f".{name}.{secrets.token_hex(8)}.tmp"
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(value or secrets.token_urlsafe(TOKEN_BYTES))
            handle.flush()
            os.fsync(handle.fileno())
        os.link(temp, directory / name)
    finally:
        temp.chmod(0o600)  # Windows refuses to delete a read-only file
        temp.unlink()
    (directory / name).chmod(0o400)  # the link shares the mode changed above
    _sync_directory(directory)


def _sync_directory(directory: Path) -> None:
    if os.name != "posix":
        return
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def with_password(url: str, password: str) -> str:
    """``url`` with ``password`` added to its user info, unless the URL already has one."""
    parts = urlsplit(url)
    if not parts.username or parts.password is not None or "@" not in parts.netloc:
        return url
    userinfo, host = parts.netloc.rsplit("@", 1)
    netloc = f"{userinfo}:{quote(password, safe='')}@{host}"
    return urlunsplit(parts._replace(netloc=netloc))


def share_secret(directory: Path, name: str, dest_dir: Path, dest_name: str = "") -> bool:
    """Copy the secret ``name`` alone into ``dest_dir`` (one service's volume); True if written.

    ``dest_name`` is the name the service knows it by, when it is another one.
    """
    dest_name = dest_name or name
    value = read_secret(directory, name)
    if value is None:
        raise SecretFileError(f"secret file {name} is missing")
    dest_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        if read_secret(dest_dir, dest_name) == value:
            return False
    except SecretFileError:
        pass  # empty or broken copy: replaced below
    temp = dest_dir / f".{dest_name}.{secrets.token_hex(8)}.tmp"
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(value)
    target = dest_dir / dest_name
    if target.exists():
        target.chmod(0o600)  # Windows refuses to replace a read-only file
    os.replace(temp, target)
    return True


def set_optional(directory: Path, name: str, value: str) -> None:
    """Keep a secret the operator typed, or forget it when empty."""
    if name not in OPTIONAL_SECRETS:
        raise SecretFileError(f"{name} is not set by hand")
    if value and (len(value.encode()) > MAX_SECRET_BYTES or value != value.strip("\r\n")):
        raise SecretFileError(f"{name} is too long or has a line break at the end")
    _remove(directory / name)
    if value:
        _create(directory, name, value)


def _remove(path: Path) -> None:
    if path.exists():
        path.chmod(0o600)  # Windows refuses to delete a read-only file
        path.unlink()


def share_server(directory: Path, server_dir: Path) -> bool:
    """What the running server needs, and no more: the current key and its own database account."""
    for name in OPTIONAL_SECRETS:
        if (directory / name).is_file():
            share_secret(directory, name, server_dir)
        else:
            _remove(server_dir / name)
    copies = (
        (secret_key_files(directory)[0], "secret_key"),
        ("proxy_secret", "proxy_secret"),
        ("ca_passphrase", "ca_passphrase"),
        ("database_app_password", "database_password"),
    )
    return any([share_secret(directory, name, server_dir, known) for name, known in copies])


def share_proxy_secret(directory: Path, proxy_dir: Path) -> bool:
    """Copy ``proxy_secret`` alone into ``proxy_dir`` (Caddy's volume); True when written."""
    return share_secret(directory, "proxy_secret", proxy_dir)


def init_secrets(directory: Path) -> set[str]:
    """Create every missing secret file (mode 0400); return the names created this time."""
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    created: set[str] = set()
    for name in SECRET_FILES:
        if read_secret(directory, name) is not None:  # raises on an empty or huge file
            continue
        _create(directory, name)
        created.add(name)
    return created
