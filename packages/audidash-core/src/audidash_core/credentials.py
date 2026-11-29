"""Per-asset credentials in the operating system keyring.

Each asset owns the keyring service ``audidash:<asset-id>``; every secret (password, key
passphrase, ...) is one entry named by the caller. Values are handed out only as ``SecretStr``.
There is never a plaintext fallback: with no usable keyring every call raises
``CredentialsBackendUnavailable``.

The keyring API cannot enumerate entries, so the names are kept in a reserved index entry
(a JSON list of names, never of values) next to the secrets.
"""

import contextlib
import json
import re
from collections.abc import Callable

import keyring
import keyring.errors
from keyring.backends import fail, null
from pydantic import SecretStr

_ASSET_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SECRET_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_INDEX_ENTRY = "__index__"


class CredentialsBackendUnavailable(Exception):
    """No usable OS keyring (missing, locked or failing). Carries no secret."""


def _check_asset(asset_id: str) -> str:
    if not _ASSET_ID.fullmatch(asset_id):
        raise ValueError("invalid asset id for credentials")
    return asset_id


def _check_name(name: str) -> str:
    if not _SECRET_NAME.fullmatch(name):
        raise ValueError("invalid credential name")
    return name


def service_name(asset_id: str) -> str:
    """Keyring service that holds the secrets of ``asset_id``."""
    return f"audidash:{_check_asset(asset_id)}"


def _guarded[T](action: Callable[[], T]) -> T:
    """Run a keyring operation, mapping every backend problem to one safe exception."""
    if isinstance(keyring.get_keyring(), fail.Keyring | null.Keyring):
        raise CredentialsBackendUnavailable("no usable OS keyring is available")
    try:
        return action()
    except Exception as exc:  # backends (D-Bus, Windows, macOS) raise assorted exception types
        # The class name only: backend messages are not trusted to be free of secrets.
        raise CredentialsBackendUnavailable(f"OS keyring error: {type(exc).__name__}") from None


def _read_index(service: str) -> list[str]:
    raw = keyring.get_password(service, _INDEX_ENTRY)
    if raw is None:
        return []
    try:
        names = json.loads(raw)
    except ValueError:
        return []
    if not isinstance(names, list):
        return []
    return sorted({n for n in names if isinstance(n, str)})


def _write_index(service: str, names: list[str]) -> None:
    if names:
        keyring.set_password(service, _INDEX_ENTRY, json.dumps(sorted(set(names))))
        return
    with contextlib.suppress(keyring.errors.PasswordDeleteError):
        keyring.delete_password(service, _INDEX_ENTRY)


def set_credential(asset_id: str, name: str, value: SecretStr) -> None:
    """Store (or replace) secret ``name`` of ``asset_id``."""
    service, entry = service_name(asset_id), _check_name(name)
    secret = value.get_secret_value()
    if not secret:
        raise ValueError("credential value must not be empty")

    def action() -> None:
        keyring.set_password(service, entry, secret)
        _write_index(service, [*_read_index(service), entry])

    _guarded(action)


def get_credential(asset_id: str, name: str) -> SecretStr | None:
    """Secret ``name`` of ``asset_id``, or None when it is not stored."""
    service, entry = service_name(asset_id), _check_name(name)
    stored = _guarded(lambda: keyring.get_password(service, entry))
    return None if stored is None else SecretStr(stored)


def delete_credential(asset_id: str, name: str) -> bool:
    """Remove secret ``name``; False when there was nothing to remove."""
    service, entry = service_name(asset_id), _check_name(name)

    def action() -> bool:
        try:
            keyring.delete_password(service, entry)
            existed = True
        except keyring.errors.PasswordDeleteError:
            existed = False
        _write_index(service, [n for n in _read_index(service) if n != entry])
        return existed

    return _guarded(action)


def list_credentials(asset_id: str) -> list[str]:
    """Names (never values) of the secrets stored for ``asset_id``, sorted."""
    service = service_name(asset_id)
    return _guarded(lambda: _read_index(service))


def get_credentials(asset_id: str) -> dict[str, SecretStr]:
    """Every secret of ``asset_id`` by name, ready for ``RunInput.credentials``."""
    service = service_name(asset_id)

    def action() -> dict[str, SecretStr]:
        found: dict[str, SecretStr] = {}
        for name in _read_index(service):
            stored = keyring.get_password(service, name)
            if stored is not None:
                found[name] = SecretStr(stored)
        return found

    return _guarded(action)
