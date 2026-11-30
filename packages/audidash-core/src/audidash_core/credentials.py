"""Per-asset credentials in the operating system keyring.

Each asset owns the keyring service ``audidash:<asset-id>``; every secret (password, key
passphrase, ...) is one entry named by the caller. Values are handed out only as ``SecretStr``.
There is never a plaintext fallback: with no usable keyring every call raises
``CredentialsBackendUnavailable``.

The keyring API cannot enumerate entries, so the names are kept in a reserved index entry
(a JSON list of names, never of values) next to the secrets. Every operation holds a
module-level lock, so threads of one process cannot lose index updates; two processes writing
the same asset at once still can (a keyring offers no atomic compare-and-set). An index that
does not parse is never overwritten: the call fails with ``CredentialsIndexCorrupt``.
"""

import contextlib
import json
import re
import threading
from collections.abc import Callable

import keyring
import keyring.errors
from keyring.backends import fail, null
from pydantic import SecretStr

from audidash_core.runner_common import MIN_SECRET_CHARS as MIN_SECRET_CHARS

_ASSET_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SECRET_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_INDEX_ENTRY = "__index__"
# Identifiers, not secrets: they may be short and may appear in messages.
NON_SECRET_NAMES = frozenset({"aws_role_arn", "azure_tenant_id", "azure_client_id"})
# Secrets whose provider accepts fewer characters than MIN_SECRET_CHARS (never in a payload).
MIN_CHARS_BY_NAME = {"aws_external_id": 2}
_LOCK = threading.RLock()


class CredentialsBackendUnavailable(Exception):
    """No usable OS keyring (missing, locked or failing). Carries no secret."""


class SecretTooShort(ValueError):
    """The secret is shorter than ``MIN_SECRET_CHARS`` (it could not be scrubbed from output)."""


class CredentialsIndexCorrupt(CredentialsBackendUnavailable):
    """The name index of an asset is unreadable; it is left untouched for manual repair."""


def _check_asset(asset_id: str) -> str:
    if not _ASSET_ID.fullmatch(asset_id):
        raise ValueError("invalid asset id for credentials")
    return asset_id


def is_valid_asset_id(asset_id: str) -> bool:
    """Whether ``asset_id`` can name a credentials service (and a local settings entry)."""
    return _ASSET_ID.fullmatch(asset_id) is not None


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
        with _LOCK:
            return action()
    except CredentialsBackendUnavailable:
        raise
    except Exception as exc:  # backends (D-Bus, Windows, macOS) raise assorted exception types
        # The class name only: backend messages are not trusted to be free of secrets.
        raise CredentialsBackendUnavailable(f"OS keyring error: {type(exc).__name__}") from None


def _read_index(service: str) -> list[str]:
    raw = keyring.get_password(service, _INDEX_ENTRY)
    if raw is None:
        return []
    corrupt = CredentialsIndexCorrupt("the credential index is corrupt; refusing to touch it")
    try:
        names = json.loads(raw)
    except ValueError:
        raise corrupt from None
    if not isinstance(names, list) or not all(
        isinstance(n, str) and _SECRET_NAME.fullmatch(n) for n in names
    ):
        raise corrupt
    return sorted(set(names))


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
    minimum = 0 if entry in NON_SECRET_NAMES else MIN_CHARS_BY_NAME.get(entry, MIN_SECRET_CHARS)
    if len(secret) < minimum:
        raise SecretTooShort(f"credential value too short (minimum {minimum} characters)")

    def action() -> None:
        names = _read_index(service)  # fails first on a corrupt index: nothing is written
        keyring.set_password(service, entry, secret)
        _write_index(service, [*names, entry])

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
        names = _read_index(service)  # fails first on a corrupt index: nothing is removed
        try:
            keyring.delete_password(service, entry)
            existed = True
        except keyring.errors.PasswordDeleteError:
            existed = False
        _write_index(service, [n for n in names if n != entry])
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
