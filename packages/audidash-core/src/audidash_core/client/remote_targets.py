"""Local remote-connection settings of each asset (never secrets, never sent to the server).

The server knows an asset's name, address and type only. How to reach it (SSH or WinRM, user,
port, agent, pinned CA) is kept in ``remote_targets.json`` in the client config directory, keyed
by asset id, written atomically and owner-only (on POSIX 0600; on Windows the file relies on the
user-profile ACL). Passwords and key passphrases live in the OS keyring
(``audidash_core.credentials``).

The host and port are PINNED when the connection is saved: the stored login credentials are only
ever sent to that endpoint. If the server later reports another address for the asset, the run
is refused (``AddressChanged``) until the user saves the connection again. Read-modify-write
cycles hold an in-process lock plus a lock file, so two processes do not lose each other's edits.
"""

import contextlib
import json
import os
import sys
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, StrictInt, ValidationError, model_validator

from audidash_core import credentials
from audidash_core.client.config import ClientError, ConfigError, ensure_private_dir, write_private
from audidash_core.manifest import TargetType
from audidash_core.remote.hostkeys import normalize_endpoint
from audidash_core.remote.target import DEFAULT_PORTS, RemoteTarget

SETTINGS_FILE = "remote_targets.json"
LOCK_FILE = "remote_targets.lock"
Connection = Literal["ssh", "winrm"]
_LOCK = threading.RLock()


class AddressChanged(ValueError):
    """The asset's address no longer equals the host pinned in its saved connection."""


class RemoteSettings(BaseModel):
    """Connection facts of one asset; ``host`` and ``port`` are pinned when saved."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    connection: Connection
    host: str
    user: str
    port: StrictInt | None = None
    ssh_agent: bool = False
    winrm_ca_pem: str | None = None
    winrm_auth: Literal["negotiate", "kerberos"] = "negotiate"

    @model_validator(mode="before")
    @classmethod
    def _pin_the_port(cls, data: object) -> object:
        if isinstance(data, dict) and data.get("port") is None:
            return {**data, "port": DEFAULT_PORTS.get(str(data.get("connection")))}
        return data

    @model_validator(mode="after")
    def _same_rules_as_the_target(self) -> "RemoteSettings":
        self.target()  # host, user, port, PEM and option combinations
        return self

    def target(self) -> RemoteTarget:
        return RemoteTarget(**self.model_dump(exclude_none=True))


def default_connection(asset_type: TargetType) -> Connection | None:
    """The usual connection for an asset type (linux: ssh, windows: winrm), else None."""
    return {TargetType.linux: "ssh", TargetType.windows: "winrm"}.get(asset_type)  # type: ignore[return-value]


def to_target(settings: RemoteSettings, address: str | None) -> RemoteTarget:
    """The pinned ``RemoteTarget`` when the asset still has the pinned address.

    ValueError when the asset has no address; ``AddressChanged`` when it differs from the host
    that was pinned (the stored credentials must not follow a changed address).
    """
    if not address:
        raise ValueError("the asset has no address to connect to")
    target = settings.target()
    try:
        current, _ = normalize_endpoint(address, target.port)
    except ValueError:
        raise AddressChanged("the asset address is not a valid host") from None
    if current != target.host:
        raise AddressChanged("the asset address differs from the pinned host")
    return target


def _path(directory: Path) -> Path:
    return directory / SETTINGS_FILE


def load_settings(directory: Path) -> dict[str, RemoteSettings]:
    """Every asset's settings; ConfigError when the file is damaged (it is never overwritten)."""
    try:
        body = json.loads(_path(directory).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        raise ConfigError(f"{SETTINGS_FILE} is unreadable; fix or remove it") from None
    try:
        raw = body["targets"]
        return {str(k): RemoteSettings.model_validate(v) for k, v in raw.items()}
    except (KeyError, TypeError, AttributeError, ValidationError):
        raise ConfigError(f"{SETTINGS_FILE} is damaged; fix or remove it") from None


def get_settings(directory: Path, asset_id: str) -> RemoteSettings | None:
    return load_settings(directory).get(asset_id)


@contextlib.contextmanager
def locked(directory: Path, lock_file: str = LOCK_FILE) -> Iterator[None]:
    """Serialise read-modify-write cycles: thread lock plus an OS lock on a lock file."""
    with _LOCK:
        ensure_private_dir(directory)
        with open(directory / lock_file, "a+b") as handle:  # noqa: PTH123
            _lock_file(handle.fileno())
            try:
                yield
            finally:
                _unlock_file(handle.fileno())


def _lock_file(fd: int) -> None:
    if sys.platform == "win32":
        import msvcrt

        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_LOCK, 1)  # blocks for ~10 s, then raises OSError
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_EX)


def _unlock_file(fd: int) -> None:
    if sys.platform == "win32":
        import msvcrt

        os.lseek(fd, 0, os.SEEK_SET)
        with contextlib.suppress(OSError):
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_UN)


def _save(directory: Path, settings: dict[str, RemoteSettings]) -> None:
    targets = {k: v.model_dump(exclude_none=True) for k, v in sorted(settings.items())}
    ensure_private_dir(directory)
    write_private(_path(directory), json.dumps({"targets": targets}, indent=2).encode("utf-8"))


def save_settings(directory: Path, asset_id: str, settings: RemoteSettings) -> None:
    if not credentials.is_valid_asset_id(asset_id):
        raise ClientError("invalid asset id")
    with locked(directory):
        current = load_settings(directory)
        _save(directory, {**current, asset_id: settings})


def remove_settings(directory: Path, asset_id: str) -> bool:
    """Forget an asset's settings; False when it had none."""
    with locked(directory):
        current = load_settings(directory)
        if asset_id not in current:
            return False
        _save(directory, {k: v for k, v in current.items() if k != asset_id})
        return True
