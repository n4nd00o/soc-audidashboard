"""Local remote-connection settings of each asset (never secrets, never sent to the server).

The server knows an asset's name, address and type only. How to reach it (SSH or WinRM, user,
port, agent, pinned CA) is kept in ``remote_targets.json`` in the client config directory, keyed
by asset id, written atomically and owner-only. Passwords and key passphrases live in the OS
keyring (``audidash_core.credentials``); the host comes from the asset address at run time.
"""

import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, StrictInt, ValidationError, model_validator

from audidash_core import credentials
from audidash_core.client.config import ClientError, ConfigError, ensure_private_dir, write_private
from audidash_core.manifest import TargetType
from audidash_core.remote.target import RemoteTarget

SETTINGS_FILE = "remote_targets.json"
_PLACEHOLDER_HOST = "placeholder.invalid"
Connection = Literal["ssh", "winrm"]


class RemoteSettings(BaseModel):
    """Connection facts of one asset, without the host (taken from the asset address)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    connection: Connection
    user: str
    port: StrictInt | None = None
    ssh_agent: bool = False
    winrm_ca_pem: str | None = None
    winrm_auth: Literal["negotiate", "kerberos"] = "negotiate"

    @model_validator(mode="after")
    def _same_rules_as_the_target(self) -> "RemoteSettings":
        to_target(self, _PLACEHOLDER_HOST)  # user, port, PEM and option combinations
        return self


def default_connection(asset_type: TargetType) -> Connection | None:
    """The usual connection for an asset type (linux: ssh, windows: winrm), else None."""
    return {TargetType.linux: "ssh", TargetType.windows: "winrm"}.get(asset_type)  # type: ignore[return-value]


def to_target(settings: RemoteSettings, address: str | None) -> RemoteTarget:
    """The ``RemoteTarget`` for ``address``; ValueError when the address is not a usable host."""
    if not address:
        raise ValueError("the asset has no address to connect to")
    data = settings.model_dump(exclude_none=True)
    if settings.port is None:
        data.pop("port", None)
    try:
        return RemoteTarget(host=address, **data)
    except ValidationError as exc:
        raise ValueError(_address_or_settings_problem(settings, address)) from exc


def _address_or_settings_problem(settings: RemoteSettings, address: str) -> str:
    if address == _PLACEHOLDER_HOST:
        return "invalid remote connection settings"
    return "the asset address is not a valid host name or IP address"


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


def _save(directory: Path, settings: dict[str, RemoteSettings]) -> None:
    targets = {k: v.model_dump(exclude_none=True) for k, v in sorted(settings.items())}
    ensure_private_dir(directory)
    write_private(_path(directory), json.dumps({"targets": targets}, indent=2).encode("utf-8"))


def save_settings(directory: Path, asset_id: str, settings: RemoteSettings) -> None:
    if not credentials.is_valid_asset_id(asset_id):
        raise ClientError("invalid asset id")
    current = load_settings(directory)
    _save(directory, {**current, asset_id: settings})


def remove_settings(directory: Path, asset_id: str) -> bool:
    """Forget an asset's settings; False when it had none."""
    current = load_settings(directory)
    if asset_id not in current:
        return False
    _save(directory, {k: v for k, v in current.items() if k != asset_id})
    return True
