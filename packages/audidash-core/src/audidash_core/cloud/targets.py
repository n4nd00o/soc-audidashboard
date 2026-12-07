"""Local cloud-target settings of each asset (never secrets, never sent to the server).

``cloud_targets.json`` in the client config directory maps an asset id to its provider, its
PINNED account (AWS account id, Azure subscription id or GCP project id: the asset address when
the target was saved) and, for AWS, the regions to audit. The broker only ever mints tokens for
the pinned account: if the server later reports another address for the asset the run is
refused (``CloudAddressChanged``) until the user saves the target again. The file is written
atomically and owner-only, and read-modify-write cycles hold the same locks as
``remote_targets``. The long-lived provider secrets live in the OS keyring.
"""

import json
import re
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, ValidationError, model_validator

from audidash_core import credentials
from audidash_core.client._fsutil import ensure_private_dir, locked, write_private
from audidash_core.client.config import ClientError, ConfigError

SETTINGS_FILE = "cloud_targets.json"
LOCK_FILE = "cloud_targets.lock"
Provider = Literal["aws", "azure", "gcp"]
_PROVIDERS: tuple[Provider, ...] = ("aws", "azure", "gcp")
DEFAULT_REGIONS = ("us-east-1",)
MAX_REGIONS = 30
_ID_PATTERNS: dict[str, re.Pattern[str]] = {
    "aws": re.compile(r"[0-9]{12}"),
    "azure": re.compile(r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"),
    "gcp": re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]"),
}
_REGION = re.compile(r"[a-z]{2}(-[a-z]+)+-[0-9]{1,2}")
_MAX_REGION_CHARS = 30


class CloudAddressChanged(ValueError):
    """The asset's address no longer equals the account pinned in its saved cloud target."""


def normalize_pinned_id(provider: Provider, value: str) -> str:
    """The canonical account id for ``value`` (an asset address); ValueError when invalid."""
    pattern = _ID_PATTERNS.get(provider)
    if pattern is None or not pattern.fullmatch(value):
        raise ValueError(f"invalid {provider} account identifier")
    return value.lower() if provider == "azure" else value


def proposed_pin(asset_type: str, address: str | None) -> tuple[Provider, str] | None:
    """The (provider, pinned id) that saving a target for such an asset would pin.

    None when the asset is not an aws/azure/gcp one or its address is not a valid account id
    (saving then fails with the precise message).
    """
    provider = next((p for p in _PROVIDERS if p == asset_type), None)
    if provider is None or not address:
        return None
    try:
        return provider, normalize_pinned_id(provider, address)
    except ValueError:
        return None


class CloudSettings(BaseModel):
    """Cloud facts of one asset; ``pinned_id`` is pinned when saved."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    provider: Provider
    pinned_id: str
    regions: tuple[str, ...] = ()

    @model_validator(mode="before")
    @classmethod
    def _default_regions(cls, data: object) -> object:
        if isinstance(data, dict) and data.get("provider") == "aws" and not data.get("regions"):
            return {**data, "regions": DEFAULT_REGIONS}
        return data

    @model_validator(mode="after")
    def _valid_facts(self) -> "CloudSettings":
        if normalize_pinned_id(self.provider, self.pinned_id) != self.pinned_id:
            raise ValueError("pinned_id is not in canonical form")
        if self.provider != "aws":
            if self.regions:
                raise ValueError("regions apply to aws only")
            return self
        if len(self.regions) > MAX_REGIONS or len(set(self.regions)) != len(self.regions):
            raise ValueError("regions must be unique and at most 30")
        for region in self.regions:
            if len(region) > _MAX_REGION_CHARS or not _REGION.fullmatch(region):
                raise ValueError("invalid AWS region")
        return self


def repins(previous: "CloudSettings | None", proposed: tuple[Provider, str] | None) -> bool:
    """True when saving ``proposed`` would replace a DIFFERENT pinned account (ask first)."""
    if previous is None or proposed is None:
        return False
    return (previous.provider, previous.pinned_id) != proposed


def check_address(settings: CloudSettings, address: str | None) -> None:
    """Return when ``address`` still names the pinned account.

    ValueError when the asset has no address; ``CloudAddressChanged`` when it differs from the
    pinned one (the stored credentials must not follow a changed address).
    """
    if not address:
        raise ValueError("the asset has no address to audit")
    try:
        current = normalize_pinned_id(settings.provider, address)
    except ValueError:
        raise CloudAddressChanged("the asset address is not a valid account id") from None
    if current != settings.pinned_id:
        raise CloudAddressChanged("the asset address differs from the pinned account")


def load_settings(directory: Path) -> dict[str, CloudSettings]:
    """Every asset's settings; ConfigError when the file is damaged (it is never overwritten)."""
    try:
        body = json.loads((directory / SETTINGS_FILE).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        raise ConfigError(f"{SETTINGS_FILE} is unreadable; fix or remove it") from None
    try:
        raw = body["targets"]
        return {str(k): CloudSettings.model_validate(v) for k, v in raw.items()}
    except (KeyError, TypeError, AttributeError, ValidationError):
        raise ConfigError(f"{SETTINGS_FILE} is damaged; fix or remove it") from None


def get_settings(directory: Path, asset_id: str) -> CloudSettings | None:
    return load_settings(directory).get(asset_id)


def _save(directory: Path, settings: dict[str, CloudSettings]) -> None:
    targets = {k: v.model_dump(mode="json") for k, v in sorted(settings.items())}
    ensure_private_dir(directory)
    write_private(
        directory / SETTINGS_FILE, json.dumps({"targets": targets}, indent=2).encode("utf-8")
    )


def save_settings(directory: Path, asset_id: str, settings: CloudSettings) -> None:
    if not credentials.is_valid_asset_id(asset_id):
        raise ClientError("invalid asset id")
    with locked(directory, LOCK_FILE):
        current = load_settings(directory)
        _save(directory, {**current, asset_id: settings})


class Unchecked:
    """Type of ``UNCHECKED``: "do not compare with what is stored"."""


UNCHECKED = Unchecked()


class TargetChanged(ValueError):
    """The stored target is not the one the caller read (someone else changed it meanwhile)."""


def replace_settings(
    directory: Path, asset_id: str, settings: CloudSettings, *, expected: CloudSettings | None
) -> CloudSettings | None:
    """Compare-and-set: save ``settings`` only if the stored target still equals ``expected``.

    The read, the comparison and the atomic write happen under the same lock, so a change made
    between the caller's read and this save is never overwritten silently: ``TargetChanged``
    and nothing is written. Returns the replaced target (``expected``).
    """
    if not credentials.is_valid_asset_id(asset_id):
        raise ClientError("invalid asset id")
    with locked(directory, LOCK_FILE):
        current = load_settings(directory)
        if current.get(asset_id) != expected:
            raise TargetChanged("the stored target changed since it was read")
        _save(directory, {**current, asset_id: settings})
        return expected


def remove_settings(directory: Path, asset_id: str) -> bool:
    """Forget an asset's settings; False when it had none."""
    with locked(directory, LOCK_FILE):
        current = load_settings(directory)
        if asset_id not in current:
            return False
        _save(directory, {k: v for k, v in current.items() if k != asset_id})
        return True
