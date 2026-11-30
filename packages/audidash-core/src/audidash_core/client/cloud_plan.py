"""The cheap, side-effect-free checks that decide whether a cloud run can start at all.

Shared by the façade (``run_cloud_for_asset``) and by both frontends, which call
``preflight_cloud`` BEFORE asking the user for any consent: a run that is going to be blocked
anyway (no saved target, changed address, wrong asset type) must not ask for credentials.
Nothing here reads a secret or mints anything.
"""

from dataclasses import dataclass
from pathlib import Path

from audidash_core.client.api import AssetInfo
from audidash_core.client.config import ConfigError
from audidash_core.cloud.broker import PROVIDER_NEEDS
from audidash_core.cloud.targets import (
    CloudAddressChanged,
    CloudSettings,
    Provider,
    check_address,
    get_settings,
)
from audidash_core.manifest import (
    EPHEMERAL_CREDENTIAL_NAMES,
    Connection,
    PluginManifest,
    TargetType,
)

NOT_CONFIGURED = "cloud_not_configured"
ADDRESS_CHANGED = "cloud_address_changed"
PROVIDER_MISMATCH = "cloud_provider_mismatch"
CREDENTIALS_MISSING = "cloud_credentials_missing"
NOT_APPROVED = "cloud_credentials_not_approved"
PROVIDERS: dict[TargetType, Provider] = {
    TargetType.aws: "aws",
    TargetType.azure: "azure",
    TargetType.gcp: "gcp",
}


@dataclass(frozen=True)
class Plan:
    """A ``reason`` means the run must be blocked; else ``settings`` and ``needs`` apply."""

    reason: str | None = None
    settings: CloudSettings | None = None
    needs: frozenset[str] = frozenset()


def plan_run(
    manifest: PluginManifest,
    target_type: TargetType | None,
    asset: AssetInfo | None,
    directory: Path,
) -> Plan:
    if manifest.connection is not Connection.cloud_api:
        return Plan(PROVIDER_MISMATCH)
    if asset is None:
        return Plan(NOT_CONFIGURED)
    provider = PROVIDERS.get(asset.asset_type)
    if provider is None or asset.asset_type not in manifest.targets:
        return Plan(PROVIDER_MISMATCH)
    needs = frozenset(manifest.credentials) & EPHEMERAL_CREDENTIAL_NAMES
    if not needs <= PROVIDER_NEEDS[provider] or target_type is not asset.asset_type:
        return Plan(PROVIDER_MISMATCH)
    try:
        settings = get_settings(directory, asset.id)
    except ConfigError:
        return Plan(NOT_CONFIGURED)  # a damaged file is never overwritten, and never fatal
    if settings is None:
        return Plan(NOT_CONFIGURED)
    if settings.provider != provider:
        return Plan(PROVIDER_MISMATCH)
    try:
        check_address(settings, asset.address)
    except CloudAddressChanged:
        return Plan(ADDRESS_CHANGED)
    except ValueError:
        return Plan(NOT_CONFIGURED)
    return Plan(None, settings, needs)


def preflight_cloud(
    asset: AssetInfo | None, manifest: PluginManifest, directory: Path
) -> str | None:
    """The reason code (see ``audidash_core.messages``) a run on ``asset`` would be blocked
    with before any token is requested, or None when it can proceed to the consent step."""
    target_type = asset.asset_type if asset is not None else None
    return plan_run(manifest, target_type, asset, directory).reason
