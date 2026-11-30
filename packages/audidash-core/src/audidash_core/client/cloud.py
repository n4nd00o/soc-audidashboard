"""Cloud execution façade shared by the CLI and the desktop app.

Mirrors ``client.remote``: it resolves an asset's local cloud target (provider, pinned account),
asks the token broker for the short-lived credentials the plugin's manifest lists, and runs the
plugin with ONLY those tokens in ``RunInput.credentials`` (so the output scrubber covers them).
The long-lived provider secrets stay in the OS keyring and are read by the broker alone.
Nothing here prints, prompts or exits; refusals are blocked ``RunResult``s with a stable reason
(see ``audidash_core.messages``) and settings failures are ``CloudServiceError`` with a one-line,
secret-free message.
"""

import stat
import threading
from collections.abc import Callable, Collection, Sequence
from pathlib import Path

from pydantic import SecretStr, ValidationError

from audidash_core import credentials
from audidash_core.client.api import AssetInfo
from audidash_core.client.remote import RemoteServiceError, blocked_result
from audidash_core.cloud.broker import PROVIDER_NEEDS, broker
from audidash_core.cloud.errors import BrokerError
from audidash_core.cloud.targets import (
    CloudAddressChanged,
    CloudSettings,
    Provider,
    check_address,
    get_settings,
    normalize_pinned_id,
    remove_settings,
    save_settings,
)
from audidash_core.manifest import (
    BROKER_SECRET_NAMES,
    EPHEMERAL_CREDENTIAL_NAMES,
    Connection,
    PluginManifest,
    TargetType,
)
from audidash_core.runner import DEFAULT_TIMEOUT_S, RunInput, RunResult, run_plugin

__all__ = [
    "CloudServiceError",
    "cloud_credential_names",
    "delete_cloud_credential",
    "delete_cloud_target",
    "get_cloud_target",
    "list_cloud_credential_names",
    "run_cloud_for_asset",
    "set_cloud_credential",
    "set_cloud_target",
]

NOT_CONFIGURED = "cloud_not_configured"
ADDRESS_CHANGED = "cloud_address_changed"
PROVIDER_MISMATCH = "cloud_provider_mismatch"
CREDENTIALS_MISSING = "cloud_credentials_missing"
MAX_KEY_FILE_BYTES = 64 * 1024
CloudBroker = Callable[[Provider, str, str, Sequence[str], Collection[str]], dict[str, SecretStr]]

_PROVIDERS: dict[TargetType, Provider] = {
    TargetType.aws: "aws",
    TargetType.azure: "azure",
    TargetType.gcp: "gcp",
}
_CREDENTIAL_NAMES: dict[str, list[str]] = {
    "aws": ["aws_access_key_id", "aws_secret_access_key", "aws_role_arn", "aws_external_id"],
    "azure": ["azure_tenant_id", "azure_client_id", "azure_client_secret"],
    "gcp": ["gcp_service_account_key"],
}


class CloudServiceError(RemoteServiceError):
    """A cloud-path refusal with a one-line, secret-free PT-BR message."""


# ---------------------------------------------------------------- run


def _needs(manifest: PluginManifest, provider: str) -> set[str] | None:
    """The ephemeral names the manifest lists, or None when one belongs to another provider."""
    needs = set(manifest.credentials) & EPHEMERAL_CREDENTIAL_NAMES
    return needs if needs <= PROVIDER_NEEDS[provider] else None


def _refusal(
    manifest: PluginManifest, run_input: RunInput, asset: AssetInfo | None, directory: Path
) -> tuple[str | None, CloudSettings | None, set[str]]:
    """``(reason, settings, needs)``: a reason means the run must be blocked."""
    if manifest.connection is not Connection.cloud_api:
        return PROVIDER_MISMATCH, None, set()
    if asset is None:
        return NOT_CONFIGURED, None, set()
    provider = _PROVIDERS.get(asset.asset_type)
    if provider is None or asset.asset_type not in manifest.targets:
        return PROVIDER_MISMATCH, None, set()
    needs = _needs(manifest, provider)
    if needs is None or run_input.target_type is not asset.asset_type:
        return PROVIDER_MISMATCH, None, set()
    settings = get_settings(directory, asset.id)
    if settings is None:
        return NOT_CONFIGURED, None, set()
    if settings.provider != provider:
        return PROVIDER_MISMATCH, None, set()
    try:
        check_address(settings, asset.address)
    except CloudAddressChanged:
        return ADDRESS_CHANGED, None, set()
    except ValueError:
        return NOT_CONFIGURED, None, set()
    return None, settings, needs


def run_cloud_for_asset(
    plugin_dir: Path,
    run_input: RunInput,
    asset: AssetInfo | None,
    *,
    directory: Path,
    manifest: PluginManifest,
    manifest_sha256: str,
    cancel_event: threading.Event | None = None,
    timeout_s: int = DEFAULT_TIMEOUT_S,
    broker_fn: CloudBroker = broker,
) -> RunResult:
    """Run a ``cloud_api`` plugin against ``asset`` with short-lived provider tokens.

    Blocked, before any token is requested, with ``cloud_provider_mismatch`` (not a cloud
    plugin, the asset or the saved target is of another provider, or the manifest lists a
    credential of another provider), ``cloud_not_configured`` (no asset, no saved target or no
    address) or ``cloud_address_changed`` (the address is no longer the pinned account). Blocked
    with the broker's reason when it fails (``cloud_identity_mismatch``, ``cloud_auth_failed``,
    ``cloud_token_failed``, ``cloud_permission_denied``, ``cloud_credentials_missing``).
    The run is pinned to ``manifest``/``manifest_sha256``. ``broker_fn`` is a test seam;
    production callers must not pass it.
    """
    reason, settings, needs = _refusal(manifest, run_input, asset, directory)
    if reason is not None or asset is None or settings is None:
        return blocked_result(manifest, run_input.target, reason or NOT_CONFIGURED)
    try:
        minted = broker_fn(settings.provider, asset.id, settings.pinned_id, settings.regions, needs)
    except BrokerError as exc:
        return blocked_result(manifest, run_input.target, exc.reason)
    except credentials.CredentialsBackendUnavailable:
        return blocked_result(manifest, run_input.target, CREDENTIALS_MISSING)
    except ValueError:
        return blocked_result(manifest, run_input.target, PROVIDER_MISMATCH)
    return run_plugin(
        plugin_dir,
        run_input.model_copy(update={"credentials": minted}),
        timeout_s,
        expected_manifest=manifest,
        expected_manifest_sha256=manifest_sha256,
        cancel_event=cancel_event,
    )


# ---------------------------------------------------------------- targets


def set_cloud_target(
    directory: Path, asset: AssetInfo, *, regions: Sequence[str] | None = None
) -> CloudSettings:
    """Save (and pin) the cloud target of ``asset``: its address becomes the pinned account.

    ``regions`` apply to AWS only (default ``us-east-1``). Invalid input (a non-cloud asset, an
    address that is no account id, a bad region) is a ``CloudServiceError`` with
    ``invalid_input``; nothing is written then.
    """
    provider = _PROVIDERS.get(asset.asset_type)
    if provider is None:
        raise CloudServiceError("o tipo do ativo não é um provedor de nuvem", invalid_input=True)
    try:
        pinned = normalize_pinned_id(provider, asset.address or "")
        settings = CloudSettings(
            provider=provider,
            pinned_id=pinned,
            regions=tuple(regions or ()),
        )
    except (ValueError, ValidationError):
        raise CloudServiceError(
            "o endereço do ativo deve ser o id da conta (AWS: 12 dígitos; Azure: GUID da "
            "assinatura; GCP: id do projeto) e as regiões devem ser válidas",
            invalid_input=True,
        ) from None
    save_settings(directory, asset.id, settings)
    return settings


def get_cloud_target(directory: Path, asset_id: str) -> CloudSettings | None:
    return get_settings(directory, asset_id)


def delete_cloud_target(directory: Path, asset_id: str) -> bool:
    """Forget the asset's cloud target (its stored credentials stay); False if it had none."""
    return remove_settings(directory, asset_id)


# ---------------------------------------------------------------- credentials


def cloud_credential_names(provider: str) -> list[str]:
    """The keyring names the broker reads for ``provider``, in the order a form should ask."""
    names = _CREDENTIAL_NAMES.get(provider)
    if names is None:
        raise ValueError("unknown cloud provider")
    return list(names)


def _check_key_file(value: SecretStr) -> SecretStr:
    path = Path(value.get_secret_value()).expanduser()
    try:
        info = path.stat()
    except OSError:
        info = None
    if info is None or not stat.S_ISREG(info.st_mode) or info.st_size > MAX_KEY_FILE_BYTES:
        raise CloudServiceError(
            "gcp_service_account_key deve ser o caminho de um arquivo JSON existente de até 64 KiB",
            invalid_input=True,
        )
    return SecretStr(str(path.resolve()))


def set_cloud_credential(asset_id: str, name: str, value: SecretStr) -> None:
    """Store a long-lived provider secret in the OS keyring (the GCP key as a file path)."""
    if name not in BROKER_SECRET_NAMES:
        allowed = ", ".join(sorted(BROKER_SECRET_NAMES))
        raise CloudServiceError(
            f"nome de credencial desconhecido; use um de: {allowed}", invalid_input=True
        )
    if name == "gcp_service_account_key":
        value = _check_key_file(value)
    _keyring(lambda: credentials.set_credential(asset_id, name, value))


def delete_cloud_credential(asset_id: str, name: str) -> bool:
    return _keyring(lambda: credentials.delete_credential(asset_id, name))


def list_cloud_credential_names(asset_id: str) -> list[str]:
    """The stored broker secret names of the asset; values are never returned."""
    stored = _keyring(lambda: credentials.list_credentials(asset_id))
    return [name for name in stored if name in BROKER_SECRET_NAMES]


def _keyring[T](action: Callable[[], T]) -> T:
    try:
        return action()
    except credentials.CredentialsBackendUnavailable:
        raise CloudServiceError("chaveiro do sistema indisponível ou bloqueado") from None
    except credentials.SecretTooShort:
        raise CloudServiceError(
            f"valor curto demais (mínimo {credentials.MIN_SECRET_CHARS} caracteres)",
            invalid_input=True,
        ) from None
    except ValueError:
        raise CloudServiceError(
            "ativo ou nome de credencial inválido", invalid_input=True
        ) from None
