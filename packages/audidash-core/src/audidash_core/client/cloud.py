"""Cloud execution façade shared by the CLI and the desktop app.

Mirrors ``client.remote``: it resolves an asset's local cloud target (provider, pinned account),
asks the token broker for the short-lived credentials the plugin's manifest lists, and runs the
plugin with ONLY those tokens in ``RunInput.credentials`` (so the output scrubber covers them).
The long-lived provider secrets stay in the OS keyring and are read by the broker alone.
Nothing here prints, prompts or exits; refusals are blocked ``RunResult``s with a stable reason
(see ``audidash_core.messages``) and settings failures are ``CloudServiceError`` with a one-line,
secret-free message.

Threat model (read before relying on this module):

* Plugins run as the logged-in user WITHOUT a process sandbox. "Never handed to the plugin"
  protects the long-lived secrets only against the payload channel (stdin, environment, output):
  a malicious plugin can still read the OS keyring, the GCP key file or any file of the user.
* The controls are therefore the plugin's trust tier, code review of community plugins and the
  per-credential consent gate (``approved_credentials`` / ``approved_for``): a plugin only ever
  receives the ephemeral credentials its manifest declares AND the user approved, and the broker
  refuses any token whose account is not the one pinned for the asset.
* A process sandbox (separate user, no keyring or file access) is future work.

Unsupported on purpose: GovCloud and China AWS partitions (only ``aws`` / ``sts.amazonaws.com``),
GCP projects in ``DELETE_REQUESTED`` state, and tokens broader than the pin (a token carries the
service principal's whole scope; the pin only checks the account, not what else the principal
may reach).
"""

import json
import logging
import threading
import time
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import NamedTuple

from pydantic import SecretStr, ValidationError

from audidash_core import credentials
from audidash_core.catalog import Trust
from audidash_core.client._secrets import keyring_call, resolve_key_file
from audidash_core.client.api import AssetInfo
from audidash_core.client.config import ConfigError
from audidash_core.client.remote import RemoteServiceError, blocked_result, resolve_asset
from audidash_core.cloud.broker import PROVIDER_NEEDS, broker
from audidash_core.cloud.errors import BrokerError, UnsupportedCredential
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
    ManifestError,
    PluginManifest,
    TargetType,
    manifest_sha256,
    parse_manifest,
    read_manifest_bytes,
)
from audidash_core.runner import DEFAULT_TIMEOUT_S, RunInput, RunResult, run_plugin

__all__ = [
    "CloudServiceError",
    "TargetChange",
    "approved_for",
    "cloud_credential_names",
    "delete_cloud_credential",
    "delete_cloud_target",
    "get_cloud_target",
    "list_cloud_credential_names",
    "resolve_asset",
    "run_cloud_for_asset",
    "set_cloud_credential",
    "set_cloud_target",
]

NOT_CONFIGURED = "cloud_not_configured"
ADDRESS_CHANGED = "cloud_address_changed"
PROVIDER_MISMATCH = "cloud_provider_mismatch"
CREDENTIALS_MISSING = "cloud_credentials_missing"
NOT_APPROVED = "cloud_credentials_not_approved"
TOKEN_FAILED = "cloud_token_failed"  # noqa: S105  # nosec B105 - a reason code, not a secret
MAX_KEY_FILE_BYTES = 64 * 1024
TOKEN_SAFETY_MARGIN_S = 30  # the run must end this long before its tokens expire
CloudBroker = Callable[[Provider, str, str, Sequence[str], Collection[str]], dict[str, SecretStr]]

_LOG = logging.getLogger(__name__)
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
_ID_HINTS: dict[str, str] = {
    "aws": "o endereço do ativo deve ser o id da conta AWS (12 dígitos)",
    "azure": "o endereço do ativo deve ser o GUID da assinatura Azure",
    "gcp": "o endereço do ativo deve ser o id do projeto GCP (minúsculas, dígitos e hífens)",
}
_GCP_KEY_ADVICE = (
    "a chave da conta de serviço fica no arquivo indicado: guarde-o em um diretório privado "
    "(somente o seu usuário) e não o compartilhe"
)


class CloudServiceError(RemoteServiceError):
    """A cloud-path refusal with a one-line, secret-free PT-BR message."""


def _broker() -> CloudBroker:
    """The token broker (a seam for the tests; the façade has no public override)."""
    return broker


def approved_for(
    entry_trust: Trust, declared: Collection[str], consented: Collection[str]
) -> frozenset[str]:
    """The ephemeral credentials a plugin may receive: pure policy for the CLI and the desktop.

    Official and verified plugins get every ephemeral name they declare; a community plugin
    only the declared names the user explicitly consented to. Names that are not ephemeral
    provider credentials are never approved here.
    """
    wanted = frozenset(declared) & EPHEMERAL_CREDENTIAL_NAMES
    if entry_trust in (Trust.official, Trust.verified):
        return wanted
    return wanted & frozenset(consented)


# ---------------------------------------------------------------- run


@dataclass(frozen=True)
class _Plan:
    """What a run may do: a ``reason`` means it must be blocked, else ``settings`` and ``needs``."""

    reason: str | None = None
    settings: CloudSettings | None = None
    needs: frozenset[str] = frozenset()


def _plan(
    manifest: PluginManifest, run_input: RunInput, asset: AssetInfo | None, directory: Path
) -> _Plan:
    if manifest.connection is not Connection.cloud_api:
        return _Plan(PROVIDER_MISMATCH)
    if asset is None:
        return _Plan(NOT_CONFIGURED)
    provider = _PROVIDERS.get(asset.asset_type)
    if provider is None or asset.asset_type not in manifest.targets:
        return _Plan(PROVIDER_MISMATCH)
    needs = frozenset(manifest.credentials) & EPHEMERAL_CREDENTIAL_NAMES
    if not needs <= PROVIDER_NEEDS[provider] or run_input.target_type is not asset.asset_type:
        return _Plan(PROVIDER_MISMATCH)
    try:
        settings = get_settings(directory, asset.id)
    except ConfigError:
        return _Plan(NOT_CONFIGURED)  # a damaged file is never overwritten, and never fatal
    if settings is None:
        return _Plan(NOT_CONFIGURED)
    if settings.provider != provider:
        return _Plan(PROVIDER_MISMATCH)
    try:
        check_address(settings, asset.address)
    except CloudAddressChanged:
        return _Plan(ADDRESS_CHANGED)
    except ValueError:
        return _Plan(NOT_CONFIGURED)
    return _Plan(None, settings, needs)


def _pin_reason(plugin_dir: Path, manifest: PluginManifest, digest: str) -> str | None:
    """A blocking reason when ``plugin.yaml`` is not the reviewed one (checked BEFORE minting,
    so a swapped manifest makes no provider call)."""
    try:
        data = read_manifest_bytes(plugin_dir)
        if manifest_sha256(data) != digest:
            return "integrity: plugin.yaml changed after review"
        if parse_manifest(plugin_dir, data) != manifest:
            return "integrity: plugin.yaml differs from the review"
    except ManifestError:
        return "integrity: plugin.yaml is unreadable"
    return None


def _earliest_expiry(minted: dict[str, SecretStr]) -> int | None:
    expiries: list[int] = []
    for value in minted.values():
        try:
            parsed = json.loads(value.get_secret_value())
        except ValueError:
            continue
        expires = parsed.get("expires_at") if isinstance(parsed, dict) else None
        if isinstance(expires, int) and not isinstance(expires, bool):
            expiries.append(expires)
    return min(expiries) if expiries else None


def _mint(plan: _Plan, asset: AssetInfo, approved: frozenset[str]) -> dict[str, SecretStr] | str:
    """The minted credentials, or the reason the run must be blocked."""
    settings = plan.settings
    if settings is None or not plan.needs <= approved:
        return NOT_APPROVED
    try:
        return _broker()(
            settings.provider, asset.id, settings.pinned_id, settings.regions, plan.needs
        )
    except BrokerError as exc:
        return exc.reason
    except credentials.CredentialsBackendUnavailable:
        return CREDENTIALS_MISSING
    except UnsupportedCredential:
        return PROVIDER_MISMATCH
    except Exception as exc:  # noqa: BLE001 - nothing a provider or the keyring does may escape
        _LOG.warning("cloud broker failed: %s", type(exc).__name__)  # type only: no message
        return TOKEN_FAILED


def run_cloud_for_asset(
    plugin_dir: Path,
    run_input: RunInput,
    asset: AssetInfo | None,
    *,
    directory: Path,
    manifest: PluginManifest,
    manifest_sha256: str,
    approved_credentials: frozenset[str],
    cancel_event: threading.Event | None = None,
    timeout_s: int = DEFAULT_TIMEOUT_S,
) -> RunResult:
    """Run a ``cloud_api`` plugin against ``asset`` with short-lived provider tokens.

    ``approved_credentials`` is the consent gate (see ``approved_for``): the broker mints only
    the manifest's ephemeral names, and a needed name that is not approved blocks the run with
    ``cloud_credentials_not_approved`` before anything is minted.

    Blocked, before any token is requested, with ``cloud_provider_mismatch`` (not a cloud
    plugin, the asset or the saved target is of another provider, or the manifest lists a
    credential of another provider), ``cloud_not_configured`` (no asset, no or a damaged saved
    target, or no address), ``cloud_address_changed`` (the address is no longer the pinned
    account) or an ``integrity:`` reason (``plugin.yaml`` is not the reviewed one). Blocked with
    the broker's reason when it fails (``cloud_identity_mismatch``, ``cloud_auth_failed``,
    ``cloud_token_failed``, ``cloud_permission_denied``, ``cloud_credentials_missing``); nothing
    the broker or the keyring raises escapes.

    The run's target is forced to the pinned account id (``run_input.target`` is replaced), so
    findings are always attributed to the account the tokens were verified against. The timeout
    is clamped so the run ends before the earliest token expires (a warning is added when it
    was). The run is pinned to ``manifest``/``manifest_sha256``.
    """
    plan = _plan(manifest, run_input, asset, directory)
    target = run_input.target
    if plan.reason is not None or asset is None or plan.settings is None:
        return blocked_result(manifest, target, plan.reason or NOT_CONFIGURED)
    pinned = _pin_reason(plugin_dir, manifest, manifest_sha256)
    if pinned is not None:
        return blocked_result(manifest, target, pinned)
    minted = _mint(plan, asset, approved_credentials)
    if isinstance(minted, str):
        return blocked_result(manifest, target, minted)
    expiry = _earliest_expiry(minted)
    remaining = None if expiry is None else int(expiry - time.time()) - TOKEN_SAFETY_MARGIN_S
    if remaining is not None and remaining < 1:
        return blocked_result(manifest, target, TOKEN_FAILED)
    clamped = remaining is not None and remaining < timeout_s
    result = run_plugin(
        plugin_dir,
        run_input.model_copy(update={"credentials": minted, "target": plan.settings.pinned_id}),
        remaining if clamped and remaining is not None else timeout_s,
        expected_manifest=manifest,
        expected_manifest_sha256=manifest_sha256,
        cancel_event=cancel_event,
    )
    if not clamped:
        return result
    note = f"timeout reduzido para {remaining} s: os tokens temporários expiram antes"
    return result.model_copy(update={"warnings": [*result.warnings, note]})


# ---------------------------------------------------------------- targets


class TargetChange(NamedTuple):
    """The outcome of saving a target: ``previous`` is the pin it replaced (None when new)."""

    current: CloudSettings
    previous: CloudSettings | None


def _target_settings(asset: AssetInfo, regions: Sequence[str] | None) -> CloudSettings:
    provider = _PROVIDERS.get(asset.asset_type)
    if provider is None:
        raise CloudServiceError(
            "o tipo do ativo não é de um provedor de nuvem (aws, azure ou gcp)", invalid_input=True
        )
    if not asset.address:
        raise CloudServiceError(
            "o ativo não tem endereço: defina o id da conta como endereço no servidor",
            invalid_input=True,
        )
    try:
        pinned = normalize_pinned_id(provider, asset.address)
    except ValueError:
        raise CloudServiceError(_ID_HINTS[provider], invalid_input=True) from None
    if regions and provider != "aws":
        raise CloudServiceError("regiões se aplicam somente à AWS", invalid_input=True)
    try:
        return CloudSettings(provider=provider, pinned_id=pinned, regions=tuple(regions or ()))
    except ValidationError:
        raise CloudServiceError(
            "região inválida (exemplo: us-east-1); no máximo 30, sem repetição", invalid_input=True
        ) from None


def set_cloud_target(
    directory: Path, asset: AssetInfo, *, regions: Sequence[str] | None = None
) -> TargetChange:
    """Save (and pin) the cloud target of ``asset``: its address becomes the pinned account.

    Returns the new settings and the pin they replaced (None for a new target), so a UI can show
    "old -> new". ``regions`` apply to AWS only (default ``us-east-1``). Invalid input is a
    ``CloudServiceError`` with ``invalid_input`` and a message naming the cause; nothing is
    written then.
    """
    settings = _target_settings(asset, regions)
    previous = get_settings(directory, asset.id)
    save_settings(directory, asset.id, settings)
    return TargetChange(settings, previous)


def get_cloud_target(directory: Path, asset_id: str) -> CloudSettings | None:
    """The saved cloud target of the asset, or None. ``ConfigError`` if the file is damaged."""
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


def set_cloud_credential(asset_id: str, name: str, value: SecretStr) -> str | None:
    """Store a long-lived provider secret in the OS keyring (the GCP key as a file path).

    Returns an advice for the UI to show (GCP: keep the key file in a private directory), else
    None.
    """
    if name not in BROKER_SECRET_NAMES:
        allowed = ", ".join(sorted(BROKER_SECRET_NAMES))
        raise CloudServiceError(
            f"nome de credencial desconhecido; use um de: {allowed}", invalid_input=True
        )
    advice = None
    if name == "gcp_service_account_key":
        value = resolve_key_file(
            value,
            name,
            "um arquivo JSON existente de até 64 KiB",
            max_bytes=MAX_KEY_FILE_BYTES,
            error=CloudServiceError,
        )
        advice = _GCP_KEY_ADVICE
    _keyring(lambda: credentials.set_credential(asset_id, name, value))
    return advice


def delete_cloud_credential(asset_id: str, name: str) -> bool:
    """Remove a stored provider secret; False when there was none."""
    return _keyring(lambda: credentials.delete_credential(asset_id, name))


def list_cloud_credential_names(asset_id: str) -> list[str]:
    """The stored broker secret names of the asset; values are never returned."""
    stored = _keyring(lambda: credentials.list_credentials(asset_id))
    return [name for name in stored if name in BROKER_SECRET_NAMES]


def _keyring[T](action: Callable[[], T]) -> T:
    return keyring_call(action, CloudServiceError)
