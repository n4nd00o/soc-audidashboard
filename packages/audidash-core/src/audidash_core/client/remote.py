"""Remote execution façade shared by the CLI and the desktop app.

Resolves an asset's local connection settings, builds the transport factory, runs the plugin and
manages the two kinds of trust the remote path needs: SSH host keys (trusted only on explicit
confirmation, after re-reading the key and matching the confirmed fingerprint) and the login
credentials in the OS keyring (listed and deleted by name; values never leave this module).
Nothing here prints, prompts or exits; failures are ``RemoteServiceError`` with a one-line,
secret-free message.
"""

import hmac
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import SecretStr

from audidash_core import credentials
from audidash_core.client.api import AssetInfo
from audidash_core.client.config import ClientError
from audidash_core.client.remote_targets import get_settings, to_target
from audidash_core.manifest import TRANSPORT_SECRET_NAMES, PluginManifest
from audidash_core.remote import RemoteError
from audidash_core.remote.factory import make_transport_factory
from audidash_core.remote.hostkey_fetch import fetch_host_key
from audidash_core.remote.hostkeys import HostKey, HostKeyStore, HostKeyStoreError
from audidash_core.remote.target import RemoteTarget
from audidash_core.runner import DEFAULT_TIMEOUT_S, RunInput, RunResult, RunStatus, run_plugin
from audidash_core.runner_common import HostKeyInfo

__all__ = [
    "HostKeyView",
    "RemoteServiceError",
    "delete_credential",
    "forget_host_key",
    "list_credential_names",
    "list_host_keys",
    "reset_host_keys",
    "run_remote_for_asset",
    "set_credential",
    "trust_host_key",
]

NOT_CONFIGURED = "remote_not_configured"
TransportBuilder = Callable[[RemoteTarget, str, HostKeyStore], Any]
HostKeyFetcher = Callable[[str, int], HostKey]


class RemoteServiceError(ClientError):
    """A remote-path refusal with a one-line, secret-free PT-BR message.

    ``invalid_input`` marks a refusal caused by what the user supplied (CLI usage error).
    """

    def __init__(self, message: str, *, invalid_input: bool = False) -> None:
        super().__init__(message)
        self.invalid_input = invalid_input


@dataclass(frozen=True)
class HostKeyView:
    host: str
    port: int
    key_type: str
    fingerprint: str


# ---------------------------------------------------------------- run


def _not_configured(manifest: PluginManifest, target: str) -> RunResult:
    now = datetime.now(UTC)
    return RunResult(
        plugin_id=manifest.id,
        plugin_version=manifest.version,
        target=target,
        status=RunStatus.blocked,
        reason=NOT_CONFIGURED,
        findings=[],
        warnings=[],
        started_at=now,
        finished_at=now,
        stderr_tail="",
    )


def run_remote_for_asset(
    plugin_dir: Path,
    run_input: RunInput,
    asset: AssetInfo | None,
    *,
    directory: Path,
    manifest: PluginManifest,
    manifest_sha256: str,
    store: HostKeyStore | None = None,
    cancel_event: threading.Event | None = None,
    timeout_s: int = DEFAULT_TIMEOUT_S,
    transport_builder: TransportBuilder = make_transport_factory,
) -> RunResult:
    """Run a remote plugin against ``asset`` using its local connection settings.

    An asset with no settings (or no usable address) is blocked with ``remote_not_configured``
    before anything connects. The run is pinned to ``manifest``/``manifest_sha256``.
    ``transport_builder`` is a test seam; production callers must not pass it.
    """
    settings = get_settings(directory, asset.id) if asset is not None else None
    if asset is None or settings is None:
        return _not_configured(manifest, run_input.target)
    try:
        target = to_target(settings, asset.address)
    except ValueError:
        return _not_configured(manifest, run_input.target)
    factory = transport_builder(target, asset.id, store or HostKeyStore())
    return run_plugin(
        plugin_dir,
        run_input,
        timeout_s,
        expected_manifest=manifest,
        expected_manifest_sha256=manifest_sha256,
        cancel_event=cancel_event,
        transport_factory=factory,
    )


# ---------------------------------------------------------------- host keys


def trust_host_key(
    info: HostKeyInfo,
    *,
    confirmed: bool,
    store: HostKeyStore | None = None,
    fetcher: HostKeyFetcher = fetch_host_key,
) -> None:
    """Trust the host key the user confirmed from a blocked run.

    Refused unless ``confirmed`` is True, and always for a CHANGED key (``info.expected``): that
    one must be removed first (``forget_host_key``). The key is read again from the target and
    stored only when its fingerprint equals the confirmed one.
    """
    if not confirmed:
        raise RemoteServiceError("chave de host não confirmada pelo usuário; nada foi confiado")
    if info.expected is not None:
        raise RemoteServiceError(
            "a chave do host mudou: remova a chave antiga (hostkeys forget) e conecte novamente"
        )
    try:
        key = fetcher(info.host, info.port)
    except RemoteError:
        raise RemoteServiceError(
            "não foi possível alcançar o alvo para ler a chave de host"
        ) from None
    same_type = info.key_type is None or info.key_type == key.key_type
    if not (same_type and hmac.compare_digest(key.fingerprint, info.fingerprint)):
        raise RemoteServiceError(
            "a chave apresentada agora difere da confirmada; nada foi confiado"
        )
    try:
        (store or HostKeyStore()).add(info.host, info.port, key)
    except (HostKeyStoreError, ValueError):
        raise RemoteServiceError("não foi possível salvar a chave de host") from None


def list_host_keys(store: HostKeyStore | None = None) -> list[HostKeyView]:
    try:
        entries = (store or HostKeyStore()).list()
    except HostKeyStoreError:
        raise RemoteServiceError(
            "o arquivo de chaves de host está ilegível ou danificado"
        ) from None
    return [HostKeyView(e.host, e.port, e.key.key_type, e.key.fingerprint) for e in entries]


def forget_host_key(host: str, port: int, *, store: HostKeyStore | None = None) -> bool:
    """Drop every trusted key of the host; False when it was not trusted."""
    try:
        return (store or HostKeyStore()).forget(host, port)
    except HostKeyStoreError:
        raise RemoteServiceError(
            "o arquivo de chaves de host está ilegível ou danificado"
        ) from None
    except ValueError:
        raise RemoteServiceError("nome de host ou porta inválidos", invalid_input=True) from None


def reset_host_keys(*, store: HostKeyStore | None = None) -> None:
    """Delete every trusted host key (also repairs a damaged file)."""
    try:
        (store or HostKeyStore()).reset()
    except HostKeyStoreError:
        raise RemoteServiceError("não foi possível remover o arquivo de chaves de host") from None


# ---------------------------------------------------------------- credentials


def _check_secret(name: str, value: SecretStr) -> None:
    if name not in TRANSPORT_SECRET_NAMES:
        allowed = ", ".join(sorted(TRANSPORT_SECRET_NAMES))
        raise RemoteServiceError(
            f"nome de credencial desconhecido; use um de: {allowed}", invalid_input=True
        )
    if name == "ssh_key" and not Path(value.get_secret_value()).expanduser().is_file():
        raise RemoteServiceError(
            "ssh_key deve ser o caminho de um arquivo de chave existente", invalid_input=True
        )


def set_credential(asset_id: str, name: str, value: SecretStr) -> None:
    """Store a login secret of the asset in the OS keyring (``ssh_key`` holds a file path)."""
    _check_secret(name, value)
    if name == "ssh_key":
        value = SecretStr(str(Path(value.get_secret_value()).expanduser().resolve()))
    _keyring(lambda: credentials.set_credential(asset_id, name, value))


def delete_credential(asset_id: str, name: str) -> bool:
    return _keyring(lambda: credentials.delete_credential(asset_id, name))


def list_credential_names(asset_id: str) -> list[str]:
    """The names of the stored credentials; values are never returned."""
    return _keyring(lambda: credentials.list_credentials(asset_id))


def _keyring[T](action: Callable[[], T]) -> T:
    try:
        return action()
    except credentials.CredentialsBackendUnavailable:
        raise RemoteServiceError("chaveiro do sistema indisponível ou bloqueado") from None
    except ValueError as exc:
        message = (
            f"valor curto demais (mínimo {credentials.MIN_SECRET_CHARS} caracteres)"
            if "too short" in str(exc)
            else "ativo ou nome de credencial inválido"
        )
        raise RemoteServiceError(message, invalid_input=True) from None
