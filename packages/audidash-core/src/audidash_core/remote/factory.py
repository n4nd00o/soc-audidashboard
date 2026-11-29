"""The transport factory ``run_remote`` expects, bound to one asset's connection facts.

Login secrets (``TRANSPORT_SECRET_NAMES``) are read from the keyring only when a run asks for a
transport, handed to that transport and nowhere else: they never enter the payload or the
plugin's credentials. Building a transport never connects.
"""

from collections.abc import Callable, Mapping

from pydantic import SecretStr

from audidash_core import credentials
from audidash_core.manifest import TRANSPORT_SECRET_NAMES
from audidash_core.remote import RemoteCredentialsMissing, RemoteTransport
from audidash_core.remote.hostkeys import HostKeyStore
from audidash_core.remote.ssh import SshTransport
from audidash_core.remote.target import RemoteTarget
from audidash_core.remote.winrm import WinrmTransport
from audidash_core.runner_common import RunInput

CredentialsGetter = Callable[[str], Mapping[str, SecretStr]]


def make_transport_factory(
    target: RemoteTarget,
    asset_id: str,
    store: HostKeyStore,
    credentials_getter: CredentialsGetter = credentials.get_credentials,
) -> Callable[[RunInput], RemoteTransport]:
    """A ``RemoteTransportFactory`` for ``target`` (SSH or WinRM), logging in as its user."""

    def factory(run_input: RunInput) -> RemoteTransport:
        try:
            stored = credentials_getter(asset_id)
        except (credentials.CredentialsBackendUnavailable, ValueError):
            raise RemoteCredentialsMissing("the credentials of the asset cannot be read") from None
        login = {name: value for name, value in stored.items() if name in TRANSPORT_SECRET_NAMES}
        if target.connection == "ssh":
            return SshTransport(target, store, login)
        return WinrmTransport(target, login)

    return factory
