"""Read the host key an SSH server presents, without authenticating.

Used only after the user confirmed a fingerprint (shown from a blocked run): the key is fetched
again and trusted only if it matches that fingerprint, so a substituted key is never stored.
"""

import socket

import paramiko

from audidash_core.remote import RemoteConnectError
from audidash_core.remote.hostkeys import HostKey


def fetch_host_key(host: str, port: int, timeout_s: float = 10.0) -> HostKey:
    """The server's host key from the SSH key exchange; no credentials are sent."""
    transport: paramiko.Transport | None = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout_s)
        try:
            transport = paramiko.Transport(sock)
        except BaseException:
            sock.close()
            raise
        transport.start_client(timeout=timeout_s)
        key = transport.get_remote_server_key()
        return HostKey(key.get_name(), key.asbytes())
    except (OSError, EOFError, paramiko.SSHException) as exc:
        raise RemoteConnectError("cannot read the host key of the target") from exc
    finally:
        if transport is not None:
            transport.close()
