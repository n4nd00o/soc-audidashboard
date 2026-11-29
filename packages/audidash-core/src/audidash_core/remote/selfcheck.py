"""Offline smoke check of the SSH/WinRM stacks, for the packaged app's ``--self-test``.

It exercises what a frozen build can lose (crypto backends, lazily loaded auth providers) without
touching the network: build a WSMan session object, take the first NTLM step, generate and load
an ed25519 key through paramiko, and open a paramiko ``Transport`` on a socket pair.
"""

import io
import socket

import paramiko
import spnego
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from pypsrp.wsman import WSMan

from audidash_core.remote import ssh, winrm


def _check_ssh() -> None:
    if not ssh.disabled_algorithms(frozenset())["keys"]:
        raise RuntimeError("weak host key algorithms are not disabled")
    private = ed25519.Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.OpenSSH,
        serialization.NoEncryption(),
    )
    key = paramiko.Ed25519Key.from_private_key(io.StringIO(private.decode("ascii")))
    if not key.asbytes():
        raise RuntimeError("ed25519 key did not load")
    left, right = socket.socketpair()
    try:
        paramiko.Transport(left).close()
    finally:
        left.close()
        right.close()


def _check_winrm() -> None:
    if "negotiate" not in winrm.ALLOWED_AUTH:
        raise RuntimeError("negotiate authentication is unavailable")
    throwaway = "not-a-secret"  # a throwaway value: nothing is sent anywhere
    WSMan("localhost", ssl=True, auth="negotiate", username="u", password=throwaway).close()
    if not spnego.client("u", throwaway, protocol="ntlm").step():  # the first token, no network
        raise RuntimeError("ntlm produced no token")


def check_remote_stacks() -> str | None:
    """The one-line failure reason, or None when both stacks work."""
    for name, check in (("ssh", _check_ssh), ("winrm", _check_winrm)):
        try:
            check()
        except Exception as exc:  # noqa: BLE001 - any failure is a failed self-test
            return f"{name} transport: {type(exc).__name__}: {exc}"
    return None
