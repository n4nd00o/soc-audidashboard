"""SSH transport (paramiko): verified host key, no secrets in errors, capped output.

Host key. Neither ``~/.ssh/known_hosts`` nor the system file is ever read. The server key is
checked against the app's own ``HostKeyStore`` by a ``MissingHostKeyPolicy``. Paramiko calls
it after the key exchange and before any authentication, with an empty known-hosts, so the
policy is the only judge: it returns only for a trusted key and raises ``HostKeyUnknown`` /
``HostKeyMismatch`` (typed, with fingerprints) for every other one. When the store already
holds keys for the host, only those key types are offered, so a server that also has a newer
type does not look like a mismatch. A stored ``ssh-rsa`` key is the RSA key format; it is
negotiated with SHA-2 signatures only (``ssh-rsa``/SHA-1 and DSS are always disabled).

Authentication. Key file path (``ssh_key``, optional ``ssh_key_passphrase``), ``ssh_password``
or ssh-agent (``RemoteTarget.ssh_agent``). The key is stored by path, not by content, so the
OS credential stores' size limits (Windows Credential Manager: 2560 bytes) never apply.
``look_for_keys`` is off and ``allow_agent`` is explicit: nothing is tried implicitly.
"""

import stat
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

import paramiko
from pydantic import SecretStr

from audidash_core.manifest import Runtime
from audidash_core.remote import (
    RemoteAuthError,
    RemoteConnectError,
    RemoteCredentialsMissing,
    RemoteOutput,
    RemoteRequest,
)
from audidash_core.remote.hostkeys import HostKey, HostKeyStore
from audidash_core.remote.target import RemoteTarget

_KEY_CLASSES = (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey)
_MAX_KEY_BYTES = 1024 * 1024
_KEY_SNIFF_BYTES = 4096
_DRAIN_S = 5.0
_POLL_S = 0.02
_CHUNK = 65536
_MAX_CONNECT_S = 30.0
_SHA2_RSA = ("rsa-sha2-256", "rsa-sha2-512")
_HOST_KEY_ALGORITHMS = (
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    *_SHA2_RSA,
    "ssh-rsa",
    "ssh-dss",
)
_WEAK_KEY_ALGORITHMS = ("ssh-rsa", "ssh-dss")
_WEAK = {
    "pubkeys": list(_WEAK_KEY_ALGORITHMS),
    "ciphers": [
        "aes128-cbc",
        "aes192-cbc",
        "aes256-cbc",
        "3des-cbc",
        "blowfish-cbc",
        "arcfour",
        "arcfour128",
        "arcfour256",
    ],
    "macs": ["hmac-sha1", "hmac-sha1-96", "hmac-md5", "hmac-md5-96"],
    "kex": [
        "diffie-hellman-group1-sha1",
        "diffie-hellman-group14-sha1",
        "diffie-hellman-group-exchange-sha1",
    ],
}


class StoreHostKeyPolicy(paramiko.MissingHostKeyPolicy):
    """Accept a server key only when the app's host key store trusts it for this endpoint."""

    def __init__(self, store: HostKeyStore, host: str, port: int) -> None:
        self._store, self._host, self._port = store, host, port

    def missing_host_key(
        self, client: paramiko.SSHClient, hostname: str, key: paramiko.PKey
    ) -> None:
        # Raises HostKeyUnknown / HostKeyMismatch; returns only for a trusted key.
        self._store.verify(self._host, self._port, HostKey(key.get_name(), key.asbytes()))


def disabled_algorithms(stored_key_types: frozenset[str]) -> dict[str, list[str]]:
    """Algorithms paramiko must not negotiate: the weak ones plus, if pinned, other host keys."""
    allowed: set[str] = set()
    for key_type in stored_key_types:
        allowed.update(_SHA2_RSA if key_type == "ssh-rsa" else (key_type,))
    keys = [a for a in _HOST_KEY_ALGORITHMS if allowed and a not in allowed]
    weak_keys = [a for a in _WEAK_KEY_ALGORITHMS if a not in keys]
    return {**_WEAK, "keys": [*keys, *weak_keys]}


@dataclass(frozen=True)
class _Auth:
    password: str | None
    pkey: paramiko.PKey | None
    agent: bool


@dataclass
class _Collected:
    stdout: bytearray
    stderr: bytearray
    stdout_truncated: bool = False
    stderr_truncated: bool = False


def _secret(secrets: Mapping[str, SecretStr], name: str) -> str | None:
    value = secrets.get(name)
    revealed = value.get_secret_value() if value is not None else ""
    return revealed or None


def _read_key_file(path_text: str) -> Path:
    """The key path when it is a regular, reasonably small file (never a FIFO or a device)."""
    path = Path(path_text)
    try:
        info = path.stat()
    except OSError:
        raise RemoteCredentialsMissing("the ssh key file cannot be read") from None
    if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_KEY_BYTES:
        raise RemoteCredentialsMissing("the ssh key path is not a regular key file")
    return path


def _looks_like_private_key(path: Path) -> bool:
    try:
        with path.open("rb") as stream:
            return b"PRIVATE KEY-----" in stream.read(_KEY_SNIFF_BYTES)
    except OSError:
        return False


def _load_key(path_text: str, passphrase: str | None) -> paramiko.PKey:
    # Not PKey.from_path: paramiko 5.1 hands its str passphrase to cryptography, which wants bytes.
    path = _read_key_file(path_text)
    for key_class in _KEY_CLASSES:
        try:
            return key_class.from_private_key_file(str(path), passphrase)
        except paramiko.PasswordRequiredException:
            raise RemoteCredentialsMissing("the ssh key needs a passphrase") from None
        except OSError:
            raise RemoteCredentialsMissing("the ssh key file cannot be read") from None
        except (paramiko.SSHException, ValueError):
            continue  # another key format, or a wrong passphrase: tried below
    if passphrase is not None and _looks_like_private_key(path):
        raise RemoteAuthError("the ssh key could not be decrypted (wrong passphrase?)")
    raise RemoteCredentialsMissing("the ssh key file is not a supported private key")


class SshTransport:
    """Runs a bash script on a Linux/Unix target over one SSH session."""

    def __init__(
        self, target: RemoteTarget, store: HostKeyStore, secrets: Mapping[str, SecretStr]
    ) -> None:
        if target.connection != "ssh":
            raise ValueError("SshTransport needs an ssh target")
        self._target, self._store, self._secrets = target, store, dict(secrets)

    def __repr__(self) -> str:
        return f"SshTransport({self._target.user}@{self._target.host}:{self._target.port})"

    def _auth(self) -> _Auth:
        password = _secret(self._secrets, "ssh_password")
        key_path = _secret(self._secrets, "ssh_key")
        pkey = None
        if key_path is not None:
            pkey = _load_key(key_path, _secret(self._secrets, "ssh_key_passphrase"))
        if password is None and pkey is None and not self._target.ssh_agent:
            raise RemoteCredentialsMissing("no ssh credential is stored for this asset")
        return _Auth(password, pkey, self._target.ssh_agent)

    def _stored_types(self) -> frozenset[str]:
        target = self._target
        return frozenset(
            e.key.key_type
            for e in self._store.list()
            if (e.host, e.port) == (target.host, target.port)
        )

    def run_script(
        self,
        request: RemoteRequest,
        *,
        timeout_s: float,
        cancel_event: threading.Event | None,
        max_stdout_bytes: int,
        max_stderr_bytes: int,
    ) -> RemoteOutput:
        if request.runtime is not Runtime.bash:
            raise ValueError("the ssh transport runs bash scripts only")
        deadline = time.monotonic() + timeout_s
        auth = self._auth()
        if cancel_event is not None and cancel_event.is_set():
            return RemoteOutput(b"", b"", None, cancelled=True)
        client = paramiko.SSHClient()  # known_hosts files are deliberately not loaded
        try:
            self._connect(client, auth, deadline)
            # connect itself blocks up to its timeout: callers run this in a worker thread.
            if cancel_event is not None and cancel_event.is_set():
                return RemoteOutput(b"", b"", None, cancelled=True)
            return _execute(
                client, request, deadline, cancel_event, (max_stdout_bytes, max_stderr_bytes)
            )
        finally:
            client.close()

    def _connect(self, client: paramiko.SSHClient, auth: _Auth, deadline: float) -> None:
        target = self._target
        client.set_missing_host_key_policy(
            StoreHostKeyPolicy(self._store, target.host, target.port)
        )
        wait = max(0.1, min(deadline - time.monotonic(), _MAX_CONNECT_S))
        try:
            client.connect(
                target.host,
                port=target.port,
                username=target.user,
                password=auth.password,
                pkey=auth.pkey,
                timeout=wait,
                banner_timeout=wait,
                auth_timeout=wait,
                allow_agent=auth.agent,
                look_for_keys=False,
                disabled_algorithms=disabled_algorithms(self._stored_types()),
            )
        except paramiko.AuthenticationException:
            raise RemoteAuthError("the target rejected the ssh credentials") from None
        except (paramiko.SSHException, OSError, EOFError) as exc:
            raise RemoteConnectError(f"ssh connection failed: {type(exc).__name__}") from None


def _send_stdin(channel: paramiko.Channel, data: bytes) -> None:
    try:
        channel.sendall(data)
        channel.shutdown_write()
    except (OSError, EOFError, paramiko.SSHException):
        pass  # the remote closed early (e.g. sudo refused); the exit status tells why


def _pump(channel: paramiko.Channel, got: _Collected, caps: tuple[int, int]) -> bool:
    """Move at most one chunk per stream into the capped buffers; True when anything moved.

    Bounded on purpose: the caller's loop re-checks timeout and cancel between chunks.
    """
    progressed = False
    if channel.recv_ready():
        data = channel.recv(_CHUNK)
        room = caps[0] - len(got.stdout)
        got.stdout += data[:room]
        got.stdout_truncated = got.stdout_truncated or len(data) > room
        progressed = True
    if channel.recv_stderr_ready():
        got.stderr += channel.recv_stderr(_CHUNK)
        if len(got.stderr) > caps[1]:
            del got.stderr[: len(got.stderr) - caps[1]]
            got.stderr_truncated = True
        progressed = True
    return progressed


def _watch(
    channel: paramiko.Channel,
    got: _Collected,
    deadline: float,
    cancel_event: threading.Event | None,
    caps: tuple[int, int],
) -> tuple[bool, bool]:
    """Read until the remote is done; returns (cancelled, timed_out)."""
    while True:
        progressed = _pump(channel, got, caps)
        cancelled = cancel_event is not None and cancel_event.is_set()
        # A finished command may still have output to read, but not without end.
        limit = deadline + _DRAIN_S if channel.exit_status_ready() else deadline
        timed_out = time.monotonic() >= limit
        if got.stdout_truncated or cancelled or timed_out:
            return cancelled, timed_out and not cancelled
        if not progressed:
            if channel.exit_status_ready() or channel.closed:
                return False, False
            time.sleep(_POLL_S)


class _Watchdog:
    """Closes the connection at the deadline or on cancel, for calls that wait without a limit.

    paramiko waits forever for the answer to an exec request; a hostile target may never send it.
    """

    def __init__(
        self,
        transport: paramiko.Transport,
        deadline: float,
        cancel_event: threading.Event | None,
    ) -> None:
        self.cancelled = False
        self.timed_out = False
        self._transport, self._deadline, self._cancel = transport, deadline, cancel_event
        self._done = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        while not self._done.wait(_POLL_S):
            self.cancelled = self._cancel is not None and self._cancel.is_set()
            self.timed_out = not self.cancelled and time.monotonic() >= self._deadline
            if self.cancelled or self.timed_out:
                self._transport.close()
                return

    def __enter__(self) -> "_Watchdog":
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._done.set()
        self._thread.join()


def _execute(
    client: paramiko.SSHClient,
    request: RemoteRequest,
    deadline: float,
    cancel_event: threading.Event | None,
    caps: tuple[int, int],
) -> RemoteOutput:
    transport = client.get_transport()
    if transport is None:
        raise RemoteConnectError("ssh connection failed: no transport")
    watchdog = _Watchdog(transport, deadline, cancel_event)
    try:
        with watchdog:
            channel = transport.open_session(timeout=max(0.1, deadline - time.monotonic()))
            channel.exec_command(request.command)  # nosec B601 - fixed command (remote_command); the payload travels on stdin
    except (paramiko.SSHException, OSError, EOFError) as exc:
        if watchdog.cancelled or watchdog.timed_out:
            return RemoteOutput(
                b"", b"", None, cancelled=watchdog.cancelled, timed_out=watchdog.timed_out
            )
        raise RemoteConnectError(f"ssh session failed: {type(exc).__name__}") from None
    if watchdog.cancelled or watchdog.timed_out:  # it fired just as the answer arrived
        return RemoteOutput(
            b"", b"", None, cancelled=watchdog.cancelled, timed_out=watchdog.timed_out
        )
    writer = threading.Thread(target=_send_stdin, args=(channel, request.stdin), daemon=True)
    writer.start()
    got = _Collected(bytearray(), bytearray())
    try:
        cancelled, timed_out = _watch(channel, got, deadline, cancel_event, caps)
        stopped = cancelled or timed_out or got.stdout_truncated
        status = None if stopped else channel.recv_exit_status()
        if not stopped and status is not None and status < 0:  # closed: paramiko reports -1
            raise RemoteConnectError("ssh session closed without an exit status")
    finally:
        channel.close()
    return RemoteOutput(
        bytes(got.stdout),
        bytes(got.stderr),
        status,
        stdout_truncated=got.stdout_truncated,
        stderr_truncated=got.stderr_truncated,
        timed_out=timed_out,
        cancelled=cancelled,
    )
