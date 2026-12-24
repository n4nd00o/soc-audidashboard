"""An in-process paramiko SSH server on 127.0.0.1 that emulates the remote side of a run."""

import socket
import sys
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import paramiko
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from paramiko import common

# (command, stdin) -> (stdout, stderr, exit status). May block on ``release`` to simulate a hang.
ExecHandler = Callable[[str, bytes], tuple[bytes, bytes, int | None]]
USER = "audit"
PASSWORD = "S3cret-pass-w0rd"  # noqa: S105 - test fixture


KEY_KINDS = ["ed25519", "ecdsa-openssh", "rsa-openssh", "rsa-pem"]


def write_private_key(path: Path, kind: str, passphrase: bytes | None = None) -> paramiko.PKey:
    """Write a private key file of ``kind`` and return the matching public PKey."""
    private: ed25519.Ed25519PrivateKey | ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey
    if kind == "ed25519":
        private = ed25519.Ed25519PrivateKey.generate()
    elif kind.startswith("ecdsa"):
        private = ec.generate_private_key(ec.SECP256R1())
    else:
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    fmt = (
        serialization.PrivateFormat.TraditionalOpenSSL
        if kind.endswith("pem")
        else serialization.PrivateFormat.OpenSSH
    )
    encryption: serialization.KeySerializationEncryption = (
        serialization.BestAvailableEncryption(passphrase)
        if passphrase
        else serialization.NoEncryption()
    )
    path.write_bytes(private.private_bytes(serialization.Encoding.PEM, fmt, encryption))
    classes: dict[str, type[paramiko.PKey]] = {"ed": paramiko.Ed25519Key, "ec": paramiko.ECDSAKey}
    key_class = classes.get(kind[:2], paramiko.RSAKey)
    return key_class.from_private_key_file(str(path), passphrase.decode() if passphrase else None)


def write_ed25519_key(path: Path, passphrase: bytes | None = None) -> paramiko.PKey:
    return write_private_key(path, "ed25519", passphrase)


@dataclass
class ServerState:
    handler: ExecHandler
    password: str | None = PASSWORD
    authorized: list[paramiko.PKey] = field(default_factory=list)
    commands: list[str] = field(default_factory=list)
    auth_attempts: list[str] = field(default_factory=list)
    release: threading.Event = field(default_factory=threading.Event)
    never_answer_exec: bool = False  # a hostile target: opens the session and goes silent


class _Interface(paramiko.ServerInterface):
    def __init__(self, state: ServerState) -> None:
        self.state = state
        self.exec_requested = threading.Event()
        self.command = ""

    def check_channel_request(self, kind: str, chanid: int) -> int:
        ok = kind == "session"
        return common.OPEN_SUCCEEDED if ok else common.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def get_allowed_auths(self, username: str) -> str:
        return "password,publickey"

    def check_auth_password(self, username: str, password: str) -> int:
        self.state.auth_attempts.append("password")
        good = (
            username == USER
            and self.state.password is not None
            and (password == self.state.password)
        )
        return common.AUTH_SUCCESSFUL if good else common.AUTH_FAILED

    def check_auth_publickey(self, username: str, key: paramiko.PKey) -> int:
        self.state.auth_attempts.append("publickey")
        good = username == USER and any(key == k for k in self.state.authorized)
        return common.AUTH_SUCCESSFUL if good else common.AUTH_FAILED

    def check_channel_exec_request(self, channel: paramiko.Channel, command: bytes) -> bool:
        self.command = command.decode()
        self.state.commands.append(self.command)
        self.exec_requested.set()
        if self.state.never_answer_exec:
            self.state.release.wait(30)
        return True


def _serve_exec(channel: paramiko.Channel, iface: _Interface) -> None:
    """Read stdin to EOF, run the handler, answer like sshd (data, exit-status, close)."""
    try:
        assert iface.exec_requested.wait(10), "no exec request arrived"
        stdin = bytearray()
        while True:
            chunk = channel.recv(65536)
            if not chunk:
                break
            stdin += chunk
        out, err, status = iface.state.handler(iface.command, bytes(stdin))
        channel.sendall(out)
        channel.sendall_stderr(err)
        if status is not None:  # None simulates a session that drops without an exit status
            channel.send_exit_status(status)
    except (OSError, EOFError, paramiko.SSHException):
        pass
    finally:
        channel.close()


def _serve_connection(
    sock: socket.socket, host_keys: list[paramiko.PKey], state: ServerState
) -> None:
    transport = paramiko.Transport(sock)
    for key in host_keys:
        transport.add_server_key(key)
    iface = _Interface(state)
    try:
        transport.start_server(server=iface)
        channel = transport.accept(10)
        if channel is not None:
            _serve_exec(channel, iface)
        while transport.is_active() and not state.release.wait(0.05):
            pass
    except (OSError, EOFError, paramiko.SSHException):
        pass
    finally:
        transport.close()


class FakeSshServer:
    """Accepts connections until ``close``; each one is served on its own thread."""

    def __init__(self, host_keys: list[paramiko.PKey], state: ServerState) -> None:
        self.host_keys = host_keys
        self.state = state
        self._listener = socket.socket()
        if sys.platform != "win32":  # on Windows SO_REUSEADDR lets other sockets steal the port
            self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.settimeout(0.2)  # lets the accept loop notice ``close``
        self._closed = threading.Event()
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(5)
        self.port: int = self._listener.getsockname()[1]
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def _accept_loop(self) -> None:
        while not self._closed.is_set():
            try:
                sock, _ = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            sock.settimeout(None)
            threading.Thread(
                target=_serve_connection, args=(sock, self.host_keys, self.state), daemon=True
            ).start()

    def close(self) -> None:
        self._closed.set()
        self.state.release.set()
        self._listener.close()
