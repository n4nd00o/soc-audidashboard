import socket
from collections.abc import Iterator

import paramiko
import pytest
from audidash_core.remote import RemoteConnectError
from audidash_core.remote.hostkey_fetch import fetch_host_key
from ssh_fake_server import FakeSshServer, ServerState


def _handler(command: str, stdin: bytes) -> tuple[bytes, bytes, int | None]:
    return b"", b"", 0


@pytest.fixture
def server() -> Iterator[tuple[FakeSshServer, paramiko.PKey]]:
    host_key = paramiko.ECDSAKey.generate()
    fake = FakeSshServer([host_key], ServerState(handler=_handler))
    yield fake, host_key
    fake.close()


def test_fetch_returns_the_key_the_server_presents(
    server: tuple[FakeSshServer, paramiko.PKey],
) -> None:
    fake, host_key = server

    key = fetch_host_key("127.0.0.1", fake.port, timeout_s=10)

    assert key.key_type == host_key.get_name()
    assert key.key_bytes == host_key.asbytes()


def test_fetch_does_not_authenticate(server: tuple[FakeSshServer, paramiko.PKey]) -> None:
    fake, _ = server

    fetch_host_key("127.0.0.1", fake.port, timeout_s=10)

    assert fake.state.auth_attempts == []


def test_fetch_maps_a_refused_connection_to_a_connect_error() -> None:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        free_port = sock.getsockname()[1]

    with pytest.raises(RemoteConnectError):
        fetch_host_key("127.0.0.1", free_port, timeout_s=2)


def test_fetch_maps_a_non_ssh_peer_to_a_connect_error() -> None:
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    try:
        with pytest.raises(RemoteConnectError):
            fetch_host_key("127.0.0.1", port, timeout_s=1)
    finally:
        listener.close()


def test_the_socket_is_closed_when_the_transport_cannot_be_created(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    closed: list[bool] = []

    class FakeSocket:
        def close(self) -> None:
            closed.append(True)

    def boom(sock: object) -> None:
        raise OSError("no transport")

    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: FakeSocket())
    monkeypatch.setattr(paramiko, "Transport", boom)

    with pytest.raises(RemoteConnectError):
        fetch_host_key("127.0.0.1", 22, timeout_s=1)

    assert closed == [True]
