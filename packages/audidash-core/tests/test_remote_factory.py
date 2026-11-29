from pathlib import Path

import pytest
from audidash_core.credentials import CredentialsBackendUnavailable
from audidash_core.manifest import TRANSPORT_SECRET_NAMES, TargetType
from audidash_core.remote import RemoteCredentialsMissing
from audidash_core.remote.factory import make_transport_factory
from audidash_core.remote.hostkeys import HostKeyStore
from audidash_core.remote.ssh import SshTransport
from audidash_core.remote.target import RemoteTarget
from audidash_core.remote.winrm import WinrmTransport
from audidash_core.runner_common import RunInput
from pydantic import SecretStr


def _input() -> RunInput:
    return RunInput(target="srv-01", target_type=TargetType.linux)


def _store(tmp_path: Path) -> HostKeyStore:
    return HostKeyStore(tmp_path / "known_hosts")


def test_ssh_target_builds_an_ssh_transport_without_connecting(tmp_path: Path) -> None:
    calls: list[str] = []

    def getter(asset_id: str) -> dict[str, SecretStr]:
        calls.append(asset_id)
        return {"ssh_password": SecretStr("pw-123456")}

    target = RemoteTarget(host="h", user="u", connection="ssh")
    factory = make_transport_factory(target, "asset-1", _store(tmp_path), getter)

    assert calls == []  # nothing is read until a run asks for a transport
    assert isinstance(factory(_input()), SshTransport)
    assert calls == ["asset-1"]


def test_winrm_target_builds_a_winrm_transport(tmp_path: Path) -> None:
    target = RemoteTarget(host="h", user="u", connection="winrm")
    factory = make_transport_factory(
        target, "a", _store(tmp_path), lambda _id: {"winrm_password": SecretStr("pw-123456")}
    )

    assert isinstance(factory(_input()), WinrmTransport)


def test_only_login_secrets_reach_the_transport(tmp_path: Path) -> None:
    stored = {
        "ssh_password": SecretStr("login-pw-1"),
        "api_token": SecretStr("plugin-secret-2"),
        "winrm_password": SecretStr("other-pw-3"),
    }
    target = RemoteTarget(host="h", user="u", connection="ssh")
    transport = make_transport_factory(target, "a", _store(tmp_path), lambda _id: stored)(_input())

    assert isinstance(transport, SshTransport)
    handed = transport._secrets
    assert set(handed) <= TRANSPORT_SECRET_NAMES and "api_token" not in handed
    assert "plugin-secret-2" not in repr(transport)


def test_keyring_failure_is_credentials_missing_without_details(tmp_path: Path) -> None:
    def getter(asset_id: str) -> dict[str, SecretStr]:
        raise CredentialsBackendUnavailable("OS keyring error: boom")

    target = RemoteTarget(host="h", user="u", connection="ssh")
    factory = make_transport_factory(target, "a", _store(tmp_path), getter)

    with pytest.raises(RemoteCredentialsMissing) as caught:
        factory(_input())
    assert "boom" not in str(caught.value)


def test_invalid_asset_id_is_credentials_missing(tmp_path: Path) -> None:
    def getter(asset_id: str) -> dict[str, SecretStr]:
        raise ValueError("invalid asset id for credentials")

    target = RemoteTarget(host="h", user="u", connection="ssh")
    with pytest.raises(RemoteCredentialsMissing):
        make_transport_factory(target, "bad id", _store(tmp_path), getter)(_input())


def test_any_backend_exception_is_credentials_missing_without_its_text(tmp_path: Path) -> None:
    def getter(asset_id: str) -> dict[str, SecretStr]:
        raise RuntimeError("backend dump with hunter2-secret")

    target = RemoteTarget(host="h", user="u", connection="ssh")
    with pytest.raises(RemoteCredentialsMissing) as caught:
        make_transport_factory(target, "a", _store(tmp_path), getter)(_input())
    assert "hunter2" not in f"{caught.value!s}{caught.value.__cause__!r}"


def test_default_getter_is_looked_up_when_the_factory_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = RemoteTarget(host="h", user="u", connection="ssh")
    factory = make_transport_factory(target, "asset-9", _store(tmp_path))
    seen: list[str] = []

    def patched(asset_id: str) -> dict[str, SecretStr]:
        seen.append(asset_id)
        return {"ssh_password": SecretStr("pw-123456")}

    monkeypatch.setattr("audidash_core.credentials.get_credentials", patched)

    assert isinstance(factory(_input()), SshTransport) and seen == ["asset-9"]
