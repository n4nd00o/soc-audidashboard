from collections.abc import Iterator
from pathlib import Path

import keyring
import paramiko
import pytest
from audidash_core import credentials
from audidash_core.client import remote
from audidash_core.client.api import AssetInfo
from audidash_core.client.remote import RemoteServiceError
from audidash_core.client.remote_targets import RemoteSettings, save_settings
from audidash_core.manifest import load_manifest, manifest_sha256, read_manifest_bytes
from audidash_core.remote import RemoteConnectError, RemoteOutput
from audidash_core.remote.hostkeys import HostKey, HostKeyStore
from audidash_core.remote.target import RemoteTarget
from audidash_core.runner import HostKeyInfo, RunInput, RunResult, RunStatus
from audidash_core.scoring import Criticality
from audidash_core.testing import FakeTransport, InMemoryKeyring
from pydantic import SecretStr
from ssh_fake_server import PASSWORD, USER, FakeSshServer, ServerState
from test_runner_remote import make_remote_plugin

ASSET_ID = "0b9f3c1e-1111-4222-8333-444455556666"
OK_JSON = b'{"findings": [], "warnings": []}'


@pytest.fixture
def backend() -> Iterator[InMemoryKeyring]:
    memory = InMemoryKeyring()
    previous = keyring.get_keyring()
    keyring.set_keyring(memory)
    yield memory
    keyring.set_keyring(previous)


def _asset(address: str | None = "srv-01.example.com", asset_type: str = "linux") -> AssetInfo:
    return AssetInfo.model_validate(
        {
            "id": ASSET_ID,
            "name": "srv-01",
            "address": address,
            "asset_type": asset_type,
            "criticality": Criticality.medium.value,
        }
    )


def _plugin(tmp_path: Path) -> tuple[Path, RunInput]:
    plugin_dir = tmp_path / "plugins" / "linux-demo"
    if not plugin_dir.exists():
        make_remote_plugin(tmp_path / "plugins")
    run_input = RunInput(target="srv-01.example.com", target_type="linux")
    return plugin_dir, run_input


def _run(
    tmp_path: Path, asset: AssetInfo | None, builder: object = None, **kwargs: object
) -> RunResult:
    plugin_dir, run_input = _plugin(tmp_path)
    return remote.run_remote_for_asset(
        plugin_dir,
        run_input,
        asset,
        directory=tmp_path / "cfg",
        manifest=load_manifest(plugin_dir),
        manifest_sha256=manifest_sha256(read_manifest_bytes(plugin_dir)),
        store=HostKeyStore(tmp_path / "known_hosts"),
        **({"transport_builder": builder} if builder else {}),  # type: ignore[arg-type]
        **kwargs,  # type: ignore[arg-type]
    )


def test_an_asset_without_settings_is_not_configured(tmp_path: Path) -> None:
    calls: list[object] = []

    result = _run(tmp_path, _asset(), builder=lambda *a: calls.append(a))

    assert (result.status, result.reason) == (RunStatus.blocked, "remote_not_configured")
    assert calls == []


def test_a_run_without_an_asset_is_not_configured(tmp_path: Path) -> None:
    assert _run(tmp_path, None).reason == "remote_not_configured"


def test_an_asset_without_an_address_is_not_configured(tmp_path: Path) -> None:
    save_settings(tmp_path / "cfg", ASSET_ID, RemoteSettings(connection="ssh", user="audit"))

    assert _run(tmp_path, _asset(address=None)).reason == "remote_not_configured"


def test_configured_asset_runs_through_the_built_transport(tmp_path: Path) -> None:
    save_settings(tmp_path / "cfg", ASSET_ID, RemoteSettings(connection="ssh", user="audit"))
    seen: list[tuple[RemoteTarget, str]] = []
    transport = FakeTransport(RemoteOutput(stdout=OK_JSON, stderr=b"", exit_status=0))

    def builder(target: RemoteTarget, asset_id: str, store: HostKeyStore) -> object:
        seen.append((target, asset_id))
        return lambda _run_input: transport

    result = _run(tmp_path, _asset(), builder=builder)

    assert result.status is RunStatus.ok
    assert result.privilege == "user"
    assert seen == [
        (RemoteTarget(host="srv-01.example.com", user="audit", connection="ssh"), ASSET_ID)
    ]
    assert len(transport.calls) == 1


def _serve(tmp_path: Path) -> tuple[FakeSshServer, paramiko.PKey]:
    key = paramiko.ECDSAKey.generate()
    state = ServerState(handler=lambda command, stdin: (OK_JSON, b"", 0))
    return FakeSshServer([key], state), key


def test_unknown_host_key_blocks_then_trusting_it_lets_the_run_through(
    tmp_path: Path, backend: InMemoryKeyring
) -> None:
    server, key = _serve(tmp_path)
    try:
        cfg = tmp_path / "cfg"
        save_settings(cfg, ASSET_ID, RemoteSettings(connection="ssh", user=USER, port=server.port))
        credentials.set_credential(ASSET_ID, "ssh_password", SecretStr(PASSWORD))
        asset = _asset(address="127.0.0.1")
        store = HostKeyStore(tmp_path / "known_hosts")

        first = _run(tmp_path, asset)
        info = first.host_key
        assert (first.status, first.reason) == (RunStatus.blocked, "host_key_unknown")
        assert info is not None
        assert info.fingerprint == HostKey(key.get_name(), key.asbytes()).fingerprint
        assert store.list() == []

        remote.trust_host_key(info, confirmed=True, store=store)
        second = _run(tmp_path, asset)

        assert second.status is RunStatus.ok
    finally:
        server.close()


def test_trusting_needs_explicit_confirmation(tmp_path: Path) -> None:
    store = HostKeyStore(tmp_path / "known_hosts")
    info = HostKeyInfo(host="h.example", port=22, key_type="ssh-ed25519", fingerprint="SHA256:a")

    with pytest.raises(RemoteServiceError):
        remote.trust_host_key(info, confirmed=False, store=store, fetcher=_never)

    assert store.list() == []


def _never(host: str, port: int) -> HostKey:
    raise AssertionError("the target must not be contacted")


def test_a_changed_key_can_never_be_trusted_inline(tmp_path: Path) -> None:
    store = HostKeyStore(tmp_path / "known_hosts")
    info = HostKeyInfo(
        host="h.example",
        port=22,
        key_type="ssh-ed25519",
        fingerprint="SHA256:new",
        expected="SHA256:old",
    )

    with pytest.raises(RemoteServiceError, match="mudou"):
        remote.trust_host_key(info, confirmed=True, store=store, fetcher=_never)


def test_a_key_that_differs_from_the_confirmed_fingerprint_is_not_stored(tmp_path: Path) -> None:
    store = HostKeyStore(tmp_path / "known_hosts")
    presented = HostKey("ssh-ed25519", b"\x00" * 32 + b"other")
    info = HostKeyInfo(host="h.example", port=22, key_type="ssh-ed25519", fingerprint="SHA256:seen")

    with pytest.raises(RemoteServiceError, match="difere"):
        remote.trust_host_key(info, confirmed=True, store=store, fetcher=lambda h, p: presented)

    assert store.list() == []


def test_an_unreachable_target_is_reported_when_trusting(tmp_path: Path) -> None:
    store = HostKeyStore(tmp_path / "known_hosts")
    info = HostKeyInfo(host="h.example", port=22, key_type=None, fingerprint="SHA256:seen")

    def fetcher(host: str, port: int) -> HostKey:
        raise RemoteConnectError("down")

    with pytest.raises(RemoteServiceError, match="alcançar"):
        remote.trust_host_key(info, confirmed=True, store=store, fetcher=fetcher)


def test_forget_and_list_host_keys(tmp_path: Path) -> None:
    store = HostKeyStore(tmp_path / "known_hosts")
    key = HostKey("ssh-ed25519", b"k" * 40)
    store.add("h.example", 22, key)

    views = remote.list_host_keys(store)
    assert [(v.host, v.port, v.key_type, v.fingerprint) for v in views] == [
        ("h.example", 22, "ssh-ed25519", key.fingerprint)
    ]
    assert remote.forget_host_key("h.example", 22, store=store) is True
    assert remote.forget_host_key("h.example", 22, store=store) is False
    assert remote.list_host_keys(store) == []


def test_reset_host_keys_forgets_everything(tmp_path: Path) -> None:
    store = HostKeyStore(tmp_path / "known_hosts")
    store.add("h.example", 22, HostKey("ssh-ed25519", b"k" * 40))

    remote.reset_host_keys(store=store)

    assert store.list() == []


def test_a_damaged_store_is_a_service_error(tmp_path: Path) -> None:
    path = tmp_path / "known_hosts"
    path.write_text("garbage line\n", encoding="utf-8")

    with pytest.raises(RemoteServiceError):
        remote.list_host_keys(HostKeyStore(path))


def test_forget_with_an_invalid_host_is_a_service_error(tmp_path: Path) -> None:
    with pytest.raises(RemoteServiceError):
        remote.forget_host_key("bad host!", 22, store=HostKeyStore(tmp_path / "k"))


# ------------------------------------------------------------------ credentials


def test_credentials_are_listed_by_name_only(backend: InMemoryKeyring) -> None:
    remote.set_credential(ASSET_ID, "ssh_password", SecretStr("hunter2-secret"))

    names = remote.list_credential_names(ASSET_ID)

    assert names == ["ssh_password"]
    assert "hunter2-secret" not in repr(names)


def test_only_transport_secret_names_can_be_stored(backend: InMemoryKeyring) -> None:
    with pytest.raises(RemoteServiceError, match="nome"):
        remote.set_credential(ASSET_ID, "token", SecretStr("hunter2-secret"))


def test_a_short_secret_is_refused(backend: InMemoryKeyring) -> None:
    with pytest.raises(RemoteServiceError, match="curto"):
        remote.set_credential(ASSET_ID, "ssh_password", SecretStr("abc"))


def test_ssh_key_stores_the_path_of_an_existing_file(
    backend: InMemoryKeyring, tmp_path: Path
) -> None:
    key_file = tmp_path / "id_ed25519"
    key_file.write_text("pretend key", encoding="utf-8")

    remote.set_credential(ASSET_ID, "ssh_key", SecretStr(str(key_file)))

    stored = credentials.get_credential(ASSET_ID, "ssh_key")
    assert stored is not None and stored.get_secret_value() == str(key_file)


def test_ssh_key_must_point_to_a_file(backend: InMemoryKeyring, tmp_path: Path) -> None:
    with pytest.raises(RemoteServiceError, match="arquivo"):
        remote.set_credential(ASSET_ID, "ssh_key", SecretStr(str(tmp_path / "missing")))


def test_delete_credential_reports_whether_it_existed(backend: InMemoryKeyring) -> None:
    remote.set_credential(ASSET_ID, "winrm_password", SecretStr("hunter2-secret"))

    assert remote.delete_credential(ASSET_ID, "winrm_password") is True
    assert remote.delete_credential(ASSET_ID, "winrm_password") is False


def test_a_failing_keyring_is_a_service_error_without_its_text(
    backend: InMemoryKeyring,
) -> None:
    backend.fail_with = RuntimeError("secret detail hunter2-secret")

    with pytest.raises(RemoteServiceError) as info:
        remote.list_credential_names(ASSET_ID)

    assert "hunter2" not in str(info.value)


def test_an_invalid_asset_id_is_a_service_error(backend: InMemoryKeyring) -> None:
    with pytest.raises(RemoteServiceError):
        remote.list_credential_names("../bad")
