from collections.abc import Iterator
from pathlib import Path
from typing import Any

import keyring
import paramiko
import pytest
from audidash_core import credentials
from audidash_core.client import remote
from audidash_core.client.api import AssetInfo
from audidash_core.client.remote import RemoteServiceError
from audidash_core.client.remote_targets import RemoteSettings, save_settings
from audidash_core.manifest import TargetType, load_manifest, manifest_sha256, read_manifest_bytes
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
        root_confirmed=bool(kwargs.pop("root_confirmed", True)),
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
    save_settings(
        tmp_path / "cfg",
        ASSET_ID,
        RemoteSettings(connection="ssh", host="srv-01.example.com", user="audit"),
    )

    assert _run(tmp_path, _asset(address=None)).reason == "remote_not_configured"


def test_configured_asset_runs_through_the_built_transport(tmp_path: Path) -> None:
    save_settings(
        tmp_path / "cfg",
        ASSET_ID,
        RemoteSettings(connection="ssh", host="srv-01.example.com", user="audit"),
    )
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
        save_settings(
            cfg,
            ASSET_ID,
            RemoteSettings(connection="ssh", host="127.0.0.1", user=USER, port=server.port),
        )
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
    info = HostKeyInfo(host="h.example", port=22, key_type="ssh-ed25519", fingerprint="SHA256:seen")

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


# ------------------------------------------------------------------ pinning, root gate, trust

HOST = "srv-01.example.com"


def _pin(tmp_path: Path, host: str = HOST) -> None:
    save_settings(tmp_path / "cfg", ASSET_ID, RemoteSettings(connection="ssh", host=host, user="a"))


def _ok_builder(seen: list[Any]) -> Any:
    transport = FakeTransport(RemoteOutput(stdout=OK_JSON, stderr=b"", exit_status=0))

    def builder(target: RemoteTarget, asset_id: str, known: HostKeyStore) -> object:
        seen.append((target, known))
        return lambda _run_input: transport

    return builder


def test_a_changed_server_address_is_refused_before_connecting(tmp_path: Path) -> None:
    _pin(tmp_path)
    seen: list[Any] = []

    result = _run(tmp_path, _asset(address="evil.example.net"), builder=_ok_builder(seen))

    assert (result.status, result.reason) == (RunStatus.blocked, "remote_address_changed")
    assert seen == []


def test_the_pinned_host_is_what_connects(tmp_path: Path) -> None:
    _pin(tmp_path, "Srv-01.Example.com")
    seen: list[Any] = []

    result = _run(tmp_path, _asset(address=HOST), builder=_ok_builder(seen))

    assert result.status is RunStatus.ok
    assert seen[0][0].host == HOST


def _run_root(tmp_path: Path, confirmed: bool, seen: list[Any]) -> RunResult:
    plugin_dir = make_remote_plugin(tmp_path / "plugins", privilege="root")
    return remote.run_remote_for_asset(
        plugin_dir,
        RunInput(target=HOST, target_type=TargetType.linux),
        _asset(),
        directory=tmp_path / "cfg",
        manifest=load_manifest(plugin_dir),
        manifest_sha256=manifest_sha256(read_manifest_bytes(plugin_dir)),
        root_confirmed=confirmed,
        store=HostKeyStore(tmp_path / "known_hosts"),
        transport_builder=_ok_builder(seen),
    )


def test_a_root_plugin_is_blocked_without_the_callers_confirmation(tmp_path: Path) -> None:
    _pin(tmp_path)
    seen: list[Any] = []

    blocked = _run_root(tmp_path, False, seen)

    assert (blocked.status, blocked.reason) == (RunStatus.blocked, "root_not_confirmed")
    assert seen == []


def test_a_confirmed_root_plugin_runs(tmp_path: Path) -> None:
    _pin(tmp_path)

    assert _run_root(tmp_path, True, []).status is RunStatus.ok


def test_a_host_key_without_a_type_is_never_trusted(tmp_path: Path) -> None:
    store = HostKeyStore(tmp_path / "known_hosts")
    info = HostKeyInfo(host="h.example", port=22, key_type=None, fingerprint="SHA256:seen")

    with pytest.raises(RemoteServiceError):
        remote.trust_host_key(info, confirmed=True, store=store, fetcher=_never)


def test_trusting_stores_the_key_and_the_next_run_reuses_it(tmp_path: Path) -> None:
    key = HostKey("ssh-ed25519", b"k" * 40)
    store = HostKeyStore(tmp_path / "known_hosts")
    info = HostKeyInfo(host=HOST, port=22, key_type=key.key_type, fingerprint=key.fingerprint)
    _pin(tmp_path)
    seen: list[Any] = []

    remote.trust_host_key(info, confirmed=True, store=store, fetcher=lambda h, p: key)
    store.verify(HOST, 22, key)  # raises when the key is not trusted
    result = _run(tmp_path, _asset(), builder=_ok_builder(seen))

    assert result.status is RunStatus.ok
    assert seen[0][1].path == store.path


def test_a_short_secret_raises_the_typed_error() -> None:
    with pytest.raises(credentials.SecretTooShort):
        credentials.set_credential(ASSET_ID, "ssh_password", SecretStr("abc"))


def _assets(*pairs: tuple[str, str]) -> list[AssetInfo]:
    return [
        AssetInfo.model_validate(
            {
                "id": i,
                "name": n,
                "address": "a.example",
                "asset_type": "linux",
                "criticality": "low",
            }
        )
        for i, n in pairs
    ]


def test_resolve_asset_finds_by_name_or_id() -> None:
    assets = _assets(("id-1", "one"), ("id-2", "two"))

    assert remote.resolve_asset(assets, "two").id == "id-2"
    assert remote.resolve_asset(assets, "id-1").name == "one"


@pytest.mark.parametrize(
    "pairs",
    [
        (("id-1", "one"), ("id-1", "two")),
        (("id-1", "one"), ("id-2", "one")),
        (("id-1", "one"), ("id-2", "id-1")),
    ],
)
def test_resolve_asset_refuses_ambiguous_server_data(pairs: tuple[tuple[str, str], ...]) -> None:
    with pytest.raises(RemoteServiceError):
        remote.resolve_asset(_assets(*pairs), "one")


def test_resolve_asset_reports_an_unknown_asset() -> None:
    with pytest.raises(RemoteServiceError, match="desconhecido"):
        remote.resolve_asset(_assets(("id-1", "one")), "nope")
