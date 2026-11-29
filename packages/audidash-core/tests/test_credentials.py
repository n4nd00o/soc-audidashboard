import threading
from collections.abc import Iterator

import keyring
import keyring.errors
import pytest
from audidash_core.credentials import (
    MIN_SECRET_CHARS,
    CredentialsBackendUnavailable,
    CredentialsIndexCorrupt,
    delete_credential,
    get_credential,
    get_credentials,
    list_credentials,
    service_name,
    set_credential,
)
from audidash_core.testing import InMemoryKeyring
from keyring.backend import KeyringBackend
from keyring.backends import fail, null
from pydantic import SecretStr


@pytest.fixture
def backend() -> Iterator[InMemoryKeyring]:
    previous = keyring.get_keyring()
    memory = InMemoryKeyring()
    keyring.set_keyring(memory)
    yield memory
    keyring.set_keyring(previous)


def test_service_name_prefixes_the_asset_id() -> None:
    assert service_name("srv-01") == "audidash:srv-01"


def test_set_then_get_returns_secretstr(backend: InMemoryKeyring) -> None:
    set_credential("srv-01", "password", SecretStr("s3cret!"))
    value = get_credential("srv-01", "password")
    assert isinstance(value, SecretStr)
    assert value.get_secret_value() == "s3cret!"
    assert backend.store[("audidash:srv-01", "password")] == "s3cret!"


def test_get_missing_returns_none(backend: InMemoryKeyring) -> None:
    assert get_credential("srv-01", "password") is None


def test_set_overwrites(backend: InMemoryKeyring) -> None:
    set_credential("srv-01", "password", SecretStr("one1"))
    set_credential("srv-01", "password", SecretStr("two2"))
    assert get_credential("srv-01", "password") == SecretStr("two2")
    assert list_credentials("srv-01") == ["password"]


def test_list_returns_sorted_names_only(backend: InMemoryKeyring) -> None:
    set_credential("srv-01", "passphrase", SecretStr("pppp"))
    set_credential("srv-01", "password", SecretStr("qqqq"))
    set_credential("srv-02", "other", SecretStr("rrrr"))
    assert list_credentials("srv-01") == ["passphrase", "password"]


def test_list_empty_asset(backend: InMemoryKeyring) -> None:
    assert list_credentials("nothing") == []


def test_delete_removes_value_and_name(backend: InMemoryKeyring) -> None:
    set_credential("srv-01", "password", SecretStr("xxxx"))
    assert delete_credential("srv-01", "password") is True
    assert get_credential("srv-01", "password") is None
    assert list_credentials("srv-01") == []


def test_delete_missing_returns_false(backend: InMemoryKeyring) -> None:
    assert delete_credential("srv-01", "password") is False


def test_assets_are_isolated(backend: InMemoryKeyring) -> None:
    set_credential("srv-01", "password", SecretStr("aaaa"))
    assert get_credential("srv-02", "password") is None


def test_get_credentials_returns_all_secrets(backend: InMemoryKeyring) -> None:
    set_credential("srv-01", "password", SecretStr("aaaa"))
    set_credential("srv-01", "passphrase", SecretStr("bbbb"))
    got = get_credentials("srv-01")
    assert {k: v.get_secret_value() for k, v in got.items()} == {
        "password": "aaaa",
        "passphrase": "bbbb",
    }


def test_secret_never_appears_in_repr(backend: InMemoryKeyring) -> None:
    set_credential("srv-01", "password", SecretStr("hunter2-xyz"))
    assert "hunter2-xyz" not in repr(get_credentials("srv-01"))


@pytest.mark.parametrize("asset", ["", "a b", "a\nb", "a" * 200, "x\x00y"])
def test_rejects_invalid_asset_id(backend: InMemoryKeyring, asset: str) -> None:
    with pytest.raises(ValueError, match="asset"):
        set_credential(asset, "password", SecretStr("xxxx"))


@pytest.mark.parametrize("name", ["", "__index__", "a b", "n\nl", "a" * 100])
def test_rejects_invalid_secret_name(backend: InMemoryKeyring, name: str) -> None:
    with pytest.raises(ValueError, match="name"):
        set_credential("srv-01", name, SecretStr("xxxx"))


@pytest.mark.parametrize("value", ["", "a", "abc"])
def test_rejects_secrets_too_short_to_scrub(backend: InMemoryKeyring, value: str) -> None:
    with pytest.raises(ValueError, match="short"):
        set_credential("srv-01", "password", SecretStr(value))
    assert backend.store == {}


def test_accepts_secret_of_minimum_length(backend: InMemoryKeyring) -> None:
    set_credential("srv-01", "password", SecretStr("a" * MIN_SECRET_CHARS))
    assert get_credential("srv-01", "password") is not None


@pytest.mark.parametrize("unusable", [fail.Keyring, null.Keyring])
def test_unusable_backend_raises_and_never_falls_back(unusable: type[KeyringBackend]) -> None:
    previous = keyring.get_keyring()
    keyring.set_keyring(unusable())
    try:
        with pytest.raises(CredentialsBackendUnavailable):
            set_credential("srv-01", "password", SecretStr("xxxx"))
        with pytest.raises(CredentialsBackendUnavailable):
            get_credential("srv-01", "password")
        with pytest.raises(CredentialsBackendUnavailable):
            delete_credential("srv-01", "password")
        with pytest.raises(CredentialsBackendUnavailable):
            list_credentials("srv-01")
    finally:
        keyring.set_keyring(previous)


def test_backend_runtime_error_is_wrapped(backend: InMemoryKeyring) -> None:
    backend.fail_with = keyring.errors.KeyringLocked("locked")
    with pytest.raises(CredentialsBackendUnavailable, match="KeyringLocked"):
        get_credential("srv-01", "password")


def test_error_message_does_not_contain_the_secret(backend: InMemoryKeyring) -> None:
    backend.fail_with = keyring.errors.KeyringError("topsecret-value")
    with pytest.raises(CredentialsBackendUnavailable) as info:
        set_credential("srv-01", "password", SecretStr("topsecret-value"))
    assert "topsecret-value" not in str(info.value)


INDEX_KEY = ("audidash:srv-01", "__index__")


def test_concurrent_sets_do_not_lose_index_entries(backend: InMemoryKeyring) -> None:
    backend.delay_s = 0.002  # widen the read-modify-write window
    names = [f"secret{i}" for i in range(12)]
    errors: list[BaseException] = []

    def work(name: str) -> None:
        try:
            set_credential("srv-01", name, SecretStr("value-" + name))
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=work, args=(n,)) for n in names]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert list_credentials("srv-01") == sorted(names)


def test_concurrent_set_and_delete_keep_the_index_consistent(backend: InMemoryKeyring) -> None:
    backend.delay_s = 0.001
    for i in range(6):
        set_credential("srv-01", f"old{i}", SecretStr("value-old"))
    threads = [
        threading.Thread(target=delete_credential, args=("srv-01", f"old{i}")) for i in range(6)
    ] + [
        threading.Thread(target=set_credential, args=("srv-01", f"new{i}", SecretStr("value-new")))
        for i in range(6)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert list_credentials("srv-01") == [f"new{i}" for i in range(6)]


@pytest.mark.parametrize(
    "raw", ["not json", "{}", '"x"', "[1]", '["ok", 5]', '["bad name"]', '["__index__"]', "[null]"]
)
def test_corrupt_index_is_refused_and_never_overwritten(backend: InMemoryKeyring, raw: str) -> None:
    backend.store[INDEX_KEY] = raw
    with pytest.raises(CredentialsIndexCorrupt):
        set_credential("srv-01", "password", SecretStr("secret-value"))
    with pytest.raises(CredentialsIndexCorrupt):
        delete_credential("srv-01", "password")
    with pytest.raises(CredentialsIndexCorrupt):
        list_credentials("srv-01")
    with pytest.raises(CredentialsIndexCorrupt):
        get_credentials("srv-01")
    assert backend.store[INDEX_KEY] == raw
    assert ("audidash:srv-01", "password") not in backend.store


def test_corrupt_index_error_is_a_backend_unavailable_error() -> None:
    assert issubclass(CredentialsIndexCorrupt, CredentialsBackendUnavailable)
