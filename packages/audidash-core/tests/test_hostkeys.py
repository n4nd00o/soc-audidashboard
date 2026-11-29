import base64
import hashlib
import os
import sys
from pathlib import Path

import pytest
from audidash_core.remote.hostkeys import (
    HostKey,
    HostKeyMismatch,
    HostKeyStore,
    HostKeyStoreError,
    HostKeyUnknown,
    fingerprint,
)

KEY_A = HostKey("ssh-ed25519", b"\x00\x00\x00\x0bssh-ed25519AAAA-key-a")
KEY_B = HostKey("ssh-ed25519", b"\x00\x00\x00\x0bssh-ed25519BBBB-key-b")
KEY_RSA = HostKey("ssh-rsa", b"\x00\x00\x00\x07ssh-rsa-rsa-key")


@pytest.fixture
def store(tmp_path: Path) -> HostKeyStore:
    return HostKeyStore(tmp_path / "cfg" / "known_hosts")


def test_fingerprint_is_openssh_sha256_base64_without_padding() -> None:
    digest = hashlib.sha256(KEY_A.key_bytes).digest()
    expected = "SHA256:" + base64.b64encode(digest).decode().rstrip("=")
    assert fingerprint(KEY_A.key_bytes) == expected
    assert not expected.endswith("=")
    assert KEY_A.fingerprint == expected


def test_unknown_host_raises_with_fingerprint(store: HostKeyStore) -> None:
    with pytest.raises(HostKeyUnknown) as info:
        store.verify("srv-01", 22, KEY_A)
    assert info.value.fingerprint == KEY_A.fingerprint
    assert info.value.host == "srv-01"
    assert info.value.port == 22


def test_add_then_verify_ok(store: HostKeyStore) -> None:
    store.add("srv-01", 22, KEY_A)
    store.verify("srv-01", 22, KEY_A)


def test_changed_key_raises_mismatch_with_both_fingerprints(store: HostKeyStore) -> None:
    store.add("srv-01", 22, KEY_A)
    with pytest.raises(HostKeyMismatch) as info:
        store.verify("srv-01", 22, KEY_B)
    assert info.value.expected == KEY_A.fingerprint
    assert info.value.fingerprint == KEY_B.fingerprint


def test_other_key_type_for_known_host_is_a_mismatch(store: HostKeyStore) -> None:
    store.add("srv-01", 22, KEY_A)
    with pytest.raises(HostKeyMismatch):
        store.verify("srv-01", 22, KEY_RSA)


def test_ports_are_distinct(store: HostKeyStore) -> None:
    store.add("srv-01", 22, KEY_A)
    with pytest.raises(HostKeyUnknown):
        store.verify("srv-01", 2222, KEY_A)


def test_host_is_case_insensitive(store: HostKeyStore) -> None:
    store.add("SRV-01.Example", 22, KEY_A)
    store.verify("srv-01.example", 22, KEY_A)


def test_add_replaces_previous_entry(store: HostKeyStore) -> None:
    store.add("srv-01", 22, KEY_A)
    store.add("srv-01", 22, KEY_B)
    store.verify("srv-01", 22, KEY_B)
    assert len(store.list()) == 1


def test_forget_removes_and_reports(store: HostKeyStore) -> None:
    store.add("srv-01", 22, KEY_A)
    assert store.forget("srv-01", 22) is True
    assert store.forget("srv-01", 22) is False
    with pytest.raises(HostKeyUnknown):
        store.verify("srv-01", 22, KEY_A)


def test_list_returns_entries_sorted(store: HostKeyStore) -> None:
    store.add("b-host", 2222, KEY_B)
    store.add("a-host", 22, KEY_A)
    entries = store.list()
    assert [(e.host, e.port) for e in entries] == [("a-host", 22), ("b-host", 2222)]
    assert entries[0].key == KEY_A
    assert entries[0].key.fingerprint == KEY_A.fingerprint


def test_list_on_missing_file_is_empty(store: HostKeyStore) -> None:
    assert store.list() == []


def test_file_is_openssh_style_and_stores_the_fingerprint(store: HostKeyStore) -> None:
    store.add("srv-01", 2222, KEY_A)
    text = store.path.read_text(encoding="utf-8")
    assert text.startswith("[srv-01]:2222 ssh-ed25519 ")
    assert KEY_A.fingerprint in text
    assert base64.b64encode(KEY_A.key_bytes).decode() in text


def test_persists_across_instances(store: HostKeyStore) -> None:
    store.add("srv-01", 22, KEY_A)
    HostKeyStore(store.path).verify("srv-01", 22, KEY_A)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_file_and_dir_are_private(store: HostKeyStore) -> None:
    store.add("srv-01", 22, KEY_A)
    assert os.stat(store.path).st_mode & 0o777 == 0o600
    assert os.stat(store.path.parent).st_mode & 0o777 == 0o700


def test_no_temp_file_left_behind(store: HostKeyStore) -> None:
    store.add("srv-01", 22, KEY_A)
    assert [p.name for p in store.path.parent.iterdir()] == ["known_hosts"]


@pytest.mark.parametrize(
    "host", ["", "a b", "a\nb", "a,b", "a\x00b", "[x]", "x" * 300, "h‮e", "a#b", "*"]
)
def test_rejects_invalid_hosts(store: HostKeyStore, host: str) -> None:
    with pytest.raises(ValueError, match="host"):
        store.add(host, 22, KEY_A)
    with pytest.raises(ValueError, match="host"):
        store.verify(host, 22, KEY_A)


@pytest.mark.parametrize("port", [0, -1, 65536, True])
def test_rejects_invalid_ports(store: HostKeyStore, port: int) -> None:
    with pytest.raises(ValueError, match="port"):
        store.add("srv-01", port, KEY_A)


@pytest.mark.parametrize("key_type", ["", "ssh ed", "a\nb", "x" * 100])
def test_rejects_invalid_key_type(store: HostKeyStore, key_type: str) -> None:
    with pytest.raises(ValueError, match="key type"):
        store.add("srv-01", 22, HostKey(key_type, b"abc"))


def test_rejects_empty_key_bytes(store: HostKeyStore) -> None:
    with pytest.raises(ValueError, match="key"):
        store.add("srv-01", 22, HostKey("ssh-ed25519", b""))


def test_malformed_file_fails_closed(store: HostKeyStore) -> None:
    store.path.parent.mkdir(parents=True)
    store.path.write_text("garbage line\n", encoding="utf-8")
    with pytest.raises(HostKeyStoreError):
        store.verify("srv-01", 22, KEY_A)


def test_fingerprint_comment_tampering_is_detected(store: HostKeyStore) -> None:
    store.add("srv-01", 22, KEY_A)
    text = store.path.read_text(encoding="utf-8").replace(KEY_A.fingerprint, KEY_B.fingerprint)
    store.path.write_text(text, encoding="utf-8")
    with pytest.raises(HostKeyStoreError):
        store.verify("srv-01", 22, KEY_A)


def test_blank_lines_and_comments_ignored(store: HostKeyStore) -> None:
    store.add("srv-01", 22, KEY_A)
    store.path.write_text(
        "# comment\n\n" + store.path.read_text(encoding="utf-8"), encoding="utf-8"
    )
    store.verify("srv-01", 22, KEY_A)


def test_one_key_per_type_per_host(store: HostKeyStore) -> None:
    store.add("srv-01", 22, KEY_A)
    store.add("srv-01", 22, KEY_RSA)
    store.verify("srv-01", 22, KEY_A)
    store.verify("srv-01", 22, KEY_RSA)
    assert [e.key.key_type for e in store.list()] == ["ssh-ed25519", "ssh-rsa"]


def test_add_replaces_only_the_same_key_type(store: HostKeyStore) -> None:
    store.add("srv-01", 22, KEY_A)
    store.add("srv-01", 22, KEY_RSA)
    store.add("srv-01", 22, KEY_B)  # same type as KEY_A: replaces it, keeps RSA
    store.verify("srv-01", 22, KEY_B)
    store.verify("srv-01", 22, KEY_RSA)
    with pytest.raises(HostKeyMismatch):
        store.verify("srv-01", 22, KEY_A)
    assert len(store.list()) == 2


def test_forget_drops_every_key_of_the_host(store: HostKeyStore) -> None:
    store.add("srv-01", 22, KEY_A)
    store.add("srv-01", 22, KEY_RSA)
    store.add("srv-02", 22, KEY_A)
    assert store.forget("srv-01", 22) is True
    assert [e.host for e in store.list()] == ["srv-02"]


@pytest.mark.parametrize(
    ("given", "canonical"),
    [
        ("SRV-01.Example.", "srv-01.example"),
        ("::1", "::1"),
        ("FE80:0:0:0:0:0:0:1", "fe80::1"),
        ("2001:DB8:0:0:0:0:0:1", "2001:db8::1"),
    ],
)
def test_hosts_are_canonicalised(store: HostKeyStore, given: str, canonical: str) -> None:
    store.add(given, 22, KEY_A)
    assert [e.host for e in store.list()] == [canonical]
    store.verify(canonical, 22, KEY_A)
    store.verify(given.upper(), 22, KEY_A)


@pytest.mark.parametrize("port", [22, 2222])
def test_ipv6_with_and_without_port(store: HostKeyStore, port: int) -> None:
    store.add("2001:db8::1", port, KEY_A)
    store.verify("2001:DB8:0:0:0:0:0:1", port, KEY_A)
    line = store.path.read_text(encoding="utf-8").split()[0]
    assert line == ("2001:db8::1" if port == 22 else "[2001:db8::1]:2222")
    assert [(e.host, e.port) for e in HostKeyStore(store.path).list()] == [("2001:db8::1", port)]


def test_bracketed_port_22_form_is_accepted_on_load(store: HostKeyStore) -> None:
    store.add("srv-01", 22, KEY_A)
    text = store.path.read_text(encoding="utf-8").replace("srv-01 ", "[srv-01]:22 ", 1)
    store.path.write_text(text, encoding="utf-8")
    store.verify("srv-01", 22, KEY_A)


@pytest.mark.parametrize(
    "host", ["a:b", "-host", "-", ".", "fe80::1%eth0", ":::", "12345::g", "host:22", "_x"]
)
def test_rejects_non_canonicalisable_hosts(store: HostKeyStore, host: str) -> None:
    with pytest.raises(ValueError, match="host"):
        store.add(host, 22, KEY_A)


def test_parser_tolerates_tabs_trailing_space_and_crlf(store: HostKeyStore) -> None:
    store.add("srv-01", 22, KEY_A)
    line = store.path.read_text(encoding="utf-8").strip()
    store.path.write_bytes(("# c\r\n\r\n" + line.replace(" ", "\t") + " \r\n").encode())
    store.verify("srv-01", 22, KEY_A)
    store.path.write_bytes(("  " + line + "   \n").encode())
    store.verify("srv-01", 22, KEY_A)


def test_duplicate_lines_are_tolerated(store: HostKeyStore) -> None:
    store.add("srv-01", 22, KEY_A)
    line = store.path.read_text(encoding="utf-8")
    store.path.write_text(line + line, encoding="utf-8")
    store.verify("srv-01", 22, KEY_A)
    assert len(store.list()) == 1


def test_conflicting_duplicate_type_is_a_mismatch_not_a_pass(store: HostKeyStore) -> None:
    store.add("srv-01", 22, KEY_A)
    text = store.path.read_text(encoding="utf-8")
    other = HostKeyStore(store.path.with_name("other"))
    other.add("srv-01", 22, KEY_B)
    store.path.write_text(text + other.path.read_text(encoding="utf-8"), encoding="utf-8")
    with pytest.raises(HostKeyStoreError):
        store.verify("srv-01", 22, KEY_A)


def test_reset_recovers_from_a_broken_file(store: HostKeyStore) -> None:
    store.path.parent.mkdir(parents=True)
    store.path.write_text("garbage\n", encoding="utf-8")
    with pytest.raises(HostKeyStoreError):
        store.list()
    store.reset()
    assert store.list() == []
    store.add("srv-01", 22, KEY_A)
    store.verify("srv-01", 22, KEY_A)


def test_reset_without_a_file_is_a_noop(store: HostKeyStore) -> None:
    store.reset()
    assert store.list() == []


def test_add_on_a_broken_file_fails_closed_without_overwriting(store: HostKeyStore) -> None:
    store.path.parent.mkdir(parents=True)
    store.path.write_text("garbage\n", encoding="utf-8")
    with pytest.raises(HostKeyStoreError):
        store.add("srv-01", 22, KEY_A)
    assert store.path.read_text(encoding="utf-8") == "garbage\n"


def test_errors_carry_the_key_type(store: HostKeyStore) -> None:
    with pytest.raises(HostKeyUnknown) as unknown:
        store.verify("srv-01", 22, KEY_A)
    assert unknown.value.key_type == "ssh-ed25519"
    store.add("srv-01", 22, KEY_A)
    with pytest.raises(HostKeyMismatch) as mismatch:
        store.verify("srv-01", 22, KEY_B)
    assert mismatch.value.key_type == "ssh-ed25519"
