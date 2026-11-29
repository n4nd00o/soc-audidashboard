import datetime
from collections.abc import Iterator
from pathlib import Path

import keyring
import pytest
from audidash_core import credentials
from audidash_core.client.api import AssetInfo
from audidash_core.client.remote_targets import RemoteSettings, get_settings, save_settings
from audidash_core.manifest import TargetType
from audidash_core.scoring import Criticality
from audidash_core.testing import InMemoryKeyring
from audidash_desktop.dialogs.credentials import CredentialsDialog
from audidash_desktop.dialogs.remote_target import RemoteTargetDialog
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from pydantic import SecretStr
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel, QLineEdit, QPushButton
from pytestqt.qtbot import QtBot

ASSET_ID = "0b9f3c1e-1111-4222-8333-444455556666"
SECRET = "hunter2-very-secret"  # noqa: S105 - test fixture value


def _asset(kind: TargetType = TargetType.linux, name: str = "srv-01") -> AssetInfo:
    return AssetInfo(
        id=ASSET_ID,
        name=name,
        address="srv-01.example.com",
        asset_type=kind,
        criticality=Criticality.medium,
    )


@pytest.fixture
def backend() -> Iterator[InMemoryKeyring]:
    memory = InMemoryKeyring()
    previous = keyring.get_keyring()
    keyring.set_keyring(memory)
    yield memory
    keyring.set_keyring(previous)


def _make_ca_pem() -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-ca")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


# ------------------------------------------------------------------ remote target dialog


def test_defaults_follow_the_asset_type(qtbot: QtBot, tmp_path: Path) -> None:
    linux = RemoteTargetDialog(_asset(TargetType.linux), tmp_path)
    windows = RemoteTargetDialog(_asset(TargetType.windows), tmp_path)
    qtbot.addWidget(linux)
    qtbot.addWidget(windows)

    assert linux.connection_combo.currentData() == "ssh"
    assert windows.connection_combo.currentData() == "winrm"
    assert linux.port_spin.specialValueText().endswith("22)")
    assert windows.port_spin.specialValueText().endswith("5986)")


def test_save_writes_the_settings_without_secrets(qtbot: QtBot, tmp_path: Path) -> None:
    dialog = RemoteTargetDialog(_asset(), tmp_path)
    qtbot.addWidget(dialog)
    dialog.user_edit.setText("audit")
    dialog.port_spin.setValue(2222)
    dialog.agent_check.setChecked(True)

    with qtbot.waitSignal(dialog.saved, timeout=1000):
        dialog.save_button.click()

    assert get_settings(tmp_path, ASSET_ID) == RemoteSettings(
        connection="ssh", host="srv-01.example.com", user="audit", port=2222, ssh_agent=True
    )


def test_an_invalid_form_shows_a_message_and_saves_nothing(qtbot: QtBot, tmp_path: Path) -> None:
    dialog = RemoteTargetDialog(_asset(), tmp_path)
    qtbot.addWidget(dialog)

    dialog.save_button.click()  # no user

    assert dialog.status_label.text()
    assert get_settings(tmp_path, ASSET_ID) is None


def test_existing_settings_are_loaded_and_can_be_removed(qtbot: QtBot, tmp_path: Path) -> None:
    save_settings(
        tmp_path,
        ASSET_ID,
        RemoteSettings(connection="ssh", host="srv-01.example.com", user="old", port=2200),
    )
    dialog = RemoteTargetDialog(_asset(), tmp_path)
    qtbot.addWidget(dialog)

    assert dialog.user_edit.text() == "old"
    assert dialog.port_spin.value() == 2200
    with qtbot.waitSignal(dialog.saved, timeout=1000):
        dialog.remove_button.click()
    assert get_settings(tmp_path, ASSET_ID) is None


def test_winrm_options_follow_the_connection(qtbot: QtBot, tmp_path: Path) -> None:
    dialog = RemoteTargetDialog(_asset(TargetType.windows), tmp_path)
    qtbot.addWidget(dialog)

    assert not dialog.agent_check.isEnabled()
    assert dialog.auth_combo.isEnabled() and dialog.choose_ca_button.isEnabled()
    dialog.connection_combo.setCurrentIndex(dialog.connection_combo.findData("ssh"))
    assert dialog.agent_check.isEnabled()
    assert not dialog.auth_combo.isEnabled() and not dialog.choose_ca_button.isEnabled()


def test_ca_file_is_read_and_saved(qtbot: QtBot, tmp_path: Path) -> None:
    ca_file = tmp_path / "ca.pem"
    pem = _make_ca_pem()
    ca_file.write_text(pem, encoding="utf-8")
    dialog = RemoteTargetDialog(_asset(TargetType.windows), tmp_path)
    qtbot.addWidget(dialog)
    dialog.user_edit.setText("Admin")

    dialog.set_ca_file(ca_file)
    dialog.save_button.click()

    saved = get_settings(tmp_path, ASSET_ID)
    assert saved is not None and saved.winrm_ca_pem == pem
    assert dialog.ca_label.text() == "CA: arquivo carregado"


def test_a_bad_ca_file_is_refused(qtbot: QtBot, tmp_path: Path) -> None:
    bad = tmp_path / "ca.pem"
    bad.write_text("not a certificate", encoding="utf-8")
    dialog = RemoteTargetDialog(_asset(TargetType.windows), tmp_path)
    qtbot.addWidget(dialog)
    dialog.user_edit.setText("Admin")

    dialog.set_ca_file(bad)
    dialog.save_button.click()

    assert get_settings(tmp_path, ASSET_ID) is None
    assert dialog.status_label.text()


def test_asset_text_is_plain(qtbot: QtBot, tmp_path: Path) -> None:
    dialog = RemoteTargetDialog(_asset(name="<b>x</b>"), tmp_path)
    qtbot.addWidget(dialog)

    labels = dialog.findChildren(QLabel)

    assert all(label.textFormat() == Qt.TextFormat.PlainText for label in labels)
    assert any("<b>x</b>" in label.text() for label in labels)


# ------------------------------------------------------------------ credentials dialog


def _names_shown(dialog: CredentialsDialog) -> list[str]:
    return [label.text() for label in dialog.name_labels()]


def test_stored_names_are_listed_without_values(qtbot: QtBot, backend: InMemoryKeyring) -> None:
    credentials.set_credential(ASSET_ID, "ssh_password", SecretStr(SECRET))
    dialog = CredentialsDialog(_asset())
    qtbot.addWidget(dialog)

    qtbot.waitUntil(lambda: _names_shown(dialog) == ["ssh_password"], timeout=3000)
    shown = " ".join(label.text() for label in dialog.findChildren(QLabel))
    assert SECRET not in shown


def test_value_field_is_masked_except_for_a_key_path(
    qtbot: QtBot, backend: InMemoryKeyring
) -> None:
    dialog = CredentialsDialog(_asset())
    qtbot.addWidget(dialog)

    dialog.name_combo.setCurrentIndex(dialog.name_combo.findData("ssh_password"))
    assert dialog.value_edit.echoMode() == QLineEdit.EchoMode.Password
    assert not dialog.choose_key_button.isEnabled()
    dialog.name_combo.setCurrentIndex(dialog.name_combo.findData("ssh_key"))
    assert dialog.value_edit.echoMode() == QLineEdit.EchoMode.Normal
    assert dialog.choose_key_button.isEnabled()


def test_saving_stores_the_secret_and_clears_the_field(
    qtbot: QtBot, backend: InMemoryKeyring
) -> None:
    dialog = CredentialsDialog(_asset())
    qtbot.addWidget(dialog)
    dialog.name_combo.setCurrentIndex(dialog.name_combo.findData("winrm_password"))
    dialog.value_edit.setText(SECRET)

    dialog.save_button.click()

    qtbot.waitUntil(lambda: _names_shown(dialog) == ["winrm_password"], timeout=3000)
    assert dialog.value_edit.text() == ""
    stored = credentials.get_credential(ASSET_ID, "winrm_password")
    assert stored is not None and stored.get_secret_value() == SECRET
    assert SECRET not in dialog.status_label.text()


def test_a_key_file_picker_stores_the_path(
    qtbot: QtBot, backend: InMemoryKeyring, tmp_path: Path
) -> None:
    key_file = tmp_path / "id_ed25519"
    key_file.write_text("pretend key", encoding="utf-8")
    dialog = CredentialsDialog(_asset())
    qtbot.addWidget(dialog)
    dialog.name_combo.setCurrentIndex(dialog.name_combo.findData("ssh_key"))

    dialog.set_key_file(key_file)
    dialog.save_button.click()

    qtbot.waitUntil(lambda: _names_shown(dialog) == ["ssh_key"], timeout=3000)
    stored = credentials.get_credential(ASSET_ID, "ssh_key")
    assert stored is not None and Path(stored.get_secret_value()) == key_file.resolve()


def test_a_refused_value_shows_the_message(qtbot: QtBot, backend: InMemoryKeyring) -> None:
    dialog = CredentialsDialog(_asset())
    qtbot.addWidget(dialog)
    dialog.name_combo.setCurrentIndex(dialog.name_combo.findData("ssh_password"))
    dialog.value_edit.setText("abc")

    dialog.save_button.click()

    qtbot.waitUntil(lambda: "curto" in dialog.status_label.text(), timeout=3000)
    assert credentials.list_credentials(ASSET_ID) == []


def test_delete_button_removes_the_credential(qtbot: QtBot, backend: InMemoryKeyring) -> None:
    credentials.set_credential(ASSET_ID, "ssh_password", SecretStr(SECRET))
    dialog = CredentialsDialog(_asset())
    qtbot.addWidget(dialog)
    qtbot.waitUntil(lambda: _names_shown(dialog) == ["ssh_password"], timeout=3000)

    delete = [b for b in dialog.findChildren(QPushButton) if b.text() == "Excluir"]
    assert len(delete) == 1
    delete[0].click()

    qtbot.waitUntil(lambda: _names_shown(dialog) == [], timeout=3000)
    assert credentials.list_credentials(ASSET_ID) == []


def test_a_failing_keyring_is_reported_without_its_text(
    qtbot: QtBot, backend: InMemoryKeyring
) -> None:
    backend.fail_with = RuntimeError(SECRET)
    dialog = CredentialsDialog(_asset())
    qtbot.addWidget(dialog)

    qtbot.waitUntil(lambda: "chaveiro" in dialog.status_label.text(), timeout=3000)
    assert SECRET not in dialog.status_label.text()


def test_switching_the_credential_name_clears_the_typed_value(
    qtbot: QtBot, backend: InMemoryKeyring
) -> None:
    dialog = CredentialsDialog(_asset())
    qtbot.addWidget(dialog)
    dialog.name_combo.setCurrentIndex(dialog.name_combo.findData("ssh_password"))
    dialog.value_edit.setText(SECRET)

    dialog.name_combo.setCurrentIndex(dialog.name_combo.findData("ssh_key"))

    assert dialog.value_edit.text() == ""
    assert dialog.value_edit.echoMode() == QLineEdit.EchoMode.Normal


def test_a_failed_save_keeps_the_value_masked(qtbot: QtBot, backend: InMemoryKeyring) -> None:
    dialog = CredentialsDialog(_asset())
    qtbot.addWidget(dialog)
    dialog.name_combo.setCurrentIndex(dialog.name_combo.findData("ssh_password"))
    dialog.value_edit.setText("abc")

    dialog.save_button.click()

    qtbot.waitUntil(lambda: "curto" in dialog.status_label.text(), timeout=3000)
    assert dialog.value_edit.text() == "abc"
    assert dialog.value_edit.echoMode() == QLineEdit.EchoMode.Password


def test_the_host_is_prefilled_from_the_asset_and_pinned_when_saved(
    qtbot: QtBot, tmp_path: Path
) -> None:
    dialog = RemoteTargetDialog(_asset(), tmp_path)
    qtbot.addWidget(dialog)
    assert dialog.host_edit.text() == "srv-01.example.com"
    dialog.host_edit.setText("other.example.com")
    dialog.user_edit.setText("audit")

    dialog.save_button.click()

    saved = get_settings(tmp_path, ASSET_ID)
    assert saved is not None and saved.host == "other.example.com"
    assert saved.port == 22  # the default port is pinned too
