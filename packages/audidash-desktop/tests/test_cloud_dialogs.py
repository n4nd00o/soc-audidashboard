import threading
from collections.abc import Iterator
from pathlib import Path

import keyring
import pytest
from audidash_core import credentials
from audidash_core.client import cloud, service
from audidash_core.client.api import AssetInfo
from audidash_core.client.config import ClientError
from audidash_core.cloud.targets import CloudSettings, get_settings, save_settings
from audidash_core.manifest import TargetType
from audidash_core.scoring import Criticality
from audidash_core.testing import InMemoryKeyring
from audidash_desktop.dialogs.cloud_target import CloudTargetDialog
from audidash_desktop.dialogs.credentials import CredentialsDialog
from pydantic import SecretStr
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel, QLineEdit, QMessageBox, QPushButton
from pytestqt.qtbot import QtBot

ASSET_ID = "0b9f3c1e-1111-4222-8333-444455556666"
ACCOUNT = "123456789012"
OTHER_ACCOUNT = "210987654321"
SUBSCRIPTION = "1111aaaa-2222-3333-4444-55555555bbbb"
SECRET = "AKIA-very-secret-access-key-value"  # noqa: S105 - test fixture value


def _asset(
    kind: TargetType = TargetType.aws, address: str | None = ACCOUNT, name: str = "prod"
) -> AssetInfo:
    return AssetInfo(
        id=ASSET_ID, name=name, address=address, asset_type=kind, criticality=Criticality.medium
    )


@pytest.fixture(autouse=True)
def server(monkeypatch: pytest.MonkeyPatch) -> list[AssetInfo]:
    """What the server lists when a dialog refreshes its asset (tests may change it)."""
    assets = [_asset()]
    monkeypatch.setattr(service, "list_assets", lambda *_a, **_k: list(assets))
    return assets


@pytest.fixture
def backend() -> Iterator[InMemoryKeyring]:
    memory = InMemoryKeyring()
    previous = keyring.get_keyring()
    keyring.set_keyring(memory)
    yield memory
    keyring.set_keyring(previous)


# ------------------------------------------------------------------ cloud target dialog


def test_the_dialog_shows_the_provider_and_the_pinned_id_as_selectable_monospace(
    qtbot: QtBot, tmp_path: Path
) -> None:
    dialog = CloudTargetDialog(_asset(), tmp_path)
    qtbot.addWidget(dialog)

    assert dialog.provider_label.text() == "AWS"
    assert dialog.pinned_label.text() == ACCOUNT
    flags = dialog.pinned_label.textInteractionFlags()
    assert flags & Qt.TextInteractionFlag.TextSelectableByMouse
    assert dialog.pinned_label.font().styleHint() == dialog.pinned_label.font().StyleHint.Monospace
    assert dialog.pinned_label.textFormat() == Qt.TextFormat.PlainText


def test_regions_are_editable_for_aws_only(qtbot: QtBot, tmp_path: Path) -> None:
    aws = CloudTargetDialog(_asset(), tmp_path)
    azure = CloudTargetDialog(
        _asset(TargetType.azure, "1111aaaa-2222-3333-4444-55555555bbbb"), tmp_path
    )
    qtbot.addWidget(aws)
    qtbot.addWidget(azure)

    assert aws.regions_edit.isVisibleTo(aws) and aws.regions_edit.text() == "us-east-1"
    assert not azure.regions_edit.isVisibleTo(azure)


def test_save_pins_the_address_and_the_regions(qtbot: QtBot, tmp_path: Path) -> None:
    dialog = CloudTargetDialog(_asset(), tmp_path)
    qtbot.addWidget(dialog)
    dialog.regions_edit.setText("us-east-1, eu-west-1")

    with qtbot.waitSignal(dialog.saved, timeout=1000):
        dialog.save_button.click()

    settings = get_settings(tmp_path, ASSET_ID)
    assert settings is not None
    assert (settings.pinned_id, settings.regions) == (ACCOUNT, ("us-east-1", "eu-west-1"))


def test_an_invalid_region_shows_a_message_and_saves_nothing(qtbot: QtBot, tmp_path: Path) -> None:
    dialog = CloudTargetDialog(_asset(), tmp_path)
    qtbot.addWidget(dialog)
    dialog.regions_edit.setText("not a region")

    dialog.save_button.click()

    qtbot.waitUntil(lambda: "região" in dialog.status_label.text(), timeout=3000)
    assert get_settings(tmp_path, ASSET_ID) is None


@pytest.mark.parametrize("address", [None, "not-an-account"])
def test_an_asset_without_a_valid_account_id_cannot_be_saved(
    qtbot: QtBot, tmp_path: Path, address: str | None
) -> None:
    dialog = CloudTargetDialog(_asset(address=address), tmp_path)
    qtbot.addWidget(dialog)

    assert not dialog.save_button.isEnabled()
    assert dialog.status_label.text()


def test_the_same_pin_is_saved_without_a_confirmation(qtbot: QtBot, tmp_path: Path) -> None:
    save_settings(tmp_path, ASSET_ID, CloudSettings(provider="aws", pinned_id=ACCOUNT))
    dialog = CloudTargetDialog(_asset(), tmp_path)
    qtbot.addWidget(dialog)

    with qtbot.waitSignal(dialog.saved, timeout=1000):
        dialog.save_button.click()

    assert dialog.confirm_box is None


def _repin_dialog(qtbot: QtBot, tmp_path: Path) -> CloudTargetDialog:
    save_settings(tmp_path, ASSET_ID, CloudSettings(provider="aws", pinned_id=OTHER_ACCOUNT))
    dialog = CloudTargetDialog(_asset(), tmp_path)  # the asset now says ACCOUNT
    qtbot.addWidget(dialog)
    return dialog


def test_a_changed_pin_asks_with_old_and_new_and_defaults_to_cancel(
    qtbot: QtBot, tmp_path: Path
) -> None:
    dialog = _repin_dialog(qtbot, tmp_path)

    dialog.save_button.click()

    qtbot.waitUntil(lambda: dialog.confirm_box is not None, timeout=3000)
    box = dialog.confirm_box
    assert box is not None
    assert f"{OTHER_ACCOUNT} → {ACCOUNT}" in box.text()
    assert box.textFormat() == Qt.TextFormat.PlainText
    assert box.defaultButton().text() == box.escapeButton().text() == "Cancelar"
    settings = get_settings(tmp_path, ASSET_ID)
    assert settings is not None and settings.pinned_id == OTHER_ACCOUNT  # nothing saved yet
    box.close()


def test_cancelling_the_repin_keeps_the_old_pin(qtbot: QtBot, tmp_path: Path) -> None:
    dialog = _repin_dialog(qtbot, tmp_path)
    dialog.save_button.click()
    qtbot.waitUntil(lambda: dialog.confirm_box is not None, timeout=3000)
    box = dialog.confirm_box
    assert box is not None
    cancel = next(b for b in box.buttons() if b.text() == "Cancelar")

    cancel.click()  # the real button, not the escape shortcut

    settings = get_settings(tmp_path, ASSET_ID)
    assert settings is not None and settings.pinned_id == OTHER_ACCOUNT


def test_confirming_the_repin_saves_the_new_pin(qtbot: QtBot, tmp_path: Path) -> None:
    dialog = _repin_dialog(qtbot, tmp_path)
    dialog.save_button.click()
    qtbot.waitUntil(lambda: dialog.confirm_box is not None, timeout=3000)
    box = dialog.confirm_box
    assert box is not None
    accept = next(
        b for b in box.buttons() if box.buttonRole(b) == QMessageBox.ButtonRole.AcceptRole
    )

    with qtbot.waitSignal(dialog.saved, timeout=1000):
        accept.click()

    settings = get_settings(tmp_path, ASSET_ID)
    assert settings is not None and settings.pinned_id == ACCOUNT


def test_remove_forgets_the_target(qtbot: QtBot, tmp_path: Path) -> None:
    save_settings(tmp_path, ASSET_ID, CloudSettings(provider="aws", pinned_id=ACCOUNT))
    dialog = CloudTargetDialog(_asset(), tmp_path)
    qtbot.addWidget(dialog)

    with qtbot.waitSignal(dialog.saved, timeout=1000):
        dialog.remove_button.click()

    assert get_settings(tmp_path, ASSET_ID) is None


def test_the_asset_name_is_shown_as_plain_text(qtbot: QtBot, tmp_path: Path) -> None:
    dialog = CloudTargetDialog(_asset(name="<b>x</b>"), tmp_path)
    qtbot.addWidget(dialog)

    labels = dialog.findChildren(QLabel)

    assert all(label.textFormat() == Qt.TextFormat.PlainText for label in labels)
    assert any("<b>x</b>" in label.text() for label in labels)


def test_an_account_that_was_not_on_screen_is_shown_before_it_is_pinned(
    qtbot: QtBot, tmp_path: Path, server: list[AssetInfo]
) -> None:
    dialog = CloudTargetDialog(_asset(), tmp_path)  # the list still showed ACCOUNT
    qtbot.addWidget(dialog)
    server[:] = [_asset(address=OTHER_ACCOUNT)]  # the server changed it meanwhile

    dialog.save_button.click()

    qtbot.waitUntil(lambda: dialog.pinned_label.text() == OTHER_ACCOUNT, timeout=3000)
    assert get_settings(tmp_path, ASSET_ID) is None  # nothing is pinned unseen
    assert "mudou no servidor" in dialog.status_label.text()

    with qtbot.waitSignal(dialog.saved, timeout=3000):
        dialog.save_button.click()  # now the user has seen it
    settings = get_settings(tmp_path, ASSET_ID)
    assert settings is not None and settings.pinned_id == OTHER_ACCOUNT


def test_a_changed_asset_type_updates_the_screen_before_it_is_pinned(
    qtbot: QtBot, tmp_path: Path, server: list[AssetInfo]
) -> None:
    dialog = CloudTargetDialog(_asset(), tmp_path)
    qtbot.addWidget(dialog)
    server[:] = [_asset(TargetType.azure, SUBSCRIPTION)]

    dialog.save_button.click()

    qtbot.waitUntil(lambda: dialog.provider_label.text() == "Azure", timeout=3000)
    assert dialog.pinned_label.text() == SUBSCRIPTION
    assert not dialog.regions_edit.isVisibleTo(dialog)
    assert get_settings(tmp_path, ASSET_ID) is None

    with qtbot.waitSignal(dialog.saved, timeout=3000):
        dialog.save_button.click()
    settings = get_settings(tmp_path, ASSET_ID)
    assert settings is not None and settings.provider == "azure"


def test_the_repin_confirmation_shows_a_changed_provider(
    qtbot: QtBot, tmp_path: Path, server: list[AssetInfo]
) -> None:
    save_settings(tmp_path, ASSET_ID, CloudSettings(provider="aws", pinned_id=ACCOUNT))
    server[:] = [_asset(TargetType.azure, SUBSCRIPTION)]
    dialog = CloudTargetDialog(server[0], tmp_path)
    qtbot.addWidget(dialog)

    dialog.save_button.click()

    qtbot.waitUntil(lambda: dialog.confirm_box is not None, timeout=3000)
    box = dialog.confirm_box
    assert box is not None
    assert "AWS → Azure" in box.text() and f"{ACCOUNT} → {SUBSCRIPTION}" in box.text()
    box.close()


def test_closing_the_dialog_during_the_refresh_pins_nothing(
    qtbot: QtBot, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    release = threading.Event()

    def slow(*_a: object, **_k: object) -> list[AssetInfo]:
        release.wait(5)
        return [_asset()]

    monkeypatch.setattr(service, "list_assets", slow)
    dialog = CloudTargetDialog(_asset(), tmp_path)
    qtbot.addWidget(dialog)
    dialog.save_button.click()

    dialog.cancel_button.click()
    release.set()
    qtbot.wait(300)  # let the late answer arrive

    assert get_settings(tmp_path, ASSET_ID) is None


def test_a_failed_refresh_saves_nothing(
    qtbot: QtBot, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def down(*_a: object, **_k: object) -> list[AssetInfo]:
        raise ClientError("sem rede")

    monkeypatch.setattr(service, "list_assets", down)
    dialog = CloudTargetDialog(_asset(), tmp_path)
    qtbot.addWidget(dialog)

    dialog.save_button.click()

    qtbot.waitUntil(lambda: "sem rede" in dialog.status_label.text(), timeout=3000)
    assert get_settings(tmp_path, ASSET_ID) is None
    assert dialog.save_button.isEnabled()


def test_a_concurrent_change_during_the_confirmation_is_not_overwritten(
    qtbot: QtBot, tmp_path: Path
) -> None:
    dialog = _repin_dialog(qtbot, tmp_path)
    dialog.save_button.click()
    qtbot.waitUntil(lambda: dialog.confirm_box is not None, timeout=3000)
    box = dialog.confirm_box
    assert box is not None
    third = CloudSettings(provider="aws", pinned_id="111111111111")
    save_settings(tmp_path, ASSET_ID, third)  # someone else re-pins while the box is open
    accept = next(
        b for b in box.buttons() if box.buttonRole(b) == QMessageBox.ButtonRole.AcceptRole
    )

    accept.click()

    assert "mudou desde a leitura" in dialog.status_label.text()
    assert get_settings(tmp_path, ASSET_ID) == third


def test_a_damaged_targets_file_aborts_the_save(qtbot: QtBot, tmp_path: Path) -> None:
    (tmp_path / "cloud_targets.json").write_text("garbage", encoding="utf-8")
    dialog = CloudTargetDialog(_asset(), tmp_path)
    qtbot.addWidget(dialog)

    dialog.save_button.click()

    qtbot.waitUntil(lambda: bool(dialog.status_label.text()), timeout=3000)
    assert (tmp_path / "cloud_targets.json").read_text(encoding="utf-8") == "garbage"
    assert dialog.confirm_box is None


# ------------------------------------------------------------------ credentials dialog (cloud)


def _names_shown(dialog: CredentialsDialog) -> list[str]:
    return [label.text() for label in dialog.name_labels()]


def _select(dialog: CredentialsDialog, name: str) -> None:
    dialog.name_combo.setCurrentIndex(dialog.name_combo.findData(name))


def test_the_names_follow_the_provider_of_the_asset(qtbot: QtBot, backend: InMemoryKeyring) -> None:
    aws = CredentialsDialog(_asset(TargetType.aws))
    gcp = CredentialsDialog(_asset(TargetType.gcp, "my-project-123"))
    linux = CredentialsDialog(_asset(TargetType.linux, "srv"))
    for dialog in (aws, gcp, linux):
        qtbot.addWidget(dialog)

    def names(dialog: CredentialsDialog) -> list[str]:
        return [dialog.name_combo.itemData(i) for i in range(dialog.name_combo.count())]

    assert names(aws) == [
        "aws_access_key_id",
        "aws_secret_access_key",
        "aws_role_arn",
        "aws_external_id",
    ]
    assert names(gcp) == ["gcp_service_account_key"]
    assert "ssh_password" in names(linux) and "aws_role_arn" not in names(linux)


@pytest.mark.parametrize(
    ("name", "visible"),
    [
        ("aws_access_key_id", False),
        ("aws_secret_access_key", False),
        ("aws_role_arn", True),
        ("aws_external_id", False),
    ],
)
def test_only_the_non_secret_fields_are_visible(
    qtbot: QtBot, backend: InMemoryKeyring, name: str, visible: bool
) -> None:
    dialog = CredentialsDialog(_asset())
    qtbot.addWidget(dialog)

    _select(dialog, name)

    mode = QLineEdit.EchoMode.Normal if visible else QLineEdit.EchoMode.Password
    assert dialog.value_edit.echoMode() == mode


def test_azure_ids_are_visible_and_the_client_secret_is_masked(
    qtbot: QtBot, backend: InMemoryKeyring
) -> None:
    dialog = CredentialsDialog(_asset(TargetType.azure, "1111aaaa-2222-3333-4444-55555555bbbb"))
    qtbot.addWidget(dialog)

    echo = {}
    for name in ("azure_tenant_id", "azure_client_id", "azure_client_secret"):
        _select(dialog, name)
        echo[name] = dialog.value_edit.echoMode()

    assert echo == {
        "azure_tenant_id": QLineEdit.EchoMode.Normal,
        "azure_client_id": QLineEdit.EchoMode.Normal,
        "azure_client_secret": QLineEdit.EchoMode.Password,
    }


def test_saving_a_cloud_secret_stores_it_and_clears_the_field(
    qtbot: QtBot, backend: InMemoryKeyring
) -> None:
    dialog = CredentialsDialog(_asset())
    qtbot.addWidget(dialog)
    _select(dialog, "aws_secret_access_key")
    dialog.value_edit.setText(SECRET)

    dialog.save_button.click()

    qtbot.waitUntil(lambda: _names_shown(dialog) == ["aws_secret_access_key"], timeout=3000)
    assert dialog.value_edit.text() == ""
    stored = credentials.get_credential(ASSET_ID, "aws_secret_access_key")
    assert stored is not None and stored.get_secret_value() == SECRET
    shown = " ".join(label.text() for label in dialog.findChildren(QLabel))
    assert SECRET not in shown


def test_the_form_is_locked_while_a_secret_is_being_saved(
    qtbot: QtBot, backend: InMemoryKeyring, monkeypatch: pytest.MonkeyPatch
) -> None:
    release = threading.Event()

    def slow(*_a: object) -> None:
        release.wait(5)

    monkeypatch.setattr(cloud, "set_cloud_credential", slow)
    dialog = CredentialsDialog(_asset())
    qtbot.addWidget(dialog)
    dialog.value_edit.setText(SECRET)
    form = (dialog.save_button, dialog.name_combo, dialog.value_edit)

    dialog.save_button.click()

    locked = [not widget.isEnabled() for widget in form]
    release.set()
    qtbot.waitUntil(lambda: dialog.save_button.isEnabled(), timeout=3000)
    qtbot.waitUntil(lambda: dialog.value_edit.text() == "", timeout=3000)
    assert locked == [True, True, True]
    assert all(widget.isEnabled() for widget in form)


def test_a_failed_cloud_save_keeps_the_value_masked(qtbot: QtBot, backend: InMemoryKeyring) -> None:
    dialog = CredentialsDialog(_asset())
    qtbot.addWidget(dialog)
    _select(dialog, "aws_secret_access_key")
    dialog.value_edit.setText("abc")  # too short

    dialog.save_button.click()

    qtbot.waitUntil(lambda: "curto" in dialog.status_label.text(), timeout=3000)
    assert dialog.value_edit.text() == "abc"
    assert dialog.value_edit.echoMode() == QLineEdit.EchoMode.Password


def test_the_gcp_key_uses_a_file_picker_and_shows_the_advice(
    qtbot: QtBot, backend: InMemoryKeyring, tmp_path: Path
) -> None:
    key = tmp_path / "sa.json"
    key.write_text('{"type": "service_account"}', encoding="utf-8")
    dialog = CredentialsDialog(_asset(TargetType.gcp, "my-project-123"))
    qtbot.addWidget(dialog)
    assert dialog.choose_key_button.isEnabled()
    assert dialog.value_edit.echoMode() == QLineEdit.EchoMode.Normal

    dialog.set_key_file(key)
    dialog.save_button.click()

    qtbot.waitUntil(lambda: "diretório privado" in dialog.status_label.text(), timeout=3000)
    stored = credentials.get_credential(ASSET_ID, "gcp_service_account_key")
    assert stored is not None and Path(stored.get_secret_value()) == key.resolve()
    assert dialog.value_edit.text() == ""


def test_a_missing_gcp_key_file_is_refused(
    qtbot: QtBot, backend: InMemoryKeyring, tmp_path: Path
) -> None:
    dialog = CredentialsDialog(_asset(TargetType.gcp, "my-project-123"))
    qtbot.addWidget(dialog)
    dialog.set_key_file(tmp_path / "missing.json")

    dialog.save_button.click()

    qtbot.waitUntil(lambda: "caminho" in dialog.status_label.text(), timeout=3000)
    assert credentials.list_credentials(ASSET_ID) == []


def test_cloud_names_are_listed_and_deleted(qtbot: QtBot, backend: InMemoryKeyring) -> None:
    credentials.set_credential(ASSET_ID, "aws_access_key_id", SecretStr(SECRET))
    dialog = CredentialsDialog(_asset())
    qtbot.addWidget(dialog)
    qtbot.waitUntil(lambda: _names_shown(dialog) == ["aws_access_key_id"], timeout=3000)

    delete = [b for b in dialog.findChildren(QPushButton) if b.text() == "Excluir"]
    assert len(delete) == 1
    delete[0].click()

    qtbot.waitUntil(lambda: _names_shown(dialog) == [], timeout=3000)
    assert credentials.list_credentials(ASSET_ID) == []


def test_server_supplied_texts_are_cleaned(qtbot: QtBot, backend: InMemoryKeyring) -> None:
    dialog = CredentialsDialog(_asset(name="prod[31m"))
    qtbot.addWidget(dialog)

    dialog._show_names(["badname"])

    texts = [label.text() for label in dialog.findChildren(QLabel)]
    assert not any("" in text for text in texts)
    assert "bad\x1bname" in " ".join(texts) or "bad" in " ".join(texts)
