from collections.abc import Iterator
from pathlib import Path

import keyring
import pytest
from audidash_core.client.api import AssetInfo
from audidash_core.client.remote_targets import RemoteSettings, save_settings
from audidash_core.manifest import TargetType
from audidash_core.scoring import Criticality
from audidash_core.testing import InMemoryKeyring
from audidash_desktop.assets_model import AssetsModel
from audidash_desktop.dialogs.credentials import CredentialsDialog
from audidash_desktop.dialogs.remote_target import RemoteTargetDialog
from audidash_desktop.pages.targets import TargetsPage
from PySide6.QtCore import Qt
from pytestqt.qtbot import QtBot

ASSET = AssetInfo(
    id="a1",
    name="web-01",
    address="10.0.0.5",
    asset_type=TargetType.linux,
    criticality=Criticality.high,
)


@pytest.fixture(autouse=True)
def memory_keyring() -> Iterator[InMemoryKeyring]:
    """Never touch the developer's real keyring."""
    memory = InMemoryKeyring()
    previous = keyring.get_keyring()
    keyring.set_keyring(memory)
    yield memory
    keyring.set_keyring(previous)


def _page(qtbot: QtBot, tmp_path: Path) -> TargetsPage:
    model = AssetsModel(tmp_path)
    model.loaded = True
    model.assets = [ASSET]
    page = TargetsPage(model)
    qtbot.addWidget(page)
    return page


def test_buttons_need_a_selected_asset(qtbot: QtBot, tmp_path: Path) -> None:
    page = _page(qtbot, tmp_path)

    assert not page.remote_button.isEnabled()
    assert not page.credentials_button.isEnabled()
    page.table.selectRow(0)
    assert page.remote_button.isEnabled()
    assert page.credentials_button.isEnabled()


def test_remote_button_opens_the_connection_dialog_for_the_asset(
    qtbot: QtBot, tmp_path: Path
) -> None:
    page = _page(qtbot, tmp_path)
    page.table.selectRow(0)

    page.remote_button.click()

    assert isinstance(page.dialog, RemoteTargetDialog)
    page.dialog.close()


def test_credentials_button_opens_the_credentials_dialog(qtbot: QtBot, tmp_path: Path) -> None:
    page = _page(qtbot, tmp_path)
    page.table.selectRow(0)

    page.credentials_button.click()

    assert isinstance(page.dialog, CredentialsDialog)
    page.dialog.close()


def test_the_remote_summary_follows_the_selection(qtbot: QtBot, tmp_path: Path) -> None:
    save_settings(
        tmp_path, "a1", RemoteSettings(connection="ssh", host="10.0.0.5", user="audit", port=2222)
    )
    page = _page(qtbot, tmp_path)

    page.table.selectRow(0)

    text = page.remote_label.text()
    assert "ssh" in text and "audit" in text and "2222" in text
    assert page.remote_label.textFormat() == Qt.TextFormat.PlainText


def test_the_summary_says_when_nothing_is_configured(qtbot: QtBot, tmp_path: Path) -> None:
    page = _page(qtbot, tmp_path)

    page.table.selectRow(0)

    assert "não configurada" in page.remote_label.text()


def test_saving_the_dialog_refreshes_the_summary(qtbot: QtBot, tmp_path: Path) -> None:
    page = _page(qtbot, tmp_path)
    page.table.selectRow(0)
    page.remote_button.click()
    assert isinstance(page.dialog, RemoteTargetDialog)
    page.dialog.user_edit.setText("auditor")

    page.dialog.save_button.click()

    assert "auditor" in page.remote_label.text()
