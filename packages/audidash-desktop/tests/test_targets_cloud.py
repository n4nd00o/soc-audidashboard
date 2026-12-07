from pathlib import Path

import pytest
from audidash_core.client import service
from audidash_core.client.api import AssetInfo
from audidash_core.cloud.targets import CloudSettings, save_settings
from audidash_core.manifest import TargetType
from audidash_core.scoring import Criticality
from audidash_desktop.assets_model import AssetsModel
from audidash_desktop.dialogs.cloud_target import CloudTargetDialog
from audidash_desktop.dialogs.credentials import CredentialsDialog
from audidash_desktop.dialogs.remote_target import RemoteTargetDialog
from audidash_desktop.pages.targets import TargetsPage
from PySide6.QtCore import Qt
from pytestqt.qtbot import QtBot

AWS_ID = "0b9f3c1e-1111-4222-8333-444455556666"
ACCOUNT = "123456789012"


def _asset(id_: str, name: str, address: str, kind: TargetType) -> AssetInfo:
    return AssetInfo(
        id=id_, name=name, address=address, asset_type=kind, criticality=Criticality.high
    )


ASSETS = [
    _asset("a1", "web-01", "10.0.0.5", TargetType.linux),
    _asset(AWS_ID, "prod-aws", ACCOUNT, TargetType.aws),
    _asset("a3", "prod-az", "1111aaaa-2222-3333-4444-55555555bbbb", TargetType.azure),
    _asset("a4", "prod-gcp", "my-project-123", TargetType.gcp),
]


def _page(qtbot: QtBot, tmp_path: Path) -> TargetsPage:
    model = AssetsModel(tmp_path)
    model.loaded = True
    model.assets = list(ASSETS)
    page = TargetsPage(model)
    qtbot.addWidget(page)
    return page


def test_the_cloud_button_is_for_cloud_assets_only(qtbot: QtBot, tmp_path: Path) -> None:
    page = _page(qtbot, tmp_path)
    assert not page.cloud_button.isEnabled()

    states = []
    for row in range(len(ASSETS)):
        page.table.selectRow(row)
        states.append((page.cloud_button.isEnabled(), page.remote_button.isEnabled()))

    assert states == [(False, True), (True, False), (True, False), (True, False)]
    assert page.cloud_button.text() == "Conexão de nuvem…"


def test_the_cloud_button_opens_the_dialog_for_the_asset(qtbot: QtBot, tmp_path: Path) -> None:
    page = _page(qtbot, tmp_path)
    page.table.selectRow(1)

    page.cloud_button.click()

    assert isinstance(page.dialog, CloudTargetDialog)
    page.dialog.close()


def test_credentials_of_a_cloud_asset_offer_the_provider_names(
    qtbot: QtBot, tmp_path: Path
) -> None:
    page = _page(qtbot, tmp_path)
    page.table.selectRow(1)

    page.credentials_button.click()

    dialog = page.dialog
    assert isinstance(dialog, CredentialsDialog)
    assert dialog.name_combo.findData("aws_secret_access_key") >= 0
    assert dialog.name_combo.findData("ssh_password") < 0
    dialog.close()


def test_a_host_asset_still_opens_the_remote_dialog(qtbot: QtBot, tmp_path: Path) -> None:
    page = _page(qtbot, tmp_path)
    page.table.selectRow(0)

    page.remote_button.click()

    assert isinstance(page.dialog, RemoteTargetDialog)
    page.dialog.close()


def test_the_summary_shows_the_pinned_id_after_saving(
    qtbot: QtBot, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(service, "list_assets", lambda *_a, **_k: list(ASSETS))
    page = _page(qtbot, tmp_path)
    page.table.selectRow(1)
    assert "não configurada" in page.remote_label.text()
    page.cloud_button.click()
    assert isinstance(page.dialog, CloudTargetDialog)

    with qtbot.waitSignal(page.dialog.saved, timeout=3000):  # the save refreshes the asset first
        page.dialog.save_button.click()

    text = page.remote_label.text()
    assert "aws" in text.lower() and ACCOUNT in text
    assert page.remote_label.textFormat() == Qt.TextFormat.PlainText


def test_the_summary_warns_when_the_address_changed(qtbot: QtBot, tmp_path: Path) -> None:
    save_settings(tmp_path, AWS_ID, CloudSettings(provider="aws", pinned_id="210987654321"))
    page = _page(qtbot, tmp_path)

    page.table.selectRow(1)

    assert "210987654321" in page.remote_label.text()
    assert "diferente" in page.remote_label.text().lower()


@pytest.mark.parametrize("row", [1, 2, 3])
def test_the_summary_of_a_cloud_asset_without_a_target(
    qtbot: QtBot, tmp_path: Path, row: int
) -> None:
    page = _page(qtbot, tmp_path)

    page.table.selectRow(row)

    assert "nuvem" in page.remote_label.text()
