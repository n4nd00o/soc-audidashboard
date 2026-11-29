from pathlib import Path

import pytest
from audidash_core.remote.hostkeys import HostKey, HostKeyStore
from audidash_desktop.catalog_model import CatalogModel
from audidash_desktop.pages.settings import SettingsPanel
from audidash_desktop.widgets.hostkeys_section import HostKeysSection
from PySide6.QtCore import QSettings, Qt
from PySide6.QtWidgets import QMessageBox
from pytestqt.qtbot import QtBot

KEY = HostKey("ssh-ed25519", b"k" * 40)


@pytest.fixture
def store(tmp_path: Path) -> HostKeyStore:
    known = HostKeyStore(tmp_path / "known_hosts")
    known.add("srv-01.example.com", 22, KEY)
    known.add("other.example.com", 2222, KEY)
    return known


def _section(qtbot: QtBot, store: HostKeyStore) -> HostKeysSection:
    section = HostKeysSection(store)
    qtbot.addWidget(section)
    return section


def _answer(monkeypatch: pytest.MonkeyPatch, button: QMessageBox.StandardButton) -> list[str]:
    asked: list[str] = []

    def fake(parent: object, title: str, text: str, *args: object, **kwargs: object) -> object:
        asked.append(text)
        return button

    monkeypatch.setattr(QMessageBox, "question", fake)
    return asked


def _cell(section: HostKeysSection, row: int, col: int) -> str:
    item = section.table.item(row, col)
    assert item is not None
    return item.text()


def test_entries_are_listed_with_host_port_type_and_fingerprint(
    qtbot: QtBot, store: HostKeyStore
) -> None:
    section = _section(qtbot, store)

    assert section.table.rowCount() == 2
    row = [_cell(section, 0, c) for c in range(4)]
    assert row == ["other.example.com", "2222", "ssh-ed25519", KEY.fingerprint]


def test_cells_and_messages_are_plain_text(qtbot: QtBot, tmp_path: Path) -> None:
    known = HostKeyStore(tmp_path / "known_hosts")
    known.add("srv-01.example.com", 22, KEY)
    section = _section(qtbot, known)

    assert _cell(section, 0, 0) == "srv-01.example.com"
    assert section.message_label.textFormat() == Qt.TextFormat.PlainText


def test_remove_forgets_the_selected_host(qtbot: QtBot, store: HostKeyStore) -> None:
    section = _section(qtbot, store)
    section.table.selectRow(0)  # other.example.com:2222

    section.remove_button.click()

    assert [(e.host, e.port) for e in store.list()] == [("srv-01.example.com", 22)]
    assert section.table.rowCount() == 1


def test_remove_needs_a_selection(qtbot: QtBot, store: HostKeyStore) -> None:
    section = _section(qtbot, store)

    assert not section.remove_button.isEnabled()
    section.table.selectRow(0)
    assert section.remove_button.isEnabled()


def test_clear_all_asks_and_cancelling_keeps_everything(
    qtbot: QtBot, store: HostKeyStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    section = _section(qtbot, store)
    asked = _answer(monkeypatch, QMessageBox.StandardButton.No)

    section.clear_button.click()

    assert len(asked) == 1
    assert len(store.list()) == 2


def test_clear_all_confirmed_removes_everything(
    qtbot: QtBot, store: HostKeyStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    section = _section(qtbot, store)
    _answer(monkeypatch, QMessageBox.StandardButton.Yes)

    section.clear_button.click()

    assert store.list() == []
    assert section.table.rowCount() == 0


def test_a_damaged_file_is_explained_and_can_be_cleared(
    qtbot: QtBot, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "known_hosts"
    path.write_text("garbage\n", encoding="utf-8")
    section = _section(qtbot, HostKeyStore(path))

    assert "danificado" in section.message_label.text()
    _answer(monkeypatch, QMessageBox.StandardButton.Yes)
    section.clear_button.click()
    assert not path.exists()
    assert section.message_label.text() == ""


def test_the_settings_panel_hosts_the_section(
    qtbot: QtBot, settings: QSettings, store: HostKeyStore
) -> None:
    panel = SettingsPanel(settings, CatalogModel(settings), host_key_store=store)
    qtbot.addWidget(panel)

    assert isinstance(panel.host_keys, HostKeysSection)
    assert panel.host_keys.table.rowCount() == 2
