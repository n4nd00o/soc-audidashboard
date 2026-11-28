import base64
from pathlib import Path
from typing import Any

import pytest
import yaml
from audidash_core.catalog import build_index, sign_index
from audidash_core.manifest import compute_hashes, read_manifest
from audidash_desktop.pages.catalog import (
    MAX_DISPLAY_BYTES,
    TRUNCATED_MARK,
    CatalogPage,
)
from audidash_desktop.paths import _repo_dir, plugins_dir
from audidash_desktop.theme import ThemeTokens
from audidash_desktop.widgets.code_view import CodeView
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from PySide6.QtCore import QSettings, Qt
from PySide6.QtWidgets import QLabel, QPlainTextEdit, QTableWidget
from pytestqt.qtbot import QtBot

BIDI = "\u202e"


@pytest.fixture(autouse=True)
def isolated_config(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Never read the developer's real verified.json."""
    cfg = tmp_path_factory.mktemp("cfg")
    monkeypatch.setattr("audidash_desktop.catalog_model.default_config_dir", lambda: cfg)


def make_plugin(
    root: Path, plugin_id: str = "demo-plugin", source: str = "print('hi')\n", **over: Any
) -> Path:
    plugin_dir = root / plugin_id
    plugin_dir.mkdir(parents=True)
    (plugin_dir / "run.py").write_text(source, encoding="utf-8")
    data: dict[str, Any] = {
        "id": plugin_id,
        "name": "Demo",
        "version": "0.1.0",
        "author": "tester",
        "license": "Apache-2.0",
        "description": "Demo plugin",
        "runtime": "python",
        "execution": "local",
        "entrypoint": "run.py",
        "files": compute_hashes(plugin_dir, ["run.py"]),
        "targets": ["local"],
        "connection": "local",
        "permissions": ["read-only", "network-scan"],
        "parameters": {"port": {"type": "integer", "default": 1, "description": "Porta"}},
    }
    data.update(over)
    (plugin_dir / "plugin.yaml").write_text(yaml.safe_dump(data), encoding="utf-8")
    return plugin_dir


def make_page(qtbot: QtBot, settings: QSettings, root: Path | None) -> CatalogPage:
    if root is not None:
        settings.setValue("plugins_dir", str(root))
    page = CatalogPage(settings)
    qtbot.addWidget(page)
    return page


def cell(table: QTableWidget, row: int, col: int) -> str:
    item = table.item(row, col)
    assert item is not None
    return item.text()


def badge_color(table: QTableWidget, row: int) -> str:
    item = table.item(row, 2)
    assert item is not None
    return item.foreground().color().name()


def table_of(page: CatalogPage) -> QTableWidget:
    found = page.findChild(QTableWidget)
    assert found is not None
    return found


def test_table_rows_and_columns(qtbot: QtBot, settings: QSettings, tmp_path: Path) -> None:
    make_plugin(tmp_path, "aaa-plugin")
    make_plugin(tmp_path, "bbb-plugin", runtime="bash", entrypoint="run.py")
    page = make_page(qtbot, settings, tmp_path)
    table = table_of(page)
    headers = [
        table.model().headerData(i, Qt.Orientation.Horizontal) for i in range(table.columnCount())
    ]
    assert headers == ["ID", "Versão", "Confiança", "Runtime", "Alvos"]
    assert table.rowCount() == 2
    assert cell(table, 0, 0) == "aaa-plugin"
    assert cell(table, 1, 3) == "bash"
    # Unsigned / not allow-listed => community, shown as text (not color alone).
    assert cell(table, 0, 2) == "Comunidade"
    assert cell(table, 0, 4) == "local"


def test_selecting_shows_summary_with_permissions(
    qtbot: QtBot, settings: QSettings, tmp_path: Path
) -> None:
    make_plugin(tmp_path)
    page = make_page(qtbot, settings, tmp_path)
    table_of(page).selectRow(0)
    text = page.details_view.toPlainText()
    assert "network-scan" in text
    assert "read-only" in text
    assert "port" in text
    assert "Porta" in text


def test_plugin_text_is_displayed_literally(
    qtbot: QtBot, settings: QSettings, tmp_path: Path
) -> None:
    make_plugin(tmp_path, name="<b>x</b>", description="<i>d</i>")
    page = make_page(qtbot, settings, tmp_path)
    table_of(page).selectRow(0)
    assert "<b>x</b>" in page.details_view.toPlainText()
    assert isinstance(page.details_view, QPlainTextEdit)
    for label in page.findChildren(QLabel):
        assert label.textFormat() == Qt.TextFormat.PlainText


def test_bidi_in_source_shows_warning_and_escaped_form(
    qtbot: QtBot, settings: QSettings, tmp_path: Path
) -> None:
    make_plugin(tmp_path, source=f"x = 1  # {BIDI}evil\n")
    page = make_page(qtbot, settings, tmp_path)
    table_of(page).selectRow(0)
    page.show()
    page.tabs.setCurrentIndex(1)
    assert page.trojan_banner.isVisible()
    assert "Unicode" in page.trojan_banner.text()
    code = page.code_view.toPlainText()
    assert BIDI not in code
    assert r"\u202e" in code
    assert not page.integrity_banner.isVisible()


def test_clean_source_hides_warnings(qtbot: QtBot, settings: QSettings, tmp_path: Path) -> None:
    make_plugin(tmp_path)
    page = make_page(qtbot, settings, tmp_path)
    table_of(page).selectRow(0)
    page.show()
    page.tabs.setCurrentIndex(1)
    assert not page.trojan_banner.isVisible()
    assert not page.integrity_banner.isVisible()
    assert "print('hi')" in page.code_view.toPlainText()


def test_tampered_file_shows_integrity_warning(
    qtbot: QtBot, settings: QSettings, tmp_path: Path
) -> None:
    plugin_dir = make_plugin(tmp_path)
    (plugin_dir / "run.py").write_text("print('tampered')\n", encoding="utf-8")
    page = make_page(qtbot, settings, tmp_path)
    table_of(page).selectRow(0)
    page.show()
    page.tabs.setCurrentIndex(1)
    assert page.integrity_banner.isVisible()
    assert "não será executado" in page.integrity_banner.text()


def test_missing_file_shows_error_not_crash(
    qtbot: QtBot, settings: QSettings, tmp_path: Path
) -> None:
    plugin_dir = make_plugin(tmp_path)
    (plugin_dir / "run.py").unlink()
    page = make_page(qtbot, settings, tmp_path)
    page.show()
    page.tabs.setCurrentIndex(1)
    assert table_of(page).rowCount() == 1
    table_of(page).selectRow(0)
    assert page.integrity_banner.isVisible()


BIG_SOURCE = ("x = 1" + chr(10)) * (MAX_DISPLAY_BYTES // 3)


def test_oversize_community_file_is_truncated_and_not_reviewable(
    qtbot: QtBot, settings: QSettings, tmp_path: Path
) -> None:
    make_plugin(tmp_path, source=BIG_SOURCE)
    page = make_page(qtbot, settings, tmp_path)
    page.show()
    page.tabs.setCurrentIndex(1)
    table_of(page).selectRow(0)
    assert page.truncated_banner.isVisible()
    assert "truncado na visualização" in page.truncated_banner.text()
    assert "não será executado" in page.truncated_banner.text()  # community review blocked
    assert not page.integrity_banner.isVisible()  # the files do match the manifest
    assert TRUNCATED_MARK in page.code_view.toPlainText()


def test_oversize_verified_file_is_only_truncated_in_the_view(
    qtbot: QtBot, settings: QSettings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    plugin_dir = make_plugin(tmp_path, source=BIG_SOURCE)
    _, digest = read_manifest(plugin_dir)
    monkeypatch.setattr(
        "audidash_desktop.catalog_model.cached_verified",
        lambda _d: (frozenset({digest}), False),
    )
    page = make_page(qtbot, settings, tmp_path)
    page.show()
    page.tabs.setCurrentIndex(1)
    table_of(page).selectRow(0)
    assert cell(table_of(page), 0, 2) == "Verificado"
    assert page.truncated_banner.isVisible()
    assert "truncado na visualização" in page.truncated_banner.text()
    assert "não será executado" not in page.truncated_banner.text()
    assert not page.integrity_banner.isVisible()
    assert TRUNCATED_MARK in page.code_view.toPlainText()


def test_small_tampered_file_next_to_an_oversize_one_still_warns(
    qtbot: QtBot, settings: QSettings, tmp_path: Path
) -> None:
    plugin_dir = make_plugin(tmp_path, source=BIG_SOURCE)
    extra = plugin_dir / "helper.py"
    extra.write_text("ok = 1" + chr(10), encoding="utf-8")
    data = yaml.safe_load((plugin_dir / "plugin.yaml").read_text(encoding="utf-8"))
    data["files"] = compute_hashes(plugin_dir, ["run.py", "helper.py"])
    (plugin_dir / "plugin.yaml").write_text(yaml.safe_dump(data), encoding="utf-8")
    extra.write_text("ok = 2" + chr(10), encoding="utf-8")  # tampered after hashing
    page = make_page(qtbot, settings, tmp_path)
    page.show()
    page.tabs.setCurrentIndex(1)
    table_of(page).selectRow(0)
    assert page.truncated_banner.isVisible()
    assert page.integrity_banner.isVisible()


def test_stale_verified_list_shows_hint(
    qtbot: QtBot, settings: QSettings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_plugin(tmp_path)
    monkeypatch.setattr(
        "audidash_desktop.catalog_model.cached_verified", lambda _d: (frozenset(), True)
    )
    page = make_page(qtbot, settings, tmp_path)
    page.show()
    assert page.stale_label.isVisible()
    assert "desatualizada" in page.stale_label.text()


def test_official_and_verified_badges(
    qtbot: QtBot, settings: QSettings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = Ed25519PrivateKey.generate()
    make_plugin(tmp_path, "off-plugin")
    verified_dir = make_plugin(tmp_path, "ver-plugin")
    make_plugin(tmp_path, "com-plugin")
    # Sign the index while only the two intended plugins exist in it.
    com_dir = tmp_path / "com-plugin"
    stash = tmp_path.parent / (tmp_path.name + "-stash")
    com_dir.rename(stash)
    ver_stash = tmp_path.parent / (tmp_path.name + "-ver")
    verified_dir.rename(ver_stash)
    index = build_index(tmp_path)
    (tmp_path / "index.json").write_bytes(index)
    (tmp_path / "index.sig").write_bytes(base64.b64encode(sign_index(index, key)))
    ver_stash.rename(verified_dir)
    stash.rename(com_dir)
    _, digest = read_manifest(verified_dir)
    monkeypatch.setattr(
        "audidash_desktop.catalog_model.packaged_public_key", lambda: key.public_key()
    )
    monkeypatch.setattr(
        "audidash_desktop.catalog_model.cached_verified",
        lambda _d: (frozenset({digest}), False),
    )
    page = make_page(qtbot, settings, tmp_path)
    table = table_of(page)
    tokens = ThemeTokens.for_mode("dark")
    got = {
        cell(table, r, 0): (cell(table, r, 2), badge_color(table, r))
        for r in range(table.rowCount())
    }
    assert got == {
        "com-plugin": ("Comunidade", tokens.band_moderate),
        "off-plugin": ("Oficial", tokens.band_low),
        "ver-plugin": ("Verificado", tokens.accent),
    }


def test_no_plugins_dir_shows_empty_state(
    qtbot: QtBot, settings: QSettings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("audidash_desktop.catalog_model.plugins_dir", lambda _s: None)
    page = make_page(qtbot, settings, None)
    page.show()
    assert page.empty_label.isVisible()
    assert page.empty_label.text() == "Nenhum diretório de plugins encontrado"
    assert page.choose_button.isVisible()
    assert table_of(page).rowCount() == 0


def test_set_plugins_dir_persists_and_reloads(
    qtbot: QtBot, settings: QSettings, tmp_path: Path
) -> None:
    make_plugin(tmp_path)
    page = make_page(qtbot, settings, None)
    page.set_plugins_dir(tmp_path)
    assert settings.value("plugins_dir") == str(tmp_path)
    assert table_of(page).rowCount() == 1


REAL_REPO_PLUGINS = Path(__file__).resolve().parents[3] / "plugins"


def test_plugins_dir_resolution(
    settings: QSettings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings.setValue("plugins_dir", str(tmp_path))
    assert plugins_dir(settings) == tmp_path
    settings.setValue("plugins_dir", str(tmp_path / "missing"))
    assert plugins_dir(settings) == REAL_REPO_PLUGINS
    bundle = tmp_path / "bundle"
    (bundle / "plugins").mkdir(parents=True)
    settings.remove("plugins_dir")
    monkeypatch.setattr("sys.frozen", True, raising=False)
    monkeypatch.setattr("sys._MEIPASS", str(bundle), raising=False)
    assert plugins_dir(settings) == bundle / "plugins"


def test_frozen_without_bundled_plugins_is_none(
    settings: QSettings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sys.frozen", True, raising=False)
    monkeypatch.setattr("sys._MEIPASS", str(tmp_path), raising=False)
    assert plugins_dir(settings) is None


def test_stray_plugins_ancestor_is_not_accepted(tmp_path: Path) -> None:
    (tmp_path / "plugins").mkdir()
    nested = tmp_path / "a" / "b" / "pkg.py"
    nested.parent.mkdir(parents=True)
    nested.write_text("", encoding="utf-8")
    assert _repo_dir(nested) is None
    (tmp_path / "packages" / "audidash-core").mkdir(parents=True)
    (tmp_path / "pyproject.toml").write_text("", encoding="utf-8")
    assert _repo_dir(nested) == (tmp_path / "plugins").resolve()


def test_code_view_is_read_only_and_highlights(qtbot: QtBot) -> None:
    view = CodeView("python", ThemeTokens.for_mode("dark"))
    qtbot.addWidget(view)
    assert view.isReadOnly()
    view.setPlainText("def f():\n    return 'x'  # c\n")
    formats = [
        r.format.foreground().color().name()
        for r in view.document().firstBlock().layout().formats()
    ]
    assert ThemeTokens.for_mode("dark").accent.lower() in formats
