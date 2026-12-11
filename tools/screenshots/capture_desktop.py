"""Maintainer tool: regenerate the desktop app screenshots of the README in one command.

    uv run python tools/screenshots/capture_desktop.py --out docs/img

The app is built without a visible window, on a throwaway settings file and config folder (never
the analyst's own), with the fictitious assets and runs of ``seed_server.py``. Each page is saved
as PNG; the cloud consent dialog is drawn over the Executar page.
"""

import argparse
import contextlib
import os
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import seed_server  # noqa: E402

if sys.platform != "win32":  # Windows renders natively below, never showing the window
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")  # before any Qt object exists

from audidash_core.catalog import CatalogEntry, Trust  # noqa: E402
from audidash_core.client.api import AssetInfo  # noqa: E402
from audidash_desktop.dialogs.cloud_consent import CloudConsentDialog  # noqa: E402
from audidash_desktop.history import HistoryStore  # noqa: E402
from audidash_desktop.main_window import MainWindow  # noqa: E402
from audidash_desktop.widgets.nav import NavList  # noqa: E402
from PySide6.QtCore import QSettings, Qt  # noqa: E402
from PySide6.QtGui import QColor, QPainter, QPixmap  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

PLUGINS_DIR = Path(__file__).resolve().parents[2] / "plugins"
WIDTH, HEIGHT = 1440, 900
CATALOG_PLUGIN = "aws-s3-public-buckets"
CLOUD_ASSET = "prod-aws"


def _settle(app: QApplication) -> None:
    for _ in range(20):
        app.processEvents()


def _assets() -> list[AssetInfo]:
    return [
        AssetInfo.model_validate(
            {"id": f"00000000-0000-4000-8000-{n:012d}", "name": a.name, "address": a.address,
             "asset_type": a.kind.value, "criticality": a.criticality.value}
        )
        for n, a in enumerate(seed_server.ASSETS, start=1)
    ]  # fmt: skip


def _history(directory: Path) -> None:
    """A week of fictitious runs, oldest first, so the newest is on top."""
    store = HistoryStore(directory)
    now = datetime.now(UTC)
    for days_ago in range(6, -1, -1):
        for hour, asset in enumerate(seed_server.ASSETS):
            at = now - timedelta(days=days_ago, hours=len(seed_server.ASSETS) - hour)
            for plugin in seed_server._plugins_of(asset):
                result = seed_server._result(asset, plugin, days_ago, at)
                store.save(result, asset.name, uploaded=True)


def _window(work: Path) -> MainWindow:
    settings = QSettings(str(work / "settings.ini"), QSettings.Format.IniFormat)
    # Relative to the repository (the current folder during the capture), so the page shows
    # "plugins" and not a folder of this machine.
    settings.setValue("plugins_dir", PLUGINS_DIR.name)
    settings.setValue("theme", "dark")
    window = MainWindow(settings=settings, config_dir=work / "config")
    window.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)  # rendered, never displayed
    window.resize(WIDTH, HEIGHT)
    model = window.assets_model
    model.assets, model.message, model.loaded = _assets(), None, True
    model.changed.emit()
    window.show()
    return window


def _go(window: MainWindow, page: str) -> None:
    nav = window.findChild(NavList)
    if nav is None:
        raise RuntimeError("the main window has no navigation list")
    nav.setCurrentRow(list(window.pages).index(page))


def _catalog(window: MainWindow) -> None:
    table = window.catalog_page.table
    for row in range(table.rowCount()):
        cell = table.item(row, 0)
        if cell is not None and cell.text() == CATALOG_PLUGIN:
            table.selectRow(row)
            return
    raise RuntimeError(f"{CATALOG_PLUGIN} is not in the catalog")


def _consent_over(window: MainWindow, app: QApplication) -> QPixmap:
    """The Executar page with the consent a community cloud plugin asks for, drawn on top."""
    page = window.run_page
    page.plugin_combo.setCurrentIndex(
        page.plugin_combo.findText(CATALOG_PLUGIN, Qt.MatchFlag.MatchStartsWith)
    )
    page.asset_combo.setCurrentIndex(
        page.asset_combo.findText(f"{CLOUD_ASSET} (", Qt.MatchFlag.MatchStartsWith)
    )
    entry = next(e for e in window.catalog_model.entries if e.manifest.id == CATALOG_PLUGIN)
    community: CatalogEntry = replace(entry, trust=Trust.community)
    kind = next(a.asset_type for a in window.assets_model.assets if a.name == CLOUD_ASSET)
    dialog = CloudConsentDialog(community, ["aws_session"], kind, window)
    dialog.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
    dialog.show()
    _settle(app)
    picture = window.grab()
    painter = QPainter(picture)
    painter.fillRect(picture.rect(), QColor(0, 0, 0, 120))
    shot = dialog.grab()
    painter.drawPixmap((picture.width() - shot.width()) // 2,
                       (picture.height() - shot.height()) // 3, shot)  # fmt: skip
    painter.end()
    dialog.reject()
    return picture


def capture(out: Path) -> list[Path]:
    """Build the app on fictitious data and save its pages in ``out``; the files written."""
    app = QApplication.instance() or QApplication([sys.argv[0]])
    if not isinstance(app, QApplication):
        raise RuntimeError("a QApplication is needed to render the pages")
    out = out.resolve()
    with (
        tempfile.TemporaryDirectory(prefix="audidash-desktop-", ignore_cleanup_errors=True) as tmp,
        contextlib.chdir(PLUGINS_DIR.parent),
    ):
        work = Path(tmp)
        _history(work / "config")
        window = _window(work)
        try:
            return _pages(app, window, out)
        finally:
            window.close()


def _pages(app: QApplication, window: MainWindow, out: Path) -> list[Path]:
    written: list[Path] = []

    def save(name: str, picture: QPixmap | None = None) -> None:
        _settle(app)
        target = out / name
        (picture or window.grab()).save(str(target), "PNG")
        written.append(target)

    _go(window, "catalog")
    _catalog(window)
    save("desktop-catalog.png")
    _go(window, "run")
    _settle(app)
    save("desktop-cloud-consent.png", _consent_over(window, app))
    _go(window, "results")
    results = window.results_page
    for row in range(results.runs_table.rowCount()):
        cell = results.runs_table.item(row, 0)
        if cell is not None and cell.text().startswith("linux-accounts-sudoers"):
            results.runs_table.selectRow(row)
            break
    _settle(app)
    results.findings_table.selectRow(0)
    save("desktop-results.png")
    return written


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Regenerate the desktop app screenshots.")
    parser.add_argument("--out", type=Path, default=Path("docs/img"))
    args = parser.parse_args(sys.argv[1:] if argv is None else argv)
    args.out.mkdir(parents=True, exist_ok=True)
    for path in capture(args.out):
        print(f"wrote {path} ({path.stat().st_size // 1024} KiB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
