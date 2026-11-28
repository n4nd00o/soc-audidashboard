"""Main window: left navigation + stacked pages."""

from pathlib import Path

from PySide6.QtCore import QSettings, Signal
from PySide6.QtGui import QAction, QCloseEvent
from PySide6.QtWidgets import (
    QApplication,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from audidash_desktop.assets_model import AssetsModel
from audidash_desktop.catalog_model import CatalogModel
from audidash_desktop.pages.account import AccountPage
from audidash_desktop.pages.catalog import CatalogPage
from audidash_desktop.pages.results import ResultsPage
from audidash_desktop.pages.run import RunPage
from audidash_desktop.pages.settings import SettingsPanel
from audidash_desktop.pages.targets import TargetsPage
from audidash_desktop.theme import THEME_MODES, ThemeMode, apply_theme
from audidash_desktop.widgets.nav import NavList
from audidash_desktop.workers import shutdown_workers

SETTINGS_ORG = "SOC AudiDashboard"
SETTINGS_APP = "desktop"
THEME_KEY = "theme"
DEFAULT_THEME: ThemeMode = "dark"

# (key, PT-BR label) in navigation order.
PAGE_DEFS: tuple[tuple[str, str], ...] = (
    ("catalog", "Catálogo"),
    ("targets", "Alvos"),
    ("run", "Executar"),
    ("results", "Resultados"),
    ("account", "Conta"),
)


def _placeholder(title: str) -> QWidget:
    page = QWidget()
    layout = QVBoxLayout(page)
    label = QLabel(title)
    label.setObjectName("pageTitle")
    layout.addWidget(label)
    layout.addStretch(1)
    return page


class MainWindow(QMainWindow):
    verified_synced = Signal()

    def __init__(self, settings: QSettings | None = None, config_dir: Path | None = None) -> None:
        super().__init__()
        self._settings = settings if settings is not None else QSettings(SETTINGS_ORG, SETTINGS_APP)
        self.setWindowTitle("SOC AudiDashboard")
        self.resize(1000, 640)

        # One catalog and one asset list, shared so Catálogo/Executar and Alvos/Executar agree.
        self.catalog_model = CatalogModel(self._settings, self, config_dir=config_dir)
        self.assets_model = AssetsModel(config_dir, parent=self)
        self.catalog_page = CatalogPage(self._settings, model=self.catalog_model)
        self.targets_page = TargetsPage(self.assets_model)
        self.run_page = RunPage(
            self.catalog_model, self.assets_model, directory=config_dir, settings=self._settings
        )
        self.results_page = ResultsPage(self.assets_model, directory=config_dir)
        self.run_page.run_finished.connect(self.results_page.on_run_finished)
        self.run_page.uploaded.connect(self.results_page.on_run_uploaded)
        self.run_page.upload_started.connect(self.results_page.on_upload_started)
        self.run_page.upload_failed.connect(self.results_page.on_upload_failed)
        self.account_page = AccountPage(config_dir)
        self.settings_panel = SettingsPanel(self._settings, self.catalog_model)
        self.settings_panel.theme_changed.connect(self._set_theme_mode)
        self.account_page.add_section("Configurações", self.settings_panel)
        self.account_page.synced.connect(self.verified_synced)
        self.verified_synced.connect(self.catalog_model.reload)
        self.catalog_model.reload()
        real_pages: dict[str, QWidget] = {
            "catalog": self.catalog_page,
            "targets": self.targets_page,
            "run": self.run_page,
            "results": self.results_page,
            "account": self.account_page,
        }
        self.pages: dict[str, QWidget] = {
            key: real_pages.get(key) or _placeholder(label) for key, label in PAGE_DEFS
        }
        self._stack = QStackedWidget()
        for page in self.pages.values():
            self._stack.addWidget(page)
        self._nav = NavList([label for _, label in PAGE_DEFS])
        self._nav.currentRowChanged.connect(self._stack.setCurrentIndex)
        self._nav.setCurrentRow(0)

        central = QWidget()
        row = QHBoxLayout(central)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(0)
        row.addWidget(self._nav)
        row.addWidget(self._stack, 1)
        self.setCentralWidget(central)

        self._theme_action = QAction(self)
        self._theme_action.triggered.connect(self.toggle_theme)
        toolbar = self.addToolBar("Principal")
        toolbar.setMovable(False)
        toolbar.addAction(self._theme_action)

        self.theme_mode: ThemeMode = self._load_theme()
        self._refresh_theme()

    def _load_theme(self) -> ThemeMode:
        stored = self._settings.value(THEME_KEY, DEFAULT_THEME)
        for mode in THEME_MODES:
            if stored == mode:
                return mode
        return DEFAULT_THEME

    def toggle_theme(self) -> None:
        self._set_theme_mode("light" if self.theme_mode == "dark" else "dark")

    def _set_theme_mode(self, mode: str) -> None:
        if mode not in THEME_MODES:
            return
        self.theme_mode = "light" if mode == "light" else "dark"
        self._settings.setValue(THEME_KEY, self.theme_mode)
        self._settings.sync()
        self._refresh_theme()

    def _refresh_theme(self) -> None:
        # The action offers the *other* theme.
        self._theme_action.setText("Tema claro" if self.theme_mode == "dark" else "Tema escuro")
        self.settings_panel.set_theme_display(self.theme_mode)
        app = QApplication.instance()
        if isinstance(app, QApplication):
            apply_theme(app, self.theme_mode)
        self.catalog_page.set_theme(self.theme_mode)
        self.run_page.set_theme(self.theme_mode)
        self.results_page.set_theme(self.theme_mode)

    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802 - Qt override
        self.run_page.shutdown()
        shutdown_workers(extra=self.run_page.stuck_workers())
        super().closeEvent(event)
