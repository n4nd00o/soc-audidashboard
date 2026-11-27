"""Dashboard-matching dark/light theme.

Color values are copied from the server dashboard stylesheet
``packages/audidash-server/src/audidash_server/static/css/app.css`` (the source of truth);
``tests/test_theme.py`` fails if they drift.
"""

from dataclasses import dataclass, fields
from importlib import resources
from typing import Literal

from PySide6.QtWidgets import QApplication

ThemeMode = Literal["dark", "light"]
THEME_MODES: tuple[ThemeMode, ...] = ("dark", "light")


@dataclass(frozen=True)
class ThemeTokens:
    """Color tokens of one theme (hex strings)."""

    bg: str
    surface: str
    surface_2: str
    border: str
    text: str
    muted: str
    accent: str
    accent_strong: str
    on_accent: str
    error_bg: str
    error_text: str
    error_border: str
    band_low: str
    band_moderate: str
    band_high: str
    band_critical: str
    sev_info: str
    sev_low: str
    sev_medium: str
    sev_high: str
    sev_critical: str

    @classmethod
    def for_mode(cls, mode: ThemeMode) -> "ThemeTokens":
        if mode == "dark":
            return _DARK
        if mode == "light":
            return _LIGHT
        raise ValueError(f"unknown theme mode: {mode!r}")


# From app.css ":root" (dark, default).
_DARK = ThemeTokens(
    bg="#0f141a",
    surface="#171e26",
    surface_2="#1f2832",
    border="#2d3844",
    text="#e6ebf0",
    muted="#9aa7b4",
    accent="#4da3ff",
    accent_strong="#2f86e6",
    on_accent="#06121f",
    error_bg="#3a1a18",
    error_text="#ffb4ab",
    error_border="#f2564b",
    band_low="#3fb950",
    band_moderate="#e3b341",
    band_high="#f0883e",
    band_critical="#f85149",
    sev_info="#8b98a5",
    sev_low="#58a6ff",
    sev_medium="#e3b341",
    sev_high="#f0883e",
    sev_critical="#f85149",
)

# From app.css ':root[data-theme="light"]'.
_LIGHT = ThemeTokens(
    bg="#f4f6f8",
    surface="#ffffff",
    surface_2="#eef1f4",
    border="#d0d7de",
    text="#1d2329",
    muted="#57606a",
    accent="#0b5cad",
    accent_strong="#084a8c",
    on_accent="#ffffff",
    error_bg="#fdecea",
    error_text="#7a1a12",
    error_border="#b42318",
    band_low="#1a7f37",
    band_moderate="#8a6500",
    band_high="#b35900",
    band_critical="#b42318",
    sev_info="#57606a",
    sev_low="#0b5cad",
    sev_medium="#8a6500",
    sev_high="#b35900",
    sev_critical="#b42318",
)


def load_stylesheet(mode: ThemeMode) -> str:
    """Return the QSS for ``mode`` with ``@token`` placeholders substituted."""
    tokens = ThemeTokens.for_mode(mode)
    qss = (
        resources.files("audidash_desktop.resources")
        .joinpath(f"theme_{mode}.qss")
        .read_text(encoding="utf-8")
    )
    # Longest names first so "@surface_2" is not clobbered by "@surface".
    for name in sorted((f.name for f in fields(tokens)), key=len, reverse=True):
        qss = qss.replace(f"@{name}", getattr(tokens, name))
    return qss


def apply_theme(app: QApplication, mode: ThemeMode) -> None:
    app.setStyleSheet(load_stylesheet(mode))
