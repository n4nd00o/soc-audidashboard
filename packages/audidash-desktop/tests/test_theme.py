import dataclasses
from pathlib import Path

import pytest
from audidash_desktop.theme import ThemeTokens, apply_theme
from PySide6.QtWidgets import QApplication

CSS = (
    Path(__file__).parents[2] / "audidash-server/src/audidash_server/static/css/app.css"
).read_text(encoding="utf-8")


def _tokens_from_css(selector_start: str) -> dict[str, str]:
    block = CSS.split(selector_start, 1)[1].split("}", 1)[0]
    out: dict[str, str] = {}
    for line in block.splitlines():
        line = line.strip()
        if line.startswith("--"):
            name, value = line.rstrip(";").split(":", 1)
            out[name.strip()[2:]] = value.strip()
    return out


@pytest.mark.parametrize(
    ("mode", "selector"), [("dark", ":root {"), ("light", ':root[data-theme="light"] {')]
)
def test_tokens_match_dashboard_css(mode: str, selector: str) -> None:
    css = _tokens_from_css(selector)
    tokens = ThemeTokens.for_mode(mode)  # type: ignore[arg-type]
    for field in dataclasses.fields(tokens):
        assert getattr(tokens, field.name) == css[field.name.replace("_", "-")], field.name


def test_unknown_mode_rejected() -> None:
    with pytest.raises(ValueError):
        ThemeTokens.for_mode("sepia")  # type: ignore[arg-type]


def test_apply_theme_sets_stylesheet(qtbot: object) -> None:
    app = QApplication.instance()
    assert isinstance(app, QApplication)
    apply_theme(app, "dark")
    dark = ThemeTokens.for_mode("dark")
    assert dark.bg in app.styleSheet()
    apply_theme(app, "light")
    assert ThemeTokens.for_mode("light").bg in app.styleSheet()
    assert dark.bg not in app.styleSheet()
