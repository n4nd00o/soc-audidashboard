"""security/threats.toml: every threat of the model has a test that attacks it, or a reason."""

from __future__ import annotations

import importlib.util
import re
import tomllib
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[2]
MODEL = ROOT / "docs" / "security" / "threat-model.md"
DATA = ROOT / "security" / "threats.toml"


def _asvs() -> ModuleType:
    spec = importlib.util.spec_from_file_location("asvs_for_threats", ROOT / "tools/asvs_report.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _threats(model: str) -> list[str]:
    """First column of every threat table of the model."""
    section = model.split("\n## Ameaças por categoria", 1)[1].split("\n## ", 1)[0]
    cells = re.findall(r"^\| ([^|]+?) \|", section, flags=re.MULTILINE)
    return [cell for cell in cells if cell != "Ameaça"]


def _problems(threats: dict[str, list[str]], short: dict[str, str]) -> list[str]:
    asvs = _asvs()
    found = []
    for name, (evidence, note) in threats.items():
        parts = [part.strip() for part in evidence.split(";") if part.strip()]
        full = [
            f"{short.get(p.split('/')[0], p.split('/')[0])}/{p.split('/', 1)[1]}" for p in parts
        ]
        item = asvs.Item("ok" if full else "gap", name, "; ".join(full), note)
        found += asvs._item_problems(name, item, ROOT)
    return found


def test_every_threat_is_answered_and_its_tests_exist() -> None:
    data = tomllib.loads(DATA.read_text(encoding="utf-8"))
    expected = _threats(MODEL.read_text(encoding="utf-8"))
    assert len(expected) > 20  # the tables were found
    assert sorted(data["threats"]) == sorted(expected)
    assert _problems(data["threats"], data["aliases"]) == []


@pytest.mark.parametrize(
    ("answer", "expected"),
    [
        (["", ""], "needs a note"),
        (["tools/tests/test_asvs_report.py::test_that_was_renamed", ""], "not found in"),
        (["tools/no_such_test.py", ""], "missing file"),
    ],
)
def test_a_weak_answer_is_refused(answer: list[str], expected: str) -> None:
    (problem,) = _problems({"Ameaça": answer}, {})
    assert expected in problem
