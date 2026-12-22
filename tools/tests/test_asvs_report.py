"""tools/asvs_report.py: the ASVS level 2 checklist is complete and its evidence exists."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("asvs_report", ROOT / "tools/asvs_report.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["asvs_report"] = module
    spec.loader.exec_module(module)
    return module


def test_every_level_2_requirement_is_answered_with_evidence_that_exists() -> None:
    tool = _tool()
    assert tool.problems(tool.load(), tool.level2_ids(), ROOT) == []


def test_the_published_page_matches_the_data() -> None:
    tool = _tool()
    page = (ROOT / "docs" / "security" / "asvs.md").read_text(encoding="utf-8")
    assert page == tool.render(tool.load())


@pytest.mark.parametrize(
    ("row", "expected"),
    [
        (["ok", "Topic", "", ""], "needs evidence"),
        (["gap", "Topic", "", ""], "needs a note"),
        (["maybe", "Topic", "SECURITY.md", ""], "unknown status"),
        (["ok", "Topic", "no/such/file.py", ""], "missing file"),
        (["ok", "Topic", "SECURITY.md::no such heading", ""], "not found in"),
        (["ok", "Topic", "tools/asvs_report.py::def level2", ""], "not found in"),
        (["ok", "Topic", "../outside.txt", ""], "missing file"),
        (["ok", "Topic", "tools", ""], "missing file"),
        (["ok", "To\npic", "SECURITY.md", ""], "one line"),
    ],
)
def test_weak_answers_are_refused(row: list[str], expected: str) -> None:
    tool = _tool()
    (problem,) = tool.problems({"1.1.1": tool.Item(*row)}, ["1.1.1"], ROOT)
    assert expected in problem


def test_missing_and_unknown_requirements_are_reported() -> None:
    tool = _tool()
    item = tool.Item("ok", "Topic", "SECURITY.md", "")
    found = tool.problems({"9.9.9": item}, ["1.1.1"], ROOT)
    assert found == ["1.1.1: not answered", "9.9.9: not a level 2 requirement"]
