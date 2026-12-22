"""tools/security_report.py: a release only ships with green security checks, and says so."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
SHA = "a" * 40


def _tool() -> ModuleType:
    sys.path.insert(0, str(ROOT / "tools"))
    spec = importlib.util.spec_from_file_location("sec_report", ROOT / "tools/security_report.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["sec_report"] = module
    spec.loader.exec_module(module)
    return module


def _run(name: str, conclusion: str = "success", **extra: str) -> dict[str, Any]:
    return {
        "workflowName": name,
        "conclusion": conclusion,
        "event": "push",
        "headSha": SHA,
        "createdAt": "2026-12-22T10:00:00Z",
        "url": f"https://example.test/{name}",
        **extra,
    }


def _green(tool: ModuleType) -> list[dict[str, Any]]:
    return [_run(name) for name in tool.CHECKS]


def test_all_green_checks_pass() -> None:
    tool = _tool()
    assert tool.failures(_green(tool), SHA) == []


@pytest.mark.parametrize("conclusion", ["failure", "cancelled", "", "skipped"])
def test_a_check_that_did_not_succeed_blocks(conclusion: str) -> None:
    tool = _tool()
    runs = [r for r in _green(tool) if r["workflowName"] != "Code scanning"]
    runs.append(_run("Code scanning", conclusion))
    (problem,) = tool.failures(runs, SHA)
    assert problem.startswith("Code scanning")


def test_a_missing_check_or_one_of_another_commit_blocks() -> None:
    tool = _tool()
    runs = _green(tool)
    assert tool.failures(runs[1:], SHA)
    assert tool.failures([{**runs[0], "headSha": "b" * 40}, *runs[1:]], SHA)
    assert tool.failures([{**runs[0], "event": "pull_request"}, *runs[1:]], SHA)


def test_only_the_newest_run_of_a_check_counts() -> None:
    tool = _tool()
    old = _run("CI", "failure", createdAt="2026-12-21T10:00:00Z")
    assert tool.failures([old, *_green(tool)], SHA) == []
    new = _run("CI", "failure", createdAt="2026-12-23T10:00:00Z")
    assert tool.failures([new, *_green(tool)], SHA)


def test_the_report_lists_checks_exceptions_and_gaps(tmp_path: Path) -> None:
    tool = _tool()
    runs, sbom, out = tmp_path / "runs.json", tmp_path / "sbom.json", tmp_path / "report.md"
    runs.write_text(json.dumps(_green(tool)), encoding="utf-8")
    sbom.write_text(json.dumps({"components": [{}, {}, {}]}), encoding="utf-8")
    args = ["--tag", "v9.9.9", "--commit", SHA, "--runs", str(runs), "--sbom", str(sbom)]
    assert tool.main([*args, "--out", str(out)]) == 0
    text = out.read_text(encoding="utf-8")
    for expected in ("v9.9.9", SHA, "3 componentes", "pypsrp", "40018", "cert_revocation",
                     "V2.1.5", "não é uma auditoria"):  # fmt: skip
        assert expected in text


def test_no_report_is_written_when_a_check_failed(tmp_path: Path) -> None:
    tool = _tool()
    runs, sbom, out = tmp_path / "runs.json", tmp_path / "sbom.json", tmp_path / "report.md"
    runs.write_text("[]", encoding="utf-8")
    sbom.write_text(json.dumps({"components": []}), encoding="utf-8")
    args = ["--tag", "v9", "--commit", SHA, "--runs", str(runs), "--sbom", str(sbom)]
    assert tool.main([*args, "--out", str(out)]) == 1
    assert not out.exists()


def test_the_release_workflow_attaches_and_signs_the_report() -> None:
    text = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "tools/security_report.py" in text and "actions: read" in text
    assert text.count("artifacts/security-report.md") >= 2  # written and attested
    checksums = text.split("sha256sum audidash-desktop", 1)[1].split("SHA256SUMS.txt", 1)[0]
    assert "security-report.md" in checksums
