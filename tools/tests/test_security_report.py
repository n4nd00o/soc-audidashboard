"""tools/security_report.py: a release only ships with green security checks, and says so."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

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


def _run(file: str, conclusion: str | None = "success", **extra: str) -> dict[str, Any]:
    return {
        "path": f".github/workflows/{file}",
        "conclusion": conclusion,
        "event": "push",
        "head_sha": SHA,
        "created_at": "2026-12-22T10:00:00Z",
        "html_url": f"https://example.test/{file}",
        **extra,
    }


def _green(tool: ModuleType) -> list[dict[str, Any]]:
    return [_run(file) for file in tool.CHECKS]


def test_all_green_checks_pass() -> None:
    tool = _tool()
    assert tool.failures(_green(tool), SHA) == {}


@pytest.mark.parametrize("conclusion", ["failure", "cancelled", None, "skipped"])
def test_a_check_that_did_not_succeed_blocks(conclusion: str | None) -> None:
    tool = _tool()
    runs = [r for r in _green(tool) if not r["path"].endswith("code-scanning.yml")]
    runs.append(_run("code-scanning.yml", conclusion))
    assert list(tool.failures(runs, SHA)) == ["Code scanning"]


def test_a_missing_check_or_one_of_another_commit_blocks() -> None:
    tool = _tool()
    first, *rest = _green(tool)
    assert tool.failures(rest, SHA)
    assert tool.failures([{**first, "head_sha": "b" * 40}, *rest], SHA)
    assert tool.failures([{**first, "event": "pull_request"}, *rest], SHA)
    assert tool.failures([{**first, "path": ".github/workflows/other.yml"}, *rest], SHA)


def test_only_the_newest_run_of_a_check_counts() -> None:
    tool = _tool()
    old = _run("ci.yml", "failure", created_at="2026-12-21T10:00:00Z")
    assert tool.failures([old, *_green(tool)], SHA) == {}
    new = _run("ci.yml", "failure", created_at="2026-12-23T10:00:00Z")
    assert tool.failures([new, *_green(tool)], SHA)


def test_a_green_schedule_never_hides_a_failed_push() -> None:
    tool = _tool()
    late = {"event": "schedule", "created_at": "2026-12-24T10:00:00Z"}
    runs = [r for r in _green(tool) if not r["path"].endswith("codeql.yml")]
    runs += [_run("codeql.yml", "failure"), _run("codeql.yml", **late)]
    assert tool.failures(runs, SHA)
    assert tool.failures([*_green(tool), _run("codeql.yml", "failure", **late)], SHA)


@pytest.mark.parametrize(("conclusion", "code"), [("success", 0), ("failure", 1), (None, 2)])
def test_the_gate_tells_failed_from_still_running(
    tmp_path: Path, conclusion: str | None, code: int
) -> None:
    tool = _tool()
    runs = tmp_path / "runs.json"
    data = [r for r in _green(tool) if not r["path"].endswith("ci.yml")]
    runs.write_text(json.dumps([*data, _run("ci.yml", conclusion)]), encoding="utf-8")
    assert tool.main(["--commit", SHA, "--runs", str(runs)]) == code


def test_the_report_lists_checks_exceptions_and_gaps(tmp_path: Path) -> None:
    tool = _tool()
    runs, sbom, out = tmp_path / "runs.json", tmp_path / "sbom.json", tmp_path / "report.md"
    runs.write_text(json.dumps(_green(tool)), encoding="utf-8")
    sbom.write_text(json.dumps({"components": [{}, {}, {}]}), encoding="utf-8")
    args = ["--tag", "v9.9.9", "--commit", SHA, "--runs", str(runs), "--sbom", str(sbom)]
    assert tool.main([*args, "--out", str(out)]) == 0
    text = out.read_text(encoding="utf-8")
    for expected in ("v9.9.9", SHA, "3 componentes", "pypsrp", "40018", "cert_revocation",
                     "V6.4.2", "não é uma auditoria"):  # fmt: skip
        assert expected in text


def test_no_report_is_written_when_a_check_failed(tmp_path: Path) -> None:
    tool = _tool()
    runs, sbom, out = tmp_path / "runs.json", tmp_path / "sbom.json", tmp_path / "report.md"
    runs.write_text("[]", encoding="utf-8")
    sbom.write_text(json.dumps({"components": []}), encoding="utf-8")
    args = ["--tag", "v9", "--commit", SHA, "--runs", str(runs), "--sbom", str(sbom)]
    assert tool.main([*args, "--out", str(out)]) != 0
    assert not out.exists()


def test_the_release_workflow_attaches_and_signs_the_report() -> None:
    text = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    jobs = yaml.safe_load(text)["jobs"]
    assert jobs["gate"]["permissions"] == {"contents": "read", "actions": "read"}
    assert "tools/security_report.py" in str(jobs["gate"]["steps"])
    assert "gate" in jobs["image"]["needs"]  # nothing is published before the gate
    assert {"build", "image", "gate"} <= set(jobs["publish"]["needs"])
    assert text.count("artifacts/security-report.md") >= 2  # written and attested
    checksums = text.split("sha256sum audidash-desktop", 1)[1].split("SHA256SUMS.txt", 1)[0]
    assert "security-report.md" in checksums
