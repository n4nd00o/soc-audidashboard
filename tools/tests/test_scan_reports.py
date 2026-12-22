"""tools/ci/check_scan_reports.py and tools/ci/dast_login.py (DAST in CI)."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parents[2]


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / "ci" / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


ZAP = {"site": [{"@name": "https://localhost:8443", "alerts": [
    {"pluginid": "10020", "alert": "Missing Anti-clickjacking Header", "riskcode": "2",
     "instances": [{"uri": "https://localhost:8443/x"}]},
    {"pluginid": "10049", "alert": "Storable and Cacheable Content", "riskcode": "0",
     "instances": [{"uri": "https://localhost:8443/"}]},
    {"pluginid": "90004", "alert": "Insufficient Site Isolation", "riskcode": "1",
     "instances": [{"uri": "https://localhost:8443/"}]},
]}]}  # fmt: skip
TESTSSL = [
    {"id": "TLS1", "severity": "OK", "finding": "not offered"},
    {"id": "BEAST", "severity": "LOW", "finding": "no CBC"},
    {"id": "cipherlist_3DES", "severity": "HIGH", "finding": "offered"},
]


def _files(tmp_path: Path, allow: str = "") -> tuple[Path, Path, Path]:
    zap, testssl, allowlist = tmp_path / "zap.json", tmp_path / "t.json", tmp_path / "a.toml"
    zap.write_text(json.dumps(ZAP), encoding="utf-8")
    testssl.write_text(json.dumps(TESTSSL), encoding="utf-8")
    allowlist.write_text(allow, encoding="utf-8")
    return zap, testssl, allowlist


def test_medium_zap_alerts_and_medium_testssl_findings_fail(tmp_path: Path) -> None:
    tool = _load("check_scan_reports")
    zap, testssl, allowlist = _files(tmp_path)
    problems = tool.problems(zap, testssl, tool.load_allowlist(allowlist))
    assert problems == [
        "ZAP 10020 Missing Anti-clickjacking Header (risk 2): https://localhost:8443/x",
        "testssl cipherlist_3DES (HIGH): offered",
    ]


def test_an_allowlisted_finding_needs_a_reason(tmp_path: Path) -> None:
    tool = _load("check_scan_reports")
    allow = ('[[zap]]\npluginid = "10020"\nreason = "frame-ancestors none in CSP"\n'
             '[[testssl]]\nid = "cipherlist_3DES"\nreason = "lab only"\n')  # fmt: skip
    zap, testssl, allowlist = _files(tmp_path, allow)
    assert tool.problems(zap, testssl, tool.load_allowlist(allowlist)) == []
    allowlist.write_text('[[zap]]\npluginid = "10020"\nreason = ""\n', encoding="utf-8")
    try:
        tool.load_allowlist(allowlist)
    except ValueError as exc:
        assert "reason" in str(exc)
    else:
        raise AssertionError("an empty reason must be refused")


def test_the_repository_allowlist_is_valid() -> None:
    tool = _load("check_scan_reports")
    tool.load_allowlist(ROOT / "security" / "dast-allowlist.toml")


def test_totp_matches_rfc_6238() -> None:
    login = _load("dast_login")
    import base64

    secret = base64.b32encode(b"12345678901234567890").decode()  # RFC 6238 test key
    assert login.totp(secret, 59) == "287082"
    assert login.totp(secret, 1111111109) == "081804"


def test_an_empty_or_failed_scan_never_passes(tmp_path: Path) -> None:
    tool = _load("check_scan_reports")
    zap, testssl, allowlist = _files(tmp_path)
    allow = tool.load_allowlist(allowlist)
    zap.write_text("{}", encoding="utf-8")
    assert any("ZAP" in p and "no site" in p for p in tool.problems(zap, testssl, allow))
    zap.write_text(json.dumps(ZAP), encoding="utf-8")
    testssl.write_text("[]", encoding="utf-8")
    assert any("testssl" in p and "empty" in p for p in tool.problems(zap, testssl, allow))
    testssl.write_text(json.dumps([{"id": "scanProblem", "severity": "FATAL",
                                    "finding": "no connection"}]), encoding="utf-8")  # fmt: skip
    assert any("scanProblem" in p for p in tool.problems(zap, testssl, allow))


def _scoped(tmp_path: Path, instances: list[dict[str, str]], **extra: str) -> list[str]:
    tool = _load("check_scan_reports")
    alert = {"pluginid": "40018", "alert": "SQL Injection", "riskcode": "3",
             "instances": instances, **extra}  # fmt: skip
    allow = ('[[zap]]\npluginid = "40018"\npath = "/findings"\nparams = ["asset"]\n'
             'reason = "bound, see the test"\n')  # fmt: skip
    zap, testssl, allowlist = _files(tmp_path, allow)
    zap.write_text(json.dumps({"site": [{"alerts": [alert]}]}), encoding="utf-8")
    testssl.write_text(json.dumps(TESTSSL[:1]), encoding="utf-8")
    found: list[str] = tool.problems(zap, testssl, tool.load_allowlist(allowlist))
    return found


def test_a_scoped_entry_covers_only_its_path_and_parameters(tmp_path: Path) -> None:
    known = {"uri": "https://localhost:8443/findings?asset=x", "param": "asset"}
    assert _scoped(tmp_path, [known], count="1") == []
    for other in (
        {"uri": "https://localhost:8443/findings?q=x", "param": "q"},
        {"uri": "https://localhost:8443/users?asset=x", "param": "asset"},
        {"uri": "https://localhost:8443/findings/1?asset=x", "param": "asset"},
    ):
        (problem,) = _scoped(tmp_path, [known, other])
        assert other["uri"] in problem


def test_a_scoped_entry_never_hides_instances_the_report_left_out(tmp_path: Path) -> None:
    known = {"uri": "https://localhost:8443/findings?asset=x", "param": "asset"}
    assert _scoped(tmp_path, [known], count="9")
    assert _scoped(tmp_path, [])
