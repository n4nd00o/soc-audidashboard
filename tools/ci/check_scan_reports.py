"""Fail CI on DAST findings: OWASP ZAP alerts of medium risk or more, testssl MEDIUM or worse.

    python tools/ci/check_scan_reports.py --zap zap.json --testssl testssl.json

An entry of ``security/dast-allowlist.toml`` (ZAP plugin id or testssl id) silences one kind of
finding; each needs a reason anyone can check. A ZAP entry with ``path`` and ``params`` covers only
those parameters of that exact path: the same rule still fails CI anywhere else.
"""

from __future__ import annotations

import argparse
import json
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
ZAP_FAIL_RISK = 2  # 0 info, 1 low, 2 medium, 3 high
TESTSSL_FAIL = frozenset({"MEDIUM", "HIGH", "CRITICAL", "FATAL"})  # FATAL: the scan broke


@dataclass(frozen=True)
class Allowlist:
    zap: frozenset[str]
    testssl: frozenset[str]
    zap_scoped: frozenset[tuple[str, str, str]] = frozenset()  # plugin id, path, parameter


def load_allowlist(path: Path) -> Allowlist:
    data = tomllib.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    for kind, key in (("zap", "pluginid"), ("testssl", "id")):
        for entry in data.get(kind, []):
            if not str(entry.get("reason", "")).strip():
                raise ValueError(f"{kind} {entry.get(key)}: a reason is required")
    zap = data.get("zap", [])
    return Allowlist(
        zap=frozenset(str(e["pluginid"]) for e in zap if "path" not in e),
        zap_scoped=frozenset(
            (str(e["pluginid"]), str(e["path"]), str(param))
            for e in zap
            if "path" in e
            for param in e["params"]
        ),
        testssl=frozenset(str(e["id"]) for e in data.get("testssl", [])),
    )


def _uncovered(alert: dict[str, Any], pid: str, allow: Allowlist) -> list[dict[str, Any]]:
    """Instances no scoped entry covers; everything when the report left some instances out."""
    instances: list[dict[str, Any]] = alert.get("instances", [])
    if int(alert.get("count") or 0) > len(instances):
        return instances
    return [
        i
        for i in instances
        if (pid, urlsplit(i.get("uri", "")).path, i.get("param", "")) not in allow.zap_scoped
    ]


def _zap(report: Path, allow: Allowlist) -> list[str]:
    sites = json.loads(report.read_text(encoding="utf-8")).get("site", [])
    if not sites:
        return ["ZAP report has no site: the scan did not run"]
    problems = []
    for site in sites:
        for alert in site.get("alerts", []):
            pid, risk = str(alert.get("pluginid")), int(alert.get("riskcode", 0))
            if risk < ZAP_FAIL_RISK or pid in allow.zap:
                continue
            instances = _uncovered(alert, pid, allow)
            if not instances and alert.get("instances"):
                continue
            uri = next((i.get("uri", "") for i in instances), "")
            problems.append(f"ZAP {pid} {alert.get('alert')} (risk {risk}): {uri}")
            for instance in instances[:5]:  # enough detail to fix or justify
                detail = " | ".join(
                    f"{key}={str(instance.get(key, ''))[:120]}"
                    for key in ("method", "uri", "param", "evidence", "otherinfo")
                    if instance.get(key)
                )
                print(f"dast:   {pid} {detail}", file=sys.stderr)
    return problems


def _testssl(report: Path, allow: Allowlist) -> list[str]:
    entries = json.loads(report.read_text(encoding="utf-8"))
    if isinstance(entries, dict):  # --jsonfile-pretty layout
        entries = [f for scan in entries.get("scanResult", []) for v in scan.values()
                   if isinstance(v, list) for f in v]  # fmt: skip
    if not entries:
        return ["testssl report is empty: the scan did not run"]
    return [
        f"testssl {e.get('id')} ({e.get('severity')}): {e.get('finding')}"
        for e in entries
        if str(e.get("severity", "")).upper() in TESTSSL_FAIL
        and str(e.get("id")) not in allow.testssl
    ]


def problems(zap: Path, testssl: Path, allow: Allowlist) -> list[str]:
    return [*_zap(zap, allow), *_testssl(testssl, allow)]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Gate DAST reports.")
    parser.add_argument("--zap", type=Path, required=True)
    parser.add_argument("--testssl", type=Path, required=True)
    parser.add_argument("--allowlist", type=Path, default=ROOT / "security" / "dast-allowlist.toml")
    args = parser.parse_args(argv)
    found = problems(args.zap, args.testssl, load_allowlist(args.allowlist))
    for problem in found:
        print(f"dast: {problem}", file=sys.stderr)
    print(f"dast: {len(found)} findings at medium risk or above")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
