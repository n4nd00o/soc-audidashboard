"""Security report attached to every release; the release stops if a security check is not green.

    gh run list --commit <sha> --limit 100 \\
      --json workflowName,conclusion,event,headSha,createdAt,url > runs.json
    python tools/security_report.py --tag v1 --commit <sha> --runs runs.json --sbom sbom.json \\
      --out security-report.md
"""

from __future__ import annotations

import argparse
import json
import sys
import tomllib
from collections import Counter
from pathlib import Path
from typing import Any

import asvs_report

ROOT = Path(__file__).resolve().parents[1]
CHECKS = {
    "CI": "testes, tipos, Bandit, pip-audit, instalação do zero",
    "Code scanning": "Semgrep, hadolint, OWASP ZAP autenticado, testssl",
    "CodeQL": "análise de código do GitHub",
    "Gitleaks": "segredos no código e no histórico",
    "Supply chain": "OSV-Scanner, Trivy, licenças e saúde das dependências",
}
EVENTS = {"push", "schedule"}  # runs on main; a pull request run tests another merge


def latest(runs: list[dict[str, Any]], commit: str) -> dict[str, dict[str, Any]]:
    mine = [r for r in runs if r["headSha"] == commit and r["event"] in EVENTS]
    return {r["workflowName"]: r for r in sorted(mine, key=lambda r: str(r["createdAt"]))}


def failures(runs: list[dict[str, Any]], commit: str) -> list[str]:
    found = latest(runs, commit)
    return [
        f"{name}: {(found[name]['conclusion'] or 'not finished') if name in found else 'no run'}"
        for name in CHECKS
        if name not in found or found[name]["conclusion"] != "success"
    ]


def _toml(name: str) -> dict[str, Any]:
    return tomllib.loads((ROOT / "security" / name).read_text(encoding="utf-8"))


def _exceptions() -> list[str]:
    lines = ["## Exceções aceitas", "", "### Dependências", ""]
    for name, entry in _toml("dependency-policy.toml")["exceptions"].items():
        waived = ", ".join(entry["waives"])
        lines.append(f"- **{name}** ({waived}; rever até {entry['until']}): {entry['reason']}")
    lines += ["", "### Ataque automatizado", ""]
    dast = _toml("dast-allowlist.toml")
    for tool, key in (("zap", "pluginid"), ("testssl", "id")):
        for entry in dast.get(tool, []):
            scope = f" só em `{entry['path']}`" if "path" in entry else ""
            lines.append(f"- **{tool} {entry[key]}**{scope}: {entry['reason']}")
    return lines


def render(tag: str, commit: str, runs: list[dict[str, Any]], components: int) -> str:
    found, items = latest(runs, commit), asvs_report.load()
    count = Counter(item.status for item in items.values())
    lines = [
        f"# Relatório de segurança, {tag}",
        "",
        f"Commit `{commit}`. Gerado e assinado pelo workflow de release.",
        "",
        "> É o resultado de verificações automáticas e de uma autoavaliação: **não é uma auditoria",
        "> de terceiros** nem garantia de ausência de falhas. *EN: automated checks and a",
        "> self-assessment, not a third-party audit.*",
        "",
        "## Verificações deste commit",
        "",
        "| Verificação | O que cobre | Resultado |",
        "|---|---|---|",
    ]
    lines += [f"| {n} | {what} | [passou]({found[n]['url']}) |" for n, what in CHECKS.items()]
    lines += ["", f"Inventário (SBOM) Python: {components} componentes.", "", *_exceptions()]
    lines += ["", "## OWASP ASVS 4.0.3, nível 2", ""]
    lines += [f"- {label}: {count[status]}" for status, label in asvs_report.STATUS.items()]
    lines += ["", "### O que falta", ""]
    lines += [f"- **V{k}** {i.topic}: {i.note}" for k, i in items.items() if i.status == "gap"]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write the security report of a release.")
    parser.add_argument("--tag", required=True)
    parser.add_argument("--commit", required=True)
    for name in ("--runs", "--sbom", "--out"):
        parser.add_argument(name, type=Path, required=True)
    args = parser.parse_args(argv)
    runs = json.loads(args.runs.read_text(encoding="utf-8"))
    problems = failures(runs, args.commit)
    if problems:
        print("security report: checks not green on this commit:", file=sys.stderr)
        for problem in problems:
            print(f"  {problem}", file=sys.stderr)
        return 1
    components = len(json.loads(args.sbom.read_text(encoding="utf-8"))["components"])
    args.out.write_bytes(render(args.tag, args.commit, runs, components).encode("utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
