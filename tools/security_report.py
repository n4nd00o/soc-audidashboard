"""Release gate and security report: nothing is published unless every security check is green.

    gh api --paginate "repos/OWNER/REPO/actions/runs?head_sha=SHA&per_page=100" \\
      --jq '.workflow_runs[] | {path, conclusion, event, head_sha, created_at, html_url}' \\
      | jq -s . > runs.json
    python tools/security_report.py --commit SHA --runs runs.json            # gate only
    python tools/security_report.py --commit SHA --runs runs.json --tag v1 \\
      --sbom sbom.json --out security-report.md                              # gate and report

Exit code: 0 green, 1 a check failed, 2 some check has not finished (or started) yet.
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
    "ci.yml": ("CI", "testes, tipos, Bandit, pip-audit, instalação do zero"),
    "code-scanning.yml": ("Code scanning", "Semgrep, hadolint, OWASP ZAP autenticado, testssl"),
    "codeql.yml": ("CodeQL", "análise de código do GitHub"),
    "gitleaks.yml": ("Gitleaks", "segredos no código e no histórico"),
    "supply-chain.yml": ("Supply chain", "OSV-Scanner, Trivy, licenças e saúde das dependências"),
}
EVENTS = ("push", "schedule")  # runs on main; a pull request run tests another merge
PENDING = "not finished"
Runs = list[dict[str, Any]]


def latest(runs: Runs, commit: str, file: str, event: str) -> dict[str, Any] | None:
    """Newest run of a workflow file (its display name could be reused by another one)."""
    path = f".github/workflows/{file}"
    mine = [
        r
        for r in runs
        if r["head_sha"] == commit and r["event"] == event and r["path"].split("@")[0] == path
    ]
    return max(mine, key=lambda r: str(r["created_at"]), default=None)


def failures(runs: Runs, commit: str) -> dict[str, str]:
    """Check name to problem. A push run is required; a later schedule may only add a failure."""
    found = {}
    for file, (name, _) in CHECKS.items():
        push, schedule = (latest(runs, commit, file, event) for event in EVENTS)
        results = [push["conclusion"] if push else None]
        results += [schedule["conclusion"]] if schedule else []
        bad = [r for r in results if r != "success"]
        if bad:
            found[name] = next((str(r) for r in bad if r), PENDING)
    return found


def _toml(name: str) -> dict[str, Any]:
    return tomllib.loads((ROOT / "security" / name).read_text(encoding="utf-8"))


def _exceptions() -> list[str]:
    lines = ["## Exceções das políticas de dependências e de ataque", "", "### Dependências", ""]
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


def _check_row(runs: Runs, commit: str, file: str) -> str:
    name, covers = CHECKS[file]
    run = latest(runs, commit, file, "push")
    return f"| {name} | {covers} | [passou]({run['html_url'] if run else ''}) |"


def render(tag: str, commit: str, runs: Runs, components: int) -> str:
    items = asvs_report.load()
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
    lines += [_check_row(runs, commit, file) for file in CHECKS]
    lines += ["", f"Inventário (SBOM) Python: {components} componentes.", "", *_exceptions()]
    lines += ["", "## OWASP ASVS 4.0.3, nível 2", ""]
    lines += [f"- {label}: {count[status]}" for status, label in asvs_report.STATUS.items()]
    lines += ["", "### O que falta", ""]
    lines += [f"- **V{k}** {i.topic}: {i.note}" for k, i in items.items() if i.status == "gap"]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write the security report of a release.")
    parser.add_argument("--tag")
    parser.add_argument("--commit", required=True)
    parser.add_argument("--runs", type=Path, required=True)
    parser.add_argument("--sbom", type=Path)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    if args.out and not (args.tag and args.sbom):
        parser.error("--out needs --tag and --sbom")
    runs = json.loads(args.runs.read_text(encoding="utf-8"))
    problems = failures(runs, args.commit)
    if problems:
        print("security report: checks not green on this commit:", file=sys.stderr)
        for name, problem in problems.items():
            print(f"  {name}: {problem}", file=sys.stderr)
        return 2 if set(problems.values()) == {PENDING} else 1
    if not args.out:
        return 0
    components = len(json.loads(args.sbom.read_text(encoding="utf-8"))["components"])
    args.out.write_bytes(render(args.tag, args.commit, runs, components).encode("utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
