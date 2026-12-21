"""Audit every locked Python dependency against public, trusted sources.

    uv run python tools/dep_audit.py --check            # fail on any policy violation
    uv run python tools/dep_audit.py --report docs/security/dependencies.md

For each package in ``uv.lock`` (workspace packages excluded) it asks deps.dev (Google/OpenSSF:
licences, known advisories from OSV/GitHub Advisory, source repository) and the OpenSSF
Scorecard API (project health: maintenance, code review, signed releases, CI). The policy in
``security/dependency-policy.toml`` decides what fails: any known advisory, a licence outside
the allowed list, or a direct dependency whose Scorecard is below the minimum. Exceptions need a
written reason and an expiry date. Only public package names and versions leave the machine.
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from urllib.parse import quote

import httpx

ROOT = Path(__file__).resolve().parents[1]
DEPS_DEV = "https://api.deps.dev/v3/systems/pypi/packages/{name}/versions/{version}"
SCORECARD = "https://api.securityscorecards.dev/projects/{repo}"
TIMEOUT_S = 20.0
WORKERS = 8
_LICENSE_TOKEN = re.compile(r"[A-Za-z0-9.+\-]+")


@dataclass(frozen=True)
class Package:
    name: str
    version: str


@dataclass(frozen=True)
class Result:
    package: Package
    licenses: tuple[str, ...]
    advisories: tuple[str, ...]
    repo: str | None
    scorecard: float | None


@dataclass(frozen=True)
class PolicyException:
    reason: str
    until: date


@dataclass(frozen=True)
class Policy:
    allowed_licenses: frozenset[str]
    min_scorecard_direct: float
    exceptions: dict[str, PolicyException] = field(default_factory=dict)
    # deps.dev says "non-standard" when it cannot classify a licence: the SPDX id checked by
    # hand (PyPI metadata or the project's LICENSE file), with where it was checked.
    license_overrides: dict[str, str] = field(default_factory=dict)


def _normalise(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def locked_packages(lock: Path) -> list[Package]:
    """Registry packages from ``uv.lock`` (workspace and editable packages skipped)."""
    data = tomllib.loads(lock.read_text(encoding="utf-8"))
    packages = []
    for entry in data.get("package", []):
        if "registry" in entry.get("source", {}):
            packages.append(Package(_normalise(entry["name"]), str(entry["version"])))
    return packages


def direct_dependencies(root: Path = ROOT) -> set[str]:
    """Names the workspace packages and dependency groups ask for directly."""
    names: set[str] = set()
    for pyproject in [root / "pyproject.toml", *sorted(root.glob("packages/*/pyproject.toml"))]:
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        specs = list(data.get("project", {}).get("dependencies", []))
        for group in data.get("dependency-groups", {}).values():
            specs.extend(s for s in group if isinstance(s, str))
        for spec in specs:
            match = re.match(r"[A-Za-z0-9._-]+", spec)
            if match:
                names.add(_normalise(match.group(0)))
    return names


def load_policy(path: Path) -> Policy:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    exceptions = {
        _normalise(name): PolicyException(
            str(entry["reason"]), date.fromisoformat(str(entry["until"]))
        )
        for name, entry in data.get("exceptions", {}).items()
    }
    overrides = {
        _normalise(name): str(entry["spdx"])
        for name, entry in data.get("license_overrides", {}).items()
        if str(entry.get("source", "")).strip()
    }
    return Policy(
        allowed_licenses=frozenset(data["allowed_licenses"]),
        min_scorecard_direct=float(data["min_scorecard_direct"]),
        exceptions=exceptions,
        license_overrides=overrides,
    )


def _scorecard(client: httpx.Client, repo: str | None) -> float | None:
    if not repo or not repo.startswith("github.com/"):
        return None
    response = client.get(SCORECARD.format(repo=repo), timeout=TIMEOUT_S)
    if response.status_code == 404:
        return None  # not (yet) evaluated by the Scorecard project
    response.raise_for_status()
    score = response.json().get("score")
    return float(score) if isinstance(score, int | float) else None


def _one(client: httpx.Client, package: Package) -> Result:
    url = DEPS_DEV.format(
        name=quote(package.name, safe=""), version=quote(package.version, safe="")
    )
    response = client.get(url, timeout=TIMEOUT_S)
    response.raise_for_status()
    data = response.json()
    repo = next(
        (
            str(p["projectKey"]["id"])
            for p in data.get("relatedProjects", [])
            if p.get("relationType") == "SOURCE_REPO"
        ),
        None,
    )
    return Result(
        package=package,
        licenses=tuple(str(x) for x in data.get("licenses", [])),
        advisories=tuple(str(a["id"]) for a in data.get("advisoryKeys", [])),
        repo=repo,
        scorecard=_scorecard(client, repo),
    )


def audit(packages: list[Package], client: httpx.Client) -> list[Result]:
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        return list(pool.map(lambda p: _one(client, p), packages))


def license_allowed(expression: str, allowed: frozenset[str]) -> bool:
    """True when some ``OR`` branch of the SPDX expression has only allowed licences."""
    for branch in re.split(r"\s+OR\s+", expression.replace("(", " ").replace(")", " ")):
        terms = [t for t in re.split(r"\s+(?:AND|WITH)\s+", branch.strip()) if t]
        if terms and all(_LICENSE_TOKEN.fullmatch(t) and t in allowed for t in terms):
            return True
    return False


def _problems_of(result: Result, policy: Policy, is_direct: bool) -> list[str]:
    name = f"{result.package.name} {result.package.version}"
    problems = [f"{name}: known advisory {key}" for key in result.advisories]
    override = policy.license_overrides.get(result.package.name)
    licenses = (override,) if override else result.licenses
    if not licenses or not all(license_allowed(lic, policy.allowed_licenses) for lic in licenses):
        problems.append(f"{name}: license {', '.join(licenses) or 'unknown'} not allowed")
    low = result.scorecard is not None and result.scorecard < policy.min_scorecard_direct
    if is_direct and low:
        problems.append(
            f"{name}: Scorecard {result.scorecard:.1f} below {policy.min_scorecard_direct}"
        )
    return problems


def violations(
    results: list[Result], policy: Policy, *, direct: set[str], today: date
) -> list[str]:
    problems: list[str] = []
    for result in results:
        exception = policy.exceptions.get(result.package.name)
        if exception is not None and exception.until >= today:
            continue
        problems.extend(_problems_of(result, policy, result.package.name in direct))
    return problems


def render(results: list[Result], problems: list[str]) -> str:
    lines = [
        "# Dependências / Dependencies",
        "",
        "Gerado por `tools/dep_audit.py` a partir do `uv.lock` (deps.dev + OpenSSF Scorecard).",
        "Generated by `tools/dep_audit.py` from `uv.lock` (deps.dev + OpenSSF Scorecard).",
        "",
        "| Pacote | Versão | Licença | Avisos conhecidos | Scorecard | Repositório |",
        "|---|---|---|---|---|---|",
    ]
    for r in sorted(results, key=lambda r: r.package.name):
        score = f"{r.scorecard:.1f}" if r.scorecard is not None else "não avaliado"
        lines.append(
            f"| {r.package.name} | {r.package.version} | {', '.join(r.licenses) or '—'} | "
            f"{', '.join(r.advisories) or 'nenhum'} | {score} | {r.repo or '—'} |"
        )
    lines += ["", "## Violações / Violations", ""]
    lines += [f"- {p}" for p in problems] or ["Nenhuma. / None."]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit locked dependencies.")
    parser.add_argument("--lock", type=Path, default=ROOT / "uv.lock")
    parser.add_argument("--policy", type=Path, default=ROOT / "security" / "dependency-policy.toml")
    parser.add_argument("--report", type=Path, help="write the Markdown report here")
    parser.add_argument("--check", action="store_true", help="exit 1 on any violation")
    args = parser.parse_args(argv)
    with httpx.Client(headers={"User-Agent": "audidash-dep-audit"}) as client:
        results = audit(locked_packages(args.lock), client)
    problems = violations(
        results, load_policy(args.policy), direct=direct_dependencies(), today=date.today()
    )
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_bytes(render(results, problems).encode("utf-8"))
    for problem in problems:
        print(f"dep-audit: {problem}", file=sys.stderr)
    print(f"dep-audit: {len(results)} packages, {len(problems)} violations")
    return 1 if args.check and problems else 0


if __name__ == "__main__":
    sys.exit(main())
