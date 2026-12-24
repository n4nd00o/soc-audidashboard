"""Audit every locked Python dependency against public, trusted sources.

    uv run python tools/dep_audit.py --check            # fail on any policy violation
    uv run python tools/dep_audit.py --report docs/security/dependencies.md

For each package in ``uv.lock`` (workspace packages excluded) it asks deps.dev (Google/OpenSSF:
licences, known advisories from OSV/GitHub Advisory, source repository) and the OpenSSF
Scorecard API (project health: maintenance, code review, signed releases, CI). The policy in
``security/dependency-policy.toml`` decides what fails: any known advisory (never waivable), a
licence outside the allowed list, or a direct dependency without a Scorecard or below the
minimum. A project with no public Scorecard can carry one measured by us with the official tool
(``.github/workflows/dependency-scores.yml``), valid for a year. An exception names what it
waives (``license`` or ``scorecard``), why, and until when. Only public package
names and versions leave the machine.
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import date, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

ROOT = Path(__file__).resolve().parents[1]
PYPI = "https://pypi.org/simple"
DEPS_DEV = "https://api.deps.dev/v3/systems/pypi/packages/{name}/versions/{version}"
SCORECARD = "https://api.securityscorecards.dev/projects/{repo}"
SCORECARD_COPY = "https://api.deps.dev/v3/projects/{repo}"
COPY_MAX_AGE = timedelta(days=365)
TIMEOUT_S = 20.0
WORKERS = 8
RETRIES = 3
WAIVABLE = frozenset({"license", "scorecard"})  # a known advisory is never waivable
UNCLASSIFIED = frozenset({"", "non-standard"})
_GITHUB_REPO = re.compile(r"github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
_SPDX_TOKEN = re.compile(r"\(|\)|[A-Za-z0-9.+\-]+")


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
    error: str | None = None
    measured: bool = False  # the score is ours, not from the public dataset


@dataclass(frozen=True)
class PolicyException:
    reason: str
    until: date
    waives: frozenset[str]


@dataclass(frozen=True)
class MeasuredScore:
    repo: str
    score: float
    date: date


@dataclass(frozen=True)
class Policy:
    allowed_licenses: frozenset[str]
    min_scorecard_direct: float
    exceptions: dict[str, PolicyException] = field(default_factory=dict)
    # deps.dev says "non-standard" (or nothing) when it cannot classify a licence: the SPDX id
    # checked by hand on PyPI or in the LICENSE file. Never replaces a licence deps.dev knows.
    license_overrides: dict[str, str] = field(default_factory=dict)
    measured: dict[str, MeasuredScore] = field(default_factory=dict)  # by package


def _normalise(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def locked_packages(lock: Path) -> list[Package]:
    """PyPI packages from ``uv.lock``; workspace/editable ones skipped, anything else refused."""
    data = tomllib.loads(lock.read_text(encoding="utf-8"))
    packages, foreign = [], []
    for entry in data.get("package", []):
        source = entry.get("source", {})
        if source.get("registry") == PYPI:
            packages.append(Package(_normalise(entry["name"]), str(entry["version"])))
        elif not ({"editable", "virtual", "workspace"} & set(source)):
            foreign.append(str(entry["name"]))
    if foreign:
        raise ValueError(f"packages not from PyPI cannot be audited: {', '.join(foreign)}")
    return packages


def direct_dependencies(root: Path = ROOT) -> set[str]:
    """Names the workspace packages, their extras and the dependency groups ask for."""
    names: set[str] = set()
    for pyproject in [root / "pyproject.toml", *sorted(root.glob("packages/*/pyproject.toml"))]:
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        project = data.get("project", {})
        specs = list(project.get("dependencies", []))
        for group in [*project.get("optional-dependencies", {}).values(),
                      *data.get("dependency-groups", {}).values()]:  # fmt: skip
            specs.extend(s for s in group if isinstance(s, str))
        for spec in specs:
            match = re.match(r"[A-Za-z0-9._-]+", spec)
            if match:
                names.add(_normalise(match.group(0)))
    return names


def _exception(name: str, entry: dict[str, Any]) -> PolicyException:
    waives = frozenset(str(w) for w in entry.get("waives", []))
    if not waives or not waives <= WAIVABLE:
        raise ValueError(f"exception {name}: waives must be a subset of {sorted(WAIVABLE)}")
    if not str(entry.get("reason", "")).strip():
        raise ValueError(f"exception {name}: a reason is required")
    return PolicyException(str(entry["reason"]), date.fromisoformat(str(entry["until"])), waives)


def _measured(name: str, entry: dict[str, Any]) -> MeasuredScore:
    keys = ("repo", "score", "date", "commit", "tool")
    missing = [key for key in keys if not str(entry.get(key, "")).strip()]
    if missing:
        raise ValueError(f"measured scorecard {name}: missing {', '.join(missing)}")
    when = date.fromisoformat(str(entry["date"]))
    return MeasuredScore(str(entry["repo"]), float(entry["score"]), when)


def parse_policy(data: dict[str, Any]) -> Policy:
    overrides: dict[str, str] = {}
    for name, entry in data.get("license_overrides", {}).items():
        if not str(entry.get("source", "")).strip():
            raise ValueError(f"license override {name}: a source is required")
        overrides[_normalise(name)] = str(entry["spdx"])
    return Policy(
        allowed_licenses=frozenset(data["allowed_licenses"]),
        min_scorecard_direct=float(data["min_scorecard_direct"]),
        exceptions={_normalise(n): _exception(n, e) for n, e in data.get("exceptions", {}).items()},
        license_overrides=overrides,
        measured={
            _normalise(n): _measured(n, e) for n, e in data.get("measured_scorecards", {}).items()
        },
    )


def load_policy(path: Path) -> Policy:
    return parse_policy(tomllib.loads(path.read_text(encoding="utf-8")))


# ---------------------------------------------------------------- network


def _scorecard(client: httpx.Client, repo: str | None) -> float | None:
    if not repo or not _GITHUB_REPO.fullmatch(repo):
        return None
    response = client.get(SCORECARD.format(repo=repo), timeout=TIMEOUT_S)
    if response.status_code == 404:
        return _scorecard_copy(client, repo)  # not evaluated, or dropped by the API for now
    response.raise_for_status()
    score = response.json().get("score")
    return float(score) if isinstance(score, int | float) else None


def _scorecard_copy(client: httpx.Client, repo: str) -> float | None:
    """The last Scorecard result deps.dev keeps for `repo`, unless it is too old to mean much."""
    response = client.get(SCORECARD_COPY.format(repo=quote(repo, safe="")), timeout=TIMEOUT_S)
    if response.status_code == 404:
        return None
    response.raise_for_status()
    result = response.json().get("scorecard") or {}
    score, when = result.get("overallScore"), str(result.get("date", ""))[:10]
    if not isinstance(score, int | float) or not when:
        return None
    return float(score) if date.today() - date.fromisoformat(when) <= COPY_MAX_AGE else None


def _repo(data: dict[str, Any]) -> str | None:
    for project in data.get("relatedProjects", []):
        if project.get("relationType") == "SOURCE_REPO":
            return str(project["projectKey"]["id"])
    return None


def _one(client: httpx.Client, package: Package) -> Result:
    url = DEPS_DEV.format(
        name=quote(package.name, safe=""), version=quote(package.version, safe="")
    )
    try:
        response = client.get(url, timeout=TIMEOUT_S)
        response.raise_for_status()
        data = response.json()
        repo = _repo(data)
        return Result(
            package=package,
            licenses=tuple(str(x) for x in data.get("licenses", [])),
            advisories=tuple(str(a["id"]) for a in data.get("advisoryKeys", [])),
            repo=repo,
            scorecard=_scorecard(client, repo),
        )
    except httpx.HTTPStatusError as exc:
        where = "deps.dev" if "deps.dev" in str(exc.request.url) else "Scorecard API"
        error = f"{where} has no data (HTTP {exc.response.status_code})"
        return Result(package, (), (), None, None, error)


def audit(packages: list[Package], client: httpx.Client) -> list[Result]:
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        return list(pool.map(lambda p: _one(client, p), packages))


# ---------------------------------------------------------------- policy


def _expr(tokens: list[str], allowed: frozenset[str]) -> bool:
    """``term (OR term)*`` over the token list (consumed in place)."""
    ok = _term(tokens, allowed)
    while tokens and tokens[0] == "OR":
        tokens.pop(0)
        ok = _term(tokens, allowed) or ok
    return ok


def _term(tokens: list[str], allowed: frozenset[str]) -> bool:
    ok = _factor(tokens, allowed)
    while tokens and tokens[0] == "AND":
        tokens.pop(0)
        ok = _factor(tokens, allowed) and ok
    return ok


def _factor(tokens: list[str], allowed: frozenset[str]) -> bool:
    if not tokens:
        raise ValueError("unexpected end of licence expression")
    item = tokens.pop(0)
    if item == "(":
        ok = _expr(tokens, allowed)
        if not tokens or tokens.pop(0) != ")":
            raise ValueError("unbalanced parentheses")
        return ok
    if item in {")", "AND", "OR", "WITH"}:
        raise ValueError(f"unexpected {item}")
    if tokens and tokens[0] == "WITH":  # an exception only adds permissions
        tokens.pop(0)
        if not tokens or not re.fullmatch(r"[A-Za-z0-9.+\-]+", tokens.pop(0)):
            raise ValueError("WITH needs an exception id")
    return item in allowed


def license_allowed(expression: str, allowed: frozenset[str]) -> bool:
    """True when the SPDX expression (with AND/OR precedence) can be used under ``allowed``."""
    tokens = _SPDX_TOKEN.findall(expression)
    if "".join(tokens) != re.sub(r"\s+", "", expression):
        return False
    try:
        ok = _expr(tokens, allowed)
    except ValueError:
        return False
    return ok and not tokens


def with_measured(results: list[Result], policy: Policy, *, today: date) -> list[Result]:
    """Fill in our own recent score where the public sources have none."""

    def fill(result: Result) -> Result:
        ours = policy.measured.get(result.package.name)
        if result.scorecard is not None or ours is None or today - ours.date > COPY_MAX_AGE:
            return result
        return replace(result, repo=ours.repo, scorecard=ours.score, measured=True)

    return [fill(r) for r in results]


def _licenses(result: Result, policy: Policy) -> tuple[str, ...]:
    override = policy.license_overrides.get(result.package.name)
    if override and all(lic in UNCLASSIFIED for lic in result.licenses):
        return (override,)
    return result.licenses


def _problems_of(
    result: Result, policy: Policy, is_direct: bool, waived: frozenset[str]
) -> list[str]:
    name = f"{result.package.name} {result.package.version}"
    if result.error:
        return [f"{name}: {result.error}"]
    problems = [f"{name}: known advisory {key}" for key in result.advisories]
    licenses = _licenses(result, policy)
    if "license" not in waived and (
        not licenses or not all(license_allowed(x, policy.allowed_licenses) for x in licenses)
    ):
        problems.append(f"{name}: license {', '.join(licenses) or 'unknown'} not allowed")
    if is_direct and "scorecard" not in waived:
        if result.scorecard is None:
            problems.append(f"{name}: no OpenSSF Scorecard for its source repository")
        elif result.scorecard < policy.min_scorecard_direct:
            problems.append(
                f"{name}: Scorecard {result.scorecard:.1f} below {policy.min_scorecard_direct}"
            )
    return problems


def violations(
    results: list[Result], policy: Policy, *, direct: set[str], today: date
) -> list[str]:
    locked = {r.package.name for r in results}
    problems = [
        f"{name}: exception for a package that is not in uv.lock"
        for name in sorted(policy.exceptions)
        if name not in locked
    ]
    for result in results:
        exception = policy.exceptions.get(result.package.name)
        waived = exception.waives if exception and exception.until >= today else frozenset()
        problems.extend(_problems_of(result, policy, result.package.name in direct, waived))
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
        score += " (medido por nós / measured by us)" if r.measured else ""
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
    transport = httpx.HTTPTransport(retries=RETRIES)
    headers = {"User-Agent": "audidash-dep-audit"}
    with httpx.Client(transport=transport, headers=headers) as client:
        results = audit(locked_packages(args.lock), client)
    policy = load_policy(args.policy)
    results = with_measured(results, policy, today=date.today())
    problems = violations(results, policy, direct=direct_dependencies(), today=date.today())
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_bytes(render(results, problems).encode("utf-8"))
    for problem in problems:
        print(f"dep-audit: {problem}", file=sys.stderr)
    print(f"dep-audit: {len(results)} packages, {len(problems)} violations")
    return 1 if args.check and problems else 0


if __name__ == "__main__":
    sys.exit(main())
