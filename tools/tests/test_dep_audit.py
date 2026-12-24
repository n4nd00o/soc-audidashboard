"""tools/dep_audit.py: every locked package checked against deps.dev and OpenSSF Scorecard."""

from __future__ import annotations

import importlib.util
import json
import sys
from datetime import date, timedelta
from pathlib import Path
from types import ModuleType
from typing import Any

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[2]

LOCK = """
version = 1
[[package]]
name = "audidash-core"
version = "0.7.0a1"
source = { editable = "packages/audidash-core" }

[[package]]
name = "fastapi"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "badlib"
version = "2.0.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "gpl-thing"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }
"""

POLICY = """
allowed_licenses = ["MIT", "Apache-2.0", "BSD-3-Clause"]
min_scorecard_direct = 4.0

[exceptions.gpl-thing]
reason = "build-only tool, never shipped"
until = "2099-01-01"
waives = ["license"]
"""

VERSIONS: dict[str, dict[str, Any]] = {
    "fastapi": {"licenses": ["MIT"], "advisoryKeys": [], "repo": "github.com/fastapi/fastapi"},
    "badlib": {"licenses": ["MIT OR Apache-2.0"], "advisoryKeys": [{"id": "GHSA-xxxx-yyyy-zzzz"}],
               "repo": "github.com/bad/lib"},
    "gpl-thing": {"licenses": ["GPL-3.0-only"], "advisoryKeys": [], "repo": None},
}  # fmt: skip
SCORES = {"github.com/fastapi/fastapi": 7.5, "github.com/bad/lib": 2.0}
COPIES: dict[str, dict[str, Any]] = {}  # the Scorecard results deps.dev keeps


def _tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("dep_audit", ROOT / "tools" / "dep_audit.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["dep_audit"] = module
    spec.loader.exec_module(module)
    return module


def _transport() -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "api.deps.dev/v3/projects/" in url:
            copy = COPIES.get(request.url.path.removeprefix("/v3/projects/"))
            return httpx.Response(200, json={"scorecard": copy}) if copy else httpx.Response(404)
        if "api.deps.dev" in url:
            name = request.url.path.split("/packages/")[1].split("/")[0]
            info = VERSIONS[name]
            related = (
                [{"projectKey": {"id": info["repo"]}, "relationType": "SOURCE_REPO"}]
                if info["repo"]
                else []
            )
            body = {"licenses": info["licenses"], "advisoryKeys": info["advisoryKeys"],
                    "relatedProjects": related}  # fmt: skip
            return httpx.Response(200, json=body)
        if "securityscorecards.dev" in url:
            repo = request.url.path.removeprefix("/projects/")
            if repo in SCORES:
                return httpx.Response(200, json={"score": SCORES[repo], "date": "2026-12-01"})
            return httpx.Response(404)
        return httpx.Response(500)

    return httpx.MockTransport(handler)


@pytest.fixture
def files(tmp_path: Path) -> tuple[Path, Path, Path]:
    lock, policy = tmp_path / "uv.lock", tmp_path / "policy.toml"
    lock.write_text(LOCK, encoding="utf-8")
    policy.write_text(POLICY, encoding="utf-8")
    report = tmp_path / "dependencies.md"
    return lock, policy, report


def _audit(files: tuple[Path, Path, Path], direct: set[str]) -> list[str]:
    tool = _tool()
    lock, policy, report = files
    with httpx.Client(transport=_transport()) as client:
        results = tool.audit(tool.locked_packages(lock), client)
    problems: list[str] = tool.violations(
        results, tool.load_policy(policy), direct=direct, today=date(2026, 12, 21)
    )
    report.write_text(tool.render(results, problems), encoding="utf-8")
    return problems


def test_workspace_packages_are_skipped(files: tuple[Path, Path, Path]) -> None:
    names = [p.name for p in _tool().locked_packages(files[0])]
    assert names == ["fastapi", "badlib", "gpl-thing"]


def test_advisories_and_low_direct_scores_are_violations(files: tuple[Path, Path, Path]) -> None:
    problems = _audit(files, direct={"fastapi", "badlib"})
    assert any("badlib" in p and "GHSA-xxxx-yyyy-zzzz" in p for p in problems)
    assert any("badlib" in p and "Scorecard 2.0" in p for p in problems)
    assert not any("fastapi" in p for p in problems)


def test_licenses_follow_the_policy_and_exceptions(files: tuple[Path, Path, Path]) -> None:
    problems = _audit(files, direct={"fastapi"})
    assert not any("gpl-thing" in p for p in problems)  # excepted with a reason
    assert not any("badlib" in p and "license" in p for p in problems)  # MIT OR Apache-2.0


def test_an_expired_exception_no_longer_applies(files: tuple[Path, Path, Path]) -> None:
    files[1].write_text(POLICY.replace("2099-01-01", "2026-01-01"), encoding="utf-8")
    problems = _audit(files, direct=set())
    assert any("gpl-thing" in p and "license" in p for p in problems)


def test_the_report_lists_every_package(files: tuple[Path, Path, Path]) -> None:
    _audit(files, direct={"fastapi"})
    report = files[2].read_text(encoding="utf-8")
    for name in ("fastapi", "badlib", "gpl-thing"):
        assert f"| {name} |" in report
    assert "7.5" in report and "não avaliado" in report


def test_the_repository_policy_is_valid() -> None:
    tool = _tool()
    policy = tool.load_policy(ROOT / "security" / "dependency-policy.toml")
    assert "MIT" in policy.allowed_licenses
    assert all(e.reason.strip() for e in policy.exceptions.values())
    json.dumps([e.until.isoformat() for e in policy.exceptions.values()])


def test_a_verified_license_override_replaces_an_unclassified_one(
    files: tuple[Path, Path, Path],
) -> None:
    VERSIONS["fastapi"] = {**VERSIONS["fastapi"], "licenses": ["non-standard"]}
    try:
        assert any("fastapi" in p and "license" in p for p in _audit(files, direct=set()))
        files[1].write_text(
            POLICY + '\n[license_overrides.fastapi]\nspdx = "MIT"\n'
            'source = "PyPI classifier: OSI Approved :: MIT License"\n',
            encoding="utf-8",
        )
        assert not any("fastapi" in p for p in _audit(files, direct=set()))
    finally:
        VERSIONS["fastapi"] = {**VERSIONS["fastapi"], "licenses": ["MIT"]}


def _result(name: str, licenses: tuple[str, ...] = ("MIT",), advisories: tuple[str, ...] = (),
            scorecard: float | None = 8.0) -> Any:  # fmt: skip
    tool = _tool()
    return tool.Result(tool.Package(name, "1.0"), licenses, advisories, "github.com/x/y", scorecard)


def _policy(text: str) -> Any:
    tool = _tool()
    return tool.parse_policy(tool.tomllib.loads(text))


def test_an_exception_never_waives_an_advisory() -> None:
    tool = _tool()
    policy = _policy(
        'allowed_licenses = ["MIT"]\nmin_scorecard_direct = 4.0\n'
        '[exceptions.lib]\nreason = "low score"\nuntil = "2099-01-01"\nwaives = ["scorecard"]\n'
    )
    results = [_result("lib", advisories=("GHSA-1",), scorecard=1.0)]
    problems = tool.violations(results, policy, direct={"lib"}, today=date(2026, 12, 21))
    assert problems == ["lib 1.0: known advisory GHSA-1"]


def test_an_exception_must_say_what_it_waives() -> None:
    with pytest.raises(ValueError, match="waives"):
        _policy(
            'allowed_licenses = ["MIT"]\nmin_scorecard_direct = 4.0\n'
            '[exceptions.lib]\nreason = "x"\nuntil = "2099-01-01"\nwaives = ["advisory"]\n'
        )


def test_an_override_only_fills_a_licence_deps_dev_cannot_classify() -> None:
    tool = _tool()
    policy = _policy(
        'allowed_licenses = ["MIT"]\nmin_scorecard_direct = 4.0\n'
        '[license_overrides.lib]\nspdx = "MIT"\nsource = "PyPI classifier"\n'
    )
    today = date(2026, 12, 21)
    unknown = [_result("lib", licenses=("non-standard",))]
    assert tool.violations(unknown, policy, direct=set(), today=today) == []
    changed = [_result("lib", licenses=("GPL-3.0-only",))]
    assert any("license" in p for p in tool.violations(changed, policy, direct=set(), today=today))


def test_an_override_without_a_source_is_an_error() -> None:
    with pytest.raises(ValueError, match="source"):
        _policy(
            'allowed_licenses = ["MIT"]\nmin_scorecard_direct = 4.0\n'
            '[license_overrides.lib]\nspdx = "MIT"\nsource = ""\n'
        )


@pytest.mark.parametrize(
    ("expression", "ok"),
    [
        ("MIT", True),
        ("MIT OR GPL-3.0-only", True),
        ("GPL-3.0-only AND (MIT OR BSD-3-Clause)", False),
        ("(MIT OR GPL-3.0-only) AND BSD-3-Clause", True),
        ("Apache-2.0 WITH LLVM-exception", True),
        ("GPL-3.0-only", False),
        ("MIT AND", False),
        ("((MIT)", False),
    ],  # fmt: skip
)
def test_spdx_expressions_keep_their_precedence(expression: str, ok: bool) -> None:
    allowed = frozenset({"MIT", "BSD-3-Clause", "Apache-2.0", "LLVM-exception"})
    assert _tool().license_allowed(expression, allowed) is ok


def test_a_direct_dependency_without_a_scorecard_is_a_violation() -> None:
    tool = _tool()
    policy = _policy('allowed_licenses = ["MIT"]\nmin_scorecard_direct = 4.0\n')
    results = [_result("lib", scorecard=None), _result("transitive", scorecard=None)]
    problems = tool.violations(results, policy, direct={"lib"}, today=date(2026, 12, 21))
    assert problems == ["lib 1.0: no OpenSSF Scorecard for its source repository"]


def test_a_package_from_outside_pypi_is_reported(tmp_path: Path) -> None:
    lock = tmp_path / "uv.lock"
    lock.write_text(
        LOCK + '\n[[package]]\nname = "gitdep"\nversion = "0.1"\n'
        'source = { git = "https://example.org/x.git" }\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="gitdep"):
        _tool().locked_packages(lock)


def test_missing_data_on_deps_dev_is_a_clear_violation(files: tuple[Path, Path, Path]) -> None:
    tool = _tool()

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        results = tool.audit([tool.Package("fresh", "9.9")], client)
    policy = _policy('allowed_licenses = ["MIT"]\nmin_scorecard_direct = 4.0\n')
    problems = tool.violations(results, policy, direct=set(), today=date(2026, 12, 21))
    assert problems == ["fresh 9.9: deps.dev has no data (HTTP 404)"]


def test_optional_dependencies_count_as_direct(tmp_path: Path) -> None:
    (tmp_path / "packages" / "p").mkdir(parents=True)
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "r"\n', encoding="utf-8")
    (tmp_path / "packages" / "p" / "pyproject.toml").write_text(
        '[project]\nname = "p"\ndependencies = ["uvicorn[standard]>=1"]\n'
        '[project.optional-dependencies]\nextra = ["Some_Lib>=2"]\n',
        encoding="utf-8",
    )
    assert _tool().direct_dependencies(tmp_path) == {"uvicorn", "some-lib"}


def test_an_unused_exception_is_reported() -> None:
    tool = _tool()
    policy = _policy(
        'allowed_licenses = ["MIT"]\nmin_scorecard_direct = 4.0\n'
        '[exceptions.gone]\nreason = "x"\nuntil = "2099-01-01"\nwaives = ["license"]\n'
    )
    problems = tool.violations([_result("lib")], policy, direct=set(), today=date(2026, 12, 21))
    assert problems == ["gone: exception for a package that is not in uv.lock"]


@pytest.mark.parametrize(
    "repo",
    [
        "evilgithub.com/x/y",
        "github.com.evil.org/x/y",
        "gitlab.com/x/y",
        "github.com/x",
        "github.com/x/y/z",
    ],
)
def test_only_a_github_owner_repo_is_looked_up_on_scorecard(repo: str) -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(200, json={"score": 9.0})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert _tool()._scorecard(client, repo) is None
    assert calls == []


@pytest.mark.parametrize(
    ("score", "age_days", "expected"),
    [(5.8, 120, None), (3.0, 120, "Scorecard 3.0 below"), (5.8, 400, "no OpenSSF Scorecard")],
)
def test_the_copy_of_deps_dev_counts_when_the_scorecard_api_lost_the_project(
    files: tuple[Path, Path, Path],
    monkeypatch: pytest.MonkeyPatch,
    score: float,
    age_days: int,
    expected: str | None,
) -> None:
    repo = "github.com/fastapi/fastapi"
    monkeypatch.delitem(SCORES, repo)
    when = f"{date.today() - timedelta(days=age_days)}T00:00:00Z"
    monkeypatch.setitem(COPIES, repo, {"overallScore": score, "date": when})
    found = [p for p in _audit(files, direct={"fastapi"}) if p.startswith("fastapi")]
    assert (expected is None and found == []) or (expected and expected in found[0])


MEASURED = """
allowed_licenses = ["MIT"]
min_scorecard_direct = 4.0
[measured_scorecards.fastapi]
repo = "github.com/fastapi/fastapi"
score = {score}
date = "{when}"
commit = "0123456789abcdef0123456789abcdef01234567"
tool = "scorecard v5.7.0"
"""


@pytest.mark.parametrize(
    ("score", "age_days", "expected"),
    [(6.0, 10, None), (3.0, 10, "Scorecard 3.0 below"), (6.0, 400, "no OpenSSF Scorecard")],
)
def test_a_score_we_measured_counts_only_while_it_is_recent(
    score: float, age_days: int, expected: str | None
) -> None:
    tool = _tool()
    policy = _policy(MEASURED.format(score=score, when=date.today() - timedelta(days=age_days)))
    package = tool.Package("fastapi", "1.0")
    result = tool.Result(package, ("MIT",), (), "github.com/sponsors/someone", None)
    results = tool.with_measured([result], policy, today=date.today())
    found = tool.violations(results, policy, direct={"fastapi"}, today=date.today())
    assert (expected is None and found == []) or (expected and expected in found[0])


def test_a_public_score_always_wins_over_a_measured_one() -> None:
    tool = _tool()
    policy = _policy(MEASURED.format(score=9.0, when=date.today()))
    package = tool.Package("fastapi", "1.0")
    result = tool.Result(package, ("MIT",), (), "github.com/fastapi/fastapi", 2.0)
    assert tool.with_measured([result], policy, today=date.today())[0].scorecard == 2.0


@pytest.mark.parametrize("missing", ["repo", "date", "commit", "tool"])
def test_a_measured_score_says_when_where_and_with_what(missing: str) -> None:
    text = MEASURED.format(score=6.0, when=date.today())
    kept = [line for line in text.splitlines() if not line.startswith(f"{missing} =")]
    with pytest.raises(ValueError, match="measured scorecard"):
        _policy("\n".join(kept))
