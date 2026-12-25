"""The supply-chain and Scorecard workflows exist and gate what they should."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"


def _load(name: str) -> dict[str, Any]:
    data: dict[Any, Any] = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))
    data["on"] = data.pop(True, data.get("on"))  # YAML 1.1 reads the bare key ``on`` as True
    return data


def _runs(job: dict[str, Any]) -> str:
    return "\n".join(str(step.get("run", "")) + str(step.get("with", "")) for step in job["steps"])


def test_supply_chain_runs_on_every_change_and_weekly() -> None:
    wf = _load("supply-chain.yml")
    assert {"pull_request", "push", "schedule"} <= set(wf["on"])
    assert wf["permissions"] == {"contents": "read"}


def test_supply_chain_audits_dependencies_lockfile_and_images() -> None:
    jobs = _load("supply-chain.yml")["jobs"]
    assert "tools/dep_audit.py --check" in _runs(jobs["dependencies"])
    assert "uv.lock" in _runs(jobs["osv"])
    trivy = _runs(jobs["images"])
    assert "exit-code" in trivy and "HIGH,CRITICAL" in trivy
    for image in (
        "audidash-server:scan",
        "audidash-postgres:scan",
        "audidash-proxy:scan",
    ):
        assert image in trivy, image
    review = jobs["dependency-review"]
    assert review["if"] == "github.event_name == 'pull_request'"
    assert "fail-on-severity" in _runs(review)


def test_scorecard_publishes_to_code_scanning_with_minimal_permissions() -> None:
    wf = _load("scorecard.yml")
    assert wf["permissions"] == "read-all"
    job = wf["jobs"]["analysis"]
    assert job["permissions"] == {"security-events": "write", "id-token": "write"}
    text = _runs(job)
    assert "publish_results" in text and "upload-sarif" in str(job["steps"])


def test_the_release_ships_sboms_and_attests_every_artifact() -> None:
    jobs = _load("release.yml")["jobs"]
    publish = jobs["publish"]
    assert publish["permissions"] == {
        "actions": "read",  # reads the results of the security checks
        "contents": "write",
        "id-token": "write",
        "attestations": "write",
    }
    text = _runs(publish)
    assert "uv export --format cyclonedx1.5" in text and "sbom-python.cdx.json" in text
    attest = [s for s in publish["steps"] if "attest-build-provenance" in str(s.get("uses", ""))]
    assert attest and "artifacts/" in str(attest[0]["with"]["subject-path"])
    push = next(s for s in jobs["image"]["steps"] if "build-push-action" in str(s.get("uses", "")))
    assert push["with"]["sbom"] is True and push["with"]["provenance"] == "mode=max"


def test_dependabot_keeps_image_digests_fresh() -> None:
    config = yaml.safe_load((WORKFLOWS.parent / "dependabot.yml").read_text(encoding="utf-8"))
    entries = {(u["package-ecosystem"], u.get("directory", "")) for u in config["updates"]}
    for entry in (("docker", "/deploy"), ("docker-compose", "/deploy"),
                  ("docker-compose", "/deploy/install")):  # fmt: skip
        assert entry in entries, entry


def test_the_python_sbom_export_is_exercised_on_every_change() -> None:
    jobs = _load("supply-chain.yml")["jobs"]
    assert "uv export --format cyclonedx1.5" in _runs(jobs["dependencies"])
    for job in jobs.values():
        for step in job["steps"]:
            if "setup-uv" in str(step.get("uses", "")):
                assert "version" in step["with"]  # the uv that exports the SBOM is pinned


def test_checkouts_do_not_keep_the_token() -> None:
    for name in ("supply-chain.yml", "release.yml"):
        for job in _load(name)["jobs"].values():
            for step in job["steps"]:
                if "actions/checkout" in str(step.get("uses", "")):
                    assert step.get("with", {}).get("persist-credentials") is False, name


def test_the_release_publishes_the_patched_postgres_image() -> None:
    jobs = _load("release.yml")["jobs"]
    text = str(jobs["image"]["steps"])
    assert "deploy/Dockerfile.postgres" in text and "audidash-postgres" in text
    assert "deploy/Dockerfile.proxy" in text and "audidash-proxy" in text
    assert {"db_ref", "proxy_ref"} <= set(jobs["image"]["outputs"])
    assert "@AUDIDASH_DB_IMAGE@" in _runs(jobs["publish"])
    assert "@AUDIDASH_PROXY_IMAGE@" in _runs(jobs["publish"])


def test_semgrep_and_hadolint_gate_every_change() -> None:
    wf = _load("code-scanning.yml")
    assert {"pull_request", "push", "schedule"} <= set(wf["on"])
    assert wf["permissions"] == {"contents": "read"}
    semgrep = wf["jobs"]["semgrep"]
    assert "semgrep/semgrep:1." in semgrep["container"]["image"]
    assert "@sha256:" in semgrep["container"]["image"]
    text = _runs(semgrep)
    for ruleset in ("p/python", "p/fastapi", "p/secrets", "p/owasp-top-ten"):
        assert ruleset in text, ruleset
    assert "--error" in text and "--metrics off" in text
    hadolint = _runs(wf["jobs"]["hadolint"])
    for dockerfile in ("Dockerfile.server", "Dockerfile.postgres", "Dockerfile.proxy"):
        assert dockerfile in hadolint, dockerfile


def test_dast_attacks_the_running_install_and_gates_the_reports() -> None:
    job = _load("code-scanning.yml")["jobs"]["dast"]
    text = _runs(job)
    assert "docker compose up -d" in text and "tools/ci/dast_login.py" in text
    assert "ghcr.io/zaproxy/zaproxy@sha256:" in text and "zap-full-scan.py" in text
    assert "drwetter/testssl.sh:3.2@sha256:" in text
    assert "tools/ci/check_scan_reports.py" in text
    # The authenticated scan must really have stayed authenticated.
    assert "Still signed in after the scan" in str(job["steps"])


def test_the_zap_scan_never_signs_itself_out_and_testssl_can_read_the_ca() -> None:
    text = _runs(_load("code-scanning.yml")["jobs"]["dast"])
    assert "globalexcludeurl.url_list.url(0).regex=.*/logout.*" in text
    assert "url(1).regex=.*/account/password.*" in text
    assert "url(2).regex=.*/account/sessions.*" in text
    assert "url(3).regex=.*/confirm$" in text
    assert text.count("globalexcludeurl.url_list.url(") == 12  # nothing else is left out
    assert 'chmod 644 "$RUNNER_TEMP/tls/ca.crt"' in text


def test_dependabot_never_proposes_image_jumps_that_break_an_install() -> None:
    """A PostgreSQL major needs a data migration; Python stays on the 3.12 the project supports."""
    config = yaml.safe_load((WORKFLOWS.parent / "dependabot.yml").read_text(encoding="utf-8"))
    images = [u for u in config["updates"] if u["package-ecosystem"].startswith("docker")]
    assert images
    for update in images:
        ignored = {i["dependency-name"]: set(i["update-types"]) for i in update["ignore"]}
        major, minor = "version-update:semver-major", "version-update:semver-minor"
        assert major in ignored["postgres"] and major in ignored["redis"]
        assert {major, minor} <= ignored["python"]


def test_dependabot_groups_its_updates() -> None:
    config = yaml.safe_load((WORKFLOWS.parent / "dependabot.yml").read_text(encoding="utf-8"))
    for update in config["updates"]:
        assert update["groups"], update["package-ecosystem"]


def test_containers_install_python_packages_by_hash_and_at_the_locked_version() -> None:
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    locked = {package["name"]: package.get("version") for package in lock["package"]}
    for dockerfile in [*ROOT.glob("lab/**/Dockerfile*"), *ROOT.glob("deploy/**/Dockerfile*")]:
        for line in dockerfile.read_text(encoding="utf-8").splitlines():
            if "pip install" in line:
                assert "--require-hashes" in line, f"{dockerfile}: {line}"
    pinned = (ROOT / "lab" / "tls-expired" / "requirements.txt").read_text(encoding="utf-8")
    found = dict(re.findall(r"^([a-z]+)==(\S+)", pinned, flags=re.MULTILINE))
    assert found == {name: locked[name] for name in ("cffi", "cryptography", "pycparser")}


def test_every_scorecard_check_below_the_mark_has_a_reason() -> None:
    notes = yaml.safe_load((ROOT / ".github" / "scorecard.yml").read_text(encoding="utf-8"))
    checks = {check for entry in notes["annotations"] for check in entry["checks"]}
    model = (ROOT / "docs" / "security" / "threat-model.md").read_text(encoding="utf-8").lower()
    assert {"fuzzing", "pinned-dependencies"} <= checks
    for check in {"code-review", "maintained", "cii-best-practices"} | checks:
        assert check in model, check


def test_scorecards_we_measure_run_the_pinned_official_tool_with_a_read_only_token() -> None:
    text = (ROOT / ".github" / "workflows" / "dependency-scores.yml").read_text(encoding="utf-8")
    assert re.search(r"ghcr\.io/ossf/scorecard:v[\d.]+@sha256:[0-9a-f]{64}", text)
    assert "contents: read" in text and "write" not in text
    assert "secrets." not in text


def test_the_release_check_only_reads_and_uses_published_files() -> None:
    wf = _load("release-check.yml")
    assert wf["permissions"] == {"contents": "read", "attestations": "read"}
    assert set(wf["jobs"]) == {"files", "server", "desktop"}
    text = (WORKFLOWS / "release-check.yml").read_text(encoding="utf-8")
    assert "docker build" not in text and "secrets." not in text
    # inputs reach the shell through the environment only
    assert "${{" not in "".join(_runs(job) for job in wf["jobs"].values())
