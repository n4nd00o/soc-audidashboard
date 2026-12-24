"""The five Windows plugins: manifests, script hygiene and the JSON contract on recorded data.

The scripts run under ``pwsh`` (or Windows PowerShell on a Windows machine) with the recorded
collector data of ``fixtures/windows`` selected through ``AUDIDASH_FIXTURE_DATA``; the Windows-only
cmdlets are never called. Skipped when no PowerShell is installed.
"""

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from audidash_core.findings import PluginOutput
from audidash_core.manifest import Connection, Execution, Runtime, load_manifest

TESTS_DIR = Path(__file__).resolve().parent
PLUGINS_DIR = TESTS_DIR.parent
FIXTURES = TESTS_DIR / "fixtures" / "windows"
DRIVER = TESTS_DIR / "windows" / "invoke-plugin.ps1"
POWERSHELL = shutil.which("pwsh") or shutil.which("powershell")
WINDOWS_PLUGINS = (
    "windows-password-lockout-policy",
    "windows-local-admins",
    "windows-defender-firewall",
    "windows-pending-updates",
    "windows-smbv1-rdp-nla",
)
SDK_BEGIN = "# ---- audidash PowerShell SDK"
SDK_END = "# ---- end of the PowerShell SDK ----"
requires_powershell = pytest.mark.skipif(POWERSHELL is None, reason="needs pwsh (or powershell)")


def _cases() -> list[tuple[str, Path]]:
    return [(p.name, c) for p in sorted(FIXTURES.iterdir()) for c in sorted(p.glob("*.json"))]


@pytest.mark.parametrize("plugin_id", WINDOWS_PLUGINS)
def test_manifest_declares_remote_winrm_powershell(plugin_id: str) -> None:
    manifest = load_manifest(PLUGINS_DIR / plugin_id)
    assert manifest.execution is Execution.remote
    assert manifest.connection is Connection.winrm
    assert manifest.runtime is Runtime.powershell
    assert manifest.privilege == "user"
    assert manifest.credentials == []
    assert any(ref.startswith("CIS") for ref in manifest.references)
    assert any(ref.startswith("ISO27002:2022") for ref in manifest.references)


@pytest.mark.parametrize("plugin_id", WINDOWS_PLUGINS)
def test_script_starts_with_the_payload_parameter_and_reads_only(plugin_id: str) -> None:
    text = (PLUGINS_DIR / plugin_id / "run.ps1").read_text(encoding="utf-8")
    assert text.startswith("param([string]$PayloadJson)\n")
    assert "Write-Output" in text
    verbs = "Set|Remove|Disable|Enable|Install|Uninstall|Stop|Start|Restart|Clear|Reset"
    mutating = rf"\b({verbs})-(?!StrictMode)\w+"
    code = re.sub(r"(?m)#.*$", "", re.sub(r"'[^']*'|\"[^\"]*\"", "''", text))
    assert re.search(mutating, code) is None, plugin_id
    assert "Invoke-Expression" not in code and "iex " not in code


def test_powershell_sdk_is_identical_in_every_plugin() -> None:
    blocks = set()
    for plugin_id in WINDOWS_PLUGINS:
        text = (PLUGINS_DIR / plugin_id / "run.ps1").read_text(encoding="utf-8")
        blocks.add(text[: text.index(SDK_END) + len(SDK_END)])
    assert len(blocks) == 1


def test_every_plugin_has_fixtures_for_a_clean_and_a_flagged_case() -> None:
    for plugin_id in WINDOWS_PLUGINS:
        expectations = [
            json.loads(c.read_text(encoding="utf-8"))["expect"]
            for n, c in _cases()
            if n == plugin_id
        ]
        assert any(not e["ids"] for e in expectations) or any(
            e["ids"] and all(i.endswith(("MEMBERS", "ENABLED", "PARTIAL")) for i in e["ids"])
            for e in expectations
        ), plugin_id
        assert any(e["severities"] for e in expectations), plugin_id


def _run_fixture(plugin_id: str, case: Path) -> PluginOutput:
    assert POWERSHELL is not None
    env = {**os.environ, "AUDIDASH_FIXTURE_DATA": str(case), "AUDIDASH_FIXTURE_MODE": "1"}
    proc = subprocess.run(  # noqa: S603 - fixed argv, fixture data only
        [
            POWERSHELL,
            "-NoProfile",
            "-NonInteractive",
            "-File",
            str(DRIVER),
            "-Script",
            str(PLUGINS_DIR / plugin_id / "run.ps1"),
        ],
        capture_output=True,
        env=env,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")
    return PluginOutput.model_validate_json(proc.stdout.decode("utf-8", "replace"))


@requires_powershell
@pytest.mark.parametrize(("plugin_id", "case"), _cases(), ids=lambda v: getattr(v, "stem", v))
def test_plugin_output_follows_the_contract_on_recorded_data(plugin_id: str, case: Path) -> None:
    expect = json.loads(case.read_text(encoding="utf-8"))["expect"]
    output = _run_fixture(plugin_id, case)
    assert sorted(f.id for f in output.findings) == expect["ids"]
    for finding_id, severity in expect["severities"].items():
        assert severity in {f.severity.value for f in output.findings if f.id == finding_id}
    assert len(output.warnings) == expect["warnings"]
    assert all(f.references for f in output.findings)


def _evidence(plugin_id: str, case: str, finding_id: str) -> str:
    case_file = FIXTURES / plugin_id / f"{case}.json"
    output = _run_fixture(plugin_id, case_file)
    return next(f.evidence for f in output.findings if f.id == finding_id)


@requires_powershell
def test_lockout_policy_evidence_says_it_is_the_local_policy() -> None:
    evidence = _evidence("windows-password-lockout-policy", "weak", "WIN-PWD-MIN-LENGTH")
    assert "local policy" in evidence and "domain" in evidence


@requires_powershell
def test_hotfix_fallback_evidence_says_that_qfe_omits_cumulative_updates() -> None:
    evidence = _evidence("windows-pending-updates", "hotfix-stale", "WIN-UPD-STALE")
    assert "QFE omits cumulative updates" in evidence
    partial = _evidence("windows-pending-updates", "hotfix-stale", "WIN-UPD-PARTIAL-CHECK")
    assert "administrator" not in partial


def test_readmes_state_the_known_limits() -> None:
    lockout = (PLUGINS_DIR / "windows-password-lockout-policy" / "README.md").read_text("utf-8")
    assert "effective domain GPO" in lockout
    updates = (PLUGINS_DIR / "windows-pending-updates" / "README.md").read_text("utf-8")
    assert "contacts the update service" in updates and "QFE" in updates


@requires_powershell
def test_fixture_data_hook_is_inert_without_fixture_mode(tmp_path: Path) -> None:
    assert POWERSHELL is not None
    sentinel = "FIXTURESENTINEL"
    member = {"Name": sentinel, "Sid": "S-1-5-21-1-2-3-1001", "Class": "User", "Source": "Local"}
    case = tmp_path / "case.json"
    case.write_text(json.dumps({"data": {"Members": [member]}}), encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if k != "AUDIDASH_FIXTURE_MODE"}
    env["AUDIDASH_FIXTURE_DATA"] = str(case)
    proc = subprocess.run(  # noqa: S603 - fixed argv
        [
            POWERSHELL,
            "-NoProfile",
            "-NonInteractive",
            "-File",
            str(DRIVER),
            "-Script",
            str(PLUGINS_DIR / "windows-local-admins" / "run.ps1"),
        ],
        capture_output=True,
        env=env,
        timeout=120,
        check=False,
    )
    assert sentinel not in proc.stdout.decode("utf-8", "replace")


def test_ci_runs_the_windows_plugins_on_a_windows_runner() -> None:
    ci = (PLUGINS_DIR.parent / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    job = ci[ci.index("  powershell-windows:") :].split("\n  compose-smoke:")[0]
    assert "runs-on: windows-latest" in job
    assert "powershell.exe -NoProfile -File plugins/tests/windows/run-fixtures.ps1" in job
    assert "plugins/tests/windows/smoke-real.ps1" in job
    assert (TESTS_DIR / "windows" / "smoke-real.ps1").is_file()
