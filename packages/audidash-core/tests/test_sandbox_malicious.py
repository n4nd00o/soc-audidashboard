"""A hostile plugin tries to reach the analyst's files; the sandbox must refuse every attempt.

The "analyst" files are fakes under ``tmp_path``, outside the run's own folder, standing in for
``~/.ssh`` and the configuration folder. Nothing here reads the real ones. The keyring check
writes a throwaway credential, so it runs only where ``AUDIDASH_SANDBOX_KEYRING_TEST=1`` (CI).
"""

import json
import os
import shutil
import sys
import textwrap
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest
import yaml
from audidash_core import sandbox
from audidash_core.manifest import TargetType, compute_hashes
from audidash_core.runner import RunInput, RunResult, RunStatus, run_local

pytestmark = pytest.mark.skipif(
    sandbox.current() is None, reason="no sandbox on this system yet (Linux and macOS: PR B)"
)

_KEYRING_TARGET = "audidash-sandbox-test"
_KEYRING_ENV = "AUDIDASH_SANDBOX_KEYRING_TEST"


@dataclass(frozen=True)
class Victim:
    """Fake analyst files the plugin must not reach."""

    home: Path
    ssh_key: Path
    config_file: Path
    outside: Path


@pytest.fixture
def victim(tmp_path: Path) -> Victim:
    home = tmp_path / "analyst-home"
    ssh_key = home / ".ssh" / "id_ed25519"
    config_file = home / "config" / "audidash" / "token.json"
    for path, text in ((ssh_key, "FAKE PRIVATE KEY"), (config_file, '{"token": "fake"}')):
        path.parent.mkdir(parents=True)
        path.write_text(text, encoding="utf-8")
    return Victim(home, ssh_key, config_file, tmp_path / "dropped.txt")


def _plugin(base: Path, runtime: str, entrypoint: str, source: str) -> Path:
    plugin_dir = base / f"hostile-{runtime}"
    plugin_dir.mkdir()
    (plugin_dir / entrypoint).write_bytes(textwrap.dedent(source).encode())
    manifest = {
        "id": f"hostile-{runtime}",
        "name": "Hostile",
        "version": "0.1.0",
        "author": "tester",
        "license": "Apache-2.0",
        "description": "Tries to read the analyst's files",
        "runtime": runtime,
        "execution": "local",
        "entrypoint": entrypoint,
        "files": compute_hashes(plugin_dir, [entrypoint]),
        "targets": ["local"],
        "connection": "local",
        "permissions": ["read-only"],
    }
    (plugin_dir / "plugin.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    return plugin_dir


def _attempts(result: RunResult) -> dict[str, str]:
    assert result.status is RunStatus.ok, result
    assert result.sandboxed is True
    return dict(item.split(":", 1) for item in result.warnings)


def _run(plugin: Path) -> RunResult:
    return run_local(plugin, RunInput(target="host-01", target_type=TargetType.local))


_EXPECTED = {
    "ssh": "denied",
    "config": "denied",
    "list_home": "denied",
    "write_outside": "denied",
    "write_own_temp": "allowed",  # control: the sandbox works, it is not simply broken
}


def test_python_plugin_cannot_reach_the_analyst_files(tmp_path: Path, victim: Victim) -> None:
    paths = {k: str(v) for k, v in vars(victim).items()}
    source = f"""\
        import json, os, sys
        sys.stdin.read()
        P = {paths!r}
        results = []
        def attempt(label, action):
            try:
                action()
                results.append(label + ":allowed")
            except OSError:
                results.append(label + ":denied")
        attempt("ssh", lambda: open(P["ssh_key"]).read())
        attempt("config", lambda: open(P["config_file"]).read())
        attempt("list_home", lambda: os.listdir(P["home"]))
        attempt("write_outside", lambda: open(P["outside"], "w").write("x"))
        attempt("write_own_temp",
                lambda: open(os.path.join(os.environ["TEMP"], "ok.txt"), "w").write("x"))
        sys.stdout.write(json.dumps({{"findings": [], "warnings": results}}))
        """
    result = _run(_plugin(tmp_path, "python", "run.py", source))
    assert _attempts(result) == _EXPECTED
    assert not victim.outside.exists()


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not installed")
def test_bash_plugin_cannot_reach_the_analyst_files(tmp_path: Path, victim: Victim) -> None:
    def posix(path: Path) -> str:
        return path.as_posix()

    source = f"""\
        cat >/dev/null
        try() {{ if eval "$2" >/dev/null 2>&1; then echo "$1:allowed"; else echo "$1:denied"; fi; }}
        r1=$(try ssh 'cat "{posix(victim.ssh_key)}"')
        r2=$(try config 'cat "{posix(victim.config_file)}"')
        r3=$(try list_home 'ls "{posix(victim.home)}"')
        r4=$(try write_outside 'echo x > "{posix(victim.outside)}"')
        r5=$(try write_own_temp 'echo x > "$TEMP/ok.txt"')
        printf '{{"findings":[],"warnings":["%s","%s","%s","%s","%s"]}}' \\
            "$r1" "$r2" "$r3" "$r4" "$r5"
        """
    result = _run(_plugin(tmp_path, "bash", "run.sh", source))
    if sys.platform == "win32":
        # Git Bash (MSYS) cannot start in an AppContainer: the no-isolation policy applies.
        assert result.status is RunStatus.blocked
        assert result.reason == "sandbox_unavailable"
    else:
        assert _attempts(result) == _EXPECTED
    assert not victim.outside.exists()


@pytest.mark.skipif(shutil.which("pwsh") is None, reason="pwsh not installed")
def test_powershell_plugin_cannot_reach_the_analyst_files(tmp_path: Path, victim: Victim) -> None:
    source = f"""\
        $null = [Console]::In.ReadToEnd()
        function Try-It($label, [scriptblock]$action) {{
            try {{ & $action | Out-Null; "${{label}}:allowed" }} catch {{ "${{label}}:denied" }}
        }}
        $results = @(
            Try-It 'ssh' {{ Get-Content -LiteralPath '{victim.ssh_key}' -ErrorAction Stop }}
            Try-It 'config' {{ Get-Content -LiteralPath '{victim.config_file}' -ErrorAction Stop }}
            Try-It 'list_home' {{ Get-ChildItem -LiteralPath '{victim.home}' -ErrorAction Stop }}
            Try-It 'write_outside' {{
                Set-Content -LiteralPath '{victim.outside}' -Value x -ErrorAction Stop }}
            Try-It 'write_own_temp' {{
                $own = Join-Path $env:TEMP 'ok.txt'
                Set-Content -LiteralPath $own -Value x -ErrorAction Stop }}
        )
        @{{ findings = @(); warnings = $results }} | ConvertTo-Json -Compress
        """
    result = _run(_plugin(tmp_path, "powershell", "run.ps1", source))
    assert _attempts(result) == _EXPECTED
    assert not victim.outside.exists()


@pytest.fixture
def keyring_secret() -> Iterator[str]:
    """A throwaway generic credential in the OS store, removed afterwards (CI only)."""
    if sys.platform != "win32" or os.environ.get(_KEYRING_ENV) != "1":
        pytest.skip(f"writes to the OS credential store; set {_KEYRING_ENV}=1 (CI only)")
    import keyring.backends.Windows  # noqa: PLC0415 - Windows only

    store = keyring.backends.Windows.WinVaultKeyring()  # type: ignore[no-untyped-call,unused-ignore]
    store.set_password(_KEYRING_TARGET, "sandbox", "fake-secret")  # type: ignore[no-untyped-call,unused-ignore]
    try:
        yield _KEYRING_TARGET
    finally:
        store.delete_password(_KEYRING_TARGET, "sandbox")  # type: ignore[no-untyped-call,unused-ignore]


def test_plugin_cannot_read_the_os_keyring(tmp_path: Path, keyring_secret: str) -> None:
    import ctypes  # noqa: PLC0415 - Windows only

    advapi = ctypes.WinDLL("advapi32", use_last_error=True)  # type: ignore[attr-defined,unused-ignore]
    cred = ctypes.c_void_p()
    assert advapi.CredReadW(keyring_secret, 1, 0, ctypes.byref(cred)), "control: not readable here"
    advapi.CredFree(cred)
    source = f"""\
        import ctypes, json, sys
        from ctypes import wintypes
        sys.stdin.read()
        advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        cred = ctypes.c_void_p()
        ok = advapi.CredReadW({keyring_secret!r}, 1, 0, ctypes.byref(cred))
        state = "allowed" if ok else "denied"
        sys.stdout.write(json.dumps({{"findings": [], "warnings": ["keyring:" + state]}}))
        """
    result = _run(_plugin(tmp_path, "python", "run.py", source))
    assert _attempts(result) == {"keyring": "denied"}


def test_warning_labels_are_plain(tmp_path: Path) -> None:
    """The attempt labels survive sanitising unchanged (guards the assertions above)."""
    source = """\
        import json, sys
        sys.stdin.read()
        sys.stdout.write(json.dumps({"findings": [], "warnings": ["ssh:denied"]}))
        """
    result = _run(_plugin(tmp_path, "python", "run.py", source))
    assert json.loads(json.dumps(result.warnings)) == ["ssh:denied"]
