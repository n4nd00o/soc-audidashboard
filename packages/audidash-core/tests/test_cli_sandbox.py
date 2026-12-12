"""The CLI applies the no-isolation policy, says when a plugin runs unisolated, and manages it."""

import base64
from pathlib import Path

import pytest
from audidash_core import sandbox
from audidash_core.catalog import build_index, sign_index
from audidash_core.cli import main
from audidash_core.messages import UNSANDBOXED_RAN, UNSANDBOXED_WARNING
from audidash_core.testing import PassthroughSandbox
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_cli import make_plugin


def _sign(plugins_dir: Path) -> Path:
    """Sign ``plugins_dir`` with a fresh key; returns the public key file (outside the dir)."""
    key = Ed25519PrivateKey.generate()
    index = build_index(plugins_dir)
    (plugins_dir / "index.json").write_bytes(index)
    (plugins_dir / "index.sig").write_bytes(base64.b64encode(sign_index(index, key)))
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    public = plugins_dir.parent / "catalog.pub"
    public.write_bytes(base64.b64encode(raw))
    return public


def _run_demo(plugins_dir: Path, *extra: str) -> int:
    argv = ["run", "demo-plugin", "--target", "h", "--target-type", "local", "--yes"]
    return main([*argv, "--plugins-dir", str(plugins_dir), *extra])


class _Exemptable(PassthroughSandbox):
    name = "AppContainer"
    protects_keyring = True

    def __init__(self, *, allowed: bool = False, exempt_ok: bool = True) -> None:
        self.allowed = allowed
        self.exempt_ok = exempt_ok
        self.exempt_calls = 0

    def loopback_allowed(self) -> bool:
        return self.allowed

    def exempt_loopback(self) -> bool:
        self.exempt_calls += 1
        return self.exempt_ok


def test_official_plugins_run_unisolated_with_a_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    plugins = tmp_path / "plugins"
    make_plugin(plugins)
    public = _sign(plugins)
    monkeypatch.setattr(sandbox, "current", lambda: None)

    code = _run_demo(plugins, "--public-key", str(public))
    captured = capsys.readouterr()
    assert code == 0, captured
    assert UNSANDBOXED_RAN in captured.err
    assert "DEMO-1" in captured.out


def test_community_plugins_are_blocked_without_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    plugins = tmp_path / "plugins"
    make_plugin(plugins)
    monkeypatch.setattr(sandbox, "current", lambda: None)

    code = _run_demo(plugins)
    captured = capsys.readouterr()
    assert code == 1
    report = captured.out[captured.out.index("Status:") :]
    assert report.startswith("Status: blocked (isolamento indisponível neste sistema")
    assert "DEMO-1" not in report  # the source review above shows it; the report has no findings
    assert UNSANDBOXED_RAN not in captured.err  # it never ran


def test_isolated_runs_show_no_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    plugins = tmp_path / "plugins"
    make_plugin(plugins)
    monkeypatch.setattr(sandbox, "current", _Exemptable)

    code = _run_demo(plugins)
    captured = capsys.readouterr()
    assert code == 0, captured
    assert UNSANDBOXED_RAN not in captured.err
    assert UNSANDBOXED_WARNING not in captured.err


def test_status_reports_the_mechanism(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sandbox, "current", lambda: _Exemptable(allowed=False))
    assert main(["sandbox", "status"]) == 0
    out = capsys.readouterr().out
    assert "AppContainer" in out
    assert "chaveiro: protegido" in out
    assert "loopback (127.0.0.1): bloqueado" in out


def test_status_without_isolation(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sandbox, "current", lambda: None)
    assert main(["sandbox", "status"]) == 0
    out = capsys.readouterr().out
    assert "isolamento: indisponível" in out
    assert "community" in out


def test_allow_loopback_exempts_the_profile(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    backend = _Exemptable(allowed=False)
    monkeypatch.setattr(sandbox, "current", lambda: backend)
    assert main(["sandbox", "allow-loopback"]) == 0
    assert backend.exempt_calls == 1
    assert "liberado" in capsys.readouterr().out


def test_allow_loopback_reports_a_refusal(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    backend = _Exemptable(allowed=False, exempt_ok=False)
    monkeypatch.setattr(sandbox, "current", lambda: backend)
    assert main(["sandbox", "allow-loopback"]) == 1
    assert "administrador" in capsys.readouterr().err


def test_allow_loopback_is_a_no_op_when_already_allowed(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    backend = _Exemptable(allowed=True)
    monkeypatch.setattr(sandbox, "current", lambda: backend)
    assert main(["sandbox", "allow-loopback"]) == 0
    assert backend.exempt_calls == 0


def test_allow_loopback_without_isolation(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sandbox, "current", lambda: None)
    assert main(["sandbox", "allow-loopback"]) == 0
    assert "nada a liberar" in capsys.readouterr().out


class _FilesOnly(_Exemptable):
    name = "Landlock"
    protects_keyring = False


def test_a_files_only_sandbox_warns_that_the_keyring_is_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from audidash_core.messages import KEYRING_UNPROTECTED

    plugins = tmp_path / "plugins"
    make_plugin(plugins)
    monkeypatch.setattr(sandbox, "current", _FilesOnly)

    code = _run_demo(plugins)
    captured = capsys.readouterr()
    assert code == 0, captured
    assert KEYRING_UNPROTECTED in captured.err
    assert UNSANDBOXED_RAN not in captured.err
