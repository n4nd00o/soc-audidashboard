"""The sandbox interface and the runner's policy when no isolation is available."""

import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest
from audidash_core import sandbox
from audidash_core.manifest import Runtime, TargetType
from audidash_core.messages import REASON_LABELS
from audidash_core.proc import ChildProcess
from audidash_core.runner import RunInput, RunStatus, run_local
from test_runner import make_plugin


def _input(target: str = "host-01") -> RunInput:
    return RunInput(target=target, target_type=TargetType.local)


class _NoLoopback:
    """A sandbox that refuses loopback and must never be asked to spawn."""

    name = "fake"
    protects_keyring = True

    def loopback_allowed(self) -> bool:
        return False

    def exempt_loopback(self) -> bool:
        return False

    def interpreter(self, runtime: Runtime, exe: Path) -> Path:
        return exe

    def spawn(
        self,
        argv: Sequence[str],
        *,
        allowed_read: Sequence[Path],
        allowed_write: Sequence[Path],
        cwd: Path,
        env: Mapping[str, str],
        job: int | None,
        loopback: bool,
    ) -> ChildProcess:
        raise AssertionError("a loopback target must be refused before spawning")


class _BrokenInterpreter(_NoLoopback):
    def interpreter(self, runtime: Runtime, exe: Path) -> Path:
        raise sandbox.SandboxError("cannot stage the runtime")


@pytest.mark.parametrize(
    "target",
    [
        "127.0.0.1",
        "127.0.0.53",
        "localhost",
        "LOCALHOST",
        "app.localhost",
        "::1",
        "[::1]:8443",
        "127.0.0.1:8080",
        "http://127.0.0.1:8080/path",
        "https://localhost",
        "https://[::1]/",
        "127.1",
        "2130706433",
        "0x7f.0.0.1",
        "localhost.",
        "//127.0.0.1",
        "::ffff:127.0.0.1",
    ],
)
def test_loopback_targets_are_recognised(target: str) -> None:
    assert sandbox.is_loopback_target(target)


@pytest.mark.parametrize(
    "target",
    [
        "host-01",
        "10.0.0.5",
        "192.168.1.10:22",
        "https://example.com",
        "localhost.example.com",
        "",
        "http://[bad",
    ],
)
def test_other_targets_are_not_loopback(target: str) -> None:
    assert not sandbox.is_loopback_target(target)


def test_each_system_detects_its_sandbox() -> None:
    backend = sandbox._detect()  # the real detection, not the test stand-in
    if sys.platform == "win32":
        assert backend is not None
        assert backend.name == "AppContainer"
        assert backend.protects_keyring
    elif sys.platform.startswith("linux"):
        assert backend is not None, "neither bubblewrap nor Landlock works here"
        assert backend.name in ("bubblewrap", "Landlock")
    else:
        assert backend is not None
        assert backend.name == "Seatbelt"
        assert backend.protects_keyring


def test_status_describes_the_current_backend(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sandbox, "current", lambda: None)
    status = sandbox.status()
    assert status.mechanism is None
    assert not status.active
    assert not status.protects_keyring

    monkeypatch.setattr(sandbox, "current", _NoLoopback)
    status = sandbox.status()
    assert status.mechanism == "fake"
    assert status.active
    assert status.protects_keyring
    assert not status.loopback_allowed


def test_community_runs_are_blocked_without_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sandbox, "current", lambda: None)
    plugin = make_plugin(tmp_path, "emit()\n")
    result = run_local(plugin, _input())
    assert result.status is RunStatus.blocked
    assert result.reason == "sandbox_unavailable"
    assert result.sandboxed is None  # it did not run at all


def test_trusted_runs_proceed_without_isolation_and_say_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sandbox, "current", lambda: None)
    plugin = make_plugin(tmp_path, "emit()\n")
    result = run_local(plugin, _input(), allow_unsandboxed=True)
    assert result.status is RunStatus.ok, result
    assert result.sandboxed is False


def test_a_runtime_the_sandbox_cannot_use_falls_back_to_the_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sandbox, "current", _BrokenInterpreter)
    plugin = make_plugin(tmp_path, "emit()\n")

    blocked = run_local(plugin, _input())
    assert blocked.status is RunStatus.blocked
    assert blocked.reason == "sandbox_unavailable"

    trusted = run_local(plugin, _input(), allow_unsandboxed=True)
    assert trusted.status is RunStatus.ok, trusted
    assert trusted.sandboxed is False


def test_loopback_targets_are_refused_when_the_sandbox_blocks_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sandbox, "current", _NoLoopback)
    plugin = make_plugin(tmp_path, "emit()\n")
    result = run_local(plugin, _input("127.0.0.1"), allow_unsandboxed=True)
    assert result.status is RunStatus.blocked
    assert result.reason == "sandbox_loopback_blocked"


@pytest.mark.skipif(sys.platform != "win32", reason="AppContainer is Windows only")
def test_windows_runs_are_sandboxed(tmp_path: Path) -> None:
    plugin = make_plugin(tmp_path, "emit()\n")
    result = run_local(plugin, _input())
    assert result.status is RunStatus.ok, result
    assert result.sandboxed is True


@pytest.mark.parametrize("reason", ["sandbox_unavailable", "sandbox_loopback_blocked"])
def test_sandbox_reasons_have_portuguese_labels(reason: str) -> None:
    assert reason in REASON_LABELS
    assert REASON_LABELS[reason] != reason


def test_the_test_doubles_satisfy_the_protocol() -> None:
    from audidash_core.testing import PassthroughSandbox

    _fake: sandbox.Sandbox = _NoLoopback()
    _passthrough: sandbox.Sandbox = PassthroughSandbox()
    assert _fake.name and _passthrough.name
