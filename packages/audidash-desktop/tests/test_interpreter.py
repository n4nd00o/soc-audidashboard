import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from audidash_desktop import interpreter
from audidash_desktop.interpreter import (
    VERSION_TIMEOUT_S,
    InterpreterCheck,
    check_interpreter,
    detect_interpreter,
    parse_version,
)


def fake_run(output: str, *, returncode: int = 0, stream: str = "stdout") -> Any:
    calls: list[dict[str, Any]] = []

    def run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append({"cmd": cmd, **kwargs})
        out, err = (output, "") if stream == "stdout" else ("", output)
        return subprocess.CompletedProcess(cmd, returncode, out, err)

    run.calls = calls  # type: ignore[attr-defined]
    return run


@pytest.fixture
def exe(tmp_path: Path) -> Path:
    path = tmp_path / "python-fake"
    path.write_text("", encoding="utf-8")
    return path


def test_parse_version() -> None:
    assert parse_version("Python 3.12.1") == (3, 12, 1)
    assert parse_version("Python 3.14.0rc2\n") == (3, 14, 0)
    assert parse_version("garbage") is None
    assert parse_version("") is None


def test_version_check_accepts_3_12_and_runs_with_timeout(
    exe: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run = fake_run("Python 3.12.4")
    monkeypatch.setattr("audidash_desktop.interpreter.subprocess.run", run)
    check = check_interpreter(str(exe))
    assert check.ok
    assert check.version == "3.12.4"
    assert run.calls[0]["cmd"] == [str(exe), "--version"]
    assert run.calls[0]["timeout"] == VERSION_TIMEOUT_S == 10


def test_version_is_read_from_stderr_too(exe: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "audidash_desktop.interpreter.subprocess.run", fake_run("Python 3.13.0", stream="stderr")
    )
    assert check_interpreter(str(exe)).ok


def test_old_python_is_rejected_in_portuguese(exe: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("audidash_desktop.interpreter.subprocess.run", fake_run("Python 3.11.9"))
    check = check_interpreter(str(exe))
    assert not check.ok
    assert "3.12" in check.message


@pytest.mark.parametrize("output", ["", "not python", "Python x.y"])
def test_unparseable_output_is_rejected(
    exe: Path, monkeypatch: pytest.MonkeyPatch, output: str
) -> None:
    monkeypatch.setattr("audidash_desktop.interpreter.subprocess.run", fake_run(output))
    assert not check_interpreter(str(exe)).ok


def test_nonzero_exit_is_rejected(exe: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "audidash_desktop.interpreter.subprocess.run", fake_run("Python 3.12.1", returncode=1)
    )
    assert not check_interpreter(str(exe)).ok


def test_timeout_and_oserror_are_reported(exe: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def slow(cmd: list[str], **_k: Any) -> None:
        raise subprocess.TimeoutExpired(cmd, VERSION_TIMEOUT_S)

    monkeypatch.setattr("audidash_desktop.interpreter.subprocess.run", slow)
    timed_out = check_interpreter(str(exe))
    assert not timed_out.ok
    assert "10" in timed_out.message

    def broken(*_a: Any, **_k: Any) -> None:
        raise OSError("boom")

    monkeypatch.setattr("audidash_desktop.interpreter.subprocess.run", broken)
    assert not check_interpreter(str(exe)).ok


def test_missing_or_empty_path_is_rejected(tmp_path: Path) -> None:
    assert not check_interpreter(str(tmp_path / "nope")).ok
    assert not check_interpreter("").ok
    assert not check_interpreter("bad\x00path").ok


def test_real_interpreter_passes() -> None:
    assert check_interpreter(sys.executable).ok


def test_detect_prefers_python3_then_python_then_launcher(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    found = {"python3": "/usr/bin/python3", "python": "/usr/bin/python"}
    monkeypatch.setattr("audidash_desktop.interpreter.shutil.which", lambda name: found.get(name))
    monkeypatch.setattr(interpreter, "_launcher_path", lambda: "C:/py312/python.exe")
    monkeypatch.setattr(interpreter, "IS_WINDOWS", True)
    seen: list[str] = []

    def check(path: str) -> InterpreterCheck:
        seen.append(path)
        return InterpreterCheck(path == "C:/py312/python.exe", "3.12.0", "")

    monkeypatch.setattr(interpreter, "check_interpreter", check)
    assert detect_interpreter() == "C:/py312/python.exe"
    assert seen == ["/usr/bin/python3", "/usr/bin/python", "C:/py312/python.exe"]


def test_detect_returns_none_when_nothing_valid(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("audidash_desktop.interpreter.shutil.which", lambda _n: None)
    monkeypatch.setattr(interpreter, "IS_WINDOWS", False)
    assert detect_interpreter() is None


def test_detect_skips_invalid_candidates(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("audidash_desktop.interpreter.shutil.which", lambda n: f"/bin/{n}")
    monkeypatch.setattr(interpreter, "IS_WINDOWS", False)
    monkeypatch.setattr(
        interpreter,
        "check_interpreter",
        lambda p: InterpreterCheck(p.endswith("python"), "3.12.0", ""),
    )
    assert detect_interpreter() == "/bin/python"
