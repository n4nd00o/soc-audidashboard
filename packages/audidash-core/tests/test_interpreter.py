import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from audidash_core import interpreter
from audidash_core.interpreter import (
    VERSION_TIMEOUT_S,
    InterpreterCheck,
    check_interpreter,
    detect_interpreter,
    parse_version,
    python_for_plugins,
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
    monkeypatch.setattr("audidash_core.interpreter.subprocess.run", run)
    check = check_interpreter(str(exe))
    assert check.ok
    assert check.version == "3.12.4"
    assert run.calls[0]["cmd"] == [str(exe), "--version"]
    assert run.calls[0]["timeout"] == VERSION_TIMEOUT_S == 10


def test_version_is_read_from_stderr_too(exe: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "audidash_core.interpreter.subprocess.run", fake_run("Python 3.13.0", stream="stderr")
    )
    assert check_interpreter(str(exe)).ok


def test_old_python_is_rejected_in_portuguese(exe: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("audidash_core.interpreter.subprocess.run", fake_run("Python 3.11.9"))
    check = check_interpreter(str(exe))
    assert not check.ok
    assert "3.12" in check.message


@pytest.mark.parametrize("output", ["", "not python", "Python x.y"])
def test_unparseable_output_is_rejected(
    exe: Path, monkeypatch: pytest.MonkeyPatch, output: str
) -> None:
    monkeypatch.setattr("audidash_core.interpreter.subprocess.run", fake_run(output))
    assert not check_interpreter(str(exe)).ok


def test_nonzero_exit_is_rejected(exe: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "audidash_core.interpreter.subprocess.run", fake_run("Python 3.12.1", returncode=1)
    )
    assert not check_interpreter(str(exe)).ok


def test_timeout_and_oserror_are_reported(exe: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def slow(cmd: list[str], **_k: Any) -> None:
        raise subprocess.TimeoutExpired(cmd, VERSION_TIMEOUT_S)

    monkeypatch.setattr("audidash_core.interpreter.subprocess.run", slow)
    timed_out = check_interpreter(str(exe))
    assert not timed_out.ok
    assert "10" in timed_out.message

    def broken(*_a: Any, **_k: Any) -> None:
        raise OSError("boom")

    monkeypatch.setattr("audidash_core.interpreter.subprocess.run", broken)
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
    monkeypatch.setattr("audidash_core.interpreter.shutil.which", lambda name: found.get(name))
    monkeypatch.setattr(
        interpreter, "_launcher_candidates", lambda: ["C:/py314/python.exe", "C:/py312/python.exe"]
    )
    monkeypatch.setattr(interpreter, "IS_WINDOWS", True)
    seen: list[str] = []

    def check(path: str) -> InterpreterCheck:
        seen.append(path)
        return InterpreterCheck(path == "C:/py312/python.exe", "3.12.0", "")

    monkeypatch.setattr(interpreter, "check_interpreter", check)
    assert detect_interpreter() == "C:/py312/python.exe"
    assert seen == [
        "/usr/bin/python3",
        "/usr/bin/python",
        "C:/py314/python.exe",
        "C:/py312/python.exe",
    ]


def test_detect_returns_none_when_nothing_valid(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("audidash_core.interpreter.shutil.which", lambda _n: None)
    monkeypatch.setattr(interpreter, "IS_WINDOWS", False)
    assert detect_interpreter() is None


def test_detect_skips_invalid_candidates(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("audidash_core.interpreter.shutil.which", lambda n: f"/bin/{n}")
    monkeypatch.setattr(interpreter, "IS_WINDOWS", False)
    monkeypatch.setattr(
        interpreter,
        "check_interpreter",
        lambda p: InterpreterCheck(p.endswith("python"), "3.12.0", ""),
    )
    assert detect_interpreter() == "/bin/python"


# ------------------------------------------------------------------ python_for_plugins policy


def test_not_frozen_uses_the_running_interpreter(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delattr(sys, "frozen", raising=False)
    assert python_for_plugins() == Path(sys.executable)
    assert python_for_plugins(Path("/ignored/python")) == Path(sys.executable)


def _freeze(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    # A frozen app's executable is the app itself. Keeping the real one would make the tests
    # depend on the host: on ubuntu-24.04 the venv Python is /usr/bin/python3.
    monkeypatch.setattr(sys, "executable", str(Path("/opt/audidash/audidash-desktop")))
    monkeypatch.setattr(interpreter, "IS_WINDOWS", False)


def test_frozen_never_returns_sys_executable(monkeypatch: pytest.MonkeyPatch) -> None:
    _freeze(monkeypatch)
    monkeypatch.setattr("audidash_core.interpreter.shutil.which", lambda _n, **_k: sys.executable)
    monkeypatch.setattr(interpreter, "_launcher_candidates", lambda: [sys.executable])
    # Every probe "validates", yet the frozen executable itself must never come back.
    monkeypatch.setattr(
        interpreter, "check_interpreter", lambda p: InterpreterCheck(True, "3.12.0", "")
    )
    assert python_for_plugins() is None
    assert python_for_plugins(Path(sys.executable)) is None


def test_frozen_uses_valid_configured_path(exe: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _freeze(monkeypatch)
    monkeypatch.setattr("audidash_core.interpreter.subprocess.run", fake_run("Python 3.12.1"))
    assert python_for_plugins(exe) == exe


def test_frozen_invalid_configured_falls_back_to_detection(
    exe: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _freeze(monkeypatch)
    monkeypatch.setattr(
        "audidash_core.interpreter.shutil.which", lambda n, **_k: "/usr/bin/python3"
    )
    monkeypatch.setattr(
        interpreter,
        "check_interpreter",
        lambda p: InterpreterCheck(p == "/usr/bin/python3", "3.12.0", ""),
    )
    assert python_for_plugins(exe) == Path("/usr/bin/python3")


def test_frozen_nothing_found_is_none(monkeypatch: pytest.MonkeyPatch) -> None:
    _freeze(monkeypatch)
    monkeypatch.setattr("audidash_core.interpreter.shutil.which", lambda _n, **_k: None)
    assert python_for_plugins() is None


def test_windows_skips_candidates_in_the_current_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    planted = tmp_path / "python.exe"
    planted.write_text("", encoding="utf-8")
    real = tmp_path / "bin" / "python3.exe"
    real.parent.mkdir()
    real.write_text("", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(interpreter, "IS_WINDOWS", True)
    found = {"python3": str(planted), "python": str(real)}
    monkeypatch.setattr("audidash_core.interpreter.shutil.which", lambda n, **_k: found.get(n))
    monkeypatch.setattr(interpreter, "_launcher_candidates", lambda: [])
    seen: list[str] = []

    def check(path: str) -> InterpreterCheck:
        seen.append(path)
        return InterpreterCheck(True, "3.12.0", "")

    monkeypatch.setattr(interpreter, "check_interpreter", check)
    assert detect_interpreter() == str(real)
    assert seen == [str(real)]  # the planted one was never even executed


def test_planted_py_launcher_in_cwd_is_never_executed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    planted = tmp_path / "py.exe"
    planted.write_text("", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(interpreter, "IS_WINDOWS", True)
    monkeypatch.setattr("audidash_core.interpreter.shutil.which", lambda _n: str(planted))
    run = fake_run(str(planted))
    monkeypatch.setattr("audidash_core.interpreter.subprocess.run", run)
    assert interpreter._launcher_candidates() == []
    assert run.calls == []


def test_launcher_is_run_by_absolute_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real = tmp_path / "bin" / "py.exe"
    real.parent.mkdir()
    real.write_text("", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("audidash_core.interpreter.shutil.which", lambda _n: str(real))
    run = fake_run("C:/py312/python.exe")
    monkeypatch.setattr("audidash_core.interpreter.subprocess.run", run)
    assert interpreter._launcher_candidates()[0] == "C:/py312/python.exe"
    assert run.calls[0]["cmd"][0] == str(real)


PY314 = r"C:\Program Files\Python314\python.exe"
PY313 = r"C:\Users\me\AppData\Local\Programs\Python\Python313\python.exe"
LIST_PATHS = rf""" -V:3.14 *        {PY314}
 -V:3.13          {PY313}
 -3.12-64         C:\Python312\python.exe
 -V:3.11          C:\Python311\python.exe
"""


def test_launcher_asks_for_the_newest_python_3_then_lists_all_installs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = tmp_path / "bin" / "py.exe"
    real.parent.mkdir()
    real.write_text("", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("audidash_core.interpreter.shutil.which", lambda _n: str(real))
    calls: list[list[str]] = []

    def run(cmd: list[str], **_k: Any) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        if "--list-paths" in cmd:
            return subprocess.CompletedProcess(cmd, 0, LIST_PATHS, "")
        return subprocess.CompletedProcess(cmd, 0, PY314 + "\n", "")

    monkeypatch.setattr("audidash_core.interpreter.subprocess.run", run)
    candidates = interpreter._launcher_candidates()
    assert calls[0][1] == "-3"  # newest installed 3.x, not a pinned 3.12
    assert "-3.12" not in calls[0]
    assert candidates == [
        PY314,  # from `py -3`, de-duplicated against the listing
        PY313,
        r"C:\Python312\python.exe",
        r"C:\Python311\python.exe",  # still gated by check_interpreter (>= 3.12)
    ]


def test_launcher_failures_yield_no_candidates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = tmp_path / "bin" / "py.exe"
    real.parent.mkdir()
    real.write_text("", encoding="utf-8")
    monkeypatch.setattr("audidash_core.interpreter.shutil.which", lambda _n: str(real))

    def broken(cmd: list[str], **_k: Any) -> None:
        raise subprocess.TimeoutExpired(cmd, VERSION_TIMEOUT_S)

    monkeypatch.setattr("audidash_core.interpreter.subprocess.run", broken)
    assert interpreter._launcher_candidates() == []
    monkeypatch.setattr(
        "audidash_core.interpreter.subprocess.run", fake_run("garbage", returncode=1)
    )
    assert interpreter._launcher_candidates() == []


def test_relative_interpreter_paths_are_rejected(
    exe: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run = fake_run("Python 3.12.4")
    monkeypatch.setattr("audidash_core.interpreter.subprocess.run", run)
    monkeypatch.chdir(exe.parent)
    check = check_interpreter(exe.name)  # exists in the CWD, but is not an absolute path
    assert not check.ok
    assert "completo" in check.message
    assert run.calls == []


# ------------------------------------------------------------------ bundled runtime (installer)


def _app_with_runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, windows: bool) -> Path:
    app = tmp_path / "AudiDashboard"
    runtime = app / "runtime" / "python"
    bundled = runtime / "python.exe" if windows else runtime / "bin" / "python3"
    bundled.parent.mkdir(parents=True)
    bundled.write_text("", encoding="utf-8")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(app / "audidash-desktop.exe"))
    monkeypatch.setattr(interpreter, "IS_WINDOWS", windows)
    return bundled


@pytest.mark.parametrize("windows", [True, False])
def test_the_installed_app_prefers_its_bundled_python(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, windows: bool
) -> None:
    bundled = _app_with_runtime(tmp_path, monkeypatch, windows=windows)
    monkeypatch.setattr("audidash_core.interpreter.shutil.which", lambda _n, **_k: "/usr/bin/x")
    monkeypatch.setattr(interpreter, "check_interpreter", lambda p: InterpreterCheck(True, "", ""))
    assert python_for_plugins() == bundled
    assert interpreter.bundled_interpreter() == bundled


def test_a_configured_python_still_wins_over_the_bundled_one(
    tmp_path: Path, exe: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _app_with_runtime(tmp_path, monkeypatch, windows=False)
    monkeypatch.setattr(interpreter, "check_interpreter", lambda p: InterpreterCheck(True, "", ""))
    assert python_for_plugins(exe) == exe


def test_a_broken_bundled_python_falls_back_to_detection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bundled = _app_with_runtime(tmp_path, monkeypatch, windows=False)
    monkeypatch.setattr(
        "audidash_core.interpreter.shutil.which", lambda n, **_k: "/usr/bin/python3"
    )
    monkeypatch.setattr(
        interpreter,
        "check_interpreter",
        lambda p: InterpreterCheck(p != str(bundled), "3.12.0", ""),
    )
    assert python_for_plugins() == Path("/usr/bin/python3")


def test_from_source_there_is_no_bundled_python(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delattr(sys, "frozen", raising=False)
    assert interpreter.bundled_interpreter() is None
