"""Windows AppContainer backend: runtime copy, folder grants, child process and loopback."""

import subprocess
import sys
import time
from pathlib import Path

import pytest

if sys.platform != "win32":
    pytest.skip("AppContainer is Windows only", allow_module_level=True)
assert sys.platform == "win32"  # for mypy: the rest of the module is Windows only

from audidash_core.manifest import Runtime  # noqa: E402
from audidash_core.sandbox import SandboxError, windows  # noqa: E402


@pytest.fixture
def backend(tmp_path: Path) -> windows.AppContainerSandbox:
    return windows.AppContainerSandbox(runtime_cache=tmp_path / "runtimes")


def _base_python() -> Path:
    return Path(getattr(sys, "_base_executable", sys.executable))


def test_the_python_runtime_is_copied_once_and_reused(
    backend: windows.AppContainerSandbox, tmp_path: Path
) -> None:
    first = backend.interpreter(Runtime.python, Path(sys.executable))
    second = backend.interpreter(Runtime.python, Path(sys.executable))
    assert first == second
    assert first.is_relative_to(tmp_path / "runtimes")
    assert first.name.lower() == "python.exe"
    assert (first.parent / "Lib" / "os.py").is_file()
    assert not (first.parent / "Lib" / "site-packages").exists()


def test_a_venv_launcher_resolves_to_its_base_runtime(
    backend: windows.AppContainerSandbox,
) -> None:
    assert windows.base_runtime_dir(Path(sys.executable)) == _base_python().parent


def test_a_folder_without_python_is_refused(
    backend: windows.AppContainerSandbox, tmp_path: Path
) -> None:
    fake = tmp_path / "python.exe"
    fake.write_bytes(b"")
    with pytest.raises(SandboxError):
        backend.interpreter(Runtime.python, fake)


def test_powershell_is_used_where_it_is(
    backend: windows.AppContainerSandbox, tmp_path: Path
) -> None:
    exe = tmp_path / "pwsh.exe"
    assert backend.interpreter(Runtime.powershell, exe) == exe


def test_bash_is_refused(backend: windows.AppContainerSandbox, tmp_path: Path) -> None:
    with pytest.raises(SandboxError):
        backend.interpreter(Runtime.bash, tmp_path / "bash.exe")


def _spawn(backend: windows.AppContainerSandbox, root: Path, code: str) -> windows.ContainedProcess:
    home = root / "home"
    home.mkdir(parents=True, exist_ok=True)
    python = backend.interpreter(Runtime.python, Path(sys.executable))
    return backend.spawn(
        [str(python), "-I", "-S", "-c", code],
        allowed_read=[],
        allowed_write=[home],
        cwd=home,
        env={"SYSTEMROOT": r"C:\Windows", "TEMP": str(home), "TMP": str(home)},
        job=None,
        loopback=False,
    )


def test_a_contained_child_talks_over_pipes(
    backend: windows.AppContainerSandbox, tmp_path: Path
) -> None:
    child = _spawn(
        backend,
        tmp_path / "run",
        "import sys; data = sys.stdin.read(); sys.stdout.write(data.upper());"
        " sys.stderr.write('note'); sys.exit(3)",
    )
    assert child.stdin is not None and child.stdout is not None and child.stderr is not None
    child.stdin.write(b"hello")
    child.stdin.close()
    assert child.stdout.read() == b"HELLO"
    # Python 3.12/3.13 may first warn "Failed to find real location of ..." on stderr when it
    # cannot resolve its own path inside the container (seen on CI runners); it is harmless.
    assert child.stderr.read().splitlines()[-1] == b"note"
    assert child.wait(timeout=30) == 3
    assert child.returncode == 3
    assert child.poll() == 3


def test_wait_times_out_and_kill_stops_the_child(
    backend: windows.AppContainerSandbox, tmp_path: Path
) -> None:
    child = _spawn(backend, tmp_path / "run", "import time; time.sleep(60)")
    started = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        child.wait(timeout=0.2)
    assert child.poll() is None
    child.kill()
    assert child.wait(timeout=10) != 0
    assert time.monotonic() - started < 15


def test_grants_are_given_only_to_the_listed_folders(
    backend: windows.AppContainerSandbox, tmp_path: Path
) -> None:
    secret = tmp_path / "secret.txt"
    secret.write_text("x", encoding="utf-8")
    child = _spawn(
        backend,
        tmp_path / "run",
        f"import sys\ntry:\n open({str(secret)!r}).read(); print('allowed')\n"
        "except OSError:\n print('denied')",
    )
    assert child.stdin is not None and child.stdout is not None
    child.stdin.close()
    assert child.stdout.read().strip() == b"denied"
    child.wait(timeout=30)


@pytest.mark.parametrize(
    ("listing", "expected"),
    [
        ("Lista de isenções de loopback\n\n[1] -----\n    SID:  S-1-15-2-1-2-3\n", True),
        ("Loopback Exempted AppContainers\n\n[1] ---\n    SID:  S-1-15-2-9-9-9\n", False),
        ("", False),
    ],
)
def test_loopback_exemption_is_read_from_the_listing(listing: str, expected: bool) -> None:
    assert windows.sid_in_exemptions(listing, "S-1-15-2-1-2-3") is expected


def test_the_profile_sid_is_an_appcontainer_sid(backend: windows.AppContainerSandbox) -> None:
    assert backend.sid.startswith("S-1-15-2-")


def test_exit_is_reported_consistently(
    backend: windows.AppContainerSandbox, tmp_path: Path
) -> None:
    child = _spawn(backend, tmp_path / "run", "raise SystemExit(7)")
    assert child.stdin is not None
    child.stdin.close()
    assert child.wait() == 7
    assert child.wait(timeout=0) == 7
    assert child.poll() == 7
    child.kill()  # after exit: a no-op, never a stale handle
    assert child.returncode == 7


def test_concurrent_kill_poll_and_wait_are_safe(
    backend: windows.AppContainerSandbox, tmp_path: Path
) -> None:
    import threading

    child = _spawn(backend, tmp_path / "run", "import time; time.sleep(60)")
    errors: list[BaseException] = []

    def hammer() -> None:
        try:
            for _ in range(200):
                child.poll()
                child.kill()
        except BaseException as exc:  # noqa: BLE001 - collected for the assertion
            errors.append(exc)

    threads = [threading.Thread(target=hammer) for _ in range(4)]
    for thread in threads:
        thread.start()
    child.wait(timeout=30)
    for thread in threads:
        thread.join(30)
    assert errors == []
    assert child.returncode is not None


def test_the_loopback_profile_is_separate(backend: windows.AppContainerSandbox) -> None:
    assert backend.loopback_sid.startswith("S-1-15-2-")
    assert backend.loopback_sid != backend.sid


def test_a_failed_exemption_returns_false(
    backend: windows.AppContainerSandbox, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(_sid: str) -> bool:
        raise OSError("CheckNetIsolation missing")

    monkeypatch.setattr(windows, "allow_loopback", boom)
    assert backend.exempt_loopback() is False


def test_exemption_targets_only_the_loopback_profile(
    backend: windows.AppContainerSandbox, monkeypatch: pytest.MonkeyPatch
) -> None:
    exempted: list[str] = []

    def record(sid: str) -> bool:
        exempted.append(sid)
        return True

    monkeypatch.setattr(windows, "allow_loopback", record)
    assert backend.exempt_loopback() is True
    assert exempted == [backend.loopback_sid]
