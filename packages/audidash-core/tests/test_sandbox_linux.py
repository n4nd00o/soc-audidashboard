"""Linux backends: bubblewrap (preferred) and the shared POSIX pieces."""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

if not sys.platform.startswith("linux"):
    pytest.skip("Linux sandbox backends", allow_module_level=True)
assert sys.platform == "linux"  # for mypy: the rest of the module is Linux only

from audidash_core.manifest import Runtime  # noqa: E402
from audidash_core.sandbox import SandboxError, linux  # noqa: E402


def _bwrap_works() -> bool:
    try:
        linux.BwrapSandbox()
    except SandboxError:
        return False
    return True


needs_bwrap = pytest.mark.skipif(not _bwrap_works(), reason="bubblewrap not usable here")


@pytest.fixture
def backend() -> linux.BwrapSandbox:
    return linux.BwrapSandbox()


def _spawn(backend: linux.BwrapSandbox, root: Path, code: str) -> subprocess.Popen[bytes]:
    home = root / "home"
    home.mkdir(parents=True, exist_ok=True)
    python = backend.interpreter(Runtime.python, Path(sys.executable))
    child = backend.spawn(
        [str(python), "-I", "-S", "-c", code],
        allowed_read=[],
        allowed_write=[home],
        cwd=home,
        env={"PATH": "/usr/bin:/bin", "HOME": str(home), "TEMP": str(home), "TMPDIR": str(home)},
        job=None,
        loopback=False,
    )
    assert isinstance(child, subprocess.Popen)
    return child


def _run(backend: linux.BwrapSandbox, root: Path, code: str) -> tuple[int, str]:
    child = _spawn(backend, root, code)
    out, _err = child.communicate(timeout=60)
    return child.returncode, out.decode().strip()


def test_the_interpreter_is_the_real_executable(tmp_path: Path) -> None:
    link = tmp_path / "python-link"
    link.symlink_to(sys.executable)
    resolved = linux.real_interpreter(link)
    assert resolved == Path(os.path.realpath(sys.executable))
    assert not resolved.is_symlink()


def test_a_missing_interpreter_is_refused(tmp_path: Path) -> None:
    with pytest.raises(SandboxError):
        linux.real_interpreter(tmp_path / "nope")


@pytest.mark.parametrize(
    ("exe", "root"),
    [
        ("/usr/bin/bash", "/usr"),
        ("/opt/microsoft/powershell/7/pwsh", "/opt/microsoft/powershell/7"),
        ("/home/u/.local/share/uv/python/cpython-3.12/bin/python3.12",
         "/home/u/.local/share/uv/python/cpython-3.12"),
    ],
)  # fmt: skip
def test_the_interpreter_root_is_its_installation(exe: str, root: str) -> None:
    assert linux.interpreter_root(Path(exe)) == Path(root)


@needs_bwrap
def test_a_contained_child_talks_over_pipes(backend: linux.BwrapSandbox, tmp_path: Path) -> None:
    child = _spawn(
        backend,
        tmp_path / "run",
        "import sys; sys.stdout.write(sys.stdin.read().upper()); sys.stderr.write('note');"
        " sys.exit(3)",
    )
    out, err = child.communicate(b"hello", timeout=60)
    assert (child.returncode, out, err) == (3, b"HELLO", b"note")


@needs_bwrap
def test_files_outside_the_grants_are_invisible(
    backend: linux.BwrapSandbox, tmp_path: Path
) -> None:
    secret = tmp_path / "secret.txt"
    secret.write_text("x", encoding="utf-8")
    code = (
        "import os\n"
        f"try:\n open({str(secret)!r}).read(); print('allowed')\n"
        "except OSError:\n print('denied')"
    )
    assert _run(backend, tmp_path / "run", code) == (0, "denied")


@needs_bwrap
def test_the_session_bus_and_the_real_home_are_hidden(
    backend: linux.BwrapSandbox, tmp_path: Path
) -> None:
    runtime_dir = f"/run/user/{os.getuid()}"
    real_home = Path.home().resolve()
    code = (
        "import os, json\n"
        f"home = {str(real_home)!r}\n"
        f"print(json.dumps([os.path.exists({runtime_dir!r}), os.path.exists(home + '/.ssh'),"
        " sorted(os.listdir(home)) if os.path.isdir(home) else []]))"
    )
    returncode, out = _run(backend, tmp_path / "run", code)
    bus_visible, ssh_visible, listing = json.loads(out)
    assert (returncode, bus_visible, ssh_visible) == (0, False, False)
    # Only the empty mount-point skeleton of an interpreter installed under the home may show.
    root = linux.safe_root(linux.real_interpreter(Path(sys.executable)))
    allowed = {root.relative_to(real_home).parts[0]} if root.is_relative_to(real_home) else set()
    assert set(listing) <= allowed


@needs_bwrap
def test_the_home_folder_is_writable(backend: linux.BwrapSandbox, tmp_path: Path) -> None:
    code = "import os; open(os.environ['HOME'] + '/ok.txt', 'w').write('x'); print('ok')"
    assert _run(backend, tmp_path / "run", code) == (0, "ok")
    assert (tmp_path / "run" / "home" / "ok.txt").read_text() == "x"


@needs_bwrap
def test_the_environment_is_only_what_was_given(
    backend: linux.BwrapSandbox, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AUDIDASH_LEAK_CHECK", "leaked")
    code = "import os; print(os.environ.get('AUDIDASH_LEAK_CHECK', 'absent'))"
    assert _run(backend, tmp_path / "run", code) == (0, "absent")


@needs_bwrap
def test_killing_the_group_stops_every_descendant(
    backend: linux.BwrapSandbox, tmp_path: Path
) -> None:
    from audidash_core.proc import ProcessGroup

    home = tmp_path / "run" / "home"
    home.mkdir(parents=True)
    python = backend.interpreter(Runtime.python, Path(sys.executable))
    marker = home / "alive"
    loop = f"import time\nwhile True:\n open({str(marker)!r}, 'w').close(); time.sleep(0.1)"
    code = (
        "import subprocess, sys, time\n"
        f"subprocess.Popen([sys.executable, '-c', {loop!r}])\n"
        "time.sleep(60)"
    )
    with ProcessGroup() as group:
        group.spawn_contained(
            backend,
            [str(python), "-I", "-S", "-c", code],
            allowed_read=[],
            allowed_write=[home],
            cwd=home,
            env={"PATH": "/usr/bin:/bin", "HOME": str(home)},
        )
        deadline = time.monotonic() + 30
        while not marker.exists() and time.monotonic() < deadline:
            time.sleep(0.1)
        assert marker.exists()
    marker.unlink()
    time.sleep(1)
    assert not marker.exists()


def test_loopback_needs_no_exemption() -> None:
    backend = linux.BwrapSandbox.__new__(linux.BwrapSandbox)
    assert backend.loopback_allowed()
    assert backend.exempt_loopback()
    assert backend.protects_keyring


def test_a_bwrap_that_fails_its_probe_is_refused(tmp_path: Path) -> None:
    fake = tmp_path / "bwrap"
    fake.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    fake.chmod(0o755)
    with pytest.raises(SandboxError):
        linux.BwrapSandbox(bwrap=fake)


def test_no_bwrap_is_refused(tmp_path: Path) -> None:
    with pytest.raises(SandboxError):
        linux.BwrapSandbox(bwrap=tmp_path / "missing")


@needs_bwrap
def test_linux_detects_bubblewrap_first() -> None:
    from audidash_core import sandbox

    detected = sandbox._detect()
    assert detected is not None
    assert detected.name == "bubblewrap"


def test_only_the_tls_certificates_of_etc_ssl_are_bound(tmp_path: Path) -> None:
    command = linux.BwrapSandbox.__new__(linux.BwrapSandbox)
    command._bwrap = Path("/usr/bin/bwrap")
    command._disable_userns = False
    args = command.command(
        [sys.executable], allowed_read=[], allowed_write=[tmp_path], cwd=tmp_path, env={}
    )
    bound = {args[i + 1] for i, arg in enumerate(args) if arg == "--ro-bind"}
    assert "/etc/ssl" not in bound
    assert not any(path.startswith("/etc/ssl/private") for path in bound)


@needs_bwrap
def test_nested_user_namespaces_are_disabled_when_supported(
    backend: linux.BwrapSandbox, tmp_path: Path
) -> None:
    if not backend._disable_userns:
        pytest.skip("this bwrap has no --disable-userns")
    code = (
        "import ctypes, os\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        "print('allowed' if libc.unshare(0x10000000) == 0 else 'denied')"  # CLONE_NEWUSER
    )
    assert _run(backend, tmp_path / "run", code) == (0, "denied")


def test_bubblewrap_is_usable_where_ci_requires_it() -> None:
    """In CI (AUDIDASH_REQUIRE_SANDBOX=1) an installed bwrap must work, not silently skip."""
    if os.environ.get("AUDIDASH_REQUIRE_SANDBOX") != "1" or not Path("/usr/bin/bwrap").exists():
        pytest.skip("only where CI requires the sandbox and bubblewrap is installed")
    linux.BwrapSandbox()  # raises with bwrap's own error message when it cannot run
