"""macOS backend: sandbox-exec (Seatbelt) with a deny-by-default profile."""

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

if sys.platform != "darwin":
    pytest.skip("macOS sandbox backend", allow_module_level=True)
assert sys.platform == "darwin"  # for mypy: the rest of the module is macOS only

from audidash_core.manifest import Runtime  # noqa: E402
from audidash_core.sandbox import SandboxError, macos  # noqa: E402


@pytest.fixture
def backend() -> macos.SeatbeltSandbox:
    return macos.SeatbeltSandbox()


def _spawn(backend: macos.SeatbeltSandbox, root: Path, code: str) -> subprocess.Popen[bytes]:
    home = root / "home"
    home.mkdir(parents=True, exist_ok=True)
    python = backend.interpreter(Runtime.python, Path(sys.executable))
    child = backend.spawn(
        [str(python), "-I", "-S", "-c", code],
        allowed_read=[],
        allowed_write=[home],
        cwd=home,
        env={"PATH": "/usr/bin:/bin", "HOME": str(home), "TMPDIR": str(home)},
        job=None,
        loopback=False,
    )
    assert isinstance(child, subprocess.Popen)
    return child


def _run(backend: macos.SeatbeltSandbox, root: Path, code: str) -> tuple[int, str, str]:
    child = _spawn(backend, root, code)
    out, err = child.communicate(timeout=60)
    return child.returncode, out.decode().strip(), err.decode()


def test_macos_detects_seatbelt() -> None:
    from audidash_core import sandbox

    macos.SeatbeltSandbox()  # raises with sandbox-exec's own message when it refuses
    detected = sandbox._detect()
    assert detected is not None
    assert detected.name == "Seatbelt"
    assert detected.protects_keyring


def test_a_contained_child_talks_over_pipes(backend: macos.SeatbeltSandbox, tmp_path: Path) -> None:
    child = _spawn(
        backend,
        tmp_path / "run",
        "import sys; sys.stdout.write(sys.stdin.read().upper()); sys.stderr.write('note');"
        " sys.exit(3)",
    )
    out, err = child.communicate(b"hello", timeout=60)
    assert (child.returncode, out) == (3, b"HELLO"), err
    assert err.splitlines()[-1] == b"note"


def test_files_outside_the_grants_are_denied(
    backend: macos.SeatbeltSandbox, tmp_path: Path
) -> None:
    secret = tmp_path / "secret.txt"
    secret.write_text("x", encoding="utf-8")
    real_home = str(Path.home())
    code = (
        "import os\n"
        "out = []\n"
        f"read = lambda: open({str(secret)!r}).read()\n"
        f"listing = lambda: os.listdir({real_home!r})\n"
        "for action in (read, listing):\n"
        "    try:\n"
        "        action(); out.append('allowed')\n"
        "    except OSError:\n"
        "        out.append('denied')\n"
        "open(os.environ['HOME'] + '/ok.txt', 'w').write('x')\n"
        "print(' '.join(out))"
    )
    result = _run(backend, tmp_path / "run", code)
    assert result[:2] == (0, "denied denied"), result
    assert (tmp_path / "run" / "home" / "ok.txt").read_text() == "x"


def test_the_keychain_service_is_unreachable(
    backend: macos.SeatbeltSandbox, tmp_path: Path
) -> None:
    code = (
        "import subprocess\n"
        "done = subprocess.run(['/usr/bin/security', 'list-keychains'], capture_output=True)\n"
        "print('allowed' if done.returncode == 0 and done.stdout.strip() else 'denied')"
    )
    control = subprocess.run(  # noqa: S603
        ["/usr/bin/security", "list-keychains"],
        capture_output=True,
        check=False,  # noqa: S607
    )
    assert control.returncode == 0, "control: the keychain list works outside the sandbox"
    assert _run(backend, tmp_path / "run", code)[:2] == (0, "denied")


def test_killing_the_group_stops_every_descendant(
    backend: macos.SeatbeltSandbox, tmp_path: Path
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
            env={"PATH": "/usr/bin:/bin", "HOME": str(home), "TMPDIR": str(home)},
        )
        deadline = time.monotonic() + 30
        while not marker.exists() and time.monotonic() < deadline:
            time.sleep(0.1)
        assert marker.exists()
    marker.unlink()
    time.sleep(1)
    assert not marker.exists()


def test_a_missing_sandbox_exec_is_refused(tmp_path: Path) -> None:
    with pytest.raises(SandboxError):
        macos.SeatbeltSandbox(tool=tmp_path / "sandbox-exec")


def test_loopback_needs_no_exemption(backend: macos.SeatbeltSandbox) -> None:
    assert backend.loopback_allowed()
    assert backend.exempt_loopback()


def test_environment_is_only_what_was_given(
    backend: macos.SeatbeltSandbox, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AUDIDASH_LEAK_CHECK", "leaked")
    code = "import os; print(os.environ.get('AUDIDASH_LEAK_CHECK', 'absent'))"
    assert _run(backend, tmp_path / "run", code)[:2] == (0, "absent")
    assert os.environ["AUDIDASH_LEAK_CHECK"] == "leaked"


def test_the_plugin_reads_back_what_it_wrote(
    backend: macos.SeatbeltSandbox, tmp_path: Path
) -> None:
    code = (
        "import os, tempfile\n"
        "home = os.environ['HOME']\n"
        "open(home + '/a.txt', 'w').write('x')\n"
        "with tempfile.NamedTemporaryFile(dir=home) as handle:\n"
        "    handle.write(b'y'); handle.flush()\n"
        "print(open(home + '/a.txt').read(), sorted(os.listdir(home))[:1])"
    )
    assert _run(backend, tmp_path / "run", code)[:2] == (0, "x ['a.txt']")
