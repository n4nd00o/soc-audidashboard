"""Linux fallback backend: Landlock (files only; the keyring stays reachable, with a warning)."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

if not sys.platform.startswith("linux"):
    pytest.skip("Linux sandbox backends", allow_module_level=True)
assert sys.platform == "linux"  # for mypy: the rest of the module is Linux only

from audidash_core import sandbox  # noqa: E402
from audidash_core.manifest import Runtime, TargetType  # noqa: E402
from audidash_core.runner import RunInput, RunStatus, run_local  # noqa: E402
from audidash_core.sandbox import SandboxError, landlock_launcher, linux  # noqa: E402
from test_sandbox_malicious import _EXPECTED, Victim, _attempts, _plugin, victim  # noqa: E402, F401


def _landlock_works() -> bool:
    try:
        linux.LandlockSandbox()
    except SandboxError:
        return False
    return True


pytestmark = pytest.mark.skipif(not _landlock_works(), reason="Landlock not available here")


@pytest.fixture
def backend() -> linux.LandlockSandbox:
    return linux.LandlockSandbox()


def _run(backend: linux.LandlockSandbox, root: Path, code: str) -> tuple[int, str, str]:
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
    out, err = child.communicate(timeout=60)
    return child.returncode, out.decode().strip(), err.decode()


def test_the_kernel_reports_an_abi() -> None:
    assert landlock_launcher.abi() >= 1


def test_it_says_the_keyring_is_not_protected(backend: linux.LandlockSandbox) -> None:
    assert backend.name == "Landlock"
    assert not backend.protects_keyring  # a path socket (the D-Bus session bus) stays connectable
    assert backend.loopback_allowed()


def test_a_contained_child_runs_and_writes_only_home(
    backend: linux.LandlockSandbox, tmp_path: Path
) -> None:
    secret = tmp_path / "secret.txt"
    secret.write_text("x", encoding="utf-8")
    code = (
        "import os\n"
        "out = []\n"
        f"for path in ({str(secret)!r}, {str(tmp_path)!r}, {str(Path.home())!r}):\n"
        "    try:\n"
        "        open(path).read() if os.path.isfile(path) else os.listdir(path)\n"
        "        out.append('allowed')\n"
        "    except OSError:\n"
        "        out.append('denied')\n"
        "open(os.environ['HOME'] + '/ok.txt', 'w').write('x')\n"
        "print(' '.join(out))"
    )
    code_result = _run(backend, tmp_path / "run", code)
    assert code_result[:2] == (0, "denied denied denied"), code_result
    assert (tmp_path / "run" / "home" / "ok.txt").read_text() == "x"


def test_missing_paths_in_the_spec_are_skipped() -> None:
    system = sorted({os.path.realpath(path) for path in ("/usr", "/bin", "/lib", "/lib64")})
    spec = {"read": ["/nonexistent-dir", *system], "write": [], "devices": []}
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-I", "-S", landlock_launcher.__file__, json.dumps(spec), "/bin/true"],
        capture_output=True,
        check=False,
        timeout=30,
    )
    assert done.returncode == 0, done.stderr


def test_a_bad_spec_is_refused_before_exec() -> None:
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-I", "-S", landlock_launcher.__file__, "not json", "/bin/true"],
        capture_output=True,
        check=False,
        timeout=30,
    )
    assert done.returncode == 126


def test_the_hostile_plugin_cannot_read_the_analyst_files(
    tmp_path: Path, victim: Victim, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sandbox, "current", linux.LandlockSandbox)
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
    plugin = _plugin(tmp_path, "python", "run.py", source)
    result = run_local(plugin, RunInput(target="host-01", target_type=TargetType.local))
    assert result.status is RunStatus.ok, result
    assert _attempts(result) == _EXPECTED
    assert not victim.outside.exists()


def test_linux_falls_back_to_landlock_without_bubblewrap(monkeypatch: pytest.MonkeyPatch) -> None:
    def no_bwrap(*_args: object, **_kwargs: object) -> None:
        raise SandboxError("bubblewrap cannot create its namespaces here")

    monkeypatch.setattr(linux.BwrapSandbox, "__init__", no_bwrap)
    detected = sandbox._detect()
    assert detected is not None
    assert detected.name == "Landlock"


def test_no_landlock_means_no_backend(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(landlock_launcher, "abi", lambda: 0)
    with pytest.raises(SandboxError):
        linux.LandlockSandbox()


def test_signals_to_processes_outside_the_sandbox_are_scoped(
    backend: linux.LandlockSandbox, tmp_path: Path
) -> None:
    if landlock_launcher.abi() < 6:
        pytest.skip("signal scoping needs Landlock ABI 6")
    code = (
        "import os\n"
        "try:\n"
        f"    os.kill({os.getpid()}, 0); print('allowed')\n"
        "except PermissionError:\n"
        "    print('denied')"
    )
    assert _run(backend, tmp_path / "run", code)[:2] == (0, "denied")


@pytest.mark.parametrize("spec", ['{"read": "not-a-list"}', '{"write": [1]}', "[]"])
def test_a_malformed_spec_exits_126(spec: str) -> None:
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-I", "-S", landlock_launcher.__file__, spec, "/bin/true"],
        capture_output=True,
        check=False,
        timeout=30,
    )
    assert done.returncode == 126
