"""AppContainer sandbox for Windows.

Every plugin runs in the AppContainer profile ``AudiDashboard.PluginSandbox`` with two network
capabilities (``internetClient`` and ``privateNetworkClientServer``). A run whose target is on
this machine uses ``AudiDashboard.PluginSandbox.Loopback`` instead: the only profile that is ever
exempted from the loopback block, so the exemption never reaches the other runs.

An AppContainer reads only what grants it access: system files, folders granted to "ALL
APPLICATION PACKAGES" (such as Program Files) and the folders this module grants to the profile:

* the run's plugin and SDK copies (read) and its home folder (write), granted before the start;
  they live in the run's temporary folder, which is deleted with the grants when the run ends;
* a copy of the Python runtime (standard library only), made once per interpreter in the user's
  cache folder and granted read access, because a Python installed outside Program Files is
  usually not readable by an AppContainer and its permissions may not be changeable.

Windows keeps an AppContainer from connecting to this machine (127.0.0.1) unless the profile
is exempted, which needs an administrator once: :func:`allow_loopback` (loopback profile only).
"""

from __future__ import annotations

import sys

# Reason: a platform guard, not a check; it lets mypy skip this module on other systems.
assert sys.platform == "win32"  # noqa: S101  # nosec B101

import hashlib
import os
import re
import shutil

# Reason: runs CheckNetIsolation.exe from System32 with a fixed argv; no shell, no user input.
import subprocess  # nosec B404
import uuid
from collections.abc import Mapping, Sequence
from pathlib import Path

from platformdirs import user_cache_dir

from audidash_core.manifest import Runtime
from audidash_core.sandbox import SandboxError
from audidash_core.sandbox._win32 import (
    GENERIC_ALL,
    GENERIC_READ_EXECUTE,
    grant,
    profile_sid,
    system_directory,
)
from audidash_core.sandbox._winproc import ContainedProcess, start

__all__ = [
    "PROFILE_NAME",
    "AppContainerSandbox",
    "ContainedProcess",
    "allow_loopback",
    "base_runtime_dir",
    "default_runtime_cache",
    "sid_in_exemptions",
]

PROFILE_NAME = "AudiDashboard.PluginSandbox"
LOOPBACK_PROFILE_NAME = "AudiDashboard.PluginSandbox.Loopback"
_RUNTIME_LAYOUT = "v2"  # bump when the runtime copy or its grants change
_SKIPPED = frozenset(
    {
        "site-packages",
        "test",
        "tests",
        "tkinter",
        "idlelib",
        "turtledemo",
        "ensurepip",
        "__pycache__",
    }
)
_COMPLETE = ".complete"
_TOOL_TIMEOUT_S = 30


def default_runtime_cache() -> Path:
    """Where Python runtime copies live (the user's cache folder)."""
    return Path(user_cache_dir("audidash", appauthor=False)) / "sandbox-runtimes"


def base_runtime_dir(exe: Path) -> Path:
    """The installation folder behind ``exe``, following a virtual environment to its base."""
    for candidate in (exe.parent / "pyvenv.cfg", exe.parent.parent / "pyvenv.cfg"):
        if candidate.is_file():
            for line in candidate.read_text(encoding="utf-8", errors="replace").splitlines():
                key, _, value = line.partition("=")
                if key.strip().lower() == "home" and value.strip():
                    return Path(value.strip())
    return exe.parent


def _python_dll(base: Path) -> Path | None:
    for dll in sorted(base.glob("python3*.dll")):
        if dll.name.lower() != "python3.dll":
            return dll
    return None


def _runtime_key(base: Path, dll: Path) -> str:
    stat = dll.stat()
    seed = f"{_RUNTIME_LAYOUT}|{str(base.resolve()).lower()}|{dll.name}|{stat.st_size}"
    seed += f"|{stat.st_mtime_ns}"
    return hashlib.sha256(seed.encode()).hexdigest()[:16]


def _ignore(_directory: str, names: list[str]) -> list[str]:
    return [name for name in names if name in _SKIPPED or name.endswith(".pyc")]


def _copy_runtime(base: Path, staging: Path) -> None:
    for item in base.iterdir():
        if item.is_file() and item.suffix.lower() in {".exe", ".dll"}:
            shutil.copy2(item, staging / item.name)
    for folder in ("DLLs", "Lib"):
        if (base / folder).is_dir():
            shutil.copytree(base / folder, staging / folder, ignore=_ignore)
    (staging / _COMPLETE).write_bytes(b"")


def sid_in_exemptions(listing: str, sid: str) -> bool:
    """True when ``sid`` appears as a whole SID in ``CheckNetIsolation LoopbackExempt -s``."""
    return re.search(rf"(?<![\w-]){re.escape(sid)}(?![\w-])", listing) is not None


def _check_net_isolation() -> str:
    tool = system_directory() / "CheckNetIsolation.exe"
    if not tool.is_file():
        raise SandboxError("CheckNetIsolation.exe not found")
    return str(tool)


def allow_loopback(sid: str) -> bool:
    """Exempt the profile from the loopback block; needs an administrator. True on success."""
    # Reason: fixed tool path from System32 and a SID we derived; shell=False.
    done = subprocess.run(  # noqa: S603  # nosec B603
        [_check_net_isolation(), "LoopbackExempt", "-a", f"-p={sid}"],
        capture_output=True,
        check=False,
        timeout=_TOOL_TIMEOUT_S,
    )
    return done.returncode == 0


class AppContainerSandbox:
    """The Windows backend; see the module docstring."""

    name = "AppContainer"
    protects_keyring = True

    def __init__(self, runtime_cache: Path | None = None) -> None:
        self.sid = profile_sid(PROFILE_NAME)
        self.loopback_sid = profile_sid(LOOPBACK_PROFILE_NAME)
        self._runtime_cache = runtime_cache
        self._loopback = False

    def loopback_allowed(self) -> bool:
        if self._loopback:  # cache only the positive answer: an administrator may add it later
            return True
        try:
            # Reason: fixed tool path from System32 and fixed arguments; shell=False.
            done = subprocess.run(  # noqa: S603  # nosec B603
                [_check_net_isolation(), "LoopbackExempt", "-s"],
                capture_output=True,
                check=False,
                timeout=_TOOL_TIMEOUT_S,
            )
        except (OSError, SandboxError, subprocess.SubprocessError):
            return False
        listing = done.stdout.decode(errors="replace")
        self._loopback = sid_in_exemptions(listing, self.loopback_sid)
        return self._loopback

    def exempt_loopback(self) -> bool:
        try:
            done = allow_loopback(self.loopback_sid)
        except (OSError, SandboxError, subprocess.SubprocessError):
            return False
        self._loopback = done
        return done

    def interpreter(self, runtime: Runtime, exe: Path) -> Path:
        if runtime is Runtime.bash:
            # Git Bash's MSYS runtime fails to initialise in an AppContainer (0xC0000142).
            raise SandboxError("bash cannot run inside an AppContainer")
        if runtime is not Runtime.python:
            return exe  # pwsh lives in Program Files, readable by AppContainers
        return self._python_runtime(base_runtime_dir(exe)) / "python.exe"

    def _python_runtime(self, base: Path) -> Path:
        dll = _python_dll(base)
        if (
            dll is None
            or not (base / "python.exe").is_file()
            or not (base / "Lib" / "os.py").is_file()
        ):
            raise SandboxError(f"not a Python installation: {base}")
        cache = self._runtime_cache or default_runtime_cache()
        final = cache / f"python-{_runtime_key(base, dll)}"
        if (final / _COMPLETE).is_file():
            return final
        staging = cache / f".staging-{uuid.uuid4().hex}"
        try:
            staging.mkdir(parents=True)
            for sid in (self.sid, self.loopback_sid):  # copies below inherit the grants
                grant(staging, sid, GENERIC_READ_EXECUTE)
            _copy_runtime(base, staging)
            try:
                staging.rename(final)
            except OSError:
                if not (final / _COMPLETE).is_file():  # not a concurrent copy that won
                    raise
        except OSError as exc:
            raise SandboxError(f"cannot copy the Python runtime: {exc}") from exc
        finally:
            shutil.rmtree(staging, ignore_errors=True)
        return final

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
    ) -> ContainedProcess:
        sid = self.loopback_sid if loopback else self.sid
        for path in allowed_read:
            grant(path, sid, GENERIC_READ_EXECUTE)
        for path in allowed_write:
            grant(path, sid, GENERIC_ALL)
        # CreateProcessW needs LOCALAPPDATA to create an AppContainer process (error 203
        # without it); Windows points it at the container's own folder inside the process.
        local = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return start(argv, sid, cwd, {**env, "LOCALAPPDATA": local}, job)
