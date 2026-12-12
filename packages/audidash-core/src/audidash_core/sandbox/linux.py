"""Linux sandbox backends.

**bubblewrap** (preferred) runs the plugin in new namespaces with a minimal view of the system:
``/usr`` and the ``/lib*``/``bin`` links, a short list of ``/etc`` files (DNS, TLS certificates,
the dynamic loader, ``passwd``), the interpreter's installation, the run's plugin and SDK copies
(read-only) and its home folder (read-write), with a private ``/proc``, ``/dev`` and ``/tmp``.
The user's home, ``/run/user`` and the D-Bus session socket are not there, so neither are the
analyst's files nor the keyring. The network namespace is shared: plugins need the network,
loopback included. ``--die-with-parent`` and the PID namespace end every descendant with it.

Ubuntu 24.04 restricts unprivileged user namespaces, so a ``bwrap`` binary is not enough: the
backend runs a real probe before it is used.

**Landlock** (kernel 5.13+) is the fallback without bubblewrap: :mod:`landlock_launcher` restricts
the process to the same files and then execs the plugin. It controls files only: a path socket
such as the D-Bus session bus stays connectable, so the keyring is **not** protected
(``protects_keyring`` is False and the CLI and the desktop app say so).
"""

from __future__ import annotations

import sys

# Reason: a platform guard, not a check; it lets mypy skip this module on other systems.
assert sys.platform == "linux"  # noqa: S101  # nosec B101

import json
import os

# Reason: runs bwrap from a fixed system path with an argv list; no shell.
import subprocess  # nosec B404
from collections.abc import Mapping, Sequence
from pathlib import Path

from audidash_core.manifest import Runtime
from audidash_core.sandbox import SandboxError, landlock_launcher
from audidash_core.sandbox._posix import interpreter_root, piped, real_interpreter

__all__ = ["BwrapSandbox", "LandlockSandbox", "interpreter_root", "real_interpreter", "safe_root"]

_BWRAP_CANDIDATES = (Path("/usr/bin/bwrap"), Path("/bin/bwrap"))
_SYSTEM_DIRS = ("/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32")
_SYSTEM_FILES = (
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/pki",
    "/etc/crypto-policies",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/host.conf",
    "/etc/nsswitch.conf",
    "/etc/gai.conf",
    "/etc/passwd",
    "/etc/group",
    "/etc/localtime",
    "/etc/protocols",
    "/etc/services",
    "/etc/alternatives",
)
_PROBE_TIMEOUT_S = 15
_WRAPPER_ENV = {"PATH": "/usr/bin:/bin"}


def safe_root(exe: Path) -> Path:
    """The folder to expose for interpreter ``exe``, never one that holds the user's home.

    ``/bin/bash`` on a non-merged system would give ``/``, and ``~/bin/python3`` would give
    ``~``: fall back to the executable's own folder, and refuse if even that holds the home.
    """
    home = Path.home().resolve()
    for candidate in (interpreter_root(exe), exe.parent):
        if candidate != Path("/") and not home.is_relative_to(candidate):
            return candidate
    raise SandboxError(f"cannot expose the folder of {exe} without the user's home")


def _system_args() -> list[str]:
    args: list[str] = []
    for name in _SYSTEM_DIRS:
        path = Path(name)
        if path.is_symlink():  # merged /usr: /bin -> usr/bin
            args += ["--symlink", os.readlink(path), name]
        elif path.is_dir():
            args += ["--ro-bind", name, name]
    for name in _SYSTEM_FILES:
        if os.path.exists(name):
            args += ["--ro-bind", name, name]
    return args


def _find_bwrap() -> Path:
    for candidate in _BWRAP_CANDIDATES:
        if candidate.is_file():
            return candidate
    raise SandboxError("bubblewrap is not installed")


class BwrapSandbox:
    """The Linux bubblewrap backend; see the module docstring."""

    name = "bubblewrap"
    protects_keyring = True

    def __init__(self, bwrap: Path | None = None) -> None:
        self._bwrap = bwrap if bwrap is not None else _find_bwrap()
        if not self._bwrap.is_file():
            raise SandboxError(f"bubblewrap not found: {self._bwrap}")
        self._probe()

    def _probe(self) -> None:
        true = "/usr/bin/true" if os.path.exists("/usr/bin/true") else "/bin/true"
        argv = [str(self._bwrap), *self._namespace_args(), *_system_args(), "--", true]
        try:
            # Reason: fixed argv (bwrap and /bin/true); shell=False.
            done = subprocess.run(  # noqa: S603  # nosec B603
                argv, capture_output=True, check=False, timeout=_PROBE_TIMEOUT_S, env=_WRAPPER_ENV
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise SandboxError(f"bubblewrap cannot start: {exc}") from exc
        if done.returncode != 0:
            raise SandboxError("bubblewrap cannot create its namespaces here")

    @staticmethod
    def _namespace_args() -> list[str]:
        return [
            "--unshare-all",
            "--share-net",
            "--die-with-parent",
            "--new-session",
            "--clearenv",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",  # noqa: S108  # nosec B108 - a private tmpfs inside the sandbox
        ]

    def loopback_allowed(self) -> bool:
        return True  # the network namespace is shared

    def exempt_loopback(self) -> bool:
        return True

    def interpreter(self, runtime: Runtime, exe: Path) -> Path:
        return real_interpreter(exe)

    def command(
        self,
        argv: Sequence[str],
        *,
        allowed_read: Sequence[Path],
        allowed_write: Sequence[Path],
        cwd: Path,
        env: Mapping[str, str],
    ) -> list[str]:
        """The full ``bwrap`` command line for ``argv``."""
        args = [str(self._bwrap), *self._namespace_args(), *_system_args()]
        root = safe_root(Path(argv[0]))
        args += ["--ro-bind", str(root), str(root)]
        for path in allowed_read:
            args += ["--ro-bind", str(path), str(path)]
        for path in allowed_write:
            args += ["--bind", str(path), str(path)]
        args += ["--chdir", str(cwd)]
        for key, value in env.items():
            args += ["--setenv", key, value]
        return [*args, "--", *argv]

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
    ) -> subprocess.Popen[bytes]:
        command = self.command(
            argv, allowed_read=allowed_read, allowed_write=allowed_write, cwd=cwd, env=env
        )
        return piped(command, cwd, _WRAPPER_ENV)


_DEVICES = ("/dev/null", "/dev/zero", "/dev/random", "/dev/urandom", "/dev/tty")


def _real_system_paths() -> list[str]:
    """The system folders and files a contained plugin may read, symlinks resolved."""
    paths = [os.path.realpath(name) for name in (*_SYSTEM_DIRS, *_SYSTEM_FILES)]
    return sorted({path for path in paths if os.path.exists(path)})


class LandlockSandbox:
    """The Linux Landlock backend (files only); see the module docstring."""

    name = "Landlock"
    protects_keyring = False

    def __init__(self) -> None:
        if landlock_launcher.abi() < 1:
            raise SandboxError("Landlock is not available in this kernel")
        if getattr(sys, "frozen", False):
            raise SandboxError("the Landlock launcher needs a Python interpreter")
        self._launcher = Path(landlock_launcher.__file__)
        base = Path(getattr(sys, "_base_executable", sys.executable))
        self._python = real_interpreter(base)

    def loopback_allowed(self) -> bool:
        return True  # Landlock does not restrict the network

    def exempt_loopback(self) -> bool:
        return True

    def interpreter(self, runtime: Runtime, exe: Path) -> Path:
        return real_interpreter(exe)

    def command(
        self,
        argv: Sequence[str],
        *,
        allowed_read: Sequence[Path],
        allowed_write: Sequence[Path],
    ) -> list[str]:
        """The launcher command line that restricts itself and then execs ``argv``."""
        read = [*_real_system_paths(), str(safe_root(Path(argv[0]))), *map(str, allowed_read)]
        spec = {"read": read, "write": [str(p) for p in allowed_write], "devices": list(_DEVICES)}
        launcher = [str(self._python), "-I", "-S", str(self._launcher)]
        return [*launcher, json.dumps(spec), *argv]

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
    ) -> subprocess.Popen[bytes]:
        command = self.command(argv, allowed_read=allowed_read, allowed_write=allowed_write)
        return piped(command, cwd, env)
