"""macOS sandbox backend: ``sandbox-exec`` (Seatbelt) with the profile of :mod:`_seatbelt`.

``sandbox-exec`` applies the profile and execs the command in the same process, so the
runner's process group and ``killpg`` still reach every descendant. Apple marks the tool as
deprecated, though it ships with macOS. The backend runs a real probe, and without it the
no-isolation policy applies.
"""

from __future__ import annotations

import sys

# Reason: a platform guard, not a check; it lets mypy skip this module on other systems.
assert sys.platform == "darwin"  # noqa: S101  # nosec B101

import os

# Reason: runs sandbox-exec from /usr/bin with an argv list; no shell.
import subprocess  # nosec B404
from collections.abc import Mapping, Sequence
from pathlib import Path

from audidash_core.manifest import Runtime
from audidash_core.sandbox import SandboxError
from audidash_core.sandbox._posix import piped, real_interpreter, safe_root, stderr_tail
from audidash_core.sandbox._seatbelt import build_profile

__all__ = ["SeatbeltSandbox"]

_TOOL = Path("/usr/bin/sandbox-exec")
_PROBE_TIMEOUT_S = 15


def _real(path: Path) -> str:
    return os.path.realpath(path)  # /var/folders -> /private/var/folders: Seatbelt sees real paths


class SeatbeltSandbox:
    """The macOS backend; see the module docstring."""

    name = "Seatbelt"
    protects_keyring = True

    def __init__(self, tool: Path = _TOOL) -> None:
        if not tool.is_file():
            raise SandboxError(f"sandbox-exec not found: {tool}")
        self._tool = tool
        self._probe()

    def _probe(self) -> None:
        profile = build_profile(interpreter_root="/usr", read=[], write=[])
        try:
            # Reason: fixed argv (sandbox-exec and /usr/bin/true); shell=False.
            done = subprocess.run(  # noqa: S603  # nosec B603
                [str(self._tool), "-p", profile, "/usr/bin/true"],
                capture_output=True,
                check=False,
                timeout=_PROBE_TIMEOUT_S,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise SandboxError(f"sandbox-exec cannot start: {exc}") from exc
        if done.returncode != 0:
            detail = stderr_tail(done.stderr) or "no message"
            raise SandboxError(
                f"sandbox-exec refused the profile (exit {done.returncode}): {detail}"
            )

    def loopback_allowed(self) -> bool:
        return True  # the profile allows all network access

    def exempt_loopback(self) -> bool:
        return True

    def interpreter(self, runtime: Runtime, exe: Path) -> Path:
        return real_interpreter(exe)

    def command(
        self, argv: Sequence[str], *, allowed_read: Sequence[Path], allowed_write: Sequence[Path]
    ) -> list[str]:
        """The ``sandbox-exec`` command line for ``argv``."""
        profile = build_profile(
            interpreter_root=_real(safe_root(Path(argv[0]))),
            read=[_real(path) for path in allowed_read],
            write=[_real(path) for path in allowed_write],
        )
        return [str(self._tool), "-p", profile, *argv]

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
