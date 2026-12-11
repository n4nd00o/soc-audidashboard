"""Operating-system isolation for local plugin runs.

A backend restricts what the plugin's process can read: its verified copy, the SDK copy and the
interpreter, and it can write only to its own temporary folder. The network stays open (web,
port and cloud plugins need it). ``current()`` is the backend of this system, or None when there
is none; the runner then applies the no-isolation policy (community plugins are blocked).

Windows uses an AppContainer (:mod:`audidash_core.sandbox.windows`). Linux and macOS have no
backend yet.
"""

import contextlib
import ipaddress
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol
from urllib.parse import urlsplit

from audidash_core.catalog import Trust
from audidash_core.manifest import Runtime
from audidash_core.proc import ChildProcess

__all__ = [
    "Sandbox",
    "SandboxError",
    "SandboxStatus",
    "current",
    "is_loopback_target",
    "may_run_unsandboxed",
    "status",
]


class SandboxError(RuntimeError):
    """The sandbox cannot run this plugin (for example, its interpreter cannot be staged)."""


class Sandbox(Protocol):
    """One isolation mechanism."""

    name: str
    protects_keyring: bool

    def loopback_allowed(self) -> bool:
        """True when a contained plugin may connect to this machine (127.0.0.1, ::1)."""
        ...

    def exempt_loopback(self) -> bool:
        """Let contained plugins reach this machine (may need an administrator); True if done."""
        ...

    def interpreter(self, runtime: Runtime, exe: Path) -> Path:
        """The interpreter to start inside the sandbox in place of ``exe``.

        Raises :class:`SandboxError` when the runtime cannot be used inside the sandbox.
        """
        ...

    def spawn(
        self,
        argv: Sequence[str],
        *,
        allowed_read: Sequence[Path],
        allowed_write: Sequence[Path],
        cwd: Path,
        env: Mapping[str, str],
        job: int | None,
    ) -> ChildProcess:
        """Start ``argv`` contained, with stdin, stdout and stderr pipes.

        ``job`` is a Windows Job object handle the process must start in (or None).
        """
        ...


@dataclass(frozen=True)
class SandboxStatus:
    """What the CLI and the desktop app show about isolation on this system."""

    mechanism: str | None
    protects_keyring: bool
    loopback_allowed: bool

    @property
    def active(self) -> bool:
        return self.mechanism is not None


_backend: Sandbox | None = None
_probed = False


def _detect() -> Sandbox | None:
    if sys.platform == "win32":
        from audidash_core.sandbox import windows  # noqa: PLC0415 - Windows only

        with contextlib.suppress(SandboxError, OSError):
            return windows.AppContainerSandbox()
    return None


def current() -> Sandbox | None:
    """The sandbox backend of this system, or None when plugins cannot be isolated here."""
    global _backend, _probed  # noqa: PLW0603 - probed once per process
    if not _probed:
        _backend = _detect()
        _probed = True
    return _backend


def status() -> SandboxStatus:
    """The isolation state of this system."""
    backend = current()
    if backend is None:
        return SandboxStatus(mechanism=None, protects_keyring=False, loopback_allowed=True)
    return SandboxStatus(
        mechanism=backend.name,
        protects_keyring=backend.protects_keyring,
        loopback_allowed=backend.loopback_allowed(),
    )


def may_run_unsandboxed(trust: Trust) -> bool:
    """The no-isolation policy: official and verified plugins may run unisolated, community not."""
    return trust is not Trust.community


def _host(target: str) -> str:
    text = target.strip()
    if "://" in text:
        return (urlsplit(text).hostname or "").lower()
    if text.startswith("["):  # [::1]:443
        return text[1:].split("]", 1)[0].lower()
    if text.count(":") == 1:  # host:port
        return text.split(":", 1)[0].lower()
    return text.lower()


def is_loopback_target(target: str) -> bool:
    """True when ``target`` names this machine: localhost, 127.0.0.0/8 or ::1."""
    host = _host(target)
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False
