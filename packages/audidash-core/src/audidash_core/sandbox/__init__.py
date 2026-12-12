"""Operating-system isolation for local plugin runs.

A backend restricts what the plugin's process can read: its verified copy, the SDK copy and the
interpreter, and it can write only to its own temporary folder. The network stays open (web,
port and cloud plugins need it). ``current()`` is the backend of this system, or None when there
is none; the runner then applies the no-isolation policy (community plugins are blocked).

Windows uses an AppContainer (:mod:`audidash_core.sandbox.windows`); Linux uses bubblewrap, or
Landlock without it (:mod:`audidash_core.sandbox.linux`); macOS uses ``sandbox-exec``
(:mod:`audidash_core.sandbox.macos`).
"""

import ipaddress
import re
import socket
import sys
from collections.abc import Callable, Mapping, Sequence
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
        """True when a contained plugin may connect to this machine (127.0.0.1, ::1).

        May start a process (Windows): never call it from a GUI thread.
        """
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
        loopback: bool,
    ) -> ChildProcess:
        """Start ``argv`` contained, with stdin, stdout and stderr pipes.

        ``job`` is a Windows Job object handle the process must start in (or None). ``loopback``
        asks for a container that may reach this machine (only for a loopback target).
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


_errors: list[str] = []


def _try(factory: Callable[[], Sandbox]) -> Sandbox | None:
    try:
        return factory()
    except (SandboxError, OSError) as exc:
        _errors.append(f"{type(exc).__name__}: {exc}")
        return None


def _detect() -> Sandbox | None:
    _errors.clear()
    if sys.platform == "win32":
        from audidash_core.sandbox import windows  # noqa: PLC0415 - Windows only

        return _try(windows.AppContainerSandbox)
    if sys.platform == "linux":
        from audidash_core.sandbox import linux  # noqa: PLC0415 - Linux only

        return _try(linux.BwrapSandbox) or _try(linux.LandlockSandbox)
    if sys.platform == "darwin":
        from audidash_core.sandbox import macos  # noqa: PLC0415 - macOS only

        return _try(macos.SeatbeltSandbox)
    return None


def detection_errors() -> list[str]:
    """Why each backend tried by the last detection could not be used (for diagnostics)."""
    return list(_errors)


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


def status_protects_keyring() -> bool:
    """True unless the current sandbox protects files only (cheap: starts no process)."""
    backend = current()
    return backend is None or backend.protects_keyring


def may_run_unsandboxed(trust: Trust) -> bool:
    """The no-isolation policy: official and verified plugins may run unisolated, community not."""
    return trust is not Trust.community


_IPV4_SHORTHAND = re.compile(r"[0-9a-fx.]+")


def _host(target: str) -> str:
    text = target.strip()
    if "://" in text or text.startswith("//"):
        try:
            host = urlsplit(text if "://" in text else f"x:{text}").hostname or ""
        except ValueError:  # a malformed URL such as http://[bad
            return ""
    elif text.startswith("["):  # [::1]:443
        host = text[1:].split("]", 1)[0]
    elif text.count(":") == 1:  # host:port
        host = text.split(":", 1)[0]
    else:
        host = text
    return host.lower().rstrip(".")


def _address(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        # Spellings the resolver accepts too: 127.1, 2130706433, 0x7f.0.0.1.
        if not _IPV4_SHORTHAND.fullmatch(host):
            return None
        try:
            return ipaddress.IPv4Address(socket.inet_aton(host))
        except OSError:
            return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def is_loopback_target(target: str) -> bool:
    """True when ``target`` names this machine: localhost, 127.0.0.0/8 or ::1.

    A hint for a clear refusal, not a gate: the AppContainer itself blocks loopback, and a
    hostname that resolves to 127.0.0.1 is not recognised here.
    """
    host = _host(target)
    if host == "localhost" or host.endswith(".localhost"):
        return True
    address = _address(host) if host else None
    return address is not None and address.is_loopback
