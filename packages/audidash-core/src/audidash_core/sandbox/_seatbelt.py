"""The macOS Seatbelt (``sandbox-exec``) profile for one plugin run, generated as text.

Deny by default. Allowed:
- **read:** the system (``/System``, ``/usr``, ``/bin``, ``/private/etc``, time zones), the
  interpreter's installation, and the run's plugin and SDK copies;
- **write:** only the run's home folder, plus a few device files;
- **exec:** the interpreter and the system tools;
- **network:** IP (TCP and UDP) and the DNS resolver's socket, but no other unix socket;
- **file metadata:** everywhere (``stat``), so paths resolve, but not file contents or
  folder listings;
- **mach services:** a few that the C library uses for user and DNS lookups.

The keychain services (``com.apple.SecurityServer``, ``com.apple.securityd``) are never
listed, so the keychain is unreachable.

Kept free of platform imports so the generated text can be tested on any system.
"""

from __future__ import annotations

from collections.abc import Sequence

from audidash_core.sandbox import SandboxError

_SYSTEM_READ = (
    "/System",
    "/usr",
    "/bin",
    "/sbin",
    "/private/etc",
    "/private/var/db/timezone",
    "/Library/Preferences/Logging",
)
# "/" itself (its listing only, not what is below it): dyld reads it at startup and aborts
# without it. The other three are the system symlinks into /private.
_LINKS = ("/", "/etc", "/var", "/tmp")  # noqa: S108  # nosec B108 - the symlinks, into /private
_DEVICES = (
    "/dev/null",
    "/dev/zero",
    "/dev/random",
    "/dev/urandom",
    "/dev/tty",
    "/dev/dtracehelper",
)
_MACH = (
    "com.apple.system.opendirectoryd.libinfo",
    "com.apple.system.notification_center",
    "com.apple.system.logger",
    "com.apple.dnssd.service",
)


def _quote(path: str) -> str:
    if not path.startswith("/") or any(char in path for char in '"\\\n\r\0'):
        raise SandboxError(f"path not usable in a sandbox profile: {path!r}")
    return f'"{path}"'


def _subpaths(paths: Sequence[str]) -> str:
    return " ".join(f"(subpath {_quote(path)})" for path in paths)


def build_profile(*, interpreter_root: str, read: Sequence[str], write: Sequence[str]) -> str:
    """The profile text; every path must be absolute and already resolved (no symlinks)."""
    read_paths = [*_SYSTEM_READ, interpreter_root, *read, *write]  # write does not imply read
    links = " ".join(f"(literal {_quote(link)})" for link in _LINKS)
    devices = " ".join(f"(literal {_quote(device)})" for device in _DEVICES)
    mach = " ".join(f'(global-name "{name}")' for name in _MACH)
    lines = [
        "(version 1)",
        "(deny default)",
        "(allow process-fork)",
        f"(allow process-exec {_subpaths([interpreter_root, '/bin', '/usr/bin'])})",
        "(allow process-info* (target self))",
        "(allow signal (target same-sandbox))",
        "(allow sysctl-read)",
        "(allow file-read-metadata)",
        f"(allow file-read* {_subpaths(read_paths)} {links})",
        # dyld maps libraries executable: a separate operation that deny default also blocks.
        f"(allow file-map-executable {_subpaths([*_SYSTEM_READ, interpreter_root])})",
        f"(allow file-read* file-write-data file-ioctl {devices})",
        f"(allow file-write* {_subpaths(write)})" if write else "",
        # IP only: a unix socket (docker.sock, an agent's socket) is a network operation too.
        "(allow network-outbound (remote ip))",
        "(allow network-bind (local ip))",
        "(allow network-inbound (local ip))",
        '(allow network-outbound (literal "/private/var/run/mDNSResponder"))',  # DNS
        "(allow system-socket)",
        f"(allow mach-lookup {mach})",
        '(allow ipc-posix-shm-read-data (ipc-posix-name "apple.shm.notification_center"))',
    ]
    return "\n".join(line for line in lines if line) + "\n"
