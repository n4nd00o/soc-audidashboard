"""Landlock launcher: restrict this process's file access, then exec the plugin (Linux only).

Run as ``python -I -S landlock_launcher.py SPEC_JSON COMMAND...``; standard library only, since
it runs without site-packages. SPEC_JSON is ``{"read": [...], "write": [...], "devices": [...]}``:
folders and files the plugin may read (and execute), may write, and device files it may read
and write. Missing paths are skipped. ``/proc/self`` (this process, kept by ``execv``) is
readable. Network access is not restricted, nor is connecting to a path socket such as the
D-Bus session bus. On ABI 6+ the process cannot signal processes or reach abstract unix sockets
outside its domain; ptrace of outside processes is always denied by Landlock.

Any failure exits with status 126 before the plugin starts; nothing runs unrestricted.
"""

from __future__ import annotations

import ctypes
import json
import os
import stat
import sys
from collections.abc import Sequence

# Reason: a platform guard, not a check; it lets mypy skip this module on other systems.
assert sys.platform == "linux"  # noqa: S101  # nosec B101

_SYS_CREATE_RULESET = 444  # the same number on every architecture (asm-generic table)
_SYS_ADD_RULE = 445
_SYS_RESTRICT_SELF = 446
_CREATE_RULESET_VERSION = 1
_RULE_PATH_BENEATH = 1
_PR_SET_NO_NEW_PRIVS = 38
_FAILED = 126

EXECUTE = 1 << 0
WRITE_FILE = 1 << 1
READ_FILE = 1 << 2
READ_DIR = 1 << 3
REFER = 1 << 13
TRUNCATE = 1 << 14
IOCTL_DEV = 1 << 15
_ABI1 = (1 << 13) - 1  # EXECUTE .. MAKE_SYM
_FILE_ONLY = EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE | IOCTL_DEV
_READ = EXECUTE | READ_FILE | READ_DIR


class _RulesetAttr(ctypes.Structure):
    _fields_ = [
        ("handled_access_fs", ctypes.c_uint64),
        ("handled_access_net", ctypes.c_uint64),  # 0: the network stays open
        ("scoped", ctypes.c_uint64),  # ABI 6+: no signals or abstract sockets out of the domain
    ]


_SCOPE_ABSTRACT_UNIX_SOCKET = 1 << 0
_SCOPE_SIGNAL = 1 << 1


class _PathBeneathAttr(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


def _libc() -> ctypes.CDLL:
    return ctypes.CDLL(None, use_errno=True)


def abi() -> int:
    """The Landlock ABI version of the running kernel; 0 when Landlock is unavailable."""
    try:
        version = _libc().syscall(_SYS_CREATE_RULESET, None, 0, _CREATE_RULESET_VERSION)
    except (OSError, AttributeError, TypeError):
        return 0
    return max(0, int(version))


def handled_access(version: int) -> int:
    """Every file right the kernel of ABI ``version`` can restrict."""
    rights = _ABI1
    if version >= 2:
        rights |= REFER
    if version >= 3:
        rights |= TRUNCATE
    if version >= 5:
        rights |= IOCTL_DEV
    return rights


def _add(libc: ctypes.CDLL, ruleset: int, path: str, access: int) -> None:
    try:
        fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
    except FileNotFoundError:
        return
    try:
        if not stat.S_ISDIR(os.fstat(fd).st_mode):
            access &= _FILE_ONLY
        rule = _PathBeneathAttr(access, fd)
        if libc.syscall(_SYS_ADD_RULE, ruleset, _RULE_PATH_BENEATH, ctypes.byref(rule), 0):
            raise OSError(ctypes.get_errno(), f"landlock_add_rule failed for {path}")
    finally:
        os.close(fd)


def restrict(read: Sequence[str], write: Sequence[str], devices: Sequence[str]) -> None:
    """Allow only ``read``/``write``/``devices`` (and /proc/self) from now on, irreversibly."""
    version = abi()
    if version < 1:
        raise OSError("Landlock is not available")
    handled = handled_access(version)
    libc = _libc()
    if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0):
        raise OSError(ctypes.get_errno(), "PR_SET_NO_NEW_PRIVS failed")
    if version >= 6:
        attr = _RulesetAttr(handled, 0, _SCOPE_ABSTRACT_UNIX_SOCKET | _SCOPE_SIGNAL)
        size = ctypes.sizeof(_RulesetAttr)
    else:  # older kernels reject the fields they do not know
        attr = _RulesetAttr(handled, 0, 0)
        size = ctypes.sizeof(ctypes.c_uint64)
    ruleset = libc.syscall(_SYS_CREATE_RULESET, ctypes.byref(attr), size, 0)
    if ruleset < 0:
        raise OSError(ctypes.get_errno(), "landlock_create_ruleset failed")
    try:
        for path in [*read, os.path.realpath("/proc/self")]:
            _add(libc, ruleset, path, _READ & handled)
        for path in write:
            _add(libc, ruleset, path, handled)
        for path in devices:
            _add(libc, ruleset, path, (READ_FILE | WRITE_FILE | IOCTL_DEV) & handled)
        if libc.syscall(_SYS_RESTRICT_SELF, ruleset, 0):
            raise OSError(ctypes.get_errno(), "landlock_restrict_self failed")
    finally:
        os.close(ruleset)


def _paths(spec: object, key: str) -> list[str]:
    if not isinstance(spec, dict):
        raise ValueError("the spec must be an object")
    value = spec.get(key, [])
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError(f"{key} must be a list of paths")
    return value


def main(argv: Sequence[str]) -> int:
    """Apply the spec in ``argv[1]`` and exec ``argv[2:]``; only returns on failure."""
    if len(argv) < 3:
        sys.stderr.write("usage: landlock_launcher.py SPEC_JSON COMMAND...\n")
        return _FAILED
    try:
        spec = json.loads(argv[1])
        restrict(_paths(spec, "read"), _paths(spec, "write"), _paths(spec, "devices"))
        os.execv(argv[2], list(argv[2:]))  # noqa: S606  # nosec B606 - the verified plugin command
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"sandbox: {exc}\n")
    return _FAILED


if __name__ == "__main__":
    sys.exit(main(sys.argv))
