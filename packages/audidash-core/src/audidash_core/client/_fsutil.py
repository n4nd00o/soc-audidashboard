"""Filesystem helpers shared by the client settings files (no secrets, no policy).

``ensure_private_dir`` and ``write_private`` create owner-only directories and files (POSIX
0700/0600; on Windows the user-profile ACL applies) and replace files atomically. ``locked``
serialises read-modify-write cycles with a thread lock plus an OS lock on a lock file.
"""

import contextlib
import os
import sys
import threading
from collections.abc import Iterator
from pathlib import Path

LOCK_FILE = "remote_targets.lock"
_LOCK = threading.RLock()


def ensure_private_dir(directory: Path) -> None:
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if sys.platform != "win32":
        os.chmod(directory, 0o700)  # nosemgrep: insecure-file-permissions - owner-only


def write_private(path: Path, data: bytes) -> None:
    """Atomically (re)write `path`, created owner-only (0600 on POSIX)."""
    temp = path.with_name(path.name + ".tmp")
    temp.unlink(missing_ok=True)
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    if sys.platform != "win32":
        os.chmod(temp, 0o600)
    os.replace(temp, path)


@contextlib.contextmanager
def locked(directory: Path, lock_file: str = LOCK_FILE) -> Iterator[None]:
    """Serialise read-modify-write cycles: thread lock plus an OS lock on a lock file."""
    with _LOCK:
        ensure_private_dir(directory)
        with open(directory / lock_file, "a+b") as handle:  # noqa: PTH123
            _lock_file(handle.fileno())
            try:
                yield
            finally:
                _unlock_file(handle.fileno())


def _lock_file(fd: int) -> None:
    if sys.platform == "win32":
        import msvcrt

        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_LOCK, 1)  # blocks for ~10 s, then raises OSError
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_EX)


def _unlock_file(fd: int) -> None:
    if sys.platform == "win32":
        import msvcrt

        os.lseek(fd, 0, os.SEEK_SET)
        with contextlib.suppress(OSError):
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_UN)
