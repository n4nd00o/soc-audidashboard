"""The first administrator, created in the browser with a one-time installation code.

While no user exists, a 20-character code (about 99 bits) is kept in ``<data_dir>/setup-code``
(mode 0400). Only someone who can run ``audidash-server setup-code`` on the server sees it, so
nobody who merely reaches the dashboard first can claim the instance. It is deleted as soon as
the first account exists. It is never logged.
"""

from __future__ import annotations

import hmac
import os
import secrets
import stat
from pathlib import Path

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session as DbSession

from audidash_server.auth.login_codes import ALPHABET, normalise
from audidash_server.models import User

CODE_FILE = "setup-code"
GROUPS = 4
GROUP_LENGTH = 5
MAX_INPUT = 64
SETUP_LOCK_KEY = 0x41554449  # arbitrary, fixed


def needs_setup(db: DbSession) -> bool:
    return db.scalars(select(User.id).limit(1)).first() is None


def lock_setup(db: DbSession) -> None:
    """Serialise concurrent first-admin setups on PostgreSQL (SQLite's writer lock does it)."""
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": SETUP_LOCK_KEY})


def user_count(db: DbSession) -> int:
    return int(db.scalar(select(func.count()).select_from(User)) or 0)


def _path(data_dir: Path) -> Path:
    return data_dir / CODE_FILE


def _new_code() -> str:
    groups = ("".join(secrets.choice(ALPHABET) for _ in range(GROUP_LENGTH)) for _ in range(GROUPS))
    return "-".join(groups)


def _format(code: str) -> str:
    return "-".join(code[i : i + GROUP_LENGTH] for i in range(0, len(code), GROUP_LENGTH))


def _stored(data_dir: Path) -> str | None:
    """The stored code, normalised, or None when absent or not a complete valid code."""
    path = _path(data_dir)
    try:
        if not stat.S_ISREG(path.lstat().st_mode):  # never follow a planted link
            return None
        with path.open("rb") as handle:
            raw = handle.read(MAX_INPUT + 1).decode("ascii")
    except (OSError, UnicodeDecodeError):
        return None
    code = normalise(raw.strip())
    if len(code) != GROUPS * GROUP_LENGTH or any(ch not in ALPHABET for ch in code):
        return None  # empty, cut short or corrupt: it never matches anything
    return code


def _publish(data_dir: Path, code: str) -> None:
    """Write the code to a private temporary file, then link it into place atomically."""
    path = _path(data_dir)
    temp = data_dir / f".{CODE_FILE}.{secrets.token_hex(8)}.tmp"
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        handle.write(_format(code) + "\n")
    try:
        os.link(temp, path)  # fails if another request published first: theirs is kept
    except FileExistsError:
        pass
    finally:
        _remove(temp)


def _remove(path: Path) -> None:
    try:
        if stat.S_ISREG(path.lstat().st_mode):
            path.chmod(0o600)  # Windows refuses to delete a read-only file
        path.unlink(missing_ok=True)
    except FileNotFoundError:
        return


def ensure_code(data_dir: Path) -> str:
    """The current installation code (0400), created or repaired the first time it is needed."""
    stored = _stored(data_dir)
    if stored is None:
        _remove(_path(data_dir))  # an empty or corrupt file is replaced, never trusted
        _publish(data_dir, _new_code().replace("-", ""))
        stored = _stored(data_dir)
        if stored is None:
            raise OSError("the installation code could not be written")
    return _format(stored)


def code_matches(data_dir: Path, given: str) -> bool:
    if len(given) > MAX_INPUT:
        return False
    expected = _stored(data_dir)
    typed = normalise(given)
    if expected is None or len(typed) != len(expected):
        return False
    return hmac.compare_digest(typed.encode("ascii", "replace"), expected.encode("ascii"))


def discard_code(data_dir: Path) -> None:
    _remove(_path(data_dir))
