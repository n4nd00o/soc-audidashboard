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
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from audidash_server.auth.login_codes import ALPHABET, normalise
from audidash_server.models import User

CODE_FILE = "setup-code"
GROUPS = 4
GROUP_LENGTH = 5
MAX_INPUT = 64


def needs_setup(db: DbSession) -> bool:
    return db.scalars(select(User.id).limit(1)).first() is None


def user_count(db: DbSession) -> int:
    return int(db.scalar(select(func.count()).select_from(User)) or 0)


def _path(data_dir: Path) -> Path:
    return data_dir / CODE_FILE


def _new_code() -> str:
    groups = ("".join(secrets.choice(ALPHABET) for _ in range(GROUP_LENGTH)) for _ in range(GROUPS))
    return "-".join(groups)


def ensure_code(data_dir: Path) -> str:
    """The current installation code, created (0400) the first time it is needed."""
    path = _path(data_dir)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
    except FileExistsError:
        return path.read_text(encoding="ascii").strip()
    code = _new_code()
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        handle.write(code + "\n")
    return code


def code_matches(data_dir: Path, given: str) -> bool:
    path = _path(data_dir)
    if len(given) > MAX_INPUT or not path.is_file():
        return False
    expected = normalise(path.read_text(encoding="ascii"))
    return hmac.compare_digest(
        normalise(given).encode("ascii", "replace"), expected.strip().encode("ascii")
    )


def discard_code(data_dir: Path) -> None:
    path = _path(data_dir)
    if path.exists():
        path.chmod(0o600)  # Windows refuses to delete a read-only file
        path.unlink(missing_ok=True)
