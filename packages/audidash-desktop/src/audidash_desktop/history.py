"""Local run history: the last 50 runs, one private JSON file each under ``<config dir>/history``.

A stored ``RunResult`` was already sanitized by the runner (known credential values scrubbed,
secrets redacted); ``RunInput`` and its credentials are never passed to this module.

Reads and writes are plain local IO and are done on the GUI thread: the store is bounded to
``MAX_RUNS`` files of at most ``MAX_FILE_BYTES`` each, which is acceptable for a desktop app.
"""

import json
import logging
import re
import uuid
from dataclasses import dataclass
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

from audidash_core.client.config import ensure_private_dir, write_private
from audidash_core.runner import RunResult
from pydantic import ValidationError

log = logging.getLogger(__name__)

MAX_RUNS = 50
MAX_FILE_BYTES = 2 * 1024 * 1024
HISTORY_DIRNAME = "history"
_KEY_RE = re.compile(r"^\d{8}T\d{12}Z-[0-9a-f]{32}$")
_STAMP_FORMAT = "%Y%m%dT%H%M%S%fZ"


@dataclass(frozen=True)
class HistoryEntry:
    key: str
    result: RunResult
    asset: str | None
    uploaded: bool
    saved_at: datetime


class HistoryStore:
    def __init__(
        self, directory: Path, clock: Callable[[], datetime] = lambda: datetime.now(UTC)
    ) -> None:
        self.path = directory / HISTORY_DIRNAME
        self._clock = clock

    def _file(self, key: str) -> Path:
        if not _KEY_RE.match(key):
            raise ValueError("invalid history key")
        return self.path / f"{key}.json"

    def _files(self) -> list[Path]:
        if not self.path.is_dir():
            return []
        return sorted(p for p in self.path.glob("*.json") if _KEY_RE.match(p.stem))

    def save(self, result: RunResult, asset: str | None, uploaded: bool = False) -> HistoryEntry:
        """Store one run, then drop the oldest beyond ``MAX_RUNS``."""
        ensure_private_dir(self.path)
        now = self._next_stamp()
        key = f"{now.strftime(_STAMP_FORMAT)}-{uuid.uuid4().hex}"
        self._write(key, result, asset, uploaded, now)
        for old in self._files()[:-MAX_RUNS]:
            old.unlink(missing_ok=True)
        return HistoryEntry(key, result, asset, uploaded, now)

    def _next_stamp(self) -> datetime:
        """Now, or just after the newest file: file names sort by time, and a coarse clock
        (Windows) can repeat a value, which would leave the order to the random suffix."""
        now = self._clock()
        files = self._files()
        if not files:
            return now
        newest = datetime.strptime(files[-1].stem[:22], _STAMP_FORMAT).replace(tzinfo=UTC)
        return max(now, newest + timedelta(microseconds=1))

    def _write(
        self, key: str, result: RunResult, asset: str | None, uploaded: bool, saved_at: datetime
    ) -> None:
        document = {
            "result": json.loads(result.model_dump_json()),
            "asset": asset,
            "uploaded": uploaded,
            "saved_at": saved_at.isoformat(),
        }
        write_private(self._file(key), json.dumps(document, ensure_ascii=False).encode("utf-8"))

    def load_all(self) -> list[HistoryEntry]:
        """Newest first; corrupt or oversized files are skipped (and logged)."""
        entries = [e for e in (self._load(p) for p in self._files()) if e is not None]
        return entries[::-1]

    def _load(self, path: Path) -> HistoryEntry | None:
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                log.warning("history file too large, skipped: %s", path.name)
                return None
            data = json.loads(path.read_text(encoding="utf-8"))
            return HistoryEntry(
                key=path.stem,
                result=RunResult.model_validate(data["result"]),
                asset=_optional_str(data.get("asset")),
                uploaded=data.get("uploaded") is True,
                saved_at=datetime.fromisoformat(data["saved_at"]),
            )
        except (OSError, ValueError, KeyError, TypeError, ValidationError):
            log.warning("history file unreadable, skipped: %s", path.name)
            return None

    def get(self, key: str) -> HistoryEntry | None:
        try:
            path = self._file(key)
        except ValueError:
            return None
        return self._load(path) if path.is_file() else None

    def raw_json(self, key: str) -> bytes | None:
        """The stored ``RunResult`` as JSON (what 'Exportar JSON' writes)."""
        entry = self.get(key)
        return entry.result.model_dump_json().encode("utf-8") if entry else None

    def mark_uploaded(self, key: str) -> bool:
        entry = self.get(key)
        if entry is None:
            return False
        self._write(key, entry.result, entry.asset, True, entry.saved_at)
        return True

    def clear(self) -> None:
        for path in self._files():
            path.unlink(missing_ok=True)


def _optional_str(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise TypeError("asset must be a string")
    return value
