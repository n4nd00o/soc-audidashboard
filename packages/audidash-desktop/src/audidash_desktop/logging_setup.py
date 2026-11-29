"""Rotating file log in the config dir whose every record is redacted before it is written.

Nothing in the app logs secrets on purpose; the formatter is the safety net for anything that slips
through (exception texts, third-party libraries).
"""

import contextlib
import copy
import logging
import sys
from io import TextIOWrapper
from logging.handlers import RotatingFileHandler
from pathlib import Path

from audidash_core.sanitizer import redact

LOG_DIRNAME = "logs"
LOG_FILENAME = "desktop.log"
MAX_BYTES = 1024 * 1024
BACKUP_COUNT = 3
LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"

DIR_MODE = 0o700
FILE_MODE = 0o600
# Their DEBUG output dumps wire traffic (SOAP bodies, headers, auth tokens): never allowed.
QUIET_LOGGERS = ("pypsrp", "spnego", "requests", "urllib3", "paramiko")


class RedactingFormatter(logging.Formatter):
    """Format a private copy of the record, then redact the whole line (message, args, traceback).

    The shared ``LogRecord`` is never touched, so other handlers still see the original message,
    args and ``exc_info``.
    """

    def format(self, record: logging.LogRecord) -> str:
        clone = copy.copy(record)
        try:
            clone.msg = clone.getMessage()
        except Exception:  # noqa: BLE001 - a bad format string must not lose the record
            clone.msg = f"{record.msg} {record.args}"
        clone.args = None
        clone.exc_text = None  # the base class caches the traceback text on the record it formats
        return redact(super().format(clone))


def _restrict(path: Path, mode: int) -> None:
    """Best effort ``chmod`` (a no-op on Windows, where ACLs apply instead)."""
    if sys.platform != "win32":
        with contextlib.suppress(OSError):
            path.chmod(mode)


class _DesktopHandler(RotatingFileHandler):
    """Marker subclass so only our own handler is ever replaced or removed; files are 0600."""

    def _open(self) -> TextIOWrapper:
        stream = super()._open()  # also used when rotating, so every backup is private too
        _restrict(Path(self.baseFilename), FILE_MODE)
        return stream


def shutdown_logging() -> None:
    root = logging.getLogger()
    for handler in list(root.handlers):
        if isinstance(handler, _DesktopHandler):
            root.removeHandler(handler)
            handler.close()


def configure_logging(config_dir: Path) -> Path | None:
    """Log INFO+ to ``<config_dir>/logs/desktop.log`` (1 MiB x 3); ``None`` if not writable."""
    shutdown_logging()
    log_dir = config_dir / LOG_DIRNAME
    path = log_dir / LOG_FILENAME
    try:
        log_dir.mkdir(parents=True, exist_ok=True, mode=DIR_MODE)
        _restrict(log_dir, DIR_MODE)
        handler = _DesktopHandler(
            path, maxBytes=MAX_BYTES, backupCount=BACKUP_COUNT, encoding="utf-8"
        )
    except OSError:
        return None
    handler.setLevel(logging.INFO)
    handler.setFormatter(RedactingFormatter(LOG_FORMAT))
    for name in QUIET_LOGGERS:
        quiet = logging.getLogger(name)
        if quiet.level == logging.NOTSET or quiet.level < logging.WARNING:
            quiet.setLevel(logging.WARNING)
    root = logging.getLogger()
    root.addHandler(handler)
    if root.level == logging.NOTSET or root.level > logging.INFO:
        root.setLevel(logging.INFO)
    return path
