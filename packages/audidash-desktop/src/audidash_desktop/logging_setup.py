"""Rotating file log in the config dir whose every record is redacted before it is written.

Nothing in the app logs secrets on purpose; the filter is the safety net for anything that slips
through (exception texts, third-party libraries).
"""

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path

from audidash_core.sanitizer import redact

LOG_DIRNAME = "logs"
LOG_FILENAME = "desktop.log"
MAX_BYTES = 1024 * 1024
BACKUP_COUNT = 3
LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"

_exc_formatter = logging.Formatter()


class RedactingFilter(logging.Filter):
    """Format the final message first, then redact it (message, args and traceback)."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:  # noqa: BLE001 - a bad format string must not lose the record
            message = f"{record.msg} {record.args}"
        record.msg = redact(message)
        record.args = None
        if record.exc_info:
            record.exc_text = redact(_exc_formatter.formatException(record.exc_info))
            record.exc_info = None
        elif record.exc_text:
            record.exc_text = redact(record.exc_text)
        if record.stack_info:
            record.stack_info = redact(record.stack_info)
        return True


class _DesktopHandler(RotatingFileHandler):
    """Marker subclass so only our own handler is ever replaced or removed."""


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
        log_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        handler = _DesktopHandler(
            path, maxBytes=MAX_BYTES, backupCount=BACKUP_COUNT, encoding="utf-8"
        )
    except OSError:
        return None
    handler.setLevel(logging.INFO)
    handler.setFormatter(logging.Formatter(LOG_FORMAT))
    handler.addFilter(RedactingFilter())
    root = logging.getLogger()
    root.addHandler(handler)
    if root.level == logging.NOTSET or root.level > logging.INFO:
        root.setLevel(logging.INFO)
    return path
