import logging
import stat
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest
from audidash_desktop.logging_setup import (
    BACKUP_COUNT,
    LOG_DIRNAME,
    LOG_FILENAME,
    MAX_BYTES,
    configure_logging,
    shutdown_logging,
)


@pytest.fixture
def log_path(tmp_path: Path) -> Iterator[Path]:
    path = configure_logging(tmp_path)
    assert path is not None
    yield path
    shutdown_logging()


def read(path: Path) -> str:
    for handler in logging.getLogger().handlers:
        handler.flush()
    return path.read_text(encoding="utf-8")


def test_log_lives_in_config_dir_logs(tmp_path: Path, log_path: Path) -> None:
    assert log_path == tmp_path / LOG_DIRNAME / LOG_FILENAME
    logging.getLogger("t").info("hello world")
    assert "hello world" in read(log_path)


def test_rotation_limits(log_path: Path) -> None:
    from logging.handlers import RotatingFileHandler

    handlers = [h for h in logging.getLogger().handlers if isinstance(h, RotatingFileHandler)]
    assert len(handlers) == 1
    assert handlers[0].maxBytes == MAX_BYTES == 1024 * 1024
    assert handlers[0].backupCount == BACKUP_COUNT == 3
    assert handlers[0].level == logging.INFO


def test_debug_is_not_written(log_path: Path) -> None:
    logging.getLogger("t").debug("hidden debug line")
    assert "hidden debug line" not in read(log_path)


def test_formatted_message_is_redacted(log_path: Path) -> None:
    logging.getLogger("t").info("login failed password=%s for %s", "hunter2-secret", "ana")
    text = read(log_path)
    assert "hunter2-secret" not in text
    assert "[REDACTED:password]" in text


def test_secret_in_args_tuple_and_exception_is_redacted(log_path: Path) -> None:
    try:
        raise ValueError("token=abcDEF123456 leaked")
    except ValueError:
        logging.getLogger("t").exception("boom Bearer sometokenvalue123")
    text = read(log_path)
    assert "abcDEF123456" not in text
    assert "sometokenvalue123" not in text
    assert "ValueError" in text


def test_bad_format_args_do_not_crash(log_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # pytest's own capture handler (unlike ours) cannot format the broken record.
    monkeypatch.setattr(logging, "raiseExceptions", False)
    logging.getLogger("t").info("needs %s and %s password=zzz999", "one")
    logging.getLogger("t").info("still alive")
    text = read(log_path)
    assert "still alive" in text
    assert "zzz999" not in text


def test_reconfigure_replaces_handler(tmp_path: Path) -> None:
    from logging.handlers import RotatingFileHandler

    try:
        configure_logging(tmp_path / "a")
        configure_logging(tmp_path / "b")
        handlers = [h for h in logging.getLogger().handlers if isinstance(h, RotatingFileHandler)]
        assert len(handlers) == 1
    finally:
        shutdown_logging()
    assert not [h for h in logging.getLogger().handlers if isinstance(h, RotatingFileHandler)]


def test_unwritable_dir_returns_none(tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    assert configure_logging(blocker) is None


class _Capture(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


def test_redaction_does_not_mutate_the_record_other_handlers_see(log_path: Path) -> None:
    capture = _Capture()
    root = logging.getLogger()
    root.addHandler(capture)
    try:
        try:
            raise ValueError("token=abcDEF123456 leaked")
        except ValueError:
            logging.getLogger("t").exception("boom password=%s", "hunter2-secret")
    finally:
        root.removeHandler(capture)
    (record,) = capture.records
    assert record.args == ("hunter2-secret",)
    assert record.msg == "boom password=%s"
    assert record.exc_info is not None
    assert "hunter2-secret" not in read(log_path)
    assert "abcDEF123456" not in read(log_path)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
def test_log_dir_and_files_are_private(tmp_path: Path) -> None:
    path = configure_logging(tmp_path)
    try:
        assert path is not None
        logging.getLogger("t").info("x")
        assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    finally:
        shutdown_logging()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
def test_existing_loose_permissions_are_tightened(tmp_path: Path) -> None:
    log_dir = tmp_path / LOG_DIRNAME
    log_dir.mkdir(mode=0o755)
    (log_dir / LOG_FILENAME).write_text("old\n", encoding="utf-8")
    (log_dir / LOG_FILENAME).chmod(0o644)
    path = configure_logging(tmp_path)
    try:
        assert path is not None
        assert stat.S_IMODE(log_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    finally:
        shutdown_logging()


def test_posix_branch_requests_private_modes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Runs everywhere: the chmod calls the POSIX branch makes (dir 0700, log file 0600)."""
    calls: list[tuple[str, int]] = []
    monkeypatch.setattr("audidash_desktop.logging_setup.sys.platform", "linux")
    monkeypatch.setattr(Path, "chmod", lambda self, mode: calls.append((self.name, mode)))
    path = configure_logging(tmp_path)
    try:
        assert path is not None
        assert (LOG_DIRNAME, 0o700) in calls
        assert (LOG_FILENAME, 0o600) in calls
    finally:
        shutdown_logging()


@pytest.mark.parametrize("name", ["pypsrp", "spnego", "requests", "urllib3", "paramiko"])
def test_remote_libraries_never_log_below_warning(tmp_path: Path, name: str) -> None:
    logger = logging.getLogger(name)
    before = logger.level
    logger.setLevel(logging.DEBUG)  # something (or a user setting) turned debugging on
    try:
        path = configure_logging(tmp_path)
        assert path is not None
        logger.debug("wire dump with SECRET-WIRE-VALUE")
        logger.warning("kept")
        assert logger.level >= logging.WARNING
        assert "SECRET-WIRE-VALUE" not in read(path) and "kept" in read(path)
    finally:
        shutdown_logging()
        logger.setLevel(before)
