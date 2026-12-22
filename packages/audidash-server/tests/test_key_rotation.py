"""Replacing the server key keeps authenticators, alert channels and the audit log working."""

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from audidash_server import audit, audit_guard, cli, clock
from audidash_server.alerts.secrets import decrypt_target, encrypt_target
from audidash_server.auth.totp import decrypt_totp_secret, encrypt_totp_secret
from audidash_server.db import init_db, open_engine
from audidash_server.models import AlertChannel, AlertChannelKind, AuditEntry, Role, User
from audidash_server.secrets_files import add_secret_key, init_secrets
from audidash_server.services import key_rotation
from audidash_server.settings import Settings
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import select, update
from sqlalchemy.orm import Session as DbSession

OLD, NEW, OTHER = "o" * 64, "n" * 64, "x" * 64
NO_PASSWORD = "x"  # noqa: S105 - not a hash: nobody signs in here
WEBHOOK = "https://hooks.example.com/T1/abc"


def _with_key(settings: Settings, key: str, previous: str = "") -> Settings:
    return settings.model_copy(
        update={"secret_key": SecretStr(key), "secret_key_previous": SecretStr(previous)}
    )


@pytest.fixture
def old(settings: Settings, app_client: TestClient) -> Settings:
    return _with_key(settings, OLD)


@pytest.fixture
def new(settings: Settings) -> Settings:
    return _with_key(settings, NEW, OLD)


def _open(settings: Settings) -> DbSession:
    engine = open_engine(settings)
    init_db(engine)
    return DbSession(engine)


@pytest.fixture
def filled(old: Settings) -> Iterator[None]:
    """A server that ran with the old key."""
    with _open(old) as db:
        audit_guard.advance(db, old)
        db.add(User(username="ana", password_hash=NO_PASSWORD, role=Role.admin, failed_logins=0,
                    created_at=clock.now(),
                    totp_secret_enc=encrypt_totp_secret("JBSWY3DPEHPK3PXP", OLD)))  # fmt: skip
        db.add(
            User(
                username="bia",
                password_hash=NO_PASSWORD,
                role=Role.viewer,
                failed_logins=0,
                created_at=clock.now(),
            )
        )
        db.add(AlertChannel(name="soc", kind=AlertChannelKind.webhook,
                            target_enc=encrypt_target(WEBHOOK, OLD)))  # fmt: skip
        for i in range(3):
            audit.record(db, action="asset.create", actor_user_id=None, actor_device_id=None,
                         target=f"a{i}", details={})  # fmt: skip
        db.commit()
    yield


def _readable(db: DbSession, key: str) -> tuple[str, str]:
    user = db.scalars(select(User).where(User.username == "ana")).one()
    channel = db.scalars(select(AlertChannel)).one()
    assert user.totp_secret_enc is not None
    return decrypt_totp_secret(user.totp_secret_enc, key), decrypt_target(channel.target_enc, key)


@pytest.mark.usefixtures("filled")
def test_everything_moves_to_the_new_key(new: Settings) -> None:
    with _open(new) as db:
        result = key_rotation.rotate(db, new)
        db.commit()
        assert (result.authenticators, result.channels, result.entries) == (1, 1, 3)
        assert _readable(db, NEW) == ("JBSWY3DPEHPK3PXP", WEBHOOK)
        with pytest.raises(ValueError):
            _readable(db, OLD)
        verdict = audit_guard.check(db, new)
        assert verdict.ok and verdict.anchored and verdict.total == 4
        last = db.scalars(select(AuditEntry).order_by(AuditEntry.seq.desc())).first()
        assert last is not None and last.action == "server.key_change"
        assert not audit_guard.check(db, _with_key(new, OLD)).ok


@pytest.mark.usefixtures("filled")
def test_a_second_run_changes_nothing(new: Settings) -> None:
    with _open(new) as db:
        key_rotation.rotate(db, new)
        db.commit()
        again = key_rotation.rotate(db, new)
        db.commit()
        assert not again.changed
        assert audit_guard.check(db, new).total == 4


@pytest.mark.usefixtures("filled")
def test_a_wrong_previous_key_changes_nothing(new: Settings) -> None:
    wrong = _with_key(new, NEW, OTHER)
    with _open(wrong) as db:
        with pytest.raises(key_rotation.WrongKeyError):
            key_rotation.rotate(db, wrong)
        db.rollback()
        assert _readable(db, OLD) == ("JBSWY3DPEHPK3PXP", WEBHOOK)
        assert audit_guard.check(db, _with_key(new, OLD)).ok


@pytest.mark.usefixtures("filled")
def test_a_forged_entry_is_not_given_a_good_seal(new: Settings) -> None:
    with _open(new) as db:
        db.execute(update(AuditEntry).where(AuditEntry.seq == 2).values(target="forjado"))
        db.commit()
        key_rotation.rotate(db, new)
        db.commit()
        assert audit_guard.check(db, new).bad_seq == 2


@pytest.mark.usefixtures("filled")
def test_a_rewritten_log_is_not_given_good_seals(new: Settings) -> None:
    with _open(new) as db:
        db.execute(update(AuditEntry).where(AuditEntry.seq == 2).values(target="forjado"))
        db.commit()
        previous = audit.GENESIS_HASH
        for entry in db.scalars(select(AuditEntry).order_by(AuditEntry.seq)).all():
            entry.prev_hash, entry.row_hash = previous, ""
            entry.prev_hash = previous
            entry.row_hash = previous = audit._entry_hash(entry)
        db.commit()
        key_rotation.rotate(db, new)
        db.commit()
        assert audit_guard.check(db, new).bad_seq == 2


@pytest.mark.usefixtures("filled")
def test_one_unreadable_channel_does_not_block_the_change(new: Settings) -> None:
    with _open(new) as db:
        db.add(AlertChannel(name="quebrado", kind=AlertChannelKind.webhook,
                            target_enc=encrypt_target("https://x.example", OTHER)))  # fmt: skip
        db.commit()
        result = key_rotation.rotate(db, new)
        db.commit()
        assert (result.channels, result.unreadable) == (1, 1)


def test_without_a_previous_key_there_is_nothing_to_do(old: Settings) -> None:
    with _open(old) as db:
        assert not key_rotation.rotate(db, old).changed


# --- key files and commands ---------------------------------------------------------------


@pytest.fixture
def key_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    import os

    for var in [v for v in os.environ if v.startswith("AUDIDASH_")]:
        monkeypatch.delenv(var)
    directory = tmp_path / "secrets"
    init_secrets(directory)
    monkeypatch.setenv("AUDIDASH_SECRETS_DIR", str(directory))
    return directory


def test_a_new_key_file_becomes_the_key_and_the_old_ones_stay_readable(key_dir: Path) -> None:
    first = Settings().secret_key.get_secret_value()
    add_secret_key(key_dir)
    second = Settings()
    add_secret_key(key_dir)  # before the server even started with the second one
    third = Settings()
    keys = [first, second.secret_key.get_secret_value(), third.secret_key.get_secret_value()]
    assert len(set(keys)) == 3
    assert [k.get_secret_value() for k in second.previous_keys] == [first]
    assert [k.get_secret_value() for k in third.previous_keys] == [keys[1], first]


def test_a_damaged_new_key_is_an_error_not_a_return_to_the_old_one(key_dir: Path) -> None:
    add_secret_key(key_dir)
    path = key_dir / "secret_key.2"
    path.chmod(0o600)
    path.write_text("", encoding="utf-8")
    with pytest.raises(ValueError, match="secret_key.2 is empty"):
        Settings()


def test_the_commands_create_the_key_and_move_the_data(
    key_dir: Path,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("AUDIDASH_DATABASE_URL", settings.database_url)
    monkeypatch.setenv("AUDIDASH_DATA_DIR", str(settings.data_dir))
    before = Settings()
    before.database_password = SecretStr("")
    with _open(before) as db:
        audit_guard.advance(db, before)
        audit.record(db, action="asset.create", actor_user_id=None, actor_device_id=None,
                     target="a", details={})  # fmt: skip
        db.commit()
    assert cli.main(["rotate-secret-key"]) == 0
    assert "nada a fazer" in capsys.readouterr().out
    assert cli.main(["init-secrets", "--dir", str(key_dir), "--new-secret-key"]) == 0
    assert cli.main(["rotate-secret-key"]) == 0
    assert cli.main(["audit", "verify"]) == 0
    printed = capsys.readouterr()
    for key in (before.secret_key, Settings().secret_key):
        assert key.get_secret_value() not in printed.out + printed.err


def test_a_wrong_previous_key_is_a_clear_error(
    filled: None, new: Settings, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    for name, value in (("DATABASE_URL", new.database_url), ("DATA_DIR", str(new.data_dir)),
                        ("DEV_MODE", "1"), ("CA_PASSPHRASE", "x" * 32), ("SECRET_KEY", NEW),
                        ("SECRET_KEY_PREVIOUS", OTHER)):  # fmt: skip
        monkeypatch.setenv(f"AUDIDASH_{name}", value)
    assert cli.main(["rotate-secret-key"]) == 2
    assert OTHER not in capsys.readouterr().err
