"""Secrets read from files (AUDIDASH_SECRETS_DIR) and generated at the first start."""

from __future__ import annotations

import io
import os
import stat
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from audidash_server import cli
from audidash_server.settings import Settings

NAMES = ("secret_key", "proxy_secret", "ca_passphrase", "database_password")


@pytest.fixture
def clean_env(monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    for var in list(os.environ):
        if var.startswith("AUDIDASH_"):
            monkeypatch.delenv(var)
    return monkeypatch


def _write(directory: Path, name: str, value: str) -> None:
    (directory / name).write_text(value + "\n", encoding="utf-8")


def test_secrets_come_from_files(tmp_path: Path, clean_env: pytest.MonkeyPatch) -> None:
    for name in NAMES:
        _write(tmp_path, name, f"{name}-" + "x" * 40)
    clean_env.setenv("AUDIDASH_SECRETS_DIR", str(tmp_path))
    clean_env.setenv("AUDIDASH_DATABASE_URL", "postgresql+psycopg://audidash@db:5432/audidash")
    settings = Settings()
    assert settings.secret_key.get_secret_value() == "secret_key-" + "x" * 40
    assert settings.proxy_secret.get_secret_value().startswith("proxy_secret-")
    assert settings.ca_passphrase.get_secret_value().startswith("ca_passphrase-")
    assert settings.database_url == (
        "postgresql+psycopg://audidash:database_password-" + "x" * 40 + "@db:5432/audidash"
    )
    settings.validate_for_production()


def test_the_environment_wins_over_files(tmp_path: Path, clean_env: pytest.MonkeyPatch) -> None:
    _write(tmp_path, "secret_key", "f" * 48)
    clean_env.setenv("AUDIDASH_SECRETS_DIR", str(tmp_path))
    clean_env.setenv("AUDIDASH_SECRET_KEY", "e" * 48)
    assert Settings().secret_key.get_secret_value() == "e" * 48


def test_a_password_in_the_url_is_kept(tmp_path: Path, clean_env: pytest.MonkeyPatch) -> None:
    _write(tmp_path, "database_password", "from-file")
    clean_env.setenv("AUDIDASH_SECRETS_DIR", str(tmp_path))
    clean_env.setenv("AUDIDASH_DATABASE_URL", "postgresql+psycopg://u:inline@db/x")
    assert Settings().database_url == "postgresql+psycopg://u:inline@db/x"


def test_missing_files_are_reported_by_name(tmp_path: Path, clean_env: pytest.MonkeyPatch) -> None:
    clean_env.setenv("AUDIDASH_SECRETS_DIR", str(tmp_path))
    clean_env.setenv("AUDIDASH_DATABASE_URL", "sqlite://")
    with pytest.raises(ValueError, match="AUDIDASH_SECRET_KEY is missing"):
        Settings().validate_for_production()


def test_a_special_password_is_escaped_in_the_url(
    tmp_path: Path, clean_env: pytest.MonkeyPatch
) -> None:
    _write(tmp_path, "database_password", "a@b/c:d")
    clean_env.setenv("AUDIDASH_SECRETS_DIR", str(tmp_path))
    clean_env.setenv("AUDIDASH_DATABASE_URL", "postgresql+psycopg://u@db/x")
    assert Settings().database_url == "postgresql+psycopg://u:a%40b%2Fc%3Ad@db/x"


def test_init_secrets_creates_each_secret_once(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "secrets"
    assert cli.main(["init-secrets", "--dir", str(target)]) == 0
    values = {name: (target / name).read_text(encoding="utf-8") for name in NAMES}
    for name, value in values.items():
        assert len(value) >= 48 and value.isascii() and "\n" not in value
        assert value not in capsys.readouterr().out
        if sys.platform != "win32":
            assert stat.S_IMODE((target / name).stat().st_mode) == 0o400
    assert len(set(values.values())) == len(NAMES)
    assert cli.main(["init-secrets", "--dir", str(target)]) == 0  # second start: untouched
    assert {n: (target / n).read_text(encoding="utf-8") for n in NAMES} == values


def test_init_secrets_refuses_an_empty_existing_file(tmp_path: Path) -> None:
    (tmp_path / "secret_key").write_text("", encoding="utf-8")
    assert cli.main(["init-secrets", "--dir", str(tmp_path)]) == 1


def test_an_unreadable_secret_file_is_a_clear_error(
    tmp_path: Path, clean_env: pytest.MonkeyPatch
) -> None:
    (tmp_path / "secret_key").write_bytes(b"\xff\xfe" * 40)
    clean_env.setenv("AUDIDASH_SECRETS_DIR", str(tmp_path))
    with pytest.raises(ValueError, match="secret_key"):
        Settings()


def test_the_database_password_never_shows_in_repr(
    tmp_path: Path, clean_env: pytest.MonkeyPatch
) -> None:
    _write(tmp_path, "database_password", "p" * 40)
    clean_env.setenv("AUDIDASH_SECRETS_DIR", str(tmp_path))
    clean_env.setenv("AUDIDASH_DATABASE_URL", "postgresql+psycopg://u@db/x")
    settings = Settings()
    assert "p" * 40 in settings.database_url
    assert "p" * 40 not in repr(settings) and "p" * 40 not in str(settings)


def test_init_secrets_gives_the_proxy_only_its_secret(tmp_path: Path) -> None:
    secrets_dir, proxy_dir = tmp_path / "secrets", tmp_path / "proxy"
    assert cli.main(["init-secrets", "--dir", str(secrets_dir), "--proxy-dir", str(proxy_dir)]) == 0
    assert sorted(p.name for p in proxy_dir.iterdir()) == ["proxy_secret"]
    shared = (proxy_dir / "proxy_secret").read_text(encoding="utf-8")
    assert shared == (secrets_dir / "proxy_secret").read_text(encoding="utf-8")
    assert cli.main(["init-secrets", "--dir", str(secrets_dir), "--proxy-dir", str(proxy_dir)]) == 0
    assert (proxy_dir / "proxy_secret").read_text(encoding="utf-8") == shared


def test_init_secrets_prints_only_fixed_names(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["init-secrets", "--dir", str(tmp_path / "s")]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines == [f"init-secrets: created {name}" for name in (*NAMES, "database_app_password")]
    from audidash_server import secrets_files

    assert secrets_files.init_secrets(tmp_path / "s") == set()  # names created this time


def test_init_secrets_gives_the_database_only_its_password(tmp_path: Path) -> None:
    secrets_dir, db_dir = tmp_path / "secrets", tmp_path / "db"
    args = ["init-secrets", "--dir", str(secrets_dir), "--db-dir", str(db_dir)]
    assert cli.main(args) == 0
    assert sorted(p.name for p in db_dir.iterdir()) == ["database_password"]
    assert (db_dir / "database_password").read_text(encoding="utf-8") == (
        secrets_dir / "database_password"
    ).read_text(encoding="utf-8")


# --- secrets that only some installs have ------------------------------------------------


@pytest.fixture
def terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.stdin", SimpleNamespace(isatty=lambda: True))


@pytest.mark.usefixtures("terminal")
@pytest.mark.parametrize("name", ["oidc_client_secret", "smtp_password"])
def test_an_optional_secret_is_typed_once_and_reaches_only_the_server(
    tmp_path: Path,
    clean_env: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    name: str,
) -> None:
    from audidash_server import secrets_files

    secrets_dir, server = tmp_path / "secrets", tmp_path / "server"
    assert cli.main(["init-secrets", "--dir", str(secrets_dir)]) == 0
    secrets_files.share_server(secrets_dir, server)
    assert not (server / name).exists()
    for value in ("primeiro-valor", "segundo valor com ç"):
        clean_env.setattr("getpass.getpass", lambda *_a, value=value, **_k: value)
        assert cli.main(["init-secrets", "--dir", str(secrets_dir), "--set", name]) == 0
        secrets_files.share_server(secrets_dir, server)
        clean_env.setenv("AUDIDASH_SECRETS_DIR", str(server))
        assert getattr(Settings(), name).get_secret_value() == value
        assert value not in "".join(capsys.readouterr())


@pytest.mark.usefixtures("terminal")
def test_an_empty_optional_secret_is_removed_everywhere(
    tmp_path: Path, clean_env: pytest.MonkeyPatch
) -> None:
    from audidash_server import secrets_files

    secrets_dir, server = tmp_path / "secrets", tmp_path / "server"
    cli.main(["init-secrets", "--dir", str(secrets_dir)])
    for value in ("valor", ""):
        clean_env.setattr("getpass.getpass", lambda *_a, value=value, **_k: value)
        assert cli.main(["init-secrets", "--dir", str(secrets_dir), "--set", "smtp_password"]) == 0
        secrets_files.share_server(secrets_dir, server)
        assert (server / "smtp_password").exists() is bool(value)


def test_only_optional_secrets_can_be_typed(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        cli.main(["init-secrets", "--dir", str(tmp_path), "--set", "secret_key"])


def test_the_folder_of_the_container_is_the_default() -> None:
    """Git Bash on Windows rewrites a typed /secrets into a Windows path."""
    args = cli.build_parser().parse_args(["init-secrets", "--set", "smtp_password"])
    assert args.dir == Path("/secrets")


def test_without_a_terminal_a_secret_is_read_only_when_asked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Some Windows terminals look like a pipe: getpass would then show what is typed."""
    command = ["init-secrets", "--dir", str(tmp_path), "--set", "smtp_password"]
    monkeypatch.setattr("sys.stdin", io.StringIO("senha-visivel\n"))
    assert cli.main(command) == 1
    assert "PowerShell" in capsys.readouterr().err
    assert not (tmp_path / "smtp_password").exists()
    assert cli.main([*command, "--stdin"]) == 0
    assert (tmp_path / "smtp_password").read_text(encoding="utf-8") == "senha-visivel"
    assert "senha-visivel" not in "".join(capsys.readouterr())
