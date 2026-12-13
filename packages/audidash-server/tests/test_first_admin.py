"""First administrator created in the browser, guarded by a one-time installation code."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
from audidash_server import cli, clock
from audidash_server.models import AuditEntry, Role, User
from audidash_server.settings import Settings
from fastapi.testclient import TestClient
from sqlalchemy import select

STRONG = "Correct-Horse-Battery-42"
_CSRF = re.compile(r'name="csrf_token" value="([^"]+)"')


def csrf_from(html: str) -> str:
    match = _CSRF.search(html)
    assert match, "csrf_token hidden field missing"
    return match.group(1)


def _code(settings: Settings) -> str:
    return (settings.data_dir / "setup-code").read_text(encoding="utf-8").strip()


def _users(client: TestClient) -> list[User]:
    with client.app.state.sessionmaker() as db:  # type: ignore[attr-defined]
        return list(db.scalars(select(User)).all())


def _submit(client: TestClient, **fields: str) -> Any:
    page = client.get("/setup")
    form = {"csrf_token": csrf_from(page.text), "username": "admin", "password": STRONG,
            "confirm": STRONG, **fields}  # fmt: skip
    return client.post("/setup", data=form, follow_redirects=False)


def test_the_setup_page_asks_for_the_code_without_showing_it(
    app_client: TestClient, settings: Settings
) -> None:
    page = app_client.get("/setup")
    assert page.status_code == 200
    code = _code(settings)
    assert len(code.replace("-", "")) == 20
    assert code not in page.text
    assert "audidash-server setup-code" in page.text


def test_the_first_admin_is_created_and_enrols_totp(
    app_client: TestClient, settings: Settings
) -> None:
    app_client.get("/setup")
    response = _submit(app_client, code=_code(settings).lower().replace("-", " "))
    assert response.status_code == 303
    assert response.headers["location"] == "/totp/setup"
    (user,) = _users(app_client)
    assert user.role is Role.admin and user.totp_secret_enc is None
    assert not (settings.data_dir / "setup-code").exists()
    assert app_client.get("/totp/setup").status_code == 200
    assert app_client.get("/setup").status_code == 404
    with app_client.app.state.sessionmaker() as db:  # type: ignore[attr-defined]
        entry = db.scalars(
            select(AuditEntry).where(AuditEntry.action == "setup.admin_created")
        ).one()
        assert entry.target == "admin"


def test_a_wrong_code_creates_nothing(app_client: TestClient) -> None:
    response = _submit(app_client, code="AAAAA-AAAAA-AAAAA-AAAAA")
    assert response.status_code == 400
    assert _users(app_client) == []


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({"confirm": "Something-Else-99"}, "não conferem"),
        ({"password": "short", "confirm": "short"}, "senha"),
        ({"username": "x"}, "usuário"),
    ],  # fmt: skip
)
def test_bad_input_is_refused(
    app_client: TestClient, settings: Settings, fields: dict[str, str], message: str
) -> None:
    app_client.get("/setup")
    response = _submit(app_client, code=_code(settings), **fields)
    assert response.status_code == 400 and message in response.text.lower()
    assert _users(app_client) == []
    assert (settings.data_dir / "setup-code").exists()


def test_setup_needs_the_form_token(app_client: TestClient, settings: Settings) -> None:
    app_client.get("/setup")
    response = app_client.post(
        "/setup",
        data={"code": _code(settings), "username": "admin", "password": STRONG, "confirm": STRONG},
    )
    assert response.status_code == 403
    assert _users(app_client) == []


def test_setup_is_gone_once_a_user_exists(app_client: TestClient, make_user: Any) -> None:
    make_user("alice", Role.viewer)
    assert app_client.get("/setup").status_code == 404
    assert app_client.post("/setup", data={}).status_code == 404


def test_the_login_page_points_to_setup_only_before_the_first_user(
    app_client: TestClient, make_user: Any
) -> None:
    assert 'href="/setup"' in app_client.get("/login").text
    make_user("alice", Role.viewer)
    assert 'href="/setup"' not in app_client.get("/login").text


def test_the_cli_prints_the_code_until_the_first_user(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("AUDIDASH_DATABASE_URL", f"sqlite:///{(tmp_path / 'c.db').as_posix()}")
    monkeypatch.setenv("AUDIDASH_DEV_MODE", "1")
    monkeypatch.setenv("AUDIDASH_DATA_DIR", str(tmp_path))
    assert cli.main(["setup-code"]) == 0
    code = (tmp_path / "setup-code").read_text(encoding="utf-8").strip()
    assert code in capsys.readouterr().out
    assert cli.main(["setup-code"]) == 0
    assert code in capsys.readouterr().out  # the same code until it is used


@pytest.mark.parametrize("content", [b"", b"\n", b"----\n", b"ABC\n", b"\xff\xfe\n"])
def test_a_broken_code_file_never_lets_anyone_in(
    app_client: TestClient, settings: Settings, content: bytes
) -> None:
    from audidash_server.auth import first_admin

    (settings.data_dir / "setup-code").write_bytes(content)
    for given in ("", "-", "----", "ABC", "AAAAA-AAAAA-AAAAA-AAAAA"):
        assert not first_admin.code_matches(settings.data_dir, given)
    code = first_admin.ensure_code(settings.data_dir)  # a broken file is replaced
    assert len(code.replace("-", "")) == 20
    assert first_admin.code_matches(settings.data_dir, code)


def test_only_a_full_code_is_accepted(app_client: TestClient, settings: Settings) -> None:
    from audidash_server.auth import first_admin

    code = first_admin.ensure_code(settings.data_dir)
    assert not first_admin.code_matches(settings.data_dir, code[:-1])
    assert not first_admin.code_matches(settings.data_dir, code + "A")


def test_a_username_taken_meanwhile_is_a_404_not_a_500(
    app_client: TestClient, settings: Settings, make_user: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from audidash_server.auth import first_admin

    app_client.get("/setup")
    code = _code(settings)
    page = app_client.get("/setup")
    make_user("admin", Role.viewer)  # another request finished first with the same name
    monkeypatch.setattr(first_admin, "needs_setup", lambda _db: True)
    response = app_client.post(
        "/setup",
        data={
            "csrf_token": csrf_from(page.text),
            "code": code,
            "username": "admin",
            "password": STRONG,
            "confirm": STRONG,
        },  # fmt: skip
        follow_redirects=False,
    )
    assert response.status_code == 404
    assert len(_users(app_client)) == 1


def test_a_code_file_that_cannot_be_removed_does_not_lose_the_session(
    app_client: TestClient, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    from audidash_server.auth import first_admin

    app_client.get("/setup")
    code = _code(settings)

    def stuck(_data_dir: Path) -> None:
        raise PermissionError("read-only mount")

    monkeypatch.setattr(first_admin, "discard_code", stuck)
    response = _submit(app_client, code=code)
    assert response.status_code == 303
    assert app_client.get("/totp/setup").status_code == 200


def test_the_cli_refuses_once_a_user_exists(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from audidash_server.db import init_db, make_engine
    from sqlalchemy.orm import Session as DbSession

    url = f"sqlite:///{(tmp_path / 'c.db').as_posix()}"
    engine = make_engine(url)
    init_db(engine)
    with DbSession(engine) as db:
        db.add(
            User(
                username="alice",
                password_hash="x",  # noqa: S106 - not a real hash
                role=Role.admin,
                failed_logins=0,
                created_at=clock.now(),
            )
        )
        db.commit()
    engine.dispose()
    monkeypatch.setenv("AUDIDASH_DATABASE_URL", url)
    monkeypatch.setenv("AUDIDASH_DEV_MODE", "1")
    monkeypatch.setenv("AUDIDASH_DATA_DIR", str(tmp_path))
    assert cli.main(["setup-code"]) == 1
    assert "já tem contas" in capsys.readouterr().err
    assert not (tmp_path / "setup-code").exists()


def test_the_cli_explains_a_database_not_ready_yet(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("AUDIDASH_DATABASE_URL", f"sqlite:///{(tmp_path / 'e.db').as_posix()}")
    monkeypatch.setenv("AUDIDASH_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("AUDIDASH_DEV_MODE", raising=False)
    monkeypatch.setenv("AUDIDASH_SECRET_KEY", "k" * 48)
    assert cli.main(["setup-code"]) == 1  # no tables: migrations have not run yet
    assert "banco" in capsys.readouterr().err
