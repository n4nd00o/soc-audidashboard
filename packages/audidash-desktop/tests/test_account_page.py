import threading
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from audidash_core.client import service
from audidash_core.client.config import ClientError
from audidash_core.client.service import SessionStatus
from audidash_desktop.dialogs.enroll import MISMATCH_TEXT, EnrollDialog
from audidash_desktop.dialogs.login import LoginDialog
from audidash_desktop.pages.account import AccountPage
from audidash_desktop.workers import UNEXPECTED_ERROR, run_in_thread
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel
from pytestqt.qtbot import QtBot

GOOD_FP = "ab" * 32
OTHER_FP = "cd" * 32
PEM = "-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----\n"


class Spy:
    def __init__(self) -> None:
        self.calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
        self.thread_ids: list[int] = []

    def record(self, args: tuple[Any, ...], kwargs: dict[str, Any]) -> None:
        self.calls.append((args, kwargs))
        self.thread_ids.append(threading.get_ident())


@pytest.fixture
def fetch_spy(monkeypatch: pytest.MonkeyPatch) -> Spy:
    spy = Spy()

    def fake(*args: Any, **kwargs: Any) -> tuple[str, str]:
        spy.record(args, kwargs)
        return PEM, GOOD_FP

    monkeypatch.setattr(service, "fetch_server_ca", fake)
    return spy


@pytest.fixture
def enroll_spy(monkeypatch: pytest.MonkeyPatch) -> Spy:
    spy = Spy()

    def fake(*args: Any, **kwargs: Any) -> object:
        spy.record(args, kwargs)
        return object()

    monkeypatch.setattr(service, "enroll", fake)
    return spy


def make_dialog(qtbot: QtBot, tmp_path: Path, fingerprint: str = "") -> EnrollDialog:
    dlg = EnrollDialog(tmp_path)
    qtbot.addWidget(dlg)
    dlg.dashboard_edit.setText("https://painel.example.org")
    dlg.api_edit.setText("https://api.example.org")
    dlg.name_edit.setText("laptop")
    dlg.fingerprint_edit.setText(fingerprint)
    return dlg


def verify(qtbot: QtBot, dlg: EnrollDialog) -> None:
    dlg.verify_button.click()
    qtbot.waitUntil(lambda: dlg.verify_button.isEnabled(), timeout=3000)


def test_secure_flow_enrolls_with_fingerprint(
    qtbot: QtBot, tmp_path: Path, fetch_spy: Spy, enroll_spy: Spy
) -> None:
    dlg = make_dialog(qtbot, tmp_path, GOOD_FP.upper())
    assert not dlg.next_button.isEnabled()
    verify(qtbot, dlg)
    assert dlg.next_button.isEnabled()
    dlg.next_button.click()
    dlg.token_edit.setText("tok-secret")
    with qtbot.waitSignal(dlg.enrolled, timeout=3000):
        dlg.enroll_button.click()
    ((args, kwargs),) = enroll_spy.calls
    req, token = args
    assert req.ca_fingerprint == GOOD_FP
    assert token == "tok-secret"  # noqa: S105
    assert kwargs["ca_pem"] == PEM
    assert kwargs["confirmed_fingerprint"] is None
    assert kwargs["directory"] == tmp_path
    assert dlg.token_edit.text() == ""


def test_mismatch_never_sends_token(
    qtbot: QtBot, tmp_path: Path, fetch_spy: Spy, enroll_spy: Spy
) -> None:
    dlg = make_dialog(qtbot, tmp_path, OTHER_FP)
    verify(qtbot, dlg)
    assert dlg.step1_status.text() == MISMATCH_TEXT
    assert not dlg.next_button.isEnabled()
    dlg.token_edit.setText("tok-secret")
    dlg.submit()
    assert enroll_spy.calls == []
    assert dlg.token_edit.text() == ""


def test_insecure_requires_explicit_confirmation(
    qtbot: QtBot, tmp_path: Path, fetch_spy: Spy, enroll_spy: Spy
) -> None:
    dlg = make_dialog(qtbot, tmp_path)
    verify(qtbot, dlg)
    assert GOOD_FP in dlg.fetched_label.text()
    assert not dlg.confirm_box.isHidden()
    assert not dlg.next_button.isEnabled()
    dlg.token_edit.setText("tok")
    dlg.submit()  # attempt to bypass the gate programmatically
    assert enroll_spy.calls == []
    dlg.confirm_box.setChecked(True)
    assert dlg.next_button.isEnabled()
    dlg.token_edit.setText("tok")
    with qtbot.waitSignal(dlg.enrolled, timeout=3000):
        dlg.enroll_button.click()
    ((args, kwargs),) = enroll_spy.calls
    assert args[0].ca_fingerprint is None
    assert kwargs["confirmed_fingerprint"] == GOOD_FP
    assert kwargs["ca_pem"] == PEM


def test_editing_fields_discards_verification(
    qtbot: QtBot, tmp_path: Path, fetch_spy: Spy, enroll_spy: Spy
) -> None:
    dlg = make_dialog(qtbot, tmp_path, GOOD_FP)
    verify(qtbot, dlg)
    assert dlg.next_button.isEnabled()
    dlg.dashboard_edit.setText("https://evil.example.org")
    assert not dlg.next_button.isEnabled()
    dlg.token_edit.setText("tok")
    dlg.submit()
    assert enroll_spy.calls == []


def test_invalid_input_does_not_fetch(qtbot: QtBot, tmp_path: Path, fetch_spy: Spy) -> None:
    dlg = make_dialog(qtbot, tmp_path, "not-hex")
    dlg.verify_button.click()
    assert fetch_spy.calls == []
    dlg.fingerprint_edit.setText("")
    dlg.dashboard_edit.setText("http://plain.example.org")
    dlg.verify_button.click()
    assert fetch_spy.calls == []


def test_enroll_failure_clears_token_and_shows_plain_message(
    qtbot: QtBot, tmp_path: Path, fetch_spy: Spy, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_a: Any, **_k: Any) -> None:
        raise service.ServiceError("<b>token inválido</b>")

    monkeypatch.setattr(service, "enroll", boom)
    dlg = make_dialog(qtbot, tmp_path, GOOD_FP)
    verify(qtbot, dlg)
    dlg.token_edit.setText("tok")
    qtbot.waitUntil(lambda: True)
    dlg.enroll_button.click()
    qtbot.waitUntil(lambda: "token inválido" in dlg.step2_status.text(), timeout=3000)
    assert dlg.token_edit.text() == ""
    assert dlg.step2_status.textFormat() == Qt.TextFormat.PlainText
    assert dlg.step2_status.text() == "<b>token inválido</b>"


def test_service_calls_run_off_gui_thread(
    qtbot: QtBot, tmp_path: Path, fetch_spy: Spy, enroll_spy: Spy
) -> None:
    gui = threading.get_ident()
    dlg = make_dialog(qtbot, tmp_path, GOOD_FP)
    verify(qtbot, dlg)
    dlg.token_edit.setText("tok")
    with qtbot.waitSignal(dlg.enrolled, timeout=3000):
        dlg.enroll_button.click()
    assert fetch_spy.thread_ids and enroll_spy.thread_ids
    assert all(t != gui for t in fetch_spy.thread_ids + enroll_spy.thread_ids)


def test_non_client_error_is_generic_and_hides_internals(
    qtbot: QtBot, caplog: pytest.LogCaptureFixture
) -> None:
    got: list[str] = []

    def boom() -> None:
        raise RuntimeError("secret-path C:\\Users\\x\\key.pem")

    run_in_thread(boom, on_ok=lambda _r: None, on_err=got.append)
    qtbot.waitUntil(lambda: bool(got), timeout=3000)
    assert got == [UNEXPECTED_ERROR]
    assert "secret-path" not in caplog.text
    assert "RuntimeError" in caplog.text


def test_client_error_message_passes_through(qtbot: QtBot) -> None:
    got: list[str] = []

    def boom() -> None:
        raise ClientError("mensagem segura")

    run_in_thread(boom, on_ok=lambda _r: None, on_err=got.append)
    qtbot.waitUntil(lambda: bool(got), timeout=3000)
    assert got == ["mensagem segura"]


# ---------------------------------------------------------------- login


def test_login_clears_secrets_on_success(
    qtbot: QtBot, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spy = Spy()

    def fake(*args: Any, **kwargs: Any) -> object:
        spy.record(args, kwargs)
        return object()

    monkeypatch.setattr(service, "login", fake)
    dlg = LoginDialog(tmp_path)
    qtbot.addWidget(dlg)
    dlg.username_edit.setText("ana")
    dlg.password_edit.setText("pw")
    qtbot.keyClicks(dlg.totp_edit, "12a3456789")  # type: ignore[no-untyped-call]  # validator drops non-digits / excess
    assert dlg.password_edit.echoMode() == dlg.password_edit.EchoMode.Password
    assert dlg.totp_edit.text() == "123456"
    with qtbot.waitSignal(dlg.logged_in, timeout=3000):
        dlg.submit_button.click()
    assert spy.calls[0][0] == ("ana", "pw", "123456")
    assert spy.thread_ids[0] != threading.get_ident()
    assert dlg.password_edit.text() == "" and dlg.totp_edit.text() == ""


def test_login_clears_secrets_on_failure(
    qtbot: QtBot, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_a: Any, **_k: Any) -> None:
        raise service.ServiceError("credenciais inválidas")

    monkeypatch.setattr(service, "login", boom)
    dlg = LoginDialog(tmp_path)
    qtbot.addWidget(dlg)
    dlg.username_edit.setText("ana")
    dlg.password_edit.setText("pw")
    dlg.totp_edit.setText("123456")
    dlg.submit_button.click()
    qtbot.waitUntil(lambda: dlg.error_label.text() == "credenciais inválidas", timeout=3000)
    assert dlg.password_edit.text() == "" and dlg.totp_edit.text() == ""
    assert dlg.error_label.textFormat() == Qt.TextFormat.PlainText


def test_login_incomplete_input_is_not_sent(
    qtbot: QtBot, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    called: list[int] = []
    monkeypatch.setattr(service, "login", lambda *a, **k: called.append(1))
    dlg = LoginDialog(tmp_path)
    qtbot.addWidget(dlg)
    dlg.username_edit.setText("ana")
    dlg.password_edit.setText("pw")
    dlg.totp_edit.setText("123")
    dlg.submit_button.click()
    assert called == []
    assert dlg.password_edit.text() == ""


# ---------------------------------------------------------------- page


def test_status_not_enrolled(qtbot: QtBot, tmp_path: Path) -> None:
    page = AccountPage(tmp_path)
    qtbot.addWidget(page)
    assert page.status_label.text() == "Dispositivo não cadastrado"
    assert not page.sync_button.isEnabled()


def test_enroll_button_is_disabled_with_a_hint_once_enrolled(
    qtbot: QtBot, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    page = AccountPage(tmp_path)
    qtbot.addWidget(page)
    assert page.enroll_button.isEnabled()
    assert page.enroll_hint.text() == ""
    monkeypatch.setattr(
        service,
        "session_status",
        lambda _d: SessionStatus(True, "dev-1", "https://p.example", None),
    )
    page.refresh_status()
    assert not page.enroll_button.isEnabled()  # no "replace identity" path in the GUI
    hint = page.enroll_hint.text()
    assert "já está cadastrado" in hint
    assert "--force" in hint  # the CLI is the only way to replace the identity
    assert page.enroll_button.toolTip() == hint
    monkeypatch.setattr(
        service, "session_status", lambda _d: SessionStatus(False, None, None, None)
    )
    page.refresh_status()
    assert page.enroll_button.isEnabled()
    assert page.enroll_hint.text() == ""


def test_status_enrolled_valid_and_expired(
    qtbot: QtBot, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    until = datetime(2030, 1, 2, 3, 4)
    monkeypatch.setattr(
        service,
        "session_status",
        lambda _d: SessionStatus(True, "dev-1", "https://p.example", until),
    )
    page = AccountPage(tmp_path)
    qtbot.addWidget(page)
    assert "dev-1" in page.device_label.text()
    assert page.session_label.text() == "Sessão válida até 02/01/2030 03:04"
    monkeypatch.setattr(
        service,
        "session_status",
        lambda _d: SessionStatus(True, "dev-1", "https://p.example", None),
    )
    page.refresh_status()
    assert "expirada" in page.session_label.text()
    for label in page.findChildren(QLabel):
        assert label.textFormat() == Qt.TextFormat.PlainText


def test_sync_runs_off_thread_and_emits(
    qtbot: QtBot, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ids: list[int] = []

    def fake(**_k: Any) -> frozenset[str]:
        ids.append(threading.get_ident())
        return frozenset({"a", "b"})

    monkeypatch.setattr(service, "sync_verified", fake)
    monkeypatch.setattr(
        service, "session_status", lambda _d: SessionStatus(True, "d", "https://p.example", None)
    )
    page = AccountPage(tmp_path)
    qtbot.addWidget(page)
    with qtbot.waitSignal(page.synced, timeout=3000):
        page.sync_button.click()
    assert ids and ids[0] != threading.get_ident()
    assert "2 plugin" in page.message_label.text()


def test_sync_failure_shows_plain_error_box(
    qtbot: QtBot, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(**_k: Any) -> None:
        raise service.ServiceError("falha qualquer")

    monkeypatch.setattr(service, "sync_verified", boom)
    monkeypatch.setattr(
        service, "session_status", lambda _d: SessionStatus(True, "d", "https://p.example", None)
    )
    page = AccountPage(tmp_path)
    qtbot.addWidget(page)
    boxes: list[str] = []
    monkeypatch.setattr(page, "_show_error", lambda text: boxes.append(text))
    page.sync_button.click()
    qtbot.waitUntil(lambda: bool(boxes), timeout=3000)
    assert boxes == ["falha qualquer"]
    assert page.last_error == "falha qualquer"


def test_error_box_is_plain_text(qtbot: QtBot) -> None:
    from audidash_desktop.dialogs.common import show_error

    box = show_error(None, "<b>x</b>")
    qtbot.addWidget(box)
    assert box.textFormat() == Qt.TextFormat.PlainText


def test_login_with_a_one_time_code(
    qtbot: QtBot, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[tuple[Any, ...]] = []
    monkeypatch.setattr(service, "login", lambda *a, **k: pytest.fail("password login used"))

    def fake(*args: Any, **_kwargs: Any) -> object:
        calls.append(args)
        return object()

    monkeypatch.setattr(service, "login_with_code", fake)
    dlg = LoginDialog(tmp_path)
    qtbot.addWidget(dlg)
    assert dlg.code_edit.echoMode() == dlg.code_edit.EchoMode.Password
    dlg.code_edit.setText("ABCD-EFGH")
    with qtbot.waitSignal(dlg.logged_in, timeout=3000):
        dlg.submit_button.click()
    assert calls == [("ABCD-EFGH",)]
    assert dlg.code_edit.text() == ""


def test_enroll_dialog_fills_itself_from_an_invite(qtbot: QtBot, tmp_path: Path) -> None:
    import base64
    import json

    from audidash_desktop.dialogs.enroll import EnrollDialog

    fields = {
        "api": "https://soc.example:9443",
        "ca_sha256": "ab" * 32,
        "dashboard": "https://soc.example:8443",
        "expires": "2099-01-01T00:00:00+00:00",
        "name": "notebook da ana",
        "token": "tok-EN_123",  # noqa: S105 - test value
    }
    raw = json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()
    text = "audidash-invite:v1:" + base64.urlsafe_b64encode(raw).decode().rstrip("=")
    dlg = EnrollDialog(tmp_path)
    qtbot.addWidget(dlg)
    assert dlg.invite_edit.echoMode() == dlg.invite_edit.EchoMode.Password
    dlg.invite_edit.setText(text)
    dlg.use_invite_button.click()
    assert dlg.dashboard_edit.text() == "https://soc.example:8443"
    assert dlg.api_edit.text() == "https://soc.example:9443"
    assert dlg.name_edit.text() == "notebook da ana"
    assert dlg.fingerprint_edit.text() == "ab" * 32
    assert dlg.dashboard_edit.isReadOnly() and dlg.fingerprint_edit.isReadOnly()
    assert dlg.token_edit.text() == "tok-EN_123"
    assert dlg.invite_edit.text() == ""


def test_enroll_dialog_explains_a_bad_invite(qtbot: QtBot, tmp_path: Path) -> None:
    from audidash_desktop.dialogs.enroll import EnrollDialog

    dlg = EnrollDialog(tmp_path)
    qtbot.addWidget(dlg)
    dlg.invite_edit.setText("audidash-invite:v1:%%%")
    dlg.use_invite_button.click()
    assert "convite" in dlg.invite_status.text().lower()
    assert dlg.invite_status.textFormat() == Qt.TextFormat.PlainText
    assert dlg.dashboard_edit.text() == ""


def _sample_invite() -> str:
    import base64
    import json

    fields = {
        "api": "https://soc.example:9443",
        "ca_sha256": "ab" * 32,
        "dashboard": "https://soc.example:8443",
        "expires": "2099-01-01T00:00:00+00:00",
        "name": "notebook da ana",
        "token": "tok-EN_123",  # noqa: S105 - test value
    }
    raw = json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()
    return "audidash-invite:v1:" + base64.urlsafe_b64encode(raw).decode().rstrip("=")


def test_a_used_invite_can_be_cleared_for_manual_entry(qtbot: QtBot, tmp_path: Path) -> None:
    from audidash_desktop.dialogs.enroll import EnrollDialog

    dlg = EnrollDialog(tmp_path)
    qtbot.addWidget(dlg)
    dlg.invite_edit.setText(_sample_invite())
    dlg.use_invite_button.click()
    dlg.clear_invite_button.click()
    for edit in (dlg.dashboard_edit, dlg.api_edit, dlg.name_edit, dlg.fingerprint_edit):
        assert not edit.isReadOnly() and edit.text() == ""
    assert dlg.token_edit.text() == ""


def test_closing_the_wizard_forgets_the_token(qtbot: QtBot, tmp_path: Path) -> None:
    from audidash_desktop.dialogs.enroll import EnrollDialog

    dlg = EnrollDialog(tmp_path)
    qtbot.addWidget(dlg)
    dlg.invite_edit.setText(_sample_invite())
    dlg.use_invite_button.click()
    dlg.reject()
    assert dlg.token_edit.text() == ""
