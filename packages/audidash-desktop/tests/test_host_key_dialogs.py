import re

from audidash_core.runner import HostKeyInfo
from audidash_desktop.dialogs.host_key import HostKeyChangedDialog, HostKeyDialog
from PySide6.QtCore import Qt
from PySide6.QtGui import QFontDatabase
from PySide6.QtWidgets import QDialogButtonBox, QLabel, QPushButton
from pytestqt.qtbot import QtBot

FP = "SHA256:Zm9vYmFyZm9vYmFy"
OLD = "SHA256:b2xkb2xkb2xkb2xk"


def _info(host: str = "srv-01.example.com", expected: str | None = None) -> HostKeyInfo:
    return HostKeyInfo(
        host=host, port=2222, key_type="ssh-ed25519", fingerprint=FP, expected=expected
    )


def _button(dialog: HostKeyDialog | HostKeyChangedDialog, text: str) -> QPushButton:
    found = [b for b in dialog.findChildren(QPushButton) if b.text() == text]
    assert len(found) == 1, [b.text() for b in dialog.findChildren(QPushButton)]
    return found[0]


def test_dialog_shows_host_port_type_and_fingerprint_selectable_monospace(qtbot: QtBot) -> None:
    dialog = HostKeyDialog(_info())
    qtbot.addWidget(dialog)

    label = dialog.fingerprint_label
    assert re.search(re.escape("srv-01.example.com:2222"), label.text())
    assert "ssh-ed25519" in label.text()
    assert FP in label.text()
    assert label.textFormat() == Qt.TextFormat.PlainText
    assert label.textInteractionFlags() & Qt.TextInteractionFlag.TextSelectableByMouse
    assert (
        label.font().family()
        == QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont).family()
    )


def test_cancel_is_the_default_button(qtbot: QtBot) -> None:
    dialog = HostKeyDialog(_info())
    qtbot.addWidget(dialog)

    assert _button(dialog, "Cancelar").isDefault()
    assert not _button(dialog, "Confiar e continuar").isDefault()
    assert not _button(dialog, "Confiar e continuar").autoDefault()


def test_trust_button_accepts_and_cancel_rejects(qtbot: QtBot) -> None:
    trusted = HostKeyDialog(_info())
    qtbot.addWidget(trusted)
    with qtbot.waitSignal(trusted.accepted, timeout=1000):
        _button(trusted, "Confiar e continuar").click()

    cancelled = HostKeyDialog(_info())
    qtbot.addWidget(cancelled)
    with qtbot.waitSignal(cancelled.rejected, timeout=1000):
        _button(cancelled, "Cancelar").click()


def test_dialog_escape_does_not_trust(qtbot: QtBot) -> None:
    dialog = HostKeyDialog(_info())
    qtbot.addWidget(dialog)

    dialog.reject()

    assert dialog.result() == 0


def test_host_text_is_never_rendered_as_rich_text(qtbot: QtBot) -> None:
    dialog = HostKeyDialog(_info(host="<b>evil</b>\nhost"))
    qtbot.addWidget(dialog)

    labels = dialog.findChildren(QLabel)

    assert all(label.textFormat() == Qt.TextFormat.PlainText for label in labels)
    assert "<b>evil</b>" in dialog.fingerprint_label.text()
    assert "\n" not in dialog.fingerprint_label.text().split("\n")[0].replace("\\x0a", "")


def test_changed_dialog_has_both_fingerprints_and_no_trust_button(qtbot: QtBot) -> None:
    dialog = HostKeyChangedDialog(_info(expected=OLD))
    qtbot.addWidget(dialog)

    text = dialog.fingerprint_label.text()
    assert OLD in text and FP in text
    assert [b.text() for b in dialog.findChildren(QPushButton)] == ["Fechar"]
    assert "Configurações" in dialog.hint_label.text()
    assert dialog.findChildren(QDialogButtonBox) == [] or all(
        "Confiar" not in b.text() for b in dialog.findChildren(QPushButton)
    )


def test_changed_dialog_closes(qtbot: QtBot) -> None:
    dialog = HostKeyChangedDialog(_info(expected=OLD))
    qtbot.addWidget(dialog)

    with qtbot.waitSignal(dialog.finished, timeout=1000):
        _button(dialog, "Fechar").click()


def test_dialogs_say_the_host_is_the_one_pinned_in_the_connection(qtbot: QtBot) -> None:
    unknown = HostKeyDialog(_info())
    changed = HostKeyChangedDialog(_info(expected=OLD))
    qtbot.addWidget(unknown)
    qtbot.addWidget(changed)

    assert "fixado" in unknown.fingerprint_label.text()
    assert "fixado" in changed.fingerprint_label.text()
