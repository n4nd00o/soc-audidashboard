import pytest
from audidash_core.remote import selfcheck, winrm


def test_both_stacks_pass_offline() -> None:
    assert selfcheck.check_remote_stacks() is None


def test_a_broken_winrm_stack_is_reported_with_its_name(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(winrm, "ALLOWED_AUTH", ())

    reason = selfcheck.check_remote_stacks()

    assert reason is not None and reason.startswith("winrm transport:")


def test_a_broken_ssh_stack_is_reported_with_its_name(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken() -> None:
        raise ImportError("no crypto backend")

    monkeypatch.setattr(selfcheck, "_check_ssh", broken)

    reason = selfcheck.check_remote_stacks()

    assert reason is not None and "ssh transport: ImportError" in reason
