from datetime import UTC, datetime

import pytest
from audidash_core.runner import RunResult, RunStatus
from audidash_core.scoring import Criticality
from audidash_desktop.pages.run import REASON_LABELS, run_summary

REMOTE_REASONS = [
    "host_key_unknown",
    "host_key_changed",
    "auth_failed",
    "connect_failed",
    "remote_timeout",
    "credentials_missing",
    "remote_not_supported",
    "invalid_payload",
    "host_key_store_error",
    "script_invalid_bytes",
    "winrm_insecure_refused",
    "winrm_kerberos_unavailable",
    "script_invalid_encoding",
    "remote_not_configured",
]


def _result(status: RunStatus, reason: str) -> RunResult:
    now = datetime.now(UTC)
    return RunResult(
        plugin_id="linux-demo",
        plugin_version="0.1.0",
        target="srv-01",
        status=status,
        reason=reason,
        findings=[],
        warnings=[],
        started_at=now,
        finished_at=now,
        stderr_tail="",
    )


@pytest.mark.parametrize("reason", REMOTE_REASONS)
def test_remote_reasons_have_a_portuguese_label(reason: str) -> None:
    assert reason in REASON_LABELS
    assert REASON_LABELS[reason] != reason


@pytest.mark.parametrize("reason", REMOTE_REASONS)
def test_summary_shows_the_label_not_the_raw_reason(reason: str) -> None:
    summary = run_summary(_result(RunStatus.blocked, reason), Criticality.medium)
    assert REASON_LABELS[reason] in summary
    assert f"({reason})" not in summary
