import pytest
from audidash_core.messages import REASON_LABELS, reason_label

REMOTE_REASONS = [
    "host_key_unknown",
    "host_key_changed",
    "host_key_store_error",
    "auth_failed",
    "connect_failed",
    "remote_timeout",
    "credentials_missing",
    "invalid_payload",
    "script_invalid_bytes",
    "script_invalid_encoding",
    "winrm_insecure_refused",
    "winrm_kerberos_unavailable",
    "remote_not_supported",
    "remote_not_configured",
]


@pytest.mark.parametrize("reason", REMOTE_REASONS)
def test_every_remote_reason_has_a_portuguese_label(reason: str) -> None:
    assert reason in REASON_LABELS
    assert REASON_LABELS[reason] != reason


def test_unknown_reason_is_returned_with_control_characters_escaped() -> None:
    assert reason_label("odd\x1b[31m") == "odd\\x1b[31m"


def test_known_reason_maps_to_its_label() -> None:
    assert reason_label("auth_failed") == REASON_LABELS["auth_failed"]
