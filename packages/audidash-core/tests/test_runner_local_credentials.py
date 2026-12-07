"""Local plugins receive only the credentials their manifest allowlists (like remote ones)."""

import json
from pathlib import Path

from audidash_core.runner import RunStatus, run_local
from test_runner import _input, make_plugin

_DUMP = """\
emit(warnings=["names:" + ",".join(sorted(payload["credentials"]))])
"""


def _received(warnings: list[str]) -> list[str]:
    """The credential names the plugin saw (values would be scrubbed from its output)."""
    assert warnings[0].startswith("names:")
    return [name for name in warnings[0].removeprefix("names:").split(",") if name]


def test_local_plugin_without_an_allowlist_receives_no_credentials(tmp_path: Path) -> None:
    plugin = make_plugin(tmp_path, _DUMP)
    result = run_local(plugin, _input(credentials={"aws_session": "A" * 20, "token": "B" * 20}))
    assert result.status is RunStatus.ok, result
    assert _received(result.warnings) == []


def test_local_plugin_receives_only_the_allowlisted_names(tmp_path: Path) -> None:
    plugin = make_plugin(tmp_path, _DUMP, credentials=["gcp_token"])
    credentials = {"gcp_token": "g" * 20, "aws_session": "a" * 20}
    result = run_local(plugin, _input(credentials=credentials))
    assert result.status is RunStatus.ok, result
    assert _received(result.warnings) == ["gcp_token"]


def test_allowlisted_name_that_is_not_stored_is_simply_absent(tmp_path: Path) -> None:
    plugin = make_plugin(tmp_path, _DUMP, credentials=["gcp_token"])
    result = run_local(plugin, _input(credentials={}))
    assert result.status is RunStatus.ok, result
    assert _received(result.warnings) == []


def test_every_credential_value_is_scrubbed_even_when_it_was_not_delivered(
    tmp_path: Path,
) -> None:
    hidden = "hidden-credential-value-XYZ"
    shown = "shown-credential-value-ABC"
    body = f"""\
    emit([finding(evidence="x " + payload["credentials"]["k"] + " {hidden}")])
    """
    plugin = make_plugin(tmp_path, body, credentials=["k"])
    result = run_local(plugin, _input(credentials={"k": shown, "other": hidden}))
    assert result.status is RunStatus.ok, result
    assert shown not in result.model_dump_json()
    assert hidden not in result.model_dump_json()


def test_fields_of_a_json_credential_are_scrubbed_on_their_own(tmp_path: Path) -> None:
    token = "ya29.leaf-access-token-VALUE"  # noqa: S105 - test fixture
    value = json.dumps({"access_token": token, "scope": "cloud-platform", "expires_at": 1})
    body = """\
    leaf = json.loads(payload["credentials"]["gcp_token"])["access_token"]
    sys.stderr.write("err " + leaf + " end")
    emit([finding(evidence="seen " + leaf)], ["w " + leaf])
    """
    plugin = make_plugin(tmp_path, body, credentials=["gcp_token"])
    result = run_local(plugin, _input(credentials={"gcp_token": value}))
    assert result.status is RunStatus.ok, result
    assert token not in result.model_dump_json()
    assert "[REDACTED:credential]" in result.findings[0].evidence
    assert "[REDACTED:credential]" in result.stderr_tail


def test_only_the_secret_keys_of_a_json_credential_are_scrubbed(tmp_path: Path) -> None:
    session = {
        "access_key_id": "AKIDEXAMPLE1234",
        "secret_access_key": "wJalrXUtnFEMI-secret-VALUE",
        "session_token": "FwoGZXIvYXdz-session-VALUE",
        "regions": ["us-east-1", "eu-west-1"],
        "scope": "cloud-platform",
        "subscription_id": "11111111-2222-3333-4444-555555555555",
        "project_id": "my-project-123",
        "private_key": "-----BEGIN KEY-----abcdef",
        "client_secret": "client-secret-VALUE-99",
    }
    body = """    c = json.loads(payload["credentials"]["aws_session"])
    seen = " | ".join(str(c[k]) for k in sorted(c))
    emit([finding(evidence=seen)])
    """
    plugin = make_plugin(tmp_path, body, credentials=["aws_session"])
    result = run_local(plugin, _input(credentials={"aws_session": json.dumps(session)}))
    assert result.status is RunStatus.ok, result
    evidence = result.findings[0].evidence
    for survivor in ("us-east-1", "eu-west-1", "cloud-platform", "my-project-123",
                     "11111111-2222-3333-4444-555555555555", "AKIDEXAMPLE1234"):  # fmt: skip
        assert survivor in evidence
    for secret in ("wJalrXUtnFEMI-secret-VALUE", "FwoGZXIvYXdz-session-VALUE",
                   "-----BEGIN KEY-----abcdef", "client-secret-VALUE-99"):  # fmt: skip
        assert secret not in result.model_dump_json()
    assert evidence.count("[REDACTED:credential]") >= 4
