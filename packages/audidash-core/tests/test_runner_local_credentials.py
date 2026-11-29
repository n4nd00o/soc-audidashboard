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
