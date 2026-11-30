"""Static guard: no cloud plugin may contain a call that writes to the audited account.

Every plugin with ``connection: cloud_api`` is scanned (so a plugin added later is covered):
string constants must not name a mutating AWS action, Azure verb or GCP method, and the plugin
may not open sockets or processes of its own (all traffic goes through the SDK clients, which
enforce their own read-only allowlists).
"""

import ast
import re
from pathlib import Path

import pytest
from audidash_core.manifest import Connection, load_manifest

PLUGINS_DIR = Path(__file__).resolve().parents[2]
CLOUD_PLUGINS = sorted(
    path.parent
    for path in PLUGINS_DIR.glob("*/plugin.yaml")
    if load_manifest(path.parent).connection is Connection.cloud_api
)

WRITE_VERBS = (
    "Put|Create|Delete|Update|Attach|Detach|Modify|Run|Start|Stop|Terminate|Reboot|Remove|Add|"
    "Set|Enable|Disable|Reset|Revoke|Authorize|Associate|Disassociate|Invoke|Publish|Send|"
    "Import|Register|Deregister|Tag|Untag|Replace|Restore|Cancel|Copy|Generate|Rotate|Schedule"
)
AWS_WRITE_ACTION = re.compile(rf"(?:^|[.:])(?:{WRITE_VERBS})[A-Z][A-Za-z0-9]*$")
HTTP_WRITE_METHOD = re.compile(r"^(PUT|PATCH|DELETE|POST)$")
GCP_WRITE_PATH = re.compile(r"(?:/|:)(insert|patch|delete|setIamPolicy|setLabels|update|create)\b")
FORBIDDEN_IMPORTS = frozenset(
    {"urllib.request", "http.client", "socket", "subprocess", "requests", "boto3", "botocore"}
)

# Action -> why it is allowed although its name starts with a write verb.
JUSTIFIED = {
    "GenerateCredentialReport": (
        "IAM only refreshes the credential report that GetCredentialReport reads; it creates "
        "no resource and changes no configuration (it is the documented way to read the report)."
    ),
}


def scan_source(source: str) -> list[str]:
    """Violations found in a plugin's source (an empty list means read-only)."""
    problems: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            problems += [f"import {a.name}" for a in node.names if a.name in FORBIDDEN_IMPORTS]
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module in FORBIDDEN_IMPORTS:
                problems.append(f"import from {node.module}")
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            text = node.value
            if len(text) > 120 or " " in text:
                continue  # prose (titles, recommendations), not an API name
            if AWS_WRITE_ACTION.search(text) and text.rsplit(".", 1)[-1] not in JUSTIFIED:
                problems.append(f"AWS write action {text!r}")
            if HTTP_WRITE_METHOD.fullmatch(text):
                problems.append(f"HTTP method {text!r}")
            if GCP_WRITE_PATH.search(text):
                problems.append(f"GCP write method {text!r}")
        elif isinstance(node, ast.keyword) and node.arg == "method":
            problems.append("explicit HTTP method argument")
    return problems


def test_there_are_thirteen_cloud_plugins() -> None:
    assert len(CLOUD_PLUGINS) >= 13


@pytest.mark.parametrize("plugin_dir", CLOUD_PLUGINS, ids=lambda p: p.name)
def test_cloud_plugin_source_has_no_write_calls(plugin_dir: Path) -> None:
    source = (plugin_dir / "run.py").read_text(encoding="utf-8")
    assert scan_source(source) == []


@pytest.mark.parametrize("plugin_dir", CLOUD_PLUGINS, ids=lambda p: p.name)
def test_cloud_plugin_only_asks_for_ephemeral_credentials(plugin_dir: Path) -> None:
    manifest = load_manifest(plugin_dir)
    assert manifest.credentials
    assert all(
        name.startswith(("aws_session", "azure_", "gcp_token")) for name in manifest.credentials
    )
    assert manifest.execution.value == "local"
    assert any("read-only" in item or "Minimum" in item for item in manifest.permissions)
    assert any(ref.startswith("CIS ") for ref in manifest.references)
    assert any(ref.startswith("ISO27002:2022 ") for ref in manifest.references)


@pytest.mark.parametrize(
    "snippet",
    [
        'client.json_api("cloudtrail", r, "x.CloudTrail_20131101.StartLogging", {})',
        'client.query_api("ec2", r, "RunInstances", {}, "2016-11-15")',
        'client.query_api("iam", r, "CreateAccessKey", {}, "2010-05-08")',
        'client.query_api("iam", r, "AttachUserPolicy", {}, "2010-05-08")',
        'client.query_api("ec2", r, "ModifyVolume", {}, "2016-11-15")',
        'client.query_api("ec2", r, "TerminateInstances", {}, "2016-11-15")',
        'arm.request("PUT", url)',
        'arm.request("DELETE", url)',
        'arm.request("PATCH", url)',
        'gcp.gcp_post_json("https://x.googleapis.com/v1/p:setIamPolicy", {})',
        'gcp.gcp_get("https://compute.googleapis.com/compute/v1/projects/p/global/firewalls/insert")',
        'gcp.gcp_get("https://x.googleapis.com/v1/b/x/patch")',
        'client.send(method="POST")',
        "import urllib.request",
        "import subprocess",
        "from http.client import HTTPSConnection\nimport http.client",
    ],
)
def test_the_scanner_catches_write_calls(snippet: str) -> None:
    assert scan_source(snippet), snippet


@pytest.mark.parametrize(
    "snippet",
    [
        'client.query_api("iam", r, "GenerateCredentialReport", {}, "2010-05-08")',
        'client.query_api("iam", r, "GetCredentialReport", {}, "2010-05-08")',
        'client.json_api("cloudtrail", r, "x.CloudTrail_20131101.DescribeTrails", {})',
        'gcp.gcp_post_json("https://x.googleapis.com/v1/projects/p:getIamPolicy", {})',
        'client.s3_get("bucket", "publicAccessBlock")',
        'report.add(title="Restaure um snapshot cifrado em uma nova instância.")',
    ],
)
def test_the_scanner_accepts_read_calls_and_the_justified_exception(snippet: str) -> None:
    assert scan_source(snippet) == []


def test_every_justification_names_a_reason() -> None:
    assert JUSTIFIED
    assert all(len(reason) > 40 for reason in JUSTIFIED.values())
