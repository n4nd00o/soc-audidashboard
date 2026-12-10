"""Static guard: a cloud plugin may only read the audited account, through the SDK clients.

Every plugin with ``connection: cloud_api`` is scanned (so a plugin added later is covered):

- only the listed modules may be imported, and only harmless names from ``audidash_sdk``;
- AWS actions are constants (a computed one could not be checked here) and no string constant
  names a mutating AWS action, HTTP method or GCP method;
- no dynamic code or private attribute, which could reach around the SDK clients.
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
ALLOWED_MODULES = frozenset(
    {
        "collections.abc",
        "dataclasses",
        "datetime",
        "typing",
        "urllib.parse",
        "xml.etree.ElementTree",
    }
)
ALLOWED_SDK_NAMES = {
    "audidash_sdk": {"Reporter", "run"},
    "audidash_sdk.aws": {"AwsClient", "AwsError", "aws_session_from_input", "is_bucket_name"},
    "audidash_sdk.aws_iam": {"credential_report"},
    "audidash_sdk.azure": {"AzureClient"},
    "audidash_sdk.checks": {"PartialChecks", "dicts", "masked", "section", "stable_key"},
    "audidash_sdk.errors": {"CloudAccessDenied", "HttpError"},
    "audidash_sdk.gcp": {"GcpClient"},
    "audidash_sdk.http": {"safe_parse_xml"},
}
FORBIDDEN_NAMES = frozenset(
    {
        "__builtins__",
        "__import__",
        "compile",
        "delattr",
        "eval",
        "exec",
        "getattr",
        "globals",
        "locals",
        "open",
        "setattr",
        "vars",
    }
)
# The SDK's generic request methods and the lazily loaded ``urllib.request``.
FORBIDDEN_ATTRIBUTES = frozenset({"request", "send"})
AWS_CALLS = frozenset({"query_api", "query_api_pages", "json_api"})


def _import_problems(node: ast.Import | ast.ImportFrom) -> list[str]:
    if isinstance(node, ast.Import):
        return [f"import {a.name}" for a in node.names if a.name not in ALLOWED_MODULES]
    module = node.module or ""
    if node.level == 0 and module in ALLOWED_MODULES:
        return []
    allowed = ALLOWED_SDK_NAMES.get(module, set()) if node.level == 0 else set()
    return [f"import {module}.{a.name}" for a in node.names if a.name not in allowed]


def _constant_text(node: ast.expr) -> bool:
    """A string constant, or ``PREFIX + "Action"`` (the action itself is the constant)."""
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        node = node.right
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def _call_problems(node: ast.Call) -> list[str]:
    problems = [f"keyword {k.arg}" for k in node.keywords if k.arg == "method"]
    if not isinstance(node.func, ast.Attribute) or node.func.attr not in AWS_CALLS:
        return problems
    if len(node.args) < 3 or any(isinstance(a, ast.Starred) for a in node.args):
        return [*problems, "AWS action is not the third positional argument"]
    if not _constant_text(node.args[2]):
        problems.append("AWS action is not a constant")
    return problems


def _text_problems(text: str) -> list[str]:
    if len(text) > 120 or " " in text:
        return []  # prose (titles, recommendations), not an API name
    problems = []
    if AWS_WRITE_ACTION.search(text):
        problems.append(f"AWS write action {text!r}")
    if HTTP_WRITE_METHOD.fullmatch(text):
        problems.append(f"HTTP method {text!r}")
    if GCP_WRITE_PATH.search(text):
        problems.append(f"GCP write method {text!r}")
    return problems


def scan_source(source: str) -> list[str]:
    """Violations found in a plugin's source (an empty list means read-only)."""
    problems: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import | ast.ImportFrom):
            problems += _import_problems(node)
        elif isinstance(node, ast.Call):
            problems += _call_problems(node)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            problems += _text_problems(node.value)
        elif isinstance(node, ast.Name) and node.id in FORBIDDEN_NAMES:
            problems.append(f"name {node.id}")
        elif isinstance(node, ast.Attribute) and (
            node.attr in FORBIDDEN_ATTRIBUTES or node.attr.startswith("_")
        ):
            problems.append(f"attribute {node.attr}")
    return problems


def test_there_are_exactly_thirteen_cloud_plugins() -> None:
    assert len(CLOUD_PLUGINS) == 13


@pytest.mark.parametrize("plugin_dir", CLOUD_PLUGINS, ids=lambda p: p.name)
def test_cloud_plugin_source_only_reads(plugin_dir: Path) -> None:
    assert [p.name for p in plugin_dir.glob("**/*.py")] == ["run.py"]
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
        'client.query_api("ec2", r, "ModifyVolume", {}, "2016-11-15")',
        'client.query_api("ec2", r, "Termi" + "nate" + name, {}, "2016-11-15")',
        'client.query_api("iam", r, action, {}, "2010-05-08")',
        'client.query_api("iam", r, f"{verb}User", {}, "2010-05-08")',
        "client.query_api(*args)",
        'client.query_api(service="iam", region=r, action="GetUser", params={}, version="v")',
        'arm.request("PUT", url)',
        'gcp.gcp_post_json("https://x.googleapis.com/v1/p:setIamPolicy", {})',
        'gcp.gcp_get("https://x.googleapis.com/v1/b/x/patch")',
        'client.fetch(method="GET")',
        'getattr(client, "x")',
        'eval("1")',
        'exec("x = 1")',
        '__import__("socket")',
        "client._exchange",
        "().__class__",
        "import urllib.request",
        "import subprocess",
        "import importlib",
        "import os",
        "from . import helper",
        "from http.client import HTTPSConnection",
        "from audidash_sdk.http import HttpClient",
        "from audidash_sdk.aws import aws_query",
        "from audidash_sdk.aws import *",
    ],
)
def test_the_scanner_catches_what_could_write(snippet: str) -> None:
    assert scan_source(snippet), snippet


@pytest.mark.parametrize(
    "snippet",
    [
        'client.query_api("iam", r, "GetAccountSummary", {}, "2010-05-08")',
        'client.json_api("cloudtrail", r, PREFIX + "DescribeTrails", {})',
        'gcp.gcp_post_json("https://x.googleapis.com/v1/projects/p:getIamPolicy", {})',
        'client.s3_get("bucket", "publicAccessBlock")',
        'report.add(title="Restaure um snapshot cifrado em uma nova instância.")',
        "from audidash_sdk.checks import PartialChecks",
        "import urllib.parse",
    ],
)
def test_the_scanner_accepts_reads(snippet: str) -> None:
    assert scan_source(snippet) == []
