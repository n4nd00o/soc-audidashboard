"""Harness for the cloud plugin tests: a programmable HTTPS stub and a plugin subprocess runner.

The runner's ``_clean_env`` does not forward the SDK fixture-mode variables, so these tests run
the plugin script directly in a subprocess with ``AUDIDASH_FIXTURE_*`` set and the payload on
stdin (the same shape the runner sends). Requests go to the SDK's TLS fixture server; each rule
routes by host, method, path, query and, for AWS, the ``Action`` form field or ``X-Amz-Target``.
"""

import base64
import json
import os
import subprocess
import sys
import time
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from audidash_core.findings import PluginOutput

_ROOT = Path(__file__).resolve().parents[3]
_SDK_SRC = _ROOT / "packages" / "audidash-sdk" / "src"
_SDK_TESTS = _ROOT / "packages" / "audidash-sdk" / "tests"
if str(_SDK_TESTS) not in sys.path:
    sys.path.append(str(_SDK_TESTS))

from tls_fixture import FakeServer, Reply, Seen, fixture_mode, tls_server  # noqa: E402

__all__ = [
    "CloudStub",
    "FakeServer",
    "PluginRun",
    "Reply",
    "Seen",
    "aws_payload",
    "credential_report",
    "denied_json",
    "denied_xml",
    "ok",
    "azure_payload",
    "fixture",
    "fixture_mode",
    "gcp_payload",
    "run_cloud_plugin",
    "tls_server",
]

PLUGINS_DIR = _ROOT / "plugins"
FIXTURES = PLUGINS_DIR / "tests" / "fixtures"
ACCOUNT = "123456789012"
SUBSCRIPTION = "00000000-0000-0000-0000-000000000001"
PROJECT = "audit-project"
_CONTENT_TYPES = {".xml": "text/xml", ".json": "application/json", ".csv": "text/csv"}
_DENIED_XML = (
    b"<ErrorResponse><Error><Code>AccessDenied</Code><Message>no</Message></Error></ErrorResponse>"
)
_EC2_DENIED_XML = (
    b"<Response><Errors><Error><Code>UnauthorizedOperation</Code><Message>no</Message>"
    b"</Error></Errors></Response>"
)


def _placeholders() -> dict[str, str]:
    now = datetime.now(UTC)
    return {
        "@RECENT@": (now - timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%S+00:00"),
        "@RECENT_Z@": (now - timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "@OLD@": "2020-01-15T10:00:00+00:00",
        "@OLD_Z@": "2020-01-15T10:00:00Z",
    }


def fixture(name: str, **extra: str) -> bytes:
    """A recorded fixture file under ``plugins/tests/fixtures``; relative dates are filled in."""
    text = (FIXTURES / name).read_text(encoding="utf-8")
    for key, value in {**_placeholders(), **extra}.items():
        text = text.replace(key, value)
    return text.encode("utf-8")


def ok(name: str, **extra: str) -> Reply:
    kind = _CONTENT_TYPES.get(Path(name).suffix, "application/octet-stream")
    return Reply(200, fixture(name, **extra), {"Content-Type": kind})


def credential_report(name: str) -> Reply:
    """GetCredentialReport answer: the CSV fixture base64-wrapped in the IAM XML."""
    content = base64.b64encode(fixture(name)).decode("ascii")
    body = (
        '<GetCredentialReportResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">'
        f"<GetCredentialReportResult><Content>{content}</Content><ReportFormat>text/csv"
        "</ReportFormat></GetCredentialReportResult></GetCredentialReportResponse>"
    )
    return Reply(200, body.encode(), {"Content-Type": "text/xml"})


def denied_xml(*, ec2: bool = False) -> Reply:
    return Reply(403, _EC2_DENIED_XML if ec2 else _DENIED_XML, {"Content-Type": "text/xml"})


def denied_json(aws: bool = False) -> Reply:
    body = (
        b'{"__type":"AccessDeniedException","message":"no"}' if aws else b'{"error":{"code":403}}'
    )
    return Reply(403 if not aws else 400, body, {"Content-Type": "application/json"})


@dataclass
class _Rule:
    host: str | None
    method: str | None
    path: str | None
    query: Mapping[str, str]
    action: str | None
    target: str | None
    replies: Sequence[Reply | Callable[[Seen], Reply]]
    calls: int = field(default=0)

    def matches(self, seen: Seen) -> bool:
        parts = urllib.parse.urlsplit(seen.path)
        host = seen.headers.get("host", "").split(":")[0]
        query = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
        form: dict[str, str] = {}
        if seen.body and seen.headers.get("content-type", "").startswith("application/x-www"):
            form = dict(urllib.parse.parse_qsl(seen.body.decode(), keep_blank_values=True))
        checks = (
            self.host is None or host == self.host or host.startswith(f"{self.host}."),
            self.method is None or seen.method == self.method,
            self.path is None or parts.path == self.path,
            all(query.get(k) == v for k, v in self.query.items()),
            self.action is None or form.get("Action") == self.action,
            self.target is None or seen.headers.get("x-amz-target") == self.target,
        )
        return all(checks)

    def answer(self, seen: Seen) -> Reply:
        item = self.replies[min(self.calls, len(self.replies) - 1)]
        self.calls += 1
        return item(seen) if callable(item) else item


class _CatchAll(dict[str, Any]):
    """The fixture server looks routes up by path; every path goes to one dispatcher."""

    def __init__(self, dispatcher: Callable[[Seen], Reply]) -> None:
        super().__init__()
        self._dispatcher = dispatcher

    def get(self, key: str, default: Any = None) -> Any:
        return self._dispatcher


class CloudStub:
    """Rules are tried in order; the first match answers. Unmatched requests get a 404."""

    def __init__(self, server: FakeServer) -> None:
        self.server = server
        self._rules: list[_Rule] = []
        server.routes = _CatchAll(self._dispatch)

    def on(
        self,
        reply: Reply | Callable[[Seen], Reply] | Sequence[Reply | Callable[[Seen], Reply]],
        *,
        host: str | None = None,
        method: str | None = None,
        path: str | None = None,
        query: Mapping[str, str] | None = None,
        action: str | None = None,
        target: str | None = None,
    ) -> None:
        """A list of replies is a paginated answer: call n gets item n (the last one repeats)."""
        replies = list(reply) if isinstance(reply, list | tuple) else [reply]
        self._rules.append(
            _Rule(host, method, path, query or {}, action, target, replies)  # type: ignore[arg-type]
        )

    def _dispatch(self, seen: Seen) -> Reply:
        for rule in self._rules:
            if rule.matches(seen):
                return rule.answer(seen)
        return Reply(404, b"no route")

    @property
    def requests(self) -> list[Seen]:
        return self.server.seen

    def actions(self) -> list[str]:
        """The AWS ``Action`` / ``X-Amz-Target`` of every request seen, in order."""
        found: list[str] = []
        for seen in self.requests:
            form = dict(urllib.parse.parse_qsl(seen.body.decode(errors="replace")))
            target = seen.headers.get("x-amz-target", "").rsplit(".", 1)[-1]
            found.append(form.get("Action") or target or f"{seen.method} {seen.path}")
        return found


def _payload(
    target: str, target_type: str, credentials: Mapping[str, Mapping[str, Any]]
) -> dict[str, Any]:
    return {
        "target": target,
        "target_type": target_type,
        "parameters": {},
        "credentials": {name: json.dumps(value) for name, value in credentials.items()},
    }


def _expiry() -> int:
    return int(time.time()) + 900


def aws_payload(regions: Sequence[str] = ("us-east-1",)) -> dict[str, Any]:
    session = {
        "access_key_id": "ASIATESTKEY",
        "secret_access_key": "test-secret-key-value",
        "session_token": "test-session-token",
        "expires_at": _expiry(),
        "regions": list(regions),
    }
    return _payload(ACCOUNT, "aws", {"aws_session": session})


def _token(**extra: str) -> dict[str, Any]:
    return {"access_token": "test-bearer-token", "expires_at": _expiry(), **extra}


def azure_payload(*, graph: bool = False) -> dict[str, Any]:
    credentials = {
        "azure_arm_token": _token(
            scope="https://management.azure.com/.default", subscription_id=SUBSCRIPTION
        )
    }
    if graph:
        credentials["azure_graph_token"] = _token(scope="https://graph.microsoft.com/.default")
    return _payload(SUBSCRIPTION, "azure", credentials)


def gcp_payload() -> dict[str, Any]:
    token = _token(
        scope="https://www.googleapis.com/auth/cloud-platform.read-only", project_id=PROJECT
    )
    return _payload(PROJECT, "gcp", {"gcp_token": token})


@dataclass(frozen=True)
class PluginRun:
    returncode: int
    stdout: str
    stderr: str
    output: PluginOutput | None

    @property
    def ids(self) -> list[str]:
        return [f.id for f in self.output.findings] if self.output else []

    def by_id(self, finding_id: str) -> list[Any]:
        return [f for f in (self.output.findings if self.output else []) if f.id == finding_id]


def run_cloud_plugin(
    plugin_id: str, server: FakeServer, payload: Mapping[str, Any], timeout_s: float = 60
) -> PluginRun:
    """Run ``plugins/<id>/run.py`` against the fixture server and validate its output contract."""
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("AWS_", "AZURE_", "GOOGLE_", "GCP_"))
    }
    env.update(
        PYTHONPATH=str(_SDK_SRC),
        PYTHONIOENCODING="utf-8",
        AUDIDASH_FIXTURE_MODE="1",
        AUDIDASH_FIXTURE_BASE_URL=server.base_url,
        AUDIDASH_FIXTURE_CA=str(server.ca_file),
    )
    done = subprocess.run(  # noqa: S603  # nosec B603 - fixed interpreter, repo script
        [sys.executable, str(PLUGINS_DIR / plugin_id / "run.py")],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        timeout=timeout_s,
        check=False,
    )
    output = PluginOutput.model_validate_json(done.stdout) if done.returncode == 0 else None
    return PluginRun(done.returncode, done.stdout, done.stderr, output)
