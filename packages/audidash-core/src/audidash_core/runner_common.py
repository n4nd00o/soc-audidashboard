"""Run types and the pieces every runner shares.

``RunInput``/``RunResult`` and friends, loading of the reviewed (pinned) manifest, the
credential scrubber and the validation/sanitizing of a plugin's output. ``runner`` (local) and
``remote.run`` (SSH/WinRM) build on this module; it spawns nothing and connects to nothing.
"""

import base64
import json
import shlex
from collections.abc import Collection, Iterable
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Literal, NamedTuple

from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError

from audidash_core.findings import (
    MAX_ITEM_KEY_CHARS,
    MAX_REFERENCE_CHARS,
    Finding,
    PluginOutput,
)
from audidash_core.manifest import (
    RESERVED_SECRET_NAMES,
    ManifestError,
    PluginManifest,
    TargetType,
    manifest_sha256,
    parse_manifest,
    read_manifest_bytes,
)
from audidash_core.sanitizer import redact, redact_capped, sanitize_finding

MAX_STDOUT_BYTES = 10 * 1024 * 1024
DEFAULT_TIMEOUT_S = 300
CANCELLED_REASON = "cancelled"

_STDERR_TAIL_BYTES = 4 * 1024
_MAX_REASON_CHARS = 300
_MAX_WARNINGS = 100
_MAX_WARNING_CHARS = 1000
_MAX_FINDING_TITLE_CHARS = 200  # Finding.title limit
MIN_SECRET_CHARS = 4  # shorter secrets cannot be reliably scrubbed from output
_MIN_SCRUB_CHARS = MIN_SECRET_CHARS
_CREDENTIAL_MARK = "[REDACTED:credential]"


class RunInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: str = Field(min_length=1, max_length=255)
    target_type: TargetType
    parameters: dict[str, object] = {}
    credentials: dict[str, SecretStr] = {}


class RunStatus(StrEnum):
    ok = "ok"
    error = "error"
    timeout = "timeout"
    blocked = "blocked"


class HostKeyInfo(BaseModel):
    """Typed host-key facts of a blocked remote run (set by the runner, never by a plugin)."""

    model_config = ConfigDict(frozen=True)

    host: str
    port: int
    key_type: str | None
    fingerprint: str
    expected: str | None = None


class RunResult(BaseModel):
    plugin_id: str
    plugin_version: str
    target: str
    status: RunStatus
    reason: str | None
    findings: list[Finding]
    warnings: list[str]
    started_at: datetime
    finished_at: datetime
    stderr_tail: str
    # sha256 of the plugin.yaml bytes this run parsed; None when blocked before loading it.
    manifest_sha256: str | None = None
    # Trust tier, filled in by callers that know it (the runner does not consult the catalog).
    trust: str | None = None
    # How the plugin ran: "root" means through ``sudo -n`` on the target (needs user consent).
    privilege: Literal["user", "root"] | None = None
    # Present only when a remote run was blocked on the SSH host key.
    host_key: HostKeyInfo | None = None
    # Local runs: True when the plugin ran inside the OS sandbox, False when it ran without one.
    sandboxed: bool | None = None


def _now() -> datetime:
    return datetime.now(UTC)


def _short(message: str) -> str:
    return redact(message[: _MAX_REASON_CHARS * 2])[:_MAX_REASON_CHARS]


def _payload(run_input: RunInput, credential_names: Collection[str] | None = None) -> bytes:
    """JSON stdin payload. ``credential_names`` limits (None: no limit) the credentials sent;
    the transport login and cloud broker secrets are never part of a plugin payload."""
    allowed = {
        name: secret.get_secret_value()
        for name, secret in run_input.credentials.items()
        if credential_names is None
        or (name in credential_names and name not in RESERVED_SECRET_NAMES)
    }
    return json.dumps(
        {
            "target": run_input.target,
            "target_type": run_input.target_type.value,
            "parameters": run_input.parameters,
            "credentials": allowed,
        }
    ).encode("utf-8")


def _forms(value: str) -> set[str]:
    """The ways a secret can show up in output: raw, base64 (padded or not), JSON, shell."""
    encoded = base64.b64encode(value.encode("utf-8")).decode("ascii")
    forms = {value, encoded, encoded.rstrip("="), json.dumps(value)[1:-1], shlex.quote(value)}
    return {f for f in forms if len(f) >= _MIN_SCRUB_CHARS}


_SECRET_JSON_KEYS = frozenset(
    {"access_token", "secret_access_key", "session_token", "private_key", "client_secret"}
)


def _secret_leaves(secret: SecretStr) -> set[str]:
    """The value itself plus, when it is a JSON object (a broker token such as ``gcp_token``),
    the string values of its known secret keys: a plugin may echo just the ``access_token``
    inside. Other fields (region, scope, subscription or project id) are not secret and
    scrubbing them would corrupt legitimate evidence."""
    value = secret.get_secret_value()
    leaves = {value}
    if not value.startswith("{"):
        return leaves
    try:
        parsed = json.loads(value)
    except ValueError:
        return leaves
    pending: list[object] = [parsed]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            for key, child in item.items():
                if key in _SECRET_JSON_KEYS and isinstance(child, str):
                    leaves.add(child)
                else:
                    pending.append(child)
        elif isinstance(item, list):
            pending.extend(item)
    return leaves


class _Scrubber:
    """Replaces known plaintext credential values (after pattern redaction).

    Besides each value, its base64, JSON-escaped and shell-quoted forms are replaced, and so is
    every ``extra`` string (e.g. the whole base64 payload line).
    """

    def __init__(self, credentials: dict[str, SecretStr], extra: Iterable[str] = ()) -> None:
        values = {leaf for v in credentials.values() for leaf in _secret_leaves(v)}
        found = {form for v in values if len(v) >= _MIN_SCRUB_CHARS for form in _forms(v)}
        found.update(e for e in extra if len(e) >= _MIN_SCRUB_CHARS)
        self._values = sorted(found, key=len, reverse=True)

    def __call__(self, text: str) -> str:
        for value in self._values:
            text = text.replace(value, _CREDENTIAL_MARK)
        return text

    def text(self, text: str) -> str:
        """Scrub, pattern-redact, scrub again (redaction must not split a known value)."""
        return self(redact(self(text)))

    def finding(self, f: Finding, target: str) -> tuple[Finding, bool]:
        """Sanitized copy attributed to ``target``; True when ``item_key`` was redacted."""
        # Scrub before sanitizing (so truncation cannot split a value) and after.
        fields = ("title", "evidence", "recommendation")
        f = f.model_copy(update={k: self(getattr(f, k)) for k in fields})
        f = sanitize_finding(f)
        item_key = None if f.item_key is None else self.text(f.item_key)
        update: dict[str, object] = {k: self(getattr(f, k)) for k in fields}
        # Redaction can lengthen a field past the schema limits: truncate, then re-validate.
        update["title"] = str(update["title"])[:_MAX_FINDING_TITLE_CHARS]
        update["references"] = [self.text(r)[:MAX_REFERENCE_CHARS] for r in f.references]
        update["item_key"] = None if item_key is None else item_key[:MAX_ITEM_KEY_CHARS]
        # The plugin cannot attribute a finding to an asset other than the one it was run on.
        update["target"] = target
        clean = Finding.model_validate({**f.model_dump(), **update})
        return clean, item_key != f.item_key


def _scrub_stderr(raw: bytes, truncated: bool, scrub: _Scrubber) -> str:
    text = raw.decode("utf-8", errors="replace")
    if truncated:
        # Drop the leading partial token so a cut secret cannot leak its suffix.
        cut = min((i for i in (text.find(c) for c in " \t\r\n") if i >= 0), default=-1)
        text = text[cut + 1 :] if cut >= 0 else ""
    return scrub.text(text)


def _parse(raw: bytes) -> PluginOutput | None:
    try:
        return PluginOutput.model_validate_json(raw)
    except (ValidationError, ValueError, RecursionError):
        return None


class _Run:
    """State of one run; builds the RunResult."""

    def __init__(self, plugin_dir: Path, run_input: RunInput) -> None:
        self.started_at = _now()
        self.plugin_id = plugin_dir.name
        self.plugin_version = ""
        self.target = run_input.target
        self.manifest_sha256: str | None = None
        self.privilege: Literal["user", "root"] | None = None
        self.sandboxed: bool | None = None

    def result(
        self,
        status: RunStatus,
        reason: str | None,
        findings: list[Finding] | None = None,
        warnings: list[str] | None = None,
        stderr_tail: str = "",
        host_key: HostKeyInfo | None = None,
    ) -> RunResult:
        return RunResult(
            plugin_id=self.plugin_id,
            plugin_version=self.plugin_version,
            target=self.target,
            status=status,
            reason=reason,
            findings=findings or [],
            warnings=warnings or [],
            started_at=self.started_at,
            finished_at=_now(),
            stderr_tail=stderr_tail,
            manifest_sha256=self.manifest_sha256,
            privilege=self.privilege,
            host_key=host_key,
            sandboxed=self.sandboxed,
        )


class _Pin(NamedTuple):
    manifest: PluginManifest | None
    sha256: str | None


def _load_pinned(run: _Run, plugin_dir: Path, pin: _Pin) -> PluginManifest | RunResult:
    """The manifest to run with, or a blocked result when it is unreadable or not the pin."""
    if pin.manifest is not None:
        run.plugin_id, run.plugin_version = pin.manifest.id, pin.manifest.version
    try:
        data = read_manifest_bytes(plugin_dir)
        if pin.sha256 is not None and manifest_sha256(data) != pin.sha256:
            return run.result(RunStatus.blocked, "integrity: plugin.yaml changed after review")
        manifest = parse_manifest(plugin_dir, data)
    except ManifestError as exc:
        if pin.manifest is not None or pin.sha256 is not None:
            return run.result(RunStatus.blocked, f"integrity: {_short(str(exc))}")
        return run.result(RunStatus.blocked, f"manifest: {_short(str(exc))}")
    if pin.manifest is not None and manifest != pin.manifest:
        return run.result(RunStatus.blocked, "integrity: plugin.yaml differs from the review")
    run.plugin_id, run.plugin_version = manifest.id, manifest.version
    run.manifest_sha256 = manifest_sha256(data)
    run.privilege = manifest.privilege
    return manifest


def _ok_result(
    run: _Run, output: PluginOutput, scrub: _Scrubber, target: str, stderr_tail: str
) -> RunResult:
    """Sanitized findings and warnings of a plugin's valid output."""
    warnings = [
        scrub(redact_capped(scrub(w), _MAX_WARNING_CHARS)) for w in output.warnings[:_MAX_WARNINGS]
    ]
    findings: list[Finding] = []
    for raw_finding in output.findings:
        finding, key_redacted = scrub.finding(raw_finding, target)
        findings.append(finding)
        if key_redacted:
            warnings.append(f"item_key redacted for {finding.id}")
    return run.result(RunStatus.ok, None, findings, warnings, stderr_tail)
