"""Isolated local plugin runner.

A run copies the hashed plugin files into a fresh temporary directory, checks
the copied bytes against the manifest and executes the copy in a subprocess
with a minimal environment, a timeout and a stdout size cap. Credentials are
sent only in the stdin JSON payload. The plugin's output is validated and every
finding is sanitized before it leaves this module.
"""

import contextlib
import importlib.util
import json
import os
import shutil

# Reason: used for types/exceptions; process spawning is centralised in proc.py.
import subprocess  # nosec B404
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import IO, NamedTuple

from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError

from audidash_core.findings import (
    MAX_ITEM_KEY_CHARS,
    MAX_REFERENCE_CHARS,
    Finding,
    PluginOutput,
)
from audidash_core.manifest import (
    Execution,
    IntegrityError,
    ManifestError,
    PluginManifest,
    Runtime,
    TargetType,
    manifest_sha256,
    matches_hashes,
    parse_manifest,
    read_manifest_bytes,
    verify_integrity,
)
from audidash_core.proc import ProcessGroup
from audidash_core.remote import (
    RemoteAuthError,
    RemoteConnectError,
    RemoteCredentialsMissing,
    RemoteOutput,
    RemoteRequest,
    RemoteTransport,
)
from audidash_core.remote.hostkeys import HostKeyMismatch, HostKeyUnknown
from audidash_core.sanitizer import redact, redact_capped, sanitize_finding

MAX_STDOUT_BYTES = 10 * 1024 * 1024
DEFAULT_TIMEOUT_S = 300

_STDERR_TAIL_BYTES = 4 * 1024
_CHUNK = 64 * 1024
_DRAIN_TIMEOUT_S = 5.0
_MAX_REASON_CHARS = 300
_MAX_WARNINGS = 100
_MAX_WARNING_CHARS = 1000
_CANCEL_POLL_S = 0.1
CANCELLED_REASON = "cancelled"
_WINDOWS_ENV_KEYS = ("SYSTEMROOT", "COMSPEC", "PATHEXT")
_HOME_ENV_KEYS = ("TEMP", "TMP", "HOME", "USERPROFILE")
_MIN_SCRUB_CHARS = 4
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


# Runs the plugin with only the stdlib, the staged SDK copy and the staged plugin dir importable:
# ``-S`` drops site-packages (so audidash_core and pydantic are unreachable).
_PY_BOOTSTRAP = (
    "import sys, runpy; sdk, root, entry = sys.argv[1:4]; sys.argv = [entry]; "
    "sys.path[:0] = [sdk, root]; runpy.run_path(entry, run_name='__main__')"
)


class SdkNotBundledError(RuntimeError):
    """The frozen app lacks its bundled SDK sources."""


def _is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def _same_path(a: Path, b: Path) -> bool:
    try:
        return a.resolve() == b.resolve()
    except (OSError, ValueError):
        return True  # cannot tell: treat as the same, i.e. refuse


def _stage_sdk(dest: Path) -> Path:
    """Copy the SDK's .py files to ``dest/audidash_sdk``; return ``dest`` (the sys.path entry).

    Layout-independent: works for editable and site-packages installs alike, and the returned
    directory contains nothing but the SDK package.
    """
    if _is_frozen():
        # In a frozen app the package is bytecode inside the archive; the .py sources the
        # plugin's interpreter needs are bundled as data next to it. Fail closed: never fall
        # back to a CWD-relative or foreign directory.
        meipass = getattr(sys, "_MEIPASS", None)
        source_dir = Path(meipass) / "audidash_sdk" if meipass else None
        if source_dir is None or not (source_dir / "__init__.py").is_file():
            raise SdkNotBundledError("audidash_sdk is not bundled with the frozen app")
    else:
        spec = importlib.util.find_spec("audidash_sdk")
        if spec is None or spec.origin is None:
            raise RuntimeError("audidash_sdk is not installed")
        source_dir = Path(spec.origin).resolve().parent
    package = dest / "audidash_sdk"
    package.mkdir(parents=True)
    for source in source_dir.glob("*.py"):
        shutil.copyfile(source, package / source.name)
    return dest


def interpreter_argv(
    runtime: Runtime,
    entrypoint: Path,
    *,
    sdk_dir: Path | None = None,
    plugin_root: Path | None = None,
    python: Path | None = None,
) -> list[str]:
    """Command line that runs ``entrypoint`` with the runtime's interpreter.

    ``python`` is the interpreter for Python plugins (default: the running one).
    """
    entry = str(entrypoint)
    if runtime is Runtime.python:
        sdk = str(sdk_dir) if sdk_dir is not None else ""
        root = str(plugin_root) if plugin_root is not None else str(entrypoint.parent)
        exe = str(python) if python is not None else sys.executable
        return [exe, "-I", "-S", "-c", _PY_BOOTSTRAP, sdk, root, entry]
    if runtime is Runtime.powershell:
        return ["pwsh", "-NoLogo", "-NoProfile", "-NonInteractive", "-File", entry]
    return ["bash", "--noprofile", "--norc", entry]


def _now() -> datetime:
    return datetime.now(UTC)


def _short(message: str) -> str:
    return redact(message[: _MAX_REASON_CHARS * 2])[:_MAX_REASON_CHARS]


def _clean_env(home: Path) -> dict[str, str]:
    env = {"PATH": os.environ.get("PATH", os.defpath)}
    if sys.platform == "win32":
        for key in _WINDOWS_ENV_KEYS:
            if key in os.environ:
                env[key] = os.environ[key]
    for key in _HOME_ENV_KEYS:
        env[key] = str(home)
    return env


def _stage_copy(plugin_dir: Path, manifest: PluginManifest, dest: Path) -> None:
    """Copy the hashed files into ``dest`` and verify the copied bytes."""
    for relative in manifest.files:
        target = dest / relative
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((plugin_dir / relative).read_bytes())
        except (OSError, ValueError) as exc:
            raise IntegrityError(f"{plugin_dir.name}: cannot read {relative!r}: {exc}") from exc
    verify_integrity(dest, manifest)


def _payload(run_input: RunInput) -> bytes:
    return json.dumps(
        {
            "target": run_input.target,
            "target_type": run_input.target_type.value,
            "parameters": run_input.parameters,
            "credentials": {k: v.get_secret_value() for k, v in run_input.credentials.items()},
        }
    ).encode("utf-8")


class _Capture:
    """Drains a child's pipes in background threads with bounded memory."""

    def __init__(self, group: ProcessGroup, proc: subprocess.Popen[bytes], payload: bytes) -> None:
        self._group = group
        self.stdout = bytearray()
        self.stderr_tail = bytearray()
        self.stderr_truncated = False
        self.overflow = False
        if proc.stdin is None or proc.stdout is None or proc.stderr is None:
            raise ValueError("process must be started with stdin/stdout/stderr pipes")
        self._threads = [
            threading.Thread(target=self._feed, args=(proc.stdin, payload), daemon=True),
            threading.Thread(target=self._read_stdout, args=(proc.stdout,), daemon=True),
            threading.Thread(target=self._read_stderr, args=(proc.stderr,), daemon=True),
        ]
        for thread in self._threads:
            thread.start()

    @staticmethod
    def _feed(stream: IO[bytes], payload: bytes) -> None:
        with contextlib.suppress(OSError):
            stream.write(payload)
        with contextlib.suppress(OSError):
            stream.close()

    def _read_stdout(self, stream: IO[bytes]) -> None:
        while chunk := stream.read1(_CHUNK):  # type: ignore[attr-defined]
            if len(self.stdout) + len(chunk) > MAX_STDOUT_BYTES:
                self.overflow = True
                self._group.kill()
                return
            self.stdout += chunk

    def _read_stderr(self, stream: IO[bytes]) -> None:
        while chunk := stream.read1(_CHUNK):  # type: ignore[attr-defined]
            self.stderr_tail += chunk
            excess = len(self.stderr_tail) - _STDERR_TAIL_BYTES
            if excess > 0:
                del self.stderr_tail[:excess]
                self.stderr_truncated = True

    def join(self, timeout: float) -> bool:
        """Wait for the pipes to close; True when every reader finished."""
        for thread in self._threads:
            thread.join(timeout)
        return not any(thread.is_alive() for thread in self._threads)


_MAX_FINDING_TITLE_CHARS = 200  # Finding.title limit


class _Scrubber:
    """Replaces known plaintext credential values (after pattern redaction)."""

    def __init__(self, credentials: dict[str, SecretStr]) -> None:
        values = {v.get_secret_value() for v in credentials.values()}
        self._values = sorted(
            (v for v in values if len(v) >= _MIN_SCRUB_CHARS), key=len, reverse=True
        )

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


def _stderr_text(capture: _Capture, scrub: _Scrubber) -> str:
    return _scrub_stderr(bytes(capture.stderr_tail), capture.stderr_truncated, scrub)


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
    """State of one ``run_local`` call; builds the RunResult."""

    def __init__(self, plugin_dir: Path, run_input: RunInput) -> None:
        self.started_at = _now()
        self.plugin_id = plugin_dir.name
        self.plugin_version = ""
        self.target = run_input.target
        self.manifest_sha256: str | None = None

    def result(
        self,
        status: RunStatus,
        reason: str | None,
        findings: list[Finding] | None = None,
        warnings: list[str] | None = None,
        stderr_tail: str = "",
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
        )


def run_local(
    plugin_dir: Path,
    run_input: RunInput,
    timeout_s: int = DEFAULT_TIMEOUT_S,
    *,
    expected_manifest: PluginManifest | None = None,
    expected_manifest_sha256: str | None = None,
    cancel_event: threading.Event | None = None,
    python: Path | None = None,
) -> RunResult:
    """Run a local plugin in isolation; plugin failures are reported via status.

    ``python`` is the interpreter for Python plugins; default the running one, except in a
    frozen app (where ``sys.executable`` is the app) where it is required: without it the
    result is ``error`` / ``python_not_found`` and nothing is spawned.

    ``expected_manifest`` / ``expected_manifest_sha256`` pin what the caller reviewed (the
    manifest and the sha256 of its plugin.yaml bytes): if the on-disk plugin.yaml differs,
    the run is blocked, and the staged files are checked against the pinned hashes. Without
    a pin the plugin's own plugin.yaml is trusted for integrity checking.

    Setting ``cancel_event`` (from any thread) kills the plugin's whole process tree within
    about ``_CANCEL_POLL_S`` and yields status ``error`` with reason ``cancelled``.
    """
    run = _Run(plugin_dir, run_input)
    pin = _Pin(expected_manifest, expected_manifest_sha256)
    try:
        return _run_local(run, plugin_dir, run_input, timeout_s, pin, cancel_event, python)
    except Exception as exc:  # safety net: never let a plugin failure escape
        # The ProcessGroup context in _run_local has already killed the tree.
        return run.result(RunStatus.error, f"internal_error:{type(exc).__name__}")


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
    return manifest


def _wait(
    proc: subprocess.Popen[bytes], timeout_s: int, cancel_event: threading.Event | None
) -> str | None:
    """Wait for ``proc``; "timeout" or "cancelled" when it was cut short, else None."""
    if cancel_event is None:
        try:
            proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            return "timeout"
        return None
    deadline = time.monotonic() + timeout_s
    while True:
        if cancel_event.is_set():
            return CANCELLED_REASON
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return "timeout"
        try:
            proc.wait(timeout=min(_CANCEL_POLL_S, remaining))
        except subprocess.TimeoutExpired:
            continue
        return None


def _run_local(
    run: _Run,
    plugin_dir: Path,
    run_input: RunInput,
    timeout_s: int,
    pin: _Pin,
    cancel_event: threading.Event | None = None,
    python: Path | None = None,
) -> RunResult:
    loaded = _load_pinned(run, plugin_dir, pin)
    if isinstance(loaded, RunResult):
        return loaded
    manifest = loaded
    if manifest.execution is not Execution.local:
        return run.result(RunStatus.blocked, "remote_not_supported")
    try:
        payload = _payload(run_input)
    except (TypeError, ValueError):
        return run.result(RunStatus.error, "invalid_input")
    if manifest.runtime is Runtime.python and _is_frozen():
        if python is None:
            return run.result(RunStatus.error, "python_not_found")
        if _same_path(python, Path(sys.executable)):  # the frozen app is not a Python
            return run.result(RunStatus.error, "python_not_allowed")
    scrub = _Scrubber(run_input.credentials)

    with (
        tempfile.TemporaryDirectory(prefix="audidash-run-", ignore_cleanup_errors=True) as tmp,
        ProcessGroup() as group,
    ):
        root = Path(tmp)
        code_dir = root / "plugin"
        home = root / "home"
        home.mkdir()
        try:
            _stage_copy(plugin_dir, manifest, code_dir)
        except IntegrityError as exc:
            return run.result(RunStatus.blocked, f"integrity: {_short(str(exc))}")

        try:
            sdk_dir = _stage_sdk(root / "sdk") if manifest.runtime is Runtime.python else None
        except SdkNotBundledError:
            return run.result(RunStatus.error, "sdk_not_bundled")
        argv = interpreter_argv(
            manifest.runtime,
            code_dir / manifest.entrypoint,
            sdk_dir=sdk_dir,
            plugin_root=code_dir,
            python=python,
        )
        env = _clean_env(home)
        if manifest.runtime is not Runtime.python:
            # Resolve against the child's PATH ourselves: Windows CreateProcess would also
            # search the system directories (e.g. pick up WSL's bash.exe).
            resolved = shutil.which(argv[0], path=env["PATH"])
            if resolved is None:
                return run.result(RunStatus.error, f"interpreter_not_found:{argv[0]}")
            argv[0] = resolved
        if cancel_event is not None and cancel_event.is_set():
            return run.result(RunStatus.error, CANCELLED_REASON)
        try:
            proc = group.spawn(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=home,
                env=env,
            )
        except OSError as exc:
            return run.result(RunStatus.error, f"spawn_failed: {_short(str(exc))}")

        capture = _Capture(group, proc, payload)
        cut_short = _wait(proc, timeout_s, cancel_event)
        # Always kill the whole group: leftover descendants must not outlive the run.
        group.kill()
        proc.wait()
        drained = capture.join(_DRAIN_TIMEOUT_S)
        if drained:
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    with contextlib.suppress(OSError):
                        stream.close()
        stderr_tail = _stderr_text(capture, scrub)

        if cut_short == CANCELLED_REASON:
            return run.result(RunStatus.error, CANCELLED_REASON, stderr_tail=stderr_tail)
        if cut_short is not None:
            return run.result(RunStatus.timeout, "timeout", stderr_tail=stderr_tail)
        if capture.overflow:
            return run.result(RunStatus.error, "output_too_large", stderr_tail=stderr_tail)
        if not drained:
            return run.result(RunStatus.error, "output_not_closed", stderr_tail=stderr_tail)
        if proc.returncode != 0:
            return run.result(
                RunStatus.error, f"exit_code:{proc.returncode}", stderr_tail=stderr_tail
            )
        output = _parse(bytes(capture.stdout))
        if output is None:
            return run.result(RunStatus.error, "invalid_output", stderr_tail=stderr_tail)

    return _ok_result(run, output, scrub, run_input.target, stderr_tail)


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


# --- remote execution -------------------------------------------------------------------

RemoteTransportFactory = Callable[[RunInput], RemoteTransport]

_MAX_REMOTE_STDERR_BYTES = _STDERR_TAIL_BYTES


def run_plugin(
    plugin_dir: Path,
    run_input: RunInput,
    timeout_s: int = DEFAULT_TIMEOUT_S,
    *,
    expected_manifest: PluginManifest | None = None,
    expected_manifest_sha256: str | None = None,
    cancel_event: threading.Event | None = None,
    python: Path | None = None,
    transport_factory: RemoteTransportFactory | None = None,
) -> RunResult:
    """Run a plugin according to its ``execution`` mode (``run_local`` or ``run_remote``)."""
    pin = _Pin(expected_manifest, expected_manifest_sha256)
    peek = _Run(plugin_dir, run_input)
    try:
        loaded = _load_pinned(peek, plugin_dir, pin)
    except Exception as exc:  # safety net: never let a plugin failure escape
        return peek.result(RunStatus.error, f"internal_error:{type(exc).__name__}")
    if isinstance(loaded, PluginManifest) and loaded.execution is Execution.remote:
        return run_remote(
            plugin_dir,
            run_input,
            timeout_s,
            expected_manifest=expected_manifest,
            expected_manifest_sha256=expected_manifest_sha256,
            cancel_event=cancel_event,
            transport_factory=transport_factory,
        )
    return run_local(
        plugin_dir,
        run_input,
        timeout_s,
        expected_manifest=expected_manifest,
        expected_manifest_sha256=expected_manifest_sha256,
        cancel_event=cancel_event,
        python=python,
    )


def run_remote(
    plugin_dir: Path,
    run_input: RunInput,
    timeout_s: int = DEFAULT_TIMEOUT_S,
    *,
    expected_manifest: PluginManifest | None = None,
    expected_manifest_sha256: str | None = None,
    cancel_event: threading.Event | None = None,
    transport_factory: RemoteTransportFactory | None = None,
) -> RunResult:
    """Run a remote plugin through an injected transport; failures are reported via status.

    The pinned script bytes are read once, verified against the manifest hashes and sent as
    they are: the disk is never consulted again. ``transport_factory`` builds the transport
    for this run (it must not connect yet). Without one the result is ``blocked`` /
    ``remote_not_supported``. Credentials in ``run_input`` reach only the payload and are
    scrubbed from everything that comes back.
    """
    run = _Run(plugin_dir, run_input)
    pin = _Pin(expected_manifest, expected_manifest_sha256)
    try:
        return _run_remote(
            run, plugin_dir, run_input, timeout_s, pin, cancel_event, transport_factory
        )
    except Exception as exc:  # safety net: never let a transport failure escape
        return run.result(RunStatus.error, f"internal_error:{type(exc).__name__}")


def _read_pinned_script(plugin_dir: Path, manifest: PluginManifest) -> bytes:
    """The entrypoint bytes, read once and checked against the hashed manifest files."""
    files: dict[str, bytes] = {}
    for relative in manifest.files:
        try:
            files[relative] = (plugin_dir / relative).read_bytes()
        except (OSError, ValueError) as exc:
            raise IntegrityError(f"{plugin_dir.name}: cannot read {relative!r}: {exc}") from exc
    if not matches_hashes(manifest, files):
        raise IntegrityError(f"{plugin_dir.name}: files differ from the manifest hashes")
    return files[manifest.entrypoint]


def _run_remote(
    run: _Run,
    plugin_dir: Path,
    run_input: RunInput,
    timeout_s: int,
    pin: _Pin,
    cancel_event: threading.Event | None,
    transport_factory: RemoteTransportFactory | None,
) -> RunResult:
    loaded = _load_pinned(run, plugin_dir, pin)
    if isinstance(loaded, RunResult):
        return loaded
    manifest = loaded
    if manifest.execution is not Execution.remote or transport_factory is None:
        return run.result(RunStatus.blocked, "remote_not_supported")
    try:
        script = _read_pinned_script(plugin_dir, manifest)
    except IntegrityError as exc:
        return run.result(RunStatus.blocked, f"integrity: {_short(str(exc))}")
    try:
        payload = _payload(run_input)
    except (TypeError, ValueError):
        return run.result(RunStatus.error, "invalid_input")
    if cancel_event is not None and cancel_event.is_set():
        return run.result(RunStatus.error, CANCELLED_REASON)
    request = RemoteRequest(manifest.runtime, manifest.privilege, script, payload)
    try:
        output = transport_factory(run_input).run_script(
            request,
            timeout_s=timeout_s,
            cancel_event=cancel_event,
            max_stdout_bytes=MAX_STDOUT_BYTES,
            max_stderr_bytes=_MAX_REMOTE_STDERR_BYTES,
        )
    except (HostKeyUnknown, HostKeyMismatch) as exc:
        return _host_key_result(run, exc)
    except RemoteAuthError:
        return run.result(RunStatus.blocked, "auth_failed")
    except RemoteCredentialsMissing:
        return run.result(RunStatus.blocked, "credentials_missing")
    except RemoteConnectError:
        return run.result(RunStatus.error, "connect_failed")
    return _remote_result(run, output, _Scrubber(run_input.credentials), run_input.target)


def _host_key_result(run: _Run, exc: HostKeyUnknown | HostKeyMismatch) -> RunResult:
    """Blocked result carrying the fingerprint(s) the user has to judge (not secrets)."""
    warnings = [f"host_key_fingerprint:{exc.fingerprint}"]
    if isinstance(exc, HostKeyMismatch):
        warnings.append(f"host_key_expected:{exc.expected}")
        return run.result(RunStatus.blocked, "host_key_changed", warnings=warnings)
    return run.result(RunStatus.blocked, "host_key_unknown", warnings=warnings)


def _remote_result(run: _Run, output: RemoteOutput, scrub: _Scrubber, target: str) -> RunResult:
    """Turn what the transport returned into a RunResult (same rules as a local run)."""
    stderr_raw = output.stderr[-_MAX_REMOTE_STDERR_BYTES:]
    stderr_cut = output.stderr_truncated or len(output.stderr) > len(stderr_raw)
    tail = _scrub_stderr(stderr_raw, stderr_cut, scrub)
    if output.cancelled:
        return run.result(RunStatus.error, CANCELLED_REASON, stderr_tail=tail)
    if output.timed_out:
        return run.result(RunStatus.timeout, "remote_timeout", stderr_tail=tail)
    if output.stdout_truncated or len(output.stdout) > MAX_STDOUT_BYTES:
        return run.result(RunStatus.error, "output_too_large", stderr_tail=tail)
    if output.exit_status != 0:
        code = "unknown" if output.exit_status is None else output.exit_status
        return run.result(RunStatus.error, f"exit_code:{code}", stderr_tail=tail)
    parsed = _parse(output.stdout)
    if parsed is None:
        return run.result(RunStatus.error, "invalid_output", stderr_tail=tail)
    return _ok_result(run, parsed, scrub, target, tail)
