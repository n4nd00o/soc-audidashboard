"""Remote plugin execution through an injected transport (SSH/WinRM).

Same guarantees as the local runner: the executed bytes are the pinned ones, output is capped,
every credential value is scrubbed from what comes back, and nothing is raised to the caller.
"""

import base64
import threading
from collections.abc import Callable
from pathlib import Path

from audidash_core.manifest import (
    Execution,
    IntegrityError,
    PluginManifest,
    Runtime,
    matches_hashes,
)
from audidash_core.remote import (
    BAD_PAYLOAD_EXIT,
    RemoteAuthError,
    RemoteCredentialsMissing,
    RemoteError,
    RemoteOutput,
    RemoteRequest,
    RemoteTransport,
    WinrmInsecureRefused,
    WinrmKerberosUnavailable,
)
from audidash_core.remote.hostkeys import HostKeyMismatch, HostKeyStoreError, HostKeyUnknown
from audidash_core.runner_common import (
    _STDERR_TAIL_BYTES,
    CANCELLED_REASON,
    DEFAULT_TIMEOUT_S,
    MAX_STDOUT_BYTES,
    HostKeyInfo,
    RunInput,
    RunResult,
    RunStatus,
    _load_pinned,
    _ok_result,
    _parse,
    _payload,
    _Pin,
    _Run,
    _scrub_stderr,
    _Scrubber,
    _short,
)

RemoteTransportFactory = Callable[[RunInput], RemoteTransport]

_MAX_REMOTE_STDERR_BYTES = _STDERR_TAIL_BYTES
# The bash prelude evaluates the script as shell text: CR (CRLF files) and NUL cannot survive
# that. PowerShell scripts travel as text through PSRP and may be CRLF.
_FORBIDDEN_SCRIPT_BYTES = (b"\r", b"\x00")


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
    ``remote_not_supported``. Credentials in ``run_input`` reach the plugin only through the
    manifest's ``credentials`` allowlist and are scrubbed from everything that comes back.
    """
    run = _Run(plugin_dir, run_input)
    try:
        loaded = _load_pinned(run, plugin_dir, _Pin(expected_manifest, expected_manifest_sha256))
        if isinstance(loaded, RunResult):
            return loaded
        return execute_remote(
            run, plugin_dir, run_input, timeout_s, loaded, cancel_event, transport_factory
        )
    except Exception as exc:  # safety net: never let a transport failure escape
        return run.result(RunStatus.error, f"internal_error:{type(exc).__name__}")


def execute_remote(
    run: _Run,
    plugin_dir: Path,
    run_input: RunInput,
    timeout_s: int,
    manifest: PluginManifest,
    cancel_event: threading.Event | None,
    transport_factory: RemoteTransportFactory | None,
) -> RunResult:
    """Run an already loaded and pin-checked remote ``manifest``. May raise: callers guard."""
    if manifest.execution is not Execution.remote or transport_factory is None:
        return run.result(RunStatus.blocked, "remote_not_supported")
    try:
        script = _read_pinned_script(plugin_dir, manifest)
    except IntegrityError as exc:
        return run.result(RunStatus.blocked, f"integrity: {_short(str(exc))}")
    if manifest.runtime is Runtime.bash and any(byte in script for byte in _FORBIDDEN_SCRIPT_BYTES):
        return run.result(RunStatus.blocked, "script_invalid_bytes")
    if manifest.runtime is Runtime.powershell and not _is_utf8(script):
        return run.result(RunStatus.blocked, "script_invalid_encoding")
    try:
        payload = _payload(run_input, manifest.credentials)
    except (TypeError, ValueError):
        return run.result(RunStatus.error, "invalid_input")
    if cancel_event is not None and cancel_event.is_set():
        return run.result(RunStatus.error, CANCELLED_REASON)
    request = RemoteRequest(manifest.runtime, manifest.privilege, script, payload)
    # Every stored credential is scrubbed (login ones too), as is the whole payload line.
    payload_line = base64.b64encode(payload).decode("ascii")
    scrub = _Scrubber(run_input.credentials, extra=[payload_line])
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
    except HostKeyStoreError:
        return run.result(RunStatus.blocked, "host_key_store_error")
    except WinrmKerberosUnavailable:
        return run.result(RunStatus.blocked, "winrm_kerberos_unavailable")
    except WinrmInsecureRefused:
        return run.result(RunStatus.blocked, "winrm_insecure_refused")
    except RemoteAuthError:
        return run.result(RunStatus.blocked, "auth_failed")
    except RemoteCredentialsMissing:
        return run.result(RunStatus.blocked, "credentials_missing")
    except RemoteError:
        return run.result(RunStatus.error, "connect_failed")
    return _remote_result(run, output, scrub, run_input.target)


def _is_utf8(data: bytes) -> bool:
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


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


def _host_key_result(run: _Run, exc: HostKeyUnknown | HostKeyMismatch) -> RunResult:
    """Blocked result carrying the typed fingerprint(s) the user has to judge (not secrets)."""
    changed = isinstance(exc, HostKeyMismatch)
    info = HostKeyInfo(
        host=exc.host,
        port=exc.port,
        key_type=exc.key_type,
        fingerprint=exc.fingerprint,
        expected=exc.expected if isinstance(exc, HostKeyMismatch) else None,
    )
    reason = "host_key_changed" if changed else "host_key_unknown"
    return run.result(RunStatus.blocked, reason, host_key=info)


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
    if output.exit_status == BAD_PAYLOAD_EXIT:
        return run.result(RunStatus.blocked, "invalid_payload", stderr_tail=tail)
    if output.exit_status != 0:
        code = "unknown" if output.exit_status is None else output.exit_status
        return run.result(RunStatus.error, f"exit_code:{code}", stderr_tail=tail)
    parsed = _parse(output.stdout)
    if parsed is None:
        return run.result(RunStatus.error, "invalid_output", stderr_tail=tail)
    return _ok_result(run, parsed, scrub, target, tail)
