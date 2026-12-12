"""Isolated local plugin runner.

A run copies the hashed plugin files into a fresh temporary directory, checks
the copied bytes against the manifest and executes the copy in a subprocess
with a minimal environment, a timeout and a stdout size cap. Credentials are
sent only in the stdin JSON payload. The plugin's output is validated and every
finding is sanitized before it leaves this module.
"""

import contextlib
import importlib.util
import logging
import os
import shutil

# Reason: used for types/exceptions; process spawning is centralised in proc.py.
import subprocess  # nosec B404
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import IO

from audidash_core import sandbox
from audidash_core.findings import PluginOutput
from audidash_core.manifest import (
    Execution,
    IntegrityError,
    PluginManifest,
    Runtime,
    verify_integrity,
)
from audidash_core.proc import ChildProcess, ProcessGroup
from audidash_core.remote.run import RemoteTransportFactory, execute_remote, run_remote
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
    _now,
    _ok_result,
    _parse,
    _payload,
    _Pin,
    _Run,
    _scrub_stderr,
    _Scrubber,
    _short,
)

__all__ = [
    "CANCELLED_REASON",
    "DEFAULT_TIMEOUT_S",
    "MAX_STDOUT_BYTES",
    "HostKeyInfo",
    "RemoteTransportFactory",
    "RunInput",
    "RunResult",
    "RunStatus",
    "SdkNotBundledError",
    "_Scrubber",
    "_now",
    "interpreter_argv",
    "run_local",
    "run_plugin",
    "run_remote",
]

log = logging.getLogger(__name__)

_CHUNK = 64 * 1024


_DRAIN_TIMEOUT_S = 5.0


_CANCEL_POLL_S = 0.1


_WINDOWS_ENV_KEYS = ("SYSTEMROOT", "COMSPEC", "PATHEXT")


_HOME_ENV_KEYS = ("TEMP", "TMP", "HOME", "USERPROFILE")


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


class _Capture:
    """Drains a child's pipes in background threads with bounded memory."""

    def __init__(self, group: ProcessGroup, proc: ChildProcess, payload: bytes) -> None:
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


def _stderr_text(capture: _Capture, scrub: _Scrubber) -> str:
    return _scrub_stderr(bytes(capture.stderr_tail), capture.stderr_truncated, scrub)


def run_local(
    plugin_dir: Path,
    run_input: RunInput,
    timeout_s: int = DEFAULT_TIMEOUT_S,
    *,
    expected_manifest: PluginManifest | None = None,
    expected_manifest_sha256: str | None = None,
    cancel_event: threading.Event | None = None,
    python: Path | None = None,
    allow_unsandboxed: bool = False,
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

    The plugin runs inside the OS sandbox (:mod:`audidash_core.sandbox`). Where there is none, or
    it cannot run this plugin, the run is blocked (``sandbox_unavailable``) unless
    ``allow_unsandboxed`` (official and verified plugins), and ``sandboxed`` says which happened.
    """
    run = _Run(plugin_dir, run_input)
    try:
        loaded = _load_pinned(run, plugin_dir, _Pin(expected_manifest, expected_manifest_sha256))
        if isinstance(loaded, RunResult):
            return loaded
        local = _Local(cancel_event, python, allow_unsandboxed)
        return _run_local(run, plugin_dir, run_input, timeout_s, loaded, local)
    except Exception as exc:  # safety net: never let a plugin failure escape
        # The ProcessGroup context in _run_local has already killed the tree.
        return run.result(RunStatus.error, f"internal_error:{type(exc).__name__}")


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
    allow_unsandboxed: bool = False,
) -> RunResult:
    """Run a plugin according to its ``execution`` mode.

    The manifest is loaded and checked against the pin once, then handed to the local or the
    remote runner. Remote plugins need ``transport_factory``; without one they are blocked.
    ``allow_unsandboxed`` applies to local plugins only (see :func:`run_local`).
    """
    run = _Run(plugin_dir, run_input)
    try:
        loaded = _load_pinned(run, plugin_dir, _Pin(expected_manifest, expected_manifest_sha256))
        if isinstance(loaded, RunResult):
            return loaded
        if loaded.execution is Execution.remote:
            return execute_remote(
                run, plugin_dir, run_input, timeout_s, loaded, cancel_event, transport_factory
            )
        local = _Local(cancel_event, python, allow_unsandboxed)
        return _run_local(run, plugin_dir, run_input, timeout_s, loaded, local)
    except Exception as exc:  # safety net: never let a plugin failure escape
        return run.result(RunStatus.error, f"internal_error:{type(exc).__name__}")


def _wait(proc: ChildProcess, timeout_s: int, cancel_event: threading.Event | None) -> str | None:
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


@dataclass(frozen=True)
class _Local:
    """Caller options of a local run."""

    cancel_event: threading.Event | None = None
    python: Path | None = None
    allow_unsandboxed: bool = False


def _run_local(
    run: _Run,
    plugin_dir: Path,
    run_input: RunInput,
    timeout_s: int,
    manifest: PluginManifest,
    local: _Local,
) -> RunResult:
    if manifest.execution is not Execution.local:
        return run.result(RunStatus.blocked, "remote_not_supported")
    try:
        payload = _payload(run_input, manifest.credentials)
    except (TypeError, ValueError):
        return run.result(RunStatus.error, "invalid_input")
    if manifest.runtime is Runtime.python and _is_frozen():
        if local.python is None:
            return run.result(RunStatus.error, "python_not_found")
        if _same_path(local.python, Path(sys.executable)):  # the frozen app is not a Python
            return run.result(RunStatus.error, "python_not_allowed")
    scrub = _Scrubber(run_input.credentials)
    cancel_event = local.cancel_event

    with (
        tempfile.TemporaryDirectory(prefix="audidash-run-", ignore_cleanup_errors=True) as tmp,
        ProcessGroup() as group,
    ):
        prepared = _prepare(run, plugin_dir, manifest, Path(tmp), local.python)
        if isinstance(prepared, RunResult):
            return prepared
        plain_argv, env, home = prepared
        contained = _contain(run, manifest.runtime, plain_argv, run_input.target, local)
        if isinstance(contained, RunResult):
            return contained
        backend, argv = contained
        if cancel_event is not None and cancel_event.is_set():
            return run.result(RunStatus.error, CANCELLED_REASON)
        loopback = sandbox.is_loopback_target(run_input.target)
        try:
            proc = _start(group, backend, argv, env, home, loopback=loopback)
        except (OSError, sandbox.SandboxError) as exc:
            return run.result(RunStatus.error, f"spawn_failed: {_short(str(exc))}")
        outcome = _supervise(run, group, proc, payload, timeout_s, cancel_event, scrub)

    if isinstance(outcome, RunResult):
        return outcome
    output, stderr_tail = outcome
    return _ok_result(run, output, scrub, run_input.target, stderr_tail)


def _contain(
    run: _Run, runtime: Runtime, argv: list[str], target: str, local: _Local
) -> tuple[sandbox.Sandbox | None, list[str]] | RunResult:
    """The sandbox for this run (None: none) and its command line, or the policy's refusal."""
    backend = sandbox.current()
    contained = argv
    if backend is not None:
        try:
            contained = [str(backend.interpreter(runtime, Path(argv[0]))), *argv[1:]]
        except sandbox.SandboxError as exc:
            log.warning("sandbox cannot run %s: %s", runtime.value, exc)
            backend = None
    if backend is None:
        if not local.allow_unsandboxed:
            return run.result(RunStatus.blocked, "sandbox_unavailable")
        run.sandboxed = False
        return None, argv
    if sandbox.is_loopback_target(target) and not backend.loopback_allowed():
        return run.result(RunStatus.blocked, "sandbox_loopback_blocked")
    run.sandboxed = True
    return backend, contained


def _start(
    group: ProcessGroup,
    backend: sandbox.Sandbox | None,
    argv: list[str],
    env: dict[str, str],
    home: Path,
    *,
    loopback: bool,
) -> ChildProcess:
    """Spawn the plugin, contained when there is a sandbox; stdio are pipes."""
    if backend is None:
        return group.spawn(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=home,
            env=env,
        )
    root = home.parent
    readable = [path for path in (root / "plugin", root / "sdk") if path.is_dir()]
    return group.spawn_contained(
        backend,
        argv,
        allowed_read=readable,
        allowed_write=[home],
        cwd=home,
        env=env,
        loopback=loopback,
    )


def _prepare(
    run: _Run, plugin_dir: Path, manifest: PluginManifest, root: Path, python: Path | None
) -> tuple[list[str], dict[str, str], Path] | RunResult:
    """Stage the verified plugin copy and build the command line; a result when it cannot run."""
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
    return argv, env, home


def _supervise(
    run: _Run,
    group: ProcessGroup,
    proc: ChildProcess,
    payload: bytes,
    timeout_s: int,
    cancel_event: threading.Event | None,
    scrub: _Scrubber,
) -> RunResult | tuple[PluginOutput, str]:
    """Feed, wait for and drain the child; its validated output, or the failing result."""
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
    tail = _stderr_text(capture, scrub)

    if cut_short == CANCELLED_REASON:
        return run.result(RunStatus.error, CANCELLED_REASON, stderr_tail=tail)
    if cut_short is not None:
        return run.result(RunStatus.timeout, "timeout", stderr_tail=tail)
    if capture.overflow:
        return run.result(RunStatus.error, "output_too_large", stderr_tail=tail)
    if not drained:
        return run.result(RunStatus.error, "output_not_closed", stderr_tail=tail)
    if proc.returncode != 0:
        return run.result(RunStatus.error, f"exit_code:{proc.returncode}", stderr_tail=tail)
    output = _parse(bytes(capture.stdout))
    if output is None:
        return run.result(RunStatus.error, "invalid_output", stderr_tail=tail)
    return output, tail
