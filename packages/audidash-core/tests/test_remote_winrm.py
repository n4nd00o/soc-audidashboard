import stat
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from audidash_core.manifest import Runtime
from audidash_core.remote import (
    RemoteAuthError,
    RemoteConnectError,
    RemoteCredentialsMissing,
    RemoteRequest,
    WinrmInsecureRefused,
    WinrmKerberosUnavailable,
)
from audidash_core.remote import winrm as winrm_module
from audidash_core.remote.target import RemoteTarget
from audidash_core.remote.winrm import PAYLOAD_PARAMETER, WinrmTransport, default_ca_bundle
from cert_helper import make_ca_pem
from pydantic import SecretStr
from pypsrp.complex_objects import PSInvocationState
from pypsrp.exceptions import AuthenticationError, WinRMTransportError
from spnego.exceptions import SpnegoError

PASSWORD = "W1nrm-Secret-pass"  # noqa: S105 - test fixture
PEM = make_ca_pem()
SCRIPT = b"param([string]$PayloadJson)\r\nWrite-Output $PayloadJson\r\n"
PAYLOAD = b'{"target": "10.0.0.5", "q": "\' ; $(x) \\""}'


class Session:
    """What the faked pypsrp saw and what it should do (one per test)."""

    def __init__(self) -> None:
        self.wsman_kwargs: dict[str, Any] = {}
        self.script = ""
        self.parameters: list[tuple[str, object]] = []
        self.polls: list[Callable[[Any], None]] = []
        self.final_state = PSInvocationState.COMPLETED
        self.errors: list[object] = []
        self.open_error: Exception | None = None
        self.closed = {"pool": 0, "wsman": 0}
        self.stopped = 0
        self.cert_file_text = ""
        self.cert_dir_mode = 0
        self.on_open: Callable[[], None] | None = None


class FakeWSMan:
    def __init__(self, session: Session, **kwargs: Any) -> None:
        self.session = session
        session.wsman_kwargs = kwargs
        cert = kwargs.get("cert_validation")
        if isinstance(cert, str):
            session.cert_file_text = Path(cert).read_text(encoding="utf-8")
            session.cert_dir_mode = Path(cert).parent.stat().st_mode

    def close(self) -> None:
        self.session.closed["wsman"] += 1


class FakePool:
    def __init__(self, wsman: FakeWSMan) -> None:
        self.session = wsman.session

    def open(self) -> None:
        if self.session.on_open is not None:
            self.session.on_open()
        if self.session.open_error is not None:
            raise self.session.open_error

    def close(self) -> None:
        self.session.closed["pool"] += 1


class FakePowerShell:
    def __init__(self, pool: FakePool) -> None:
        self.session = pool.session
        self.output: list[object] = []
        self.state = PSInvocationState.NOT_STARTED
        self.streams = SimpleNamespace(error=self.session.errors)
        self._poll = 0

    def add_script(self, script: str) -> "FakePowerShell":
        self.session.script = script
        return self

    def add_parameter(self, name: str, value: object = None) -> "FakePowerShell":
        self.session.parameters.append((name, value))
        return self

    def begin_invoke(self) -> None:
        self.state = PSInvocationState.RUNNING

    def poll_invoke(self, timeout: int | None = None) -> None:
        time.sleep(0.01)
        if self._poll < len(self.session.polls):
            self.session.polls[self._poll](self)
            self._poll += 1
        else:
            self.state = self.session.final_state

    def stop(self) -> None:
        self.session.stopped += 1
        self.state = PSInvocationState.STOPPED


@pytest.fixture
def session(monkeypatch: pytest.MonkeyPatch) -> Session:
    current = Session()
    monkeypatch.setattr(winrm_module, "WSMan", lambda **kw: FakeWSMan(current, **kw))
    monkeypatch.setattr(winrm_module, "RunspacePool", FakePool)
    monkeypatch.setattr(winrm_module, "PowerShell", FakePowerShell)
    monkeypatch.setattr(winrm_module, "_kerberos_available", lambda: True)
    return current


def _target(**kw: Any) -> RemoteTarget:
    return RemoteTarget(host="Win01.Example.com", user="DOM\\audit", connection="winrm", **kw)


def _transport(secrets: dict[str, str] | None = None, **kw: Any) -> WinrmTransport:
    target = kw.pop("target", None) or _target()
    creds = {"winrm_password": PASSWORD} if secrets is None else secrets
    return WinrmTransport(target, {k: SecretStr(v) for k, v in creds.items()}, **kw)


def _request(script: bytes = SCRIPT, payload: bytes = PAYLOAD) -> RemoteRequest:
    return RemoteRequest(Runtime.powershell, "user", script, payload)


def _run(
    transport: WinrmTransport,
    request: RemoteRequest | None = None,
    *,
    timeout_s: float = 20,
    cancel: threading.Event | None = None,
    max_stdout: int = 1_000_000,
    max_stderr: int = 4096,
) -> Any:
    return transport.run_script(
        request or _request(),
        timeout_s=timeout_s,
        cancel_event=cancel,
        max_stdout_bytes=max_stdout,
        max_stderr_bytes=max_stderr,
    )


def _emit(*items: object) -> Callable[[Any], None]:
    return lambda ps: ps.output.extend(items)


def test_connection_is_https_negotiate_with_a_verified_certificate(session: Session) -> None:
    _run(_transport())

    kwargs = session.wsman_kwargs
    assert kwargs["server"] == "win01.example.com"
    assert (kwargs["port"], kwargs["ssl"], kwargs["auth"]) == (5986, True, "negotiate")
    assert kwargs["cert_validation"] == default_ca_bundle()
    assert Path(kwargs["cert_validation"]).is_file()
    assert kwargs["no_proxy"] is True and kwargs["read_timeout"] == 10
    assert (kwargs["username"], kwargs["password"]) == ("DOM\\audit", PASSWORD)
    assert 1 <= kwargs["connection_timeout"] <= 30


def test_pinned_pem_is_passed_as_a_file_that_is_removed_afterwards(session: Session) -> None:
    _run(_transport(target=_target(winrm_ca_pem=PEM)))

    cert = session.wsman_kwargs["cert_validation"]
    assert isinstance(cert, str) and session.cert_file_text == PEM
    assert not Path(cert).exists()


def test_payload_is_a_parameter_never_part_of_the_script(session: Session) -> None:
    _run(_transport())

    assert session.script == SCRIPT.decode()
    assert session.parameters == [(PAYLOAD_PARAMETER, PAYLOAD.decode())]
    assert PAYLOAD.decode() not in session.script


def test_kerberos_does_not_need_a_stored_password(session: Session) -> None:
    _run(_transport({}, auth="kerberos"))

    assert session.wsman_kwargs["auth"] == "kerberos"
    assert session.wsman_kwargs["password"] is None


@pytest.mark.parametrize(
    "kwargs",
    [
        {"ssl": False},
        {"auth": "basic"},
        {"auth": "ntlm"},
        {"auth": "credssp"},
        {"auth": ""},
        {"verify_certificate": False},
    ],
)
def test_insecure_configurations_are_refused_before_connecting(
    session: Session, kwargs: dict[str, Any]
) -> None:
    with pytest.raises(WinrmInsecureRefused):
        _transport(**kwargs)

    assert session.wsman_kwargs == {}


def test_missing_password_for_negotiate_is_credentials_missing(session: Session) -> None:
    with pytest.raises(RemoteCredentialsMissing):
        _run(_transport({}))

    assert session.wsman_kwargs == {}


def test_string_output_becomes_stdout_and_exit_status_zero(session: Session) -> None:
    session.polls = [_emit('{"findings": []}')]

    output = _run(_transport())

    assert output.stdout == b'{"findings": []}' and output.exit_status == 0
    assert not (output.timed_out or output.cancelled or output.stdout_truncated)


def test_non_string_output_objects_are_rendered_as_text(session: Session) -> None:
    session.polls = [_emit("a", 5, "b")]

    assert _run(_transport()).stdout == b"a\n5\nb"


def test_error_stream_is_stderr_and_a_failed_pipeline_is_exit_status_one(session: Session) -> None:
    session.errors.append("Access is denied")
    session.final_state = PSInvocationState.FAILED

    output = _run(_transport())

    assert output.exit_status == 1 and output.stderr == b"Access is denied"


def test_stdout_is_capped_flagged_and_the_run_is_stopped(session: Session) -> None:
    session.polls = [_emit("x" * 5000), _emit("never")]

    output = _run(_transport(), max_stdout=100)

    assert output.stdout_truncated and output.stdout == b"x" * 100
    assert session.stopped == 1 and output.exit_status is None


def test_stderr_keeps_the_tail(session: Session) -> None:
    session.errors.append("A" * 500 + "TAIL")

    output = _run(_transport(), max_stderr=50)

    assert output.stderr.endswith(b"TAIL") and len(output.stderr) == 50
    assert output.stderr_truncated


def test_timeout_stops_the_pipeline_and_closes_the_pool(session: Session) -> None:
    session.polls = [lambda ps: None] * 10_000

    output = _run(_transport(), timeout_s=0.3)

    assert output.timed_out and not output.cancelled
    assert session.stopped == 1 and session.closed == {"pool": 1, "wsman": 1}


def test_cancel_event_stops_the_pipeline_and_closes_the_pool(session: Session) -> None:
    session.polls = [lambda ps: None] * 10_000
    cancel = threading.Event()
    threading.Timer(0.2, cancel.set).start()

    output = _run(_transport(), cancel=cancel)

    assert output.cancelled and not output.timed_out
    assert session.stopped == 1 and session.closed == {"pool": 1, "wsman": 1}


def test_cancel_before_connecting_does_not_connect(session: Session) -> None:
    cancel = threading.Event()
    cancel.set()

    assert _run(_transport(), cancel=cancel).cancelled
    assert session.wsman_kwargs == {}


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (AuthenticationError("bad creds " + PASSWORD), RemoteAuthError),
        (SpnegoError(error_code=1, context_msg="bad " + PASSWORD), RemoteAuthError),
        (WinRMTransportError("http", 401, "denied " + PASSWORD), RemoteAuthError),
        (WinRMTransportError("http", 500, "boom " + PASSWORD), RemoteConnectError),
        (ConnectionRefusedError("refused " + PASSWORD), RemoteConnectError),
        (TimeoutError("slow " + PASSWORD), RemoteConnectError),
    ],
)
def test_errors_are_mapped_and_never_carry_the_password(
    session: Session, error: Exception, expected: type[Exception]
) -> None:
    session.open_error = error

    with pytest.raises(expected) as caught:
        _run(_transport())

    assert PASSWORD not in f"{caught.value!s}{caught.value!r}{caught.value.__cause__!r}"
    assert session.closed == {"pool": 1, "wsman": 1}


def test_bash_requests_root_and_bad_script_bytes_are_programming_errors(session: Session) -> None:
    transport = _transport()

    with pytest.raises(ValueError, match="powershell"):
        _run(transport, RemoteRequest(Runtime.bash, "user", b"x", b"{}"))
    with pytest.raises(ValueError, match="elevation"):
        _run(transport, RemoteRequest(Runtime.powershell, "root", b"x", b"{}"))
    with pytest.raises(ValueError, match="utf-8"):
        _run(transport, _request(script=b"\xff\xfe\x00"))


def test_winrm_target_is_required_and_repr_hides_secrets() -> None:
    with pytest.raises(ValueError, match="winrm target"):
        WinrmTransport(RemoteTarget(host="h", user="u", connection="ssh"), {})
    assert PASSWORD not in repr(_transport())


def test_environment_ca_overrides_and_proxies_are_ignored(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", "/evil/ca.pem")
    monkeypatch.setenv("CURL_CA_BUNDLE", "/evil/ca.pem")
    monkeypatch.setenv("HTTPS_PROXY", "http://evil.example:3128")

    _run(_transport())

    kwargs = session.wsman_kwargs
    assert kwargs["cert_validation"] not in (True, False, "/evil/ca.pem")
    assert kwargs["no_proxy"] is True


def test_ca_directory_is_removed_even_when_writing_the_pem_fails(
    session: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    monkeypatch.setattr(winrm_module, "write_private", _boom)

    with pytest.raises(RemoteConnectError):
        _run(_transport(target=_target(winrm_ca_pem=PEM)))

    assert list(tmp_path.iterdir()) == []


def _boom(path: Path, data: bytes) -> None:
    raise OSError("disk full")


def test_pinned_pem_lives_in_a_private_directory(session: Session) -> None:
    _run(_transport(target=_target(winrm_ca_pem=PEM)))

    if sys.platform != "win32":
        assert stat.S_IMODE(session.cert_dir_mode) == 0o700


def test_kerberos_target_uses_kerberos_and_needs_gssapi(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _run(_transport({}, target=_target(winrm_auth="kerberos")))
    assert session.wsman_kwargs["auth"] == "kerberos"

    monkeypatch.setattr(winrm_module, "_kerberos_available", lambda: False)
    with pytest.raises(WinrmKerberosUnavailable):
        _transport({}, target=_target(winrm_auth="kerberos"))
    _transport()  # negotiate does not care


def test_cancel_right_after_opening_never_starts_the_script(session: Session) -> None:
    cancel = threading.Event()
    session.on_open = cancel.set

    output = _run(_transport(), cancel=cancel)

    assert output.cancelled and session.script == ""
    assert session.closed == {"pool": 1, "wsman": 1}


def test_stderr_flood_stops_the_pipeline_and_flags_truncation(session: Session) -> None:
    flood = lambda ps: session.errors.extend(["E" * 100] * 3)  # noqa: E731
    session.polls = [flood] * 50

    output = _run(_transport(), max_stderr=50)

    assert session.stopped == 1 and output.stderr_truncated and len(output.stderr) == 50
    assert not output.timed_out and not output.cancelled


def test_a_run_that_completed_is_not_marked_timed_out(session: Session) -> None:
    def finish(shell: Any) -> None:
        shell.output.append("{}")
        shell.state = PSInvocationState.COMPLETED

    session.polls = [finish]

    # The pipeline finishes on its own in the very poll in which the deadline passes.
    output = _run(_transport(), timeout_s=0.0)

    assert output.exit_status == 0 and not output.timed_out and not output.cancelled
    assert session.stopped == 0


@pytest.mark.parametrize("cancelled", [False, True])
def test_a_target_that_never_finishes_opening_cannot_hold_the_run(
    session: Session, monkeypatch: pytest.MonkeyPatch, cancelled: bool
) -> None:
    monkeypatch.setattr(winrm_module, "_ABANDON_GRACE_S", 0.3)
    release, cancel = threading.Event(), threading.Event()

    def never_opens() -> None:
        release.wait(20)

    session.on_open = never_opens
    if cancelled:
        threading.Timer(0.3, cancel.set).start()
    started = time.monotonic()
    output = _run(_transport(), cancel=cancel, timeout_s=15 if cancelled else 0.5)
    release.set()
    assert time.monotonic() - started < 8
    assert (output.cancelled, output.timed_out) == (cancelled, not cancelled)
