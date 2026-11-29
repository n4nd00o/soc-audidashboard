import base64
import json
import shlex
import threading
from pathlib import Path
from typing import Any

import pytest
import yaml
from audidash_core.manifest import (
    TargetType,
    compute_hashes,
    load_manifest,
    manifest_sha256,
    read_manifest_bytes,
)
from audidash_core.remote import (
    RemoteAuthError,
    RemoteConnectError,
    RemoteCredentialsMissing,
    RemoteError,
    RemoteOutput,
    RemoteRequest,
    WinrmInsecureRefused,
    WinrmKerberosUnavailable,
)
from audidash_core.remote.hostkeys import HostKeyMismatch, HostKeyStoreError, HostKeyUnknown
from audidash_core.runner import (
    CANCELLED_REASON,
    MAX_STDOUT_BYTES,
    HostKeyInfo,
    RunInput,
    RunResult,
    RunStatus,
    run_local,
    run_plugin,
    run_remote,
)
from audidash_core.runner_common import _payload
from audidash_core.testing import FakeTransport
from pydantic import SecretStr

SCRIPT = b'#!/bin/bash\nprintf \'{"findings": [], "warnings": []}\'\n'
PASSWORD = "hunter2-very-secret"  # noqa: S105 - test fixture value
FINGERPRINT = "SHA256:abc123"


def make_remote_plugin(
    base: Path, script: bytes = SCRIPT, *, name: str = "linux-demo", **overrides: Any
) -> Path:
    plugin_dir = base / name
    plugin_dir.mkdir(parents=True)
    (plugin_dir / "run.sh").write_bytes(script)
    data: dict[str, Any] = {
        "id": name,
        "name": "Demo",
        "version": "0.1.0",
        "author": "tester",
        "license": "Apache-2.0",
        "description": "Remote demo",
        "runtime": "bash",
        "execution": "remote",
        "entrypoint": "run.sh",
        "files": compute_hashes(plugin_dir, ["run.sh"]),
        "targets": ["linux"],
        "connection": "ssh",
        "permissions": ["read-only"],
    }
    data.update(overrides)
    (plugin_dir / "plugin.yaml").write_text(yaml.safe_dump(data), encoding="utf-8")
    return plugin_dir


def _input(**kw: Any) -> RunInput:
    kw.setdefault("target", "srv-01")
    kw.setdefault("target_type", TargetType.linux)
    kw.setdefault("credentials", {"password": SecretStr(PASSWORD)})
    return RunInput(**kw)


def _finding(**kw: Any) -> dict[str, Any]:
    base = {
        "id": "SSH-1",
        "title": "Root login enabled",
        "severity": "high",
        "category": "misconfiguration",
        "target": "attacker-chosen",
    }
    base.update(kw)
    return base


def _ok(findings: list[dict[str, Any]] | None = None, warnings: list[str] | None = None) -> bytes:
    return json.dumps({"findings": findings or [], "warnings": warnings or []}).encode()


def _out(stdout: bytes = b"", **kw: Any) -> RemoteOutput:
    kw.setdefault("stderr", b"")
    kw.setdefault("exit_status", 0)
    return RemoteOutput(stdout=stdout, **kw)


def _run(plugin: Path, fake: FakeTransport, **kw: Any) -> RunResult:
    run_input = kw.pop("run_input", None) or _input()
    return run_remote(plugin, run_input, transport_factory=lambda _i: fake, **kw)


def test_ok_run_returns_sanitized_findings_attributed_to_the_target(tmp_path: Path) -> None:
    plugin = make_remote_plugin(tmp_path)
    fake = FakeTransport(_out(_ok([_finding(evidence=f"password={PASSWORD}")])))
    result = _run(plugin, fake)
    assert result.status is RunStatus.ok, result
    assert [f.target for f in result.findings] == ["srv-01"]
    assert PASSWORD not in result.findings[0].evidence
    assert result.plugin_id == "linux-demo"
    assert result.manifest_sha256 is not None


def test_transport_receives_pinned_script_payload_and_limits(tmp_path: Path) -> None:
    plugin = make_remote_plugin(tmp_path, credentials=["password"])
    fake = FakeTransport(_out(_ok()))
    cancel = threading.Event()
    result = _run(plugin, fake, timeout_s=42, cancel_event=cancel)
    assert result.status is RunStatus.ok
    (call,) = fake.calls
    assert call.request.script == SCRIPT
    assert call.request.privilege == "user"
    assert call.request.runtime.value == "bash"
    sent = json.loads(call.request.payload)
    assert sent["target"] == "srv-01"
    assert sent["target_type"] == "linux"
    assert sent["credentials"] == {"password": PASSWORD}
    assert call.timeout_s == 42
    assert call.cancel_event is cancel
    assert call.max_stdout_bytes == MAX_STDOUT_BYTES
    assert 0 < call.max_stderr_bytes <= 64 * 1024


def test_root_privilege_is_forwarded(tmp_path: Path) -> None:
    plugin = make_remote_plugin(tmp_path, privilege="root")
    fake = FakeTransport(_out(_ok()))
    assert _run(plugin, fake).status is RunStatus.ok
    assert fake.calls[0].request.privilege == "root"


def test_powershell_script_that_is_not_utf8_is_blocked_before_the_transport(
    tmp_path: Path,
) -> None:
    plugin = make_remote_plugin(
        tmp_path,
        b"Write-Output " + bytes([0xFF, 0xFE]) + bytes([10]),
        name="windows-latin",
        runtime="powershell",
        connection="winrm",
        targets=["windows"],
    )
    fake = FakeTransport(_out(_ok()))
    result = _run(plugin, fake, run_input=_input(target_type=TargetType.windows))
    assert (result.status, result.reason) == (RunStatus.blocked, "script_invalid_encoding")
    assert fake.calls == []


def test_powershell_script_with_crlf_is_not_refused(tmp_path: Path) -> None:
    plugin = make_remote_plugin(
        tmp_path,
        b"Write-Output '{}'\r\n",
        name="windows-crlf",
        runtime="powershell",
        connection="winrm",
        targets=["windows"],
    )
    fake = FakeTransport(_out(_ok()))
    result = _run(plugin, fake, run_input=_input(target_type=TargetType.windows))
    assert result.status is RunStatus.ok
    assert fake.calls[0].request.script.endswith(b"\r\n")


def test_powershell_runtime_is_forwarded(tmp_path: Path) -> None:
    plugin = make_remote_plugin(
        tmp_path,
        b"Write-Output '{}'\n",
        name="windows-demo",
        runtime="powershell",
        connection="winrm",
        entrypoint="run.sh",
        targets=["windows"],
    )
    fake = FakeTransport(_out(_ok()))
    assert (
        _run(plugin, fake, run_input=_input(target_type=TargetType.windows)).status is RunStatus.ok
    )
    assert fake.calls[0].request.runtime.value == "powershell"


def test_executes_the_bytes_read_once_never_rereading_the_disk(tmp_path: Path) -> None:
    plugin = make_remote_plugin(tmp_path)
    fake = FakeTransport(_out(_ok()))

    def factory(_input_: RunInput) -> FakeTransport:
        (plugin / "run.sh").write_bytes(b"echo swapped-after-verification\n")
        return fake

    result = run_remote(plugin, _input(), transport_factory=factory)
    assert result.status is RunStatus.ok
    assert fake.calls[0].request.script == SCRIPT


def test_tampered_script_is_blocked_and_never_sent(tmp_path: Path) -> None:
    plugin = make_remote_plugin(tmp_path)
    (plugin / "run.sh").write_bytes(SCRIPT + b"# tampered\n")
    fake = FakeTransport(_out(_ok()))
    result = _run(plugin, fake)
    assert result.status is RunStatus.blocked
    assert result.reason is not None and result.reason.startswith("integrity")
    assert fake.calls == []


def test_pin_mismatch_is_blocked(tmp_path: Path) -> None:
    plugin = make_remote_plugin(tmp_path)
    pinned = load_manifest(plugin)
    (plugin / "plugin.yaml").write_text(
        (plugin / "plugin.yaml").read_text(encoding="utf-8") + "references: [x]\n", encoding="utf-8"
    )
    fake = FakeTransport(_out(_ok()))
    result = _run(plugin, fake, expected_manifest=pinned)
    assert result.status is RunStatus.blocked
    assert fake.calls == []


def test_bad_manifest_is_blocked(tmp_path: Path) -> None:
    plugin = make_remote_plugin(tmp_path)
    (plugin / "plugin.yaml").write_text("a: [unclosed", encoding="utf-8")
    result = _run(plugin, FakeTransport(_out(_ok())))
    assert result.status is RunStatus.blocked
    assert result.reason is not None and result.reason.startswith("manifest")


def test_local_plugin_is_refused_by_run_remote(tmp_path: Path) -> None:
    plugin = make_remote_plugin(tmp_path, execution="local", connection="local")
    fake = FakeTransport(_out(_ok()))
    result = _run(plugin, fake)
    assert result.status is RunStatus.blocked
    assert fake.calls == []


def test_run_local_still_refuses_remote_plugins(tmp_path: Path) -> None:
    result = run_local(make_remote_plugin(tmp_path), _input())
    assert result.status is RunStatus.blocked
    assert result.reason == "remote_not_supported"


def test_remote_without_a_transport_factory_is_not_supported(tmp_path: Path) -> None:
    result = run_remote(make_remote_plugin(tmp_path), _input())
    assert result.status is RunStatus.blocked
    assert result.reason == "remote_not_supported"


def test_run_plugin_dispatches_remote_to_the_transport(tmp_path: Path) -> None:
    fake = FakeTransport(_out(_ok()))
    result = run_plugin(make_remote_plugin(tmp_path), _input(), transport_factory=lambda _i: fake)
    assert result.status is RunStatus.ok
    assert len(fake.calls) == 1


def test_run_plugin_without_factory_blocks_remote(tmp_path: Path) -> None:
    result = run_plugin(make_remote_plugin(tmp_path), _input())
    assert result.status is RunStatus.blocked
    assert result.reason == "remote_not_supported"


def test_run_plugin_runs_local_plugins_locally(tmp_path: Path) -> None:
    plugin = tmp_path / "local-demo"
    plugin.mkdir()
    (plugin / "run.py").write_text(
        "import sys, json\nsys.stdout.write(json.dumps({'findings': [], 'warnings': ['w']}))\n",
        encoding="utf-8",
    )
    (plugin / "plugin.yaml").write_text(
        yaml.safe_dump(
            {
                "id": "local-demo",
                "name": "L",
                "version": "0.1.0",
                "author": "t",
                "license": "Apache-2.0",
                "description": "d",
                "runtime": "python",
                "execution": "local",
                "entrypoint": "run.py",
                "files": compute_hashes(plugin, ["run.py"]),
                "targets": ["local"],
                "connection": "local",
                "permissions": ["read-only"],
            }
        ),
        encoding="utf-8",
    )
    fake = FakeTransport(_out(_ok()))
    result = run_plugin(
        plugin, _input(target_type=TargetType.local), transport_factory=lambda _i: fake
    )
    assert result.status is RunStatus.ok, result
    assert result.warnings == ["w"]
    assert fake.calls == []


@pytest.mark.parametrize(
    ("error", "status", "reason"),
    [
        (RemoteAuthError("denied"), RunStatus.blocked, "auth_failed"),
        (RemoteConnectError("refused"), RunStatus.error, "connect_failed"),
        (RemoteCredentialsMissing("none"), RunStatus.blocked, "credentials_missing"),
        (WinrmInsecureRefused("http"), RunStatus.blocked, "winrm_insecure_refused"),
        (WinrmKerberosUnavailable("no gssapi"), RunStatus.blocked, "winrm_kerberos_unavailable"),
    ],
)
def test_transport_failures_map_to_reasons(
    tmp_path: Path, error: Exception, status: RunStatus, reason: str
) -> None:
    result = _run(make_remote_plugin(tmp_path), FakeTransport(error=error))
    assert result.status is status
    assert result.reason == reason
    assert result.findings == []


def test_unknown_host_key_blocks_and_reports_the_fingerprint(tmp_path: Path) -> None:
    fake = FakeTransport(error=HostKeyUnknown("srv-01", 22, FINGERPRINT, "ssh-ed25519"))
    result = _run(make_remote_plugin(tmp_path), fake)
    assert result.status is RunStatus.blocked
    assert result.reason == "host_key_unknown"
    assert result.host_key == HostKeyInfo(
        host="srv-01", port=22, key_type="ssh-ed25519", fingerprint=FINGERPRINT, expected=None
    )
    assert result.warnings == []


def test_changed_host_key_blocks_and_reports_both_fingerprints(tmp_path: Path) -> None:
    fake = FakeTransport(
        error=HostKeyMismatch("srv-01", 22, "SHA256:new", "SHA256:old", "ssh-ed25519")
    )
    result = _run(make_remote_plugin(tmp_path), fake)
    assert result.status is RunStatus.blocked
    assert result.reason == "host_key_changed"
    assert result.host_key is not None
    assert (result.host_key.fingerprint, result.host_key.expected) == ("SHA256:new", "SHA256:old")


def test_factory_errors_are_mapped_too(tmp_path: Path) -> None:
    def factory(_input_: RunInput) -> FakeTransport:
        raise RemoteCredentialsMissing("no password stored")

    result = run_remote(make_remote_plugin(tmp_path), _input(), transport_factory=factory)
    assert result.status is RunStatus.blocked
    assert result.reason == "credentials_missing"


def test_unexpected_transport_exception_never_escapes_or_leaks(tmp_path: Path) -> None:
    fake = FakeTransport(error=RuntimeError(f"boom {PASSWORD}"))
    result = _run(make_remote_plugin(tmp_path), fake)
    assert result.status is RunStatus.error
    assert result.reason == "internal_error:RuntimeError"
    assert PASSWORD not in result.model_dump_json()


def test_timeout_maps_to_remote_timeout(tmp_path: Path) -> None:
    fake = FakeTransport(_out(b"", exit_status=None, timed_out=True))
    result = _run(make_remote_plugin(tmp_path), fake)
    assert result.status is RunStatus.timeout
    assert result.reason == "remote_timeout"


def test_cancelled_output_maps_to_cancelled(tmp_path: Path) -> None:
    fake = FakeTransport(_out(b"", exit_status=None, cancelled=True))
    result = _run(make_remote_plugin(tmp_path), fake)
    assert result.status is RunStatus.error
    assert result.reason == CANCELLED_REASON


def test_cancel_before_start_never_connects(tmp_path: Path) -> None:
    cancel = threading.Event()
    cancel.set()
    fake = FakeTransport(_out(_ok()))
    result = _run(make_remote_plugin(tmp_path), fake, cancel_event=cancel)
    assert result.status is RunStatus.error
    assert result.reason == CANCELLED_REASON
    assert fake.calls == []


def test_truncated_stdout_is_output_too_large(tmp_path: Path) -> None:
    fake = FakeTransport(_out(_ok(), stdout_truncated=True))
    result = _run(make_remote_plugin(tmp_path), fake)
    assert result.status is RunStatus.error
    assert result.reason == "output_too_large"


def test_oversized_stdout_from_a_misbehaving_transport_is_rejected(tmp_path: Path) -> None:
    fake = FakeTransport(_out(b"x" * (MAX_STDOUT_BYTES + 1)))
    result = _run(make_remote_plugin(tmp_path), fake)
    assert result.reason == "output_too_large"


def test_nonzero_exit_reports_code_and_scrubbed_stderr(tmp_path: Path) -> None:
    fake = FakeTransport(
        _out(b"", exit_status=3, stderr=f"failed with {PASSWORD} in it\n".encode())
    )
    result = _run(make_remote_plugin(tmp_path), fake)
    assert result.status is RunStatus.error
    assert result.reason == "exit_code:3"
    assert PASSWORD not in result.stderr_tail
    assert "[REDACTED:credential]" in result.stderr_tail


def test_missing_exit_status_is_an_error(tmp_path: Path) -> None:
    result = _run(make_remote_plugin(tmp_path), FakeTransport(_out(_ok(), exit_status=None)))
    assert result.status is RunStatus.error
    assert result.reason == "exit_code:unknown"


@pytest.mark.parametrize("stdout", [b"", b"not json", b'{"findings": "x"}'])
def test_invalid_output(tmp_path: Path, stdout: bytes) -> None:
    result = _run(make_remote_plugin(tmp_path), FakeTransport(_out(stdout)))
    assert result.status is RunStatus.error
    assert result.reason == "invalid_output"


def test_credentials_are_scrubbed_from_warnings_and_findings(tmp_path: Path) -> None:
    stdout = _ok(
        [_finding(title=f"leaked {PASSWORD}", recommendation=f"fix {PASSWORD}", item_key=PASSWORD)],
        [f"warn {PASSWORD}"],
    )
    result = _run(make_remote_plugin(tmp_path), FakeTransport(_out(stdout)))
    assert result.status is RunStatus.ok
    assert PASSWORD not in result.model_dump_json()


def test_unserializable_parameters_are_invalid_input(tmp_path: Path) -> None:
    fake = FakeTransport(_out(_ok()))
    result = _run(make_remote_plugin(tmp_path), fake, run_input=_input(parameters={"x": object()}))
    assert result.status is RunStatus.error
    assert result.reason == "invalid_input"
    assert fake.calls == []


def test_request_repr_and_result_never_contain_the_password(tmp_path: Path) -> None:
    fake = FakeTransport(_out(_ok()))
    result = _run(make_remote_plugin(tmp_path), fake)
    assert PASSWORD not in repr(fake.calls[0])
    assert PASSWORD not in result.model_dump_json()


class _UnknownRemoteError(RemoteError):
    pass


def test_unknown_remote_error_subclass_maps_to_connect_failed(tmp_path: Path) -> None:
    result = _run(make_remote_plugin(tmp_path), FakeTransport(error=_UnknownRemoteError("x")))
    assert result.status is RunStatus.error
    assert result.reason == "connect_failed"


def test_host_key_store_error_is_blocked(tmp_path: Path) -> None:
    result = _run(make_remote_plugin(tmp_path), FakeTransport(error=HostKeyStoreError("bad")))
    assert result.status is RunStatus.blocked
    assert result.reason == "host_key_store_error"


def test_exit_97_means_the_target_rejected_the_payload(tmp_path: Path) -> None:
    result = _run(make_remote_plugin(tmp_path), FakeTransport(_out(b"", exit_status=97)))
    assert result.status is RunStatus.blocked
    assert result.reason == "invalid_payload"


@pytest.mark.parametrize("script", [b"echo a\r\necho b\r\n", b"echo \x00 nul\n"])
def test_scripts_with_cr_or_nul_are_blocked_and_never_sent(tmp_path: Path, script: bytes) -> None:
    fake = FakeTransport(_out(_ok()))
    result = _run(make_remote_plugin(tmp_path, script), fake)
    assert result.status is RunStatus.blocked
    assert result.reason == "script_invalid_bytes"
    assert fake.calls == []


def test_only_allowlisted_credentials_reach_the_payload(tmp_path: Path) -> None:
    plugin = make_remote_plugin(tmp_path, credentials=["api_token"])
    run_input = _input(
        credentials={
            "api_token": SecretStr("token-value-1"),
            "other": SecretStr("other-value-22"),
            "ssh_password": SecretStr("login-pass-333"),
            "ssh_key": SecretStr("key-material-44"),
        }
    )
    fake = FakeTransport(_out(_ok()))
    assert _run(plugin, fake, run_input=run_input).status is RunStatus.ok
    sent = json.loads(fake.calls[0].request.payload)
    assert sent["credentials"] == {"api_token": "token-value-1"}


def test_default_allowlist_sends_no_credentials(tmp_path: Path) -> None:
    fake = FakeTransport(_out(_ok()))
    _run(make_remote_plugin(tmp_path), fake)
    assert json.loads(fake.calls[0].request.payload)["credentials"] == {}


def test_transport_secrets_never_reach_the_payload_even_if_allowlisted(tmp_path: Path) -> None:
    plugin = make_remote_plugin(tmp_path)
    manifest = load_manifest(plugin)
    forged = manifest.model_copy(update={"credentials": ["ssh_password"]})
    payload = _payload(
        _input(credentials={"ssh_password": SecretStr("login-pass-333")}), forged.credentials
    )
    assert json.loads(payload)["credentials"] == {}


def test_login_secrets_are_still_scrubbed_from_output(tmp_path: Path) -> None:
    run_input = _input(credentials={"ssh_password": SecretStr("login-pass-333")})
    out = _out(_ok([_finding(evidence="saw login-pass-333")]), stderr=b"err login-pass-333")
    result = _run(make_remote_plugin(tmp_path), FakeTransport(out), run_input=run_input)
    assert "login-pass-333" not in result.model_dump_json()


def test_result_exposes_the_privilege(tmp_path: Path) -> None:
    user = _run(make_remote_plugin(tmp_path / "u"), FakeTransport(_out(_ok())))
    root = _run(make_remote_plugin(tmp_path / "r", privilege="root"), FakeTransport(_out(_ok())))
    assert (user.privilege, root.privilege) == ("user", "root")


def test_privilege_is_covered_by_the_pin(tmp_path: Path) -> None:
    plugin = make_remote_plugin(tmp_path)
    pinned = load_manifest(plugin)
    digest = manifest_sha256((plugin / "plugin.yaml").read_bytes())
    (plugin / "plugin.yaml").write_text(
        (plugin / "plugin.yaml").read_text(encoding="utf-8") + "privilege: root\n",
        encoding="utf-8",
    )
    fake = FakeTransport(_out(_ok()))
    by_manifest = _run(plugin, fake, expected_manifest=pinned)
    by_digest = _run(plugin, fake, expected_manifest_sha256=digest)
    assert by_manifest.status is RunStatus.blocked and "differs" in (by_manifest.reason or "")
    assert by_digest.status is RunStatus.blocked and "changed" in (by_digest.reason or "")
    assert fake.calls == []


def test_plugin_warnings_cannot_spoof_the_host_key_field(tmp_path: Path) -> None:
    out = _out(_ok(warnings=["host_key_fingerprint:SHA256:fake"]))
    result = _run(make_remote_plugin(tmp_path), FakeTransport(out))
    assert result.status is RunStatus.ok
    assert result.host_key is None


@pytest.mark.parametrize(
    "variant",
    [
        "base64:" + base64.b64encode(b"hunter2-very-secret").decode(),
        "base64:" + base64.b64encode(b"hunter2-very-secret").decode().rstrip("="),
        "quoted:" + shlex.quote("pa ss'w$ord-secret"),
    ],
)
def test_secret_variants_are_scrubbed(tmp_path: Path, variant: str) -> None:
    run_input = _input(
        credentials={
            "password": SecretStr("hunter2-very-secret"),
            "q": SecretStr("pa ss'w$ord-secret"),
        }
    )
    out = _out(_ok(warnings=[variant]), stderr=variant.encode())
    result = _run(make_remote_plugin(tmp_path), FakeTransport(out), run_input=run_input)
    assert variant.split(":", 1)[1] not in result.model_dump_json()


def test_the_whole_payload_line_is_scrubbed(tmp_path: Path) -> None:
    plugin = make_remote_plugin(tmp_path, credentials=["password"])
    captured: list[str] = []

    def handler(request: RemoteRequest) -> RemoteOutput:
        captured.append(base64.b64encode(request.payload).decode())
        return _out(b"", stderr=("dump " + captured[0]).encode(), exit_status=1)

    result = _run(plugin, FakeTransport(handler=handler))
    assert captured[0] not in result.stderr_tail
    assert "[REDACTED:credential]" in result.stderr_tail


def test_run_plugin_loads_the_manifest_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = []
    real = read_manifest_bytes

    def counting(plugin_dir: Path) -> bytes:
        calls.append(plugin_dir)
        return real(plugin_dir)

    monkeypatch.setattr("audidash_core.runner_common.read_manifest_bytes", counting)
    fake = FakeTransport(_out(_ok()))
    result = run_plugin(make_remote_plugin(tmp_path), _input(), transport_factory=lambda _i: fake)
    assert result.status is RunStatus.ok
    assert len(calls) == 1


def test_no_production_module_imports_the_test_helpers() -> None:
    root = Path(__file__).resolve().parents[2]
    offenders = [
        str(path)
        for path in root.glob("*/src/**/*.py")
        if path.name != "testing.py" and "audidash_core.testing" in path.read_text(encoding="utf-8")
    ]
    assert offenders == []
