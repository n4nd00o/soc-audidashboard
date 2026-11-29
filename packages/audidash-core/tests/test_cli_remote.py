import getpass
import re
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import keyring
import pytest
from audidash_core import cli_remote, cli_run, cli_server
from audidash_core.cli import main
from audidash_core.client import config as client_config
from audidash_core.client import remote
from audidash_core.client.api import AssetInfo
from audidash_core.client.remote_targets import RemoteSettings, get_settings, save_settings
from audidash_core.remote.hostkeys import HostKey, HostKeyStore
from audidash_core.runner import HostKeyInfo, RunResult, RunStatus
from audidash_core.testing import InMemoryKeyring
from pydantic import SecretStr
from test_runner_remote import make_remote_plugin

LINUX_ID = "0b9f3c1e-1111-4222-8333-444455556666"
WIN_ID = "0b9f3c1e-2222-4222-8333-444455556666"
FP = "SHA256:Zm9vYmFyZm9vYmFy"
OLD_FP = "SHA256:b2xkb2xkb2xkb2xk"
SECRET = "hunter2-very-secret"  # noqa: S105 - test fixture value


def _asset(id_: str, name: str, address: str | None, kind: str) -> AssetInfo:
    return AssetInfo.model_validate(
        {
            "id": id_,
            "name": name,
            "address": address,
            "asset_type": kind,
            "criticality": "medium",
        }
    )


ASSETS = [
    _asset(LINUX_ID, "srv-01", "srv-01.example.com", "linux"),
    _asset(WIN_ID, "win-01", "win-01.example.com", "windows"),
]


@pytest.fixture
def cfg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    directory = tmp_path / "cfg"
    monkeypatch.setattr(client_config, "default_config_dir", lambda: directory)
    monkeypatch.setattr(cli_server, "_list_assets", lambda _directory: ASSETS)
    memory = InMemoryKeyring()
    previous = keyring.get_keyring()
    keyring.set_keyring(memory)
    yield directory
    keyring.set_keyring(previous)


class _Tty:
    def isatty(self) -> bool:
        return True


@pytest.fixture(autouse=True)
def tty(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prompts need a terminal; tests answer through a patched ``input``."""
    monkeypatch.setattr("sys.stdin", _Tty())


def _answers(*answers: str) -> Callable[[str], str]:
    queue = list(answers)

    def answer(_prompt: str = "") -> str:
        return queue.pop(0)

    return answer


def _no_prompt(_prompt: str = "") -> str:
    raise AssertionError("no prompt expected")


def _run(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    code = main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


# ------------------------------------------------------------------ remote


def test_remote_set_saves_the_settings_with_the_default_connection(
    cfg: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = _run(["remote", "set", "srv-01", "--user", "audit"], capsys)

    assert code == 0
    assert get_settings(cfg, LINUX_ID) == RemoteSettings(
        connection="ssh", host="srv-01.example.com", user="audit"
    )
    assert re.search(re.escape("srv-01.example.com:22"), out)


def test_remote_set_defaults_windows_to_winrm(
    cfg: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _run(["remote", "set", "win-01", "--user", "Admin"], capsys)[0] == 0

    assert get_settings(cfg, WIN_ID) == RemoteSettings(
        connection="winrm", host="win-01.example.com", user="Admin"
    )


def test_remote_set_reads_the_ca_file_and_options(
    cfg: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from cert_helper import make_ca_pem

    ca_file = tmp_path / "ca.pem"
    ca_file.write_text(make_ca_pem(), encoding="utf-8")
    argv = ["remote", "set", "win-01", "--connection", "winrm", "--user", "Admin", "--port", "5987"]

    code = _run([*argv, "--winrm-ca-pem", str(ca_file), "--winrm-auth", "kerberos"], capsys)[0]

    saved = get_settings(cfg, WIN_ID)
    assert code == 0 and saved is not None
    assert (saved.port, saved.winrm_auth) == (5987, "kerberos")
    assert saved.winrm_ca_pem == ca_file.read_text(encoding="utf-8")


def test_remote_set_with_the_ssh_agent(cfg: Path, capsys: pytest.CaptureFixture[str]) -> None:
    argv = ["remote", "set", "srv-01", "--user", "audit", "--ssh-agent", "--port", "2222"]

    assert _run(argv, capsys)[0] == 0

    assert get_settings(cfg, LINUX_ID) == RemoteSettings(
        connection="ssh", host="srv-01.example.com", user="audit", ssh_agent=True, port=2222
    )


@pytest.mark.parametrize(
    "extra",
    [
        ["--user", ""],
        ["--user", "a", "--connection", "winrm", "--ssh-agent"],
        ["--user", "a", "--winrm-ca-pem", "missing-file.pem"],
        ["--user", "a", "--port", "99999"],
        ["--user", "a", "--connection", "ftp"],
    ],
)
def test_remote_set_rejects_invalid_settings(
    cfg: Path, capsys: pytest.CaptureFixture[str], extra: list[str]
) -> None:
    code, _, err = _run(["remote", "set", "srv-01", *extra], capsys)

    assert code == 2
    assert err.strip()
    assert get_settings(cfg, LINUX_ID) is None


def test_remote_set_for_an_unknown_asset(cfg: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, _, err = _run(["remote", "set", "nope", "--user", "a"], capsys)

    assert code == 2 and "srv-01" in err


def test_remote_show_and_rm(cfg: Path, capsys: pytest.CaptureFixture[str]) -> None:
    save_settings(
        cfg,
        LINUX_ID,
        RemoteSettings(connection="ssh", host="srv-01.example.com", user="audit", port=2222),
    )

    code, out, _ = _run(["remote", "show", "srv-01"], capsys)
    assert code == 0 and "audit" in out and "2222" in out and "ssh" in out

    assert _run(["remote", "rm", "srv-01"], capsys)[0] == 0
    assert get_settings(cfg, LINUX_ID) is None
    assert _run(["remote", "rm", "srv-01"], capsys)[0] == 1
    code, _, err = _run(["remote", "show", "srv-01"], capsys)
    assert code == 1 and "não configurada" in err


def test_the_id_of_an_asset_works_even_when_the_server_is_unreachable(
    cfg: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    save_settings(
        cfg, LINUX_ID, RemoteSettings(connection="ssh", host="srv-01.example.com", user="audit")
    )

    def down() -> list[AssetInfo]:
        raise cli_server.ServerCliError("cannot reach the server")

    monkeypatch.setattr(cli_remote, "server_assets", down)

    assert _run(["remote", "rm", LINUX_ID], capsys)[0] == 0
    assert _run(["remote", "rm", "srv-01"], capsys)[0] == 1  # a name needs the server


# ------------------------------------------------------------------ creds


def test_creds_set_reads_the_value_with_getpass_never_from_argv_or_env(
    cfg: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("AUDIDASH_PASSWORD", "from-the-environment")
    monkeypatch.setattr(getpass, "getpass", lambda _prompt="": SECRET)

    code, out, err = _run(["creds", "set", "srv-01", "ssh_password"], capsys)

    stored = remote.list_credential_names(LINUX_ID)
    assert code == 0 and stored == ["ssh_password"]
    assert SECRET not in out + err
    from audidash_core import credentials

    value = credentials.get_credential(LINUX_ID, "ssh_password")
    assert value is not None and value.get_secret_value() == SECRET


def test_creds_set_refuses_a_value_on_the_command_line(
    cfg: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, _, _ = _run(["creds", "set", "srv-01", "ssh_password", SECRET], capsys)

    assert code == 2
    assert remote.list_credential_names(LINUX_ID) == []


def test_creds_set_ssh_key_asks_for_the_path(
    cfg: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    key_file = tmp_path / "id_ed25519"
    key_file.write_text("pretend key", encoding="utf-8")
    monkeypatch.setattr("builtins.input", _answers(str(key_file)))
    monkeypatch.setattr(getpass, "getpass", lambda _prompt="": pytest.fail("not a secret prompt"))

    code, _, _ = _run(["creds", "set", "srv-01", "ssh_key"], capsys)

    assert code == 0 and remote.list_credential_names(LINUX_ID) == ["ssh_key"]


def test_creds_set_reports_a_bad_name_and_a_short_secret(
    cfg: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(getpass, "getpass", lambda _prompt="": "abc")

    assert _run(["creds", "set", "srv-01", "token"], capsys)[0] == 2
    assert _run(["creds", "set", "srv-01", "ssh_password"], capsys)[0] == 2


def test_creds_list_shows_names_only_and_rm_deletes(
    cfg: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    remote.set_credential(LINUX_ID, "ssh_password", SecretStr(SECRET))

    code, out, _ = _run(["creds", "list", "srv-01"], capsys)
    assert code == 0 and "ssh_password" in out and SECRET not in out

    assert _run(["creds", "rm", "srv-01", "ssh_password"], capsys)[0] == 0
    assert _run(["creds", "rm", "srv-01", "ssh_password"], capsys)[0] == 1
    code, out, _ = _run(["creds", "list", "srv-01"], capsys)
    assert code == 0 and "ssh_password" not in out


def test_a_failing_keyring_is_one_clean_line(cfg: Path, capsys: pytest.CaptureFixture[str]) -> None:
    keyring.get_keyring().fail_with = RuntimeError(SECRET)  # type: ignore[attr-defined]

    code, out, err = _run(["creds", "list", "srv-01"], capsys)

    assert code == 1 and SECRET not in out + err


# ------------------------------------------------------------------ hostkeys


def _store(cfg: Path) -> HostKeyStore:
    return HostKeyStore(cfg / "known_hosts")


def test_hostkeys_list_forget_and_reset(
    cfg: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    key = HostKey("ssh-ed25519", b"k" * 40)
    _store(cfg).add("srv-01.example.com", 22, key)
    _store(cfg).add("other.example.com", 2222, key)

    code, out, _ = _run(["hostkeys", "list"], capsys)
    assert code == 0 and key.fingerprint in out and "2222" in out

    assert _run(["hostkeys", "forget", "SRV-01.example.com"], capsys)[0] == 0
    assert _run(["hostkeys", "forget", "srv-01.example.com"], capsys)[0] == 1
    assert [e.host for e in _store(cfg).list()] == ["other.example.com"]

    assert _run(["hostkeys", "forget", "other.example.com", "--port", "2222"], capsys)[0] == 0
    assert _store(cfg).list() == []


def test_hostkeys_reset_asks_for_confirmation(
    cfg: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _store(cfg).add("srv-01.example.com", 22, HostKey("ssh-ed25519", b"k" * 40))

    monkeypatch.setattr("builtins.input", _answers(""))
    assert _run(["hostkeys", "reset"], capsys)[0] == 1
    assert len(_store(cfg).list()) == 1

    monkeypatch.setattr("builtins.input", _answers("s"))
    assert _run(["hostkeys", "reset"], capsys)[0] == 0
    assert _store(cfg).list() == []


def test_hostkeys_reset_without_a_terminal_changes_nothing(
    cfg: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _store(cfg).add("srv-01.example.com", 22, HostKey("ssh-ed25519", b"k" * 40))

    def closed(_prompt: str = "") -> str:
        raise EOFError

    monkeypatch.setattr("builtins.input", closed)

    assert _run(["hostkeys", "reset"], capsys)[0] == 1
    assert len(_store(cfg).list()) == 1


def test_hostkeys_list_reports_a_damaged_file(
    cfg: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg.mkdir(parents=True)
    (cfg / "known_hosts").write_text("garbage\n", encoding="utf-8")

    code, _, err = _run(["hostkeys", "list"], capsys)

    assert code == 1 and "danificado" in err


# ------------------------------------------------------------------ run


class FakeRemote:
    """Scripted ``run_remote_for_asset`` plus a recorder of the trust calls."""

    def __init__(self, *results: RunResult) -> None:
        self.results = list(results)
        self.runs = 0
        self.trusted: list[tuple[HostKeyInfo, bool]] = []

    def run(self, *args: Any, **kwargs: Any) -> RunResult:
        self.runs += 1
        return self.results.pop(0)

    def trust(self, info: HostKeyInfo, *, confirmed: bool, **kwargs: Any) -> None:
        self.trusted.append((info, confirmed))


def _result(
    status: RunStatus = RunStatus.ok,
    reason: str | None = None,
    host_key: HostKeyInfo | None = None,
    privilege: Literal["user", "root"] | None = "user",
) -> RunResult:
    now = datetime.now(UTC)
    return RunResult(
        plugin_id="linux-demo",
        plugin_version="0.1.0",
        target="srv-01.example.com",
        status=status,
        reason=reason,
        findings=[],
        warnings=[],
        started_at=now,
        finished_at=now,
        stderr_tail="",
        privilege=privilege,
        host_key=host_key,
    )


def _unknown() -> RunResult:
    info = HostKeyInfo(host="srv-01.example.com", port=22, key_type="ssh-ed25519", fingerprint=FP)
    return _result(RunStatus.blocked, "host_key_unknown", info)


def _changed() -> RunResult:
    info = HostKeyInfo(
        host="srv-01.example.com", port=22, key_type="ssh-ed25519", fingerprint=FP, expected=OLD_FP
    )
    return _result(RunStatus.blocked, "host_key_changed", info)


def _install(
    monkeypatch: pytest.MonkeyPatch, fake: FakeRemote, *, community_ok: bool = True
) -> None:
    monkeypatch.setattr(remote, "run_remote_for_asset", fake.run)
    monkeypatch.setattr(remote, "trust_host_key", fake.trust)
    if community_ok:  # the community-plugin review is covered by test_cli; skip its prompt here
        monkeypatch.setattr(cli_run, "confirm_plugin", lambda *args, **kwargs: True)


def _plugins(tmp_path: Path, **overrides: Any) -> list[str]:
    make_remote_plugin(tmp_path / "plugins", **overrides)
    return ["run", "linux-demo", "--plugins-dir", str(tmp_path / "plugins"), "--asset", "srv-01"]


def test_remote_run_uses_the_asset_address(
    cfg: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake = FakeRemote(_result())
    _install(monkeypatch, fake)

    code, out, err = _run([*_plugins(tmp_path), "--yes"], capsys)

    assert code == 0, err
    assert fake.runs == 1
    assert "Status: ok" in out and re.search(re.escape("srv-01.example.com"), out)


def test_a_remote_plugin_needs_an_asset(
    cfg: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _install(monkeypatch, FakeRemote())
    argv = _plugins(tmp_path)[:-2]

    code, _, err = _run([*argv, "--yes"], capsys)

    assert code == 2 and "--asset" in err


def test_unknown_host_key_asks_and_retries_once_after_a_yes(
    cfg: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake = FakeRemote(_unknown(), _result())
    _install(monkeypatch, fake)
    monkeypatch.setattr("builtins.input", _answers("s"))

    code, out, err = _run(_plugins(tmp_path), capsys)

    assert code == 0 and fake.runs == 2
    assert [c for _, c in fake.trusted] == [True]
    assert "Confiar nesta chave? [s/N] " in err
    shown = out + err
    assert (
        re.search(re.escape("srv-01.example.com"), shown) and FP in shown and "ssh-ed25519" in shown
    )


def test_declining_the_host_key_runs_nothing_more(
    cfg: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake = FakeRemote(_unknown())
    _install(monkeypatch, fake)
    monkeypatch.setattr("builtins.input", _answers(""))

    code, _, err = _run(_plugins(tmp_path), capsys)

    assert code == 1 and fake.runs == 1 and fake.trusted == []
    assert "não" in err.lower()


def test_yes_never_trusts_an_unknown_host_key(
    cfg: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake = FakeRemote(_unknown())
    _install(monkeypatch, fake)
    monkeypatch.setattr("builtins.input", _no_prompt)

    code, _, err = _run([*_plugins(tmp_path), "--yes"], capsys)

    assert code == 1 and fake.runs == 1 and fake.trusted == []
    assert "--yes" in err and "interativ" in err and FP in err


def test_a_closed_stdin_does_not_trust_the_key(
    cfg: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake = FakeRemote(_unknown())
    _install(monkeypatch, fake)

    def closed(_prompt: str = "") -> str:
        raise EOFError

    monkeypatch.setattr("builtins.input", closed)

    code, _, _ = _run(_plugins(tmp_path), capsys)

    assert code == 1 and fake.trusted == []


def test_the_retry_happens_only_once(
    cfg: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake = FakeRemote(_unknown(), _unknown())
    _install(monkeypatch, fake)
    monkeypatch.setattr("builtins.input", _answers("s"))

    code, _, _ = _run(_plugins(tmp_path), capsys)

    assert code == 1 and fake.runs == 2 and len(fake.trusted) == 1


def test_a_trust_failure_is_reported_and_stops(
    cfg: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake = FakeRemote(_unknown())
    _install(monkeypatch, fake)

    def refuse(info: HostKeyInfo, *, confirmed: bool, **kwargs: Any) -> None:
        raise remote.RemoteServiceError("the key differs")

    monkeypatch.setattr(remote, "trust_host_key", refuse)
    monkeypatch.setattr("builtins.input", _answers("s"))

    code, _, err = _run(_plugins(tmp_path), capsys)

    assert code == 1 and fake.runs == 1 and "the key differs" in err


def test_a_changed_host_key_is_refused_loudly_without_a_prompt(
    cfg: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake = FakeRemote(_changed())
    _install(monkeypatch, fake)
    monkeypatch.setattr("builtins.input", _no_prompt)

    code, _, err = _run([*_plugins(tmp_path), "--yes"], capsys)

    assert code == 1 and fake.runs == 1 and fake.trusted == []
    assert FP in err and OLD_FP in err
    assert "ATENÇÃO" in err and "hostkeys forget srv-01.example.com" in err


def test_yes_counts_as_the_consent_for_a_root_plugin(
    cfg: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake = FakeRemote(_result(privilege="root"))
    _install(monkeypatch, fake)
    argv = [*_plugins(tmp_path, privilege="root"), "--yes"]

    # --yes is the consent flag: it covers the community review and the root warning alike.
    monkeypatch.setattr("builtins.input", _no_prompt)
    code, out, err = _run(argv, capsys)

    assert code == 0 and fake.runs == 1
    assert "executa como root (sudo -n) no alvo" in out + err


def test_a_root_plugin_asks_when_there_is_no_yes(
    cfg: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake = FakeRemote(_result(privilege="root"))
    _install(monkeypatch, fake, community_ok=False)
    monkeypatch.setattr("builtins.input", _answers("n"))

    class Tty:
        def isatty(self) -> bool:
            return True

        def readline(self) -> str:
            return "y\n"

    monkeypatch.setattr("sys.stdin", Tty())
    code, _, err = _run(_plugins(tmp_path, privilege="root"), capsys)

    assert code == 2 and fake.runs == 0
    assert "executa como root" in err


def test_a_not_configured_asset_is_reported_in_portuguese(
    cfg: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _install(monkeypatch, FakeRemote(_result(RunStatus.blocked, "remote_not_configured")))

    code, out, _ = _run([*_plugins(tmp_path), "--yes"], capsys)

    assert code == 1
    assert "remote_not_configured" not in out
    assert "não configurada" in out


def test_run_reasons_are_shown_as_short_portuguese_labels(
    cfg: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _install(monkeypatch, FakeRemote(_result(RunStatus.blocked, "auth_failed")))

    code, out, _ = _run([*_plugins(tmp_path), "--yes"], capsys)

    assert code == 1 and "autenticação recusada" in out and "(auth_failed)" not in out


def test_a_piped_answer_never_trusts_the_key(
    cfg: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import io

    fake = FakeRemote(_unknown())
    _install(monkeypatch, fake)
    monkeypatch.setattr("sys.stdin", io.StringIO("s\n"))
    monkeypatch.setattr("builtins.input", _no_prompt)

    code, _, err = _run(_plugins(tmp_path), capsys)

    assert code == 1 and fake.trusted == []
    assert "interativa" in err


def test_a_piped_reset_changes_nothing(
    cfg: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import io

    _store(cfg).add("srv-01.example.com", 22, HostKey("ssh-ed25519", b"k" * 40))
    monkeypatch.setattr("sys.stdin", io.StringIO("s\n"))
    monkeypatch.setattr("builtins.input", _no_prompt)

    assert _run(["hostkeys", "reset"], capsys)[0] == 1
    assert len(_store(cfg).list()) == 1


def test_ctrl_c_at_the_trust_prompt_declines(
    cfg: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake = FakeRemote(_unknown())
    _install(monkeypatch, fake)

    def interrupt(_prompt: str = "") -> str:
        raise KeyboardInterrupt

    monkeypatch.setattr("builtins.input", interrupt)

    code, _, _ = _run(_plugins(tmp_path), capsys)

    assert code == 1 and fake.trusted == []


def test_a_trust_failure_fails_without_the_stale_result(
    cfg: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake = FakeRemote(_unknown())
    _install(monkeypatch, fake)

    def refuse(info: HostKeyInfo, *, confirmed: bool, **kwargs: Any) -> None:
        raise remote.RemoteServiceError("a chave difere")

    monkeypatch.setattr(remote, "trust_host_key", refuse)
    monkeypatch.setattr("builtins.input", _answers("s"))

    code, out, err = _run(_plugins(tmp_path), capsys)

    assert code == 1
    assert "Status:" not in out
    assert "a chave difere" in err


def test_json_output_stays_clean_while_prompts_go_to_stderr(
    cfg: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import json

    fake = FakeRemote(_unknown(), _result())
    _install(monkeypatch, fake)
    monkeypatch.setattr("builtins.input", _answers("s"))

    code, out, err = _run([*_plugins(tmp_path), "--json"], capsys)

    assert code == 0
    assert json.loads(out)["status"] == "ok"
    assert "Confiar nesta chave? [s/N]" in err


def test_the_positional_upload_plan_still_works() -> None:
    from pathlib import Path as P

    plan = cli_server.UploadPlan(P("d"), ASSETS[0], "srv-01.example.com")

    assert plan.upload is True and plan.target == "srv-01.example.com"


def test_duplicate_asset_names_are_refused(
    cfg: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli_server, "_list_assets", lambda _d: [ASSETS[0], ASSETS[0]])

    code, _, err = _run(["remote", "show", "srv-01"], capsys)

    assert code != 0 and "duplicado" in err
    assert get_settings(cfg, LINUX_ID) is None
