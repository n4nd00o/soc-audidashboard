"""The Windows plugins against a disposable Windows (Windows Sandbox), over WinRM with HTTPS.

The CLI runs on this computer, as an analyst's would, but in a process of its own, with its own
settings folder and a keyring in memory. Like any plugin run on Windows, it leaves AudiDashboard's
AppContainer profile and Python copy in %LOCALAPPDATA%; nothing else of this computer changes.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess  # nosec B404
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape  # nosec B406 - writes, never parses

from audidash_core.manifest import Runtime
from audidash_core.remote import RemoteRequest
from audidash_core.remote.target import RemoteTarget
from audidash_core.remote.winrm import WinrmTransport
from pydantic import SecretStr

from lab import checks, cloud_checks
from lab.state import HOME, STATE, Lab

ROOT = HOME.parent
TARGET = STATE / "windows" / "out" / "target.json"
PLUGINS = ("windows-defender-firewall", "windows-local-admins", "windows-password-lockout-policy",
           "windows-pending-updates", "windows-smbv1-rdp-nla")  # fmt: skip


def start() -> None:
    """Open Windows Sandbox with the lab's setup and wait until its WinRM is ready."""
    program = Path(os.environ.get("WINDIR", r"C:\Windows")) / "System32" / "WindowsSandbox.exe"
    if sys.platform != "win32" or not program.is_file():
        raise RuntimeError("esta parte precisa do Windows Sandbox (Windows 10 ou 11 Pro)")
    if reachable():
        return  # already open: a second one is refused, and this one's password would be lost
    TARGET.parent.mkdir(parents=True, exist_ok=True)
    TARGET.unlink(missing_ok=True)
    file = STATE / "windows" / "lab.wsb"
    file.write_text(configuration(), encoding="utf-8")
    subprocess.Popen([str(program), str(file)])  # nosec B603
    deadline = time.monotonic() + 240
    while (machine := target()) is None:
        if time.monotonic() > deadline:
            raise RuntimeError("o Windows Sandbox não ficou pronto em 4 minutos")
        time.sleep(2)
    if not machine.get("ready"):
        raise RuntimeError(f"a preparação do Windows Sandbox falhou: {machine.get('error')}")


def configuration() -> str:
    """No microphone, camera, clipboard or printer; one writable folder."""

    def folder(host: Path, inside: str, read_only: str) -> str:
        return (
            f"<MappedFolder><HostFolder>{escape(str(host))}</HostFolder>"
            f"<SandboxFolder>{inside}</SandboxFolder><ReadOnly>{read_only}</ReadOnly>"
            "</MappedFolder>"
        )

    off = ("VGpu", "AudioInput", "VideoInput", "ClipboardRedirection", "PrinterRedirection")
    command = (
        "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden "
        r"-File C:\lab\in\setup.ps1"
    )
    return "\n".join(
        [
            "<Configuration>",
            *(f"<{name}>Disable</{name}>" for name in off),
            "<Networking>Enable</Networking>",
            "<MemoryInMB>4096</MemoryInMB>",
            "<MappedFolders>",
            folder(HOME / "windows", r"C:\lab\in", "true"),
            folder(TARGET.parent, r"C:\lab\out", "false"),
            "</MappedFolders>",
            f"<LogonCommand><Command>{command}</Command></LogonCommand>",
            "</Configuration>",
        ]
    )


def reachable() -> bool:
    """Whether the Windows that wrote the file is still there: closing the window ends it."""
    machine = target()
    if machine is None or not machine.get("ready"):
        return False
    try:
        socket.create_connection((machine["address"], 5986), 5).close()
    except OSError:
        return False
    return True


def target() -> dict[str, Any] | None:
    if not TARGET.is_file():
        return None
    data: dict[str, Any] = json.loads(TARGET.read_text(encoding="utf-8"))
    return data


def _analyst(order: dict[str, Any]) -> list[dict[str, Any]]:
    # Names of the lab must mean this computer for the CLI too, as they do in a browser.
    start = (
        "import runpy, sys; from lab import web; web.use_lab_names(); "
        "runpy.run_module('lab.analyst', run_name='__main__')"
    )
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as home:
        given = json.dumps({**order, "home": home, "plugins": str(ROOT / "plugins")})
        done = subprocess.run(  # nosec B603
            [sys.executable, "-X", "utf8", "-c", start], input=given, cwd=ROOT,
            capture_output=True, encoding="utf-8", errors="replace", check=False,
        )  # fmt: skip
    if done.returncode != 0:
        raise checks.Failed((done.stderr or done.stdout).strip()[-400:])
    return [json.loads(line) for line in done.stdout.splitlines() if line.startswith("{")]


def check_windows(lab: Lab) -> None:
    machine = target()
    if machine is None or not machine.get("ready"):
        raise checks.Failed("o Windows Sandbox do laboratório não está pronto")
    job = {
        "asset": "lab-windows-" + machine["address"].replace(".", "-"),
        "type": "windows",
        "address": machine["address"],
        "credentials": {"winrm_password": machine["password"]},
        "winrm": {"user": machine["user"], "certificate": machine["certificate"]},
        "plugins": PLUGINS,
    }
    lines = _analyst(cloud_checks._order(lab, [job]))
    sandbox = lines[0].get("sandbox", "") if lines else ""
    checks._expect("isolamento: ativo" in sandbox, f"os plugins rodaram sem isolamento: {sandbox}")
    runs = {r["plugin"]: r for r in lines[1:]}
    checks._expect(set(runs) == set(PLUGINS), f"só {len(runs)} execuções")
    bad = [f"{p}: {r['status']} {r['error']}" for p, r in runs.items() if r["code"] != 0]
    checks._expect(not bad, "; ".join(bad)[:600])
    found = {p: {i for i, _item in r["found"]} for p, r in runs.items()}
    # What is true of every Windows Sandbox prepared by setup.ps1.
    evidence = runs["windows-local-admins"]["evidence"]
    checks._expect(machine["user"] in evidence, "faltou o administrador que o laboratório criou")
    checks._expect("WIN-RDP-ENABLED" in found["windows-smbv1-rdp-nla"], "faltou o acesso remoto")
    checks._expect(not found["windows-defender-firewall"], "o firewall dele está ligado")
    rows = cloud_checks.findings_on_the_dashboard(lab, str(job["asset"]))
    checks._expect(rows > 0, "nenhum achado chegou ao painel")


LIMIT_S = 5.0
SLOWEST_S = LIMIT_S + 25  # connecting, the last request and the grace of remote/winrm.py
STUCK = {
    "que nunca responde": "param($PayloadJson) Start-Sleep -Seconds 600",
    "que não para de falar": "param($PayloadJson) while ($true) { 'x' * 4096 }",
    "que não para de reclamar": "param($PayloadJson) while ($true) { Write-Error ('x' * 4096) }",
}


def _run_stuck(machine: dict[str, Any], script: str, cancel: threading.Event | None) -> float:
    """Seconds until a script that never ends was given up."""
    target = RemoteTarget(host=machine["address"], user=machine["user"], connection="winrm",
                          winrm_ca_pem=machine["certificate"])  # fmt: skip
    transport = WinrmTransport(target, {"winrm_password": SecretStr(machine["password"])})
    request = RemoteRequest(Runtime.powershell, "user", script.encode(), b"{}")
    limit = 300.0 if cancel else LIMIT_S
    before = time.monotonic()
    done = transport.run_script(request, timeout_s=limit, cancel_event=cancel,
                                max_stdout_bytes=65536, max_stderr_bytes=65536)  # fmt: skip
    cut = done.timed_out or done.stdout_truncated or done.stderr_truncated
    ended = done.cancelled if cancel else cut
    checks._expect(ended, "a execução acabou sem dizer que foi interrompida")
    return time.monotonic() - before


def check_stuck(_lab: Lab) -> None:
    """A Windows that hangs or floods cannot hold a run past its limit, nor a cancel."""
    machine = target()
    if machine is None:
        raise checks.Failed("o Windows Sandbox do laboratório não está pronto")
    for what, script in STUCK.items():
        took = _run_stuck(machine, script, None)
        checks._expect(took < SLOWEST_S, f"um script {what} prendeu a execução por {took:.0f} s")
    cancel = threading.Event()
    threading.Timer(LIMIT_S, cancel.set).start()
    took = _run_stuck(machine, STUCK["que nunca responde"], cancel)
    checks._expect(took < SLOWEST_S, f"o cancelamento levou {took:.0f} s")
