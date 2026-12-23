"""The analyst's computer of the lab: the real CLI, typed by a script. Runs in its container.

Reads one JSON order from standard input and prints one JSON line per plugin run. Secrets are typed
at the CLI's own prompts and live in a keyring in memory, gone with the process.
"""

from __future__ import annotations

import builtins
import contextlib
import getpass
import io
import json
import os
import socket
import sys
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import keyring
from audidash_core.cli import main as audidash
from keyring.backend import KeyringBackend
from keyring.errors import PasswordDeleteError

# The invite names this machine, as it would for a person: pass those ports on to the proxy.
FORWARD = {28443: ("proxy", 8443), 29443: ("proxy", 9443)}
TYPED: list[str] = []


class Memory(KeyringBackend):
    priority = 1.0

    def __init__(self) -> None:
        super().__init__()  # type: ignore[no-untyped-call]
        self._kept: dict[tuple[str, str], str] = {}

    def get_password(self, service: str, username: str) -> str | None:
        return self._kept.get((service, username))

    def set_password(self, service: str, username: str, password: str) -> None:
        self._kept[(service, username)] = password

    def delete_password(self, service: str, username: str) -> None:
        if self._kept.pop((service, username), None) is None:
            raise PasswordDeleteError(username)


def _pipe(source: socket.socket, target: socket.socket) -> None:
    with contextlib.suppress(OSError):
        while data := source.recv(65536):
            target.sendall(data)
    with contextlib.suppress(OSError):
        target.shutdown(socket.SHUT_WR)


def _forward(port: int, target: tuple[str, int]) -> None:
    listener = socket.create_server(("127.0.0.1", port))
    while True:
        client, _ = listener.accept()
        upstream = socket.create_connection(target)
        for pair in ((client, upstream), (upstream, client)):
            threading.Thread(target=_pipe, args=pair, daemon=True).start()


@contextlib.contextmanager
def _quiet() -> Iterator[tuple[io.StringIO, io.StringIO]]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        yield out, err


def cli(*args: str, typed: tuple[str, ...] = ()) -> tuple[int, str, str]:
    TYPED[:] = typed
    with _quiet() as (out, err):
        try:
            code = audidash(list(args))
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 1
    return int(code or 0), out.getvalue(), err.getvalue()


def must(*args: str, typed: tuple[str, ...] = ()) -> str:
    code, out, err = cli(*args, typed=typed)
    if code != 0:
        raise SystemExit(f"audidash {' '.join(args[:2])}: {(err or out).strip()[-300:]}")
    return out


def _type(*_args: Any, **_kwargs: Any) -> str:
    return TYPED.pop(0)


def main() -> None:
    order = json.load(sys.stdin)
    keyring.set_keyring(Memory())
    getpass.getpass = builtins.input = _type  # hidden and visible prompts
    for port, target in FORWARD.items():
        threading.Thread(target=_forward, args=(port, target), daemon=True).start()
    must("enroll", "--invite", "--name", order["device"], typed=(order["invite"],))
    must("login", "--code", typed=(order["code"],))
    print(json.dumps({"sandbox": must("sandbox", "status").splitlines()[0]}))
    for job in order["jobs"]:
        for name, value in job["credentials"].items():
            if name == "gcp_service_account_key":
                path = Path(os.environ["HOME"]) / f"{job['asset']}.json"
                path.write_text(value, encoding="utf-8")
                path.chmod(0o600)
                value = str(path)
            must("creds", "set", job["asset"], name, typed=(value,))
        must("cloud", "set", job["asset"], "--yes")
        for plugin in job["plugins"]:
            args = ("--asset", job["asset"], "--upload", "--json", "--yes")
            code, out, err = cli("run", plugin, "--plugins-dir", "/plugins", *args)
            try:
                result = json.loads(out[out.index("{") : out.rindex("}") + 1])
            except ValueError:
                result = {}
            found = [f["id"] for f in (result.get("findings") or [])]
            line = {"asset": job["asset"], "plugin": plugin, "code": code, "found": found,
                    "status": result.get("status"), "error": err.strip()[-300:]}  # fmt: skip
            print(json.dumps(line), flush=True)


if __name__ == "__main__":
    main()
