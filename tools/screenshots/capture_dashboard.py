"""Maintainer tool: regenerate the dashboard screenshots of the README in one command.

    uv run python tools/screenshots/capture_dashboard.py --out docs/img

It starts the fictitious dashboard of ``seed_server.py`` on 127.0.0.1 inside this process, opens a
headless Edge or Chrome with a throwaway profile, logs in with the generated test account and
saves each page as PNG. Nothing real is shown: no real server, asset, account or browser profile.
"""

import argparse
import base64
import json
import shutil
import socket
import subprocess  # nosec B404 - starts the local browser only, with a fixed argument list
import sys
import tempfile
import threading
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import httpx
import pyotp
import uvicorn
from audidash_server.app import create_app
from audidash_server.settings import Settings
from websockets.sync.client import ClientConnection, connect

sys.path.insert(0, str(Path(__file__).resolve().parent))
import seed_server  # noqa: E402

PAGES = (
    ("dashboard-overview.png", "/"),
    ("dashboard-findings.png", "/findings?status=open"),
    ("dashboard-finding.png", None),  # the first critical finding, found on the list page
    ("dashboard-assets.png", "/assets"),
    ("dashboard-runs.png", "/runs"),
)
WIDTH, HEIGHT = 1440, 900
RECV_TIMEOUT_S = 30
BROWSERS = (
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
)
NAMES = ("microsoft-edge", "google-chrome", "chromium", "chromium-browser", "msedge", "chrome")


def find_browser() -> str | None:
    """An installed Edge or Chrome (both speak the DevTools protocol), or None."""
    for path in BROWSERS:
        if Path(path).is_file():
            return path
    return next((found for name in NAMES if (found := shutil.which(name))), None)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class DevTools:
    """The few DevTools protocol calls this tool needs, over one page's websocket."""

    def __init__(self, socket_url: str) -> None:
        self._ws: ClientConnection = connect(socket_url, max_size=None)
        self._next = 0

    def call(self, method: str, **params: Any) -> dict[str, Any]:
        self._next += 1
        self._ws.send(json.dumps({"id": self._next, "method": method, "params": params}))
        while True:
            message = json.loads(self._ws.recv(timeout=RECV_TIMEOUT_S))
            if message.get("id") == self._next:
                if "error" in message:
                    raise RuntimeError(f"{method}: {message['error']}")
                return dict(message.get("result") or {})

    def evaluate(self, expression: str) -> Any:
        result = self.call("Runtime.evaluate", expression=expression, returnByValue=True)
        return result.get("result", {}).get("value")

    def open(self, url: str) -> None:
        before = self.evaluate("performance.timeOrigin")
        answer = self.call("Page.navigate", url=url)
        if answer.get("errorText"):
            raise RuntimeError(f"could not open {url}: {answer['errorText']}")
        for _ in range(100):
            time.sleep(0.1)
            fresh = self.evaluate("performance.timeOrigin") != before  # not the old document
            if fresh and self.evaluate("document.readyState") == "complete":
                time.sleep(0.4)  # let the SVG gauge and the HTMX fragments settle
                return
        raise TimeoutError(f"page did not load: {url}")

    def save(self, path: Path) -> None:
        data = self.call("Page.captureScreenshot", format="png")["data"]
        path.write_bytes(base64.b64decode(data))

    def close(self) -> None:
        self._ws.close()


def _start_browser(browser: str, profile: Path) -> tuple[subprocess.Popen[bytes], int]:
    port = free_port()
    args = [browser, "--headless=new", f"--remote-debugging-port={port}",
            f"--user-data-dir={profile}", f"--window-size={WIDTH},{HEIGHT}",
            "--hide-scrollbars", "--no-first-run", "--no-default-browser-check",
            "--lang=pt-BR", "about:blank"]  # fmt: skip
    process = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)  # noqa: S603  # nosec B603
    return process, port


def _page_socket(port: int) -> str:
    for _ in range(100):
        try:
            pages = httpx.get(f"http://127.0.0.1:{port}/json/list", timeout=1).json()
            page = next(p for p in pages if p.get("type") == "page")
            return str(page["webSocketDebuggerUrl"])
        except (httpx.HTTPError, StopIteration, ValueError):
            time.sleep(0.1)
    raise TimeoutError("the browser did not open its DevTools port")


def _stop(process: subprocess.Popen[bytes], debug_port: int) -> None:
    """Close the browser through DevTools: on Windows the started ``msedge.exe`` is only a
    launcher that hands over to another process, so ending our child would leave it running."""
    try:
        url = httpx.get(f"http://127.0.0.1:{debug_port}/json/version", timeout=2).json()
        with connect(str(url["webSocketDebuggerUrl"]), max_size=None) as browser:
            browser.send(json.dumps({"id": 1, "method": "Browser.close"}))
    except (httpx.HTTPError, OSError, KeyError, ValueError):
        pass  # already gone: terminating the launcher below is enough
    process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=10)


def _serve(settings: Settings, port: int) -> uvicorn.Server:
    config = uvicorn.Config(create_app(settings), host="127.0.0.1", port=port,
                            log_level="warning")  # fmt: skip
    server = uvicorn.Server(config)
    threading.Thread(target=server.run, daemon=True).start()
    for _ in range(100):
        try:
            httpx.get(f"http://127.0.0.1:{port}/healthz", timeout=1)
            return server
        except httpx.HTTPError:
            time.sleep(0.1)
    raise TimeoutError("the dashboard did not start")


def _login(tools: DevTools, base: str, login: seed_server.Login) -> None:
    tools.open(f"{base}/login")
    if login.totp_secret is None:
        raise RuntimeError("the capture needs the seeded TOTP secret")
    values = json.dumps([login.username, login.password, pyotp.TOTP(login.totp_secret).now()])
    answer = tools.call(
        "Runtime.evaluate",
        awaitPromise=True,
        returnByValue=True,
        expression=(
            f"(async () => {{ const [u, p, t] = {values};"
            " const form = new FormData(document.getElementById('username').form);"
            " form.set('username', u); form.set('password', p); form.set('totp', t);"
            " const r = await fetch('/login', {method: 'POST', body: new URLSearchParams(form),"
            " redirect: 'manual', credentials: 'same-origin'});"
            " return r.type + ' ' + r.status; })()"
        ),
    )
    status = answer.get("result", {}).get("value")
    tools.open(f"{base}/")
    if "/login" in str(tools.evaluate("location.pathname")):
        raise RuntimeError(f"the test login was refused ({status})")


def _shoot(tools: DevTools, port: int, login: seed_server.Login, out: Path) -> list[Path]:
    tools.call("Emulation.setDeviceMetricsOverride", width=WIDTH, height=HEIGHT,
               deviceScaleFactor=1, mobile=False)  # fmt: skip
    # http://localhost: browsers keep the Secure __Host- cookies there, no TLS needed
    base = f"http://localhost:{port}"
    _login(tools, base, login)
    written: list[Path] = []
    for name, path in PAGES:
        if path is None:  # the first finding of the list, which is sorted worst first
            path = tools.evaluate(
                "document.querySelector('a[href^=\"/findings/\"]')?.getAttribute('href')"
            )
            if not isinstance(path, str):
                raise RuntimeError("the findings page lists no finding to open")
        tools.open(f"{base}{path}")
        target = out / name
        tools.save(target)
        written.append(target)
    return written


def capture(out: Path, browser: str) -> list[Path]:
    """Seed, serve, log in and save every page of ``PAGES`` in ``out``; the files written.

    The database, its key and the browser profile (with the session cookie) live in a temporary
    folder that is removed at the end.
    """
    with tempfile.TemporaryDirectory(prefix="audidash-shots-", ignore_cleanup_errors=True) as tmp:
        work = Path(tmp)
        settings = seed_server.dev_settings(work / "server")
        login = seed_server.seed(settings)
        port = free_port()
        server = _serve(settings, port)
        process, debug_port = _start_browser(browser, work / "profile")
        try:
            tools = DevTools(_page_socket(debug_port))
            try:
                return _shoot(tools, port, login, out)
            finally:
                tools.close()
        finally:
            _stop(process, debug_port)
            server.should_exit = True
            _remove(work / "profile")


def _remove(folder: Path) -> None:
    """The profile holds the session cookie: retry while the browser releases its files."""
    for _ in range(20):
        shutil.rmtree(folder, ignore_errors=True)
        if not folder.exists():
            return
        time.sleep(0.5)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Regenerate the dashboard screenshots.")
    parser.add_argument("--out", type=Path, default=Path("docs/img"))
    parser.add_argument("--browser", help="path to Edge or Chrome (found automatically)")
    args = parser.parse_args(sys.argv[1:] if argv is None else argv)
    browser = args.browser or find_browser()
    if not browser:
        raise SystemExit("Edge or Chrome is needed: pass --browser PATH")
    args.out.mkdir(parents=True, exist_ok=True)
    for path in capture(args.out, browser):
        print(f"wrote {path} ({path.stat().st_size // 1024} KiB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
