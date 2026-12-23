"""Webhook receiver of the lab: keeps the last messages in memory and shows them on a page.

HTTPS :8443 receives (only the lab network reaches it); HTTP :8080 shows (published on 127.0.0.1).
"""

from __future__ import annotations

import html
import json
import ssl
import threading
from collections import deque
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 256 * 1024
RECEIVED: deque[dict[str, str]] = deque(maxlen=50)


class Receive(BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802 - http.server's name
        size = min(int(self.headers.get("content-length") or 0), MAX_BODY)
        body = self.rfile.read(size).decode("utf-8", "replace")
        now = datetime.now(UTC).strftime("%H:%M:%S")
        RECEIVED.appendleft({"at": now, "path": self.path, "body": body})
        self.send_response(204)
        self.end_headers()


class Show(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - http.server's name
        if self.headers.get("Host") not in ("127.0.0.1:28080", "localhost:28080"):
            self.send_error(403)  # another site, renamed to this address, asking from the browser
            return
        items = list(RECEIVED)
        if self.path == "/received":
            kind, page = "application/json", json.dumps(items)
        else:
            rows = "".join(
                f"<h2>{i['at']} UTC</h2><pre>{html.escape(i['body'])}</pre>" for i in items
            )
            kind = "text/html; charset=utf-8"
            page = f"<title>Webhooks</title><h1>Webhooks recebidos</h1>{rows or '<p>Nenhum.</p>'}"
        data = page.encode()
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def main() -> None:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain("/tls/server.pem", "/tls/server.key")
    receiver = ThreadingHTTPServer(("0.0.0.0", 8443), Receive)  # noqa: S104  # nosec B104 - in the container
    receiver.socket = context.wrap_socket(receiver.socket, server_side=True)
    threading.Thread(target=receiver.serve_forever, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", 8080), Show).serve_forever()  # noqa: S104  # nosec B104


if __name__ == "__main__":
    main()
