"""Webhook delivery: HTTPS only, no private destinations, pinned address, no redirects."""

import datetime as dt
import ipaddress
import json
import socket
import ssl
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from audidash_server.alerts import webhook as webhook_module
from audidash_server.alerts.webhook import WebhookError, send_webhook
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

HOST = "hooks.test"


def _cert(tmp: Path) -> tuple[Path, Path]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName(HOST), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp / "cert.pem", tmp / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


class _Server:
    def __init__(self, tmp: Path, status: int, headers: dict[str, str]) -> None:
        received: list[dict[str, Any]] = []
        self.received = received

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802 - http.server API
                length = int(self.headers.get("Content-Length", "0"))
                received.append(
                    {
                        "path": self.path,
                        "host": self.headers.get("Host"),
                        "type": self.headers.get("Content-Type"),
                        "body": json.loads(self.rfile.read(length)),
                    }
                )
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.end_headers()

            def log_message(self, *_args: object) -> None:
                return

        cert, key = _cert(tmp)
        self.cafile = cert
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert, key)
        self.httpd.socket = context.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def client_context(self) -> ssl.SSLContext:
        return ssl.create_default_context(cafile=str(self.cafile))


@pytest.fixture
def server(tmp_path: Path) -> Iterator[Any]:
    servers: list[_Server] = []

    def start(status: int = 200, headers: dict[str, str] | None = None) -> _Server:
        srv = _Server(tmp_path, status, headers or {})
        servers.append(srv)
        return srv

    yield start
    for srv in servers:
        srv.httpd.shutdown()


@pytest.fixture
def hooks_test_resolves_to_loopback(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    asked: list[str] = []
    real = socket.getaddrinfo

    def fake(host: str, port: Any, *args: Any, **kwargs: Any) -> Any:
        asked.append(host)
        if host == HOST:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
        return real(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", fake)
    return asked


def test_a_post_reaches_the_pinned_address_with_the_real_host(
    server: Any, hooks_test_resolves_to_loopback: list[str]
) -> None:
    srv = server()
    url = f"https://{HOST}:{srv.port}/services/T/B/XYZ"
    send_webhook(url, {"text": "oi"}, allow_private=True, ssl_context=srv.client_context())
    (request,) = srv.received
    assert request["body"] == {"text": "oi"}
    assert request["path"] == "/services/T/B/XYZ"
    assert request["host"] == f"{HOST}:{srv.port}"
    assert request["type"] == "application/json"
    # The name is resolved once; the connection then uses the pinned address (numeric lookup).
    assert [name for name in hooks_test_resolves_to_loopback if name != "127.0.0.1"] == [HOST]


def test_redirects_are_not_followed(
    server: Any, hooks_test_resolves_to_loopback: list[str]
) -> None:
    srv = server(302, {"Location": "https://169.254.169.254/latest/meta-data"})
    with pytest.raises(WebhookError):  # generic message: private targets are allowed here
        send_webhook(
            f"https://{HOST}:{srv.port}/x", {}, allow_private=True, ssl_context=srv.client_context()
        )
    assert len(srv.received) == 1


def test_an_error_status_is_a_failure(
    server: Any, hooks_test_resolves_to_loopback: list[str]
) -> None:
    srv = server(500)
    with pytest.raises(WebhookError):
        send_webhook(
            f"https://{HOST}:{srv.port}/x", {}, allow_private=True, ssl_context=srv.client_context()
        )


def test_an_untrusted_certificate_is_refused(
    server: Any, hooks_test_resolves_to_loopback: list[str]
) -> None:
    srv = server()
    with pytest.raises(WebhookError):
        send_webhook(f"https://{HOST}:{srv.port}/x", {}, allow_private=True)  # default trust store


@pytest.mark.parametrize(
    "url",
    [
        "http://hooks.slack.com/services/x",
        "ftp://hooks.slack.com/x",
        "https://user:pass@hooks.slack.com/x",
        "https:///x",
        "hooks.slack.com/x",
    ],
)
def test_only_plain_https_urls_are_accepted(url: str) -> None:
    with pytest.raises(WebhookError):
        send_webhook(url, {}, allow_private=False)


@pytest.mark.parametrize(
    "url",
    [
        "https://127.0.0.1/x",
        "https://10.0.0.5/x",
        "https://192.168.1.10/x",
        "https://169.254.169.254/latest/meta-data",
        "https://[::1]/x",
        "https://[fd00::1]/x",
        "https://0.0.0.0/x",
    ],
)
def test_private_destinations_are_refused_by_default(url: str) -> None:
    with pytest.raises(WebhookError, match="private"):
        send_webhook(url, {}, allow_private=False)


def test_a_name_that_resolves_to_a_private_address_is_refused(
    hooks_test_resolves_to_loopback: list[str],
) -> None:
    with pytest.raises(WebhookError, match="private"):
        send_webhook(f"https://{HOST}/x", {}, allow_private=False)


def test_an_error_never_echoes_the_url_path(hooks_test_resolves_to_loopback: list[str]) -> None:
    with pytest.raises(WebhookError) as caught:
        send_webhook(f"https://{HOST}/services/T/B/SECRET-TOKEN", {}, allow_private=False)
    assert "SECRET-TOKEN" not in str(caught.value)


@pytest.mark.parametrize("address", ["64:ff9b::a00:1", "::a00:1", "::ffff:10.0.0.1"])
def test_ipv6_forms_of_private_ipv4_are_refused(
    address: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *a, **k: [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", (address, port))],
    )
    with pytest.raises(WebhookError, match="private"):
        send_webhook("https://hooks.example.com/x", {}, allow_private=False)


def test_a_slow_server_is_cut_at_the_total_deadline(
    monkeypatch: pytest.MonkeyPatch, hooks_test_resolves_to_loopback: list[str]
) -> None:
    import time

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    port = listener.getsockname()[1]
    monkeypatch.setattr(webhook_module, "TOTAL_DEADLINE_S", 1.0)
    started = time.monotonic()
    with pytest.raises(WebhookError):  # accepts the TCP connection, never answers the TLS hello
        send_webhook(f"https://{HOST}:{port}/x", {}, allow_private=True)
    assert time.monotonic() - started < 5
    listener.close()


def test_with_private_targets_allowed_errors_stay_generic(
    hooks_test_resolves_to_loopback: list[str],
) -> None:
    with pytest.raises(WebhookError) as caught:
        send_webhook(f"https://{HOST}:1/x", {}, allow_private=True)
    assert "Refused" not in str(caught.value) and "Timeout" not in str(caught.value)


def test_a_429_carries_the_retry_after(
    server: Any, hooks_test_resolves_to_loopback: list[str]
) -> None:
    srv = server(429, {"Retry-After": "120"})
    with pytest.raises(WebhookError) as caught:
        send_webhook(
            f"https://{HOST}:{srv.port}/x", {}, allow_private=True, ssl_context=srv.client_context()
        )
    assert caught.value.retry_after == 120


def test_the_answers_body_is_never_read() -> None:
    """With `Connection: close` the deadline cannot reach the socket, so a slow body would stall."""

    class Answer:
        status = 200

        def read(self, *_: object) -> bytes:
            raise AssertionError("read the body")

    class Connection:
        sock = None

        def request(self, *_: object, **__: object) -> None: ...

        def getresponse(self) -> Answer:
            return Answer()

    assert webhook_module._post(Connection(), "/x", b"{}").status == 200  # type: ignore[arg-type]
