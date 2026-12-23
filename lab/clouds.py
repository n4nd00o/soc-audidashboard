"""Azure and Google Cloud, as far as the read-only plugins see them. Runs inside the lab only.

Two customers in each cloud, one careless ("weak") and one careful ("hardened"); the answers are the
recorded ones of plugins/tests/fixtures. Tokens are only given for the right credentials, each token
opens one customer, and anything that is not a read is refused and remembered.
"""

from __future__ import annotations

import base64
import json
import secrets
import ssl
import time
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

FIXTURES = Path("/fixtures")
CUSTOMERS: dict[str, Any] = json.loads(Path("/tls/clouds.json").read_text(encoding="utf-8"))
TOKENS: dict[str, tuple[str, str]] = {}  # token -> (audience, "weak" or "hardened")
WRITES: list[str] = []

ARM, GRAPH, LOGIN = "management.azure.com", "graph.microsoft.com", "login.microsoftonline.com"
GOOGLE_TOKEN = "oauth2.googleapis.com"  # noqa: S105  # nosec B105 - a host name
MFA = "/v1.0/reports/authenticationMethods/userRegistrationDetails"
Answer = tuple[int, Any]


def _recorded(name: str) -> Any:
    now = datetime.now(UTC)
    text = (FIXTURES / name).read_text(encoding="utf-8")
    dates = {
        "@RECENT_Z@": (now - timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "@RECENT@": (now - timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%S+00:00"),
        "@OLD_Z@": "2020-01-15T10:00:00Z",
        "@OLD@": "2020-01-15T10:00:00+00:00",
    }
    for mark, value in dates.items():
        text = text.replace(mark, value)
    return json.loads(text)


def _give(audience: str, customer: str) -> Answer:
    token = secrets.token_urlsafe(32)
    TOKENS[token] = (audience, customer)
    answer = {"access_token": token, "token_type": "Bearer", "expires_in": 3600}  # nosec B105
    return 200, answer


def _azure_login(path: str, form: dict[str, str]) -> Answer:
    for name, customer in CUSTOMERS["azure"].items():
        right = (customer["tenant"], customer["client_id"], customer["client_secret"])
        given = (path.split("/")[1], form.get("client_id"), form.get("client_secret"))
        if given == right:
            audience = GRAPH if GRAPH in form.get("scope", "") else ARM
            return _give(audience, name)
    return 401, {"error": "invalid_client"}


def _google_login(form: dict[str, str]) -> Answer:
    signed, _, signature = form.get("assertion", "").rpartition(".")
    try:
        body = signed.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        raw = base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4))
        for name, customer in CUSTOMERS["gcp"].items():
            if claims["iss"] != customer["client_email"] or claims["exp"] < time.time():
                continue
            key = serialization.load_pem_public_key(customer["public_key"].encode())
            if isinstance(key, rsa.RSAPublicKey):
                key.verify(raw, signed.encode(), padding.PKCS1v15(), hashes.SHA256())
                return _give("google", name)
    except (ValueError, KeyError, IndexError, InvalidSignature):
        pass
    return 400, {"error": "invalid_grant"}


def _paged(query: dict[str, str], key: str, first: str, second: str) -> Answer:
    return 200, _recorded(second if key in query else first)


def _azure(host: str, path: str, query: dict[str, str], customer: str) -> Answer:
    weak = customer == "weak"
    if host == GRAPH and path == MFA:
        if not weak:
            return 200, _recorded("azure/graph_mfa_hardened.json")
        pages = ("azure/graph_mfa_weak_page1.json", "azure/graph_mfa_weak_page2.json")
        return _paged(query, "$skiptoken", *pages)
    own = CUSTOMERS["azure"][customer]
    base = f"/subscriptions/{own['subscription']}"
    if path == base:
        return 200, {"subscriptionId": own["subscription"], "tenantId": own["tenant"]}
    kind = path.removeprefix(f"{base}/providers/")
    if kind == "Microsoft.Network/networkSecurityGroups" and weak:
        return _paged(query, "$skiptoken", "azure/nsg_weak_page1.json", "azure/nsg_weak_page2.json")
    names = {
        "Microsoft.Network/networkSecurityGroups": "nsg",
        "Microsoft.Storage/storageAccounts": "storage",
        "Microsoft.Security/pricings": "defender",
    }
    if kind in names:
        return 200, _recorded(f"azure/{names[kind]}_{customer}.json")
    return 404, {"error": {"code": "NotFound"}}


def _google(host: str, path: str, query: dict[str, str], customer: str) -> Answer:
    weak, project = customer == "weak", CUSTOMERS["gcp"][customer]["project"]
    accounts = f"/v1/projects/{project}/serviceAccounts"
    if host == "cloudresourcemanager.googleapis.com":
        if path == f"/v3/projects/{project}":
            return 200, {"projectId": project, "state": "ACTIVE"}
        if path == f"/v1/projects/{project}:getIamPolicy":
            return 200, _recorded(f"gcp/project_policy_{customer}.json")
    if host == "storage.googleapis.com":
        if path == "/storage/v1/b":
            if not weak:
                return 200, _recorded("gcp/buckets_hardened.json")
            return _paged(query, "pageToken", "gcp/buckets_page1.json", "gcp/buckets_page2.json")
        if path.endswith("/iam"):
            public = weak and "/weak-bucket/" in path
            return 200, _recorded(f"gcp/bucket_iam_{'public' if public else 'private'}.json")
    if host == "compute.googleapis.com" and path.endswith(f"/{project}/global/firewalls"):
        if not weak:
            return 200, _recorded("gcp/firewalls_hardened.json")
        pages = ("gcp/firewalls_weak_page1.json", "gcp/firewalls_weak_page2.json")
        return _paged(query, "pageToken", *pages)
    if host == "iam.googleapis.com":
        if path == accounts:
            return 200, _recorded("gcp/service_accounts.json")
        if path.startswith(accounts) and path.endswith("/keys"):
            old = weak and "/deploy@" in path
            return 200, _recorded(f"gcp/sa_keys_{'old' if old else 'none'}.json")
    return 404, {"error": {"code": 404}}


class Cloud(BaseHTTPRequestHandler):
    def _answer(self, method: str) -> Answer:
        host, url = (self.headers.get("Host") or "").split(":")[0], urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        size = min(int(self.headers.get("Content-Length") or 0), 65536)
        body = self.rfile.read(size).decode("utf-8", "replace")
        form = {k: v[0] for k, v in parse_qs(body).items()}
        if self.client_address[0] == "127.0.0.1" and url.path == "/writes":
            return 200, WRITES
        if method == "POST" and host == LOGIN:
            return _azure_login(url.path, form)
        if method == "POST" and host == GOOGLE_TOKEN and url.path == "/token":
            return _google_login(form)
        if method != "GET" and not url.path.endswith(":getIamPolicy"):  # Google reads it by POST
            WRITES.append(f"{method} {host}{url.path}")
            return 405, {"error": "this cloud is read-only"}
        given = (self.headers.get("Authorization") or "").removeprefix("Bearer ")
        audience, customer = TOKENS.get(given, ("", ""))
        if host in (ARM, GRAPH) and audience == host:
            return _azure(host, url.path, query, customer)
        if host.endswith(".googleapis.com") and audience == "google":
            return _google(host, url.path, query, customer)
        return 401, {"error": "unauthorized"}

    def _serve(self) -> None:
        status, body = self._answer(self.command)
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _serve  # noqa: N815 - http.server's names


def main() -> None:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain("/tls/clouds.pem", "/tls/clouds.key")
    server = ThreadingHTTPServer(("0.0.0.0", 443), Cloud)  # noqa: S104  # nosec B104 - in container
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
