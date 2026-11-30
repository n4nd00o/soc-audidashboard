import base64
import json
import time
import urllib.parse
from pathlib import Path

import pytest
from audidash_core import credentials
from audidash_core.cloud.broker import broker
from audidash_core.cloud.errors import (
    BrokerError,
    CloudAuthFailed,
    CloudCredentialsMissing,
    CloudIdentityMismatch,
    CloudPermissionDenied,
    CloudTokenFailed,
)
from cloud_fixture import (  # noqa: F401
    FakeServer,
    Reply,
    Seen,
    fixture_mode,
    tls_server,
)
from cloud_fixture import (
    unreachable as _unreachable,
)
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from pydantic import SecretStr

ASSET = "asset-gcp"
PROJECT = "my-project-01"
EMAIL = "auditor@my-project-01.iam.gserviceaccount.com"
KEY_ID = "0123456789abcdef"
TOKEN_URI = "https://oauth2.googleapis.com/token"  # noqa: S105 - public endpoint
ACCESS_TOKEN = "ya29.gcp-access-token-VALUE-0001"  # noqa: S105 - test fixture
SCOPE = "https://www.googleapis.com/auth/cloud-platform.read-only"
GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer"


def _json(status: int, body: object) -> Reply:
    return Reply(status, json.dumps(body).encode(), {"Content-Type": "application/json"})


def _unb64(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


@pytest.fixture(scope="module")
def rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _pem(key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


class Gcp:
    """A fake token endpoint (it verifies the JWT signature) and the project lookup."""

    def __init__(self, server: FakeServer, key: rsa.RSAPrivateKey) -> None:
        self.key = key
        self.assertions: list[tuple[dict[str, object], dict[str, object], bool]] = []
        self.forms: list[dict[str, str]] = []
        self.gets: list[Seen] = []
        self.token_reply: Reply | None = None
        self.project_reply: Reply = _json(200, {"projectId": PROJECT})
        server.route("/token", self._token)
        server.route(f"/v3/projects/{PROJECT}", self._project)

    def _token(self, seen: Seen) -> Reply:
        form = {k: v[0] for k, v in urllib.parse.parse_qs(seen.body.decode()).items()}
        self.forms.append(form)
        head, claims, signature = form.get("assertion", "..").split(".")
        try:
            self.key.public_key().verify(
                _unb64(signature),
                f"{head}.{claims}".encode("ascii"),
                padding.PKCS1v15(),
                hashes.SHA256(),
            )
            valid = True
        except Exception:  # noqa: BLE001 - any failure means an invalid signature
            valid = False
        self.assertions.append((json.loads(_unb64(head)), json.loads(_unb64(claims)), valid))
        if self.token_reply is not None:
            return self.token_reply
        if not valid or form.get("grant_type") != GRANT:
            return _json(400, {"error": "invalid_grant"})
        return _json(
            200, {"access_token": ACCESS_TOKEN, "expires_in": 3599, "token_type": "Bearer"}
        )

    def _project(self, seen: Seen) -> Reply:
        self.gets.append(seen)
        return self.project_reply


def _write_key(tmp_path: Path, key: rsa.RSAPrivateKey, **overrides: object) -> Path:
    data: dict[str, object] = {
        "type": "service_account",
        "project_id": PROJECT,
        "private_key_id": KEY_ID,
        "private_key": _pem(key),
        "client_email": EMAIL,
        "token_uri": TOKEN_URI,
    }
    data.update(overrides)
    path = tmp_path / "sa.json"
    path.write_text(json.dumps({k: v for k, v in data.items() if v is not None}), encoding="utf-8")
    return path


def _store(path: Path) -> None:
    credentials.set_credential(ASSET, "gcp_service_account_key", SecretStr(str(path)))


def _mint(pinned: str = PROJECT) -> dict[str, SecretStr]:
    return broker("gcp", ASSET, pinned, (), {"gcp_token"})


@pytest.fixture
def gcp(fixture_mode: FakeServer, tmp_path: Path, rsa_key: rsa.RSAPrivateKey) -> Gcp:
    _store(_write_key(tmp_path, rsa_key))
    return Gcp(fixture_mode, rsa_key)


def test_a_signed_jwt_is_exchanged_and_the_project_verified(gcp: Gcp) -> None:
    now = time.time()

    minted = _mint()

    assert set(minted) == {"gcp_token"}
    assert gcp.forms[0]["grant_type"] == GRANT
    header, claims, signature_valid = gcp.assertions[0]
    assert signature_valid
    assert header == {"alg": "RS256", "typ": "JWT", "kid": KEY_ID}
    assert claims["iss"] == EMAIL
    assert claims["scope"] == SCOPE
    assert claims["aud"] == TOKEN_URI
    assert isinstance(claims["iat"], int)
    assert abs(claims["iat"] - (now - 30)) < 10
    assert claims["exp"] == claims["iat"] + 600
    assert gcp.gets[0].headers["authorization"] == f"Bearer {ACCESS_TOKEN}"
    token = json.loads(minted["gcp_token"].get_secret_value())
    assert token["access_token"] == ACCESS_TOKEN
    assert token["scope"] == SCOPE
    assert token["project_id"] == PROJECT
    assert abs(token["expires_at"] - (time.time() + 3599)) < 30
    assert "PRIVATE KEY" not in minted["gcp_token"].get_secret_value()


@pytest.mark.parametrize(
    "reply",
    [
        _json(404, {}),
        _json(200, {"projectId": "another-project-99"}),
        _json(200, {}),
        _json(200, {"projectId": 7}),
    ],
)
def test_another_project_is_an_identity_mismatch(gcp: Gcp, reply: Reply) -> None:
    gcp.project_reply = reply

    with pytest.raises(CloudIdentityMismatch):
        _mint()


def test_a_missing_lookup_permission_and_provider_failures_are_distinct(gcp: Gcp) -> None:
    gcp.project_reply = _json(403, {})
    with pytest.raises(CloudPermissionDenied):
        _mint()

    gcp.project_reply = _json(401, {})
    with pytest.raises(CloudAuthFailed):
        _mint()

    gcp.project_reply = _json(500, {})
    with pytest.raises(CloudTokenFailed):
        _mint()


def test_a_refused_assertion_is_an_auth_failure_with_the_provider_code(gcp: Gcp) -> None:
    gcp.token_reply = _json(400, {"error": "invalid_grant", "error_description": "x"})

    with pytest.raises(CloudAuthFailed) as raised:
        _mint()

    assert str(raised.value) == "cloud_auth_failed: invalid_grant"
    assert gcp.gets == []


def test_a_jwt_signed_with_another_key_is_refused_by_the_provider(
    fixture_mode: FakeServer, tmp_path: Path, rsa_key: rsa.RSAPrivateKey
) -> None:
    _store(_write_key(tmp_path, rsa_key))
    fake = Gcp(fixture_mode, rsa.generate_private_key(public_exponent=65537, key_size=2048))

    with pytest.raises(CloudAuthFailed) as raised:
        _mint()

    assert fake.assertions[0][2] is False
    assert str(raised.value) == "cloud_auth_failed: invalid_grant"


def test_an_unavailable_or_malformed_token_endpoint_is_a_token_failure(gcp: Gcp) -> None:
    for reply in [
        _json(503, {}),
        _json(200, {"expires_in": 3599}),
        _json(200, {"access_token": ACCESS_TOKEN}),
        Reply(200, b"nope"),
    ]:
        gcp.token_reply = reply
        with pytest.raises(CloudTokenFailed):
            _mint()


def test_a_network_failure_is_a_token_failure(gcp: Gcp, monkeypatch: pytest.MonkeyPatch) -> None:
    _unreachable(monkeypatch)

    with pytest.raises(CloudTokenFailed):
        _mint()


@pytest.mark.parametrize(
    "token_uri",
    [
        "https://evil.example/token",
        "http://oauth2.googleapis.com/token",
        "https://oauth2.googleapis.com/token/",
        "https://oauth2.googleapis.com/token?x=1",
        "https://oauth2.googleapis.com.evil.example/token",
        "https://oauth2.googleapis.com:8443/token",
        "",
        None,
    ],
)
def test_only_the_google_token_endpoint_is_accepted(
    fixture_mode: FakeServer, tmp_path: Path, rsa_key: rsa.RSAPrivateKey, token_uri: str | None
) -> None:
    _store(_write_key(tmp_path, rsa_key, token_uri=token_uri))
    fake = Gcp(fixture_mode, rsa_key)

    with pytest.raises(CloudCredentialsMissing):
        _mint()

    assert fake.forms == []
    assert fixture_mode.seen == []


@pytest.mark.parametrize(
    "overrides",
    [
        {"client_email": None},
        {"private_key": None},
        {"private_key_id": None},
        {"client_email": ""},
        {"private_key": "not a pem"},
        {"private_key": 5},
        {"client_email": ["a"]},
    ],
)
def test_an_unusable_key_file_is_refused_before_any_request(
    fixture_mode: FakeServer,
    tmp_path: Path,
    rsa_key: rsa.RSAPrivateKey,
    overrides: dict[str, object],
) -> None:
    _store(_write_key(tmp_path, rsa_key, **overrides))

    with pytest.raises(CloudCredentialsMissing):
        _mint()

    assert fixture_mode.seen == []


def test_a_key_that_is_not_rsa_is_refused(fixture_mode: FakeServer, tmp_path: Path) -> None:
    path = _write_key(tmp_path, rsa.generate_private_key(65537, 2048))
    data = json.loads(path.read_text(encoding="utf-8"))
    data["private_key"] = _pem(ec.generate_private_key(ec.SECP256R1()))
    path.write_text(json.dumps(data), encoding="utf-8")
    _store(path)

    with pytest.raises(CloudCredentialsMissing):
        _mint()

    assert fixture_mode.seen == []


def test_bad_key_paths_are_refused(fixture_mode: FakeServer, tmp_path: Path) -> None:
    big = tmp_path / "big.json"
    big.write_bytes(b" " * (64 * 1024 + 1))
    garbage = tmp_path / "garbage.json"
    garbage.write_text("{oops", encoding="utf-8")
    array = tmp_path / "array.json"
    array.write_text("[1]", encoding="utf-8")
    for path in (tmp_path / "missing.json", tmp_path, big, garbage, array):
        _store(path)
        with pytest.raises(CloudCredentialsMissing):
            _mint()
    assert fixture_mode.seen == []


def test_no_stored_key_is_reported_without_a_request(fixture_mode: FakeServer) -> None:
    with pytest.raises(CloudCredentialsMissing):
        _mint()
    assert fixture_mode.seen == []


def test_a_foreign_provider_name_or_bad_project_is_a_value_error(gcp: Gcp) -> None:
    with pytest.raises(ValueError, match="unsupported"):
        broker("gcp", ASSET, PROJECT, (), {"aws_session"})
    with pytest.raises(ValueError, match="invalid"):
        _mint("Not A Project")
    assert gcp.forms == []


def test_no_key_material_or_token_reaches_any_exception_text_or_repr(
    gcp: Gcp, rsa_key: rsa.RSAPrivateKey
) -> None:
    body = _pem(rsa_key).splitlines()[1]
    secrets_ = (body, ACCESS_TOKEN, KEY_ID)
    for token_reply, project_reply in [
        (_json(400, {"error": f"bad {ACCESS_TOKEN}"}), None),
        (None, _json(404, {})),
        (None, _json(403, {})),
        (None, _json(401, {})),
    ]:
        gcp.token_reply = token_reply
        if project_reply is not None:
            gcp.project_reply = project_reply
        with pytest.raises(BrokerError) as raised:
            _mint()
        text = f"{raised.value!s} {raised.value!r} {raised.value.args!r}"
        assert not any(secret in text for secret in secrets_)
