"""OIDC client: discovery, PKCE, code exchange and strict ID token validation (fake provider)."""

import base64
import hashlib
import hmac
import json
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from audidash_server.auth.oidc import OidcClient, OidcConfig, OidcError, new_pkce
from joserfc import jwt
from joserfc.jwk import ECKey, KeySet, RSAKey

ISSUER = "https://idp.example.com"
CLIENT = "audidash"
NOW = 1_800_000_000


class FakeProvider:
    def __init__(self) -> None:
        self.key = RSAKey.generate_key(2048, parameters={"kid": "k1", "alg": "RS256", "use": "sig"})
        self.extra_keys: list[Any] = []
        self.jwks_fetches = 0
        self.token_requests: list[dict[str, list[str]]] = []
        self.metadata_override: dict[str, Any] = {}
        self.id_token = ""

    def metadata(self) -> dict[str, Any]:
        base = {
            "issuer": ISSUER,
            "authorization_endpoint": f"{ISSUER}/authorize",
            "token_endpoint": f"{ISSUER}/token",
            "jwks_uri": f"{ISSUER}/jwks",
            "end_session_endpoint": f"{ISSUER}/logout",
        }
        base.update(self.metadata_override)
        return base

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/.well-known/openid-configuration":
            return httpx.Response(200, json=self.metadata())
        if path == "/jwks":
            self.jwks_fetches += 1
            keys = [self.key, *self.extra_keys]
            return httpx.Response(200, json=KeySet(keys).as_dict(private=False))
        if path == "/token":
            self.token_requests.append(parse_qs(request.content.decode()))
            return httpx.Response(200, json={"id_token": self.id_token, "token_type": "Bearer"})
        return httpx.Response(404)

    def sign(self, claims: dict[str, Any], *, key: Any = None, alg: str = "RS256",
             kid: str = "k1") -> str:  # fmt: skip
        return jwt.encode({"alg": alg, "kid": kid}, claims, key or self.key)


def _claims(**over: Any) -> dict[str, Any]:
    claims = {
        "iss": ISSUER,
        "aud": CLIENT,
        "sub": "user-123",
        "iat": NOW,
        "exp": NOW + 300,
        "nonce": "n-1",
        "email": "ana@example.com",
        "groups": ["audidash-admins"],
    }
    claims.update(over)
    return claims


@pytest.fixture
def provider() -> FakeProvider:
    return FakeProvider()


@pytest.fixture
def client(provider: FakeProvider) -> OidcClient:
    config = OidcConfig(
        issuer=ISSUER,
        client_id=CLIENT,
        client_secret="s3cret",  # noqa: S106 - test value
        scopes="openid profile email",
        redirect_uri="https://audidash.example.com/login/sso/callback",
    )
    http = httpx.Client(transport=httpx.MockTransport(provider.handler))
    return OidcClient(config, http=http, now=lambda: NOW)


def test_pkce_challenge_is_the_s256_of_the_verifier() -> None:
    verifier, challenge = new_pkce()
    assert 43 <= len(verifier) <= 128
    digest = hashlib.sha256(verifier.encode()).digest()
    assert challenge == base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def test_the_authorization_url_carries_state_nonce_and_pkce(client: OidcClient) -> None:
    url = client.authorization_url(state="st", nonce="n-1", code_challenge="ch")
    parts = urlsplit(url)
    query = parse_qs(parts.query)
    assert f"{parts.scheme}://{parts.netloc}{parts.path}" == f"{ISSUER}/authorize"
    assert query["response_type"] == ["code"]
    assert query["client_id"] == [CLIENT]
    assert query["state"] == ["st"] and query["nonce"] == ["n-1"]
    assert query["code_challenge"] == ["ch"] and query["code_challenge_method"] == ["S256"]
    assert query["scope"] == ["openid profile email"]


def test_a_code_exchange_returns_validated_claims(
    client: OidcClient, provider: FakeProvider
) -> None:
    provider.id_token = provider.sign(_claims())
    claims = client.exchange(code="c-1", code_verifier="v" * 43, nonce="n-1")
    assert claims["sub"] == "user-123"
    (request,) = provider.token_requests
    assert request["grant_type"] == ["authorization_code"]
    assert request["code"] == ["c-1"] and request["code_verifier"] == ["v" * 43]
    assert request["client_id"] == [CLIENT] and request["client_secret"] == ["s3cret"]


@pytest.mark.parametrize(
    "claims",
    [
        _claims(iss="https://evil.example.com"),
        _claims(aud="someone-else"),
        _claims(nonce="other"),
        _claims(exp=NOW - 300),
        _claims(iat=NOW + 600),
        _claims(aud=[CLIENT, "other"], azp="other"),
        {k: v for k, v in _claims().items() if k != "sub"},
        {k: v for k, v in _claims().items() if k != "nonce"},
    ],
)
def test_invalid_claims_are_refused(
    client: OidcClient, provider: FakeProvider, claims: dict[str, Any]
) -> None:
    with pytest.raises(OidcError):
        client.validate_id_token(provider.sign(claims), nonce="n-1")


def test_a_small_clock_skew_is_tolerated(client: OidcClient, provider: FakeProvider) -> None:
    claims = client.validate_id_token(
        provider.sign(_claims(iat=NOW + 60, exp=NOW - 30)), nonce="n-1"
    )
    assert claims["sub"] == "user-123"


def test_a_token_signed_by_another_key_is_refused(
    client: OidcClient, provider: FakeProvider
) -> None:
    other = RSAKey.generate_key(2048, parameters={"kid": "k1"})
    with pytest.raises(OidcError):
        client.validate_id_token(provider.sign(_claims(), key=other), nonce="n-1")


def test_alg_none_and_hs256_with_the_public_key_are_refused(
    client: OidcClient, provider: FakeProvider
) -> None:
    header = base64.urlsafe_b64encode(b'{"alg":"none","kid":"k1"}').rstrip(b"=").decode()
    body = base64.urlsafe_b64encode(json.dumps(_claims()).encode()).rstrip(b"=").decode()
    with pytest.raises(OidcError):
        client.validate_id_token(f"{header}.{body}.", nonce="n-1")
    # Algorithm confusion: an HS256 token keyed with the provider's public key, built by hand
    # (the JOSE library itself refuses to do this).
    public_pem = provider.key.as_pem(private=False)
    hs_header = base64.urlsafe_b64encode(b'{"alg":"HS256","kid":"k1"}').rstrip(b"=").decode()
    signing_input = f"{hs_header}.{body}".encode()
    mac = hmac.new(public_pem, signing_input, hashlib.sha256).digest()
    forged = f"{hs_header}.{body}." + base64.urlsafe_b64encode(mac).rstrip(b"=").decode()
    with pytest.raises(OidcError):
        client.validate_id_token(forged, nonce="n-1")


def test_an_es256_key_is_accepted(client: OidcClient, provider: FakeProvider) -> None:
    ec = ECKey.generate_key("P-256", parameters={"kid": "k2", "alg": "ES256", "use": "sig"})
    provider.extra_keys.append(ec)
    token = provider.sign(_claims(), key=ec, alg="ES256", kid="k2")
    assert client.validate_id_token(token, nonce="n-1")["sub"] == "user-123"


def test_an_unknown_kid_refreshes_the_keys_once(client: OidcClient, provider: FakeProvider) -> None:
    client.validate_id_token(provider.sign(_claims()), nonce="n-1")
    assert provider.jwks_fetches == 1
    rotated = RSAKey.generate_key(2048, parameters={"kid": "k9", "alg": "RS256", "use": "sig"})
    provider.extra_keys.append(rotated)
    client.validate_id_token(provider.sign(_claims(), key=rotated, kid="k9"), nonce="n-1")
    assert provider.jwks_fetches == 2
    with pytest.raises(OidcError):
        client.validate_id_token(provider.sign(_claims(), kid="nope"), nonce="n-1")
    assert provider.jwks_fetches == 3  # one refresh per unknown kid, never a loop


def test_discovery_must_name_the_configured_issuer(
    provider: FakeProvider, client: OidcClient
) -> None:
    provider.metadata_override = {"issuer": "https://evil.example.com"}
    with pytest.raises(OidcError):
        client.authorization_url(state="s", nonce="n", code_challenge="c")


def test_discovery_endpoints_must_be_https(provider: FakeProvider, client: OidcClient) -> None:
    provider.metadata_override = {"token_endpoint": "http://idp.example.com/token"}
    with pytest.raises(OidcError):
        client.authorization_url(state="s", nonce="n", code_challenge="c")


def test_the_issuer_must_be_https() -> None:
    with pytest.raises(OidcError):
        OidcConfig(issuer="http://idp.example.com", client_id="a", client_secret="b",  # noqa: S106
                   scopes="openid", redirect_uri="https://x/cb").check()  # fmt: skip


def test_errors_never_carry_the_client_secret(client: OidcClient, provider: FakeProvider) -> None:
    provider.id_token = "not-a-jwt"  # noqa: S105 - test value
    with pytest.raises(OidcError) as caught:
        client.exchange(code="c", code_verifier="v" * 43, nonce="n-1")
    assert "s3cret" not in str(caught.value)


def test_keys_are_refreshed_after_their_ttl(client: OidcClient, provider: FakeProvider) -> None:
    clock = {"t": float(NOW)}
    client._now = lambda: clock["t"]
    client.validate_id_token(provider.sign(_claims()), nonce="n-1")
    clock["t"] += 3601
    client.validate_id_token(
        provider.sign(_claims(iat=int(clock["t"]), exp=int(clock["t"]) + 60)), nonce="n-1"
    )
    assert provider.jwks_fetches == 2


def test_a_token_without_kid_is_refused_when_several_keys_exist(
    client: OidcClient, provider: FakeProvider
) -> None:
    provider.extra_keys.append(RSAKey.generate_key(2048, parameters={"kid": "k2"}))
    header = base64.urlsafe_b64encode(b'{"alg":"RS256"}').rstrip(b"=").decode()
    token = provider.sign(_claims())
    with pytest.raises(OidcError):
        client.validate_id_token(f"{header}.{token.split('.', 1)[1]}", nonce="n-1")
