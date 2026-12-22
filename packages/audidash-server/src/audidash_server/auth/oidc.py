"""OpenID Connect client: discovery, PKCE, the code exchange and strict ID token validation.

The ID token's signature is checked against the provider's JWKS (RS256 or ES256 only, never
``none`` or an HMAC), and every claim this server relies on is checked here: ``iss``, ``aud``
(and ``azp`` with several audiences), ``sub``, ``nonce``, ``exp``, ``iat`` and ``nbf``, with a
two-minute clock tolerance. An unknown ``kid`` refreshes the keys once (key rotation). Errors
never carry the client secret or a token.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode, urlsplit

import httpx
from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwk import KeySet

ALGORITHMS = ("RS256", "ES256")
LEEWAY_S = 120
CACHE_TTL_S = 3600  # discovery and keys are re-read at least this often
TIMEOUT_S = 10.0
_ENDPOINTS = ("authorization_endpoint", "token_endpoint", "jwks_uri")


class OidcError(RuntimeError):
    """The provider's answer cannot be trusted (the message never holds a secret)."""


def _https(url: str) -> bool:
    parts = urlsplit(url)
    return parts.scheme == "https" and bool(parts.hostname) and not parts.username


@dataclass(frozen=True)
class OidcConfig:
    issuer: str
    client_id: str
    client_secret: str
    scopes: str
    redirect_uri: str

    def check(self) -> None:
        if not _https(self.issuer) or urlsplit(self.issuer).query:
            raise OidcError("the OIDC issuer must be an https:// URL")
        if not self.client_id or not self.client_secret:
            raise OidcError("the OIDC client id and secret are required")
        if not _https(self.redirect_uri):
            raise OidcError("the OIDC redirect URI must be https (AUDIDASH_PUBLIC_DASHBOARD_URL)")
        if "openid" not in self.scopes.split():
            raise OidcError("the OIDC scopes must include openid")


def new_pkce() -> tuple[str, str]:
    """``(code_verifier, code_challenge)`` for the S256 method."""
    verifier = secrets.token_urlsafe(64)[:96]
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _header(token: str) -> dict[str, Any]:
    try:
        segment = token.split(".", 1)[0]
        raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        header = json.loads(raw)
    except (ValueError, IndexError) as exc:
        raise OidcError("the ID token is malformed") from exc
    if not isinstance(header, dict):
        raise OidcError("the ID token is malformed")
    return header


class OidcClient:
    """One configured provider; metadata and keys are cached for the process."""

    def __init__(
        self,
        config: OidcConfig,
        *,
        http: httpx.Client | None = None,
        now: Callable[[], float] = time.time,
    ) -> None:
        config.check()
        self.config = config
        self._http = http or httpx.Client(timeout=TIMEOUT_S, follow_redirects=False)
        self._now = now
        self._metadata: dict[str, Any] | None = None
        self._metadata_at = 0.0
        self._keys: KeySet | None = None
        self._keys_at = 0.0

    def close(self) -> None:
        self._http.close()

    def _get_json(self, url: str) -> dict[str, Any]:
        try:
            response = self._http.get(url, timeout=TIMEOUT_S)
            response.raise_for_status()
            data = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise OidcError(f"cannot read {urlsplit(url).hostname}") from exc
        if not isinstance(data, dict):
            raise OidcError("unexpected answer from the identity provider")
        return data

    def metadata(self) -> dict[str, Any]:
        if self._metadata is None or self._now() - self._metadata_at > CACHE_TTL_S:
            issuer = self.config.issuer.rstrip("/")
            data = self._get_json(f"{issuer}/.well-known/openid-configuration")
            if str(data.get("issuer", "")).rstrip("/") != issuer:
                raise OidcError("the provider names another issuer")
            if not all(_https(str(data.get(name, ""))) for name in _ENDPOINTS):
                raise OidcError("the provider's endpoints must be https")
            self._metadata, self._metadata_at = data, self._now()
        return self._metadata

    def _key_set(self, *, refresh: bool = False) -> KeySet:
        if self._keys is None or refresh or self._now() - self._keys_at > CACHE_TTL_S:
            data = self._get_json(str(self.metadata()["jwks_uri"]))
            try:
                self._keys = KeySet.import_key_set(data)  # type: ignore[arg-type]
                self._keys_at = self._now()
            except (JoseError, ValueError, TypeError) as exc:
                raise OidcError("the provider's keys are invalid") from exc
        return self._keys

    def authorization_url(
        self,
        *,
        state: str,
        nonce: str,
        code_challenge: str,
        sign_in_again: bool = False,
        acr_values: str = "",
    ) -> str:
        query = {
            "response_type": "code",
            "client_id": self.config.client_id,
            "redirect_uri": self.config.redirect_uri,
            "scope": self.config.scopes,
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
        if sign_in_again:  # max_age also makes the provider send `auth_time`
            query |= {"prompt": "login", "max_age": "0"}
        if acr_values:
            query["acr_values"] = acr_values
        return f"{self.metadata()['authorization_endpoint']}?{urlencode(query)}"

    def exchange(self, *, code: str, code_verifier: str, nonce: str) -> dict[str, Any]:
        """Trade the authorization code for an ID token and return its validated claims."""
        form = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.config.redirect_uri,
            "client_id": self.config.client_id,
            "client_secret": self.config.client_secret,
            "code_verifier": code_verifier,
        }
        endpoint = str(self.metadata()["token_endpoint"])
        try:
            response = self._http.post(endpoint, data=form, timeout=TIMEOUT_S)
            response.raise_for_status()
            token = response.json().get("id_token")
        except (httpx.HTTPError, ValueError, AttributeError) as exc:
            raise OidcError("the token request failed") from exc
        if not isinstance(token, str):
            raise OidcError("the provider returned no ID token")
        return self.validate_id_token(token, nonce=nonce)

    def _decode(self, token: str) -> dict[str, Any]:
        header = _header(token)
        if header.get("alg") not in ALGORITHMS:
            raise OidcError("the ID token uses a refused algorithm")
        kid = header.get("kid")
        keys = self._key_set()
        if kid is None and len(keys.keys) > 1:
            raise OidcError("the ID token names no key")
        if kid is not None and not any(k.kid == kid for k in keys.keys):
            keys = self._key_set(refresh=True)  # rotation: refresh once, never loop
        try:
            decoded = jwt.decode(token, keys, algorithms=list(ALGORITHMS))
        except (JoseError, ValueError) as exc:
            raise OidcError("the ID token signature is invalid") from exc
        return dict(decoded.claims)

    def validate_id_token(self, token: str, *, nonce: str) -> dict[str, Any]:
        claims = self._decode(token)
        _check_claims(claims, self.config, nonce=nonce, now=self._now())
        return claims


def _number(claims: dict[str, Any], name: str) -> float:
    value = claims.get(name)
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise OidcError(f"the ID token has no valid {name}")
    return float(value)


def _check_claims(claims: dict[str, Any], config: OidcConfig, *, nonce: str, now: float) -> None:
    if str(claims.get("iss", "")).rstrip("/") != config.issuer.rstrip("/"):
        raise OidcError("the ID token comes from another issuer")
    audience = claims.get("aud")
    audiences = [audience] if isinstance(audience, str) else audience
    if not isinstance(audiences, list) or config.client_id not in audiences:
        raise OidcError("the ID token is for another client")
    azp = claims.get("azp")
    if (len(audiences) > 1 or azp is not None) and azp != config.client_id:
        raise OidcError("the ID token is for another client")
    if not isinstance(claims.get("sub"), str) or not claims["sub"]:
        raise OidcError("the ID token has no subject")
    token_nonce = claims.get("nonce")
    if not isinstance(token_nonce, str) or not hmac.compare_digest(token_nonce, nonce):
        raise OidcError("the ID token nonce does not match")
    if _number(claims, "exp") <= now - LEEWAY_S:
        raise OidcError("the ID token has expired")
    if _number(claims, "iat") > now + LEEWAY_S:
        raise OidcError("the ID token was issued in the future")
    if "nbf" in claims and _number(claims, "nbf") > now + LEEWAY_S:
        raise OidcError("the ID token is not valid yet")
