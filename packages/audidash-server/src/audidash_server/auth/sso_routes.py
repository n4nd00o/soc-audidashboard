"""``/login/sso`` and its callback: the OpenID Connect sign-in of the dashboard.

``state``, ``nonce`` and the PKCE verifier travel in a short-lived cookie encrypted with a key
of its own; the cookie is deleted on the callback, so a state is used once. MFA for SSO users
is the identity provider's job. Audit entries carry the reason, never a token.
"""

from __future__ import annotations

import hmac
import json
import secrets
from typing import Annotated

from cryptography.fernet import Fernet, InvalidToken
from fastapi import APIRouter, Depends, Request
from sqlalchemy import delete
from sqlalchemy.orm import Session as DbSession
from starlette.responses import RedirectResponse, Response

from audidash_server import audit
from audidash_server.auth import sso
from audidash_server.auth.oidc import OidcClient, OidcError, new_pkce
from audidash_server.auth.ratelimit import LoginRateLimiter
from audidash_server.auth.routes import render
from audidash_server.auth.sessions import (
    SESSION_COOKIE,
    create_session,
    delete_session_by_token,
    set_cookie,
)
from audidash_server.auth.totp import derived_fernet
from audidash_server.db import get_session
from audidash_server.models import ApiToken, Session, User
from audidash_server.proxy import client_ip

router = APIRouter()
Db = Annotated[DbSession, Depends(get_session)]

FLOW_COOKIE = "__Host-audidash_oidc"
FLOW_TTL_S = 600
FAILED = "Não foi possível entrar com a conta corporativa. Tente de novo."
DENIED = "Sua conta corporativa não tem acesso ao AudiDashboard. Fale com o administrador."
UNAVAILABLE = "O provedor de identidade não respondeu. Tente de novo em instantes."
RATE_LIMITED = "Muitas tentativas. Aguarde alguns minutos e tente de novo."


def _oidc(request: Request) -> OidcClient | None:
    client = getattr(request.app.state, "oidc", None)
    return client if isinstance(client, OidcClient) else None


def _fernet(request: Request) -> Fernet:
    key = request.app.state.settings.secret_key.get_secret_value()
    return derived_fernet(key, b"audidash-oidc")


def _drop_flow(response: Response) -> None:
    response.delete_cookie(FLOW_COOKIE, path="/", secure=True, httponly=True, samesite="lax")


def _error(request: Request, message: str, status_code: int) -> Response:
    response = render(request, "sso_error.html", {"error": message}, status_code)
    _drop_flow(response)
    return response


def _failure(request: Request, db: DbSession, reason: str, message: str, code: int) -> Response:
    audit.record(
        db,
        action="login.sso.failure",
        actor_user_id=None,
        actor_device_id=None,
        target="sso",
        details={"reason": reason},
    )
    db.commit()
    return _error(request, message, code)


@router.get("/login/sso")
def sso_start(request: Request) -> Response:
    client = _oidc(request)
    if client is None:
        return Response(status_code=404)
    if _limited(request):
        return _error(request, RATE_LIMITED, 429)
    state, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    verifier, challenge = new_pkce()
    try:
        url = client.authorization_url(state=state, nonce=nonce, code_challenge=challenge)
    except OidcError:
        return _error(request, UNAVAILABLE, 503)
    flow = json.dumps({"state": state, "nonce": nonce, "verifier": verifier}).encode()
    response = RedirectResponse(url, status_code=303)
    response.set_cookie(
        FLOW_COOKIE,
        _fernet(request).encrypt(flow).decode(),
        max_age=FLOW_TTL_S,
        path="/",
        secure=True,
        httponly=True,
        samesite="lax",  # the provider redirects back with a top-level GET
    )
    return response


def _flow(request: Request) -> dict[str, str] | None:
    raw = request.cookies.get(FLOW_COOKIE)
    if not raw:
        return None
    try:
        data = json.loads(_fernet(request).decrypt(raw.encode(), ttl=FLOW_TTL_S))
    except (InvalidToken, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _signed_in(request: Request, db: DbSession, user: User, details: dict[str, object]) -> Response:
    delete_session_by_token(db, request.cookies.get(SESSION_COOKIE))  # rotate
    token, _ = create_session(
        db, user, client_ip(request), user_agent=request.headers.get("user-agent")
    )
    audit.record(
        db,
        action="login.sso.success",
        actor_user_id=user.id,
        actor_device_id=None,
        target=user.username,
        details=details,
    )
    db.commit()
    response = RedirectResponse("/", status_code=303)
    _drop_flow(response)
    set_cookie(response, SESSION_COOKIE, token)
    return response


def _revoke(db: DbSession, user: User) -> None:
    """A known user with no mapped group any more: end what it still holds."""
    db.execute(delete(Session).where(Session.user_id == user.id))
    db.execute(delete(ApiToken).where(ApiToken.user_id == user.id))


def _limited(request: Request) -> bool:
    limiter: LoginRateLimiter = request.app.state.login_limiter
    return not limiter.hit(client_ip(request) or "unknown")


def _same(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


@router.get("/login/sso/callback")
def sso_callback(request: Request, db: Db) -> Response:
    client = _oidc(request)
    if client is None:
        return Response(status_code=404)
    if _limited(request):
        return _error(request, RATE_LIMITED, 429)
    flow = _flow(request)
    params = request.query_params
    if flow is None or not _same(params.get("state", ""), str(flow.get("state", ""))):
        return _error(request, FAILED, 400)  # no audit row: nothing here proves an attempt
    if params.get("error") or not params.get("code"):
        return _failure(request, db, "provider_error", FAILED, 400)
    try:
        claims = client.exchange(
            code=params["code"], code_verifier=str(flow["verifier"]), nonce=str(flow["nonce"])
        )
    except OidcError as exc:
        return _failure(request, db, f"token: {exc}"[:120], FAILED, 400)
    issuer = client.config.issuer
    user = sso.find(db, issuer, str(claims["sub"]))
    role = sso.role_for(claims, request.app.state.settings)
    if role is None:
        if user is not None:
            _revoke(db, user)
        return _failure(request, db, "no_mapped_group", DENIED, 403)
    created = user is None
    role_from = None if user is None else user.role.value
    user = sso.create(db, claims, role, issuer) if user is None else user
    kept = False if created else sso.apply_role(db, user, role)
    if user.disabled:
        db.rollback()
        return _failure(request, db, "disabled", DENIED, 403)
    details: dict[str, object] = {"role": user.role.value, "created": created}
    if role_from is not None and role_from != role.value:
        details.update(role_from=role_from, role_to=role.value, last_admin_kept=kept)
    return _signed_in(request, db, user, details)
