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
from sqlalchemy.orm import Session as DbSession
from starlette.responses import RedirectResponse, Response

from audidash_server import audit
from audidash_server.auth import sso
from audidash_server.auth.oidc import OidcClient, OidcError, new_pkce
from audidash_server.auth.routes import render
from audidash_server.auth.sessions import (
    SESSION_COOKIE,
    create_session,
    delete_session_by_token,
    set_cookie,
)
from audidash_server.auth.totp import derived_fernet
from audidash_server.db import get_session
from audidash_server.models import Role, User
from audidash_server.proxy import client_ip

router = APIRouter()
Db = Annotated[DbSession, Depends(get_session)]

FLOW_COOKIE = "__Host-audidash_oidc"
FLOW_TTL_S = 600
FAILED = "Não foi possível entrar com a conta corporativa. Tente de novo."
DENIED = "Sua conta corporativa não tem acesso ao AudiDashboard. Fale com o administrador."
UNAVAILABLE = "O provedor de identidade não respondeu. Tente de novo em instantes."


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


def _signed_in(request: Request, db: DbSession, user: User, role: Role, created: bool) -> Response:
    delete_session_by_token(db, request.cookies.get(SESSION_COOKIE))  # rotate
    token, _ = create_session(db, user, client_ip(request))
    audit.record(
        db,
        action="login.sso.success",
        actor_user_id=user.id,
        actor_device_id=None,
        target=user.username,
        details={"role": role.value, "created": created},
    )
    db.commit()
    response = RedirectResponse("/", status_code=303)
    _drop_flow(response)
    set_cookie(response, SESSION_COOKIE, token)
    return response


@router.get("/login/sso/callback")
def sso_callback(request: Request, db: Db) -> Response:
    client = _oidc(request)
    if client is None:
        return Response(status_code=404)
    flow = _flow(request)
    params = request.query_params
    if flow is None or not hmac.compare_digest(params.get("state", ""), str(flow.get("state", ""))):
        return _failure(request, db, "state", FAILED, 400)
    if params.get("error") or not params.get("code"):
        return _failure(request, db, "provider_error", FAILED, 400)
    try:
        claims = client.exchange(
            code=params["code"], code_verifier=str(flow["verifier"]), nonce=str(flow["nonce"])
        )
    except OidcError as exc:
        return _failure(request, db, f"token: {exc}"[:120], FAILED, 400)
    role = sso.role_for(claims, request.app.state.settings)
    if role is None:
        return _failure(request, db, "no_mapped_group", DENIED, 403)
    user, created = sso.find_or_create(db, claims, role, client.config.issuer)
    if user.disabled:
        db.rollback()
        return _failure(request, db, "disabled", DENIED, 403)
    db.flush()
    return _signed_in(request, db, user, role, created)
