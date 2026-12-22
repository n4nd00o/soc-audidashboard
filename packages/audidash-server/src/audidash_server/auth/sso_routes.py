"""``/login/sso`` and its callback: the OpenID Connect sign-in of the dashboard.

``state``, ``nonce`` and the PKCE verifier travel in a short-lived cookie encrypted with a key
of its own; the cookie is deleted on the callback, so a state is used once. MFA for SSO users
is the identity provider's job. Audit entries carry the reason, never a token.
"""

from __future__ import annotations

import hmac
import json
import secrets
import uuid
from datetime import datetime
from typing import Annotated, Any

from cryptography.fernet import Fernet, InvalidToken
from fastapi import APIRouter, Depends, Request
from sqlalchemy import delete
from sqlalchemy.orm import Session as DbSession
from starlette.responses import RedirectResponse, Response

from audidash_server import audit, clock
from audidash_server.auth import sso
from audidash_server.auth.notices import record_sign_in
from audidash_server.auth.oidc import OidcClient, OidcError, new_pkce
from audidash_server.auth.ratelimit import LoginRateLimiter
from audidash_server.auth.routes import render
from audidash_server.auth.sessions import (
    SESSION_COOKIE,
    create_session,
    current_session,
    delete_session_by_token,
    set_cookie,
)
from audidash_server.auth.stepup import CONFIRM_TTL, return_page
from audidash_server.auth.totp import derived_fernet
from audidash_server.db import get_session
from audidash_server.models import ApiToken, Session, User
from audidash_server.proxy import client_ip
from audidash_server.settings import Settings

router = APIRouter()
Db = Annotated[DbSession, Depends(get_session)]

FLOW_COOKIE = "__Host-audidash_oidc"
FLOW_TTL_S = 600
FAILED = "Não foi possível entrar com a conta corporativa. Tente de novo."
DENIED = "Sua conta corporativa não tem acesso ao AudiDashboard. Fale com o administrador."
NO_SECOND_FACTOR = (
    "O provedor não confirmou o segundo fator. Entre com a verificação em duas etapas ou fale "
    "com o administrador."
)
NOT_CONFIRMED = (
    "O provedor não confirmou um login recente desta mesma conta. Tente de novo ou fale com o "
    "administrador."
)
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


def _begin(request: Request, extra: dict[str, str]) -> Response:
    """Send the browser to the provider; `extra` travels in the encrypted flow cookie."""
    client = _oidc(request)
    if client is None:
        return Response(status_code=404)
    if _limited(request):
        return _error(request, RATE_LIMITED, 429)
    state, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    verifier, challenge = new_pkce()
    try:
        url = client.authorization_url(
            state=state,
            nonce=nonce,
            code_challenge=challenge,
            sign_in_again="session" in extra,
            acr_values=" ".join(sso.accepted_acr(request.app.state.settings)),
        )
    except OidcError:
        return _error(request, UNAVAILABLE, 503)
    flow = json.dumps({"state": state, "nonce": nonce, "verifier": verifier, **extra}).encode()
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


@router.get("/login/sso")
def sso_start(request: Request) -> Response:
    return _begin(request, {})


@router.get("/confirm/sso")
def sso_confirm(request: Request, sess: Annotated[Session, Depends(current_session)]) -> Response:
    """Prove who is using this session: a new sign-in at the provider (auth/stepup.py)."""
    page = return_page(request.query_params.get("next", ""))
    return _begin(request, {"session": str(sess.id), "next": page})


def _flow(request: Request) -> dict[str, str] | None:
    raw = request.cookies.get(FLOW_COOKIE)
    if not raw:
        return None
    try:
        data = json.loads(_fernet(request).decrypt(raw.encode(), ttl=FLOW_TTL_S))
    except (InvalidToken, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _confirmation_problem(
    old: Session | None, user: User | None, confirmed_at: datetime | None
) -> str | None:
    """Why this new sign-in does not confirm the session that asked for it."""
    if old is None or user is None or old.user_id != user.id:
        return "another_account"
    if confirmed_at is None or clock.now() - confirmed_at > CONFIRM_TTL:
        return "not_recent"
    return None


def _signed_in(
    request: Request,
    db: DbSession,
    user: User,
    details: dict[str, object],
    *,
    confirmed_at: datetime | None,
    old: Session | None,
    page: str,
) -> Response:
    ip = client_ip(request)
    delete_session_by_token(db, request.cookies.get(SESSION_COOKIE))  # rotate
    token, row = create_session(
        db, user, ip, user_agent=request.headers.get("user-agent"), confirmed_at=confirmed_at
    )
    if old is None:
        record_sign_in(db, user, row, ip)
    else:  # the provider's redirect is cross-site: the strict session cookie did not come
        row.notice = old.notice
        audit.record(
            db,
            action="identity.confirm",
            actor_user_id=user.id,
            actor_device_id=None,
            target=user.username,
            details={"ip": ip or "unknown", "via": "sso"},
        )
        db.execute(delete(Session).where(Session.id == old.id))
    audit.record(
        db,
        action="login.sso.success",
        actor_user_id=user.id,
        actor_device_id=None,
        target=user.username,
        details=details,
    )
    db.commit()
    response = RedirectResponse(page, status_code=303)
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
    return _accept(request, db, client.config.issuer, claims, flow)


def _accept(
    request: Request, db: DbSession, issuer: str, claims: dict[str, Any], flow: dict[str, str]
) -> Response:
    """Apply our own rules to a valid ID token: second factor, confirmation, groups."""
    settings: Settings = request.app.state.settings
    proven = sso.second_factor(claims, settings)
    if settings.oidc_require_mfa and not proven:
        return _failure(request, db, "no_second_factor", NO_SECOND_FACTOR, 403)
    user = sso.find(db, issuer, str(claims["sub"]))
    confirmed_at = sso.signed_in_at(claims, clock.now())
    old = db.get(Session, uuid.UUID(flow["session"])) if "session" in flow else None
    if "session" in flow:
        problem = _confirmation_problem(old, user, confirmed_at)
        if problem is not None:
            return _failure(request, db, problem, NOT_CONFIRMED, 403)
    role = sso.role_for(claims, settings)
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
    details: dict[str, object] = {
        "role": user.role.value,
        "created": created,
        "second_factor": "confirmed" if proven else "not_confirmed",
    }
    if role_from is not None and role_from != role.value:
        details.update(role_from=role_from, role_to=role.value, last_admin_kept=kept)
    page = return_page(flow.get("next", ""))
    return _signed_in(request, db, user, details, confirmed_at=confirmed_at, old=old, page=page)
