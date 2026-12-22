"""POST /api/v1/auth/token: CLI login over mTLS, yielding a short-lived device-bound token.

Uses the same credential check as the dashboard (`auth.service.authenticate`) plus the shared
per-IP login rate limiter; TOTP is mandatory here (no first-login enrolment over the API).
"""

from __future__ import annotations

import secrets
import uuid
from datetime import datetime, timedelta

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import delete
from sqlalchemy.orm import Session as DbSession

from audidash_server import audit, clock
from audidash_server.api.deps import ClientDevice, Db
from audidash_server.auth import login_codes, service
from audidash_server.auth.ratelimit import LoginRateLimiter
from audidash_server.models import ApiToken
from audidash_server.proxy import client_ip
from audidash_server.services.enrollment import token_sha256
from audidash_server.settings import Settings

router = APIRouter(prefix="/api/v1/auth")

API_TOKEN_TTL = timedelta(minutes=15)


class TokenRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str | None = Field(default=None, max_length=256)
    password: str | None = Field(default=None, max_length=1024)
    totp: str | None = Field(default=None, max_length=16)
    # SSO users (no password): a one-time code from the dashboard's "Acesso pela CLI" page.
    login_code: str | None = Field(default=None, max_length=login_codes.MAX_INPUT)

    @model_validator(mode="after")
    def _one_kind(self) -> TokenRequest:
        password_fields = (self.username, self.password, self.totp)
        has_code = self.login_code is not None
        has_password = all(field is not None for field in password_fields)
        partial = any(field is not None for field in password_fields)
        if has_code == has_password or (has_code and partial):
            raise ValueError("send either username, password and totp, or a login_code")
        return self


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"  # noqa: S105 - OAuth token type, not a secret
    expires_at: datetime


@router.post("/token")
def issue_token(
    body: TokenRequest, request: Request, db: Db, device: ClientDevice
) -> TokenResponse:
    limiter: LoginRateLimiter = request.app.state.login_limiter
    if not limiter.hit(client_ip(request) or "unknown"):
        raise HTTPException(status_code=429, detail="too many login attempts")
    settings: Settings = request.app.state.settings
    if body.login_code is not None:
        return _from_code(db, body.login_code, device.id)
    result = service.authenticate(
        db,
        username=body.username or "",
        password=body.password or "",
        totp_code=body.totp or "",
        secret_key=settings.secret_key.get_secret_value(),
        actor_device_id=device.id,
        require_totp=True,
        ip=client_ip(request),
    )
    if result.outcome is service.LoginOutcome.totp_not_enrolled:
        raise HTTPException(
            status_code=403, detail="complete TOTP enrolment in the dashboard first"
        )
    if result.outcome is service.LoginOutcome.password_expired:
        raise HTTPException(
            status_code=403, detail="the temporary password expired; ask an administrator"
        )
    if result.outcome is service.LoginOutcome.password_change_required:
        raise HTTPException(
            status_code=403, detail="change the temporary password in the dashboard first"
        )
    if result.outcome is not service.LoginOutcome.ok or result.user is None:
        raise HTTPException(
            status_code=401, detail="invalid credentials", headers={"WWW-Authenticate": "Bearer"}
        )
    return _grant(db, result.user.id, device.id)


def _unauthorized() -> HTTPException:
    return HTTPException(
        status_code=401, detail="invalid credentials", headers={"WWW-Authenticate": "Bearer"}
    )


def _from_code(db: DbSession, code: str, device_id: uuid.UUID) -> TokenResponse:
    user = login_codes.redeem(db, code)
    if user is not None and user.must_change_password:
        user = None
    action = "login.code.success" if user is not None else "login.code.failure"
    audit.record(
        db,
        action=action,
        actor_user_id=user.id if user else None,
        actor_device_id=device_id,
        target="login_code",
        details={},
    )
    if user is None:
        db.commit()
        raise _unauthorized()
    return _grant(db, user.id, device_id)


def _grant(db: DbSession, user_id: uuid.UUID, device_id: uuid.UUID) -> TokenResponse:
    now = clock.now()
    db.execute(delete(ApiToken).where(ApiToken.expires_at <= now))  # housekeeping
    token = secrets.token_urlsafe(32)
    expires_at = now + API_TOKEN_TTL
    db.add(
        ApiToken(
            token_sha256=token_sha256(token),
            user_id=user_id,
            device_id=device_id,
            expires_at=expires_at,
        )
    )
    db.commit()
    return TokenResponse(access_token=token, expires_at=expires_at)
