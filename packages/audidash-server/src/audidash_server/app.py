"""FastAPI application factory."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import jinja2
from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.types import ASGIApp

from audidash_server import __version__
from audidash_server.alerts.deliver import AlertWorker
from audidash_server.api.assets import router as assets_router
from audidash_server.api.auth_token import router as auth_token_router
from audidash_server.api.enroll import router as enroll_router
from audidash_server.api.errors import validation_error_handler
from audidash_server.api.ingest import router as ingest_router
from audidash_server.api.verified import router as verified_router
from audidash_server.auth.denied import denied_limiter, view_limiter
from audidash_server.auth.oidc import OidcClient, OidcConfig, OidcError
from audidash_server.auth.passwords import dummy_hash
from audidash_server.auth.ratelimit import LoginRateLimiter
from audidash_server.auth.routes import router as auth_router
from audidash_server.auth.sessions import (
    NotAuthenticated,
    PasswordChangeRequired,
    not_authenticated_handler,
    password_change_handler,
)
from audidash_server.auth.sso_routes import router as sso_router
from audidash_server.auth.stepup import ConfirmationRequired, confirmation_handler
from audidash_server.body_limit import BodyLimitMiddleware
from audidash_server.db import init_db, make_sessionmaker, open_engine
from audidash_server.security_headers import SecurityHeadersMiddleware
from audidash_server.services import key_rotation, maintenance, watch
from audidash_server.settings import Settings
from audidash_server.web.routes_account import router as web_account_router
from audidash_server.web.routes_alerts import router as web_alerts_router
from audidash_server.web.routes_assets import router as web_assets_router
from audidash_server.web.routes_audit import router as web_audit_router
from audidash_server.web.routes_cli_access import router as web_cli_access_router
from audidash_server.web.routes_confirm import router as web_confirm_router
from audidash_server.web.routes_devices import router as web_devices_router
from audidash_server.web.routes_findings import router as web_findings_router
from audidash_server.web.routes_overview import router as overview_router
from audidash_server.web.routes_plugins import router as web_plugins_router
from audidash_server.web.routes_privacy import router as web_privacy_router
from audidash_server.web.routes_runs import router as web_runs_router
from audidash_server.web.routes_setup import router as web_setup_router
from audidash_server.web.routes_users import router as web_users_router

PACKAGE_DIR = Path(__file__).parent
STATIC_DIR = PACKAGE_DIR / "static"
TEMPLATES_DIR = PACKAGE_DIR / "templates"

logger = logging.getLogger(__name__)


class _OutermostHeadersFastAPI(FastAPI):
    """FastAPI whose security-headers layer wraps ServerErrorMiddleware too (covers 500s)."""

    def build_middleware_stack(self) -> ASGIApp:
        return SecurityHeadersMiddleware(super().build_middleware_stack())


@asynccontextmanager
async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Run the background workers while serving; on shutdown stop it and close the pool."""
    settings: Settings = app.state.settings
    workers: list[AlertWorker] = []
    if settings.alerts_poll_seconds > 0:
        maker, pause = app.state.sessionmaker, settings.alerts_poll_seconds
        workers.append(AlertWorker(maker, settings, interval_s=pause))
        workers.append(
            AlertWorker(
                maker, settings, interval_s=watch.POLL_SECONDS, run=watch.run_once, name="watch"
            )
        )
    for worker in workers:
        worker.start()
    app.state.alert_worker = workers[0] if workers else None
    cleaner = AlertWorker(
        app.state.sessionmaker,
        settings,
        interval_s=maintenance.POLL_SECONDS,
        run=maintenance.run_once,
        name="maintenance",
    )
    cleaner.start()
    app.state.maintenance_worker = cleaner
    try:
        yield
    finally:
        for worker in workers:
            await asyncio.to_thread(worker.stop)  # never block the event loop on the join
        await asyncio.to_thread(cleaner.stop)
        if app.state.oidc is not None:
            app.state.oidc.close()
        app.state.engine.dispose()


def _oidc_client(settings: Settings) -> OidcClient | None:
    """The OpenID Connect client when SSO is configured (no network call here)."""
    if not settings.sso_enabled:
        return None
    if not settings.public_dashboard_url:
        raise ValueError("SSO needs AUDIDASH_PUBLIC_DASHBOARD_URL (the redirect URI's base)")
    groups = (settings.oidc_admin_groups, settings.oidc_analyst_groups, settings.oidc_viewer_groups)
    if not any(group.strip() for group in groups):
        raise ValueError(
            "SSO needs at least one AUDIDASH_OIDC_*_GROUPS mapping (no group, no access)"
        )
    if not settings.oidc_require_mfa:
        logger.warning("SSO sign-ins are accepted without proof of a second factor")
    config = OidcConfig(
        issuer=settings.oidc_issuer,
        client_id=settings.oidc_client_id,
        client_secret=settings.oidc_client_secret.get_secret_value(),
        scopes=settings.oidc_scopes,
        redirect_uri=f"{settings.public_dashboard_url}/login/sso/callback",
    )
    try:
        return OidcClient(config)
    except OidcError as exc:
        raise ValueError(f"invalid SSO configuration: {exc}") from None


def create_app(settings: Settings) -> FastAPI:
    settings = key_rotation.in_use(settings)
    docs = settings.dev_mode
    if not settings.dev_mode:
        settings.validate_for_production()
    app = _OutermostHeadersFastAPI(
        lifespan=_lifespan,
        title="SOC AudiDashboard",
        version=__version__,
        docs_url="/docs" if docs else None,
        redoc_url="/redoc" if docs else None,
        openapi_url="/openapi.json" if docs else None,
    )
    app.add_middleware(BodyLimitMiddleware)
    app.state.settings = settings
    engine = open_engine(settings)
    if settings.dev_mode and settings.database_url.startswith("sqlite"):
        init_db(engine)  # dev convenience; production schema comes from Alembic only
    app.state.engine = engine
    app.state.sessionmaker = make_sessionmaker(engine)
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(TEMPLATES_DIR), autoescape=True, enable_async=False
    )
    app.state.templates = Jinja2Templates(env=env)
    app.state.login_limiter = LoginRateLimiter()
    app.state.denied_limiter = denied_limiter()
    app.state.view_limiter = view_limiter()
    app.state.oidc = _oidc_client(settings)
    dummy_hash()  # precompute so the first unknown-user login is not measurably slower
    app.add_exception_handler(NotAuthenticated, not_authenticated_handler)
    app.add_exception_handler(PasswordChangeRequired, password_change_handler)
    app.add_exception_handler(ConfirmationRequired, confirmation_handler)
    app.add_exception_handler(RequestValidationError, validation_error_handler)
    app.include_router(auth_router)
    app.include_router(sso_router)
    app.include_router(web_setup_router)
    app.include_router(web_privacy_router)
    app.include_router(overview_router)
    app.include_router(web_assets_router)
    app.include_router(web_findings_router)
    app.include_router(web_runs_router)
    app.include_router(web_plugins_router)
    app.include_router(web_devices_router)
    app.include_router(web_users_router)
    app.include_router(web_alerts_router)
    app.include_router(web_cli_access_router)
    app.include_router(web_account_router)
    app.include_router(web_confirm_router)
    app.include_router(web_audit_router)
    app.include_router(enroll_router)
    app.include_router(auth_token_router)
    app.include_router(assets_router)
    app.include_router(ingest_router)
    app.include_router(verified_router)

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    return app
