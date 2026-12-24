"""Critical actions need a second factor proven in the last few minutes, not only a session.

A stolen session cookie alone cannot create, change or reset an account, enrol or revoke a computer,
approve a plugin, issue a CLI code or silence the alerts.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import timedelta
from typing import Annotated
from urllib.parse import quote

from fastapi import Depends, Request
from fastapi.responses import JSONResponse, RedirectResponse
from starlette.responses import Response

from audidash_server import clock
from audidash_server.auth.sessions import current_session
from audidash_server.models import Session

CONFIRM_URL = "/confirm"
CONFIRM_TTL = timedelta(minutes=5)
# The only pages /confirm returns to: a fixed list cannot become an open redirect.
RETURN_PAGES = frozenset({"/users", "/devices", "/cli-access", "/alerts", "/plugins", "/account"})


class ConfirmationRequired(Exception):
    """The session is valid, but its second factor was proven too long ago."""

    def __init__(self, page: str) -> None:
        super().__init__(page)
        self.page = page


def return_page(raw: str) -> str:
    """Our own constant that equals `raw`, or the home page; the text received is never returned."""
    return next((page for page in RETURN_PAGES if page == raw), "/")


def confirm_url(page: str) -> str:
    return f"{CONFIRM_URL}?next={quote(return_page(page))}"


def is_recent(sess: Session) -> bool:
    if sess.confirmed_at is None:
        return False
    return clock.now() - sess.confirmed_at <= CONFIRM_TTL


def recent_confirmation(page: str) -> Callable[[Session], None]:
    """Route dependency: refuse the action until the second factor is proven again."""

    def check(sess: Annotated[Session, Depends(current_session)]) -> None:
        if not is_recent(sess):
            raise ConfirmationRequired(page)

    return check


async def confirmation_handler(request: Request, exc: Exception) -> Response:
    url = confirm_url(exc.page if isinstance(exc, ConfirmationRequired) else "/")
    if request.headers.get("HX-Request"):
        return Response(status_code=403, headers={"HX-Redirect": url})
    if "text/html" in request.headers.get("accept", ""):
        return RedirectResponse(url, status_code=303)
    return JSONResponse({"detail": "confirmation required"}, status_code=403)
