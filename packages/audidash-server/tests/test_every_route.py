"""Every real route of the server, attacked by who may not call it (threat model: privilege).

The table says who may call each route. A route missing from it fails the first test, so nobody can
add one without deciding, and the other tests try the door for real.
"""

import re
from collections.abc import Iterator
from typing import Any

import httpx
import pytest
from audidash_server.models import Role
from conftest import csrf_from
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

ANYONE, SIGNED_IN, ANALYST, ADMIN = "anyone", "signed in", "analyst", "admin"
WHO = {
    # Before signing in. Each has its own proof: a code, a token, a password or the provider.
    "GET /healthz": ANYONE,
    "GET /ca.pem": ANYONE,
    "POST /enroll": ANYONE,
    "GET /setup": ANYONE,
    "POST /setup": ANYONE,
    "GET /privacy": ANYONE,
    "GET /login": ANYONE,
    "POST /login": ANYONE,
    "GET /login/sso": ANYONE,
    "GET /login/sso/callback": ANYONE,
    "GET /totp/setup": ANYONE,
    "POST /totp/setup": ANYONE,
    "POST /api/v1/auth/token": ANYONE,
    # Any account.
    "GET /": SIGNED_IN,
    "POST /logout": SIGNED_IN,
    "GET /confirm": SIGNED_IN,
    "POST /confirm": SIGNED_IN,
    "GET /confirm/sso": SIGNED_IN,
    "GET /account": SIGNED_IN,
    "POST /account/password": SIGNED_IN,
    "POST /account/data": SIGNED_IN,
    "POST /account/notice/dismiss": SIGNED_IN,
    "POST /account/sessions/end-others": SIGNED_IN,
    "POST /account/sessions/{session_id}/end": SIGNED_IN,
    "GET /assets": SIGNED_IN,
    "GET /findings": SIGNED_IN,
    "GET /findings/{finding_id}": SIGNED_IN,
    "GET /runs": SIGNED_IN,
    "GET /plugins": SIGNED_IN,
    "GET /devices": SIGNED_IN,
    "GET /cli-access": SIGNED_IN,
    "POST /cli-access/code": SIGNED_IN,
    "GET /api/v1/assets": SIGNED_IN,
    "GET /api/v1/verified": SIGNED_IN,
    # Who changes data.
    "GET /assets/new": ANALYST,
    "POST /assets": ANALYST,
    "GET /assets/{asset_id}/edit": ANALYST,
    "POST /assets/{asset_id}": ANALYST,
    "POST /assets/{asset_id}/delete": ANALYST,
    "POST /findings/{finding_id}/status": ANALYST,
    "POST /api/v1/assets": ANALYST,
    "POST /api/v1/runs": ANALYST,
    # Who runs the server.
    "GET /alerts": ADMIN,
    "POST /alerts/settings": ADMIN,
    "POST /alerts/channels": ADMIN,
    "POST /alerts/channels/{channel_id}/toggle": ADMIN,
    "POST /alerts/channels/{channel_id}/delete": ADMIN,
    "POST /alerts/channels/{channel_id}/test": ADMIN,
    "GET /audit": ADMIN,
    "POST /audit/verify": ADMIN,
    "POST /devices/tokens": ADMIN,
    "POST /devices/{device_id}/revoke": ADMIN,
    "POST /plugins/verify": ADMIN,
    "POST /plugins/unverify": ADMIN,
    "GET /users": ADMIN,
    "POST /users": ADMIN,
    "POST /users/{user_id}/role": ADMIN,
    "POST /users/{user_id}/disable": ADMIN,
    "POST /users/{user_id}/enable": ADMIN,
    "POST /users/{user_id}/reset": ADMIN,
    "POST /users/{user_id}/remove": ADMIN,
}
API = "/api/v1/"
NOBODY_HAS_THIS_ID = "999999"


def _routes(routes: Any) -> Iterator[str]:
    """`METHOD /path` of every route, descending into included routers."""
    for route in routes:
        if isinstance(route, APIRoute):
            yield from (f"{m} {route.path}" for m in set(route.methods or ()) - {"HEAD"})
        nested = getattr(route, "original_router", None)
        if nested is not None:
            yield from _routes(nested.routes)


def _call(client: TestClient, route: str, headers: dict[str, str]) -> httpx.Response:
    method, path = route.split(" ")
    path = re.sub(r"\{\w+\}", NOBODY_HAS_THIS_ID, path)
    accept = {"Accept": "application/json"}
    response: httpx.Response = client.request(
        method, path, headers=accept | headers, follow_redirects=False
    )
    return response


def _which(*who: str, api: bool) -> list[str]:
    return [r for r, w in WHO.items() if w in who and (API in r) is api]


def _statuses(client: TestClient, routes: list[str], headers: dict[str, str]) -> dict[str, int]:
    assert routes  # an empty list would prove nothing
    return {route: _call(client, route, headers).status_code for route in routes}


@pytest.fixture
def signed_in(app_client: TestClient, make_user: Any, login: Any, frozen_clock: Any) -> Any:
    def _as(role: Role) -> dict[str, str]:
        user = make_user(f"u-{role.value}", role)
        code = user.code(frozen_clock.current)
        assert login(user.username, user.password, code).status_code == 303
        return {"HX-CSRF-Token": csrf_from(app_client.get("/account").text)}

    return _as


def test_every_route_says_who_may_call_it(app_client: TestClient) -> None:
    assert sorted(_routes(app_client.app.routes)) == sorted(WHO)  # type: ignore[attr-defined]


def test_without_signing_in_no_route_answers(app_client: TestClient) -> None:
    for api in (False, True):
        routes = _which(SIGNED_IN, ANALYST, ADMIN, api=api)
        found = _statuses(app_client, routes, {})
        assert found == dict.fromkeys(routes, 401)


@pytest.mark.parametrize(
    ("role", "refused"), [(Role.viewer, (ANALYST, ADMIN)), (Role.analyst, (ADMIN,))]
)
def test_a_lower_role_is_refused_on_every_page(
    app_client: TestClient, signed_in: Any, role: Role, refused: tuple[str, ...]
) -> None:
    routes = _which(*refused, api=False)
    assert _statuses(app_client, routes, signed_in(role)) == dict.fromkeys(routes, 403)


def test_a_viewer_is_refused_on_every_api_route_that_writes(make_api_user: Any) -> None:
    viewer = make_api_user("vera", Role.viewer)
    routes = _which(ANALYST, api=True)
    assert _statuses(viewer.client, routes, viewer.headers) == dict.fromkeys(routes, 403)


@pytest.mark.parametrize(("role", "own"), [(Role.analyst, ANALYST), (Role.admin, ADMIN)])
def test_the_right_role_gets_past_the_door(
    app_client: TestClient, signed_in: Any, role: Role, own: str
) -> None:
    # Without this, a server that refuses everyone would pass the tests above.
    found = _statuses(app_client, _which(own, api=False), signed_in(role))
    assert {r: s for r, s in found.items() if s in {401, 403} or s >= 500} == {}


def test_no_form_works_without_its_token(app_client: TestClient, signed_in: Any) -> None:
    signed_in(Role.admin)
    routes = [r for r in _which(SIGNED_IN, ANALYST, ADMIN, api=False) if r.startswith("POST")]
    assert _statuses(app_client, routes, {}) == dict.fromkeys(routes, 403)
