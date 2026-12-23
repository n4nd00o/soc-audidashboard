"""A small browser for the lab: cookies, forms, verified TLS, and *.localhost on every system."""

from __future__ import annotations

import html
import re
import socket
import ssl
import time
from collections.abc import Mapping
from typing import Any
from urllib.parse import urljoin

import httpx
import pyotp

# Its own name: cookies ignore ports, so "localhost" would sign people out of a real install.
PANEL = "https://panel.localhost:28443"
IDP = "https://idp.localhost:28444"
MAIL = "http://127.0.0.1:28025"
WEBHOOK = "http://127.0.0.1:28080"

_FORM = re.compile(r'<form[^>]*\baction="([^"]+)"', re.I)
_CSRF = re.compile(r'name="csrf_token" value="([^"]+)"')
_USED_CODES: set[tuple[str, str]] = set()
_real_lookup = socket.getaddrinfo


def _lookup(host: Any, *args: Any, **kwargs: Any) -> Any:
    """Browsers send *.localhost to this machine; Windows and macOS do not do it for programs."""
    name = host.decode() if isinstance(host, bytes) else host
    if isinstance(name, str) and name.endswith(".localhost"):
        host = "127.0.0.1"
    return _real_lookup(host, *args, **kwargs)


def use_lab_names() -> None:
    socket.getaddrinfo = _lookup


def browser(*authorities: str) -> httpx.Client:
    context = ssl.create_default_context()
    for pem in authorities:
        context.load_verify_locations(cadata=pem)
    return httpx.Client(
        verify=context,
        follow_redirects=False,
        timeout=20,
        headers={"Accept": "text/html"},
        trust_env=False,
    )


def follow(client: httpx.Client, response: httpx.Response) -> httpx.Response:
    """Follow redirects by hand, up to the first page."""
    for _ in range(10):
        if "location" not in response.headers:
            return response
        response = client.get(urljoin(str(response.url), response.headers["location"]))
    raise RuntimeError("too many redirects")


def csrf(page: str) -> str:
    match = _CSRF.search(page)
    if match is None:
        raise RuntimeError("the page has no form token")
    return match.group(1)


def form_action(page: str) -> str:
    match = _FORM.search(page)
    if match is None:
        raise RuntimeError("the page has no form")
    return html.unescape(match.group(1))


def code(secret: str) -> str:
    """A code this run has not used yet: each one is accepted once."""
    while True:
        value = pyotp.TOTP(secret).now()
        if (secret, value) not in _USED_CODES:
            _USED_CODES.add((secret, value))
            return value
        time.sleep(1)


def wait_for(url: str, client: httpx.Client, seconds: int = 180) -> None:
    deadline = time.monotonic() + seconds
    while True:
        try:
            if client.get(url).status_code < 500:
                return
        except httpx.HTTPError:
            pass
        if time.monotonic() > deadline:
            raise RuntimeError(f"no answer from {url} after {seconds} s")
        time.sleep(1)


def post(client: httpx.Client, path: str, data: Mapping[str, str], page: str) -> httpx.Response:
    """Send a dashboard form with the token of the page it is on."""
    token = csrf(client.get(f"{PANEL}{page}").text)
    return client.post(f"{PANEL}{path}", data={"csrf_token": token, **data})
