"""Create the first administrator on a fresh install and print a session cookie (CI DAST only).

    python tools/ci/dast_login.py --url https://localhost:8443 --ca ca.crt --code CODE

Walks /setup (installation code, user, password) and /totp/setup (computes the TOTP code from
the secret shown), then prints ``Cookie: __Host-audidash_session=...`` so the scanner can test
the authenticated pages. Runs against a throwaway CI stack; the password is random per run.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import http.cookiejar
import re
import secrets
import ssl
import struct
import sys
import time
import urllib.parse
import urllib.request

SESSION_COOKIE = "__Host-audidash_session"
USERNAME = "dast-admin"
_CSRF = re.compile(r'name="csrf_token" value="([^"]+)"')


def totp(secret: str, at: float, digits: int = 6, step: int = 30) -> str:
    """RFC 6238 TOTP (SHA-1), the scheme authenticator apps use."""
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", int(at // step)), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(value % 10**digits).zfill(digits)


def _opener(ca: str) -> tuple[urllib.request.OpenerDirector, http.cookiejar.CookieJar]:
    jar = http.cookiejar.CookieJar()
    context = ssl.create_default_context(cafile=ca)
    handlers = [
        urllib.request.HTTPSHandler(context=context),
        urllib.request.HTTPCookieProcessor(jar),
    ]
    return urllib.request.build_opener(*handlers), jar


def _form(opener: urllib.request.OpenerDirector, url: str, data: dict[str, str]) -> str:
    body = urllib.parse.urlencode(data).encode()
    with opener.open(url, data=body, timeout=30) as response:  # noqa: S310  # nosec B310 - https only
        return str(response.read().decode())


def _get(opener: urllib.request.OpenerDirector, url: str) -> str:
    with opener.open(url, timeout=30) as response:  # noqa: S310  # nosec B310 - https only
        return str(response.read().decode())


def _field(page: str, name: str) -> str:
    match = re.search(rf'name="{name}" value="([^"]+)"', page)
    if not match:
        raise SystemExit(f"dast-login: no {name} on the page")
    return match.group(1)


def first_admin(
    opener: urllib.request.OpenerDirector, url: str, install_code: str
) -> tuple[str, str]:
    """Create ``dast-admin`` through /setup and enrol TOTP; return (password, TOTP secret)."""
    password = "Dast-" + secrets.token_urlsafe(24)
    setup = _get(opener, f"{url}/setup")
    form = {"csrf_token": _field(setup, "csrf_token"), "code": install_code,
            "username": USERNAME, "password": password, "confirm": password}  # fmt: skip
    _form(opener, f"{url}/setup", form)
    page = _get(opener, f"{url}/totp/setup")
    secret = re.search(r'class="totp-secret">([A-Z2-7]+)<', page)
    if not secret:
        raise SystemExit("dast-login: no TOTP secret on the page")
    code = totp(secret.group(1), time.time())
    form = {"csrf_token": _field(page, "csrf_token"),
            "setup_token": _field(page, "setup_token"), "code": code}  # fmt: skip
    _form(opener, f"{url}/totp/setup", form)
    require_admin(opener, url)
    return password, secret.group(1)


def require_admin(opener: urllib.request.OpenerDirector, url: str) -> None:
    """A pending (pre-TOTP) or refused session is sent elsewhere."""
    if USERNAME not in _get(opener, f"{url}/users"):
        raise SystemExit("dast-login: this is not a full admin session")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CI-only first admin + session cookie.")
    parser.add_argument("--url", required=True)
    parser.add_argument("--ca", required=True)
    parser.add_argument("--code", required=True, help="installation code from setup-code")
    args = parser.parse_args(argv)
    if not args.url.startswith("https://"):
        raise SystemExit("dast-login: https only")
    opener, jar = _opener(args.ca)
    first_admin(opener, args.url, args.code)
    session = next((c.value for c in jar if c.name == SESSION_COOKIE), None)
    if not session:
        raise SystemExit("dast-login: no session cookie")
    print(f"Cookie: {SESSION_COOKIE}={session}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
