"""Prove that an account survives an upgrade (CI only, throwaway stack).

    python tools/ci/upgrade_check.py before --url URL --ca ca.crt --state state.json --code CODE
    python tools/ci/upgrade_check.py after  --url URL --ca ca.crt --state state.json

``before`` creates the first administrator on the old version and keeps the random password and
TOTP secret in ``state.json``; ``after`` signs in with them on the new one, which only works if the
database, the password hash and the encrypted TOTP secret all came through.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import dast_login as web  # type: ignore[import-not-found]  # a sibling script, not a package


def before(url: str, ca: str, state: Path, code: str) -> None:
    opener, _ = web._opener(ca)
    password, secret = web.first_admin(opener, url, code)
    fd = os.open(state, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        json.dump({"password": password, "secret": secret}, handle)


def after(url: str, ca: str, state: Path) -> None:
    saved = json.loads(state.read_text(encoding="ascii"))
    for attempt in range(2):
        opener, _ = web._opener(ca)
        page = web._get(opener, f"{url}/login")
        form = {"csrf_token": web._field(page, "csrf_token"), "username": web.USERNAME,
                "password": saved["password"],
                "totp": web.totp(saved["secret"], time.time())}  # fmt: skip
        try:
            web._form(opener, f"{url}/login", form)
            break
        except urllib.error.HTTPError as exc:
            if attempt or exc.code != 401:
                raise SystemExit(f"upgrade-check: sign-in refused ({exc.code})") from None
            time.sleep(31)  # the code may be the one enrolment used: each is good once
    web.require_admin(opener, url)
    print("upgrade-check: the old administrator signed in")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CI-only upgrade check.")
    parser.add_argument("step", choices=("before", "after"))
    parser.add_argument("--url", required=True)
    parser.add_argument("--ca", required=True)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--code", default="", help="installation code (before)")
    args = parser.parse_args(argv)
    if not args.url.startswith("https://"):
        raise SystemExit("upgrade-check: https only")
    if args.step == "before":
        before(args.url, args.ca, args.state, args.code)
    else:
        after(args.url, args.ca, args.state)
    return 0


if __name__ == "__main__":
    sys.exit(main())
