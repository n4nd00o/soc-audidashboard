"""What `lab check` proves, one function per claim, with the real services in between."""

from __future__ import annotations

import functools
import re
import secrets
import sys
import time
from collections.abc import Callable
from urllib.parse import parse_qs, urlsplit

import httpx

from lab import web
from lab.state import HOME, STATE, Lab, Person

sys.path.insert(0, str(HOME.parent / "tools" / "ci"))
ADMIN = "dast-admin"  # the name tools/ci/dast_login.py gives the first administrator


class Failed(Exception):
    """A check that did not see what it should."""


class TooManyAttempts(Exception):
    """The dashboard's own limit of sign-ins per address: a protection, not a failure."""


def _limit(response: httpx.Response) -> None:
    if response.status_code == 429:
        raise TooManyAttempts


def _expect(condition: object, message: str) -> None:
    if not condition:
        raise Failed(message)


def client() -> httpx.Client:
    pems = [(STATE / "tls" / "ca.pem"), (STATE / "panel-ca.pem")]
    http = web.browser(*(p.read_text(encoding="ascii") for p in pems if p.is_file()))
    http.event_hooks = {"response": [_limit]}
    return http


def sign_in_at_the_provider(http: httpx.Client, start: str, person: Person) -> httpx.Response:
    """From the dashboard to Keycloak and back; the page the dashboard answers with."""
    page = web.follow(http, http.get(f"{web.PANEL}{start}"))
    for _ in range(4):
        if urlsplit(str(page.url)).hostname != "idp.localhost":
            return page
        fields = set(re.findall(r'name="(username|password|otp)"', page.text))
        _expect(fields, f"Keycloak mostrou uma página inesperada para {person.username}")
        data = {"username": person.username, "password": person.password}
        if "otp" in fields:
            data["otp"] = web.code(person.totp_secret)
        sent = {k: v for k, v in data.items() if k in fields}
        page = web.follow(http, http.post(web.form_action(page.text), data=sent))
    raise Failed(f"o login de {person.username} não terminou")


@functools.cache
def _admin_session(password: str, totp_secret: str) -> httpx.Client:
    """One sign-in for every check that needs the administrator."""
    http = client()
    for _ in range(2):  # `up`, or a person, may have just used the current code: the next one works
        page = http.get(f"{web.PANEL}/login").text
        data = {"csrf_token": web.csrf(page), "username": ADMIN, "password": password,
                "totp": web.code(totp_secret)}  # fmt: skip
        answer = http.post(f"{web.PANEL}/login", data=data)
        if answer.status_code == 303:
            return http
    raise Failed(f"o administrador local não entrou ({answer.status_code})")


def local_admin(lab: Lab) -> httpx.Client:
    return _admin_session(lab.admin_password, lab.admin_totp_secret)


def check_local_login(lab: Lab) -> None:
    _expect(ADMIN in local_admin(lab).get(f"{web.PANEL}/users").text, "a lista não abriu")


def check_sso_admin(lab: Lab) -> None:
    http = client()
    sign_in_at_the_provider(http, "/login/sso", lab.person("ana"))
    users = http.get(f"{web.PANEL}/users")
    _expect(users.status_code == 200 and "ana@lab.test" in users.text, "ana não é administradora")


def check_sso_analyst(lab: Lab) -> None:
    http = client()
    sign_in_at_the_provider(http, "/login/sso", lab.person("bruno"))
    _expect(http.get(f"{web.PANEL}/findings").status_code == 200, "bruno não entrou")
    _expect(http.get(f"{web.PANEL}/users").status_code == 403, "bruno viu a página de usuários")


def check_no_group(lab: Lab) -> None:
    page = sign_in_at_the_provider(client(), "/login/sso", lab.person("carla"))
    _expect(page.status_code == 403 and "não tem acesso" in page.text, "carla não foi recusada")


def check_no_second_factor(lab: Lab) -> None:
    page = sign_in_at_the_provider(client(), "/login/sso", lab.person("davi"))
    _expect(page.status_code == 403 and "segundo fator" in page.text, "davi não foi recusado")


def check_sso_confirmation(lab: Lab) -> None:
    """The provider must ask for both factors again, although the browser is signed in to it."""
    http, ana = client(), lab.person("ana")
    sign_in_at_the_provider(http, "/login/sso", ana)
    start = http.get(f"{web.PANEL}/confirm/sso?next=/cli-access")
    asked = parse_qs(urlsplit(start.headers.get("location", "")).query)
    _expect(asked.get("prompt") == ["login"], "o painel não pediu um login novo")
    page = sign_in_at_the_provider(http, "/confirm/sso?next=/cli-access", ana)
    _expect(urlsplit(str(page.url)).path == "/cli-access", "a confirmação não voltou à página")
    answer = web.post(http, "/cli-access/code", {}, "/cli-access")
    _expect(answer.status_code == 200 and "data-login-code" in answer.text, "sem código da CLI")


def _try_channel(lab: Lab, kind: str, target: str, arrived: Callable[[str], bool]) -> None:
    http, name = local_admin(lab), f"lab-{kind}-{secrets.token_hex(3)}"
    data = {"name": name, "kind": kind, "target": target}
    added = web.post(http, "/alerts/channels", data, "/alerts")
    _expect(added.status_code == 303, f"o canal {kind} não foi aceito ({added.status_code})")
    listed = http.get(f"{web.PANEL}/alerts").text
    row = listed[listed.index(name) :]
    match = re.search(r"/alerts/channels/([0-9a-f-]{36})/test", row)
    _expect(match, "o canal não apareceu na lista")
    channel = match.group(1) if match else ""
    try:
        web.post(http, f"/alerts/channels/{channel}/test", {}, "/alerts")
        deadline = time.monotonic() + 60
        while not arrived(name):
            _expect(time.monotonic() < deadline, f"o alerta por {kind} não chegou em 60 s")
            time.sleep(1)
    finally:
        web.post(http, f"/alerts/channels/{channel}/delete", {}, "/alerts")


def check_email(lab: Lab) -> None:
    address = f"soc-{secrets.token_hex(4)}@lab.test"
    http = web.browser()

    def arrived(_name: str) -> bool:
        found = http.get(f"{web.MAIL}/api/v1/search", params={"query": f"to:{address}"}).json()
        return int(found["messages_count"]) > 0

    _try_channel(lab, "email", address, arrived)


def check_webhook(lab: Lab) -> None:
    path, http = f"/{secrets.token_hex(8)}", web.browser()

    def arrived(_name: str) -> bool:
        return any(i["path"] == path for i in http.get(f"{web.WEBHOOK}/received").json())

    _try_channel(lab, "webhook", f"https://webhook.lab.test:8443{path}", arrived)


CHECKS: tuple[tuple[str, Callable[[Lab], None]], ...] = (
    ("Administrador local entra com senha e código", check_local_login),
    ("SSO: ana entra e é administradora", check_sso_admin),
    ("SSO: bruno entra e é analista, sem ver usuários", check_sso_analyst),
    ("SSO: carla, sem grupo, é recusada", check_no_group),
    ("SSO: davi, sem segundo fator, é recusado", check_no_second_factor),
    ("SSO: ação crítica pede um login novo no provedor", check_sso_confirmation),
    ("Alerta por e-mail chega, com TLS verificado", check_email),
    ("Alerta por webhook chega, com TLS verificado", check_webhook),
)


def run(lab: Lab, forget_attempts: Callable[[], None]) -> int:
    """Run every check. At the first sign-in limit (20 in 15 min), start counting again."""
    failures, restarted = 0, False
    for name, check in CHECKS:
        try:
            try:
                check(lab)
            except TooManyAttempts:
                if restarted:
                    raise Failed("o painel limitou as tentativas de entrada") from None
                print("         (muitas entradas seguidas: reiniciando o painel do laboratório)")
                forget_attempts()
                restarted = True
                check(lab)
        except TooManyAttempts:
            failures += 1
            print(f"[FALHOU] {name}: o painel limitou as tentativas de entrada")
        except (Failed, httpx.HTTPError, RuntimeError, ValueError) as exc:
            failures += 1
            print(f"[FALHOU] {name}: {exc}")
        else:
            print(f"[ok]     {name}")
    print(f"\n{len(CHECKS) - failures} de {len(CHECKS)} conferidos")
    return 1 if failures else 0


def first_admin(lab: Lab, install_code: str) -> None:
    import dast_login  # type: ignore[import-not-found]  # a script of tools/ci

    opener, _ = dast_login._opener(str(STATE / "panel-ca.pem"))
    lab.admin_password, lab.admin_totp_secret = dast_login.first_admin(
        opener, web.PANEL, install_code
    )
    lab.save()
