"""What `lab check` proves, one function per claim, with the real services in between."""

from __future__ import annotations

import functools
import platform
import re
import secrets
import sys
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from importlib.metadata import version
from urllib.parse import parse_qs, urlsplit

import httpx

from lab import web
from lab.state import HOME, STATE, Lab, Person

sys.path.insert(0, str(HOME.parent / "tools" / "ci"))
REPORT = STATE / "relatorio.md"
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


def sign_in_at_the_provider(
    http: httpx.Client, start: str, person: Person, asked: set[str] | None = None
) -> httpx.Response:
    """From the dashboard to Keycloak and back; the page the dashboard answers with.

    `asked` collects what Keycloak wanted typed: nothing, when it trusts the browser's session.
    """
    page = web.follow(http, http.get(f"{web.PANEL}{start}"))
    for _ in range(4):
        if urlsplit(str(page.url)).hostname != "idp.localhost":
            return page
        fields = set(re.findall(r'name="(username|password|otp)"', page.text))
        _expect(fields, f"Keycloak mostrou uma página inesperada para {person.username}")
        if asked is not None:
            asked |= fields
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
    query = parse_qs(urlsplit(start.headers.get("location", "")).query)
    _expect(query.get("prompt") == ["login"], "o painel não pediu um login novo")
    asked: set[str] = set()
    page = sign_in_at_the_provider(http, "/confirm/sso?next=/cli-access", ana, asked)
    _expect({"password", "otp"} <= asked, "o Keycloak não pediu a senha e o código de novo")
    _expect(urlsplit(str(page.url)).path == "/cli-access", "a confirmação não voltou à página")
    answer = web.post(http, "/cli-access/code", {}, "/cli-access")
    _expect(answer.status_code == 200 and "data-login-code" in answer.text, "sem código da CLI")


def _send_test(lab: Lab, kind: str, target: str) -> Callable[[], None]:
    """Add a channel, send its test alert, and return what removes it."""
    http, name = local_admin(lab), f"lab-{kind}-{secrets.token_hex(3)}"
    data = {"name": name, "kind": kind, "target": target}
    added = web.post(http, "/alerts/channels", data, "/alerts")
    _expect(added.status_code == 303, f"o canal {kind} não foi aceito ({added.status_code})")
    listed = http.get(f"{web.PANEL}/alerts").text
    match = re.search(r"/alerts/channels/([0-9a-f-]{36})/test", listed[listed.index(name) :])
    if match is None:
        raise Failed("o canal não apareceu na lista")
    path = f"/alerts/channels/{match.group(1)}"
    web.post(http, f"{path}/test", {}, "/alerts")

    def remove() -> None:
        web.post(http, f"{path}/delete", {}, "/alerts")

    return remove


def _wait(arrived: Callable[[], bool], what: str, seconds: int = 60) -> None:
    deadline = time.monotonic() + seconds
    while not arrived():
        _expect(time.monotonic() < deadline, f"{what} não chegou em {seconds} s")
        time.sleep(1)


def check_email(lab: Lab) -> None:
    address, http = f"soc-{secrets.token_hex(4)}@lab.test", web.browser()

    def arrived() -> bool:
        found = http.get(f"{web.MAIL}/api/v1/search", params={"query": f"to:{address}"}).json()
        return int(found["messages_count"]) > 0

    remove = _send_test(lab, "email", address)
    try:
        _wait(arrived, "o alerta por e-mail")
    finally:
        remove()


def check_webhook(lab: Lab) -> None:
    """The same receiver under two names; its certificate is good for only one of them."""
    good, bad, http = f"/{secrets.token_hex(8)}", f"/{secrets.token_hex(8)}", web.browser()

    def received(path: str) -> bool:
        return any(i["path"] == path for i in http.get(f"{web.WEBHOOK}/received").json())

    removals = [_send_test(lab, "webhook", f"https://untrusted.lab.test:8443{bad}")]
    try:
        removals.append(_send_test(lab, "webhook", f"https://webhook.lab.test:8443{good}"))
        _wait(lambda: received(good), "o alerta por webhook")
        time.sleep(5)  # the untrusted one was sent first; give it every chance
        _expect(not received(bad), "um alerta foi entregue a um certificado que não vale")
    finally:
        for remove in removals:
            remove()


FORBIDDEN_TO_AN_ANALYST = ("/users", "/alerts", "/audit")
FORMS_FORBIDDEN_TO_AN_ANALYST = ("/users", "/devices/tokens", "/audit/verify")


def _attack_notices(http: httpx.Client) -> list[tuple[datetime, str]]:
    """When each message about refused accesses arrived, and what it says; newest first."""
    search = http.get(f"{web.MAIL}/api/v1/search", params={"query": 'subject:"sob ataque"'})
    found = []
    for item in search.json()["messages"]:
        text = str(http.get(f"{web.MAIL}/api/v1/message/{item['ID']}").json()["Text"])
        if "acessos negados" in text:
            found.append((datetime.fromisoformat(item["Created"]), text))
    return sorted(found, reverse=True)


def check_attack(lab: Lab) -> None:
    """An analyst trying the administrator's pages is told by e-mail, without saying who it was."""
    http, started = web.browser(), datetime.now(UTC)
    remove = _send_test(lab, "email", f"soc-{secrets.token_hex(4)}@lab.test")
    try:
        analyst = client()
        sign_in_at_the_provider(analyst, "/login/sso", lab.person("bruno"))
        tried = [analyst.get(f"{web.PANEL}{path}") for path in FORBIDDEN_TO_AN_ANALYST]
        for path in FORMS_FORBIDDEN_TO_AN_ANALYST:
            tried.append(web.post(analyst, path, {}, "/account"))
        _expect({r.status_code for r in tried} == {403}, "uma página de administrador abriu")

        def told() -> bool:
            # At most once an hour: a second run finds the message of the first one.
            notices = _attack_notices(http)
            return bool(notices) and notices[0][0] > started - timedelta(hours=1)

        _wait(told, "o aviso de ataque", 150)  # the server looks once a minute
        _expect("bruno" not in _attack_notices(http)[0][1].lower(), "o aviso disse quem foi")
    finally:
        remove()


Check = tuple[str, Callable[[Lab], None]]
CHECKS: tuple[Check, ...] = (
    ("Administrador local entra com senha e código", check_local_login),
    ("SSO: ana entra e é administradora", check_sso_admin),
    ("SSO: bruno entra e é analista, sem ver usuários", check_sso_analyst),
    ("SSO: carla, sem grupo, é recusada", check_no_group),
    ("SSO: davi, sem segundo fator, é recusado", check_no_second_factor),
    ("SSO: ação crítica pede um login novo no provedor", check_sso_confirmation),
    ("Alerta por e-mail chega, com STARTTLS e senha", check_email),
    ("Alerta por webhook chega, e só a um certificado válido", check_webhook),
    ("Aviso de ataque ao painel chega por e-mail, sem dizer quem foi", check_attack),
)


def run(lab: Lab, forget_attempts: Callable[[], None], more: tuple[Check, ...] = ()) -> int:
    """Run every check. At the first sign-in limit (20 in 15 min), start counting again."""
    failures, restarted = 0, False
    passed: list[tuple[str, bool]] = []
    everything = (*CHECKS, *more)
    for name, check in everything:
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
            passed.append((name, True))
            continue
        passed.append((name, False))
    print(f"\n{len(everything) - failures} de {len(everything)} conferidos")
    write_report(passed)
    return 1 if failures else 0


def write_report(passed: list[tuple[str, bool]]) -> None:
    """What passed and where, to attach to a report. Never the reason of a failure: that text comes
    from other programs and could carry a secret, so it stays on the screen."""
    text = "\n".join(f"[{'ok' if ok else 'FALHOU'}] {name}" for name, ok in passed)
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M")
    head = (
        f"# Laboratório do AudiDashboard\n\n- Quando: {now} UTC\n- Sistema: {platform.platform()}\n"
    )
    head += f"- Versão: {version('audidash-server')}\n"
    REPORT.write_text(f"{head}\n```text\n{text}\n```\n", encoding="utf-8")
    print(f"Relatório, sem senhas: {REPORT}")


def first_admin(lab: Lab, install_code: str) -> None:
    import dast_login  # type: ignore[import-not-found]  # a script of tools/ci

    opener, _ = dast_login._opener(str(STATE / "panel-ca.pem"))
    lab.admin_password, lab.admin_totp_secret = dast_login.first_admin(
        opener, web.PANEL, install_code
    )
    lab.save()
