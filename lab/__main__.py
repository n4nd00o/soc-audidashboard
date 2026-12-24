"""Free test lab.

uv run python -m lab up       build and start everything, then say what to open
uv run python -m lab windows  open a disposable Windows for `check` to audit (optional)
uv run python -m lab check    prove sign-in, SSO, alerts and plugins from end to end
uv run python -m lab status   addresses, codes of the moment and where the passwords are
uv run python -m lab down     stop and delete the lab, and only the lab
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess  # nosec B404
import sys
import tempfile
from collections.abc import Sequence
from typing import Any

import httpx
import pyotp

from lab import checks, cloud_checks, keycloak, web, windows_checks
from lab.state import (
    FILE,
    HOME,
    STATE,
    Lab,
    certificates_are_good,
    copy_scripts,
    load,
    make_certificates,
)

ROOT = HOME.parent
PROJECT = "audidash-lab"
ANALYST_IMAGE = "audidash-analyst:lab"
PEOPLE = STATE / "pessoas.txt"
FILES = (ROOT / "deploy" / "install" / "docker-compose.yml", HOME / "docker-compose.yml")
IMAGES = {
    "AUDIDASH_IMAGE": ("audidash-server:lab", "deploy/Dockerfile.server"),
    "AUDIDASH_DB_IMAGE": ("audidash-postgres:lab", "deploy/Dockerfile.postgres"),
    "AUDIDASH_PROXY_IMAGE": ("audidash-proxy:lab", "deploy/Dockerfile.proxy"),
}
SETTINGS = {
    "AUDIDASH_PUBLIC_DASHBOARD_URL": web.PANEL,
    "AUDIDASH_DASHBOARD_HOSTS": "panel.localhost",
    "AUDIDASH_PUBLIC_API_URL": "https://localhost:29443",
    "AUDIDASH_OIDC_ISSUER": keycloak.ISSUER,
    "AUDIDASH_OIDC_CLIENT_ID": keycloak.CLIENT,
    "AUDIDASH_OIDC_ADMIN_GROUPS": "audidash-admins",
    "AUDIDASH_OIDC_ANALYST_GROUPS": "audidash-analysts",
    "AUDIDASH_SMTP_HOST": "mail.lab.test",
    "AUDIDASH_SMTP_PORT": "1025",
    "AUDIDASH_SMTP_FROM": "audidash@lab.test",
    "AUDIDASH_SMTP_USERNAME": "audidash",
}


class LabError(Exception):
    """Something the person running the lab has to know, in one sentence."""


def environment(lab: Lab) -> dict[str, str]:
    """Nothing of the caller's AUDIDASH_* settings gets in: the lab is the same everywhere."""
    clean = {k: v for k, v in os.environ.items() if not k.startswith(("AUDIDASH_", "COMPOSE_"))}
    return {
        **clean,
        **SETTINGS,
        **{name: tag for name, (tag, _file) in IMAGES.items()},
        "LAB_STATE": STATE.as_posix(),
        "LAB_ROOT": ROOT.as_posix(),
        "LAB_ANALYST_IMAGE": ANALYST_IMAGE,
        "LAB_KEYCLOAK_PASSWORD": lab.keycloak_password,
        "MSYS_NO_PATHCONV": "1",
    }


def compose(
    lab: Lab, *args: str, typed: str | None = None, quiet: bool = True
) -> subprocess.CompletedProcess[str]:
    """docker compose on the lab's project: the name is always given, never guessed."""
    files = [part for path in FILES for part in ("-f", str(path))]
    # An empty file: a deploy/install/.env of a real install must not change the lab.
    command = ["docker", "compose", "-p", PROJECT, "--env-file", os.devnull, *files, *args]
    done = subprocess.run(  # nosec B603
        command, env=environment(lab), input=typed, text=True, encoding="utf-8",
        capture_output=quiet, check=False,
    )  # fmt: skip
    if done.returncode != 0:
        detail = (done.stderr or done.stdout or "").strip().splitlines()[-3:]
        raise LabError(f"docker compose {args[0]} falhou: " + " | ".join(detail))
    return done


def require_docker() -> None:
    try:
        done = subprocess.run(  # nosec B603 B607
            ["docker", "info"], capture_output=True, check=False
        )
    except FileNotFoundError:
        raise LabError("o Docker não está instalado") from None
    if done.returncode != 0:
        raise LabError("o Docker não respondeu: abra o Docker Desktop e tente de novo")


def build() -> None:
    for tag, file in IMAGES.values():
        _build(tag, file)
    _build(ANALYST_IMAGE, "lab/Dockerfile.analyst", "--build-arg",
           f"AUDIDASH_IMAGE={IMAGES['AUDIDASH_IMAGE'][0]}")  # fmt: skip


def _build(tag: str, file: str, *extra: str) -> None:
    print(f"  imagem {tag}")
    done = subprocess.run(  # nosec B603 B607
        ["docker", "build", "-q", "-f", file, "-t", tag, *extra, "."],
        cwd=ROOT, capture_output=True, encoding="utf-8", errors="replace", check=False,
    )  # fmt: skip
    if done.returncode != 0:
        raise LabError(f"a imagem {tag} não foi criada: {done.stderr.strip()[-300:]}")


def store_secret(lab: Lab, name: str, value: str) -> None:
    compose(lab, "run", "-T", "--rm", "--no-deps", "--entrypoint", "audidash-server", "init",
            "init-secrets", "--set", name, "--stdin", typed=value + "\n")  # fmt: skip


def up() -> int:
    require_docker()
    lab = load()
    if lab is None:
        lab = Lab()
    lab.save()  # also what a lab from an older version did not have yet
    renewed = not certificates_are_good()
    if renewed:
        make_certificates(lab)
    copy_scripts()
    print("1/5 Imagens (a primeira vez leva alguns minutos)")
    build()
    print("2/5 Keycloak, e-mail e webhook")
    # New certificates are only read at the start.
    again = ("--force-recreate",) if renewed else ()
    compose(lab, "up", "-d", *again, "keycloak", "mail", "webhook", "clouds", "aws")
    http = checks.client()
    web.wait_for(f"{web.IDP}/realms/master", http)
    keycloak.configure(http, lab)
    print("3/5 Segredos no volume privado")
    compose(lab, "run", "-T", "--rm", "init")
    store_secret(lab, "oidc_client_secret", lab.client_secret)
    store_secret(lab, "smtp_password", lab.smtp_password)
    print("4/5 AudiDashboard")
    compose(lab, "up", "-d", "--wait", "--wait-timeout", "240", "proxy")
    if renewed:
        compose(lab, "restart", "server")
    with tempfile.TemporaryDirectory() as folder:
        compose(lab, "cp", "server:/data/proxy/ca.crt", folder)
        with open(os.path.join(folder, "ca.crt"), encoding="ascii") as handle:
            (STATE / "panel-ca.pem").write_text(handle.read(), encoding="ascii")
    web.wait_for(f"{web.PANEL}/healthz", checks.client())
    print("5/5 Primeiro administrador")
    if not lab.admin_password:
        shown = compose(lab, "exec", "-T", "server", "audidash-server", "setup-code").stdout
        code = re.search(r"\b([A-Z2-9]{5}(?:-[A-Z2-9]{5}){3})\b", shown)
        if code is None:
            raise LabError("o servidor não mostrou o código de instalação")
        checks.first_admin(lab, code.group(1))
    print()
    return status()


def _running() -> Lab:
    require_docker()
    lab = load()
    if lab is None or not lab.admin_password:
        raise LabError("o laboratório não está pronto: rode `uv run python -m lab up`")
    return lab


def status() -> int:
    lab = _running()
    write_people(lab)
    print(f"Painel    {web.PANEL}\nE-mails   {web.MAIL}\nWebhooks  {web.WEBHOOK}")
    print(f"Keycloak  {web.IDP}\n")
    print(f"Pessoas e senhas: {PEOPLE}\n")
    print("Código agora   Pessoa")
    print(f"{pyotp.TOTP(lab.admin_totp_secret).now():<14} {checks.ADMIN}")
    for person in lab.people:
        now = pyotp.TOTP(person.totp_secret).now() if person.second_factor else "não tem"
        print(f"{now:<14} {person.username}")
    print("\nO navegador avisa que não conhece os certificados: são os do laboratório.")
    return 0


def write_people(lab: Lab) -> None:
    """Who can sign in and how, in a file only this user reads; the screen never shows it."""
    lines = [f"{'Pessoa':<12} {'Senha':<34} Como entra"]
    rows = [(checks.ADMIN, lab.admin_password, "com usuário e senha, no painel")]
    for person in lab.people:
        how = person.group or "sem grupo: deve ser recusada"
        if not person.second_factor:
            how = "sem segundo fator: deve ser recusado"
        rows.append((person.username, person.password, f"com a conta corporativa ({how})"))
    rows.append(("admin", lab.keycloak_password, "só no Keycloak"))
    lines += [f"{name:<12} {password:<34} {how}" for name, password, how in rows]
    fd = os.open(PEOPLE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")


def check() -> int:
    lab = _running()
    copy_scripts()  # the analyst's container reads the copy

    def forget_attempts() -> None:
        """The dashboard counts sign-ins in memory, so restarting it is the operator's way out."""
        compose(lab, "restart", "server")
        web.wait_for(f"{web.PANEL}/healthz", checks.client())

    def analyst(order: dict[str, Any]) -> str:
        return compose(lab, "run", "-T", "--rm", "analyst", typed=json.dumps(order)).stdout

    def writes() -> str:
        ask = (
            "import ssl, urllib.request as u; c = ssl._create_unverified_context(); "
            "print(u.urlopen('https://127.0.0.1/writes', context=c).read().decode())"
        )
        return compose(lab, "exec", "-T", "clouds", "python", "-c", ask).stdout

    def aws() -> str:
        return compose(lab, "exec", "-T", "aws", "python", "/tls/aws_seed.py").stdout

    clouds = (
        "Nuvens: 13 plugins acham os problemas da AWS, da Azure e do Google",
        lambda current: cloud_checks.check_clouds(current, analyst, writes, aws),
    )
    more: tuple[checks.Check, ...] = (clouds,)
    if windows_checks.reachable():
        name = "Windows: 5 plugins por WinRM, com HTTPS, no Windows Sandbox"
        more += ((name, windows_checks.check_windows),)
        stuck = "Windows: um alvo que trava ou despeja texto não prende a execução"
        more += ((stuck, windows_checks.check_stuck),)
    result = checks.run(lab, forget_attempts, more)
    if len(more) == 1:
        print("Sem os plugins de Windows: rode `uv run python -m lab windows` e confira de novo.")
    return result


def windows() -> int:
    _running()
    print("Abrindo o Windows Sandbox (cerca de 1 minuto)...")
    windows_checks.start()
    print("Pronto. Não use a janela; feche-a no fim, e tudo o que há nela desaparece.")
    return 0


def down() -> int:
    require_docker()
    lab = load() or Lab()
    compose(lab, "down", "-v", "--remove-orphans")
    for path in (
        *sorted((STATE / "tls").glob("*")),
        STATE / "panel-ca.pem",
        PEOPLE,
        windows_checks.TARGET,
        checks.REPORT,
        FILE,
    ):
        if path.is_file():
            path.unlink()
    print("Laboratório removido. Se o Windows Sandbox estiver aberto, feche a janela dele.")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="lab", description="Laboratório de testes gratuito.")
    parser.add_argument("command", choices=("up", "windows", "check", "status", "down"))
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    web.use_lab_names()
    try:
        if args.command == "check":
            return check()
        commands = {"up": up, "windows": windows, "status": status, "down": down}
        return commands[args.command]()
    except (LabError, RuntimeError, httpx.HTTPError) as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
