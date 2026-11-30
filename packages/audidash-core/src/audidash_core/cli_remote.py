"""CLI for remote execution: the ``remote`` and ``hostkeys`` commands.

The ``creds`` commands live in ``cli_creds`` and the prompts of ``run`` itself in
``cli_remote_run``.
"""

import argparse
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from functools import wraps
from pathlib import Path

from pydantic import ValidationError

from audidash_core import cli_server
from audidash_core.cli_format import table
from audidash_core.cli_remote_run import ask_yes, directory, say, store
from audidash_core.cli_server import ServerCliError
from audidash_core.client import remote
from audidash_core.client.api import AssetInfo
from audidash_core.client.config import ClientError
from audidash_core.client.remote_targets import (
    RemoteSettings,
    default_connection,
    get_settings,
    remove_settings,
    save_settings,
    to_target,
)
from audidash_core.remote.hostkeys import DEFAULT_SSH_PORT

MAX_PEM_BYTES = 256 * 1024
Command = Callable[[argparse.Namespace], int]


def guarded(command: Command) -> Command:
    """Turn the failures of the remote service into the CLI's one-line errors."""

    @wraps(command)
    def wrapper(args: argparse.Namespace) -> int:
        try:
            return command(args)
        except ClientError as exc:
            usage = bool(getattr(exc, "invalid_input", False))
            raise ServerCliError(str(exc), usage=usage) from None

    return wrapper


# ---------------------------------------------------------------- assets


def server_assets() -> list[AssetInfo]:
    return cli_server._list_assets(directory())


def find_asset(ref: str) -> AssetInfo:
    """The server asset whose id or name is ``ref`` (ambiguous server data is refused)."""
    try:
        return remote.resolve_asset(server_assets(), ref)
    except ClientError as exc:
        raise ServerCliError(str(exc), usage=bool(getattr(exc, "invalid_input", False))) from None


def offline_id(ref: str, failure: ServerCliError) -> str:
    """``ref`` itself when it is a UUID (the server cannot be asked); else the failure."""
    try:
        uuid.UUID(ref)
    except ValueError:
        raise failure from None
    return ref


def asset_id(ref: str) -> str:
    """The asset id for ``ref``; a UUID is accepted as is when the server cannot be asked."""
    try:
        return find_asset(ref).id
    except ServerCliError as exc:
        return offline_id(ref, exc)


# ---------------------------------------------------------------- remote


def _read_pem(path_text: str) -> str:
    path = Path(path_text)
    try:
        if path.stat().st_size > MAX_PEM_BYTES:
            raise ServerCliError("--winrm-ca-pem: arquivo grande demais", usage=True)
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        raise ServerCliError(f"--winrm-ca-pem: não foi possível ler {path}", usage=True) from None


def _settings_from(args: argparse.Namespace, connection: str, host: str) -> RemoteSettings:
    data: dict[str, object] = {
        "connection": connection,
        "host": host,
        "user": args.user,
        "port": args.port,
        "ssh_agent": args.ssh_agent,
        "winrm_auth": args.winrm_auth,
    }
    if args.winrm_ca_pem:
        data["winrm_ca_pem"] = _read_pem(args.winrm_ca_pem)
    try:
        return RemoteSettings.model_validate(data)
    except ValidationError as exc:
        raise ServerCliError(
            f"configuração remota inválida: {exc.errors()[0]['msg']}", usage=True
        ) from None


def _endpoint(settings: RemoteSettings, address: str | None) -> str:
    try:
        target = to_target(settings, address)
    except ValueError:
        return "(endereço do ativo ausente ou inválido)"
    return f"{target.host}:{target.port}"


@guarded
def cmd_remote_set(args: argparse.Namespace) -> int:
    asset = find_asset(args.asset)
    connection = args.connection or default_connection(asset.asset_type)
    if connection is None:
        raise ServerCliError(
            f"--connection é obrigatório para ativos do tipo {asset.asset_type.value}", usage=True
        )
    if not asset.address:
        raise ServerCliError("o ativo não tem endereço no servidor; defina-o antes", usage=True)
    settings = _settings_from(args, connection, asset.address)
    save_settings(directory(), asset.id, settings)
    where = _endpoint(settings, asset.address)
    say(f"Conexão remota salva para {asset.name}: {connection} {settings.user}@{where}")
    return 0


@guarded
def cmd_remote_show(args: argparse.Namespace) -> int:
    ref = resolve_ref(args.asset)
    settings = get_settings(directory(), ref.id)
    if settings is None:
        say(f"Conexão remota não configurada para {args.asset}", stderr=True)
        return 1
    rows = [
        ["Conexão", settings.connection],
        ["Usuário", settings.user],
        ["Destino", _endpoint(settings, ref.address)],
        ["Agente SSH", "sim" if settings.ssh_agent else "não"],
        ["CA WinRM fixada", "sim" if settings.winrm_ca_pem else "não"],
        ["Autenticação WinRM", settings.winrm_auth],
    ]
    print(table(["CAMPO", "VALOR"], rows))
    return 0


@guarded
def cmd_remote_rm(args: argparse.Namespace) -> int:
    if remove_settings(directory(), asset_id(args.asset)):
        say(f"Conexão remota removida de {args.asset}")
        return 0
    say(f"{args.asset} não tinha conexão remota configurada", stderr=True)
    return 1


@dataclass(frozen=True)
class Resolved:
    id: str
    address: str | None


def resolve_ref(ref: str) -> Resolved:
    try:
        asset = find_asset(ref)
    except ServerCliError as exc:
        return Resolved(offline_id(ref, exc), None)
    return Resolved(asset.id, asset.address)


# ---------------------------------------------------------------- hostkeys


@guarded
def cmd_hostkeys_list(args: argparse.Namespace) -> int:
    views = remote.list_host_keys(store())
    if not views:
        say("(nenhuma chave de host confiável)")
        return 0
    rows = [[v.host, str(v.port), v.key_type, v.fingerprint] for v in views]
    print(table(["HOST", "PORTA", "TIPO", "IMPRESSÃO DIGITAL (SHA-256)"], rows))
    return 0


@guarded
def cmd_hostkeys_forget(args: argparse.Namespace) -> int:
    if remote.forget_host_key(args.host, args.port, store=store()):
        say(f"Chave(s) de {args.host}:{args.port} removida(s)")
        return 0
    say(f"{args.host}:{args.port} não tinha chave confiável", stderr=True)
    return 1


@guarded
def cmd_hostkeys_reset(args: argparse.Namespace) -> int:
    if not ask_yes("Remover TODAS as chaves de host confiáveis? [s/N] "):
        say("Nada foi alterado.", stderr=True)
        return 1
    remote.reset_host_keys(store=store())
    say("Todas as chaves de host foram removidas.")
    return 0


# ---------------------------------------------------------------- parser wiring


def _asset_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("asset", help="nome ou id do ativo do servidor")


def _register_remote(sub: "argparse._SubParsersAction[argparse.ArgumentParser]") -> None:
    remote_cmd = sub.add_parser(
        "remote", help="conexão remota (SSH/WinRM) de um ativo, sem segredos"
    )
    rsub = remote_cmd.add_subparsers(dest="remote_command", required=True)
    p_set = rsub.add_parser("set", help="define a conexão remota do ativo")
    _asset_arg(p_set)
    p_set.add_argument("--connection", choices=["ssh", "winrm"], help="padrão: pelo tipo do ativo")
    p_set.add_argument("--user", required=True)
    p_set.add_argument("--port", type=int, help="padrão: 22 (ssh) ou 5986 (winrm)")
    p_set.add_argument("--ssh-agent", action="store_true", help="autenticar com o agente SSH")
    p_set.add_argument("--winrm-ca-pem", metavar="FILE", help="CA que assina o certificado WinRM")
    p_set.add_argument("--winrm-auth", choices=["negotiate", "kerberos"], default="negotiate")
    p_set.set_defaults(func=cmd_remote_set)
    for name, func, text in (
        ("show", cmd_remote_show, "mostra a conexão remota do ativo"),
        ("rm", cmd_remote_rm, "remove a conexão remota do ativo"),
    ):
        parser = rsub.add_parser(name, help=text)
        _asset_arg(parser)
        parser.set_defaults(func=func)


def _register_hostkeys(sub: "argparse._SubParsersAction[argparse.ArgumentParser]") -> None:
    hostkeys = sub.add_parser("hostkeys", help="chaves de host SSH confiáveis")
    hsub = hostkeys.add_subparsers(dest="hostkeys_command", required=True)
    hsub.add_parser("list", help="lista as chaves confiáveis").set_defaults(func=cmd_hostkeys_list)
    forget = hsub.add_parser("forget", help="remove as chaves de um host")
    forget.add_argument("host")
    forget.add_argument("--port", type=int, default=DEFAULT_SSH_PORT)
    forget.set_defaults(func=cmd_hostkeys_forget)
    reset = hsub.add_parser("reset", help="remove todas as chaves (pede confirmação)")
    reset.set_defaults(func=cmd_hostkeys_reset)


def register(sub: "argparse._SubParsersAction[argparse.ArgumentParser]") -> None:
    _register_remote(sub)
    _register_hostkeys(sub)
