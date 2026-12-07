"""CLI ``creds``: login secrets of the transports and long-lived secrets of the cloud broker.

Secrets are read only through a hidden prompt (never argv or the environment). The values that
are not secret (an IAM role ARN, an Azure tenant or client id) are asked with a visible prompt,
and the GCP service-account key is asked as a file PATH. A name is stored only for the kind of
asset it belongs to (a cloud name for an aws/azure/gcp asset, a transport name for a host).
Nothing but names is ever printed.
"""

import argparse

from pydantic import SecretStr

from audidash_core import cli_server
from audidash_core.cli_remote import (
    asset_id,
    find_asset,
    guarded,
    offline_id,
)
from audidash_core.cli_remote_run import say
from audidash_core.cli_server import ServerCliError
from audidash_core.client import cloud, remote
from audidash_core.client.api import AssetInfo
from audidash_core.manifest import BROKER_SECRET_NAMES, TRANSPORT_SECRET_NAMES

# Not secrets: a visible prompt (everything else in BROKER_SECRET_NAMES is hidden).
VISIBLE_NAMES = frozenset({"aws_role_arn", "azure_tenant_id", "azure_client_id"})
KEY_FILE_PROMPTS = {
    "ssh_key": "Caminho do arquivo da chave privada SSH: ",
    "gcp_service_account_key": "Caminho do arquivo JSON da chave da conta de serviço GCP: ",
}
KEY_FILE_NAMES = frozenset(KEY_FILE_PROMPTS)
CLOUD_TYPES = frozenset({"aws", "azure", "gcp"})


def _lookup(ref: str) -> AssetInfo | None:
    """The server asset, or None when only a UUID is known and the server cannot be asked."""
    try:
        return find_asset(ref)
    except ServerCliError as exc:
        offline_id(ref, exc)
        return None


def _check_name(asset: AssetInfo | None, name: str) -> None:
    """Refuse a name that does not belong to the asset's type (a usage error)."""
    if asset is None:
        if name in BROKER_SECRET_NAMES:
            raise ServerCliError(
                f"o tipo do ativo é necessário para gravar {name}: o servidor está inacessível",
                usage=True,
            )
        return
    kind = asset.asset_type.value
    if kind in CLOUD_TYPES:
        allowed = cloud.cloud_credential_names(kind)
        if name not in allowed:
            raise ServerCliError(
                f"{name} não vale para ativos {kind}; use um de: {', '.join(allowed)}", usage=True
            )
    elif name in BROKER_SECRET_NAMES:
        raise ServerCliError(
            f"{name} é uma credencial de nuvem; o ativo {asset.name} é do tipo {kind}", usage=True
        )


def _read_value(name: str) -> SecretStr:
    if name in KEY_FILE_PROMPTS:  # a file path, not a secret: visible prompt
        label = KEY_FILE_PROMPTS[name]
        return SecretStr(cli_server.prompt(lambda: input(label)).strip())
    if name in VISIBLE_NAMES:
        return SecretStr(cli_server.prompt(lambda: input(f"Valor de {name}: ")).strip())
    return SecretStr(cli_server.read_secret(f"Valor de {name}"))


@guarded
def cmd_creds_set(args: argparse.Namespace) -> int:
    asset = _lookup(args.asset)
    _check_name(asset, args.name)
    target = asset.id if asset is not None else args.asset
    value = _read_value(args.name)
    if args.name in BROKER_SECRET_NAMES:
        advice = cloud.set_cloud_credential(target, args.name, value)
    else:
        remote.set_credential(target, args.name, value)
        advice = None
    say(f"Credencial {args.name} salva no chaveiro para {args.asset}")
    if advice:
        say(f"Atenção: {advice}")
    return 0


@guarded
def cmd_creds_rm(args: argparse.Namespace) -> int:
    """Remove a stored secret, whatever the server says about the asset now.

    The name is checked against the asset's type only when nothing was stored under it: a secret
    must never get stuck in the keyring because the asset changed or the server is down.
    """
    asset = _lookup(args.asset)
    target = asset.id if asset is not None else args.asset
    delete = (
        cloud.delete_cloud_credential
        if args.name in BROKER_SECRET_NAMES
        else remote.delete_credential
    )
    if delete(target, args.name):
        say(f"Credencial {args.name} removida de {args.asset}")
        return 0
    if asset is not None:
        _check_name(asset, args.name)
    say(f"{args.asset} não tem a credencial {args.name}", stderr=True)
    return 1


@guarded
def cmd_creds_list(args: argparse.Namespace) -> int:
    names = remote.list_credential_names(asset_id(args.asset))
    say("\n".join(names) if names else "(nenhuma credencial cadastrada)")
    return 0


def register(sub: "argparse._SubParsersAction[argparse.ArgumentParser]") -> None:
    creds = sub.add_parser(
        "creds",
        help="credenciais do ativo no chaveiro do sistema (login remoto e conta de nuvem)",
        description="O valor é lido com prompt oculto (nunca por argumento nem variável de "
        "ambiente). Ficam visíveis só os valores que não são segredo (aws_role_arn, "
        "azure_tenant_id, azure_client_id). Para ssh_key e gcp_service_account_key informe o "
        "CAMINHO do arquivo.",
    )
    csub = creds.add_subparsers(dest="creds_command", required=True)
    names = sorted(TRANSPORT_SECRET_NAMES | BROKER_SECRET_NAMES)
    for name, func, text in (
        ("set", cmd_creds_set, "grava uma credencial (valor pedido de forma interativa)"),
        ("rm", cmd_creds_rm, "apaga uma credencial"),
    ):
        parser = csub.add_parser(name, help=text)
        parser.add_argument("asset", help="nome ou id do ativo do servidor")
        parser.add_argument("name", choices=names)
        parser.set_defaults(func=func)
    p_list = csub.add_parser("list", help="lista só os nomes das credenciais")
    p_list.add_argument("asset", help="nome ou id do ativo do servidor")
    p_list.set_defaults(func=cmd_creds_list)
