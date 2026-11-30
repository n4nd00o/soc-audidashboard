"""CLI ``cloud``: the local cloud target of an asset (provider and PINNED account id).

The pin is the account the token broker verifies every minted token against, so changing it is
the one edit that can point stored credentials at another account: it needs an interactive
yes (``--yes`` is accepted but never enough). No secret is handled here.
"""

import argparse

from audidash_core.cli_format import clean_line, table
from audidash_core.cli_remote import find_asset, guarded, resolve_ref
from audidash_core.cli_remote_run import ask_yes, directory, say
from audidash_core.client import cloud
from audidash_core.cloud.targets import (
    CloudAddressChanged,
    CloudSettings,
    check_address,
    proposed_pin,
    repins,
)

ARROW = "→"


def _regions(raw: str | None) -> list[str] | None:
    if raw is None:
        return None
    return [part.strip() for part in raw.split(",") if part.strip()]


def _confirm_repin(previous: CloudSettings, proposed: tuple[str, str], name: str) -> bool:
    """Show ``old → new`` and ask; only an interactive yes counts."""
    provider, pinned = proposed
    say(
        f"ATENÇÃO: o id fixado de {name} vai mudar: {previous.pinned_id} {ARROW} {pinned}",
        stderr=True,
    )
    if previous.provider != provider:
        say(f"  Provedor: {previous.provider} {ARROW} {provider}", stderr=True)
    say(
        "As credenciais guardadas passarão a valer para a nova conta; confirme só se o endereço "
        "do ativo no servidor está correto.",
        stderr=True,
    )
    return ask_yes("Fixar o novo id? [s/N] ")


@guarded
def cmd_cloud_set(args: argparse.Namespace) -> int:
    asset = find_asset(args.asset)
    previous = cloud.get_cloud_target(directory(), asset.id)
    proposed = proposed_pin(asset.asset_type.value, asset.address)
    if (
        previous is not None
        and proposed is not None
        and repins(previous, proposed)
        and not _confirm_repin(previous, proposed, asset.name)
    ):
        say("Nada foi alterado.", stderr=True)
        return 1
    change = cloud.set_cloud_target(
        directory(), asset, regions=_regions(args.regions), expected_previous=previous
    )
    current = change.current
    say(f"Alvo de nuvem salvo para {asset.name}: {current.provider}, id fixado {current.pinned_id}")
    if current.regions:
        say(f"Regiões: {', '.join(current.regions)}")
    return 0


def _address_status(settings: CloudSettings, address: str | None) -> str:
    try:
        check_address(settings, address)
    except CloudAddressChanged:
        return "DIFERENTE do id fixado: as execuções serão bloqueadas (refaça `cloud set`)"
    except ValueError:
        return "ausente: defina o endereço do ativo no servidor"
    return "confere com o id fixado"


@guarded
def cmd_cloud_show(args: argparse.Namespace) -> int:
    ref = resolve_ref(args.asset)
    settings = cloud.get_cloud_target(directory(), ref.id)
    if settings is None:
        say(f"Alvo de nuvem não configurado para {args.asset}", stderr=True)
        return 1
    rows = [
        ["Provedor", settings.provider],
        ["Id fixado", settings.pinned_id],
        ["Regiões", ", ".join(settings.regions) or "-"],
        ["Endereço do ativo", _address_status(settings, ref.address)],
    ]
    print(table(["CAMPO", "VALOR"], [[clean_line(c) for c in row] for row in rows]))
    return 0


@guarded
def cmd_cloud_rm(args: argparse.Namespace) -> int:
    if cloud.delete_cloud_target(directory(), resolve_ref(args.asset).id):
        say(
            f"Alvo de nuvem removido de {args.asset} "
            "(as credenciais guardadas continuam: use `creds rm`)"
        )
        return 0
    say(f"{args.asset} não tinha alvo de nuvem configurado", stderr=True)
    return 1


def register(sub: "argparse._SubParsersAction[argparse.ArgumentParser]") -> None:
    cloud_cmd = sub.add_parser(
        "cloud", help="alvo de nuvem (AWS, Azure ou GCP) de um ativo: provedor e id fixado"
    )
    csub = cloud_cmd.add_subparsers(dest="cloud_command", required=True)
    p_set = csub.add_parser(
        "set",
        help="fixa o id da conta (o endereço do ativo) para os tokens temporários",
        description="O provedor vem do tipo do ativo e o id fixado do endereço dele no servidor. "
        "Trocar um id já fixado exige confirmação interativa.",
    )
    p_set.add_argument("asset", help="nome ou id do ativo do servidor")
    p_set.add_argument("--regions", metavar="R1,R2", help="regiões AWS (padrão: us-east-1)")
    p_set.add_argument(
        "--yes", action="store_true", help="aceito, mas nunca basta para trocar um id fixado"
    )
    p_set.set_defaults(func=cmd_cloud_set)
    for name, func, text in (
        ("show", cmd_cloud_show, "mostra o alvo de nuvem do ativo"),
        ("rm", cmd_cloud_rm, "remove o alvo de nuvem do ativo"),
    ):
        parser = csub.add_parser(name, help=text)
        parser.add_argument("asset", help="nome ou id do ativo do servidor")
        parser.set_defaults(func=func)
