"""CLI ``sandbox``: show whether plugins run isolated, and let them reach this machine.

``allow-loopback`` exists because Windows keeps an AppContainer from connecting to 127.0.0.1;
the exemption is per profile and needs an administrator once.
"""

import argparse

from audidash_core import sandbox
from audidash_core.cli_common import EXIT_FAILED, EXIT_OK, err, out
from audidash_core.messages import sandbox_status_lines


def cmd_sandbox_status(_args: argparse.Namespace) -> int:
    for line in sandbox_status_lines(sandbox.status()):
        out(line)
    return EXIT_OK


def cmd_allow_loopback(_args: argparse.Namespace) -> int:
    backend = sandbox.current()
    if backend is None:
        out("isolamento indisponível neste sistema: nada a liberar")
        return EXIT_OK
    if backend.loopback_allowed():
        out("loopback (127.0.0.1) já liberado para os plugins isolados")
        return EXIT_OK
    if not backend.exempt_loopback():
        err("não foi possível liberar o loopback: rode este comando como administrador")
        return EXIT_FAILED
    out("loopback (127.0.0.1) liberado para os plugins isolados")
    return EXIT_OK


def register(sub: "argparse._SubParsersAction[argparse.ArgumentParser]") -> None:
    sandbox_cmd = sub.add_parser(
        "sandbox",
        help="isolamento dos plugins: estado e liberação do loopback",
        description="Mostra se os plugins locais rodam isolados neste sistema. No Windows, "
        "allow-loopback libera, uma vez e como administrador, os alvos em 127.0.0.1.",
    )
    ssub = sandbox_cmd.add_subparsers(dest="sandbox_command", required=True)
    status = ssub.add_parser("status", help="mostra o estado do isolamento")
    status.set_defaults(func=cmd_sandbox_status)
    loopback = ssub.add_parser(
        "allow-loopback", help="libera 127.0.0.1 para os plugins isolados (administrador)"
    )
    loopback.set_defaults(func=cmd_allow_loopback)
