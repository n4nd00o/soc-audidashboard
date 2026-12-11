"""Argument parser of the ``audidash`` CLI (handlers are passed in by ``cli``)."""

import argparse
from collections.abc import Callable, Mapping

from audidash_core import cli_cloud, cli_creds, cli_remote, cli_sandbox, cli_server
from audidash_core.cli_common import DEFAULT_PLUGINS_DIR
from audidash_core.manifest import TargetType
from audidash_core.scoring import Criticality

Handler = Callable[[argparse.Namespace], int]
SYNC_HELP = (
    "fetch the server's verified-plugin allowlist (needs enrol + login); a plugin whose "
    "plugin.yaml hash is listed and whose files are intact shows as 'verified'. The list is "
    "cached in the config dir (verified.json) and `run` uses that cache when present"
)
DEMO_DESCRIPTION = (
    "Needs a prior `audidash enroll` + `audidash login`. Creates the assets lab-web, lab-tls and "
    "lab-redis if missing, runs three bundled plugins against the lab targets published on "
    "127.0.0.1 by deploy/docker-compose.yml, and uploads each run."
)


def _common() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--plugins-dir", help=f"plugins directory (default ./{DEFAULT_PLUGINS_DIR})"
    )
    common.add_argument(
        "--public-key", help="override the packaged catalog public key (custom trust root)"
    )
    return common


def _add_plugins(
    sub: "argparse._SubParsersAction[argparse.ArgumentParser]",
    common: argparse.ArgumentParser,
    handlers: Mapping[str, Handler],
) -> None:
    plugins = sub.add_parser("plugins", help="list, inspect, hash and validate plugins")
    psub = plugins.add_subparsers(dest="plugins_command", required=True)
    p_list = psub.add_parser("list", parents=[common], help="list available plugins")
    p_list.add_argument("--sync-verified", action="store_true", help=SYNC_HELP)
    p_list.set_defaults(func=handlers["list"])
    p_show = psub.add_parser("show", parents=[common], help="show a plugin and its full source")
    p_show.add_argument("id")
    p_show.set_defaults(func=handlers["show"])
    p_hash = psub.add_parser("hash", help="print the files: YAML block for a plugin directory")
    p_hash.add_argument("dir")
    p_hash.set_defaults(func=handlers["hash"])
    p_val = psub.add_parser("validate", help="check every manifest and its file hashes")
    p_val.add_argument("dir", nargs="?")
    p_val.set_defaults(func=handlers["validate"])


def _add_run(
    sub: "argparse._SubParsersAction[argparse.ArgumentParser]",
    common: argparse.ArgumentParser,
    handler: Handler,
) -> None:
    run = sub.add_parser(
        "run",
        parents=[common],
        help="run a plugin: local with --target, remote or cloud on a server asset with --asset",
    )
    run.add_argument("id")
    run.add_argument("--target", help="required for local plugins; remote ones use --asset")
    run.add_argument(
        "--target-type",
        choices=[t.value for t in TargetType],
        help="default: the plugin's first supported target type",
    )
    run.add_argument("--param", action="append", default=[], metavar="K=V")
    run.add_argument("--criticality", choices=[c.value for c in Criticality], default="medium")
    run.add_argument("--json", action="store_true", help="print the RunResult JSON only")
    run.add_argument(
        "--yes",
        action="store_true",
        help="consent without prompting: community-plugin review and running as root (sudo -n) "
        "on a remote target; it never trusts an unknown SSH host key nor hands a cloud token "
        "to a community plugin",
    )
    cli_server.add_upload_args(run)
    run.set_defaults(func=handler)


def build_parser(handlers: Mapping[str, Handler]) -> argparse.ArgumentParser:
    """The full parser; ``handlers`` maps list/show/hash/validate/run/demo to their functions."""
    common = _common()
    parser = argparse.ArgumentParser(
        prog="audidash", description="SOC AudiDashboard plugin command line (student project)."
    )
    sub = parser.add_subparsers(dest="command", required=True)
    _add_plugins(sub, common, handlers)
    _add_run(sub, common, handlers["run"])
    cli_server.register(sub)
    cli_remote.register(sub)
    cli_cloud.register(sub)
    cli_creds.register(sub)
    cli_sandbox.register(sub)
    demo_cmd = sub.add_parser(
        "demo",
        parents=[common],
        help="audit the bundled lab targets (docker compose demo) and upload the results",
        description=DEMO_DESCRIPTION,
    )
    demo_cmd.set_defaults(func=handlers["demo"])
    return parser
