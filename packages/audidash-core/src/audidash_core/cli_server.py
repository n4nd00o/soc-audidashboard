"""CLI handlers that talk to the AudiDashboard server: enroll, login, assets and run --upload."""

from __future__ import annotations

import argparse
import getpass
import re
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import httpx

from audidash_core.cli_format import clean_line, table
from audidash_core.client import config as client_config
from audidash_core.client import identity, invite, local_targets, service
from audidash_core.client import remote as remote_service
from audidash_core.client.api import AssetInfo
from audidash_core.client.config import ClientConfig, ClientError
from audidash_core.client.service import AssetOutcome, AssetSpec, EnrollRequest
from audidash_core.runner import RunResult
from audidash_core.scoring import band

__all__ = ["AssetOutcome", "AssetSpec"]  # re-exported for the demo

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")

ENROLL_HELP = (
    "enrol this device: generate a key and CSR locally and exchange a single-use token for a "
    "client certificate. Trust model: the CLI first downloads the public CA certificate "
    "(/ca.pem) and, with --ca-fingerprint (printed by `audidash-server show-ca-fingerprint`), "
    "checks it BEFORE sending the token, which then travels only over TLS verified against "
    "that CA. --insecure-first-contact skips the check: it shows the downloaded fingerprint "
    "and asks for confirmation, then sends the token over TLS verified against the CA you "
    "confirmed (trust on first use). If that CA was an interceptor's, they could capture "
    "the token and enrol their own device. The private key never leaves this machine."
)


class ServerCliError(Exception):
    """A one-line failure; `usage` selects exit code 2 instead of 1."""

    def __init__(self, message: str, *, usage: bool = False) -> None:
        super().__init__(message)
        self.usage = usage


def make_transport(directory: Path) -> httpx.BaseTransport | None:
    """Test seam: production always uses real mTLS (None = httpx default transport)."""
    return None


def _say(message: str, *, stderr: bool = False) -> None:
    print(clean_line(message), file=sys.stderr if stderr else sys.stdout)


def _https_url(raw: str, option: str) -> str:
    try:
        return service.validate_https_url(raw, option)
    except ClientError as exc:
        raise ServerCliError(str(exc), usage=True) from None


def prompt(read: Callable[[], str]) -> str:
    """Run one interactive prompt; Ctrl-C / closed stdin become a clean one-line error."""
    try:
        return read()
    except (EOFError, KeyboardInterrupt):
        raise ServerCliError("input cancelled or closed; nothing was changed") from None


def read_secret(label: str) -> str:
    """Hidden prompt for a secret. Deliberately separate from `prompt`/`_say`: the value is
    returned to the caller only and never passes through any code path that prints."""
    try:
        return getpass.getpass(f"{label}: ")
    except (EOFError, KeyboardInterrupt):
        raise ServerCliError("input cancelled or closed; nothing was changed") from None


def _directory() -> Path:
    return client_config.default_config_dir()


def _load(directory: Path) -> ClientConfig:
    try:
        return service.require_enrolled(directory)
    except ClientError as exc:
        raise ServerCliError(str(exc)) from None


# ---------------------------------------------------------------- enroll


def _confirm_insecure_ca(fingerprint: str) -> None:
    """Show the downloaded CA fingerprint and require an explicit "y" before the token leaves."""
    _say(
        "WARNING: --insecure-first-contact: the server's identity is not verified. "
        "The token will be sent only to a server holding the CA below; if that CA belongs "
        "to an interceptor, they can read the single-use token and enrol their own device "
        "in your place. Compare the CA fingerprint below with the one the server "
        "administrator gave you.",
        stderr=True,
    )
    _say(f"CA certificate SHA-256 fingerprint: {fingerprint}", stderr=True)
    answer = prompt(lambda: input("Trust this CA and send the enrolment token? [y/N] "))
    if answer.strip().lower() not in ("y", "yes"):
        raise ServerCliError("enrolment aborted: the CA fingerprint was not confirmed")


_INVITE_CONFLICTS = ("server", "api", "token", "ca_fingerprint", "insecure_first_contact")


def _apply_invite(args: argparse.Namespace) -> None:
    """Fill the enrolment options from a pasted invite (read without echo)."""
    if any(getattr(args, option) for option in _INVITE_CONFLICTS):
        raise ServerCliError(
            "--invite already carries the server, API, token and CA fingerprint", usage=True
        )
    try:
        parsed = invite.decode(read_secret("Invite (dashboard › Dispositivos)"))
    except invite.InviteError as exc:
        raise ServerCliError(f"invalid invite: {exc}") from None
    args.server, args.api, args.token = parsed.dashboard, parsed.api, parsed.token
    args.ca_fingerprint = parsed.ca_sha256
    args.name = args.name or parsed.name


def cmd_enroll(args: argparse.Namespace) -> int:
    if args.invite:
        _apply_invite(args)
    elif not (args.server and args.api and args.name):
        raise ServerCliError("pass --invite, or --server, --api and --name", usage=True)
    dashboard = _https_url(args.server, "--server")
    api = _https_url(args.api, "--api")
    if _CONTROL.search(args.name) or not args.name.strip() or len(args.name) > 128:
        raise ServerCliError("--name must be 1-128 printable characters", usage=True)
    expected: str | None = None
    if args.ca_fingerprint:
        expected = identity.normalize_fingerprint(args.ca_fingerprint)
        if expected is None:
            raise ServerCliError("--ca-fingerprint must be a SHA-256 hex digest", usage=True)
    elif not args.insecure_first_contact:
        raise ServerCliError(
            "pass --ca-fingerprint SHA256 (printed by the server) to verify the CA on first "
            "contact, or --insecure-first-contact to accept the risk",
            usage=True,
        )
    directory = _directory()
    try:
        service.check_can_enroll(directory, args.force)
        # 1. Download the (public) CA certificate and check it BEFORE anything secret is sent.
        ca_pem, actual = service.fetch_server_ca(dashboard, transport=make_transport(directory))
        if expected is not None:
            service.verify_ca(ca_pem, expected)
    except ClientError as exc:
        raise ServerCliError(str(exc)) from None
    if expected is None:
        _confirm_insecure_ca(actual)

    # 2. Only now ask for / send the token, always over TLS verified against that CA: checked
    #    against --ca-fingerprint, or confirmed by the user (explicit insecure opt-in, TOFU).
    token = (args.token or read_secret("Enrolment token")).strip()
    if not token:
        raise ServerCliError("an enrolment token is required", usage=True)
    try:
        result = service.enroll(
            EnrollRequest(dashboard, api, args.name, expected),
            token,
            ca_pem=ca_pem,
            directory=directory,
            transport=make_transport(directory),
            force=args.force,
            confirmed_fingerprint=actual,
        )
    except ClientError as exc:
        raise ServerCliError(str(exc)) from None
    _say(f"Enrolled device {result.device_id} (CA sha256 {actual}).")
    _say(f"Identity saved in {directory}. Next: `audidash login`.")
    return 0


# ---------------------------------------------------------------- login / assets


def _stdin_line(what: str) -> str:
    line = sys.stdin.readline()
    if not line:
        raise ServerCliError(f"{what} expected on stdin but it was empty")
    return line.rstrip("\r\n")


def _login_with_code(directory: Path) -> int:
    code = read_secret("Login code (dashboard › Acesso pela CLI)").strip()
    if not code:
        raise ServerCliError("a login code is required", usage=True)
    try:
        grant = service.login_with_code(
            code, directory=directory, transport=make_transport(directory)
        )
    except ClientError as exc:
        raise ServerCliError(f"login failed: {exc}") from None
    _say(f"Logged in; session valid until {grant.expires_at.isoformat()}.")
    return 0


def cmd_login(args: argparse.Namespace) -> int:
    directory = _directory()
    _load(directory)
    if args.code:
        if args.username or args.password_stdin or args.totp_code:
            raise ServerCliError("--code cannot be combined with other login options", usage=True)
        return _login_with_code(directory)
    if args.password_stdin and not args.username:
        raise ServerCliError("--password-stdin needs --username", usage=True)
    username = (args.username or prompt(lambda: input("Username: "))).strip()
    if not username:
        raise ServerCliError("username is required", usage=True)
    password = _stdin_line("password") if args.password_stdin else read_secret("Password")
    totp = (args.totp_code or prompt(lambda: input("TOTP code: "))).strip()
    try:
        grant = service.login(
            username, password, totp, directory=directory, transport=make_transport(directory)
        )
    except ClientError as exc:
        raise ServerCliError(f"login failed: {exc}") from None
    _say(f"Logged in as {username}; session valid until {grant.expires_at.isoformat()}.")
    return 0


def _list_assets(directory: Path) -> list[AssetInfo]:
    try:
        return service.list_assets(directory=directory, transport=make_transport(directory))
    except ClientError as exc:
        raise ServerCliError(str(exc)) from None


def cmd_assets(args: argparse.Namespace) -> int:
    assets = _list_assets(_directory())
    rows = [[a.name, a.address or "-", a.asset_type.value, a.criticality.value] for a in assets]
    print(table(["NAME", "ADDRESS", "TYPE", "CRITICALITY"], rows))
    return 0


def ensure_assets(specs: list[AssetSpec]) -> dict[str, AssetOutcome]:
    directory = _directory()
    try:
        return service.ensure_assets(
            specs, directory=directory, transport=make_transport(directory)
        )
    except ClientError as exc:
        raise ServerCliError(str(exc)) from None


def dashboard_url() -> str:
    return _load(_directory()).dashboard_url


# ---------------------------------------------------------------- verified allowlist


def sync_verified() -> frozenset[str]:
    """Fetch the server's verified-manifest allowlist and cache it for later `run`s."""
    directory = _directory()
    try:
        return service.sync_verified(directory=directory, transport=make_transport(directory))
    except ClientError as exc:
        raise ServerCliError(str(exc)) from None


def cached_verified() -> frozenset[str]:
    """Allowlist from the last `plugins list --sync-verified` (empty if never synced or >24 h)."""
    hashes, stale = service.cached_verified(_directory())
    if stale:
        print(
            "warning: cached verified-plugin list is older than 24 h and was ignored; "
            "run `audidash plugins list --sync-verified` to refresh it",
            file=sys.stderr,
        )
    return hashes


# ---------------------------------------------------------------- run --upload


@dataclass(frozen=True)
class UploadPlan:
    directory: Path
    asset: AssetInfo
    target: str
    upload: bool = True  # False: the asset is only the run's subject (remote plugins)
    local: bool = False  # the plugin runs here, against the address the server gave


# Only what an address needs: anything else is never put in a command to copy.
_PLAIN_ADDRESS = re.compile(r"[A-Za-z0-9\[][A-Za-z0-9._:/\[\]-]*")


def _hold_the_address(directory: Path, asset: AssetInfo, target: str, *, typed: bool) -> None:
    """Name the address and refuse one the server changed, unless the person typed it."""
    try:
        before = local_targets.changed_from(directory, asset.id, asset.name, target)
    except ClientError as exc:
        raise ServerCliError(str(exc)) from None
    if before is not None and not typed:
        advice = "Confira com quem administra o servidor antes de continuar."
        if _PLAIN_ADDRESS.fullmatch(target):
            advice = f"Se a mudança é esperada, rode de novo com --target {target}"
        raise ServerCliError(
            f"o endereço do ativo {asset.name!r} mudou no servidor: era {before!r}, agora é "
            f"{target!r}. Nada foi executado. {advice}",
            usage=True,
        )
    _say(f"Alvo: {target}", stderr=True)


def accept_target(plan: UploadPlan) -> None:
    """Remember the address of a local run, once the person confirmed it."""
    if not plan.local:
        return
    try:
        local_targets.remember(plan.directory, plan.asset.id, plan.asset.name, plan.target)
    except ClientError as exc:
        raise ServerCliError(str(exc)) from None


def prepare_upload(args: argparse.Namespace, *, remote: bool = False) -> UploadPlan | None:
    """Validate --upload/--asset BEFORE running the plugin; None when there is no asset to use.

    A remote plugin always needs its asset (its address is the target); then --upload only
    decides whether the result is sent afterwards.
    """
    if remote and not args.asset:
        raise ServerCliError("plugins remotos e de nuvem precisam de --asset NOME", usage=True)
    if not args.upload and not remote:
        if args.asset:
            raise ServerCliError("--asset needs --upload", usage=True)
        return None
    if not args.asset:
        raise ServerCliError("--upload needs --asset NAME", usage=True)
    directory = _directory()
    assets = _list_assets(directory)
    try:
        asset = remote_service.resolve_asset(assets, args.asset)
    except ClientError as exc:
        raise ServerCliError(str(exc), usage=True) from None
    accepted = {asset.name, asset.address} - {None}
    if args.target is not None and args.target not in accepted:
        raise ServerCliError(
            f"--target {args.target!r} does not match asset {asset.name!r} "
            f"(name or address {asset.address!r})",
            usage=True,
        )
    target = asset.address or args.target or asset.name
    if not remote:  # remote and cloud plugins have their own pinned address
        _hold_the_address(directory, asset, target, typed=args.target == target)
    return UploadPlan(directory, asset, target, upload=bool(args.upload), local=not remote)


def upload_result(plan: UploadPlan, result: RunResult, *, json_mode: bool) -> int:
    """Upload a finished local run; local output has already been printed."""
    try:
        summary = service.upload(
            result,
            plan.asset.name,
            directory=plan.directory,
            transport=make_transport(plan.directory),
        )
    except ClientError as exc:
        _say(f"error: upload failed: {exc}", stderr=True)
        return 1
    _say(
        f"Uploaded: {summary.new} new, {summary.updated} updated, "
        f"{summary.auto_resolved} auto-resolved — asset score {summary.asset_score:.1f} "
        f"({band(summary.asset_score).value})",
        stderr=json_mode,
    )
    return 0


# ---------------------------------------------------------------- parser wiring


def register(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    enroll = sub.add_parser(
        "enroll", help="enrol this device with a server", description=ENROLL_HELP
    )
    enroll.add_argument(
        "--invite",
        action="store_true",
        help="paste the invite from the dashboard (Dispositivos) instead of the options below; "
        "it is asked without echo, never taken from the command line",
    )
    enroll.add_argument("--server", help="dashboard URL, e.g. https://host:8443")
    enroll.add_argument("--api", help="mTLS API URL, e.g. https://host:9443")
    enroll.add_argument(
        "--token",
        help="single-use enrolment token; write --token=VALUE (tokens can start with '-'); "
        "omit to be prompted",
    )
    enroll.add_argument("--name", help="device name (with --invite: overrides the invite's)")
    enroll.add_argument("--ca-fingerprint", metavar="SHA256", help="expected CA SHA-256 (hex)")
    enroll.add_argument(
        "--insecure-first-contact",
        action="store_true",
        help="skip the fingerprint check: show the CA fingerprint and ask before sending the token",
    )
    enroll.add_argument("--force", action="store_true", help="replace an existing identity")
    enroll.set_defaults(func=cmd_enroll)

    login = sub.add_parser("login", help="log in (username, password, TOTP) to get an API token")
    login.add_argument("--username", help="skip the username prompt")
    login.add_argument(
        "--code",
        action="store_true",
        help="log in with a one-time code from the dashboard (Acesso pela CLI; SSO users); "
        "the code is asked without echo, never taken from the command line",
    )
    login.add_argument(
        "--password-stdin",
        action="store_true",
        help="for automation: read the password as one line of stdin (needs --username)",
    )
    login.add_argument(
        "--totp-code",
        metavar="CODE",
        help="for automation: one-time code given on the command line instead of a prompt "
        "(acceptable only because the code expires within seconds)",
    )
    login.set_defaults(func=cmd_login)

    assets = sub.add_parser("assets", help="list the server's assets")
    assets.set_defaults(func=cmd_assets)


def add_upload_args(run: argparse.ArgumentParser) -> None:
    run.add_argument("--upload", action="store_true", help="upload the result to the server")
    run.add_argument("--asset", metavar="NAME", help="server asset the run belongs to")
