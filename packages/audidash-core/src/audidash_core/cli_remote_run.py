"""Prompts of a remote ``run``: the root warning and the SSH host-key decision.

An unknown host key is shown (host, port, type, SHA-256 fingerprint) and trusted only after an
interactive yes; ``--yes`` never trusts a key, and a CHANGED key is refused with a warning and
never offered for trust.
"""

import sys
from collections.abc import Callable
from pathlib import Path

from audidash_core.catalog import CatalogEntry
from audidash_core.cli_format import clean_line
from audidash_core.cli_server import ServerCliError, UploadPlan
from audidash_core.client import config as client_config
from audidash_core.client import remote
from audidash_core.client.config import ClientError
from audidash_core.manifest import PluginManifest
from audidash_core.remote.hostkeys import HostKeyStore
from audidash_core.runner_common import HostKeyInfo, RunInput, RunResult

ROOT_WARNING = "Atenção: este plugin executa como root (sudo -n) no alvo."
YES_ANSWERS = frozenset({"s", "sim", "y", "yes"})


def say(message: str, *, stderr: bool = False) -> None:
    print(clean_line(message), file=sys.stderr if stderr else sys.stdout)


def directory() -> Path:
    return client_config.default_config_dir()


def store() -> HostKeyStore:
    return HostKeyStore(directory() / "known_hosts")


def ask_yes(prompt: str) -> bool:
    """One interactive question; only an explicit yes typed at a terminal counts.

    Without a terminal (piped stdin) nothing is read: ``echo s | audidash run`` never trusts a
    key or confirms root. The question goes to stderr so ``run --json`` keeps stdout clean.
    """
    if not sys.stdin.isatty():
        say("confirme de forma interativa: não há terminal para perguntar", stderr=True)
        return False
    print(prompt, end="", file=sys.stderr, flush=True)
    try:
        return input().strip().lower() in YES_ANSWERS
    except (EOFError, KeyboardInterrupt):
        print(file=sys.stderr)
        return False


def confirm_root(manifest: PluginManifest, assume_yes: bool) -> bool:
    """A root plugin runs ``sudo -n`` on the target: ``--yes`` or an interactive yes consents."""
    if manifest.privilege != "root":
        return True
    say(ROOT_WARNING, stderr=True)
    return assume_yes or ask_yes("Executar como root no alvo? [s/N] ")


def _show_unknown(info: HostKeyInfo) -> None:
    say(f"Chave de host desconhecida: {info.host}:{info.port}", stderr=True)
    say(f"  Tipo: {info.key_type or 'desconhecido'}", stderr=True)
    say(f"  Impressão digital (SHA-256): {info.fingerprint}", stderr=True)


def _warn_changed(info: HostKeyInfo) -> None:
    where = f"{info.host}:{info.port}"
    say(
        f"ATENÇÃO: a chave do host {where} MUDOU. Possível interceptação (man-in-the-middle); "
        "nada foi enviado.",
        stderr=True,
    )
    say(f"  Esperada: {info.expected}", stderr=True)
    say(f"  Recebida: {info.fingerprint}", stderr=True)
    say(
        "Se a mudança for legítima, remova a chave antiga e execute de novo: "
        f"audidash hostkeys forget {info.host} --port {info.port}",
        stderr=True,
    )


def run_with_host_key_trust(run_once: Callable[[], RunResult], *, assume_yes: bool) -> RunResult:
    """Run; on an unknown host key ask the user, trust it and retry exactly once."""
    result = run_once()
    info = result.host_key
    if info is None:
        return result
    if result.reason == "host_key_changed":
        _warn_changed(info)
        return result
    if result.reason != "host_key_unknown":
        return result
    _show_unknown(info)
    if assume_yes:
        say(
            "--yes não confia em chaves de host novas: execute de forma interativa (sem --yes) "
            "e confira a impressão digital; `audidash hostkeys list` mostra as já confiáveis.",
            stderr=True,
        )
        return result
    if not ask_yes("Confiar nesta chave? [s/N] "):
        say("Chave não confiada; nada foi executado.", stderr=True)
        return result
    try:
        remote.trust_host_key(info, confirmed=True, store=store())
    except ClientError as exc:
        raise ServerCliError(f"não foi possível confiar na chave: {exc}") from None
    return run_once()


def run_remote_plugin(
    entry: CatalogEntry, run_input: RunInput, plan: UploadPlan, *, assume_yes: bool
) -> RunResult:
    """Run a remote plugin on the planned asset, with the host-key prompt."""
    known_hosts = store()

    def run_once() -> RunResult:
        return remote.run_remote_for_asset(
            entry.path,
            run_input,
            plan.asset,
            directory=plan.directory,
            manifest=entry.manifest,
            manifest_sha256=entry.manifest_sha256,
            store=known_hosts,
            root_confirmed=True,  # confirm_root already ran in the CLI
        )

    try:
        return run_with_host_key_trust(run_once, assume_yes=assume_yes)
    except ClientError as exc:
        raise ServerCliError(str(exc)) from None
