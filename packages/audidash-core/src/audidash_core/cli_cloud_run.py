"""``audidash run`` of a ``cloud_api`` plugin: the per-credential consent and the cloud run.

A plugin only ever receives the short-lived tokens its manifest declares AND the user approved.
Official and verified plugins are approved as declared; for a community plugin each declared
token is asked for, in a terminal, one by one. ``--yes`` never answers these questions: it
consents to the source review, not to handing a cloud token to unreviewed code.
"""

import argparse
import sys

from audidash_core import sandbox
from audidash_core.catalog import CatalogEntry, Trust
from audidash_core.cli_common import UsageError
from audidash_core.cli_remote_run import ask_yes, say
from audidash_core.cli_server import ServerCliError, UploadPlan
from audidash_core.client import cloud
from audidash_core.client.config import ClientError
from audidash_core.interpreter import python_for_plugins
from audidash_core.manifest import (
    EPHEMERAL_CREDENTIAL_NAMES,
    Connection,
    PluginManifest,
    TargetType,
)
from audidash_core.messages import CLOUD_CONSENT_NOTE
from audidash_core.runner_common import RunInput, RunResult

PROVIDER_LABELS = {"aws": "AWS", "azure": "Azure", "gcp": "GCP"}
NO_TERMINAL = (
    "--yes não libera credenciais de nuvem para plugins da comunidade: execute em um terminal "
    "interativo e responda a cada pergunta."
)


def is_cloud(manifest: PluginManifest) -> bool:
    return manifest.connection is Connection.cloud_api


def cloud_target_type(
    args: argparse.Namespace, manifest: PluginManifest, plan: UploadPlan
) -> TargetType:
    """The run's target type is the asset's own type (the provider follows it)."""
    kind = plan.asset.asset_type
    if kind not in manifest.targets:
        allowed = ", ".join(t.value for t in manifest.targets)
        raise UsageError(f"plugin {manifest.id} supports target types: {allowed}")
    if args.target_type and args.target_type != kind.value:
        raise UsageError(
            f"--target-type {args.target_type} does not match the asset ({kind.value})"
        )
    return kind


def _prompt_for(entry: CatalogEntry, name: str, kind: TargetType) -> str:
    provider = PROVIDER_LABELS.get(kind.value, kind.value)
    return (
        f"O plugin {entry.manifest.id} ({entry.trust.value}) quer receber {name} "
        f"(token temporário de {provider}). Permitir? [s/N] "
    )


def consented_credentials(entry: CatalogEntry, kind: TargetType) -> frozenset[str]:
    """The ephemeral names the user agreed to hand to a community plugin (none by default)."""
    declared = sorted(frozenset(entry.manifest.credentials) & EPHEMERAL_CREDENTIAL_NAMES)
    if entry.trust is not Trust.community or not declared:
        return frozenset()
    if not sys.stdin.isatty():
        say(NO_TERMINAL, stderr=True)
        return frozenset()
    say(CLOUD_CONSENT_NOTE, stderr=True)
    return frozenset(name for name in declared if ask_yes(_prompt_for(entry, name, kind)))


def approved_credentials(entry: CatalogEntry, plan: UploadPlan) -> frozenset[str]:
    """What ``run_cloud_for_asset`` may mint: the façade's own policy over the consent.

    A run that is going to be blocked anyway (no saved target, changed address, wrong asset)
    asks for nothing: the façade then reports the reason.
    """
    if cloud.preflight_cloud(plan.asset, entry.manifest, plan.directory) is not None:
        return frozenset()
    consented = consented_credentials(entry, plan.asset.asset_type)
    return cloud.approved_for(entry.trust, entry.manifest.credentials, consented)


def run_cloud_plugin(
    entry: CatalogEntry, run_input: RunInput, plan: UploadPlan, approved: frozenset[str]
) -> RunResult:
    """Run the cloud plugin on the planned asset; refusals come back as a blocked result."""
    try:
        return cloud.run_cloud_for_asset(
            entry.path,
            run_input,
            plan.asset,
            directory=plan.directory,
            manifest=entry.manifest,
            manifest_sha256=entry.manifest_sha256,
            approved_credentials=approved,
            python=python_for_plugins(),
            allow_unsandboxed=sandbox.may_run_unsandboxed(entry.trust),
        )
    except ClientError as exc:
        raise ServerCliError(str(exc)) from None
