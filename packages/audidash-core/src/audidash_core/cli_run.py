"""``audidash run``: review, confirm, execute and report one plugin run."""

import argparse
import sys
from typing import TextIO

from audidash_core import cli_cloud_run, cli_remote_run, cli_server, sandbox
from audidash_core.catalog import CatalogEntry, Trust
from audidash_core.cli_common import (
    ETHICAL_NOTICE,
    EXIT_FAILED,
    EXIT_OK,
    EXIT_USAGE,
    UsageError,
    err,
    find,
    out,
)
from audidash_core.cli_format import (
    TROJAN_SOURCE_WARNING,
    clean,
    findings_table,
    has_invisible_chars,
    read_sources,
    render_source,
    summary,
)
from audidash_core.findings import FindingStatus
from audidash_core.interpreter import python_for_plugins
from audidash_core.manifest import Execution, PluginManifest, TargetType, matches_hashes
from audidash_core.messages import KEYRING_UNPROTECTED, UNSANDBOXED_RAN, reason_label
from audidash_core.params import ParameterError, convert_params
from audidash_core.runner import RunInput, RunResult, RunStatus, run_local
from audidash_core.scoring import Criticality, ScoredFinding, asset_score, band


def parse_params(manifest: PluginManifest, raw: list[str]) -> dict[str, object]:
    params: dict[str, object] = {}
    for item in raw:
        name, sep, value = item.partition("=")
        if not sep:
            raise UsageError(f"invalid --param {item!r}: expected k=v")
        try:
            params.update(convert_params(manifest, {name: value}))
        except ParameterError as exc:
            raise UsageError(str(exc)) from exc
    return params


# ---------------------------------------------------------------- commands


def confirm_plugin(
    entry: CatalogEntry, files: dict[str, bytes], assume_yes: bool, info: TextIO
) -> bool:
    """Trust-tier gate; True when the run may proceed.

    The manifest summary (permissions, connection, parameters) is shown for every tier;
    community plugins also show the full source of ``files`` and need confirmation.
    """
    print(summary(entry), file=info)
    print(file=info)
    if entry.trust is not Trust.community:
        err(f"Trust: {entry.trust.value} plugin {entry.manifest.id}")
        return True
    print(f"Trust: community plugin {entry.manifest.id} (unreviewed). Source:\n", file=info)
    print(render_source(files), file=info)
    if has_invisible_chars(files):
        print(f"\n{TROJAN_SOURCE_WARNING}", file=info)
    if assume_yes:
        return True
    if not sys.stdin.isatty():
        err("error: confirmation needed but stdin is not interactive; pass --yes to proceed")
        return False
    info.write("\nRun this community plugin? [y/N] ")
    info.flush()
    try:
        return sys.stdin.readline().strip().lower() in {"y", "yes"}
    except (EOFError, KeyboardInterrupt):
        return False


def report(result: RunResult, criticality: Criticality) -> None:
    out(f"Plugin: {result.plugin_id} {result.plugin_version}  Target: {result.target}")
    out(
        f"Status: {result.status.value}"
        + (f" ({reason_label(result.reason)})" if result.reason else "")
    )
    for warning in result.warnings:
        out(f"Warning: {warning}")
    if result.findings:
        print()
        print(findings_table(result.findings))
    if result.stderr_tail and result.status is not RunStatus.ok:
        print(f"\nstderr:\n{clean(result.stderr_tail)}")
    if result.status is RunStatus.ok:
        scored = [
            ScoredFinding(f.severity, f.category, FindingStatus.open) for f in result.findings
        ]
        score = asset_score(scored, criticality)
        print(f"\nAsset score: {score:.1f} ({band(score).value})")


def _reviewed_sources(entry: CatalogEntry) -> dict[str, bytes] | None:
    """The source a community plugin is reviewed by; None (after a message) when unusable."""
    if entry.trust is not Trust.community:
        return {}
    manifest = entry.manifest
    try:
        files = read_sources(entry)
    except OSError as exc:
        err(f"error: cannot read source of {manifest.id}; plugin was not run: {exc}")
        return None
    if not matches_hashes(manifest, files):
        # Only bytes matching the pinned hashes may be shown as the plugin's source.
        err(f"error: {manifest.id} files do not match plugin.yaml; plugin was not run")
        return None
    return files


def _execute(
    entry: CatalogEntry,
    run_input: RunInput,
    plan: cli_server.UploadPlan | None,
    args: argparse.Namespace,
    approved: frozenset[str] = frozenset(),
) -> RunResult:
    """Run the plugin pinned to what was reviewed; remote and cloud plugins use the asset."""
    if plan and cli_cloud_run.is_cloud(entry.manifest):
        result = cli_cloud_run.run_cloud_plugin(entry, run_input, plan, approved)
    elif plan and entry.manifest.execution is Execution.remote:
        result = cli_remote_run.run_remote_plugin(entry, run_input, plan, assume_yes=args.yes)
    else:
        result = run_local(
            entry.path,
            run_input,
            expected_manifest=entry.manifest,
            expected_manifest_sha256=entry.manifest_sha256,
            python=python_for_plugins(),
            allow_unsandboxed=sandbox.may_run_unsandboxed(entry.trust),
        )
    if result.sandboxed is False:
        err(f"aviso: {UNSANDBOXED_RAN}")
    elif result.sandboxed and not sandbox.status_protects_keyring():
        err(f"aviso: {KEYRING_UNPROTECTED}")
    return result.model_copy(update={"trust": entry.trust.value})


def _target_type(args: argparse.Namespace, manifest: PluginManifest) -> TargetType:
    target_type = TargetType(args.target_type) if args.target_type else manifest.targets[0]
    if target_type not in manifest.targets:
        allowed = ", ".join(t.value for t in manifest.targets)
        raise UsageError(f"plugin {manifest.id} supports target types: {allowed}")
    return target_type


def _asset_target_type(
    args: argparse.Namespace, manifest: PluginManifest, plan: cli_server.UploadPlan | None
) -> TargetType:
    """The target type of a cloud plugin: the one of its asset."""
    if plan is None:
        raise UsageError("a cloud plugin needs --asset NAME")
    return cli_cloud_run.cloud_target_type(args, manifest, plan)


def _finish(result: RunResult, plan: cli_server.UploadPlan | None, args: argparse.Namespace) -> int:
    if args.json:
        print(result.model_dump_json())
    else:
        report(result, Criticality(args.criticality))
    if result.status is not RunStatus.ok:
        if plan and plan.upload:
            err("not uploaded: the run did not finish ok")
        return EXIT_FAILED
    if plan and plan.upload and cli_server.upload_result(plan, result, json_mode=args.json):
        return EXIT_FAILED
    return EXIT_OK


def cmd_run(args: argparse.Namespace) -> int:
    entry = find(args, args.id, cli_server.cached_verified())
    manifest = entry.manifest
    is_cloud = cli_cloud_run.is_cloud(manifest)
    early_type = None if is_cloud else _target_type(args, manifest)
    params = parse_params(manifest, args.param)
    needs_asset = is_cloud or manifest.execution is Execution.remote
    if not needs_asset and not args.target:
        raise UsageError("--target is required for a local plugin")
    # Validates --upload/--asset before anything runs (remote and cloud plugins need an asset).
    plan = cli_server.prepare_upload(args, remote=needs_asset)
    target_type = early_type or _asset_target_type(args, manifest, plan)
    err(ETHICAL_NOTICE)
    files = _reviewed_sources(entry)
    if files is None:
        return EXIT_FAILED
    info = sys.stderr if args.json else sys.stdout
    if not confirm_plugin(entry, files, args.yes, info) or not cli_remote_run.confirm_root(
        manifest, args.yes
    ):
        err("aborted: plugin was not run")
        return EXIT_USAGE
    if plan is not None:
        cli_server.accept_target(plan)
    run_input = RunInput(
        target=plan.target if plan else args.target,
        target_type=target_type,
        parameters=params,
        credentials={},
    )
    approved = cli_cloud_run.approved_credentials(entry, plan) if is_cloud and plan else frozenset()
    return _finish(_execute(entry, run_input, plan, args, approved), plan, args)
