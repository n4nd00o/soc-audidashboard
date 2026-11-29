"""``audidash`` command line: list, inspect, hash, validate and run plugins."""

import argparse
import sys
from pathlib import Path

import yaml

from audidash_core import cli_server, demo
from audidash_core.catalog import Trust
from audidash_core.cli_common import (
    DEFAULT_PLUGINS_DIR,
    EXIT_FAILED,
    EXIT_INTERRUPTED,
    EXIT_OK,
    EXIT_USAGE,
    UsageError,
    catalog,
    err,
    find,
    out,
    plugins_dir,
)
from audidash_core.cli_format import (
    TROJAN_SOURCE_WARNING,
    has_invisible_chars,
    read_sources,
    render_source,
    summary,
    table,
)
from audidash_core.cli_parser import build_parser
from audidash_core.cli_run import cmd_run
from audidash_core.manifest import (
    IntegrityError,
    ManifestError,
    compute_hashes,
    load_manifest,
    verify_integrity,
)

_HASH_SKIP_NAMES = {"plugin.yaml", "README.md"}
_HASH_SKIP_DIRS = {"tests", "__pycache__"}

__all__ = ["DEFAULT_PLUGINS_DIR", "EXIT_FAILED", "EXIT_OK", "EXIT_USAGE", "UsageError", "main"]


def cmd_list(args: argparse.Namespace) -> int:
    verified = cli_server.sync_verified() if args.sync_verified else frozenset()
    entries = catalog(args, verified)
    rows = [
        [
            e.manifest.id,
            e.manifest.version,
            e.trust.value,
            e.manifest.runtime.value,
            ",".join(t.value for t in e.manifest.targets),
        ]
        for e in entries
    ]
    print(table(["ID", "VERSION", "TRUST", "RUNTIME", "TARGETS"], rows))
    return EXIT_OK


def cmd_show(args: argparse.Namespace) -> int:
    entry = find(args, args.id)
    try:
        files = read_sources(entry)
    except OSError as exc:
        err(f"error: cannot read source of {entry.manifest.id}: {exc}")
        return EXIT_FAILED
    print(summary(entry))
    print()
    if has_invisible_chars(files):
        print(TROJAN_SOURCE_WARNING)
    print(render_source(files))
    return EXIT_OK


def _hash_targets(plugin_dir: Path) -> list[str]:
    if (plugin_dir / "plugin.yaml").is_file():
        return list(load_manifest(plugin_dir).files)
    found: list[str] = []
    for path in plugin_dir.rglob("*"):
        relative = path.relative_to(plugin_dir)
        if path.is_symlink() or not path.is_file():
            continue
        if relative.parts[0] in _HASH_SKIP_DIRS or "__pycache__" in relative.parts:
            continue
        if len(relative.parts) == 1 and relative.name in _HASH_SKIP_NAMES:
            continue
        found.append(relative.as_posix())
    return found


def cmd_hash(args: argparse.Namespace) -> int:
    plugin_dir = Path(args.dir)
    if not plugin_dir.is_dir():
        raise UsageError(f"{plugin_dir} is not a directory")
    try:
        hashes = compute_hashes(plugin_dir, sorted(_hash_targets(plugin_dir)))
    except (ManifestError, OSError) as exc:
        err(f"error: {exc}")
        return EXIT_FAILED
    print(yaml.safe_dump({"files": hashes}, default_flow_style=False, sort_keys=True), end="")
    return EXIT_OK


def _validate_one(plugin_dir: Path) -> str | None:
    """Return an error message, or None when the plugin is valid."""
    try:
        verify_integrity(plugin_dir, load_manifest(plugin_dir))
    except (ManifestError, IntegrityError, OSError) as exc:
        return str(exc)
    return None


def cmd_validate(args: argparse.Namespace) -> int:
    root = Path(args.dir) if args.dir else Path(DEFAULT_PLUGINS_DIR)
    if not root.is_dir():
        raise UsageError(f"{root} is not a directory")
    if (root / "plugin.yaml").is_file():
        candidates = [root]
    else:
        candidates = sorted(p for p in root.iterdir() if (p / "plugin.yaml").is_file())
    failures = 0
    for plugin_dir in candidates:
        problem = _validate_one(plugin_dir)
        if problem is None:
            out(f"ok      {plugin_dir.name}")
        else:
            failures += 1
            err(f"FAILED  {plugin_dir.name}: {problem}")
    if not candidates:
        err(f"error: no plugins found in {root}")
        return EXIT_FAILED
    return EXIT_FAILED if failures else EXIT_OK


def cmd_demo(args: argparse.Namespace) -> int:
    """Run the three lab audits against the compose demo stack and upload them."""
    entries = {e.manifest.id: e for e in catalog(args, cli_server.cached_verified())}
    missing = [r.plugin_id for r in demo.LAB_RUNS if r.plugin_id not in entries]
    if missing:
        raise UsageError(f"demo plugins not found in {plugins_dir(args)}: {', '.join(missing)}")
    plugins_args = ["--plugins-dir", str(plugins_dir(args))]
    if args.public_key:
        plugins_args += ["--public-key", args.public_key]
    community = frozenset(i for i, e in entries.items() if e.trust is Trust.community)
    wanted = frozenset(r.plugin_id for r in demo.LAB_RUNS)
    return demo.run_demo(plugins_args=plugins_args, community=community & wanted, run_cli=main)


# ---------------------------------------------------------------- parser


HANDLERS = {
    "list": cmd_list,
    "show": cmd_show,
    "hash": cmd_hash,
    "validate": cmd_validate,
    "run": cmd_run,
    "demo": cmd_demo,
}


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    parser = build_parser(HANDLERS)
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else EXIT_USAGE
    try:
        return int(args.func(args))
    except UsageError as exc:
        err(f"error: {exc}")
        return EXIT_USAGE
    except cli_server.ServerCliError as exc:
        err(f"error: {exc}")
        return EXIT_USAGE if exc.usage else EXIT_FAILED
    except KeyboardInterrupt:
        err("interrupted")
        return EXIT_INTERRUPTED


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
