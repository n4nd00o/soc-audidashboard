"""Pieces shared by the ``audidash`` command modules: exit codes, output and the catalog."""

import argparse
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from audidash_core.catalog import (
    CatalogEntry,
    load_catalog,
    load_public_key,
    packaged_public_key,
)
from audidash_core.cli_format import clean_line

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2
EXIT_INTERRUPTED = 130

DEFAULT_PLUGINS_DIR = "plugins"
ETHICAL_NOTICE = (
    "NOTICE: use audidash only on infrastructure you are authorized to audit. "
    "Unauthorized scanning may be illegal."
)


class UsageError(Exception):
    """Invalid command-line input (exit code 2)."""


def err(message: str) -> None:
    """Print one sanitized line to stderr (messages may embed plugin-controlled text)."""
    print(clean_line(message), file=sys.stderr)


def out(message: str) -> None:
    """Print one sanitized line to stdout."""
    print(clean_line(message))


def plugins_dir(args: argparse.Namespace) -> Path:
    return Path(args.plugins_dir) if args.plugins_dir else Path(DEFAULT_PLUGINS_DIR)


def _packaged_key() -> Ed25519PublicKey | None:
    """The maintainer's catalog key shipped inside the package, if any.

    The trust root never comes from the (untrusted) plugins directory.
    """
    try:
        return packaged_public_key()
    except (ValueError, OSError) as exc:
        err(f"warning: ignoring malformed packaged public key: {exc}")
        return None


def _load_key(args: argparse.Namespace) -> Ed25519PublicKey | None:
    """Explicit --public-key override, else the packaged key; None means all community."""
    if not args.public_key:
        return _packaged_key()
    path = Path(args.public_key)
    err(f"notice: using custom trust root {path}")
    if not path.exists():
        err(f"warning: public key {path} not found; treating all plugins as community")
        return None
    try:
        return load_public_key(path)
    except (ValueError, OSError) as exc:
        err(f"warning: ignoring malformed public key {path}: {exc}")
        return None


def catalog(args: argparse.Namespace, verified: frozenset[str] = frozenset()) -> list[CatalogEntry]:
    return load_catalog(plugins_dir(args), _load_key(args), verified)


def find(
    args: argparse.Namespace, plugin_id: str, verified: frozenset[str] = frozenset()
) -> CatalogEntry:
    matches = [e for e in catalog(args, verified) if e.manifest.id == plugin_id]
    if len(matches) > 1:
        dirs = ", ".join(str(e.path) for e in matches)
        raise UsageError(f"ambiguous plugin id {plugin_id!r}: found in {dirs}")
    if not matches:
        raise UsageError(f"unknown plugin {plugin_id!r} in {plugins_dir(args)}")
    return matches[0]
