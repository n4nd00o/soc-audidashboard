"""What the user reviews before a run, and the checks that it is still what runs."""

from collections.abc import Iterable

from audidash_core.catalog import CatalogEntry, Trust
from audidash_core.manifest import ManifestError, read_manifest

from audidash_desktop.pages.catalog import integrity_ok, read_for_display
from audidash_desktop.pages.run_labels import (
    INTEGRITY_REFUSED,
    OVERSIZE_REFUSED,
    UNREADABLE_REFUSED,
)


def review_files(entry: CatalogEntry) -> tuple[dict[str, bytes] | None, str | None]:
    """The (bounded) sources shown for review, or ``(None, PT-BR reason)`` when it must not run."""
    try:
        # Bounded reads (512 KiB per file): a huge file can never freeze the GUI thread.
        files, oversize = read_for_display(entry)
    except OSError:
        return None, UNREADABLE_REFUSED
    if oversize and entry.trust is Trust.community:
        return None, OVERSIZE_REFUSED  # a community review needs the whole source
    if not integrity_ok(entry.manifest, files, oversize):
        # Only bytes matching the pinned hashes may be shown as the plugin's source.
        # Oversize files (official/verified) are verified in full by the runner.
        return None, INTEGRITY_REFUSED
    return files, None


def still_as_reviewed(entries: Iterable[CatalogEntry], entry: CatalogEntry) -> bool:
    """The catalog's current entry for this id is exactly what was confirmed."""
    matches = [e for e in entries if e.manifest.id == entry.manifest.id]
    if len(matches) != 1:
        return False
    current = matches[0]
    if (
        current.trust is not entry.trust
        or current.manifest_sha256 != entry.manifest_sha256
        or current.manifest != entry.manifest
        or current.path != entry.path
    ):
        return False
    try:
        _, on_disk_sha = read_manifest(entry.path)
        files, oversize = read_for_display(entry)
    except (ManifestError, OSError):
        return False
    if oversize and entry.trust is Trust.community:
        return False
    return on_disk_sha == entry.manifest_sha256 and integrity_ok(entry.manifest, files, oversize)
