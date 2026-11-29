"""The shipped catalog: index.json lists every plugin and index.sig signs it.

Only the maintainer holds the Ed25519 key, so a change to the plugins needs a re-sign:

    uv run python tools/sign_catalog.py sign --plugins-dir plugins --private-key <path-to-key>
"""

import base64
from pathlib import Path

import pytest
from audidash_core.catalog import (
    INDEX_NAME,
    SIGNATURE_NAME,
    build_index,
    packaged_public_key,
    verify_index,
)

PLUGINS_DIR = Path(__file__).resolve().parent.parent

# index.json is deliberately NOT regenerated here (that would invalidate index.sig and make every
# bundled plugin "community"). Remove STALE once the maintainer has re-signed: strict=True turns
# the XPASS into a failure, so the marker cannot outlive the stale catalog.
STALE = pytest.mark.xfail(
    strict=True,
    reason=(
        "signature stale pending maintainer re-sign: index.json/index.sig still describe the "
        "three original plugins, not the 11 wave-1 remote plugins"
    ),
)


@STALE
def test_index_json_lists_every_plugin_with_its_current_hashes() -> None:
    shipped = (PLUGINS_DIR / INDEX_NAME).read_bytes()
    assert shipped == build_index(PLUGINS_DIR), (
        "plugins/index.json is out of date: regenerate it (tools/sign_catalog.py sign) "
        "and have the maintainer re-sign the catalog"
    )


def test_index_signature_verifies_with_the_packaged_key() -> None:
    key = packaged_public_key()
    assert key is not None
    signature = base64.b64decode(
        (PLUGINS_DIR / SIGNATURE_NAME).read_bytes().decode("ascii").strip(), validate=True
    )
    assert verify_index((PLUGINS_DIR / INDEX_NAME).read_bytes(), signature, key), (
        "plugins/index.sig does not sign plugins/index.json: the maintainer must re-sign "
        "(tools/sign_catalog.py sign --plugins-dir plugins --private-key <key>)"
    )
