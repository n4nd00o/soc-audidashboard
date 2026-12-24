import re
from pathlib import Path

import pytest
from audidash_core.manifest import load_manifest, verify_integrity

PLUGINS_DIR = Path(__file__).resolve().parent.parent
PLUGIN_DIRS = sorted(p.parent for p in PLUGINS_DIR.glob("*/plugin.yaml"))


def test_plugins_exist() -> None:
    assert len(PLUGIN_DIRS) >= 3


@pytest.mark.parametrize("plugin_dir", PLUGIN_DIRS, ids=lambda p: p.name)
def test_all_plugins_integrity(plugin_dir: Path) -> None:
    manifest = load_manifest(plugin_dir)
    assert manifest.id == plugin_dir.name
    verify_integrity(plugin_dir, manifest)


def test_every_partial_check_uses_the_suffix_the_server_knows() -> None:
    for script in PLUGINS_DIR.glob("*/run.*"):
        text = script.read_text(encoding="utf-8")
        assert not re.search(r"\b[A-Z][A-Z0-9-]*-PARTIAL\b(?!-CHECK)", text), script
