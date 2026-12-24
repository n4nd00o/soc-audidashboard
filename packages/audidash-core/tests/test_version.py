import tomllib
from importlib.metadata import version
from pathlib import Path

import audidash_core

RELEASE = "0.8.0rc1"
TAG = "0.8.0-rc.1"
REPO = Path(__file__).resolve().parents[3]


def test_version() -> None:
    assert audidash_core.__version__ == RELEASE
    assert version("audidash-core") == RELEASE


def test_workspace_versions_move_together() -> None:
    projects = [
        REPO / "pyproject.toml",
        *sorted((REPO / "packages").glob("*/pyproject.toml")),
    ]
    found = {
        path.parent.name: tomllib.loads(path.read_text(encoding="utf-8"))["project"]["version"]
        for path in projects
    }
    assert set(found.values()) == {RELEASE}, found
    assert len(found) == 5


def test_the_documentation_names_this_release() -> None:
    for name in ("README.md", "README.en.md", "docs/desktop.md", "docs/desktop.en.md"):
        assert f"`{TAG}`" in (REPO / name).read_text(encoding="utf-8"), name
    changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    assert f"\n## [{TAG}] - " in changelog
    release = changelog.split(f"## [{TAG}] - ")[1].split("\n## [")[0]
    sections = [line for line in release.splitlines() if line.startswith("### ")]
    assert sections[0] == "### Before upgrading"
    assert len(sections) == len(set(sections)), "a section appears twice"


def test_the_install_guides_say_what_to_do_before_upgrading() -> None:
    for name in ("docs/install.md", "docs/install.en.md"):
        text = (REPO / name).read_text(encoding="utf-8")
        for needed in ("AUDIDASH_RETENTION_AUTO=0", "AUDIDASH_OIDC_REQUIRE_MFA=0", TAG):
            assert needed in text, (name, needed)
