"""Installation weaknesses found by the final audit (milestone 11)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
RELEASE = REPO / ".github" / "workflows" / "release.yml"


def _text(name: str) -> str:
    return (REPO / name).read_text(encoding="utf-8")


def test_the_demo_cannot_touch_a_real_install() -> None:
    demo = yaml.safe_load(_text("deploy/docker-compose.yml"))
    real = yaml.safe_load(_text("deploy/install/docker-compose.yml"))
    assert real["name"] == "audidash"  # published: changing it would lose people's data
    assert demo["name"] == "audidash-demo"


def _iss(section: str) -> list[str]:
    match = re.search(rf"^\[{section}\]\n(.*?)(?=^\[|\Z)", _text("packaging/audidash-desktop.iss"),
                      re.MULTILINE | re.DOTALL)  # fmt: skip
    assert match, section
    return [line for line in match.group(1).splitlines() if line and not line.startswith(";")]


@pytest.mark.parametrize("section", ["InstallDelete", "UninstallDelete"])
def test_the_windows_installer_only_deletes_its_own_folders(section: str) -> None:
    names = {re.search(r'Name: "([^"]+)"', line).group(1) for line in _iss(section)}  # type: ignore[union-attr]
    assert names == {"{app}\\_internal", "{app}\\runtime"}


def test_the_windows_installer_does_not_offer_another_folder() -> None:
    assert "DisableDirPage=yes" in _iss("Setup")


@pytest.mark.parametrize("guide", ["README.md", "README.en.md", "docs/desktop.md",
                                   "docs/desktop.en.md"])  # fmt: skip
def test_the_macos_steps_copy_the_app_out_of_the_disk_image(guide: str) -> None:
    text = _text(guide)
    assert 'cp -R "/Volumes/SOC AudiDashboard" ~/AudiDashboard' in text
    assert "xattr -dr com.apple.quarantine ~/AudiDashboard" in text
    assert not re.search(r"botão direito[^\n]*\n?[^\n]*Abrir|right-click[^\n]*\n?[^\n]*Open", text)


def test_the_release_tries_the_macos_steps_of_the_guide() -> None:
    release = RELEASE.read_text(encoding="utf-8")
    assert 'cp -R "/Volumes/SOC AudiDashboard" ~/AudiDashboard' in release


def test_release_builds_use_no_cache_and_scan_what_they_publish() -> None:
    release = RELEASE.read_text(encoding="utf-8")
    assert "enable-cache: true" not in release
    steps = yaml.safe_load(release)["jobs"]["image"]["steps"]
    scanned = " ".join(s["with"]["image-ref"] for s in steps if "trivy-action" in s.get("uses", ""))
    for push in ("push", "push_db", "push_proxy"):
        assert f"steps.{push}.outputs.digest" in scanned


@pytest.mark.parametrize("guide", ["README.md", "README.en.md"])
def test_no_guide_puts_a_token_on_the_command_line(guide: str) -> None:
    assert "--token" not in _text(guide)


@pytest.mark.parametrize("guide", ["docs/backup.md", "docs/backup.en.md"])
def test_restoring_starts_with_a_second_copy(guide: str) -> None:
    text = _text(guide)
    assert text.index("audidash-backup-2.tar.gz") < text.index("docker compose down -v")
