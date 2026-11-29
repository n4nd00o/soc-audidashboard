"""Run a bash plugin through the real remote protocol, locally, against recorded fixtures.

The script travels exactly as ``SshTransport`` sends it: ``bash --noprofile --norc -c PRELUDE``
with ``base64(payload) LF script`` on stdin. Nothing of the host leaks into a run:

* ``PATH`` holds one directory with symlinks to a few basic tools plus one *shim* per recorded
  command, so ``sshd``, ``ss``, ``apt-get``... exist only when a test provides them;
* files the script reads live in a fake root selected by ``AUDIDASH_FIXTURE_ROOT``, honoured only
  together with ``AUDIDASH_FIXTURE_MODE=1`` (set here and nowhere else);
* ``id`` is a shim, so a test chooses between root and an unprivileged user.
"""

import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest
from audidash_core.findings import PluginOutput
from audidash_core.manifest import load_manifest
from audidash_core.remote import PRELUDE, build_stdin

PLUGINS_DIR = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).resolve().parent / "fixtures"
BASH = shutil.which("bash")

# Tools every plugin may use; everything else must be shimmed by the test.
BASE_TOOLS = (
    "awk",
    "sed",
    "tr",
    "head",
    "tail",
    "grep",
    "cat",
    "sort",
    "uniq",
    "wc",
    "cut",
    "basename",
)

# Windows runners are skipped (their Git bash is not a Linux target); AUDIDASH_BASH_TESTS=1 forces.
requires_bash = pytest.mark.skipif(
    BASH is None or (sys.platform == "win32" and os.environ.get("AUDIDASH_BASH_TESTS") != "1"),
    reason="needs a POSIX bash (the CI runs these on Linux and macOS)",
)

_SHIM = """#!/bin/sh
# Recorded-output shim: the first rule whose glob matches the arguments wins.
dir=${0%/*}
name=${0##*/}
while IFS='|' read -r pattern data status; do
  case "$*" in
    $pattern)
      cat "$dir/_data/$data"
      exit "$status"
      ;;
  esac
done < "$dir/_data/$name.rules"
exit 127
"""


def fx(relative: str) -> str:
    """Text of a recorded fixture under ``plugins/tests/fixtures``."""
    return (FIXTURES / relative).read_text(encoding="utf-8")


@dataclass(frozen=True)
class Cmd:
    """One recorded answer of a command: stdout text and exit status for matching arguments."""

    out: str = ""
    pattern: str = "*"  # shell glob matched against the space-joined arguments (no "|")
    status: int = 0


def _install_shims(bindir: Path, commands: dict[str, list[Cmd]]) -> None:
    data = bindir / "_data"
    data.mkdir()
    for tool in BASE_TOOLS:
        found = shutil.which(tool)
        # on Windows the tools come from bash's own directory
        if found is not None and sys.platform != "win32":
            (bindir / tool).symlink_to(found)
    for name, answers in commands.items():
        rules = []
        for index, answer in enumerate(answers):
            (data / f"{name}.{index}").write_text(answer.out, encoding="utf-8", newline="\n")
            rules.append(f"{answer.pattern}|{name}.{index}|{answer.status}")
        (data / f"{name}.rules").write_text("\n".join(rules) + "\n", encoding="utf-8")
        shim = bindir / name
        shim.write_text(_SHIM, encoding="utf-8", newline="\n")
        shim.chmod(0o755)


def run_bash_plugin(
    tmp_path: Path,
    plugin_id: str,
    *,
    uid: int = 0,
    files: dict[str, str] | None = None,
    commands: dict[str, list[Cmd]] | None = None,
    fixture_mode: bool = True,
) -> PluginOutput:
    """Run the plugin as uid ``uid``; ``files`` maps absolute target paths to their content.

    ``fixture_mode=False`` leaves ``AUDIDASH_FIXTURE_MODE`` unset to prove the hook is inert.
    """
    assert BASH is not None
    manifest = load_manifest(PLUGINS_DIR / plugin_id)
    script = (PLUGINS_DIR / plugin_id / manifest.entrypoint).read_bytes()
    root = tmp_path / "root"
    root.mkdir(parents=True)
    for path, content in (files or {}).items():
        target = root / path.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8", newline="\n")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    _install_shims(bindir, {"id": [Cmd(f"{uid}\n")], **(commands or {})})
    path = str(bindir) if sys.platform != "win32" else f"{bindir}{os.pathsep}{Path(BASH).parent}"
    env = {"PATH": path, "AUDIDASH_FIXTURE_ROOT": str(root), "HOME": str(tmp_path)}
    if fixture_mode:
        env["AUDIDASH_FIXTURE_MODE"] = "1"
    proc = subprocess.run(  # noqa: S603 - fixed argv, fixture data only
        [BASH, "--noprofile", "--norc", "-c", PRELUDE],
        input=build_stdin(script, b'{"target":"fixture","credentials":{}}'),
        capture_output=True,
        env=env,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")
    return PluginOutput.model_validate_json(proc.stdout)
