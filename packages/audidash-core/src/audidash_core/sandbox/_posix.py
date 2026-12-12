"""Pieces shared by the Linux and macOS backends: the interpreter and a piped child."""

from __future__ import annotations

import os

# Reason: the POSIX backends start the wrapper (bwrap, sandbox-exec) with an argv list.
import subprocess  # nosec B404
from collections.abc import Mapping, Sequence
from pathlib import Path

from audidash_core.proc import isolation_kwargs
from audidash_core.sandbox import SandboxError


def real_interpreter(exe: Path) -> Path:
    """``exe`` with every symlink resolved (a venv's python is a link to its base)."""
    real = Path(os.path.realpath(exe))
    if not real.is_file() or not os.access(real, os.X_OK):
        raise SandboxError(f"interpreter not found: {exe}")
    return real


def interpreter_root(exe: Path) -> Path:
    """The installation folder a contained interpreter must read: ``x`` for ``x/bin/tool``."""
    parent = exe.parent
    return parent.parent if parent.name == "bin" else parent


def piped(argv: Sequence[str], cwd: Path, env: Mapping[str, str]) -> subprocess.Popen[bytes]:
    """Start ``argv`` (the sandbox wrapper) in its own session with stdio pipes."""
    # Reason: argv list built by the backend, shell=False; the plugin path is verified.
    return subprocess.Popen(  # noqa: S603  # nosec B603
        list(argv),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=cwd,
        env=dict(env),
        **isolation_kwargs(),
    )
