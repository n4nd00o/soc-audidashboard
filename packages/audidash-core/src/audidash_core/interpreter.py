"""Which Python runs Python plugins.

From source, the running interpreter. In a frozen (PyInstaller) app ``sys.executable`` is the app
itself, never a Python, so a system Python >= 3.12 is configured or detected instead; when none is
found the caller gets ``None`` and must not run Python plugins.

Validation runs ``<python> --version`` with a timeout and requires >= 3.12. The functions that
probe interpreters are blocking: call them from a worker thread.
"""

import re
import shutil
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

MIN_VERSION = (3, 12)
VERSION_TIMEOUT_S = 10
IS_WINDOWS = sys.platform == "win32"
_VERSION_RE = re.compile(r"Python\s+(\d+)\.(\d+)\.(\d+)")
_LAUNCHER_ARGS = ["-3.12", "-c", "import sys; print(sys.executable)"]


@dataclass(frozen=True)
class InterpreterCheck:
    ok: bool
    version: str | None
    message: str


def parse_version(output: str) -> tuple[int, int, int] | None:
    match = _VERSION_RE.search(output)
    if match is None:
        return None
    major, minor, patch = (int(g) for g in match.groups())
    return major, minor, patch


def _fail(message: str) -> InterpreterCheck:
    return InterpreterCheck(False, None, message)


def check_interpreter(path: str) -> InterpreterCheck:
    """Run ``<path> --version`` (10 s timeout) and require Python >= 3.12."""
    path = path.strip()
    if not path or "\x00" in path:
        return _fail("Informe o caminho do Python.")
    if not Path(path).is_file():
        return _fail("Arquivo não encontrado.")
    try:
        proc = subprocess.run(  # noqa: S603 - the user chose this executable; fixed argument
            [path, "--version"],
            capture_output=True,
            text=True,
            timeout=VERSION_TIMEOUT_S,
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return _fail(f"O programa não respondeu em {VERSION_TIMEOUT_S} s.")
    except (OSError, ValueError):
        return _fail("Não foi possível executar o arquivo informado.")
    version = parse_version(f"{proc.stdout}\n{proc.stderr}") if proc.returncode == 0 else None
    if version is None:
        return _fail("O arquivo informado não parece ser um Python.")
    text = ".".join(str(n) for n in version)
    if version[:2] < MIN_VERSION:
        return InterpreterCheck(
            False, text, f"Python {text} é antigo demais: é preciso 3.12 ou mais."
        )
    return InterpreterCheck(True, text, f"Python {text} válido.")


def _launcher_path() -> str | None:
    """Resolve the Windows ``py -3.12`` launcher to a real executable path."""
    # A bare "py" would make Windows CreateProcess look in the CWD first: resolve and vet it.
    launcher = shutil.which("py")
    if not launcher or _in_cwd(launcher):
        return None
    try:
        proc = subprocess.run(  # noqa: S603 - absolute launcher path, fixed arguments
            [launcher, *_LAUNCHER_ARGS],
            capture_output=True,
            text=True,
            timeout=VERSION_TIMEOUT_S,
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    line = proc.stdout.strip().splitlines()[-1:] if proc.returncode == 0 else []
    return line[0].strip() if line else None


def _same_file(a: str, b: str) -> bool:
    try:
        return Path(a).resolve() == Path(b).resolve()
    except (OSError, ValueError):
        return False


def _in_cwd(candidate: str) -> bool:
    """Windows ``which`` also searches the CWD: never run an executable planted there."""
    try:
        return Path(candidate).resolve().parent == Path.cwd().resolve()
    except (OSError, ValueError):
        return True


def detect_interpreter() -> str | None:
    """First valid Python >= 3.12 among ``python3``, ``python`` and (Windows) ``py -3.12``.

    Never returns the running executable (in a frozen app that is the app itself) and, on
    Windows, skips results located in the current directory.
    """
    lookups: list[Callable[[], str | None]] = [
        lambda: shutil.which("python3"),
        lambda: shutil.which("python"),
    ]
    if IS_WINDOWS:
        lookups.append(_launcher_path)
    for lookup in lookups:  # lazy: the slower launcher only runs when the PATH ones fail
        candidate = lookup()
        if not candidate or (IS_WINDOWS and _in_cwd(candidate)):
            continue
        if _is_frozen() and _same_file(candidate, sys.executable):
            continue
        if check_interpreter(candidate).ok:
            return candidate
    return None


def _is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def python_for_plugins(configured: Path | None = None) -> Path | None:
    """The interpreter that runs Python plugins, or ``None`` when no usable one exists.

    Not frozen: ``sys.executable``. Frozen: the ``configured`` path if it validates, else the
    detected system Python; ``sys.executable`` (the frozen app) is never returned.
    """
    if not _is_frozen():
        return Path(sys.executable)
    if (
        configured is not None
        and not _same_file(str(configured), sys.executable)
        and check_interpreter(str(configured)).ok
    ):
        return configured
    detected = detect_interpreter()
    return Path(detected) if detected else None
