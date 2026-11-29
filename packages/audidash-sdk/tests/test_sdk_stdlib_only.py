import subprocess
import sys
from pathlib import Path

_SDK_SRC = Path(__file__).resolve().parents[1] / "src"

_PROBE = """
import sys
sys.path.insert(0, {src!r})
import audidash_sdk, audidash_sdk.http, audidash_sdk.aws, audidash_sdk.azure, audidash_sdk.gcp
foreign = sorted(
    name for name in sys.modules
    if "." not in name and name != "audidash_sdk"
    and name not in sys.stdlib_module_names and not name.startswith("_")
)
print(",".join(foreign))
"""


def test_cloud_helpers_import_in_the_plugin_interpreter_using_only_the_stdlib() -> None:
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-I", "-S", "-c", _PROBE.format(src=str(_SDK_SRC))],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == ""
