from typing import Any

import pytest
from audidash_core.manifest import PluginManifest
from audidash_core.params import ParameterError, convert_params


def _manifest(**params: dict[str, Any]) -> PluginManifest:
    return PluginManifest.model_validate(
        {
            "id": "demo-plugin",
            "name": "Demo",
            "version": "0.1.0",
            "author": "tester",
            "license": "Apache-2.0",
            "description": "Demo plugin",
            "runtime": "python",
            "execution": "local",
            "entrypoint": "run.py",
            "files": {"run.py": "0" * 64},
            "targets": ["local"],
            "connection": "local",
            "permissions": ["read-only"],
            "parameters": params,
        }
    )


MANIFEST = _manifest(
    port={"type": "integer"},
    deep={"type": "boolean"},
    ports={"type": "list"},
    names={"type": "list"},
    label={"type": "string"},
)


def test_converts_every_type() -> None:
    params = convert_params(
        MANIFEST,
        {"port": "8080", "deep": "yes", "ports": "22, 80", "names": "a, ,b", "label": "a=b"},
    )
    assert params == {
        "port": 8080,
        "deep": True,
        "ports": [22, 80],
        "names": ["a", "b"],
        "label": "a=b",
    }


@pytest.mark.parametrize("value", ["false", "0", "NO"])
def test_boolean_false_values(value: str) -> None:
    assert convert_params(MANIFEST, {"deep": value}) == {"deep": False}


def test_empty_input_gives_empty_params() -> None:
    assert convert_params(MANIFEST, {}) == {}


def test_unknown_parameter_lists_valid_names() -> None:
    with pytest.raises(ParameterError, match=r"unknown parameter 'nope'; valid parameters: deep"):
        convert_params(MANIFEST, {"nope": "1"})


def test_unknown_parameter_without_parameters() -> None:
    with pytest.raises(ParameterError, match=r"\(none\)"):
        convert_params(_manifest(), {"x": "1"})


@pytest.mark.parametrize(
    ("raw", "fragment"),
    [
        ({"port": "abc"}, "invalid value for 'port' (integer)"),
        ({"deep": "maybe"}, "invalid value for 'deep' (boolean)"),
    ],
)
def test_invalid_values_raise(raw: dict[str, str], fragment: str) -> None:
    with pytest.raises(ParameterError) as info:
        convert_params(MANIFEST, raw)
    assert fragment in str(info.value)
    assert isinstance(info.value, ValueError)
