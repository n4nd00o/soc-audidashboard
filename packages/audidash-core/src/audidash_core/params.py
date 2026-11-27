"""Conversion of user-typed plugin parameters (strings) to the manifest's declared types.

Shared by the CLI (``--param k=v``) and the desktop parameter form.
"""

from audidash_core.manifest import ParameterSpec, PluginManifest

_TRUE = {"true", "1", "yes"}
_FALSE = {"false", "0", "no"}


class ParameterError(ValueError):
    """A parameter name or value the manifest does not accept (one-line message)."""


def _parse_bool(value: str) -> bool:
    lowered = value.lower()
    if lowered in _TRUE:
        return True
    if lowered in _FALSE:
        return False
    raise ValueError("expected true/false/1/0/yes/no")


def _parse_list(value: str) -> list[object]:
    items = [item.strip() for item in value.split(",") if item.strip()]
    if items and all(item.isascii() and item.isdigit() for item in items):
        return [int(item) for item in items]
    return list(items)


def convert_value(spec: ParameterSpec, value: str) -> object:
    """Convert one raw string to ``spec.type``; raises ValueError on a bad value."""
    if spec.type == "integer":
        return int(value)
    if spec.type == "boolean":
        return _parse_bool(value)
    if spec.type == "list":
        return _parse_list(value)
    return value


def convert_params(manifest: PluginManifest, raw: dict[str, str]) -> dict[str, object]:
    """Typed parameters for ``manifest`` from raw strings; raises ParameterError."""
    params: dict[str, object] = {}
    for name, value in raw.items():
        spec = manifest.parameters.get(name)
        if spec is None:
            valid = ", ".join(sorted(manifest.parameters)) or "(none)"
            raise ParameterError(f"unknown parameter {name!r}; valid parameters: {valid}")
        try:
            params[name] = convert_value(spec, value)
        except ValueError as exc:
            raise ParameterError(f"invalid value for {name!r} ({spec.type}): {exc}") from exc
    return params
