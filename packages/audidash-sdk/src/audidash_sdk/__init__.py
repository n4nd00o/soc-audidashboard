"""Stdlib-only helpers for SOC AudiDashboard plugins.

This package must never import ``audidash_core`` or any third-party module: plugins run in an
isolated interpreter where only the standard library and this package are importable. The
runner remains the real validator of the output; this module only gives authors fast feedback.
"""

import hashlib
import json
import sys
from collections.abc import Callable
from typing import Any

__all__ = ["Reporter", "read_input", "run"]

_SEVERITIES = ("critical", "high", "medium", "low", "info")  # worst first
_PARTIAL_SUFFIX = "-PARTIAL-CHECK"
# Limits of the output contract: one finding over them makes the runner reject all of them.
_MAX_TITLE = 200
_MAX_KEY = 255
_CATEGORIES = frozenset({"misconfiguration", "vulnerability", "suspicious", "compliance"})


def _fit_title(title: str) -> str:
    return title if len(title) <= _MAX_TITLE else title[: _MAX_TITLE - 1] + "…"


def _fit_key(key: str | None) -> str | None:
    """A long key is cut and given a digest, so that two long keys never become the same."""
    if key is None or len(key) <= _MAX_KEY:
        return key
    return f"{key[:200]}-{hashlib.sha256(key.encode('utf-8', 'replace')).hexdigest()[:32]}"


def read_input() -> dict[str, Any]:
    """Read the run payload (``target``, ``target_type``, ``parameters``, ``credentials``)."""
    data = json.loads(sys.stdin.read())
    if not isinstance(data, dict):
        raise ValueError("input payload must be a JSON object")
    return data


class Reporter:
    """Collects findings and warnings and prints them as the plugin output JSON.

    With ``max_findings`` only the worst ones are printed, plus a ``LIMIT-PARTIAL-CHECK`` that
    counts the rest (``*-PARTIAL-CHECK`` findings are always kept).
    """

    def __init__(self, target: str = "", max_findings: int | None = None) -> None:
        self.target = target
        self._max_findings = max_findings
        self._findings: list[dict[str, Any]] = []
        self._warnings: list[str] = []

    def add(
        self,
        id: str,  # noqa: A002 - mirrors the output schema field name
        title: str,
        severity: str,
        category: str,
        evidence: str = "",
        recommendation: str = "",
        references: list[str] | None = None,
        item_key: str | None = None,
    ) -> None:
        if severity not in _SEVERITIES:
            raise ValueError(
                f"unknown severity {severity!r}; expected one of {sorted(_SEVERITIES)}"
            )
        if category not in _CATEGORIES:
            raise ValueError(
                f"unknown category {category!r}; expected one of {sorted(_CATEGORIES)}"
            )
        self._findings.append(
            {
                "id": id,
                "title": _fit_title(title),
                "severity": severity,
                "category": category,
                "target": self.target,
                "evidence": evidence,
                "recommendation": recommendation,
                "references": list(references or []),
                "item_key": _fit_key(item_key),
            }
        )

    def warn(self, msg: str) -> None:
        self._warnings.append(msg)

    def _apply_limit(self) -> None:
        limit = self._max_findings
        ranked = [f for f in self._findings if not f["id"].endswith(_PARTIAL_SUFFIX)]
        if limit is None or len(ranked) <= limit:
            return
        ranked.sort(key=lambda f: _SEVERITIES.index(f["severity"]))
        dropped = {id(f) for f in ranked[limit:]}
        self._findings = [f for f in self._findings if id(f) not in dropped]
        self.add(
            id=f"LIMIT{_PARTIAL_SUFFIX}",
            title=f"Resultado limitado: {len(dropped)} achados menos graves ficaram de fora",
            severity="info",
            category="compliance",
            evidence=f"limit={limit}; left_out={len(dropped)}",
            recommendation="Corrija os achados listados e repita a auditoria para ver os demais.",
            item_key="limit",
        )

    def emit(self) -> None:
        self._apply_limit()
        sys.stdout.write(json.dumps({"findings": self._findings, "warnings": self._warnings}))
        sys.stdout.flush()


def run(
    main: Callable[[dict[str, Any], Reporter], None], *, max_findings: int | None = None
) -> None:
    """Read input, call ``main(input, reporter)`` and emit the result (see :class:`Reporter`).

    An uncaught exception prints ``Type: message`` (never a traceback) to stderr and exits 1.
    """
    try:
        data = read_input()
        reporter = Reporter(str(data.get("target", "")), max_findings)
        main(data, reporter)
        reporter.emit()
    except Exception as exc:
        print(f"{type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(1)
