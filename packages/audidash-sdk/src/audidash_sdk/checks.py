"""Helpers for cloud plugins (stdlib only): keep going when one check fails, and say so.

A failed region, bucket or account becomes one ``*-PARTIAL-CHECK`` info finding per action. The
server relies on that suffix: a run that reports one never auto-resolves other findings.
"""

import hashlib
import time
from collections.abc import Callable
from types import TracebackType
from typing import Any

from audidash_sdk import Reporter
from audidash_sdk._aws_errors import AwsError, AwsExpiredToken, AwsSignatureMismatch
from audidash_sdk.errors import (
    CloudAccessDenied,
    CloudHttpError,
    HttpError,
    PaginationLimit,
    ResponseTooLarge,
    TransportError,
)

__all__ = ["DENIED", "PartialChecks", "dicts", "masked", "section", "stable_key"]

# Below the runner's 300 s timeout, with room for one slow call that is already running.
DEFAULT_BUDGET_S = 200.0
DENIED = "permissão negada"
_MAX_SCOPES = 20
# What AWS answers when the session is not valid in a region that was never enabled.
_REGION_CODES = frozenset(
    {"AuthFailure", "InvalidClientTokenId", "OptInRequired", "UnrecognizedClientException"}
)


def dicts(value: Any) -> list[dict[str, Any]]:
    """The objects of a JSON list; anything malformed is skipped."""
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def section(item: dict[str, Any], key: str) -> dict[str, Any]:
    """The JSON object under ``key``, or an empty one."""
    value = item.get(key)
    return value if isinstance(value, dict) else {}


def masked(name: str) -> str:
    """``j***@domain`` for a name that is an e-mail: recognisable, but not personal data."""
    local, at, domain = name.rpartition("@")
    return f"{local[:1]}***@{domain}" if at else name or "?"


def stable_key(name: str) -> str:
    """An ``item_key`` part for ``name``. The sanitizer redacts e-mails, which would give every
    user the same key (and merge their findings), so those become a digest."""
    if "@" not in name:
        return name
    return f"id-{hashlib.sha256(name.encode('utf-8', 'replace')).hexdigest()[:16]}"


def _credential_rejected(exc: CloudHttpError) -> bool:
    if isinstance(exc, AwsError):
        return isinstance(exc, AwsExpiredToken | AwsSignatureMismatch)
    return isinstance(exc, HttpError) and exc.status == 401


def _reason(exc: CloudHttpError) -> str:
    if isinstance(exc, AwsError) and exc.code in _REGION_CODES:
        return "região desativada ou sem acesso"
    if isinstance(exc, CloudAccessDenied):
        return DENIED
    if isinstance(exc, PaginationLimit | ResponseTooLarge):
        return "resultado grande demais"
    if isinstance(exc, TransportError):
        return "falha de rede"
    if isinstance(exc, HttpError) and (exc.status >= 500 or exc.status == 429):
        return "provedor indisponível"
    return "resposta inesperada do provedor"


class PartialChecks:
    """Use as a context manager: the partial findings are added when the block ends."""

    def __init__(
        self,
        report: Reporter,
        finding_id: str,
        references: list[str],
        advice: str,
        *,
        budget_s: float = DEFAULT_BUDGET_S,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._report = report
        self._id = finding_id
        self._references = references
        self._advice = advice
        self._clock = clock
        self._deadline = clock() + budget_s
        self._failures: dict[str, list[tuple[str, str]]] = {}
        self._any_success = False
        self._refused: AwsError | None = None

    def __enter__(self) -> "PartialChecks":
        return self

    def __exit__(
        self, kind: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        if kind is None:
            if self._refused is not None and not self._any_success:
                raise self._refused  # refused in every region: the credential itself is bad
            for action, failures in self._failures.items():
                self._add(action, failures)

    def attempt(self, action: str, scope: str, check: Callable[..., object], *args: object) -> bool:
        """Run ``check(*args)``; False when the provider failed or the time budget is spent.

        A rejected credential (nothing else would work either) and a bug still raise.
        """
        if self._clock() >= self._deadline:
            self.note(action, scope, "tempo esgotado")
            return False
        try:
            check(*args)
        except CloudHttpError as exc:
            if _credential_rejected(exc):
                raise
            if isinstance(exc, AwsError) and exc.code in _REGION_CODES:
                self._refused = exc
            self.note(action, scope, _reason(exc))
            return False
        self._any_success = True
        return True

    def note(self, action: str, scope: str, reason: str) -> None:
        """Record that ``action`` was not (fully) verified for ``scope``."""
        self._failures.setdefault(action, []).append((scope, reason))

    def _add(self, action: str, failures: list[tuple[str, str]]) -> None:
        reasons = list(dict.fromkeys(reason for _, reason in failures))
        scopes = list(dict.fromkeys(scope for scope, _ in failures if scope))
        evidence = f"action={action}"
        if scopes:
            evidence += f"; not_verified={', '.join(scopes[:_MAX_SCOPES])}"
        if len(scopes) > _MAX_SCOPES:
            evidence += f" (+{len(scopes) - _MAX_SCOPES})"
        retry = "" if reasons == [DENIED] else "Repita a auditoria. Se continuar: "
        self._report.add(
            id=self._id,
            title=f"Verificação parcial ({', '.join(reasons)}: {action})",
            severity="info",
            category="compliance",
            evidence=evidence,
            recommendation=retry + self._advice,
            references=self._references,
            item_key=action,
        )
