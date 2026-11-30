"""Bounded retry delays shared by the Azure/GCP bearer client and the AWS client."""

import random

__all__ = ["MAX_ATTEMPTS", "MAX_DELAY_S", "RETRY_BUDGET_S", "is_retryable_status", "retry_delay"]

MAX_ATTEMPTS = 3
RETRY_BUDGET_S = 10.0
MAX_DELAY_S = 3.0
_BASE_DELAY_S = 0.5
_JITTER = 0.25
_NOT_RETRYABLE_5XX = frozenset({501, 505})


def is_retryable_status(status: int) -> bool:
    """429 and 5xx, except 501 (not implemented) and 505 (version not supported)."""
    return status == 429 or (status >= 500 and status not in _NOT_RETRYABLE_5XX)


def retry_delay(retry_after: str | None, attempt: int, rng: random.Random | None = None) -> float:
    """Seconds to wait before retry ``attempt`` (0-based): ``Retry-After`` when it is a plain
    ASCII number of seconds, else exponential backoff with jitter; always at most 3 s."""
    if retry_after is not None and retry_after.isascii() and retry_after.isdigit():
        return min(float(retry_after), MAX_DELAY_S)
    base = _BASE_DELAY_S * 2.0**attempt
    spread = (rng or random).uniform(0.0, _JITTER) * base  # noqa: S311 - jitter, not security
    return min(base + spread, MAX_DELAY_S)
