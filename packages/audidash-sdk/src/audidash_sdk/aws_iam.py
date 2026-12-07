"""The IAM credential report (stdlib only), shared by the plugins that audit IAM."""

import base64
import csv
import io
import time
from collections.abc import Callable
from typing import NamedTuple

from audidash_sdk.aws import AwsClient, AwsError
from audidash_sdk.errors import HttpError

__all__ = ["CredentialReport", "credential_report"]

_VERSION = "2010-05-08"
_REGION = "us-east-1"
_ATTEMPTS = 6
_WAIT_S = 1.5
_PENDING = frozenset({"ReportInProgress", "ReportNotPresent", "ReportExpired"})


class CredentialReport(NamedTuple):
    """``skipped`` counts the damaged rows: judging them would raise false alarms."""

    rows: list[dict[str, str]]
    skipped: int


def _parse(content: str) -> CredentialReport:
    try:
        text = base64.b64decode(content, validate=True).decode("utf-8")
        raw = list(csv.DictReader(io.StringIO(text)))
    except (ValueError, csv.Error):
        raise HttpError(200, "unreadable credential report") from None
    rows = [row for row in raw if row.get("user") and None not in row and None not in row.values()]
    if not rows:
        raise HttpError(200, "empty credential report")
    return CredentialReport(rows, len(raw) - len(rows))


def credential_report(
    client: AwsClient, *, sleep: Callable[[float], None] = time.sleep
) -> CredentialReport:
    """Ask IAM to refresh the report (nothing is created), wait for it and parse the CSV."""
    client.query_api("iam", _REGION, "GenerateCredentialReport", {}, _VERSION)
    for _ in range(_ATTEMPTS - 1):
        try:
            root = client.query_api("iam", _REGION, "GetCredentialReport", {}, _VERSION)
            break
        except AwsError as exc:
            if exc.code not in _PENDING:
                raise
            sleep(_WAIT_S)
    else:
        root = client.query_api("iam", _REGION, "GetCredentialReport", {}, _VERSION)
    return _parse("".join((root.findtext(".//Content") or "").split()))
