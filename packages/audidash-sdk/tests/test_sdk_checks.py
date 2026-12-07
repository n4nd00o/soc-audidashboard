import json
from typing import Any

import pytest
from audidash_sdk import Reporter
from audidash_sdk.aws import AwsAccessDenied, AwsError, AwsExpiredToken
from audidash_sdk.checks import PartialChecks, dicts, section
from audidash_sdk.errors import (
    CloudAccessDenied,
    CredentialError,
    HttpError,
    PaginationLimit,
    TransportError,
)


def output(report: Reporter, capsys: pytest.CaptureFixture[str]) -> dict[str, Any]:
    report.emit()
    return dict(json.loads(capsys.readouterr().out))


def checks(report: Reporter, **kwargs: Any) -> PartialChecks:
    return PartialChecks(report, "X-PARTIAL-CHECK", ["REF"], "Conceda leitura.", **kwargs)


def failing(error: Exception) -> Any:
    def check() -> None:
        raise error

    return check


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        (CloudAccessDenied(403), "permissão negada"),
        (AwsAccessDenied("AccessDenied", "no", 403), "permissão negada"),
        (AwsAccessDenied("AuthFailure", "no", 401), "região desativada ou sem acesso"),
        (AwsAccessDenied("InvalidClientTokenId", "no", 403), "região desativada ou sem acesso"),
        (PaginationLimit("more"), "resultado grande demais"),
        (TransportError("dns"), "falha de rede"),
        (HttpError(503), "provedor indisponível"),
        (HttpError(429), "provedor indisponível"),
        (AwsError("InternalError", "x", 500), "provedor indisponível"),
        (HttpError(400), "resposta inesperada do provedor"),
    ],
)
def test_a_failed_check_becomes_one_info_finding(
    capsys: pytest.CaptureFixture[str], error: Exception, reason: str
) -> None:
    report = Reporter("t")
    with checks(report) as partial:
        assert partial.attempt("svc:Read", "r1", failing(error)) is False
        assert partial.attempt("svc:Other", "r1", lambda: None) is True
    (finding,) = output(report, capsys)["findings"]
    assert finding["title"] == f"Verificação parcial ({reason}: svc:Read)"
    assert (finding["id"], finding["severity"]) == ("X-PARTIAL-CHECK", "info")
    assert finding["item_key"] == "svc:Read" and "r1" in finding["evidence"]


@pytest.mark.parametrize(
    "error",
    [
        AwsExpiredToken("ExpiredToken", "x", 400),
        CloudAccessDenied(401),
        CredentialError("missing"),
        KeyError("bug"),
    ],
)
def test_a_bad_credential_or_a_bug_still_fails_the_run(error: Exception) -> None:
    report = Reporter("t")
    with pytest.raises(type(error)), checks(report) as partial:
        partial.attempt("svc:Read", "r1", failing(error))


def test_failures_of_one_action_are_grouped(capsys: pytest.CaptureFixture[str]) -> None:
    report = Reporter("t")
    with checks(report) as partial:
        for number in range(30):
            partial.attempt("svc:Read", f"b{number}", failing(TransportError("x")))
    (finding,) = output(report, capsys)["findings"]
    assert "b0" in finding["evidence"] and "+10" in finding["evidence"]


def test_checks_stop_when_the_time_budget_is_spent(capsys: pytest.CaptureFixture[str]) -> None:
    now = [0.0]
    ran: list[str] = []
    report = Reporter("t")
    with checks(report, budget_s=10, clock=lambda: now[0]) as partial:
        partial.attempt("svc:Read", "r1", ran.append, "r1")
        now[0] = 11
        assert partial.attempt("svc:Read", "r2", ran.append, "r2") is False
    assert ran == ["r1"]
    assert "tempo esgotado" in output(report, capsys)["findings"][0]["title"]


def test_the_cap_keeps_the_worst_findings_and_marks_the_run_partial(
    capsys: pytest.CaptureFixture[str],
) -> None:
    report = Reporter("t", max_findings=2)
    for severity in ("low", "high", "low", "critical"):
        report.add(f"F-{severity}".upper(), severity, severity, "misconfiguration")
    report.add("X-PARTIAL-CHECK", "p", "info", "compliance")
    result = output(report, capsys)
    assert [f["id"] for f in result["findings"]] == [
        "F-HIGH",
        "F-CRITICAL",
        "X-PARTIAL-CHECK",
        "LIMIT-PARTIAL-CHECK",
    ]
    assert "2" in result["findings"][-1]["title"]


def test_no_cap_by_default(capsys: pytest.CaptureFixture[str]) -> None:
    report = Reporter("t")
    for _ in range(600):
        report.add("F-LOW", "x", "low", "misconfiguration")
    assert len(output(report, capsys)["findings"]) == 600


def test_malformed_items_are_skipped() -> None:
    assert dicts([{"a": 1}, None, "x", ["y"]]) == [{"a": 1}]
    assert dicts(None) == dicts("x") == dicts({"a": 1}) == []
    assert section({"p": {"a": 1}}, "p") == {"a": 1}
    assert section({"p": "x"}, "p") == section({}, "p") == {}
