"""Ingestion queues one alert per run and channel when it opens a finding at or above the limit."""

import uuid
from typing import Any

import pytest
from audidash_core.findings import Severity
from audidash_server.alerts.secrets import encrypt_target
from audidash_server.models import AlertChannel, AlertChannelKind, AlertDelivery, AlertSettings
from sqlalchemy import select

ASSET = {"name": "srv1", "address": "srv1.local", "asset_type": "linux", "criticality": "high"}
PLUGIN = "linux-baseline"


def _finding(fid: str, severity: str = "critical") -> dict[str, Any]:
    return {
        "id": fid,
        "title": f"title {fid}",
        "severity": severity,
        "category": "misconfiguration",
        "target": "srv1.local",
        "evidence": "SECRET-EVIDENCE-MUST-NOT-LEAVE",
        "recommendation": "fix it",
    }


def _result(findings: list[dict[str, Any]], status: str = "ok") -> dict[str, Any]:
    return {
        "plugin_id": PLUGIN,
        "plugin_version": "1.2.0",
        "target": "srv1.local",
        "status": status,
        "reason": None if status == "ok" else "boom",
        "findings": findings,
        "warnings": [],
        "started_at": "2026-11-25T11:59:00Z",
        "finished_at": "2026-11-25T12:00:00Z",
        "stderr_tail": "",
        "manifest_sha256": "a" * 64,
        "trust": "official",
    }


def _upload(api: Any, result: dict[str, Any], run_id: uuid.UUID | None = None) -> Any:
    body = {"run_id": str(run_id or uuid.uuid4()), "asset": "srv1", "result": result}
    response = api.post("/api/v1/runs", body)
    assert response.status_code in (200, 201), response.text
    return response


def _session(api: Any) -> Any:
    return api.client.app.state.sessionmaker()


def _add_channel(api: Any, name: str = "ops", *, enabled: bool = True) -> uuid.UUID:
    key = api.client.app.state.settings.secret_key.get_secret_value()
    channel = AlertChannel(
        name=name,
        kind=AlertChannelKind.slack,
        target_enc=encrypt_target("https://hooks.slack.com/services/T/B/XYZ", key),
        enabled=enabled,
    )
    with _session(api) as db:
        db.add(channel)
        db.commit()
        return channel.id


def _set_limit(api: Any, severity: Severity) -> None:
    with _session(api) as db:
        db.merge(AlertSettings(id=1, min_severity=severity))
        db.commit()


def _deliveries(api: Any) -> list[AlertDelivery]:
    with _session(api) as db:
        return list(db.scalars(select(AlertDelivery).order_by(AlertDelivery.created_at)))


@pytest.fixture
def api(make_api_user: Any) -> Any:
    user = make_api_user()
    assert user.post("/api/v1/assets", ASSET).status_code == 201
    return user


def test_a_new_critical_finding_queues_one_alert(api: Any) -> None:
    channel = _add_channel(api)
    run_id = uuid.uuid4()
    _upload(api, _result([_finding("A-1"), _finding("A-2"), _finding("B-1", "low")]), run_id)

    (delivery,) = _deliveries(api)
    assert delivery.channel_id == channel
    assert delivery.run_id == run_id
    assert delivery.status == "pending"
    assert delivery.attempts == 0
    payload = delivery.payload
    assert payload["asset"] == "srv1"
    assert payload["plugin"] == PLUGIN
    assert payload["total"] == 2
    assert payload["counts"] == {"critical": 2}
    assert [f["title"] for f in payload["findings"]] == ["title A-1", "title A-2"]
    assert "SECRET-EVIDENCE" not in str(payload)
    assert "fix it" not in str(payload)
    assert "hooks.slack.com" not in str(payload)


def test_findings_below_the_limit_do_not_alert(api: Any) -> None:
    _add_channel(api)
    _upload(api, _result([_finding("A-1", "high")]))
    assert _deliveries(api) == []


def test_the_limit_can_be_lowered_to_high(api: Any) -> None:
    _add_channel(api)
    _set_limit(api, Severity.high)
    _upload(api, _result([_finding("A-1", "high"), _finding("A-2", "medium")]))
    (delivery,) = _deliveries(api)
    assert delivery.payload["counts"] == {"high": 1}


def test_a_finding_seen_again_does_not_alert_again(api: Any) -> None:
    _add_channel(api)
    _upload(api, _result([_finding("A-1")]))
    _upload(api, _result([_finding("A-1")]))
    assert len(_deliveries(api)) == 1


def test_a_reopened_finding_alerts_again(api: Any) -> None:
    _add_channel(api)
    _upload(api, _result([_finding("A-1")]))
    _upload(api, _result([]))  # auto-resolves A-1
    _upload(api, _result([_finding("A-1")]))  # re-opens it
    assert len(_deliveries(api)) == 2


def test_replaying_a_run_does_not_queue_twice(api: Any) -> None:
    _add_channel(api)
    run_id = uuid.uuid4()
    _upload(api, _result([_finding("A-1")]), run_id)
    _upload(api, _result([_finding("A-1")]), run_id)
    assert len(_deliveries(api)) == 1


def test_only_enabled_channels_get_alerts(api: Any) -> None:
    first = _add_channel(api, "ops")
    second = _add_channel(api, "sec")
    _add_channel(api, "off", enabled=False)
    _upload(api, _result([_finding("A-1")]))
    assert {d.channel_id for d in _deliveries(api)} == {first, second}


def test_without_channels_nothing_is_queued(api: Any) -> None:
    _upload(api, _result([_finding("A-1")]))
    assert _deliveries(api) == []


def test_a_run_that_failed_still_alerts_on_what_it_found(api: Any) -> None:
    _add_channel(api)
    _upload(api, _result([_finding("A-1")], status="error"))
    assert len(_deliveries(api)) == 1


def test_only_the_first_ten_titles_are_listed(api: Any) -> None:
    _add_channel(api)
    _upload(api, _result([_finding(f"A-{i:02d}") for i in range(14)]))
    (delivery,) = _deliveries(api)
    assert delivery.payload["total"] == 14
    assert len(delivery.payload["findings"]) == 10


def test_a_flood_of_runs_is_capped_per_channel_and_hour(api: Any) -> None:
    from audidash_server.alerts.outbox import MAX_PER_CHANNEL_HOUR

    _add_channel(api)
    for i in range(MAX_PER_CHANNEL_HOUR + 5):
        _upload(api, _result([_finding(f"F-{i:03d}")]))
    assert len(_deliveries(api)) == MAX_PER_CHANNEL_HOUR
