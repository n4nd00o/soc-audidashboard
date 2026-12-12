"""Alert messages per format: only the allowed fields, escaped, short, with the dashboard link."""

import json
from typing import Any

import pytest
from audidash_server.alerts.compose import render_email, render_webhook
from audidash_server.models import AlertChannelKind

ASSET_ID = "6f1c3d2e-0000-4000-8000-000000000001"


def _payload(**over: Any) -> dict[str, Any]:
    payload = {
        "asset": "srv1",
        "asset_id": ASSET_ID,
        "plugin": "linux-baseline",
        "run_id": "6f1c3d2e-0000-4000-8000-000000000002",
        "total": 2,
        "counts": {"critical": 2},
        "findings": [
            {"title": "SSH aceita senha", "severity": "critical"},
            {"title": "Firewall desligado", "severity": "critical"},
        ],
    }
    payload.update(over)
    return payload


DASHBOARD = "https://audidash.example.com"
LINK = f"{DASHBOARD}/findings?asset={ASSET_ID}"


def test_generic_webhook_is_structured_json() -> None:
    body = render_webhook(AlertChannelKind.webhook, _payload(), DASHBOARD)
    assert body["event"] == "findings.opened"
    assert body["asset"] == "srv1"
    assert body["plugin"] == "linux-baseline"
    assert body["total"] == 2
    assert body["url"] == LINK
    assert body["findings"][0] == {"title": "SSH aceita senha", "severity": "critical"}
    json.dumps(body)


def test_slack_gets_text_with_the_link() -> None:
    body = render_webhook(AlertChannelKind.slack, _payload(), DASHBOARD)
    assert set(body) == {"text"}
    assert "2 achados novos" in body["text"]
    assert "srv1" in body["text"] and "linux-baseline" in body["text"]
    assert "SSH aceita senha" in body["text"]
    assert LINK in body["text"]


def test_slack_markup_in_titles_is_escaped() -> None:
    payload = _payload(
        findings=[{"title": "<https://evil.example|clique> & <!channel>", "severity": "critical"}]
    )
    text = render_webhook(AlertChannelKind.slack, payload, DASHBOARD)["text"]
    assert "<https://evil.example" not in text
    assert "<!channel>" not in text
    assert "&amp;" in text  # Slack escaping still applies to what is left


def test_discord_never_pings_anyone() -> None:
    payload = _payload(findings=[{"title": "@everyone olhem isto", "severity": "critical"}])
    body = render_webhook(AlertChannelKind.discord, payload, DASHBOARD)
    assert body["allowed_mentions"] == {"parse": []}
    assert "olhem isto" in body["content"]


def test_teams_gets_an_adaptive_card() -> None:
    body = render_webhook(AlertChannelKind.teams, _payload(), DASHBOARD)
    assert body["type"] == "message"
    (attachment,) = body["attachments"]
    assert attachment["contentType"] == "application/vnd.microsoft.card.adaptive"
    card = attachment["content"]
    assert card["type"] == "AdaptiveCard"
    assert "SSH aceita senha" in json.dumps(card, ensure_ascii=False)
    assert card["actions"][0]["url"] == LINK


def test_control_characters_are_stripped_and_titles_shortened() -> None:
    long_title = "A" * 500 + "\x1b[31m\x00\r\nfim"
    payload = _payload(findings=[{"title": long_title, "severity": "critical"}])
    text = render_webhook(AlertChannelKind.slack, payload, DASHBOARD)["text"]
    assert "\x1b" not in text and "\x00" not in text
    assert len(max(text.splitlines(), key=len)) < 300


def test_without_a_public_url_there_is_no_link() -> None:
    body = render_webhook(AlertChannelKind.webhook, _payload(), "")
    assert body["url"] is None
    assert "http" not in render_webhook(AlertChannelKind.slack, _payload(), "")["text"]


def test_more_findings_than_listed_are_mentioned() -> None:
    payload = _payload(total=14)
    text = render_webhook(AlertChannelKind.slack, payload, DASHBOARD)["text"]
    assert "e mais 12" in text


def test_email_has_a_subject_and_a_plain_body() -> None:
    subject, body = render_email(_payload(), DASHBOARD)
    assert subject == "[AudiDashboard] 2 achados novos em srv1"
    assert "linux-baseline" in body and "SSH aceita senha" in body and LINK in body
    assert "\r" not in subject and "\n" not in subject


def test_an_email_subject_never_carries_header_injection() -> None:
    subject, _ = render_email(_payload(asset="srv1\r\nBcc: victim@example.com"), DASHBOARD)
    assert "\n" not in subject and "\r" not in subject


@pytest.mark.parametrize("kind", [AlertChannelKind.email])
def test_email_is_not_a_webhook_format(kind: AlertChannelKind) -> None:
    with pytest.raises(ValueError):
        render_webhook(kind, _payload(), DASHBOARD)


def test_links_and_markup_in_titles_are_neutralised() -> None:
    payload = _payload(
        findings=[{"title": "Reautentique em https://evil.tld/login [aqui](https://x.y) @all *já*",
                   "severity": "critical"}]
    )  # fmt: skip
    for kind in (AlertChannelKind.slack, AlertChannelKind.discord, AlertChannelKind.teams):
        text = json.dumps(render_webhook(kind, payload, DASHBOARD), ensure_ascii=False)
        assert "https://evil.tld" not in text
        assert "](https://x.y)" not in text
        assert "@all" not in text
        assert "evil[.]tld" in text or "evil.tld" not in text
    _, body = render_email(payload, DASHBOARD)
    assert "https://evil.tld" not in body


def test_messages_say_that_titles_are_unverified() -> None:
    text = render_webhook(AlertChannelKind.slack, _payload(), DASHBOARD)["text"]
    assert "não verificados" in text


def test_invisible_and_bidi_characters_are_removed() -> None:
    payload = _payload(findings=[{"title": "ok‮gnp.exe​ fim", "severity": "critical"}])
    text = render_webhook(AlertChannelKind.slack, payload, DASHBOARD)["text"]
    assert "‮" not in text and "​" not in text and " " not in text
