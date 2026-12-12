"""Turn a queued alert payload into each channel's message (PT-BR, plain, escaped, short).

Titles come from plugins: control characters are removed and each title is cut to
:data:`MAX_TITLE`. Slack markup is escaped (no injected links or ``<!channel>``), Discord
mentions are disabled, and the e-mail subject never holds a line break.
"""

from __future__ import annotations

import re
from typing import Any

from audidash_server.models import AlertChannelKind

MAX_TITLE = 200
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
EVENT = "findings.opened"


def _clean(text: object, limit: int = MAX_TITLE) -> str:
    value = _CONTROL.sub(" ", str(text)).strip()
    return value if len(value) <= limit else value[: limit - 1] + "…"


def dashboard_link(payload: dict[str, Any], dashboard_url: str) -> str | None:
    """The asset's findings page, or None when the public dashboard URL is not configured."""
    if not dashboard_url:
        return None
    return f"{dashboard_url.rstrip('/')}/findings?asset={payload['asset_id']}"


def _headline(payload: dict[str, Any]) -> str:
    total = int(payload["total"])
    noun = "achado novo" if total == 1 else "achados novos"
    return f"{total} {noun} em {_clean(payload['asset'], 128)}"


def _lines(payload: dict[str, Any]) -> list[str]:
    lines = [f"[{_clean(f['severity'], 16)}] {_clean(f['title'])}" for f in payload["findings"]]
    hidden = int(payload["total"]) - len(payload["findings"])
    if hidden > 0:
        lines.append(f"e mais {hidden}")
    return lines


def _text(payload: dict[str, Any], link: str | None) -> str:
    parts = [
        f"AudiDashboard: {_headline(payload)} (plugin {_clean(payload['plugin'], 128)})",
        *(f"• {line}" for line in _lines(payload)),
    ]
    if link:
        parts.append(link)
    return "\n".join(parts)


def _slack_escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _teams_card(payload: dict[str, Any], link: str | None) -> dict[str, Any]:
    body: list[dict[str, Any]] = [
        {"type": "TextBlock", "text": f"AudiDashboard: {_headline(payload)}", "weight": "Bolder",
         "wrap": True},
        {"type": "TextBlock", "text": f"Plugin {_clean(payload['plugin'], 128)}", "wrap": True},
        *({"type": "TextBlock", "text": line, "wrap": True} for line in _lines(payload)),
    ]  # fmt: skip
    card: dict[str, Any] = {
        "type": "AdaptiveCard",
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "version": "1.4",
        "body": body,
        "actions": [{"type": "Action.OpenUrl", "title": "Abrir no dashboard", "url": link}]
        if link
        else [],
    }
    return {
        "type": "message",
        "attachments": [
            {"contentType": "application/vnd.microsoft.card.adaptive", "content": card}
        ],
    }


def render_webhook(
    kind: AlertChannelKind, payload: dict[str, Any], dashboard_url: str
) -> dict[str, Any]:
    """The JSON body for a webhook channel of ``kind``."""
    link = dashboard_link(payload, dashboard_url)
    if kind is AlertChannelKind.slack:
        return {"text": _slack_escape(_text(payload, None)) + (f"\n{link}" if link else "")}
    if kind is AlertChannelKind.discord:
        return {"content": _text(payload, link)[:2000], "allowed_mentions": {"parse": []}}
    if kind is AlertChannelKind.teams:
        return _teams_card(payload, link)
    if kind is AlertChannelKind.webhook:
        return {
            "event": EVENT,
            "asset": _clean(payload["asset"], 128),
            "plugin": _clean(payload["plugin"], 128),
            "run_id": payload["run_id"],
            "total": int(payload["total"]),
            "counts": dict(payload["counts"]),
            "findings": [
                {"title": _clean(f["title"]), "severity": _clean(f["severity"], 16)}
                for f in payload["findings"]
            ],
            "url": link,
        }
    raise ValueError(f"{kind} is not a webhook format")


def render_email(payload: dict[str, Any], dashboard_url: str) -> tuple[str, str]:
    """``(subject, body)`` of the alert e-mail; the subject is a single clean line."""
    subject = f"[AudiDashboard] {_headline(payload)}"
    return _clean(subject, 200), _text(payload, dashboard_link(payload, dashboard_url)) + "\n"
