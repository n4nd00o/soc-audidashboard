"""Turn a queued alert payload into each channel's message (PT-BR, plain, escaped, short).

Titles, asset names and plugin ids come from uploaded runs, so a compromised device controls
them. Before they reach a team chat they are neutralised: control, invisible and bidi
characters are removed, links are defanged (``hxxps://evil[.]tld``), markdown and mention
characters are replaced, and each text is cut to :data:`MAX_TITLE`. Slack markup is escaped,
Discord mentions are disabled, every message says the titles are unverified, and the e-mail
subject never holds a line break.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any

from audidash_server.models import AlertChannelKind

MAX_TITLE = 200
EVENT = "findings.opened"
SECURITY_EVENT = "security.alert"  # about the dashboard itself (services/watch.py)
CHECK_AUDIT = "Veja quem tentou, e de onde, na página Auditoria do painel."
UNVERIFIED = "Títulos vêm dos plugins e não verificados: confira no dashboard."
_HIDDEN = frozenset({"Cc", "Cf", "Zl", "Zp", "Co", "Cs"})  # control, format (bidi), separators
_SCHEME = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*)://")
_DOMAIN_DOT = re.compile(r"(?i)(?<=[a-z0-9])\.(?=[a-z0-9-]+\b)")
_MARKUP = str.maketrans({"[": "(", "]": ")", "`": "'", "*": "·", "_": " ", "~": "-",
                         "|": "/", "@": "(at)", "<": "‹", ">": "›"})  # fmt: skip


def _visible(text: str) -> str:
    return "".join(" " if unicodedata.category(char) in _HIDDEN else char for char in text)


def _defang(text: str) -> str:
    """No clickable link survives: hxxps:// and dotted names with [.] (only next to a scheme
    or www.), then markdown and mention characters swapped for harmless look-alikes."""
    text = text.translate(_MARKUP)
    text = _SCHEME.sub(lambda m: m.group(1).replace("t", "x", 2) + "[:]//", text)
    text = re.sub(r"(?i)\bwww\.", "www[.]", text)
    return re.sub(r"(?i)\[:\]//\S+", lambda m: _DOMAIN_DOT.sub("[.]", m.group(0)), text)


def _clean(text: object, limit: int = MAX_TITLE) -> str:
    value = " ".join(_defang(_visible(str(text))).split())
    return value if len(value) <= limit else value[: limit - 1] + "…"


def _about_the_dashboard(payload: dict[str, Any]) -> bool:
    return payload.get("event") == SECURITY_EVENT


def dashboard_link(payload: dict[str, Any], dashboard_url: str) -> str | None:
    """The asset's findings page, or the audit page; None without a public dashboard URL."""
    if not dashboard_url:
        return None
    base = dashboard_url.rstrip("/")
    if _about_the_dashboard(payload):
        return f"{base}/audit"
    return f"{base}/findings?asset={payload['asset_id']}"


def _headline(payload: dict[str, Any]) -> str:
    if _about_the_dashboard(payload):
        return "o painel pode estar sob ataque"
    total = int(payload["total"])
    noun = "achado novo" if total == 1 else "achados novos"
    return f"{total} {noun} em {_clean(payload['asset'], 128)}"


def _lines(payload: dict[str, Any]) -> list[str]:
    lines = [f"[{_clean(f['severity'], 16)}] {_clean(f['title'])}" for f in payload["findings"]]
    hidden = int(payload["total"]) - len(payload["findings"])
    if hidden > 0:
        lines.append(f"e mais {hidden}")
    return lines


def _source_and_closing(payload: dict[str, Any]) -> tuple[str, str]:
    """Which plugin found it, if one did, and what to do about the message."""
    if _about_the_dashboard(payload):
        return "", CHECK_AUDIT
    return f"plugin {_clean(payload['plugin'], 128)}", UNVERIFIED


def _text(payload: dict[str, Any], link: str | None) -> str:
    source, closing = _source_and_closing(payload)
    parts = [
        f"AudiDashboard: {_headline(payload)}" + (f" ({source})" if source else ""),
        *(f"• {line}" for line in _lines(payload)),
    ]
    parts.append(closing)
    if link:
        parts.append(link)
    return "\n".join(parts)


def _slack_escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _teams_card(payload: dict[str, Any], link: str | None) -> dict[str, Any]:
    source, closing = _source_and_closing(payload)
    origin = [source[0].upper() + source[1:]] if source else []
    body: list[dict[str, Any]] = [
        {"type": "TextBlock", "text": f"AudiDashboard: {_headline(payload)}", "weight": "Bolder",
         "wrap": True},
        *({"type": "TextBlock", "text": line, "wrap": True} for line in origin + _lines(payload)),
        {"type": "TextBlock", "text": closing, "wrap": True, "isSubtle": True},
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
            "event": SECURITY_EVENT if _about_the_dashboard(payload) else EVENT,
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
    subject = f"[AudiDashboard] {_headline(payload)}"  # the headline is already cleaned
    return subject, _text(payload, dashboard_link(payload, dashboard_url)) + "\n"
