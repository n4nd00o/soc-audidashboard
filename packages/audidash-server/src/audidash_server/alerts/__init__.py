"""Alerts: tell the team about new findings at or above a severity limit, off the dashboard.

Ingestion queues one :class:`~audidash_server.models.AlertDelivery` per enabled channel when a
run opens findings at or above the limit (:mod:`outbox`); a background worker delivers them by
webhook or e-mail with retries. A message carries titles, severities, the asset, the plugin and
a dashboard link, never evidence or recommendations. Webhook URLs embed tokens, so a channel's
target is encrypted at rest (:mod:`secrets`) and never logged.
"""
