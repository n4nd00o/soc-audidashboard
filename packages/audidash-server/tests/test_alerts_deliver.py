"""Delivery worker: claim due alerts atomically, send, retry with backoff, report safely."""

import threading
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from audidash_server import clock
from audidash_server.alerts import deliver
from audidash_server.alerts.deliver import BACKOFF_S, MAX_ATTEMPTS, AlertWorker, run_once
from audidash_server.alerts.secrets import encrypt_target
from audidash_server.alerts.webhook import WebhookError
from audidash_server.db import init_db, make_engine, make_sessionmaker
from audidash_server.models import AlertChannel, AlertChannelKind, AlertDelivery
from audidash_server.settings import Settings
from pydantic import SecretStr

URL = "https://hooks.slack.com/services/T/B/SECRET-TOKEN"
NOW = datetime(2026, 12, 12, 12, 0, tzinfo=UTC)
PAYLOAD = {
    "asset": "srv1",
    "asset_id": "6f1c3d2e-0000-4000-8000-000000000001",
    "plugin": "linux-baseline",
    "run_id": "6f1c3d2e-0000-4000-8000-000000000002",
    "total": 1,
    "counts": {"critical": 1},
    "findings": [{"title": "SSH aceita senha", "severity": "critical"}],
}


@pytest.fixture
def env(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> Any:
    engine = make_engine(settings.database_url)
    init_db(engine)
    maker = make_sessionmaker(engine)
    current = {"now": NOW}
    monkeypatch.setattr(clock, "now", lambda: current["now"])
    sent: list[tuple[str, Any]] = []
    failures: list[Exception] = []

    def fake_webhook(url: str, body: Any, *, allow_private: bool) -> None:
        if failures:
            raise failures.pop(0)
        sent.append((url, body))

    def fake_email(config: Any, recipients: Any, subject: str, body: str) -> None:
        if failures:
            raise failures.pop(0)
        sent.append(("email:" + ",".join(recipients), (config, subject)))

    monkeypatch.setattr(deliver, "send_webhook", fake_webhook)
    monkeypatch.setattr(deliver, "send_email", fake_email)

    class Env:
        def __init__(self) -> None:
            self.maker, self.sent, self.failures, self.current = maker, sent, failures, current
            self.settings = settings.model_copy(
                update={
                    "public_dashboard_url": "https://audidash.example.com",
                    "smtp_host": "smtp.example.com",
                    "smtp_from": "audidash@example.com",
                    "smtp_password": SecretStr("pw"),
                }
            )

        def channel(self, kind: AlertChannelKind = AlertChannelKind.slack, target: str = URL,
                    *, enabled: bool = True, raw: str | None = None) -> uuid.UUID:  # fmt: skip
            key = self.settings.secret_key.get_secret_value()
            row = AlertChannel(
                name=f"c-{uuid.uuid4().hex[:6]}",
                kind=kind,
                target_enc=raw if raw is not None else encrypt_target(target, key),
                enabled=enabled,
            )
            with self.maker() as db:
                db.add(row)
                db.commit()
                return row.id

        def queue(self, channel_id: uuid.UUID, *, due: datetime = NOW) -> uuid.UUID:
            row = AlertDelivery(
                channel_id=channel_id, payload=PAYLOAD, status="pending", attempts=0,
                next_attempt_at=due, created_at=NOW,
            )  # fmt: skip
            with self.maker() as db:
                db.add(row)
                db.commit()
                return row.id

        def get(self, delivery_id: uuid.UUID) -> AlertDelivery:
            with self.maker() as db:
                row = db.get(AlertDelivery, delivery_id)
                assert row is not None
                db.expunge(row)
                return row

        def run(self) -> int:
            return run_once(self.maker, self.settings)

    yield Env()
    engine.dispose()


def test_a_due_webhook_alert_is_sent(env: Any) -> None:
    delivery = env.queue(env.channel())
    assert env.run() == 1
    ((url, body),) = env.sent
    assert url == URL
    assert "SSH aceita senha" in body["text"]
    row = env.get(delivery)
    assert (row.status, row.attempts, row.sent_at, row.last_error) == ("sent", 1, NOW, None)


def test_an_email_alert_goes_to_each_recipient(env: Any) -> None:
    env.queue(env.channel(AlertChannelKind.email, "ana@example.com, bia@example.com"))
    env.run()
    ((target, (config, subject)),) = env.sent
    assert target == "email:ana@example.com,bia@example.com"
    assert config.host == "smtp.example.com"
    assert subject.startswith("[AudiDashboard]")


def test_a_failure_is_retried_later_with_backoff(env: Any) -> None:
    delivery = env.queue(env.channel())
    env.failures.append(WebhookError("hooks.slack.com answered 500"))
    env.run()
    row = env.get(delivery)
    assert (row.status, row.attempts) == ("pending", 1)
    assert row.next_attempt_at == NOW + timedelta(seconds=BACKOFF_S[0])
    assert row.last_error == "hooks.slack.com answered 500"
    assert env.run() == 0  # not due yet
    env.current["now"] = NOW + timedelta(seconds=BACKOFF_S[0])
    assert env.run() == 1
    assert env.get(delivery).status == "sent"


def test_it_gives_up_after_the_last_attempt(env: Any) -> None:
    delivery = env.queue(env.channel())
    for _ in range(MAX_ATTEMPTS):
        env.failures.append(WebhookError("down"))
        env.run()
        env.current["now"] = env.get(delivery).next_attempt_at
    row = env.get(delivery)
    assert (row.status, row.attempts) == ("failed", MAX_ATTEMPTS)


def test_alerts_not_yet_due_wait(env: Any) -> None:
    env.queue(env.channel(), due=NOW + timedelta(minutes=5))
    assert env.run() == 0
    assert env.sent == []


def test_a_disabled_channel_keeps_its_alerts_waiting(env: Any) -> None:
    channel = env.channel(enabled=False)
    delivery = env.queue(channel)
    assert env.run() == 0
    assert env.sent == []
    row = env.get(delivery)
    assert (row.status, row.attempts) == ("pending", 0)
    with env.maker() as db:
        db.get(AlertChannel, channel).enabled = True
        db.commit()
    assert env.run() == 1
    assert env.get(delivery).status == "sent"


def test_a_channel_deleted_mid_send_does_not_break_the_cycle(
    env: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    channel = env.channel()
    env.queue(channel)

    def delete_then_send(url: str, body: Any, *, allow_private: bool) -> None:
        from sqlalchemy import delete

        with env.maker() as db:
            db.execute(delete(AlertDelivery))
            db.execute(delete(AlertChannel))
            db.commit()

    monkeypatch.setattr(deliver, "send_webhook", delete_then_send)
    assert env.run() == 0  # nothing left to record, and no exception


def test_an_unreadable_target_fails_without_retry(env: Any) -> None:
    delivery = env.queue(env.channel(raw="not-a-fernet-token"))
    env.run()
    row = env.get(delivery)
    assert row.status == "failed"
    assert "secret key" in (row.last_error or "")


def test_an_error_never_stores_the_webhook_token(env: Any) -> None:
    delivery = env.queue(env.channel())
    env.failures.append(RuntimeError(f"weird failure for {URL}"))
    env.run()
    assert "SECRET-TOKEN" not in (env.get(delivery).last_error or "")


def test_a_delivery_is_claimed_by_one_worker_only(env: Any) -> None:
    delivery = env.queue(env.channel())
    with env.maker() as first, env.maker() as second:
        claimed_a = deliver.claim(first, delivery, NOW)
        first.commit()
        claimed_b = deliver.claim(second, delivery, NOW)
        second.commit()
    assert (claimed_a, claimed_b) == (True, False)


def test_a_claim_left_by_a_crashed_worker_is_taken_again(env: Any) -> None:
    delivery = env.queue(env.channel())
    with env.maker() as db:
        assert deliver.claim(db, delivery, NOW)
        db.commit()
    assert env.run() == 0  # still leased
    env.current["now"] = NOW + timedelta(seconds=deliver.LEASE_S)
    assert env.run() == 1
    assert env.get(delivery).status == "sent"


def test_the_worker_thread_runs_and_stops(env: Any) -> None:
    env.queue(env.channel())
    done = threading.Event()
    calls: list[int] = []

    def spy(maker: Any, settings: Any) -> int:
        calls.append(run_once(maker, settings))
        done.set()
        return calls[-1]

    worker = AlertWorker(env.maker, env.settings, interval_s=0.01, run=spy)
    worker.start()
    assert done.wait(5)
    worker.stop()
    assert not worker.alive
    assert calls[0] == 1


def test_smtp_settings_keep_the_password_secret() -> None:
    settings = Settings(dev_mode=True, smtp_password=SecretStr("pw-123"))
    assert "pw-123" not in repr(settings)
    assert settings.smtp_port == 587
    assert settings.smtp_tls == "starttls"
    assert settings.alerts_allow_private_webhooks is False


def test_a_rate_limited_webhook_waits_for_retry_after(env: Any) -> None:
    delivery = env.queue(env.channel())
    error = WebhookError("hooks.slack.com answered 429")
    error.retry_after = 900
    env.failures.append(error)
    env.run()
    row = env.get(delivery)
    assert row.status == "pending"
    assert row.next_attempt_at == NOW + timedelta(seconds=900)


def test_the_retry_time_counts_from_after_the_send(
    env: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    delivery = env.queue(env.channel())

    def slow_failure(url: str, body: Any, *, allow_private: bool) -> None:
        env.current["now"] = NOW + timedelta(seconds=40)  # the send took 40 s
        raise WebhookError("down")

    monkeypatch.setattr(deliver, "send_webhook", slow_failure)
    env.run()
    expected = NOW + timedelta(seconds=40 + BACKOFF_S[0])
    assert env.get(delivery).next_attempt_at == expected


def test_one_broken_delivery_does_not_stop_the_others(
    env: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = env.queue(env.channel())
    second = env.queue(env.channel())
    real = deliver.deliver_one
    calls: list[uuid.UUID] = []

    def flaky(maker: Any, delivery_id: uuid.UUID, settings: Any) -> bool:
        calls.append(delivery_id)
        if delivery_id == first:
            raise RuntimeError("database hiccup")
        return real(maker, delivery_id, settings)

    monkeypatch.setattr(deliver, "deliver_one", flaky)
    assert env.run() == 1
    assert set(calls) == {first, second}
    assert env.get(second).status == "sent"
