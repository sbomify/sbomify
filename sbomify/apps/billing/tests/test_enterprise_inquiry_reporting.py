"""An enterprise inquiry that cannot be sent is reported without what the visitor typed.

The task's message holds the whole contact form. Dramatiq's worker logs the
message of a task that raises, and the Sentry integration adds it to every
report, so these run the task through a real worker and read both.
"""

from __future__ import annotations

import json
import logging
from typing import Any

import dramatiq
import pytest
import sentry_sdk
from dramatiq.brokers.stub import StubBroker
from dramatiq.middleware import Retries, TimeLimitExceeded
from sentry_sdk.envelope import Envelope
from sentry_sdk.integrations.dramatiq import DramatiqIntegration, SentryMiddleware
from sentry_sdk.integrations.logging import LoggingIntegration
from sentry_sdk.transport import Transport

from sbomify.apps.billing.tasks import report_unsent_enterprise_inquiry, send_enterprise_inquiry_email

FORM = {
    "company_name": "Typedcompany",
    "first_name": "Typedfirst",
    "last_name": "Typedlast",
    "email": "typed@example.com",
    "phone": "Typedphone",
    "message": "Typedmessage",
}


class _Outbox(Transport):
    def __init__(self) -> None:
        super().__init__()
        self.sent: list[str] = []

    def capture_envelope(self, envelope: Envelope) -> None:
        self.sent.append(envelope.serialize().decode())


@pytest.fixture
def reports():
    """What Sentry would receive, from a client with the hooks and integrations of settings."""
    scope = sentry_sdk.Scope.get_global_scope()
    original = scope.client
    transport = _Outbox()
    sentry_sdk.init(
        dsn="https://public@example.invalid/1",
        transport=transport,
        integrations=[DramatiqIntegration(), LoggingIntegration(level=logging.INFO, event_level=logging.ERROR)],
        before_send=original.options["before_send"],
        before_send_transaction=original.options["before_send_transaction"],
        traces_sample_rate=1.0,
    )
    try:
        yield transport.sent
    finally:
        scope.set_client(original)


@pytest.fixture
def log(caplog):
    loggers = [logging.getLogger("dramatiq"), logging.getLogger("sbomify")]
    for logger in loggers:
        logger.addHandler(caplog.handler)
    yield caplog
    for logger in loggers:
        logger.removeHandler(caplog.handler)


@pytest.fixture
def broker(reports):
    """The two actors on a broker of their own, since the shared one holds what other tests queued."""
    broker = StubBroker(middleware=[SentryMiddleware(), Retries(min_backoff=1, max_backoff=2)])
    for actor in (send_enterprise_inquiry_email, report_unsent_enterprise_inquiry):
        dramatiq.actor(
            actor.fn, broker=broker, actor_name=actor.actor_name, queue_name=actor.queue_name, **actor.options
        )
    return broker


def _run_until_done(broker: StubBroker) -> None:
    worker = dramatiq.Worker(broker, worker_timeout=50, worker_threads=1)
    worker.start()
    try:
        broker.join("default", fail_fast=False)
        worker.join()
    finally:
        worker.stop()
    sentry_sdk.flush()


@pytest.mark.parametrize(
    ("failure", "is_lost"),
    [
        (ConnectionRefusedError("refused"), True),
        (TimeLimitExceeded(), True),
        (ValueError("bad header: Typedcompany"), False),
    ],
    ids=["mail server down", "time limit", "permanent"],
)
def test_no_log_line_or_report_holds_the_form(mocker, broker, reports: list[str], log: Any, failure, is_lost) -> None:
    mocker.patch("sbomify.apps.billing.tasks.EmailMessage.send", side_effect=failure)

    actor = broker.get_actor(send_enterprise_inquiry_email.actor_name)
    message = actor.send(form_data=FORM, source_ip="192.0.2.77", is_public=True)
    _run_until_done(broker)

    assert type(failure).__name__ in log.text
    assert any(actor.actor_name in body for body in reports)
    for text in (log.text, *reports):
        assert "typed" not in text.lower()
        assert "192.0.2.77" not in text

    lost = [record.getMessage() for record in log.records if record.levelno == logging.CRITICAL]
    assert len(lost) == int(is_lost)
    assert all(message.message_id in line for line in lost)
    assert (report_unsent_enterprise_inquiry.actor_name in json.dumps(reports)) is is_lost
