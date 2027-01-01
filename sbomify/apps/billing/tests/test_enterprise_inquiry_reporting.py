"""An enterprise inquiry that cannot be sent is reported without what the visitor typed.

The task's message holds the whole contact form. Dramatiq's worker logs the
message of a task that raises, and the Sentry integration adds it to every
report, so these run the task through a real worker and read both. The request
that posts the form is reported with its body, so that one is sent for real too.
"""

from __future__ import annotations

import json
import logging
from typing import Any

import dramatiq
import pytest
import sentry_sdk
from asgiref.sync import async_to_sync
from asgiref.testing import ApplicationCommunicator
from django.core.asgi import get_asgi_application
from django.urls import reverse
from django.utils.http import urlencode
from dramatiq.brokers.stub import StubBroker
from dramatiq.errors import ConnectionClosed
from dramatiq.middleware import Retries, TimeLimitExceeded
from sentry_sdk.envelope import Envelope
from sentry_sdk.integrations.django import DjangoIntegration
from sentry_sdk.integrations.dramatiq import DramatiqIntegration, SentryMiddleware
from sentry_sdk.integrations.logging import LoggingIntegration
from sentry_sdk.transport import Transport

from sbomify.apps.billing.tasks import report_unsent_enterprise_inquiry, send_enterprise_inquiry_email
from sbomify.sentry_config import _PERSONAL_DATA_PATH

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
        integrations=[
            DjangoIntegration(),
            DramatiqIntegration(),
            LoggingIntegration(level=logging.INFO, event_level=logging.ERROR),
        ],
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
    "failure",
    [ConnectionRefusedError("refused"), TimeLimitExceeded(), ValueError("bad header: Typedcompany")],
    ids=["mail server down", "time limit", "permanent"],
)
def test_a_lost_inquiry_is_reported_without_the_form(mocker, broker, reports: list[str], log: Any, failure) -> None:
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
    assert len(lost) == 1
    assert message.message_id in lost[0]
    assert report_unsent_enterprise_inquiry.actor_name in json.dumps(reports)
    assert [dead.message_id for dead in broker.dead_letters] == [message.message_id]


@pytest.mark.django_db
def test_a_form_that_cannot_be_queued_is_reported_without_its_body(mocker, settings, reports: list[str]) -> None:
    settings.TURNSTILE_SECRET_KEY = ""
    mocker.patch.object(send_enterprise_inquiry_email, "send", side_effect=ConnectionClosed("broker is down"))
    csrf = "a" * 32
    page = reverse("public_enterprise_contact")
    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": "POST",
        "path": page,
        "query_string": b"",
        "headers": [
            (b"host", b"testserver"),
            (b"content-type", b"application/x-www-form-urlencoded"),
            (b"cookie", f"{settings.CSRF_COOKIE_NAME}={csrf}".encode()),
            (b"x-csrftoken", csrf.encode()),
        ],
    }
    choices = {"company_size": "small", "primary_use_case": "audit"}
    body = urlencode({**FORM, "message": "Typedmessage, long enough", **choices})

    async def post() -> int:
        app = ApplicationCommunicator(get_asgi_application(), scope)
        await app.send_input({"type": "http.request", "body": body.encode()})
        return (await app.receive_output(timeout=10))["status"]

    assert async_to_sync(post)() == 200
    sentry_sdk.flush()

    assert any("Failed to queue enterprise contact email" in report for report in reports)
    assert any('"type":"transaction"' in report for report in reports)
    for report in reports:
        assert page in report
        assert "typed" not in report.lower()
    # The page for signed in users is told by the same part of its address.
    assert _PERSONAL_DATA_PATH in reverse("billing:enterprise_contact")
