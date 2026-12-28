"""Links that work like a password must not reach Sentry.

The end-to-end tests send a real failing request through a real client that
uses the hooks ``settings.py`` installed, and read the whole envelope: the
request, the breadcrumbs, the log line and every frame's variables.
"""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import patch
from urllib.parse import quote, unquote

import pytest
import sentry_sdk
from asgiref.sync import async_to_sync
from asgiref.testing import ApplicationCommunicator
from django.core.asgi import get_asgi_application
from sentry_sdk.envelope import Envelope
from sentry_sdk.integrations.django import DjangoIntegration
from sentry_sdk.transport import Transport

from sbomify.sentry_config import hide_link_secrets

INVITE = "0b5c3f9e-6c1d-4b8e-9d7a-2f1e3c4b5a69"
SIGNED = "eyJzYm9tX2lkIjoiYWJjIn0:1uAbCd:sIgNaTuRe_-x"


class _Outbox(Transport):
    def __init__(self) -> None:
        super().__init__()
        self.sent: list[str] = []

    def capture_envelope(self, envelope: Envelope) -> None:
        self.sent.append(envelope.serialize().decode())

    def events(self, kind: str) -> list[str]:
        return [body for body in self.sent if f'"type":"{kind}"' in body]


@pytest.fixture
def outbox():
    """A client with the hooks from settings that keeps what it would send."""
    scope = sentry_sdk.Scope.get_global_scope()
    original = scope.client
    transport = _Outbox()
    sentry_sdk.init(
        dsn="https://public@example.invalid/1",
        transport=transport,
        integrations=[DjangoIntegration()],
        before_send=original.options["before_send"],
        before_send_transaction=original.options["before_send_transaction"],
        traces_sample_rate=1.0,
    )
    try:
        yield transport
    finally:
        scope.set_client(original)


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("path", "breaks", "secret"),
    [
        (
            f"/workspaces/accept_invite/{INVITE}/",
            "sbomify.apps.teams.views.find_invitation_by_token",
            INVITE,
        ),
        (
            f"/onboarding/unsubscribe/{SIGNED}/",
            "sbomify.apps.onboarding.utils.read_unsubscribe_token",
            SIGNED,
        ),
        (
            f"/api/v1/sboms/abc/download/signed?token={quote(SIGNED)}",
            "sbomify.apps.sboms.apis.SBOM.objects.select_related",
            SIGNED,
        ),
        (
            "/accounts/password/reset/key/1-cxyz12-0123456789abcdef/",
            "allauth.account.forms.UserTokenForm._get_user",
            "cxyz12-0123456789abcdef",
        ),
    ],
    ids=["invitation", "unsubscribe", "signed download", "password reset"],
)
def test_a_failing_page_reports_without_its_secret(outbox: _Outbox, path: str, breaks: str, secret: str) -> None:
    address, _, query = path.partition("?")
    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": "GET",
        "path": unquote(address),
        "query_string": query.encode(),
        "headers": [(b"host", b"testserver"), (b"referer", f"http://testserver{path}".encode())],
    }

    async def visit() -> int:
        page = ApplicationCommunicator(get_asgi_application(), scope)
        await page.send_input({"type": "http.request", "body": b""})
        return (await page.receive_output(timeout=10))["status"]

    with patch(breaks, side_effect=RuntimeError("the page broke")):
        assert async_to_sync(visit)() == 500

    errors, timings = outbox.events("event"), outbox.events("transaction")
    assert errors and timings, "both kinds of report must be sent for this to prove anything"
    for body in errors + timings:
        assert secret not in body
        assert quote(secret) not in body
        assert "[redacted]" in body
    assert any("the page broke" in body for body in errors), "the report still says what went wrong"


def test_the_query_string_is_covered_though_sentry_keeps_it_apart_from_the_address() -> None:
    event = {
        "request": {
            "url": "https://app.example.com/accounts/oidc/keycloak/login/callback/",
            "query_string": "state=St4te-value&session_state=kept&code=C0de.value",
        }
    }

    request = hide_link_secrets(event, {})["request"]

    assert request["url"] == "https://app.example.com/accounts/oidc/keycloak/login/callback/"
    assert request["query_string"] == "state=[redacted]&session_state=kept&code=[redacted]"


def test_a_secret_from_the_address_is_hidden_wherever_else_it_was_copied() -> None:
    event = {
        "request": {"url": f"https://app.example.com/accounts/confirm-email/{quote(SIGNED, safe='')}/"},
        "exception": {
            "values": [{"value": f"no row for {SIGNED}", "stacktrace": {"frames": [{"vars": {"key": repr(SIGNED)}}]}}]
        },
    }

    hidden = hide_link_secrets(event, {})

    assert SIGNED not in json.dumps(hidden)
    assert hidden["exception"]["values"][0]["value"] == "no row for [redacted]"


def test_a_mangled_short_link_does_not_blank_out_the_report() -> None:
    event = {
        "request": {"url": "https://app.example.com/workspaces/accept_invite/a/"},
        "exception": {"values": [{"value": "a bad day"}]},
    }

    hidden = hide_link_secrets(event, {})

    assert hidden["request"]["url"].endswith("/accept_invite/[redacted]/")
    assert hidden["exception"]["values"][0]["value"] == "a bad day"


def test_a_report_with_no_secret_is_unchanged() -> None:
    event: dict[str, Any] = {
        "level": "error",
        "timestamp": 1.5,
        "request": {"url": "https://app.example.com/products/", "query_string": "page=2", "headers": {}},
        "breadcrumbs": {"values": [{"message": "SELECT 1", "data": None}]},
        "tags": [["a", "b"]],
    }

    assert hide_link_secrets(event, {}) == event
