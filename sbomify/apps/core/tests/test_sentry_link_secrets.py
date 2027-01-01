"""Links that work like a password, and credentials, must not reach Sentry.

The end-to-end tests send a real failing request through a real client that
uses the hooks ``settings.py`` installed, and read the whole envelope: the
request, the breadcrumbs, the log line and every frame's variables.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch
from urllib.parse import quote, unquote
from uuid import NAMESPACE_URL, uuid5

import pytest
import sentry_sdk
from asgiref.sync import async_to_sync
from asgiref.testing import ApplicationCommunicator
from django.core.asgi import get_asgi_application
from sentry_sdk.consts import DEFAULT_MAX_VALUE_LENGTH
from sentry_sdk.envelope import Envelope
from sentry_sdk.integrations.django import DjangoIntegration
from sentry_sdk.transport import Transport

from sbomify.apps.access_tokens import auth
from sbomify.apps.core.integrations.http import get_json
from sbomify.apps.integrations import oauth
from sbomify.apps.oidc.services import ExchangeResult
from sbomify.sentry_config import hide_secrets

INVITE = "0b5c3f9e-6c1d-4b8e-9d7a-2f1e3c4b5a69"
SIGNED = "eyJzYm9tX2lkIjoiYWJjIn0:1uAbCd:sIgNaTuRe_-x"
CREDENTIAL = "xoxe.S3cret+value/with=reserved"
CLIENT_SECRET = "0therS3cretValue"
UNREACHABLE = "http://127.0.0.1:9/"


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

    request = hide_secrets(event, {})["request"]

    assert request["url"] == "https://app.example.com/accounts/oidc/keycloak/login/callback/"
    assert request["query_string"] == "state=[redacted]&session_state=kept&code=[redacted]"


def test_a_secret_from_the_address_is_hidden_wherever_else_it_was_copied() -> None:
    event = {
        "request": {"url": f"https://app.example.com/accounts/confirm-email/{quote(SIGNED, safe='')}/"},
        "exception": {
            "values": [{"value": f"no row for {SIGNED}", "stacktrace": {"frames": [{"vars": {"key": repr(SIGNED)}}]}}]
        },
    }

    hidden = hide_secrets(event, {})

    assert SIGNED not in json.dumps(hidden)
    assert hidden["exception"]["values"][0]["value"] == "no row for [redacted]"


def test_a_mangled_short_link_does_not_blank_out_the_report() -> None:
    event = {
        "request": {"url": "https://app.example.com/workspaces/accept_invite/a/"},
        "exception": {"values": [{"value": "a bad day"}]},
    }

    hidden = hide_secrets(event, {})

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

    assert hide_secrets(event, {}) == event


def test_a_link_inside_another_link_is_hidden_as_the_view_sees_it() -> None:
    signed_link = f"/api/v1/sboms/abc/download/signed?token={quote(SIGNED)}"
    event = {
        "request": {"url": "https://app.example.com/login/", "query_string": f"next={quote(signed_link, safe='')}"},
        "exception": {"values": [{"value": f"no row for {SIGNED}"}]},
    }

    hidden = hide_secrets(event, {})

    assert hidden["request"]["query_string"].endswith("%3Ftoken%3D[redacted]")
    assert hidden["exception"]["values"][0]["value"] == "no row for [redacted]"


def _renew_a_connection_whose_provider_is_down() -> None:
    provider = SimpleNamespace(
        key="example",
        name="Example",
        client_id="client-id",
        client_secret=CLIENT_SECRET,
        token_url=UNREACHABLE,
        exchange_encoding="form",
    )
    oauth.refresh(provider, CREDENTIAL)  # type: ignore[arg-type]


def _call_a_service_that_is_down() -> None:
    get_json(UNREACHABLE, headers={"Authorization": f"Bearer {CREDENTIAL}", "X-Api-Key": CLIENT_SECRET})


def _break_while_reading_an_access_token() -> None:
    request = SimpleNamespace(headers={"Authorization": f"Bearer {CREDENTIAL}"})
    with patch.object(auth, "get_client_ip", side_effect=RuntimeError("broke")):
        auth.optional_auth(lambda request: None)(request)


def _break_in_an_asgi_app() -> None:
    def app(scope: dict[str, Any]) -> None:
        raise RuntimeError("broke")

    app({"headers": [(b"host", b"testserver"), (b"authorization", f"Bearer {CREDENTIAL}".encode())]})


def _report(call: Callable[[], None]) -> None:
    """Its own frame is in the report too, so nothing secret may be named here."""
    try:
        call()
    except Exception:
        sentry_sdk.capture_exception()


@pytest.mark.parametrize(
    "call",
    [
        _renew_a_connection_whose_provider_is_down,
        _call_a_service_that_is_down,
        _break_while_reading_an_access_token,
        _break_in_an_asgi_app,
    ],
)
def test_a_credential_no_link_carried_is_hidden_in_every_frame(outbox: _Outbox, call: Callable[[], None]) -> None:
    """Libraries hold it too: as a request body, a header line and a plain argument."""
    with patch("tenacity.nap.time.sleep"):
        _report(call)

    (report,) = outbox.events("event")
    for secret in (CREDENTIAL, quote(CREDENTIAL, safe=""), CLIENT_SECRET):
        assert secret not in report
    assert "[redacted]" in report
    assert call.__name__ in report, "the report still says where it went wrong"


def test_a_name_that_only_mentions_a_credential_keeps_its_value() -> None:
    variables = {
        "token_id": "'a1b2c3d4e5'",
        "token_type": "'personal'",
        "client_id": "'client-id'",
        "refresh_token": "None",
        "client_secret": "''",
    }
    event = {"exception": {"values": [{"stacktrace": {"frames": [{"vars": variables}]}}]}}

    assert hide_secrets(event, {}) == event


def test_an_object_under_a_credential_s_name_is_not_looked_for_elsewhere() -> None:
    frames = [{"vars": {"access_token": "<AccessToken: CI token>", "row": "<AccessToken: CI token>"}}]

    hidden = hide_secrets({"exception": {"values": [{"stacktrace": {"frames": frames}}]}}, {})

    assert hidden["exception"]["values"][0]["stacktrace"]["frames"][0]["vars"] == {
        "access_token": "[redacted]",
        "row": "<AccessToken: CI token>",
    }


def test_a_secret_the_sdk_cut_short_is_hidden(outbox: _Outbox) -> None:
    def open_the_invitation() -> None:
        address = f"https://app.example.com/workspaces/accept_invite/{INVITE}/"
        page = "x" * (DEFAULT_MAX_VALUE_LENGTH - 24) + INVITE
        raise RuntimeError(f"{len(address)} {len(page)}")

    _report(open_the_invitation)

    (report,) = outbox.events("event")
    assert "xxxx" in report
    assert INVITE[:8] not in report


def test_a_secret_cut_in_its_later_part_leaves_none_of_its_earlier_part() -> None:
    """The part after the first dash is looked for as well, and the cut text ends in both.

    Many keys, because which of the two was met first followed the hash seed.
    """
    for invite in (str(uuid5(NAMESPACE_URL, str(number))) for number in range(40)):
        event = {
            "request": {"url": f"https://app.example.com/workspaces/accept_invite/{invite}/"},
            "exception": {"values": [{"value": f"Loading {invite[:24]}..."}]},
        }

        assert hide_secrets(event, {})["exception"]["values"][0]["value"] == "Loading [redacted]..."


def test_a_list_of_credential_names_is_not_a_header() -> None:
    event = {
        "exception": {
            "values": [
                {
                    "value": "use authorization_code here",
                    "stacktrace": {
                        "frames": [
                            {
                                "vars": {
                                    "grants": ["'refresh_token'", "'authorization_code'"],
                                    "scope": ["token", "openid"],
                                }
                            }
                        ]
                    },
                }
            ]
        },
        "extra": {"header": ["b'authorization'", f"b'Bearer {CREDENTIAL}'"], "note": f"sent {CREDENTIAL}"},
    }

    report = hide_secrets(event, {})

    assert report["exception"] == event["exception"]
    assert report["extra"] == {"header": ["b'authorization'", "[redacted]"], "note": "sent [redacted]"}


def test_the_password_in_an_address_is_hidden_and_the_host_is_kept() -> None:
    event = {
        "exception": {"values": [{"value": "Error connecting to rediss://default:S3cret%2Fvalue@cache.internal:6379/0"}]},
        "extra": {"parsed": "S3cret/value", "plain": "http://cache.internal:6379/0 for ops@example.com"},
    }

    report = hide_secrets(event, {})

    message = report["exception"]["values"][0]["value"]
    assert message == "Error connecting to rediss://default:[redacted]@cache.internal:6379/0"
    assert report["extra"] == {"parsed": "[redacted]", "plain": "http://cache.internal:6379/0 for ops@example.com"}


def test_a_query_string_kept_without_its_question_mark_is_covered() -> None:
    """How a span and a breadcrumb hold the query of an outgoing request."""
    event = {
        "spans": [{"description": "GET https://files.example.com/", "data": {"http.query": f"token={SIGNED}&page=2"}}],
        "extra": {"copied": f"sent {SIGNED}"},
    }

    report = hide_secrets(event, {})

    assert report["spans"][0]["data"]["http.query"] == "token=[redacted]&page=2"
    assert report["extra"]["copied"] == "sent [redacted]"


@pytest.mark.parametrize(
    "holder",
    [
        oauth.TokenSet(access_token=CREDENTIAL, refresh_token=CLIENT_SECRET, expires_at=None, scopes=("read",)),
        ExchangeResult(access_token=CREDENTIAL, expires_in_seconds=60, component_id="c", binding_id="b"),
    ],
    ids=["integration tokens", "exchanged token"],
)
def test_an_object_holding_a_credential_does_not_print_it(holder: object) -> None:
    """A frame keeps an object as its repr, under whatever name the variable has."""
    assert CREDENTIAL not in repr(holder)
    assert CLIENT_SECRET not in repr(holder)


def test_text_that_merely_ends_in_dots_is_unchanged() -> None:
    event = {
        "request": {"url": f"https://app.example.com/workspaces/accept_invite/{INVITE}/"},
        "exception": {"values": [{"value": f"Loading {INVITE[:4]}..."}]},
    }

    assert hide_secrets(event, {})["exception"]["values"][0]["value"] == f"Loading {INVITE[:4]}..."
