"""A request body is bounded before anything routes, authenticates or parses it.

Three limits, outermost first. The ASGI door stops reading any body at
``REQUEST_BODY_MAX_SIZE`` and answers 413, or 408 for one that arrives too
slowly. Django holds what a route reads into memory to
``DATA_UPLOAD_MAX_MEMORY_SIZE``, which is sized for forms and JSON calls. A
route whose body is an artifact reads it with its own limit (``read_body``).
"""

from __future__ import annotations

import asyncio
import io
import json
from unittest.mock import MagicMock

import pytest
from django.conf import settings
from django.core.handlers.asgi import ASGIHandler, ASGIRequest
from django.http import HttpRequest, HttpResponse
from django.test import Client, override_settings
from django.urls import path
from ninja.parser import Parser

from sbomify.apps.core.request_body import read_body
from sbomify.asgi import MCPRouter


def _length_of_body(request: HttpRequest) -> HttpResponse:
    return HttpResponse(str(len(request.body)))


urlpatterns = [path("body", _length_of_body)]


@pytest.fixture
def anyio_backend():
    return "asyncio"


def _unsized_request(body: bytes) -> ASGIRequest:
    """A request as Django builds it for a chunked or HTTP/2 body: no Content-Length."""
    scope = {"type": "http", "method": "POST", "path": "/", "query_string": b"", "headers": []}
    return ASGIRequest(scope, io.BytesIO(body))


# --------------------------------------------------------------------------
# read_body: a route's own limit in place of the global ceiling
# --------------------------------------------------------------------------


def test_a_route_reads_a_body_over_the_global_ceiling_up_to_its_own_limit(settings):
    settings.DATA_UPLOAD_MAX_MEMORY_SIZE = 10
    request = _unsized_request(b"x" * 100)

    assert read_body(request, 100) == b"x" * 100
    assert request.body == b"x" * 100  # read once, and what the view reads afterwards


def test_a_body_over_the_routes_limit_is_refused():
    assert read_body(_unsized_request(b"x" * 101), 100) is None


def test_a_body_of_no_stated_length_is_read_one_byte_past_the_limit_and_no_further():
    request = _unsized_request(b"x" * 1000)

    assert read_body(request, 100) is None
    assert request._stream.tell() == 101


def test_a_stated_length_over_the_limit_is_refused_without_reading():
    request = _unsized_request(b"x" * 1000)
    request.META["CONTENT_LENGTH"] = "1000"

    assert read_body(request, 100) is None
    assert request._stream.tell() == 0


def test_a_stand_in_request_with_only_a_body_is_read_through_it():
    """Two seeding commands upload through ``MagicMock(spec=HttpRequest)`` with ``body`` set."""
    request = MagicMock(spec=HttpRequest)
    request.body = b"x" * 100

    assert read_body(request, 100) == b"x" * 100
    assert read_body(request, 99) is None


def test_a_body_already_in_hand_is_held_to_the_limit_too():
    request = HttpRequest()
    request._body = b"x" * 101

    assert read_body(request, 100) is None
    assert read_body(request, 101) == b"x" * 101


# --------------------------------------------------------------------------
# The ASGI door
# --------------------------------------------------------------------------


def _scope(headers: list[tuple[bytes, bytes]] | None = None, target: str = "/body") -> dict:
    return {
        "type": "http",
        "http_version": "1.1",
        "method": "POST",
        "path": target,
        "raw_path": target.encode(),
        "query_string": b"",
        "headers": [(b"host", b"testserver"), *(headers or [])],
    }


def _chunks(*chunks: bytes):
    """A receive channel that delivers ``chunks`` and then waits, as a live connection does."""
    pending = [
        {"type": "http.request", "body": chunk, "more_body": index < len(chunks) - 1}
        for index, chunk in enumerate(chunks)
    ]

    async def receive():
        if pending:
            return pending.pop(0)
        await asyncio.Event().wait()

    return receive


class _Answer:
    def __init__(self) -> None:
        self.status = 0
        self.body = b""

    async def __call__(self, message) -> None:
        if message["type"] == "http.response.start":
            self.status = message["status"]
        elif message["type"] == "http.response.body":
            self.body += message.get("body", b"")


@pytest.mark.anyio
async def test_a_stated_length_over_the_cap_is_refused_before_a_byte_is_read(anyio_backend, settings) -> None:
    settings.REQUEST_BODY_MAX_SIZE = 10

    async def django(scope, receive, send):  # pragma: no cover - never called
        raise AssertionError("Django must not be handed this request")

    async def receive():  # pragma: no cover - never called
        raise AssertionError("the body must not be read")

    answer = _Answer()
    await MCPRouter(django, None)(_scope([(b"content-length", b"11")]), receive, answer)

    assert answer.status == 413
    assert json.loads(answer.body) == {"detail": "Request body over 10 bytes."}


@pytest.mark.anyio
@pytest.mark.parametrize("stated", [b"0" * 4999 + b"5", b"9" * 5000, b"-1", b"1_0", b"ten"])
async def test_a_stated_length_that_is_not_a_readable_number_is_refused(anyio_backend, stated) -> None:
    """A length of more than 4300 digits is one Python will not convert; it must not become a 500."""

    async def django(scope, receive, send):  # pragma: no cover - never called
        raise AssertionError("Django must not be handed this request")

    answer = _Answer()
    await MCPRouter(django, None)(_scope([(b"content-length", stated)]), _chunks(b""), answer)

    assert answer.status == 413


@pytest.mark.anyio
async def test_a_body_of_no_stated_length_is_cut_off_at_the_cap(anyio_backend, settings) -> None:
    """Chunked and HTTP/2 bodies state no length, so only counting them holds the limit."""
    settings.REQUEST_BODY_MAX_SIZE = 10
    received = []

    async def django(scope, receive, send):
        while True:
            message = await receive()
            received.append(message)
            if message["type"] == "http.disconnect":
                return  # Django's handler gives up on a request whose client hung up

    answer = _Answer()
    await MCPRouter(django, None)(_scope(), _chunks(b"x" * 6, b"x" * 6, b"x" * 6), answer)

    assert answer.status == 413
    assert [m["type"] for m in received] == ["http.request", "http.disconnect"]


@pytest.mark.anyio
async def test_a_body_that_arrives_too_slowly_gets_a_408(anyio_backend, settings) -> None:
    settings.REQUEST_BODY_SECONDS = 0.05

    async def django(scope, receive, send):
        while (await receive())["type"] != "http.disconnect":
            pass

    async def stalled():
        await asyncio.Event().wait()

    answer = _Answer()
    await MCPRouter(django, None)(_scope(), stalled, answer)

    assert answer.status == 408


def _paced(chunk: bytes, count: int, every: float):
    """A receive channel that delivers ``count`` chunks, one every ``every`` seconds, then waits."""
    sent = 0

    async def receive():
        nonlocal sent
        if sent == count:
            await asyncio.Event().wait()
        await asyncio.sleep(every)
        sent += 1
        return {"type": "http.request", "body": chunk, "more_body": sent < count}

    return receive


async def _reads_the_body_and_answers(scope, receive, send):
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
            return
        if not message.get("more_body"):
            break
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b"ok"})


@pytest.mark.anyio
async def test_a_body_that_keeps_up_with_the_minimum_rate_has_the_time_it_needs(anyio_backend, settings) -> None:
    """A large upload on a slow link is not a stalled one: every byte received buys time at the minimum rate."""
    settings.REQUEST_BODY_SECONDS = 0.05
    settings.REQUEST_BODY_MIN_BYTES_PER_SECOND = 1_000

    answer = _Answer()
    # 200 bytes every 20 ms, ten times the minimum rate, for six times the 50 ms a silent body gets.
    await MCPRouter(_reads_the_body_and_answers, None)(_scope(), _paced(b"x" * 200, 15, 0.02), answer)

    assert answer.status == 200


@pytest.mark.anyio
async def test_a_body_that_trickles_below_the_minimum_rate_gets_a_408(anyio_backend, settings) -> None:
    settings.REQUEST_BODY_SECONDS = 0.05
    settings.REQUEST_BODY_MIN_BYTES_PER_SECOND = 1_000

    answer = _Answer()
    # One byte every 20 ms is 50 bytes a second.
    await MCPRouter(_reads_the_body_and_answers, None)(_scope(), _paced(b"x", 1_000, 0.02), answer)

    assert answer.status == 408


@pytest.mark.anyio
async def test_a_request_within_the_cap_passes_through_untouched(anyio_backend) -> None:
    async def django(scope, receive, send):
        message = await receive()
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": message["body"]})

    answer = _Answer()
    await MCPRouter(django, None)(_scope([(b"content-length", b"5")]), _chunks(b"hello"), answer)

    assert (answer.status, answer.body) == (200, b"hello")


@pytest.mark.anyio
@override_settings(ROOT_URLCONF=__name__, MIDDLEWARE=[], ALLOWED_HOSTS=["testserver"])
async def test_django_holds_a_body_of_no_stated_length_to_its_ceiling(anyio_backend) -> None:
    """Through the door and Django's real handler, with a chunked body.

    Django measures the body it spooled, not only a Content-Length, so a
    chunked body over ``DATA_UPLOAD_MAX_MEMORY_SIZE`` is refused, and the door
    in front of it leaves a small one alone.
    """
    router = MCPRouter(ASGIHandler(), None)
    over = settings.DATA_UPLOAD_MAX_MEMORY_SIZE + 1

    refused = _Answer()
    await router(_scope(), _chunks(b"x" * (over - 1), b"x"), refused)
    accepted = _Answer()
    await router(_scope(), _chunks(b"x" * 10, b"x" * 10), accepted)

    assert refused.status == 400  # Django's answer to RequestDataTooBig
    assert (accepted.status, accepted.body) == (200, b"20")


# --------------------------------------------------------------------------
# A JSON route that is not an upload
# --------------------------------------------------------------------------


@pytest.mark.django_db
@pytest.mark.parametrize("version", ["v1", "v2"])
def test_an_oversize_body_to_a_json_route_is_refused_without_being_parsed(version, mocker) -> None:
    """The OIDC exchange takes no credentials, and ninja parses its body before its rate limit runs."""
    parse = mocker.spy(Parser, "parse_body")
    body = json.dumps({"component_id": "x" * settings.DATA_UPLOAD_MAX_MEMORY_SIZE})

    response = Client().post(f"/api/{version}/auth/oidc/github/exchange", data=body, content_type="application/json")

    assert response.status_code == 413
    assert response.json() == {"detail": "Request body too large."}
    parse.assert_not_called()


def test_the_ceiling_for_every_other_body_is_djangos_default() -> None:
    assert settings.DATA_UPLOAD_MAX_MEMORY_SIZE == 2_621_440


@pytest.mark.parametrize("value", ["", "0", "-5", "nan", "inf", "5m", "  "])
def test_an_unusable_body_deadline_falls_back_to_the_default(value: str) -> None:
    """Empty is what a compose passthrough gives when unset; zero or negative would refuse every body."""
    from sbomify.settings import _env_positive_float

    assert _env_positive_float(value, 300.0) == 300.0
    assert _env_positive_float("450", 300.0) == 450.0


def test_the_door_admits_an_upload_of_exactly_the_artifact_ceiling() -> None:
    """With room for the multipart framing around a document of that size."""
    assert settings.REQUEST_BODY_MAX_SIZE > settings.ARTIFACT_MAX_UPLOAD_SIZE >= settings.SBOM_MAX_UPLOAD_SIZE
