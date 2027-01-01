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
import pathlib
import re
from unittest.mock import MagicMock

import jwt
import pytest
from django.conf import settings
from django.core.handlers.asgi import ASGIHandler, ASGIRequest
from django.db import transaction
from django.http import HttpRequest, HttpResponse
from django.test import Client, override_settings
from django.urls import path
from ninja.parser import Parser

from sbomify.apps.core.request_body import read_body
from sbomify.asgi import MCPRouter


@transaction.non_atomic_requests
def _length_of_body(request: HttpRequest) -> HttpResponse:
    """Outside a transaction, so the test needs no database whichever one the settings name."""
    return HttpResponse(str(len(request.body)))


urlpatterns = [path("body", _length_of_body)]


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture(autouse=True)
def _a_short_wait_for_more(monkeypatch):
    """Many of these refuse a body whose client then says nothing. Waiting five seconds for more is not the point."""
    monkeypatch.setattr("sbomify.asgi.REFUSAL_LINGER_IDLE_SECONDS", 0.05)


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
    """What the client was sent. A second answer to one request is a failure of its own."""

    def __init__(self) -> None:
        self.status = 0
        self.headers: list[tuple[bytes, bytes]] = []
        self.body = b""

    async def __call__(self, message) -> None:
        if message["type"] == "http.response.start":
            assert self.status == 0, "the request was answered twice"
            self.status = message["status"]
            self.headers = list(message.get("headers") or [])
        elif message["type"] == "http.response.body":
            self.body += message.get("body", b"")


@pytest.mark.anyio
async def test_a_stated_length_over_the_cap_is_refused_before_django_sees_it(anyio_backend, settings) -> None:
    settings.REQUEST_BODY_MAX_SIZE = 10

    async def django(scope, receive, send):  # pragma: no cover - never called
        raise AssertionError("Django must not be handed this request")

    answer = _Answer()
    await MCPRouter(django, None)(_scope([(b"content-length", b"11")]), _hangs_up, answer)

    assert answer.status == 413
    assert json.loads(answer.body) == {"detail": "Request body over 10 bytes."}
    # The body it refused may still be arriving, so the connection is not kept.
    assert (b"connection", b"close") in answer.headers


async def _hangs_up():
    return {"type": "http.disconnect"}


class _Exchange:
    """Both directions of one refused request, in the order things happened."""

    def __init__(self, chunks: list[bytes], *, then_stalls: bool = False) -> None:
        self.events: list[str] = []
        self._chunks = list(chunks)
        self._then_stalls = then_stalls
        self.read_on_past_the_answer = asyncio.Event()

    async def receive(self):
        if "answer" in self.events:
            self.read_on_past_the_answer.set()
        if not self._chunks:
            if self._then_stalls:
                await asyncio.Event().wait()
            return {"type": "http.disconnect"}
        chunk = self._chunks.pop(0)
        self.events.append(f"read {len(chunk)}")
        return {"type": "http.request", "body": chunk, "more_body": bool(self._chunks) or self._then_stalls}

    async def send(self, message) -> None:
        if message["type"] == "http.response.start":
            self.events.append(f"status {message['status']}")
        else:
            self.events.append("answer" if message.get("body") else "end")


async def _never_called(scope, receive, send):  # pragma: no cover
    raise AssertionError("Django must not be handed this request")


@pytest.mark.anyio
async def test_a_refusal_is_sent_whole_and_the_rest_of_the_body_is_read_before_the_close(
    anyio_backend, settings
) -> None:
    """A client that sends its whole body before it reads would lose the answer to a reset otherwise.

    Closing a socket that still has unread bytes queued resets the connection,
    and the reset discards the answer on its way. Through a proxy four uploads
    in twelve got a 502 for their 413.
    """
    settings.REQUEST_BODY_MAX_SIZE = 10
    exchange = _Exchange([b"x" * 4, b"x" * 4, b"x" * 3])

    await MCPRouter(_never_called, None)(_scope([(b"content-length", b"11")]), exchange.receive, exchange.send)

    assert exchange.events == ["status 413", "answer", "read 4", "read 4", "read 3", "end"]


@pytest.mark.anyio
async def test_reading_on_past_a_refusal_stops_at_twice_the_cap(anyio_backend, settings) -> None:
    """Bounded, or refusing a body would be a way to have the server read one without end."""
    settings.REQUEST_BODY_MAX_SIZE = 10
    exchange = _Exchange([b"x" * 8] * 100, then_stalls=True)

    await MCPRouter(_never_called, None)(_scope([(b"content-length", b"100000")]), exchange.receive, exchange.send)

    assert exchange.events == ["status 413", "answer", "read 8", "read 8", "read 8", "end"]


@pytest.mark.anyio
async def test_reading_on_past_a_refusal_stops_when_nothing_more_arrives(anyio_backend, settings, monkeypatch) -> None:
    settings.REQUEST_BODY_MAX_SIZE = 10
    monkeypatch.setattr("sbomify.asgi.REFUSAL_LINGER_IDLE_SECONDS", 0.05)
    exchange = _Exchange([b"x" * 4], then_stalls=True)

    await asyncio.wait_for(
        MCPRouter(_never_called, None)(_scope([(b"content-length", b"11")]), exchange.receive, exchange.send), timeout=5
    )

    assert exchange.events == ["status 413", "answer", "read 4", "end"]


@pytest.mark.anyio
async def test_reading_on_past_a_refusal_has_a_total_time_too(anyio_backend, settings, monkeypatch) -> None:
    """A trickle that never pauses long enough to count as idle still ends."""
    settings.REQUEST_BODY_MAX_SIZE = 10_000
    monkeypatch.setattr("sbomify.asgi.REFUSAL_LINGER_SECONDS", 0.1)
    began = asyncio.get_running_loop().time()

    answer = _Answer()
    await MCPRouter(_never_called, None)(
        _scope([(b"content-length", b"100000")]), _paced(b"x", 10_000, 0.01, more=True), answer
    )

    assert answer.status == 413
    assert asyncio.get_running_loop().time() - began < 5


@pytest.mark.anyio
async def test_no_slot_is_held_while_the_door_reads_on_past_a_refusal(anyio_backend, one_slot, settings) -> None:
    """The body took the slot, then passed the cap. The slot is free before the rest is read and dropped."""
    settings.REQUEST_BODY_MAX_SIZE = 30
    exchange = _Exchange([b"x" * 20, b"x" * 20], then_stalls=True)

    async def django(scope, receive, send):
        while (await receive())["type"] != "http.disconnect":
            pass

    router = MCPRouter(django, None)
    running = asyncio.ensure_future(router(_scope(), exchange.receive, exchange.send))
    await asyncio.wait_for(exchange.read_on_past_the_answer.wait(), timeout=5)
    free_while_reading_on = not router.body_slots.locked()
    await asyncio.wait_for(running, timeout=5)

    assert exchange.events == ["read 20", "read 20", "status 413", "answer", "end"]
    assert free_while_reading_on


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


def _paced(chunk: bytes, count: int, every: float, more: bool = False):
    """A receive channel that delivers ``count`` chunks, one every ``every`` seconds, then waits.

    With ``more`` the last chunk promises another that never comes: a body that stalls.
    """
    sent = 0

    async def receive():
        nonlocal sent
        if sent == count:
            await asyncio.Event().wait()
        await asyncio.sleep(every)
        sent += 1
        return {"type": "http.request", "body": chunk, "more_body": more or sent < count}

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


# A body Django would write to disk needs a slot: the cap bounds one body, the slots bound their sum.


@pytest.fixture
def one_slot(settings, monkeypatch):
    """One slot, a ten-byte threshold for the disk, and a short wait for a free slot."""
    settings.REQUEST_BODY_LARGE_SLOTS = 1
    settings.FILE_UPLOAD_MAX_MEMORY_SIZE = 10
    monkeypatch.setattr("sbomify.asgi.BODY_SLOT_WAIT_SECONDS", 0.05)


@pytest.mark.anyio
@pytest.mark.parametrize(
    "headers, chunks, takes_a_slot",
    [
        ([(b"content-length", b"20")], [b"x" * 20], True),
        ([], [b"x" * 6, b"x" * 6], True),
        ([(b"content-length", b"10")], [b"x" * 10], False),
        ([], [b"x" * 5, b"x" * 5], False),
    ],
    ids=["states more", "grows past it", "states no more", "stays within it"],
)
async def test_a_body_that_would_be_written_to_disk_holds_a_slot_until_it_is_answered(
    anyio_backend, one_slot, headers, chunks, takes_a_slot
) -> None:
    held = []

    async def django(scope, receive, send):
        while (await receive()).get("more_body"):
            pass
        held.append(router.body_slots.locked())
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    router = MCPRouter(django, None)
    answer = _Answer()
    await router(_scope(headers), _chunks(*chunks), answer)

    assert answer.status == 200
    assert held == [takes_a_slot]
    assert not router.body_slots.locked()  # given back


@pytest.mark.anyio
@pytest.mark.parametrize("headers", [[(b"content-length", b"20")], []], ids=["stated length", "no stated length"])
async def test_a_large_body_that_finds_no_free_slot_is_told_to_retry(anyio_backend, one_slot, headers) -> None:
    first_is_in = asyncio.Event()
    finish_first = asyncio.Event()
    reached = []

    async def django(scope, receive, send):
        reached.append(scope["path"])
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if not message.get("more_body"):
                break
        first_is_in.set()
        await finish_first.wait()
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    router = MCPRouter(django, None)
    first, second = _Answer(), _Answer()
    running = asyncio.ensure_future(router(_scope(headers, "/first"), _chunks(b"x" * 10, b"x" * 10), first))
    await first_is_in.wait()

    await router(_scope(headers, "/second"), _chunks(b"x" * 10, b"x" * 10), second)
    finish_first.set()
    await running

    assert (first.status, second.status) == (200, 503)
    assert json.loads(second.body) == {"detail": "The server is busy with other large uploads. Retry in a moment."}
    assert (b"retry-after", b"5") in second.headers
    assert not router.body_slots.locked()


@pytest.mark.anyio
async def test_strangers_hold_half_the_slots_and_a_signed_token_has_the_rest(anyio_backend, one_slot, settings) -> None:
    """Sitting on a slot costs a megabit a second, which a stranger can pay. A token this site signed
    marks a caller who has held an account: read off its signature alone, since nobody is known yet."""
    settings.REQUEST_BODY_LARGE_SLOTS = 2
    first_is_in = asyncio.Event()
    finish_first = asyncio.Event()

    async def django(scope, receive, send):
        while (await receive()).get("more_body"):
            pass
        if scope["path"] == "/first":
            first_is_in.set()
            await finish_first.wait()
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    router = MCPRouter(django, None)
    token = jwt.encode({"sub": "1"}, settings.SECRET_KEY, algorithm=settings.JWT_ALGORITHM)
    signed = [(b"authorization", f"Bearer {token}".encode())]
    forged = [(b"authorization", b"Bearer " + jwt.encode({"sub": "1"}, "another key", algorithm="HS256").encode())]
    first, stranger, forger, known = _Answer(), _Answer(), _Answer(), _Answer()
    running = asyncio.ensure_future(router(_scope(target="/first"), _chunks(b"x" * 10, b"x" * 10), first))
    await first_is_in.wait()

    await router(_scope(target="/stranger"), _chunks(b"x" * 10, b"x" * 10), stranger)
    await router(_scope(forged, "/forger"), _chunks(b"x" * 10, b"x" * 10), forger)
    await router(_scope(signed, "/known"), _chunks(b"x" * 10, b"x" * 10), known)
    finish_first.set()
    await running

    assert (first.status, stranger.status, forger.status, known.status) == (200, 503, 503, 200)
    assert not router.body_slots.locked() and not router.stranger_body_slots.locked()


@pytest.mark.anyio
async def test_one_user_holds_half_the_slots_and_the_next_user_has_the_rest(anyio_backend, one_slot, settings) -> None:
    """A pipeline that sends more uploads than there are slots queues behind itself, not ahead of everyone."""
    settings.REQUEST_BODY_LARGE_SLOTS = 2
    first_is_in = asyncio.Event()
    finish_first = asyncio.Event()

    async def django(scope, receive, send):
        while (await receive()).get("more_body"):
            pass
        if scope["path"] == "/first":
            first_is_in.set()
            await finish_first.wait()
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    def signed_by(user: str) -> list[tuple[bytes, bytes]]:
        token = jwt.encode({"sub": user}, settings.SECRET_KEY, algorithm=settings.JWT_ALGORITHM)
        return [(b"authorization", f"Bearer {token}".encode())]

    router = MCPRouter(django, None)
    first, second, other = _Answer(), _Answer(), _Answer()
    running = asyncio.ensure_future(router(_scope(signed_by("1"), "/first"), _chunks(b"x" * 10, b"x" * 10), first))
    await first_is_in.wait()

    await router(_scope(signed_by("1"), "/second"), _chunks(b"x" * 10, b"x" * 10), second)
    await router(_scope(signed_by("2"), "/other"), _chunks(b"x" * 10, b"x" * 10), other)
    finish_first.set()
    await running

    assert (first.status, second.status, other.status) == (200, 503, 200)
    assert not router.body_slots.locked() and not router._caller_body_slots


@pytest.mark.anyio
async def test_a_length_that_is_only_stated_takes_no_slot(anyio_backend, one_slot, settings) -> None:
    """Nobody is known at the door, so a slot costs bytes that arrived, not a header."""
    settings.REQUEST_BODY_SECONDS = 0.2
    held = []

    async def django(scope, receive, send):
        held.append(router.body_slots.locked())
        while (await receive())["type"] != "http.disconnect":
            pass

    async def says_nothing():
        held.append(router.body_slots.locked())
        await asyncio.Event().wait()

    router = MCPRouter(django, None)
    answer = _Answer()
    await router(_scope([(b"content-length", b"1000")]), says_nothing, answer)

    assert answer.status == 408
    assert held and not any(held)


@pytest.mark.anyio
async def test_a_client_that_takes_its_answer_too_slowly_does_not_keep_the_slot(
    anyio_backend, one_slot, monkeypatch
) -> None:
    """The slot stands for the request's temporary files, which go when Django returns, so the answer is timed too."""
    monkeypatch.setattr("sbomify.asgi.BODY_SLOT_GRACE_SECONDS", 0.05)
    sent = []
    finished = []

    async def django(scope, receive, send):
        await receive()
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"first", "more_body": True})
        await send({"type": "http.response.body", "body": b"second"})
        finished.append(True)

    async def a_client_that_stops_reading(message):
        sent.append(message["type"])
        if message["type"] == "http.response.body":
            await asyncio.Event().wait()  # the transport's buffer is full and never drains

    router = MCPRouter(django, None)
    await asyncio.wait_for(
        router(_scope([(b"content-length", b"20")]), _chunks(b"x" * 20), a_client_that_stops_reading), timeout=5
    )

    assert sent == ["http.response.start", "http.response.body"]  # the rest was dropped, not waited for
    assert finished == [True]  # so the app ran to its end and let go of its files
    assert not router.body_slots.locked()


@pytest.mark.anyio
async def test_a_small_request_may_take_as_long_as_it_likes_to_be_answered(
    anyio_backend, one_slot, monkeypatch
) -> None:
    """No slot, no files on disk, so nothing to time: a streamed answer to an ordinary request is left alone."""
    monkeypatch.setattr("sbomify.asgi.BODY_SLOT_GRACE_SECONDS", 0.01)

    async def django(scope, receive, send):
        await receive()
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    async def a_slow_client(message):
        await asyncio.sleep(0.05)
        await answer(message)

    answer = _Answer()
    await MCPRouter(django, None)(_scope([(b"content-length", b"5")]), _chunks(b"hello"), a_slow_client)

    assert (answer.status, answer.body) == (200, b"ok")


@pytest.mark.anyio
async def test_a_body_that_stalls_while_it_holds_a_slot_is_cut_after_the_grace(
    anyio_backend, one_slot, settings, monkeypatch
) -> None:
    """The long allowance is for bodies that hold nothing. Holding a slot, a body has to keep arriving."""
    settings.REQUEST_BODY_SECONDS = 30
    settings.REQUEST_BODY_MIN_BYTES_PER_SECOND = 1_000
    monkeypatch.setattr("sbomify.asgi.BODY_SLOT_GRACE_SECONDS", 0.05)
    loop = asyncio.get_running_loop()

    router = MCPRouter(_reads_the_body_and_answers, None)
    answer = _Answer()
    began = loop.time()
    # Twelve bytes pass the ten-byte threshold and take the slot, then nothing more arrives.
    await router(_scope(), _paced(b"x" * 12, 1, 0.0, more=True), answer)

    assert answer.status == 408
    assert loop.time() - began < 5
    assert not router.body_slots.locked()


@pytest.mark.anyio
async def test_bytes_sent_fast_buy_no_silence_while_a_slot_is_held(
    anyio_backend, one_slot, settings, monkeypatch
) -> None:
    """At the minimum rate these bytes are worth a hundred seconds. A CI machine that vanishes late in a
    fast upload would hold its slot for all of them."""
    settings.REQUEST_BODY_SECONDS = 30
    settings.REQUEST_BODY_MIN_BYTES_PER_SECOND = 1_000
    monkeypatch.setattr("sbomify.asgi.BODY_SLOT_GRACE_SECONDS", 0.05)
    loop = asyncio.get_running_loop()

    router = MCPRouter(_reads_the_body_and_answers, None)
    answer = _Answer()
    began = loop.time()
    await router(_scope(), _paced(b"x" * 50_000, 2, 0.0, more=True), answer)

    assert answer.status == 408
    assert loop.time() - began < 5
    assert not router.body_slots.locked()


@pytest.mark.anyio
async def test_the_slot_is_given_back_when_the_app_fails(anyio_backend, one_slot) -> None:
    async def django(scope, receive, send):
        await receive()
        raise RuntimeError("the view failed")

    router = MCPRouter(django, None)
    with pytest.raises(RuntimeError):
        await router(_scope([(b"content-length", b"20")]), _chunks(b"x" * 20), _Answer())

    assert not router.body_slots.locked()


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
    assert response.json() == {"detail": "Request body over 2621440 bytes."}
    parse.assert_not_called()


def test_the_ceiling_for_every_other_body_is_djangos_default() -> None:
    assert settings.DATA_UPLOAD_MAX_MEMORY_SIZE == 2_621_440


@pytest.mark.parametrize("value", ["", "0", "-5", "nan", "inf", "5m", "  "])
def test_an_unusable_body_deadline_falls_back_to_the_default(value: str) -> None:
    """Empty is what a compose passthrough gives when unset; zero or negative would refuse every body."""
    from sbomify.settings import _env_positive_float

    assert _env_positive_float(value, 300.0) == 300.0
    assert _env_positive_float("450", 300.0) == 450.0


_REPOSITORY = pathlib.Path(__file__).resolve().parents[4]
_MIB = 1024 * 1024


def _edge_defaults(file_name: str, pattern: str) -> dict[str, int]:
    """The edge's default body limits written in one deployment file, in bytes."""
    found = re.findall(pattern, (_REPOSITORY / file_name).read_text(encoding="utf-8"))
    return {name: int(size) * _MIB for name, size in found}


@pytest.mark.parametrize(
    "file_name, pattern",
    [
        ("Caddyfile", r"\{\$(CADDY_\w+):(\d+)MiB\}"),
        ("Caddyfile.dev", r"\{\$(CADDY_\w+):(\d+)MiB\}"),
        ("docker-compose.yml", r"\$\{(CADDY_\w+_MAX_SIZE):-(\d+)MiB\}"),
    ],
)
def test_the_edges_default_limits_sit_above_the_apps_own(file_name: str, pattern: str) -> None:
    """The app answers an oversized body itself, in its own words. The edge is the backstop behind it.

    At the same number the edge would always cut first, with a bare 413, and the
    app's answer and the MCP audit event would never be seen. Too far above and
    it is no backstop. The defaults are written out in each file because Caddy
    cannot derive them, so this holds them to the settings they have to follow.
    """
    limits = _edge_defaults(file_name, pattern)

    assert set(limits) == {"CADDY_REQUEST_BODY_MAX_SIZE", "CADDY_MCP_REQUEST_BODY_MAX_SIZE"}
    assert settings.REQUEST_BODY_MAX_SIZE < limits["CADDY_REQUEST_BODY_MAX_SIZE"] <= settings.REQUEST_BODY_MAX_SIZE * 2
    mcp_cap = 3 * settings.MCP_MAX_UPLOAD_BYTES
    assert mcp_cap < limits["CADDY_MCP_REQUEST_BODY_MAX_SIZE"] <= mcp_cap * 2


@pytest.mark.parametrize("file_name", ["Caddyfile", "Caddyfile.dev", "docker-compose.yml"])
def test_the_edge_waits_for_a_body_longer_than_the_app_ever_does(file_name: str) -> None:
    """The edge's read timeout is a total. Below the app's own longest wait it would cut uploads the app allows."""
    import sbomify.asgi as door

    text = (_REPOSITORY / file_name).read_text(encoding="utf-8")
    minutes = int(re.search(r"CADDY_READ_BODY_TIMEOUT:-?(\d+)m\}", text).group(1))
    longest = (
        settings.REQUEST_BODY_SECONDS
        + settings.REQUEST_BODY_MAX_SIZE / settings.REQUEST_BODY_MIN_BYTES_PER_SECOND
        + door.BODY_SLOT_WAIT_SECONDS
        + door.BODY_SLOT_GRACE_SECONDS
    )

    assert minutes * 60 > longest


@pytest.mark.parametrize(
    "file_name, pattern",
    [
        ("Caddyfile", r"response_header_timeout (\d+)s"),
        ("Caddyfile.dev", r"response_header_timeout (\d+)s"),
    ],
)
def test_the_wait_for_a_slot_leaves_the_view_most_of_the_edges_patience(file_name: str, pattern: str) -> None:
    """The edge gives up on an answer after this long, counted from when it has passed the body on.

    A body just over the threshold is passed on at once, so the wait for a slot
    and the view's own work come out of the same clock. With the two equal, a
    queued upload got the edge's 504 where the app would have said 503, and one
    let in late was stored after its caller had been told it failed.

    The chart's timeout is held to the same rule by the Helm workflow: charts/
    is left out of the image these tests run in.
    """
    import sbomify.asgi as door

    timeouts = re.findall(pattern, (_REPOSITORY / file_name).read_text(encoding="utf-8"))

    assert timeouts and all(door.BODY_SLOT_WAIT_SECONDS * 3 <= int(seconds) for seconds in timeouts)


def test_the_door_admits_an_upload_of_exactly_the_artifact_ceiling() -> None:
    """With room for the multipart framing around a document of that size."""
    assert settings.REQUEST_BODY_MAX_SIZE > settings.ARTIFACT_MAX_UPLOAD_SIZE >= settings.SBOM_MAX_UPLOAD_SIZE
