"""
ASGI config for sbomify project.

It exposes the ASGI callable as a module-level variable named ``application``.

For more information on this file, see
https://docs.djangoproject.com/en/5.0/howto/deployment/asgi/
"""

import asyncio
import json
import os
from contextlib import AsyncExitStack
from typing import Any, Awaitable, Callable
from weakref import WeakValueDictionary

from asgiref.sync import ThreadSensitiveContext, sync_to_async
from django.conf import settings
from django.core.asgi import get_asgi_application
from django.db import connections
from django.http import HttpRequest
from starlette.types import Receive, Scope, Send

# The apps composed below come from three libraries (Django, channels, starlette)
# whose ASGI type vocabularies are mutually incompatible under strict checking
# even though they interoperate fine at runtime. Type the wrapped app as Any and
# keep the precise types on __call__, where they actually catch mistakes.
ASGIApp = Any

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "sbomify.settings")

# Get the Django ASGI application - must be called before importing channels
django_application = get_asgi_application()

# Import channels after Django is initialized
from channels.routing import ProtocolTypeRouter, URLRouter  # noqa: E402

from sbomify.apps.core.backend_unavailable import NO_DATABASE  # noqa: E402
from sbomify.apps.core.routing import websocket_urlpatterns  # noqa: E402
from sbomify.apps.core.statement_timeout import limit_statements_of_this_process  # noqa: E402
from sbomify.apps.core.utils import _is_trusted_proxy, get_client_ip  # noqa: E402
from sbomify.apps.core.ws_auth import ResilientAuthMiddlewareStack  # noqa: E402
from sbomify.apps.mcp import oauth  # noqa: E402
from sbomify.apps.mcp.auth import (  # noqa: E402
    MCPRateLimitedError,
    audit_invalid_request,
    audit_rejected,
    authenticate_request,
    credential_of,
    may_send_large_body,
)
from sbomify.apps.mcp.server import MCP_PATH_PREFIX, build_app, mcp  # noqa: E402

# Builds the MCP Starlette app and registers its tools. Must run after
# get_asgi_application() because the tool modules import Django models.
# Calling this also creates the StreamableHTTPSessionManager that
# LifespanApp starts below — ``mcp.session_manager`` raises until it has.
mcp_application = build_app()

# Only the web server imports this module: workers, migrations and management
# commands run their statements for as long as they take.
limit_statements_of_this_process()

# How long an MCP request waits for a free slot before it is told to retry.
MCP_SLOT_WAIT_SECONDS = 5.0

# How long a call waits for earlier calls of its own credential, once that has
# its share of the slots. Longer than the wait above, because meanwhile it
# holds nothing another caller needs. With that wait before it, it still ends
# inside the edge's 30 seconds for an answer.
MCP_OWN_SLOT_WAIT_SECONDS = 15.0

# How long a request may take to send its whole body while it holds a slot.
# Nothing upstream bounds this: uvicorn has no body timeout and gunicorn's
# --timeout is a worker heartbeat. An upload is up to three times
# MCP_MAX_UPLOAD_BYTES of JSON, so a token that may upload gets longer.
MCP_BODY_SECONDS = 30.0
MCP_UPLOAD_BODY_SECONDS = 300.0

# How long a large body bound for Django waits for a free slot before it is
# told to retry. Longer than the MCP wait: these are uploads from people and
# pipelines, which do better waiting out a burst than failing in it. A third
# of the edge's response_header_timeout, and no more: that clock starts once
# the proxy has passed the body on, which for a body just over the threshold
# is at once, so the wait and the view's own work share it. Past it the
# caller gets the edge's 504 in place of the 503, for an upload that may
# still be stored.
BODY_SLOT_WAIT_SECONDS = 10.0

# How long a request waits for its turn (WEB_MAX_CONCURRENT_REQUESTS) before it
# is told to retry. Longer than a connection attempt takes to fail
# (DATABASE_CONNECT_TIMEOUT), so in an outage where connecting hangs, the wait
# ends after the first failure is known and the visitor gets the stored page.
# An upload that has waited for a slot may wait for this too, which together is
# still inside those 30 seconds.
REQUEST_WAIT_SECONDS = 12.0

# How long, and how long without a byte, the door goes on reading a body it
# has refused before it closes the connection. See ``_refuse``.
REFUSAL_LINGER_SECONDS = 30.0
REFUSAL_LINGER_IDLE_SECONDS = 5.0

# The slack a body has once it holds a slot, and the longest it may then go
# without a byte. From then on it has to keep up with the minimum rate, and
# bytes sent faster than that buy no silence later, so a slot is not held by
# a client that has stopped sending: the long allowance before the first byte
# is for bodies that hold nothing.
BODY_SLOT_GRACE_SECONDS = 30.0


async def _send_error(
    send: Send, status: int, message: str, *, retry_after: int | None = None, www_authenticate: str | None = None
) -> None:
    """A JSON-RPC error sent before the body is read, so it cannot name the request's id."""
    body = json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32000, "message": message}}).encode()
    headers = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]
    if retry_after is not None:
        headers.append((b"retry-after", str(retry_after).encode()))
    if www_authenticate is not None:
        headers.append((b"www-authenticate", www_authenticate.encode()))
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


def _states_large_body(scope: Scope) -> bool:
    """Whether the headers say the body is over ``MCP_MAX_REQUEST_BYTES``, or of unbounded length."""
    headers = dict(scope.get("headers") or [])
    length = headers.get(b"content-length")
    if length is None:
        return b"transfer-encoding" in headers
    try:
        return int(length) > settings.MCP_MAX_REQUEST_BYTES
    except ValueError:
        return True


def _signed_token(scope: Scope) -> str | None:
    """The request's bearer token without its signature, or None unless this site signed it.

    The signature and required claims only. No database row is read, so a
    revoked token still passes: this tells a caller who has held an account
    from a stranger, and nothing more. The signature is left off because it can
    be written in more than one way, and what is returned names the token.
    """
    from jwt.exceptions import DecodeError

    from sbomify.apps.access_tokens.utils import decode_personal_access_token

    header = dict(scope.get("headers") or []).get(b"authorization", b"").decode("latin-1")
    scheme, _, token = header.partition(" ")
    if scheme.casefold() != "bearer" or not token.strip():
        return None
    try:
        decode_personal_access_token(token.strip())
    except DecodeError:
        return None
    return token.strip().rpartition(".")[0]


def _caller_of(scope: Scope) -> str | None:
    """Whose share of the turns a request takes: its token's, or without one of ours its address's.

    None for an address in ``TRUSTED_PROXIES``: behind a proxy that does not say
    who is calling, everyone would have to make do with one caller's share.
    """
    if (token := _signed_token(scope)) is not None:
        return token
    request = HttpRequest()
    if client := scope.get("client"):
        request.META["REMOTE_ADDR"] = client[0]
    if real_ip := dict(scope.get("headers") or []).get(b"x-real-ip"):
        request.META["HTTP_X_REAL_IP"] = real_ip.decode("latin-1")
    address = get_client_ip(request)
    return None if _is_trusted_proxy(address) else address


def _may_carry_large_body(scope: Scope) -> bool:
    """Whether the body may exceed ``MCP_MAX_REQUEST_BYTES``.

    Under HTTP/1.1 a request without Content-Length or Transfer-Encoding has no
    body (RFC 9112 6.3). HTTP/2 and HTTP/3 need neither header to send one, so
    there an unstated length may be large.
    """
    if _states_large_body(scope):
        return True
    headers = dict(scope.get("headers") or [])
    return b"content-length" not in headers and scope.get("http_version") not in ("1.0", "1.1")


_ANSWER_KEPT = 64 * 1024
"""How much of an answer the router keeps to tell a rejection apart. Rejections are a few hundred bytes."""


class _BodyCap:
    """Counts the body as the app reads it and stops it at ``cap`` bytes or ``seconds``.

    The headers cannot size every body (see ``_may_carry_large_body``), so this
    is the limit that holds. Past the cap, or once the body has taken longer
    than ``seconds`` to arrive, the app is told the client hung up, so it reads
    nothing more, and whatever it answers to that is dropped: the router sends
    the 413 or 408 itself. The clock stops at the body's last chunk, because
    the transport keeps calling ``receive`` after that to notice a hang-up
    while it streams its answer.

    With ``min_rate`` the deadline moves with the body: every byte received
    adds the time it takes at that rate. A large upload on a slow link then has
    the time it needs, while a body that only trickles still runs out.

    With ``admit`` the body has to be let in once it grows past
    ``admit_after`` bytes: ``admit`` is awaited once, and if it says no the app
    is told the client hung up and the router answers for it. Once let in, the
    body's deadline starts again from that moment with ``admit_grace`` of
    slack, and it may not go ``admit_grace`` without a byte, so what it was
    let into is not held by a body that has stalled, however fast it came.

    It also keeps the answer's status and, unless ``keep_answer`` is off, its
    first and last bytes, so the router can audit a call the app rejected
    before any tool ran.
    """

    def __init__(
        self,
        receive: Receive,
        send: Send,
        cap: int,
        seconds: float,
        *,
        keep_answer: bool = True,
        min_rate: float | None = None,
        admit: Callable[[], Awaitable[bool]] | None = None,
        admit_after: int = 0,
        admit_grace: float = 0.0,
    ) -> None:
        self._receive = receive
        self._send = send
        self.keep_answer = keep_answer
        self.min_rate = min_rate
        self._admit = admit
        self._admit_after = admit_after
        self._admit_grace = admit_grace
        self._counted_from = 0
        self._silence: float | None = None
        self.unadmitted = False
        self.cap = cap
        self.deadline = asyncio.get_running_loop().time() + seconds
        self.seen = 0
        self.body_done = False
        self.exceeded = False
        self.timed_out = False
        self.started = False
        self.status = 0
        self.answer = bytearray()
        self.answer_size = 0
        self.tail = b""

    @property
    def cut(self) -> bool:
        return self.exceeded or self.timed_out or self.unadmitted

    async def receive(self) -> Any:
        if self.cut:
            return {"type": "http.disconnect"}
        if self.body_done:
            return await self._receive()
        deadline = self.deadline + ((self.seen - self._counted_from) / self.min_rate if self.min_rate else 0.0)
        if self._silence is not None:
            deadline = min(deadline, asyncio.get_running_loop().time() + self._silence)
        try:
            async with asyncio.timeout_at(deadline):
                message = await self._receive()
        except TimeoutError:
            self.timed_out = True
            return {"type": "http.disconnect"}
        if message["type"] == "http.request":
            self.seen += len(message.get("body", b""))
            if self.seen > self.cap:
                self.exceeded = True
                return {"type": "http.disconnect"}
            if self._admit is not None and self.seen > self._admit_after:
                admit, self._admit = self._admit, None
                if not await admit():
                    self.unadmitted = True
                    return {"type": "http.disconnect"}
                if self.min_rate:
                    self.deadline = asyncio.get_running_loop().time() + self._admit_grace
                    self._counted_from = self.seen
                    self._silence = self._admit_grace
            self.body_done = not message.get("more_body", False)
        return message

    async def send(self, message: Any) -> None:
        if self.cut:
            return
        if message["type"] == "http.response.start":
            self.started = True
            self.status = message["status"]
        elif self.keep_answer and message["type"] == "http.response.body":
            chunk = message.get("body", b"")
            self.answer_size += len(chunk)
            if len(self.answer) < _ANSWER_KEPT:
                self.answer += chunk[: _ANSWER_KEPT - len(self.answer)]
            self.tail = (self.tail + chunk)[-256:]
        await self._send(message)

    @property
    def whole_answer(self) -> bytes | None:
        """The whole answer when it was small enough to keep, else None."""
        return bytes(self.answer) if self.answer_size <= _ANSWER_KEPT else None


async def _send_too_large(scope: Scope, send: Send, cap: int, *, may_upload: bool) -> None:
    audit_invalid_request(scope, "body_too_large")
    reason = "" if may_upload else " Only a token that may upload artifacts can send one this large."
    await _send_error(send, 413, f"Request body over {cap} bytes.{reason}")


async def _send_too_slow(scope: Scope, send: Send, seconds: float) -> None:
    audit_invalid_request(scope, "body_timeout")
    await _send_error(send, 408, f"Request body not received within {seconds:g} seconds.")


def _states_at_most(stated: bytes, cap: int) -> bool:
    """Whether a Content-Length is a number no greater than ``cap``.

    Python refuses to convert more than 4300 digits, which a zero-padded length
    can reach, so a length it cannot read counts as too large.
    """
    try:
        return stated.isdigit() and int(stated) <= cap
    except ValueError:
        return False


async def _refuse(
    receive: Receive, send: Send, status: int, detail: str, *, linger_bytes: int, retry_after: int | None = None
) -> None:
    """Answer ``{"detail": ...}`` for a body Django never got to read, and close without losing the answer.

    The connection is closed: the rest of a refused body may still be on its
    way, and left open the server would go on reading it off the socket with
    no keep-alive timer running while it does.

    But closing at once loses the answer. A client that sends its whole body
    before it reads still has bytes in flight; a socket closed with unread
    bytes queued answers them with a reset, and the reset discards the answer
    on its way: through a proxy that came out as a 502, straight at the server
    as a connection error. So the whole answer is sent first, and the door
    then reads and drops what is left of the body before it ends the response,
    which is what closes the socket. That is bounded three ways, or a refusal
    would be a way to keep a connection: ``linger_bytes``,
    ``REFUSAL_LINGER_SECONDS`` in all, and ``REFUSAL_LINGER_IDLE_SECONDS``
    without a byte. Past any of them the close is abrupt, as before.
    """
    body = json.dumps({"detail": detail}).encode()
    headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode()),
        (b"connection", b"close"),
    ]
    if retry_after is not None:
        headers.append((b"retry-after", str(retry_after).encode()))
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body, "more_body": True})

    loop = asyncio.get_running_loop()
    deadline = loop.time() + REFUSAL_LINGER_SECONDS
    try:
        while linger_bytes > 0:
            async with asyncio.timeout_at(min(deadline, loop.time() + REFUSAL_LINGER_IDLE_SECONDS)):
                message = await receive()
            if message["type"] != "http.request" or not message.get("more_body", False):
                break  # the client hung up, or has sent all it had
            linger_bytes -= len(message.get("body", b""))
    except TimeoutError:
        pass
    await send({"type": "http.response.body", "body": b""})


async def _take(wanted: list[asyncio.Semaphore], held: list[asyncio.Semaphore], seconds: float) -> bool:
    """Acquire ``wanted`` in order within ``seconds``, adding each to ``held`` as it is taken. False if time ran out."""
    try:
        async with asyncio.timeout(seconds):
            for slot in wanted:
                await slot.acquire()
                held.append(slot)
    except TimeoutError:
        return False
    return True


class MCPRouter:
    """Routes ``/mcp`` to the MCP server; everything else to Django.

    Dispatch happens on the unmodified scope path, so the MCP app's single route
    (``streamable_http_path``) must equal ``MCP_PATH_PREFIX``.

    Each in-flight MCP request holds an executor thread and a database
    connection of its own (see below), so the number in flight is capped per
    process at ``MCP_MAX_CONCURRENT_REQUESTS``. The cap applies before the
    per-token throttle, which only runs once a request is inside. A request
    over the cap waits up to ``MCP_SLOT_WAIT_SECONDS`` for a slot, then gets a
    503 with ``Retry-After``. Django requests never wait behind it.

    The transport buffers a body of up to three times ``MCP_MAX_UPLOAD_BYTES``,
    so a request whose body may exceed ``MCP_MAX_REQUEST_BYTES`` also needs one
    of ``MCP_MAX_CONCURRENT_UPLOADS`` slots. It takes that slot first, holding
    nothing else while it waits, so small calls are not queued behind uploads.

    Then, before the MCP app reads anything, the request is authenticated from
    its headers (``authenticate_request``): every request is charged and
    audited, including a malformed one FastMCP would refuse before any tool
    code ran. A caller over its budget is refused here, so is one without a
    usable token, and so is a body over ``MCP_MAX_REQUEST_BYTES`` from anyone
    whose token cannot call an upload tool, since only an artifact needs that
    much. None of those bodies is read. When
    FastMCP refuses an authenticated call itself (a parse error, an unknown
    tool, arguments that fail the schema), the router audits it after the
    answer, since the tool wrapper never saw it (``audit_rejected``).

    Headers cannot size every body: HTTP/2 and HTTP/3 send one without stating
    its length. So the body is also counted as the app reads it, and cut off
    with a 413 past the same cap, or past the transport's own cap for a token
    that may upload (``_BodyCap``). A request holds its slot while its body
    arrives, so the body also has ``MCP_BODY_SECONDS`` to arrive in, or
    ``MCP_UPLOAD_BODY_SECONDS`` for a large one from a token that may upload,
    then a 408.

    So a caller that sends its bodies slowly holds slots for as long as that
    allows. One credential therefore holds at most half of each kind. A call
    past its share gives up the slot it was authenticated in and waits for the
    credential's own calls, ``MCP_OWN_SLOT_WAIT_SECONDS`` at most, then gets a
    429: an agent that sends many calls at once has them run a few at a time.

    Django's bodies are counted the same way (``_to_django``).
    """

    def __init__(self, django_app: ASGIApp, mcp_app: ASGIApp) -> None:
        self.django_app = django_app
        self.mcp_app = mcp_app
        self.mcp_slots = asyncio.Semaphore(settings.MCP_MAX_CONCURRENT_REQUESTS)
        self.upload_slots = asyncio.Semaphore(settings.MCP_MAX_CONCURRENT_UPLOADS)
        # Each credential's share of those two, kept only while one of its calls holds or awaits it.
        self.own_slots: WeakValueDictionary[tuple[str, bool], asyncio.Semaphore] = WeakValueDictionary()
        self.request_slots = asyncio.Semaphore(settings.WEB_MAX_CONCURRENT_REQUESTS)
        # Each caller's share of those, kept as long as the shares above.
        self.own_request_slots: WeakValueDictionary[str, asyncio.Semaphore] = WeakValueDictionary()
        self.body_slots = asyncio.Semaphore(settings.REQUEST_BODY_LARGE_SLOTS)
        # How many of those bodies with no token of ours may hold at once. See _to_django.
        self.stranger_body_slots = asyncio.Semaphore(max(1, settings.REQUEST_BODY_LARGE_SLOTS // 2))

    def _own_slots(self, credential: str, *, large: bool) -> list[asyncio.Semaphore]:
        """The slots a call of ``credential`` needs of its own, in the order the shared ones are taken."""
        limits = {True: settings.MCP_MAX_CONCURRENT_UPLOADS, False: settings.MCP_MAX_CONCURRENT_REQUESTS}
        return [
            self.own_slots.setdefault((credential, kind), asyncio.Semaphore(max(1, limits[kind] // 2)))
            for kind in ([True, False] if large else [False])
        ]

    def _turn(self, scope: Scope) -> list[asyncio.Semaphore]:
        """What a web request takes for its turn: a place in its caller's share, then one of all."""
        if (caller := _caller_of(scope)) is None:
            return [self.request_slots]
        share = asyncio.Semaphore(max(1, settings.WEB_MAX_CONCURRENT_REQUESTS // 2))
        return [self.own_request_slots.setdefault(caller, share), self.request_slots]

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        path = scope.get("path", "")
        if path == MCP_PATH_PREFIX or path.startswith(f"{MCP_PATH_PREFIX}/"):
            large = _may_carry_large_body(scope)
            wanted = [self.upload_slots, self.mcp_slots] if large else [self.mcp_slots]
            held: list[asyncio.Semaphore] = []
            # One finally gives back whatever was taken however the request
            # ends: a timeout, a client that hangs up mid-wait (a cancellation,
            # not a timeout), or a normal finish.
            try:
                if not await _take(wanted, held, MCP_SLOT_WAIT_SECONDS):
                    await _send_error(send, 503, "The server is busy. Retry in a moment.", retry_after=1)
                    return
                # Django's ASGIHandler opens a ThreadSensitiveContext per request;
                # this dispatch happens before Django, so without one here every
                # thread-sensitive sync call from every concurrent MCP request
                # (all ORM work via database_sync_to_async) shares asgiref's single
                # process-wide executor thread. One agent parsing a large SBOM
                # would then head-of-line-block every other MCP call in the worker.
                # A per-request context gives each request its own executor, the
                # same isolation Django requests get.
                #
                # One for the door and one for the app, so that a call waiting
                # for its share between them keeps no thread.
                async with ThreadSensitiveContext():
                    refused = await authenticate_request(scope)
                    may_upload = refused is None and await may_send_large_body(scope)
                if refused is not None:
                    if isinstance(refused, MCPRateLimitedError):
                        await _send_error(send, 429, str(refused), retry_after=refused.retry_after)
                    else:
                        sent_one = any(name == b"authorization" for name, _ in scope.get("headers") or [])
                        challenge = oauth.www_authenticate(invalid=sent_one)
                        await _send_error(send, 401, str(refused), www_authenticate=challenge)
                    return
                cap = mcp.settings.max_request_body_size if may_upload else settings.MCP_MAX_REQUEST_BYTES
                if _states_large_body(scope) and not may_upload:
                    await _send_too_large(scope, send, cap, may_upload=False)
                    return
                if (credential := credential_of(scope)) is not None:
                    own = self._own_slots(credential, large=large)
                    if any(slot.locked() for slot in own):
                        while held:
                            held.pop().release()
                        own += wanted
                    if not await _take(own, held, MCP_OWN_SLOT_WAIT_SECONDS):
                        audit_invalid_request(scope, "too_many_at_once")
                        message = "This credential has too many calls running at once. Retry in a moment."
                        await _send_error(send, 429, message, retry_after=1)
                        return
                seconds = MCP_UPLOAD_BODY_SECONDS if may_upload and large else MCP_BODY_SECONDS
                body = _BodyCap(receive, send, cap, seconds)
                async with ThreadSensitiveContext():
                    try:
                        await self.mcp_app(scope, body.receive, body.send)
                    except Exception:
                        # The app may raise on the hang-up it was told about.
                        if not body.cut:
                            raise
                if body.timed_out and not body.started:
                    await _send_too_slow(scope, send, seconds)
                elif body.exceeded and not body.started:
                    await _send_too_large(scope, send, cap, may_upload=may_upload)
                elif not body.cut:
                    audit_rejected(scope, body.status, body.whole_answer, body.tail)
            finally:
                for slot in held:
                    slot.release()
        else:
            await self._to_django(scope, receive, send)

    async def _to_django(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Django, behind a counted cap and a deadline on the request body.

        Django's ASGI handler spools the whole body to a temporary file before
        it routes, runs middleware or authenticates, so nothing inside Django
        can refuse a body by its size: without this, anyone could post without
        end to any URL, a 404 included. Past ``REQUEST_BODY_MAX_SIZE`` the
        answer is a 413. A stated length over the cap is refused before a byte
        of it is read.

        A body has ``REQUEST_BODY_SECONDS`` to arrive, plus the time what has
        arrived so far takes at ``REQUEST_BODY_MIN_BYTES_PER_SECOND``, then a
        408. So a body that keeps up with that rate is never cut, whatever its
        size, and one that stalls or trickles is.

        The cap bounds one body, not how many are on disk at once. Django
        moves a body to a temporary file past ``FILE_UPLOAD_MAX_MEMORY_SIZE``,
        and nothing has authenticated anyone by then, so a body that grows
        past that needs one of this process's ``REQUEST_BODY_LARGE_SLOTS``.
        One that cannot get a slot within ``BODY_SLOT_WAIT_SECONDS`` is told to
        retry with a 503. Smaller bodies never wait.

        Nobody is known yet, so a slot is made hard to sit on. It is taken on
        bytes that arrived, never on a length that was only stated. From then
        on the body has ``BODY_SLOT_GRACE_SECONDS`` of slack and must keep up
        with the minimum rate.

        Keeping up costs a megabit a second for each slot, which a stranger
        can pay. So bodies that carry no token this site signed may hold half
        of the slots between them and no more, and an upload with a token
        has the other half to wait for. What that leaves: with one slot there
        is no half to keep back, uploads from a browser session count as a
        stranger's, and anyone who has held an account has a signed token.

        The slot is kept until Django returns, because that is when it lets
        go of the temporary files the slot stands for. So the answer may not
        take long to hand over either: while a slot is held, the app may spend
        ``BODY_SLOT_GRACE_SECONDS`` in all waiting for the client to take it.
        Past that the rest of the answer is dropped, Django finishes at once
        and the server closes the connection.

        Each request Django works on has a thread and a database connection of
        its own, so ``WEB_MAX_CONCURRENT_REQUESTS`` of them run at once in this
        process. The rest wait for a turn, ``REQUEST_WAIT_SECONDS`` at most.
        One that gets none goes on to Django marked ``NO_DATABASE``, and is
        answered before anything there opens a connection: with the stored
        copy of a Trust Center page if the database is down, else with a 503.
        So is a static file, with no wait, since it takes none.

        One caller, a token or an address, has at most half of the turns, and
        waits for its own requests once it has them (``_caller_of``). What that
        leaves: two callers can take them all, and one person can be two.

        A turn starts once the whole body is in and ends when
        the answer starts, so a slow upload, a long download and a streamed
        export take none, however long they run. The connection is closed with
        it, or a client that is slow to read would keep it. An answer that
        reads the database while it streams opens another. Websockets never
        come here, and the liveness path skips the wait: a busy process is not
        a dead one.
        """
        cap, seconds = settings.REQUEST_BODY_MAX_SIZE, settings.REQUEST_BODY_SECONDS
        stated = dict(scope.get("headers") or []).get(b"content-length")
        if stated is not None and not _states_at_most(stated, cap):
            await _refuse(receive, send, 413, f"Request body over {cap} bytes.", linger_bytes=2 * cap)
            return
        held: list[asyncio.Semaphore] = []
        turn: list[asyncio.Semaphore] = []
        path = scope.get("path", "")
        if path.startswith(settings.STATIC_URL):
            scope[NO_DATABASE] = True
        needs_turn = NO_DATABASE not in scope and path != f"{settings.HEALTH_CHECK_PATH}live/"

        async def receive_then_take_turn() -> Any:
            nonlocal needs_turn
            message = await body.receive()
            if needs_turn and body.body_done:
                needs_turn = False
                if not await _take(self._turn(scope), turn, REQUEST_WAIT_SECONDS):
                    # Django builds its request from this scope once it has the whole body.
                    scope[NO_DATABASE] = True
            return message

        async def admit() -> bool:
            wanted = [self.body_slots] if _signed_token(scope) else [self.stranger_body_slots, self.body_slots]
            if await _take(wanted, held, BODY_SLOT_WAIT_SECONDS):
                return True
            while held:
                held.pop().release()
            return False

        waited = 0.0
        abandoned = False

        async def send_while_held(message: Any) -> None:
            nonlocal waited, abandoned
            if turn:
                # In the request's own thread, whose connection no other request can use.
                await sync_to_async(connections.close_all)()
                while turn:
                    turn.pop().release()
            if not held:
                await send(message)
                return
            if abandoned:
                return
            loop = asyncio.get_running_loop()
            began = loop.time()
            try:
                async with asyncio.timeout(BODY_SLOT_GRACE_SECONDS - waited):
                    await send(message)
            except TimeoutError:
                abandoned = True
            waited += loop.time() - began

        # One finally gives the slot back however the request ends, a client
        # that hangs up while it waits included. A refusal is sent after it,
        # so the time spent reading on past one is not spent holding a slot.
        refusal: tuple[int, str, int | None] | None = None
        try:
            body = _BodyCap(
                receive,
                send_while_held,
                cap,
                seconds,
                keep_answer=False,
                min_rate=settings.REQUEST_BODY_MIN_BYTES_PER_SECOND,
                admit=admit,
                admit_after=settings.FILE_UPLOAD_MAX_MEMORY_SIZE,
                admit_grace=BODY_SLOT_GRACE_SECONDS,
            )
            try:
                await self.django_app(scope, receive_then_take_turn, body.send)
            except Exception:
                # The app may raise on the hang-up it was told about.
                if not body.cut:
                    raise
            if body.started:
                return
            if body.timed_out:
                refusal = (408, "Request body arrived too slowly.", None)
            elif body.exceeded:
                refusal = (413, f"Request body over {cap} bytes.", None)
            elif body.unadmitted:
                refusal = (503, "The server is busy with other large uploads. Retry in a moment.", 5)
        finally:
            while held:
                held.pop().release()
            while turn:
                turn.pop().release()
        if refusal is not None:
            status, detail, retry_after = refusal
            linger = 0 if body.body_done else 2 * cap
            await _refuse(receive, send, status, detail, linger_bytes=linger, retry_after=retry_after)


class LifespanApp:
    """
    Handles ASGI lifespan events (startup/shutdown).

    This is necessary because Django's ASGI application doesn't handle
    lifespan events, which are sent by ASGI servers like uvicorn.

    It is also where the MCP server's StreamableHTTPSessionManager is started.
    That manager owns an anyio task group which must be entered before it can
    serve a request; without it every ``/mcp`` call fails with "Task group is
    not initialized. Make sure to use run()." The manager may only be entered
    once per process, so this is its single owner — the MCP Starlette app also
    declares ``lifespan=session_manager.run()``, but we never drive that app's
    lifespan, precisely to avoid a second entry.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            async with AsyncExitStack() as stack:
                started = False
                while True:
                    message = await receive()
                    if message["type"] == "lifespan.startup":
                        try:
                            await stack.enter_async_context(mcp.session_manager.run())
                            started = True
                        except Exception as exc:  # pragma: no cover - startup failure
                            await send({"type": "lifespan.startup.failed", "message": str(exc)})
                            return
                        await send({"type": "lifespan.startup.complete"})
                    elif message["type"] == "lifespan.shutdown":
                        # Leaving the stack cancels the session manager's task
                        # group. Do it before acknowledging so shutdown is
                        # actually complete when the server hears back.
                        if started:
                            await stack.aclose()
                        await send({"type": "lifespan.shutdown.complete"})
                        return
        else:
            await self.app(scope, receive, send)


# Main ASGI application with protocol routing
application = LifespanApp(
    ProtocolTypeRouter(
        {
            "http": MCPRouter(django_application, mcp_application),
            "websocket": ResilientAuthMiddlewareStack(URLRouter(websocket_urlpatterns)),
        }
    )
)
