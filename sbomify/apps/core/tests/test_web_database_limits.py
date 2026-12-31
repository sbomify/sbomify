"""What a slow database may cost the web server: so many requests at once, and so long for each statement."""

from __future__ import annotations

import asyncio
import json
import threading
from contextlib import asynccontextmanager

import jwt
import psycopg2
import pytest
from django.core.cache import cache
from django.core.handlers.asgi import ASGIHandler
from django.db import OperationalError, connection, transaction
from django.http import HttpRequest, HttpResponse
from django.test import override_settings
from django.urls import path

import sbomify.asgi  # noqa: F401  importing it is what sets the statement timeout
from sbomify.apps.audit.services import AuditFilters, export_csv
from sbomify.apps.core import backend_unavailable, stale_cache, statement_timeout
from sbomify.apps.core.middleware import CustomDomainContextMiddleware
from sbomify.apps.core.tests.test_request_body_limits import _Answer, _chunks, _scope
from sbomify.asgi import BODY_SLOT_WAIT_SECONDS, REQUEST_WAIT_SECONDS, MCPRouter, _caller_of
from sbomify.settings import apply_db_resilience

# --------------------------------------------------------------------------
# Requests at once
# --------------------------------------------------------------------------


class _Views:
    """A stand-in Django that reads the body and answers when it is told to."""

    def __init__(self) -> None:
        self.finish = asyncio.Event()
        self.running = self.peak = 0

    async def __call__(self, scope, receive, send):
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if not message.get("more_body"):
                break
        if scope.get(backend_unavailable.NO_DATABASE):
            await send({"type": "http.response.start", "status": 503, "headers": []})
            await send({"type": "http.response.body", "body": b""})
            return
        self.running += 1
        self.peak = max(self.peak, self.running)
        try:
            if scope["path"] == "/fails":
                raise RuntimeError
            if scope["path"] == "/quick":
                await asyncio.sleep(0.01)
            elif scope["path"] == "/slow":
                await self.finish.wait()
        finally:
            self.running -= 1
        await send({"type": "http.response.start", "status": 200, "headers": []})
        if scope["path"] == "/streams":
            await self.finish.wait()
        await send({"type": "http.response.body", "body": b"ok"})


async def _stalled_body():
    await asyncio.Event().wait()


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture
def limit(settings, monkeypatch):
    def _limit(requests: int, wait: float = 0.1) -> tuple[_Views, MCPRouter]:
        """The short wait is for a request that is to get no turn. One that is to get one needs time for it."""
        settings.WEB_MAX_CONCURRENT_REQUESTS = requests
        monkeypatch.setattr("sbomify.asgi.REQUEST_WAIT_SECONDS", wait)
        views = _Views()
        return views, MCPRouter(views, None)

    return _limit


async def _ask(router: MCPRouter, path: str, receive=None, **caller) -> _Answer:
    answer = _Answer()
    await router({**_scope(target=path), **caller}, receive or _chunks(b"x"), answer)
    return answer


async def _begin(router: MCPRouter, path: str, receive=None, **caller) -> asyncio.Task:
    """A request that has got as far as it will."""
    request = asyncio.create_task(_ask(router, path, receive, **caller))
    await asyncio.sleep(0.02)
    return request


@pytest.mark.anyio
async def test_a_burst_runs_a_few_at_a_time_and_is_answered_in_full(anyio_backend, limit) -> None:
    views, router = limit(2, wait=10)

    answers = await asyncio.gather(*(_ask(router, "/quick") for _ in range(10)))

    assert [answer.status for answer in answers] == [200] * 10
    assert views.peak == 2


@pytest.mark.anyio
async def test_a_request_that_gets_no_turn_reaches_no_view(anyio_backend, limit) -> None:
    views, router = limit(1)
    slow = await _begin(router, "/slow")

    refused = await asyncio.wait_for(_ask(router, "/quick"), timeout=2)
    views.finish.set()

    assert refused.status == 503
    assert (await slow).status == 200
    assert (await _ask(router, "/quick")).status == 200


@pytest.mark.anyio
async def test_slow_uploads_and_long_downloads_take_no_turn(anyio_backend, limit) -> None:
    views, router = limit(1)
    upload = await _begin(router, "/quick", _stalled_body)
    download = await _begin(router, "/streams")

    assert (await _ask(router, "/quick")).status == 200

    views.finish.set()
    assert (await download).body == b"ok"
    upload.cancel()


@pytest.mark.anyio
async def test_a_busy_process_still_says_it_is_alive(anyio_backend, limit, settings) -> None:
    views, router = limit(1)
    slow = await _begin(router, "/slow")

    assert (await _ask(router, f"{settings.HEALTH_CHECK_PATH}live/")).status == 200
    assert (await _ask(router, settings.HEALTH_CHECK_PATH)).status == 503

    views.finish.set()
    await slow


@pytest.mark.anyio
async def test_the_turn_is_given_back_however_the_request_ends(anyio_backend, limit) -> None:
    _, router = limit(1)

    with pytest.raises(RuntimeError):
        await _ask(router, "/fails")
    running = await _begin(router, "/slow")
    waiting = await _begin(router, "/slow")
    for request in (waiting, running):
        request.cancel()
    await asyncio.gather(waiting, running, return_exceptions=True)

    assert router.request_slots._value == 1


def _token(user: str = "1") -> str:
    from django.conf import settings

    return jwt.encode({"sub": user}, settings.SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


def _from(address: str, *, behind: str | None = None, token: str | None = None) -> dict:
    """What a scope says of its caller: the address, or the proxy ``behind`` which it comes, and a token."""
    headers = [] if behind is None else [(b"x-real-ip", address.encode())]
    if token is not None:
        headers.append((b"authorization", f"Bearer {token}".encode()))
    return {"client": (behind or address, 1), "headers": headers}


@pytest.mark.anyio
@pytest.mark.parametrize(
    "greedy",
    [
        pytest.param([_from("203.0.113.7")] * 5, id="address"),
        pytest.param([_from("203.0.113.7", behind="10.0.0.1")] * 5, id="address-behind-our-proxy"),
        pytest.param([_from(f"203.0.113.{n}", token=_token()) for n in range(5)], id="token-from-many-addresses"),
        pytest.param(
            [_from("203.0.113.7", token=token) for token in ("no token", *"abcd")], id="tokens-that-are-not-ours"
        ),
    ],
)
async def test_one_caller_leaves_half_of_the_turns_to_others(anyio_backend, limit, greedy) -> None:
    views, router = limit(4, wait=10)
    slow = [await _begin(router, "/slow", **caller) for caller in greedy]

    assert views.running == 2
    assert (await _ask(router, "/quick", **_from("203.0.113.99", behind="10.0.0.1"))).status == 200
    assert (await _ask(router, "/quick", **_from("203.0.113.7", token=_token("2")))).status == 200

    views.finish.set()
    assert [answer.status for answer in await asyncio.gather(*slow)] == [200] * 5
    assert views.peak == 3
    assert router.request_slots._value == 4


@pytest.mark.anyio
async def test_callers_a_proxy_does_not_tell_apart_have_every_turn(anyio_backend, limit) -> None:
    views, router = limit(4)
    slow = [await _begin(router, "/slow", **_from("10.0.0.1")) for _ in range(4)]

    assert views.running == 4

    views.finish.set()
    assert [answer.status for answer in await asyncio.gather(*slow)] == [200] * 4


def test_a_token_is_one_caller_however_it_is_written() -> None:
    signed, _, signature = _token().rpartition(".")
    spellings = [f"{signed}.{signature}", f"{signed}.{signature}=", f" {signed}.{signature}"]

    assert {_caller_of({"type": "http", **_from("203.0.113.7", token=token)}) for token in spellings} == {signed}


def test_the_wait_for_a_turn_outlasts_a_failed_connection_and_fits_the_edge() -> None:
    """Ending with the first failed attempt, it gave a 503 to visitors whose stored page was about to be allowed."""
    config = apply_db_resilience({"ENGINE": "django.db.backends.postgresql"})
    assert REQUEST_WAIT_SECONDS > config["OPTIONS"]["connect_timeout"]
    assert BODY_SLOT_WAIT_SECONDS + REQUEST_WAIT_SECONDS < 30


# --------------------------------------------------------------------------
# With the real Django in place of the stand-in
# --------------------------------------------------------------------------

NO_DATABASE_MIDDLEWARE = "sbomify.apps.core.backend_unavailable.NoDatabaseMiddleware"

held = threading.Event()
opened: list[object] = []


@transaction.non_atomic_requests
def _uses_the_database(request: HttpRequest) -> HttpResponse:
    connection.ensure_connection()
    opened.append(connection.connection)
    if request.path == "/held":
        held.wait(30)
    return HttpResponse("ok")


urlpatterns = [path("held", _uses_the_database), path("page", _uses_the_database), path("api/page", _uses_the_database)]


@pytest.fixture
def django_router(db, settings, monkeypatch):
    settings.WEB_MAX_CONCURRENT_REQUESTS = 1
    monkeypatch.setattr("sbomify.asgi.REQUEST_WAIT_SECONDS", 0.1)
    held.clear()
    opened.clear()
    with override_settings(ROOT_URLCONF=__name__, MIDDLEWARE=[NO_DATABASE_MIDDLEWARE], ALLOWED_HOSTS=["*"]):
        yield MCPRouter(ASGIHandler(), None)
    held.set()


@asynccontextmanager
async def _waits_for_the_database(request, began: list):
    """``request`` has the turn until the block ends, also when it fails: a request left behind would hang the run."""
    before = len(began)
    task = asyncio.create_task(request)
    while len(began) == before and not task.done():
        await asyncio.sleep(0.01)
    try:
        yield task
    finally:
        held.set()
        await task


@pytest.mark.anyio
async def test_a_client_that_hangs_up_keeps_its_turn_until_its_query_ends(anyio_backend, django_router) -> None:
    """The query goes on without its client, so letting others in would add connections with every hang-up."""
    messages = iter([{"type": "http.request", "body": b"", "more_body": False}])
    hung_up = asyncio.Event()

    async def hangs_up():
        if (message := next(messages, None)) is not None:
            return message
        while not opened:  # the view has not begun
            await asyncio.sleep(0.01)
        hung_up.set()
        return {"type": "http.disconnect"}

    async with _waits_for_the_database(_ask(django_router, "/held", hangs_up), opened):
        await asyncio.wait_for(hung_up.wait(), timeout=5)
        await asyncio.sleep(0.1)

        assert (await _ask(django_router, "/page")).status == 503

    assert (await _ask(django_router, "/page")).status == 200


@pytest.mark.anyio
async def test_a_client_that_does_not_read_its_answer_keeps_no_connection(anyio_backend, django_router) -> None:
    answered, reads = asyncio.Event(), asyncio.Event()

    async def slow_reader(message) -> None:
        if message["type"] == "http.response.body":
            answered.set()
            await reads.wait()

    reading = asyncio.create_task(django_router(_scope(target="/page"), _chunks(b"x"), slow_reader))
    await asyncio.wait_for(answered.wait(), timeout=5)

    assert [connection.closed for connection in opened] == [1]
    assert (await _ask(django_router, "/page")).status == 200
    reads.set()
    await reading


@pytest.mark.anyio
async def test_a_request_that_gets_no_turn_is_told_to_retry(anyio_backend, django_router) -> None:
    async with _waits_for_the_database(_ask(django_router, "/held"), opened) as running:
        refused = await _ask(django_router, "/api/page")

    assert (refused.status, list(json.loads(refused.body))) == (503, ["detail"])
    assert (b"Retry-After", b"5") in refused.headers
    assert running.result().status == 200
    assert len(opened) == 1


# --------------------------------------------------------------------------
# What needs no database is answered while every turn is taken
# --------------------------------------------------------------------------

HOST = "acme.trustcenters.test"


async def _get(router: MCPRouter, target: str = "/") -> _Answer:
    answer = _Answer()
    scope = {**_scope(target=target), "method": "GET", "headers": [(b"host", HOST.encode())]}
    await router(scope, _chunks(b""), answer)
    return answer


@pytest.fixture
def full_house(settings, monkeypatch):
    """All of the middleware, one turn, and a database that says nothing until ``held`` is set, then fails."""
    settings.WEB_MAX_CONCURRENT_REQUESTS = 1
    settings.TRUST_CENTER_DOMAIN = "trustcenters.test"
    monkeypatch.setattr("sbomify.asgi.REQUEST_WAIT_SECONDS", 0.1)
    monkeypatch.setattr(backend_unavailable, "_postgres_failed_at", float("-inf"))
    lookups: list[str] = []

    def connects(self, slug: str) -> None:
        lookups.append(slug)
        held.wait(30)
        raise OperationalError("timeout expired") from psycopg2.OperationalError("timeout expired")

    monkeypatch.setattr(CustomDomainContextMiddleware, "_get_team_for_slug", connects)
    cache.clear()
    stored = {"content": b"the stored page", "headers": [("Content-Type", "text/html")], "stored_at": 0.0}
    cache.set(stale_cache._cache_key(stale_cache._KEY_PREFIX, HOST, "/"), stored)
    held.clear()
    yield MCPRouter(ASGIHandler(), None), lookups
    held.set()
    cache.clear()


@pytest.mark.anyio
async def test_every_visitor_gets_the_stored_page_while_the_database_does_not_answer(anyio_backend, full_house) -> None:
    router, lookups = full_house
    held.set()
    first = await _get(router)
    held.clear()
    async with _waits_for_the_database(_get(router), lookups) as waiting:
        others = await asyncio.gather(*(_get(router) for _ in range(20)))

    answers = [first, *others, waiting.result()]
    assert {(answer.status, answer.body) for answer in answers} == {(200, b"the stored page")}
    assert all((b"X-Cache", b"STALE") in answer.headers for answer in answers)
    assert len(lookups) == 2


@pytest.mark.anyio
async def test_a_busy_process_with_a_database_that_answers_shows_no_stored_page(anyio_backend, full_house) -> None:
    """The copy may be a day old. Whoever keeps the process busy must not read a page taken down since."""
    router, lookups = full_house
    async with _waits_for_the_database(_get(router), lookups):
        assert (await _get(router)).status == 503


@pytest.mark.anyio
async def test_static_files_need_no_turn_and_no_database(anyio_backend, full_house) -> None:
    router, lookups = full_house
    async with _waits_for_the_database(_get(router), lookups):
        found = await _get(router, "/static/admin/css/base.css")
        missing = [await _get(router, target) for target in ("/static/none.css", "/static/admin/css/../css/base.css")]

    assert found.status == 200 and found.body
    assert [answer.status for answer in missing] == [404, 404]
    assert len(lookups) == 1


def test_nothing_that_may_use_the_database_runs_before_the_middleware_that_holds_it_back() -> None:
    from sbomify import settings as production_settings

    order = production_settings.MIDDLEWARE
    assert order[: order.index(NO_DATABASE_MIDDLEWARE)] == [
        "django.middleware.security.SecurityMiddleware",
        "whitenoise.middleware.WhiteNoiseMiddleware",
        "sbomify.apps.core.backend_unavailable.BackendUnavailableMiddleware",
        "sbomify.apps.core.stale_cache.TrustCenterStaleCacheMiddleware",
    ]


# --------------------------------------------------------------------------
# Time for each statement
# --------------------------------------------------------------------------


@pytest.fixture
def connect(db, monkeypatch):
    """A new connection to the test database, as a web request opens one."""
    opened = []

    def _connect(**options):
        fresh = connection.copy()
        fresh.settings_dict["OPTIONS"] = {**fresh.settings_dict.get("OPTIONS", {}), **options}
        opened.append(fresh)
        monkeypatch.setattr(statement_timeout, "default_connection", fresh)
        return fresh

    yield _connect
    for fresh in opened:
        fresh.close()


def _timeout_of(connection) -> str:
    with connection.cursor() as cursor:
        cursor.execute("SHOW statement_timeout")
        return cursor.fetchone()[0]


def test_a_web_request_gets_two_minutes_for_each_statement(connect) -> None:
    assert _timeout_of(connect()) == "2min"


def test_a_statement_past_the_limit_is_cancelled_and_the_connection_lives(connect, settings) -> None:
    settings.WEB_STATEMENT_TIMEOUT_SECONDS = 1
    fresh = connect()

    with pytest.raises(OperationalError, match="statement timeout"), fresh.cursor() as cursor:
        cursor.execute("SELECT pg_sleep(5)")

    assert _timeout_of(fresh) == "1s"


def test_zero_turns_the_limit_off(connect, settings) -> None:
    settings.WEB_STATEMENT_TIMEOUT_SECONDS = 0

    assert _timeout_of(connect()) == "0"


def test_a_limit_the_operator_set_is_kept(connect) -> None:
    fresh = connect(options="-c statement_timeout=7s")
    assert _timeout_of(fresh) == "7s"

    statement_timeout.lift_statement_timeout()
    assert _timeout_of(fresh) == "7s"


def test_a_lifted_limit_is_gone_for_that_connection_only(connect) -> None:
    fresh = connect()
    statement_timeout.lift_statement_timeout()

    assert _timeout_of(fresh) == "0"
    assert _timeout_of(connect()) == "2min"


@pytest.mark.django_db
def test_the_audit_export_runs_without_the_limit() -> None:
    with connection.cursor() as cursor:
        cursor.execute("SET LOCAL statement_timeout = '7s'")

    list(export_csv(0, AuditFilters()))

    assert _timeout_of(connection) != "7s"
