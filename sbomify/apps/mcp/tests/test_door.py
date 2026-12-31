"""The MCP router authenticates and sizes every request before the MCP app reads it.

FastMCP parses the body and validates a call's arguments before any tool code
runs, so a check that lives only in the tool wrapper never sees a malformed or
oversized request. These tests drive ``MCPRouter`` itself.
"""

from __future__ import annotations

import asyncio
import json
from contextlib import asynccontextmanager
from unittest.mock import patch

import httpx
import pytest
from asgiref.sync import sync_to_async

from sbomify.apps.core.authz import SCOPE_PRESETS
from sbomify.apps.mcp import limits
from sbomify.apps.mcp.server import build_app, mcp

LARGE = 2 * 1024 * 1024


def _scope(token: str | None, *, length: int | None = 64) -> dict:
    headers = [(b"host", b"localhost"), (b"content-type", b"application/json")]
    if token is not None:
        headers.append((b"authorization", f"Bearer {token}".encode()))
    if length is not None:
        headers.append((b"content-length", str(length).encode()))
    return {
        "type": "http",
        "method": "POST",
        "path": "/mcp",
        "raw_path": b"/mcp",
        "query_string": b"",
        "headers": headers,
        "client": ("203.0.113.9", 4000),
        "server": ("localhost", 80),
        "scheme": "http",
        "http_version": "1.1",
    }


async def _unread_body():
    raise AssertionError("the router read a body it should have refused unread")


class _Recorder:
    """A stand-in MCP app that records the scope each admitted request carried."""

    def __init__(self) -> None:
        self.states: list[dict] = []

    async def __call__(self, scope, receive, send):
        self.states.append(dict(scope.get("state") or {}))
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})


async def _drive(app, scope, receive=_unread_body) -> list[dict]:
    sent: list[dict] = []

    async def send(message):
        sent.append(message)

    await app(scope, receive, send)
    return sent


def _router(mcp_app):
    from sbomify.asgi import MCPRouter

    async def django_app(scope, receive, send):  # pragma: no cover - never reached
        raise AssertionError("an /mcp request reached Django")

    return MCPRouter(django_app, mcp_app)


@asynccontextmanager
async def _routed_mcp_client():
    """An HTTP client for the real MCP app behind the router, as production serves it."""
    build_app()
    mcp._session_manager = None
    app = mcp.streamable_http_app()
    try:
        async with mcp.session_manager.run():
            transport = httpx.ASGITransport(app=_router(app))
            async with httpx.AsyncClient(transport=transport, base_url="http://localhost") as client:
                yield client
    finally:
        mcp._session_manager = None
        mcp.streamable_http_app()


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_a_schema_invalid_call_without_a_token_is_charged_and_audited(monkeypatch):
    """FastMCP refuses bad arguments before the tool wrapper runs, so the door must count it."""
    from sbomify.apps.mcp import auth

    audited: list[tuple] = []
    monkeypatch.setattr(auth, "audit", lambda tool, principal, **kw: audited.append((tool, kw.get("outcome"))))

    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_product", "arguments": {}}}
    async with _routed_mcp_client() as client:
        await client.post(
            "/mcp",
            headers={"content-type": "application/json", "accept": "application/json, text/event-stream"},
            content=json.dumps(body),
        )

    assert [outcome for _, outcome in audited] == ["denied"]


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_a_token_over_its_budget_is_refused_before_the_body_is_read(make_token, monkeypatch):
    from sbomify.apps.access_tokens.throttling import AccessTokenRateThrottle

    token = await sync_to_async(make_token)(SCOPE_PRESETS["read_only"])
    monkeypatch.setattr(AccessTokenRateThrottle, "allow_request", lambda self, request: False)
    recorder = _Recorder()

    sent = await _drive(_router(recorder), _scope(token.encoded_token))

    assert recorder.states == []
    assert sent[0]["status"] == 429
    assert "Rate limit exceeded" in json.loads(sent[1]["body"])["error"]["message"]


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize(("preset", "admitted"), [("read_only", False), ("agent", False), ("publish", True)])
async def test_a_large_body_reaches_the_app_only_from_a_token_that_may_upload(make_token, preset, admitted):
    """Only an upload carries a large body, so nobody else's is read at all."""
    token = await sync_to_async(make_token)(SCOPE_PRESETS[preset])
    recorder = _Recorder()

    sent = await _drive(_router(recorder), _scope(token.encoded_token, length=LARGE))

    if admitted:
        assert len(recorder.states) == 1
    else:
        assert recorder.states == []
        assert sent[0]["status"] == 413


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize(("role", "admitted"), [("guest", False), ("operator", False), ("member", True)])
async def test_a_full_scope_token_sends_a_large_body_only_when_its_holder_may_upload(
    make_token, mcp_owner, role, admitted
):
    """A full-scope token is offered upload_artifact, but its holder's role still decides."""
    from sbomify.apps.teams.models import Member

    user, bound, _ = mcp_owner
    await sync_to_async(Member.objects.filter(user=user, team=bound).update)(role=role)
    token = await sync_to_async(make_token)(None)
    recorder = _Recorder()

    sent = await _drive(_router(recorder), _scope(token.encoded_token, length=LARGE))

    if admitted:
        assert len(recorder.states) == 1
    else:
        assert recorder.states == []
        assert sent[0]["status"] == 413


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_a_large_body_without_a_token_is_refused_unread():
    recorder = _Recorder()

    sent = await _drive(_router(recorder), _scope(None, length=LARGE))

    assert recorder.states == []
    assert sent[0]["status"] == 401


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_a_body_of_unstated_size_is_refused_unless_the_token_may_upload(make_token):
    token = await sync_to_async(make_token)(SCOPE_PRESETS["agent"])
    scope = _scope(token.encoded_token, length=None)
    scope["headers"].append((b"transfer-encoding", b"chunked"))
    recorder = _Recorder()

    sent = await _drive(_router(recorder), scope)

    assert recorder.states == []
    assert sent[0]["status"] == 413


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_a_call_through_the_door_charges_the_token_once(make_token, monkeypatch):
    """The door authenticates; the tool wrapper reuses that answer instead of charging again."""
    from sbomify.apps.access_tokens.throttling import AccessTokenRateThrottle

    token = await sync_to_async(make_token)(None)
    checks: list[int] = []
    original = AccessTokenRateThrottle.allow_request

    def counting(self, request):
        checks.append(1)
        return original(self, request)

    monkeypatch.setattr(AccessTokenRateThrottle, "allow_request", counting)

    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "get_workspace_summary", "arguments": {}},
    }
    async with _routed_mcp_client() as client:
        response = await client.post(
            "/mcp",
            headers={
                "content-type": "application/json",
                "accept": "application/json, text/event-stream",
                "authorization": f"Bearer {token.encoded_token}",
            },
            content=json.dumps(body),
        )

    assert response.status_code == 200
    assert json.loads(response.text)["result"].get("isError") is not True
    assert len(checks) == 1


class _Reader:
    """A stand-in MCP app that reads the whole body, as the transport does, then answers."""

    def __init__(self) -> None:
        self.read = 0

    async def __call__(self, scope, receive, send):
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            self.read += len(message.get("body", b""))
            if not message.get("more_body"):
                break
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})


def _body(total: int, chunk: int = 64 * 1024):
    """A receive callable that streams ``total`` bytes in chunks, as an HTTP/2 client may."""
    sent = 0

    async def receive():
        nonlocal sent
        size = min(chunk, total - sent)
        sent += size
        return {"type": "http.request", "body": b"x" * size, "more_body": sent < total}

    return receive


def _h2_scope(token: str | None) -> dict:
    """HTTP/2 needs neither Content-Length nor Transfer-Encoding to carry a body."""
    scope = _scope(token, length=None)
    scope["http_version"] = "2"
    return scope


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_a_body_of_no_stated_length_is_cut_off_at_the_cap_as_it_arrives(make_token, settings):
    """The headers cannot size an HTTP/2 body, so the bytes are counted as they come in."""
    token = await sync_to_async(make_token)(SCOPE_PRESETS["agent"])
    reader = _Reader()

    sent = await _drive(_router(reader), _h2_scope(token.encoded_token), _body(3 * settings.MCP_MAX_REQUEST_BYTES))

    assert sent[0]["status"] == 413
    assert reader.read <= settings.MCP_MAX_REQUEST_BYTES


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_a_small_body_of_no_stated_length_still_goes_through(make_token):
    token = await sync_to_async(make_token)(SCOPE_PRESETS["agent"])
    reader = _Reader()

    sent = await _drive(_router(reader), _h2_scope(token.encoded_token), _body(200))

    assert sent[0]["status"] == 200
    assert reader.read == 200


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_an_upload_of_no_stated_length_goes_through_up_to_the_upload_cap(make_token):
    token = await sync_to_async(make_token)(SCOPE_PRESETS["publish"])
    reader = _Reader()

    sent = await _drive(_router(reader), _h2_scope(token.encoded_token), _body(LARGE))

    assert sent[0]["status"] == 200
    assert reader.read == LARGE


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("preset", ["agent", "publish"])
async def test_a_body_that_stalls_gets_a_408_and_gives_its_slot_back(make_token, settings, monkeypatch, preset):
    """A request holds its slot while its body arrives, so the body gets a deadline.

    A token that may upload gets no longer than others for a body that is small.
    """
    import sbomify.asgi

    settings.MCP_MAX_CONCURRENT_REQUESTS = 1
    monkeypatch.setattr(sbomify.asgi, "MCP_BODY_SECONDS", 0.05)
    token = await sync_to_async(make_token)(SCOPE_PRESETS[preset])
    router = _router(_Reader())

    first = True

    async def stalls():
        nonlocal first
        if first:
            first = False
            return {"type": "http.request", "body": b"{", "more_body": True}
        await asyncio.Event().wait()

    stalled = await asyncio.wait_for(_drive(router, _scope(token.encoded_token, length=64), stalls), timeout=2)
    after = await _drive(router, _scope(token.encoded_token, length=200), _body(200))

    assert stalled[0]["status"] == 408
    assert len([m for m in stalled if m["type"] == "http.response.start"]) == 1
    assert after[0]["status"] == 200


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_the_body_deadline_stops_once_the_body_is_in(make_token, monkeypatch):
    """The transport keeps calling receive to notice a hang-up while it answers; that wait is not the body's."""
    import sbomify.asgi

    monkeypatch.setattr(sbomify.asgi, "MCP_BODY_SECONDS", 0.05)
    token = await sync_to_async(make_token)(SCOPE_PRESETS["agent"])
    messages = iter([{"type": "http.request", "body": b"{}", "more_body": False}])

    async def receive():
        if (message := next(messages, None)) is not None:
            return message
        await asyncio.sleep(0.2)
        return {"type": "http.disconnect"}

    async def answers_after_watching(scope, receive, send):
        assert (await receive())["type"] == "http.request"
        assert (await receive())["type"] == "http.disconnect"
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})

    sent = await _drive(_router(answers_after_watching), _scope(token.encoded_token, length=2), receive)

    assert sent[0]["status"] == 200


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_the_real_transport_answers_413_when_the_body_is_cut_off(make_token, settings):
    token = await sync_to_async(make_token)(SCOPE_PRESETS["agent"])
    build_app()
    mcp._session_manager = None
    app = mcp.streamable_http_app()
    scope = _h2_scope(token.encoded_token)
    scope["headers"].append((b"accept", b"application/json, text/event-stream"))
    try:
        async with mcp.session_manager.run():
            sent = await _drive(_router(app), scope, _body(3 * settings.MCP_MAX_REQUEST_BYTES))
    finally:
        mcp._session_manager = None
        mcp.streamable_http_app()

    starts = [m for m in sent if m["type"] == "http.response.start"]
    assert [m["status"] for m in starts] == [413]


def _tool_call_outcomes(spy) -> list[str]:
    """The outcomes of the mcp_tool_call events a patched ``limits.log`` received."""
    extras = [c.kwargs.get("extra", {}) for c in spy.method_calls]
    return [extra["outcome"] for extra in extras if extra.get("event") == "mcp_tool_call"]


def _tool_call_events(spy) -> list[tuple[str, str | None]]:
    """The outcome and detail of each mcp_tool_call event a patched ``limits.log`` received."""
    extras = [c.kwargs.get("extra", {}) for c in spy.method_calls]
    return [(extra["outcome"], extra.get("detail")) for extra in extras if extra.get("event") == "mcp_tool_call"]


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("stated", [pytest.param(True, id="stated-length"), pytest.param(False, id="chunked")])
async def test_a_body_its_headers_call_too_large_is_audited_once(make_token, stated):
    """Refused unread for a token that may not upload, and still one event in the stream."""
    token = await sync_to_async(make_token)(SCOPE_PRESETS["agent"])
    scope = _scope(token.encoded_token, length=LARGE if stated else None)
    if not stated:
        scope["headers"].append((b"transfer-encoding", b"chunked"))
    with patch.object(limits, "log") as spy:
        sent = await _drive(_router(_Recorder()), scope)

    assert sent[0]["status"] == 413
    assert _tool_call_events(spy) == [("invalid_request", "body_too_large")]


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_a_large_body_without_a_token_keeps_its_one_door_event():
    """The door already audited the missing token, so the 401 adds nothing."""
    with patch.object(limits, "log") as spy:
        sent = await _drive(_router(_Recorder()), _scope(None, length=LARGE))

    assert sent[0]["status"] == 401
    assert _tool_call_outcomes(spy) == ["denied"]


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_a_body_cut_off_as_it_arrives_is_audited_once(make_token, settings):
    """An HTTP/2 body is only found too large while it is read, and is audited the same way."""
    token = await sync_to_async(make_token)(SCOPE_PRESETS["agent"])
    with patch.object(limits, "log") as spy:
        sent = await _drive(
            _router(_Reader()), _h2_scope(token.encoded_token), _body(3 * settings.MCP_MAX_REQUEST_BYTES)
        )

    assert sent[0]["status"] == 413
    assert _tool_call_events(spy) == [("invalid_request", "body_too_large")]


async def _post(client, payload: str | dict, token: str):
    return await client.post(
        "/mcp",
        headers={
            "content-type": "application/json",
            "accept": "application/json, text/event-stream",
            "authorization": f"Bearer {token}",
        },
        content=payload if isinstance(payload, str) else json.dumps(payload),
    )


def _call(name: str, arguments: dict) -> dict:
    return {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}}


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize(
    "payload",
    [
        pytest.param(_call("get_product", {}), id="schema-invalid-arguments"),
        pytest.param(_call("no_such_tool", {}), id="unknown-tool"),
        pytest.param("{not json", id="malformed-json"),
    ],
)
async def test_a_call_the_transport_rejects_with_a_valid_token_is_audited_once(make_token, payload):
    """FastMCP rejects these before the tool wrapper runs, so the router writes the one event."""
    token = await sync_to_async(make_token)(SCOPE_PRESETS["read_only"])
    with patch.object(limits, "log") as spy:
        async with _routed_mcp_client() as client:
            await _post(client, payload, token.encoded_token)

    assert _tool_call_outcomes(spy) == ["invalid_request"]


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_a_call_the_wrapper_answers_is_audited_once_by_the_wrapper(make_token):
    token = await sync_to_async(make_token)(SCOPE_PRESETS["read_only"])
    with patch.object(limits, "log") as spy:
        async with _routed_mcp_client() as client:
            await _post(client, _call("list_products", {}), token.encoded_token)

    assert _tool_call_outcomes(spy) == ["success"]


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_listing_the_tools_writes_no_tool_call_event(make_token):
    token = await sync_to_async(make_token)(SCOPE_PRESETS["read_only"])
    with patch.object(limits, "log") as spy:
        async with _routed_mcp_client() as client:
            await _post(client, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, token.encoded_token)

    assert _tool_call_outcomes(spy) == []


@pytest.mark.parametrize(
    ("status", "answer", "tail", "reason"),
    [
        (200, None, b'"text":"big"}],"isError":true}}', "tool call rejected"),
        (200, None, b'"text":"big"}],"isError":false}}', None),
        (
            400,
            b'{"jsonrpc":"2.0","id":"x","error":{"code":-32700,"message":"Parse error"}}',
            b"",
            "JSON-RPC error -32700",
        ),
        (200, b'{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}', b"", None),
        (500, b"not json", b"", "HTTP 500"),
    ],
)
def test_a_rejection_is_read_from_the_answer_however_long(status, answer, tail, reason):
    from sbomify.apps.mcp.auth import _rejection

    assert _rejection(status, answer, tail) == reason


async def _stalls():
    await asyncio.Event().wait()


async def _start(router, token, count: int, receive=_stalls, **scope) -> list[asyncio.Task]:
    """``count`` calls of one token, let go until each is as far as it gets."""
    calls = [asyncio.create_task(_drive(router, _scope(token.encoded_token, **scope), receive)) for _ in range(count)]
    await asyncio.wait(calls, timeout=0.5)
    return calls


async def _hang_up(calls: list[asyncio.Task]) -> None:
    for call in calls:
        call.cancel()
    await asyncio.gather(*calls, return_exceptions=True)


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("length", [64, LARGE], ids=["calls", "uploads"])
async def test_a_token_that_sends_its_bodies_slowly_leaves_slots_for_others(make_token, settings, monkeypatch, length):
    import sbomify.asgi

    settings.MCP_MAX_CONCURRENT_REQUESTS = 4
    settings.MCP_MAX_CONCURRENT_UPLOADS = 2
    monkeypatch.setattr(sbomify.asgi, "MCP_SLOT_WAIT_SECONDS", 0.5)
    slow, other = [await sync_to_async(make_token)(None) for _ in range(2)]
    router = _router(_Reader())

    stalled = await _start(router, slow, 5, length=length)
    answer = await _drive(router, _scope(other.encoded_token, length=length), _body(length))

    assert answer[0]["status"] == 200
    await _hang_up(stalled)
    # Everything they held or waited for is back, whichever of the two it was.
    assert not any(slot.locked() for slot in router.own_slots.values())
    assert (router.mcp_slots._value, router.upload_slots._value) == (4, 2)


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_a_client_that_hangs_up_or_an_app_that_fails_gives_the_tokens_share_back(make_token, settings):
    settings.MCP_MAX_CONCURRENT_REQUESTS = 2
    token = await sync_to_async(make_token)(None)
    router = _router(_Reader())

    async def hangs_up():
        return {"type": "http.disconnect"}

    async def fails(scope, receive, send):
        raise RuntimeError

    assert await _drive(router, _scope(token.encoded_token), hangs_up) == []
    router.mcp_app = fails
    with pytest.raises(RuntimeError):
        await _drive(router, _scope(token.encoded_token), _body(64))

    assert not any(slot.locked() for slot in router.own_slots.values())
    assert router.mcp_slots._value == 2


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_an_agent_that_sends_many_calls_at_once_gets_every_answer(make_token, settings):
    settings.MCP_MAX_CONCURRENT_REQUESTS = 4
    token = await sync_to_async(make_token)(None)
    running = peak = 0

    async def app(scope, receive, send):
        nonlocal running, peak
        running += 1
        peak = max(peak, running)
        await asyncio.sleep(0.02)
        running -= 1
        await _Recorder()(scope, receive, send)

    router = _router(app)
    answers = await asyncio.gather(*(_drive(router, _scope(token.encoded_token)) for _ in range(12)))

    assert [answer[0]["status"] for answer in answers] == [200] * 12
    assert peak == 2


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_a_call_past_the_tokens_share_is_told_to_retry_and_audited(make_token, settings, monkeypatch):
    import sbomify.asgi

    settings.MCP_MAX_CONCURRENT_REQUESTS = 2
    monkeypatch.setattr(sbomify.asgi, "MCP_OWN_SLOT_WAIT_SECONDS", 0.05)
    token = await sync_to_async(make_token)(None)
    router = _router(_Reader())
    stalled = await _start(router, token, 1)

    with patch.object(limits, "log") as spy:
        refused = await _drive(router, _scope(token.encoded_token))

    assert refused[0]["status"] == 429
    assert (b"retry-after", b"1") in refused[0]["headers"]
    assert _tool_call_events(spy) == [("invalid_request", "too_many_at_once")]
    await _hang_up(stalled)
    after = await _drive(router, _scope(token.encoded_token), _body(64))
    assert after[0]["status"] == 200
