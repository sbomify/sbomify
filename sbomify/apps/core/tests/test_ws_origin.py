"""A WebSocket is opened by a page of the host it connects to, or it is refused.

The browser sends the visitor's cookies with a handshake another site's page asks
for, so the Origin header is what tells the two apart. These drive the real ASGI
application, which is where the check has to be.
"""

from __future__ import annotations

import pytest
from asgiref.testing import ApplicationCommunicator

from sbomify.asgi import application


async def _handshake(host: str, origin: str | None, **headers: str) -> str:
    """The server's first answer: accepted (the consumer decides from there) or closed unseen."""
    sent = {"host": host, **headers} | ({"origin": origin} if origin is not None else {})
    scope = {
        "type": "websocket",
        "path": "/ws/user/",
        "headers": [(name.replace("_", "-").encode(), value.encode()) for name, value in sent.items()],
        "query_string": b"",
        "subprotocols": [],
    }
    socket = ApplicationCommunicator(application, scope)
    await socket.send_input({"type": "websocket.connect"})
    return (await socket.receive_output())["type"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("host", "origin"),
    [
        ("app.example.com", "https://app.example.com"),
        ("App.Example.com:443", "https://app.example.com"),
        ("localhost:8000", "http://localhost:3000"),
        # A public page on a customer's own domain connects to that domain.
        ("trust.customer.example", "https://trust.customer.example"),
        # The app's page behind a proxy that rewrites the host (APP_BASE_URL is on localhost here).
        ("sbomify-backend", "http://localhost:8001"),
        # Not a browser.
        ("app.example.com", None),
    ],
)
async def test_this_sites_own_page_connects(host: str, origin: str | None) -> None:
    assert await _handshake(host, origin) == "websocket.accept"


@pytest.mark.asyncio
async def test_a_page_connects_through_a_proxy_that_forwards_the_host() -> None:
    answer = await _handshake(
        "sbomify-backend", "https://trust.customer.example", x_forwarded_host="trust.customer.example"
    )

    assert answer == "websocket.accept"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("host", "origin"),
    [
        ("app.example.com", "https://elsewhere.example"),
        ("app.example.com", "https://app.example.com.elsewhere.example"),
        # One customer's domain says nothing about another's, or about the app.
        ("app.example.com", "https://trust.customer.example"),
        ("trust.customer.example", "https://trust.other.example"),
        ("app.example.com", "null"),
        ("app.example.com", ""),
        ("app.example.com", "https://[broken"),
        ("bad host", "https://elsewhere.example"),
    ],
)
async def test_another_sites_page_is_refused(host: str, origin: str) -> None:
    assert await _handshake(host, origin) == "websocket.close"
