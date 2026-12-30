"""Session authentication for WebSockets that survives the database being down.

Channels' ``AuthMiddleware`` loads the session and the user before the consumer
runs. With the database unreachable that load raises, the exception escapes the
ASGI application, and the server refuses the handshake with HTTP 500 — before
``connect()`` has had the chance to answer with a close code. The browser sees
1006, the same as a dropped network, and every open tab reconnects into the
same traceback.

Here the failure is recorded on the scope instead, with the user left
anonymous, so the consumer accepts the handshake and closes with 1012: the
client is told the server is unavailable and retries, rather than being told it
may not connect.

A handshake never passes through Django's HTTP middleware, so what a page load
gets from there is applied here: a Trust Center session is held to its own host
and channel, and a page of another site cannot open a socket at all.
"""

from __future__ import annotations

from io import BytesIO
from typing import Any
from urllib.parse import urlsplit

from channels.auth import AuthMiddleware
from channels.db import database_sync_to_async
from channels.security.websocket import WebsocketDenier
from channels.sessions import CookieMiddleware, SessionMiddleware
from django.conf import settings
from django.contrib.auth.models import AnonymousUser
from django.core.exceptions import DisallowedHost
from django.core.handlers.asgi import ASGIRequest

from sbomify.apps.teams.utils import normalize_host
from sbomify.backend_outage import report_backend_outage
from sbomify.logging import getLogger

logger = getLogger(__name__)

# Set on the scope when the session or user could not be read. A consumer that
# finds it must close for an outage, not for an unauthenticated client.
AUTH_UNAVAILABLE_SCOPE_KEY = "auth_unavailable"

# Set on the scope of a socket opened with a Trust Center session: the key of the
# one workspace it may hear about.
TRUST_CENTER_WORKSPACE_SCOPE_KEY = "trust_center_workspace"


def _handshake_request(scope: Any) -> ASGIRequest:
    """The handshake as a request, so its host is read exactly as a page's is."""
    return ASGIRequest(
        {"method": "GET", "path": scope["path"], "headers": scope.get("headers") or [], "server": scope.get("server")},
        BytesIO(),
    )


@database_sync_to_async
def _apply_trust_center_scope(scope: Any) -> None:
    """Hold a Trust Center session to its own host, channel and workspace.

    What ``TrustCenterSessionScopeMiddleware`` does for a page: anonymous wherever
    the session may not act, bound to one workspace where it may.
    """
    from sbomify.apps.core.services.trust_center_session import SESSION_HOST_KEY, scoped_socket_workspace

    scoped_host = scope["session"].get(SESSION_HOST_KEY)
    if not scoped_host:
        return
    team = scoped_socket_workspace(_handshake_request(scope), scoped_host)
    if team is None:
        scope["user"]._wrapped = AnonymousUser()
    else:
        scope[TRUST_CENTER_WORKSPACE_SCOPE_KEY] = team.key


class ResilientAuthMiddleware(AuthMiddleware):
    async def resolve_scope(self, scope: Any) -> None:
        try:
            await super().resolve_scope(scope)
            await _apply_trust_center_scope(scope)
        except Exception as exc:
            # Only an unreachable backend is an outage, and the classifier decides
            # that, not the exception class: "connection already closed" arrives as
            # Django's InterfaceError, which is not a DatabaseError. Anything else (a
            # missing table, a bad password) is a fault that must stay loud, not a
            # 1012 every tab retries forever. The shared outage line is throttled, so
            # an outage failing every reconnecting tab at once logs once.
            if report_backend_outage(exc, "websocket session") is None:
                raise
            scope["user"]._wrapped = AnonymousUser()
            scope[AUTH_UNAVAILABLE_SCOPE_KEY] = True


def _host_of(url: str) -> str | None:
    """The hostname in ``url``, None when it names none (``Origin: null``) or does not parse."""
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None


class OwnOriginMiddleware:
    """Refuse a WebSocket opened by another site's page.

    A browser attaches the visitor's cookies to a handshake whichever page asks for
    it, applies no CORS to it, and names that page in ``Origin``. A page connects to
    the host that served it, so the two have to match. That holds for a Trust Center
    on a customer's own domain as well, with no list of domains to keep. The app's
    own host is accepted too, for a proxy that does not pass the host on. Ports are
    left out of it, because a proxy may map them. A client that sends no ``Origin``
    is not a browser and carries nobody else's cookies.
    """

    def __init__(self, inner: Any) -> None:
        self.inner = inner

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        request = _handshake_request(scope)
        origin = request.headers.get("origin")
        if origin is not None:
            try:
                own = normalize_host(request.get_host())
            except DisallowedHost:
                own = None
            page = _host_of(origin)
            if page is None or page not in (own, _host_of(settings.APP_BASE_URL)):
                logger.warning("WebSocket refused: origin %r is not this host (%r)", origin, own)
                await WebsocketDenier()(scope, receive, send)
                return
        await self.inner(scope, receive, send)


def ResilientAuthMiddlewareStack(inner: Any) -> OwnOriginMiddleware:
    """``channels.auth.AuthMiddlewareStack`` with :class:`ResilientAuthMiddleware`, for this site's own pages only."""
    return OwnOriginMiddleware(CookieMiddleware(SessionMiddleware(ResilientAuthMiddleware(inner))))
