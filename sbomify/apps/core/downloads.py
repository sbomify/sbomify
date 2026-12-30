"""Send a stored object to a client without holding all of it in memory."""

from __future__ import annotations

from collections.abc import Generator

from asgiref.sync import sync_to_async
from django.core.handlers.asgi import ASGIRequest
from django.db import connections
from django.http import HttpRequest, HttpResponse, StreamingHttpResponse

from sbomify.apps.core.object_store import LargeObject


class _OffTheEventLoop:
    """Walks ``pieces`` on the request's own thread, since each one waits for storage.

    Not an async generator, because those have no ``close``: Django calls it on that
    same thread when the response ends, also for a client that hung up.
    """

    def __init__(self, pieces: Generator[bytes]) -> None:
        self._pieces = pieces

    def __aiter__(self) -> _OffTheEventLoop:
        return self

    async def __anext__(self) -> bytes:
        if piece := await sync_to_async(self._take, thread_sensitive=True)():
            return piece
        raise StopAsyncIteration

    def _take(self) -> bytes:
        # The view is done with the database, and Django would give its connection
        # back only once the client has read the last byte.
        connections.close_all()
        return next(self._pieces, b"")

    def close(self) -> None:
        self._pieces.close()


def download_response(
    request: HttpRequest, stored: bytes | LargeObject, content_type: str | None = None
) -> HttpResponse | StreamingHttpResponse:
    """The body of a download, from ``StorageClient.get_download``. The caller sets the other headers.

    Not a redirect to a signed storage URL: storage cannot send the headers that
    keep an uploaded file from running as a page, the URL would keep working for
    someone whose access was just taken away, and storage may not be reachable
    from outside.
    """
    if isinstance(stored, bytes):
        return HttpResponse(stored, content_type=content_type)
    response: HttpResponse | StreamingHttpResponse
    if request.method == "HEAD":
        # The server drops the body, so the rest is not worth reading.
        response = HttpResponse(content_type=content_type)
    else:
        # Under ASGI Django drains a sync iterator into a list before sending a byte.
        content = _OffTheEventLoop(stored.pieces) if isinstance(request, ASGIRequest) else stored.pieces
        response = StreamingHttpResponse(content, content_type=content_type)
    # Lets the client tell a transfer that storage cut short from the whole file.
    response["Content-Length"] = str(stored.size)
    return response
