"""Send a file to a client without holding all of it in memory."""

from __future__ import annotations

import tempfile
from collections.abc import Generator
from wsgiref.util import FileWrapper

from asgiref.sync import sync_to_async
from django.core.handlers.asgi import ASGIRequest
from django.db import connections
from django.http import HttpRequest, HttpResponse, StreamingHttpResponse

from sbomify.apps.core.object_store import DOWNLOAD_PIECE_BYTES, LargeObject


class _OffTheEventLoop:
    """Walks ``pieces`` on the request's own thread, since each one waits for storage.

    Not an async generator, because those have no ``close``: Django calls it on that
    same thread when the response ends, also for a client that hung up.
    """

    def __init__(self, pieces: Generator[bytes] | FileWrapper) -> None:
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


def _from_disk(content: bytes) -> FileWrapper:
    file = tempfile.TemporaryFile()
    file.write(content)
    file.seek(0)
    return FileWrapper(file, DOWNLOAD_PIECE_BYTES)


def download_response(
    request: HttpRequest, stored: bytes | LargeObject, content_type: str | None = None
) -> HttpResponse | StreamingHttpResponse:
    """The body of a download. The caller sets the other headers.

    ``stored`` comes from ``StorageClient.get_download``, or is content the view
    has in full: a document it built, or an object that can be replaced under its
    key. That waits for the client in a temporary file, not in memory.

    Not a redirect to a signed storage URL: storage cannot send the headers that
    keep an uploaded file from running as a page, the URL would keep working for
    someone whose access was just taken away, and storage may not be reachable
    from outside.
    """
    if isinstance(stored, bytes) and len(stored) <= DOWNLOAD_PIECE_BYTES:
        return HttpResponse(stored, content_type=content_type)
    response: HttpResponse | StreamingHttpResponse
    if request.method == "HEAD":
        # The server drops the body, so the rest is not worth reading.
        response = HttpResponse(content_type=content_type)
    else:
        pieces = _from_disk(stored) if isinstance(stored, bytes) else stored.pieces
        # Under ASGI Django drains a sync iterator into a list before sending a byte.
        content = _OffTheEventLoop(pieces) if isinstance(request, ASGIRequest) else pieces
        response = StreamingHttpResponse(content, content_type=content_type)
    # Lets the client tell a transfer that storage cut short from the whole file.
    response["Content-Length"] = str(len(stored) if isinstance(stored, bytes) else stored.size)
    return response
