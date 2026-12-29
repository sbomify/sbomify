"""Reading the body of a route that takes more than ``DATA_UPLOAD_MAX_MEMORY_SIZE``."""

from __future__ import annotations

from django.http import HttpRequest


def read_body(request: HttpRequest, limit: int) -> bytes | None:
    """``request.body`` held to ``limit`` bytes in place of the global ceiling, or None when it is over.

    ``DATA_UPLOAD_MAX_MEMORY_SIZE`` is what any route may read into memory, and
    it is sized for a form or a JSON call. A route whose body is an artifact
    reads it through here with its own limit, and only once it knows the caller
    may send one, so nothing this large is in memory for a stranger.

    Reads one byte past ``limit`` at most, so a body that does not state its
    length (chunked, or over HTTP/2) is never read whole to be measured.
    """
    # A stream something else has already consumed is left to request.body,
    # which raises RawPostDataException for it. Not in django-stubs.
    if not hasattr(request, "_body") and not request._read_started:  # type: ignore[attr-defined]
        if int(request.META.get("CONTENT_LENGTH") or 0) > limit:
            return None
        body = request.read(limit + 1)
        if len(body) > limit:
            return None
        request._body = body
    body = request.body
    return body if len(body) <= limit else None
