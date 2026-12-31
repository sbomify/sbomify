"""How much of what people upload one process works on at a time.

An uploaded SBOM is parsed whole, and parsed it takes five to eight times its
size in memory. The door (``sbomify/asgi.py``) bounds how many large bodies are
on disk, but not what happens once they are read: a compressed one is small
when it arrives, and four of the largest at once need more than a pod has.
"""

from __future__ import annotations

import itertools
import logging
import os
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass

from django.conf import settings
from django.http import HttpRequest, HttpResponse, JsonResponse

logger = logging.getLogger(__name__)

# How long an upload waits for its turn. Together with the wait for a slot at
# the door, which is taken off it: the edge's clock runs through both, and the
# work itself has to fit in what they leave.
WORK_WAIT_SECONDS = 10.0
RETRY_AFTER_SECONDS = 5
BUSY = "The server is busy with other large uploads. Retry in a moment."

DOOR_WAIT_SCOPE_KEY = "sbomify.body_slot_waited"
"""Where the door notes, on the ASGI scope, how long the body has waited already."""


@dataclass(eq=False)
class _Waiting:
    caller: str | None
    size: int


class UploadWork:
    """``capacity`` bytes of uploads at work at once, given out in turns.

    The largest upload has the process to itself, and smaller ones share it.
    Who comes next is the caller served longest ago, so someone who queues
    fifty uploads gets one turn, not fifty, before the next caller has theirs.
    """

    def __init__(self, capacity: int) -> None:
        self.capacity = capacity
        self.free = capacity
        self._waiting: list[_Waiting] = []
        self._served: dict[str | None, int] = {}
        self._turns = itertools.count(1)
        self._changed = threading.Condition()

    def _may_start(self, upload: _Waiting) -> bool:
        # The first in line keeps its place while it waits for room, or a
        # large upload would be overtaken by small ones for ever.
        first = min(self._waiting, key=lambda waiting: self._served.get(waiting.caller, 0))
        return first is upload and upload.size <= self.free

    @contextmanager
    def turn(self, caller: str | None, size: int, patience: float = WORK_WAIT_SECONDS) -> Iterator[bool]:
        """Wait up to ``patience`` seconds for room for ``size`` bytes. False when there was none."""
        upload = _Waiting(caller, min(size, self.capacity))
        with self._changed:
            self._waiting.append(upload)
            try:
                started = self._changed.wait_for(lambda: self._may_start(upload), patience)
                if started:
                    self.free -= upload.size
                    self._served[caller] = next(self._turns)
            finally:
                self._waiting.remove(upload)
                self._changed.notify_all()
        try:
            yield started
        finally:
            if started:
                with self._changed:
                    self.free += upload.size
                    if self.free == self.capacity and not self._waiting:
                        self._served.clear()
                    self._changed.notify_all()


upload_work = UploadWork(settings.ARTIFACT_MAX_UPLOAD_SIZE)


def _body_size(request: HttpRequest) -> int:
    """The body's size, inflated if it came compressed."""
    # All of it has arrived by now, in the file Django wrote it to. Measured
    # there, because what the client states need not be true, or stated at all.
    body = request._stream
    if body.seekable():
        size: int = body.seek(0, os.SEEK_END)
        body.seek(0)
        return size
    # GzipRequestDecompressionMiddleware measured the body it inflates, and says so here.
    return int(request.META.get("CONTENT_LENGTH") or 0)


def _caller(request: HttpRequest) -> str | None:
    """Who is asking, as far as it takes to share turns out. The view does the authentication."""
    from sbomify.apps.access_tokens.utils import signed_token_subject

    if subject := signed_token_subject(request.META.get("HTTP_AUTHORIZATION", "")):
        return subject
    return str(request.user.pk) if request.user.is_authenticated else None


class LargeUploadMiddleware:
    """Hold a request with a large body until this process has the memory to work on it.

    The body has arrived in full by now, so a slow client keeps nobody waiting,
    and the turn ends with the view, before the answer is sent. An upload that
    finds no room in time gets a 503 with ``Retry-After``. Bodies that Django
    keeps in memory (``FILE_UPLOAD_MAX_MEMORY_SIZE``) never wait.
    """

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        size = _body_size(request)
        if size <= settings.FILE_UPLOAD_MAX_MEMORY_SIZE:
            return self.get_response(request)
        waited = getattr(request, "scope", {}).get(DOOR_WAIT_SCOPE_KEY, 0.0)
        with upload_work.turn(_caller(request), size, WORK_WAIT_SECONDS - waited) as started:
            if started:
                return self.get_response(request)
        logger.warning("Refused an upload of %d bytes, no room to work on it in time", size)
        response = JsonResponse({"detail": BUSY}, status=503, headers={"Retry-After": str(RETRY_AFTER_SECONDS)})
        # Django writes every 5xx to ``django.request`` as an error, and this is not one.
        response._has_been_logged = True  # type: ignore[attr-defined]
        return response
