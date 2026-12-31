"""How much memory one process gives to what people upload at a time.

An uploaded SBOM is parsed whole. An ordinary one takes four to nine times its
size that way, and one made of tiny values up to thirty times. The door
(``sbomify/asgi.py``) bounds how many large bodies are on disk, but not what
happens once they are read: a compressed one is small when it arrives, and
four of the largest at once need more than a pod has.
"""

from __future__ import annotations

import itertools
import logging
import re
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass

from django.conf import settings
from django.http import HttpRequest, HttpResponse, JsonResponse

from sbomify.apps.core.parse_budget import WorkingMemory

logger = logging.getLogger(__name__)

# How long an upload waits for its turn. Together with the wait for a slot at
# the door, which is taken off it: the edge's clock runs through both, and the
# work itself has to fit in what they leave.
WORK_WAIT_SECONDS = 10.0
RETRY_AFTER_SECONDS = 5
BUSY = "The server is busy with other large uploads. Retry in a moment."

MEMORY_FACTOR = 10
"""How many times the upload ceiling the uploads at work may take in memory, all together.

Room for one real SBOM at the ceiling, however dense. The chart sizes a pod by this."""

_STORED_AS_SENT = re.compile(r"/api/v\d+/documents/")
_STORED_FACTOR = 2
"""A document is never parsed: it takes its bytes, and what the store's client makes of them to send them on."""

DOOR_WAIT_SCOPE_KEY = "sbomify.body_slot_waited"
"""Where the door notes, on the ASGI scope, how long the request has waited already."""


def patience(request: HttpRequest) -> float:
    """How long an upload may wait for its turn, after what it has waited at the door."""
    waited: float = getattr(request, "scope", {}).get(DOOR_WAIT_SCOPE_KEY, 0.0)
    return WORK_WAIT_SECONDS - waited


@dataclass(eq=False)
class _Waiting:
    caller: str | None
    size: int


class UploadWork:
    """``capacity`` bytes of memory for the uploads at work, given out in turns.

    One that needs all of it has the process to itself, and smaller ones share it.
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


upload_work = UploadWork(MEMORY_FACTOR * settings.ARTIFACT_MAX_UPLOAD_SIZE)

_CHUNK = 1024 * 1024


def _memory_for(request: HttpRequest) -> int:
    """What working on the body takes, read from its bytes. Its length says little, and the client's word nothing."""
    # A compressed body was measured as it was inflated, by GzipRequestDecompressionMiddleware.
    needed: WorkingMemory | None = getattr(request, "working_memory", None)
    if needed is None:
        # All of it has arrived by now, in the file Django wrote it to.
        body = request._stream
        if not body.seekable():
            return MEMORY_FACTOR * int(request.META.get("CONTENT_LENGTH") or 0)
        needed = WorkingMemory()
        while chunk := body.read(_CHUNK):
            needed.add(chunk)
        body.seek(0)
    if _STORED_AS_SENT.fullmatch(request.path_info):
        return _STORED_FACTOR * needed.length
    return needed.total


def _caller(request: HttpRequest) -> str | None:
    """Who is asking, as far as it takes to share turns out. The view does the authentication."""
    from sbomify.apps.access_tokens.utils import signed_token_subject

    if subject := signed_token_subject(request.META.get("HTTP_AUTHORIZATION", "")):
        return subject
    return str(request.user.pk) if request.user.is_authenticated else None


def is_small(needed: int) -> bool:
    """Whether an upload takes so little memory that it need not wait for a turn."""
    return needed <= MEMORY_FACTOR * settings.FILE_UPLOAD_MAX_MEMORY_SIZE


class LargeUploadMiddleware:
    """Hold a request whose body takes much memory until this process has that memory to give.

    The body has arrived in full by now, so a slow client keeps nobody waiting,
    and the turn ends with the view, before the answer is sent. An upload that
    finds no room in time gets a 503 with ``Retry-After``. One that takes no
    more than ``MEMORY_FACTOR`` times ``FILE_UPLOAD_MAX_MEMORY_SIZE``, about
    25 MB, never waits.
    """

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        needed = _memory_for(request)
        if is_small(needed):
            return self.get_response(request)
        with upload_work.turn(_caller(request), needed, patience(request)) as started:
            if started:
                return self.get_response(request)
        logger.warning("Refused an upload that takes %d bytes of memory, no room for it in time", needed)
        response = JsonResponse({"detail": BUSY}, status=503, headers={"Retry-After": str(RETRY_AFTER_SECONDS)})
        # Django writes every 5xx to ``django.request`` as an error, and this is not one.
        response._has_been_logged = True  # type: ignore[attr-defined]
        return response
