"""One process gives uploads so much memory at once, and callers take turns."""

import asyncio
import gzip
import io
import json
import threading
import tracemalloc
from collections.abc import Callable
from types import SimpleNamespace

import pytest
from django.conf import settings
from django.http import HttpRequest, HttpResponse
from django.test import RequestFactory
from django.urls import resolve

import sbomify.apps.core.upload_work as upload_work_module
from sbomify.apps.core.parse_budget import WorkingMemory
from sbomify.apps.core.tests.shared_fixtures import authenticated_api_client  # noqa: F401
from sbomify.apps.core.upload_work import (
    DOOR_WAIT_SCOPE_KEY,
    MEMORY_FACTOR,
    WORK_WAIT_SECONDS,
    LargeUploadMiddleware,
    UploadWork,
    _memory_for,
)
from sbomify.apps.sboms.models import SBOM
from sbomify.apps.sboms.schemas import validate_cyclonedx_sbom, validate_spdx_sbom

LARGE = settings.FILE_UPLOAD_MAX_MEMORY_SIZE + 1


@pytest.fixture
def work(monkeypatch) -> UploadWork:
    """A budget of this test's own, with nobody waiting long for it."""
    work = UploadWork(MEMORY_FACTOR * settings.ARTIFACT_MAX_UPLOAD_SIZE)
    monkeypatch.setattr(upload_work_module, "upload_work", work)
    monkeypatch.setattr(upload_work_module, "WORK_WAIT_SECONDS", 0.05)
    return work


def _queue(work: UploadWork, uploads: list[tuple[str, int]]) -> tuple[list[tuple[str, int]], Callable[[], None]]:
    """Queue ``uploads`` in this order, one thread each. Returns the order they start in, and how to wait for them."""
    started: list[tuple[str, int]] = []
    threads = []

    def run(caller: str, size: int) -> None:
        with work.turn(caller, size, 5) as admitted:
            assert admitted
            started.append((caller, size))

    for caller, size in uploads:
        waiting = len(work._waiting)
        thread = threading.Thread(target=run, args=(caller, size), daemon=True)
        thread.start()
        while len(work._waiting) == waiting:
            pass
        threads.append(thread)
    return started, lambda: [thread.join(5) for thread in threads]


def test_the_largest_upload_has_the_process_to_itself_and_smaller_ones_share_it() -> None:
    work = UploadWork(100)

    with work.turn("a", 100, 0) as largest, work.turn("b", 1, 0) as beside_it:
        assert (largest, beside_it) == (True, False)
    with work.turn("a", 40, 0) as first, work.turn("a", 60, 0) as second, work.turn("b", 1, 0) as third:
        assert (first, second, third) == (True, True, False)

    assert work.free == 100
    with work.turn("a", 250, 0) as over_the_budget:  # the multipart framing around the largest upload
        assert over_the_budget
    assert work.free == 100


def test_room_is_given_back_when_the_work_fails() -> None:
    work = UploadWork(100)

    with pytest.raises(RuntimeError), work.turn("a", 100, 0):
        raise RuntimeError("the view failed")

    assert work.free == 100


def test_a_caller_with_many_uploads_gets_one_turn_before_the_next_caller() -> None:
    work = UploadWork(100)

    with work.turn("pipeline", 100, 0):
        started, finish = _queue(work, [("pipeline", 100), ("pipeline", 100), ("someone", 100), ("other", 100)])
    finish()

    assert [caller for caller, _ in started] == ["someone", "other", "pipeline", "pipeline"]


def test_small_uploads_do_not_overtake_a_large_one_that_is_next() -> None:
    work = UploadWork(100)

    with work.turn("a", 50, 0):
        started, finish = _queue(work, [("b", 100), ("c", 10)])
        assert started == []
    finish()

    assert started == [("b", 100), ("c", 10)]


_CDX = '{"bomFormat":"CycloneDX","specVersion":"%s","version":1,"%s":[%s]}'
_SPDX = '{"spdxVersion":"SPDX-2.3","SPDXID":"D","dataLicense":"CC0-1.0","name":"n","creationInfo":{},"packages":[%s]}'
_SPDX3 = '{"@context":"https://spdx.org/rdf/3.0/","@graph":[{"type":"CreationInfo","specVersion":"3.0"},%s]}'
_EACH = 40_000
# Accepted documents that take many times their length, and one refused for each of its values.
DENSE = {
    "dependencies": _CDX % ("1.6", "dependencies", ",".join(['{"ref":"a"}'] * _EACH)),
    "properties": _CDX % ("1.5", "properties", ",".join(['{"name":"a"}'] * _EACH)),
    "components": _CDX % ("1.6", "components", ",".join(['{"type":"file","name":"a"}'] * _EACH)),
    "names": _CDX % ("1.3", "x", "{%s}" % ",".join(f'"{number:x}":0' for number in range(_EACH))),
    "empty objects": _CDX % ("1.3", "x", ",".join(["{}"] * _EACH)),
    "text with an emoji": _CDX % ("1.3", "x", '"%s\U0001f600"' % ("a" * 20 * _EACH)),
    "text with an escaped emoji": _CDX % ("1.3", "x", r'"%s\ud83d\ude00"' % ("a" * 20 * _EACH)),
    "text in Chinese": _CDX % ("1.3", "x", '"%s\u6f22"' % ("a" * 20 * _EACH)),
    "SPDX packages": _SPDX % ",".join(['{"name":"a"}'] * _EACH),
    "SPDX 3 packages": _SPDX3 % ",".join(['{"type":"software_Package"}'] * _EACH),
    "refused components": _CDX % ("1.6", "components", ",".join(["{}"] * _EACH)),
}


@pytest.mark.parametrize("shape", DENSE)
def test_a_dense_document_is_charged_what_it_takes(shape: str) -> None:
    """Charged by its length, a document that takes thirty times that shared a turn with nine others like it."""
    raw = DENSE[shape].encode()

    def accepted() -> bool:
        document = json.loads(raw)
        try:
            (validate_spdx_sbom if "SPDX" in shape else validate_cyclonedx_sbom)(document)
        except ValueError:
            return False
        return True

    assert accepted() == (shape != "refused components")  # and the check itself is built, once for all documents
    tracemalloc.start()
    try:
        accepted()
        peak = len(raw) + tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()

    assert peak <= WorkingMemory(raw).total


def _arrived(body: bytes, path: str = "/") -> HttpRequest:
    """A request as ASGI hands it on, its body whole in a file."""
    request = RequestFactory().post(path, b"", content_type="application/json")
    request._stream = io.BytesIO(body)
    request.user = SimpleNamespace(is_authenticated=False)
    return request


def test_a_body_is_charged_by_what_is_in_it_and_can_still_be_read() -> None:
    body = json.dumps(
        {"name": "漢", "values": [{"a": number} for number in range(200_000)]}, ensure_ascii=False
    ).encode()
    assert len(body) > upload_work_module._CHUNK
    request = _arrived(body)

    assert _memory_for(request) == WorkingMemory(body).total > 20 * len(body)
    assert request._stream.read() == body


def test_a_short_body_of_tiny_values_waits_as_a_long_one_does(work) -> None:
    middleware = LargeUploadMiddleware(lambda request: HttpResponse("ok"))

    with work.turn("someone", work.capacity, 0):
        plain, dense = middleware(_arrived(b"x" * 200_000)), middleware(_arrived(b"[" * 200_000))

    assert (plain.status_code, dense.status_code) == (200, 503)


@pytest.mark.parametrize("path", ["/api/v1/documents/", "/api/v2/documents/"])
def test_documents_are_never_parsed_and_leave_room_for_sboms(path: str) -> None:
    """At the price of an SBOM, one large document on its way to a slow store had every SBOM refused."""
    resolve(path)

    assert _memory_for(_arrived(b"[" * 1_000, path)) == 2 * 1_000
    for parsed in (f"{path}abc", path.replace("documents", "sboms")):
        assert _memory_for(_arrived(b"[" * 1_000, parsed)) > 200 * 1_000
    largest = 2 * settings.ARTIFACT_MAX_UPLOAD_SIZE
    assert settings.REQUEST_BODY_LARGE_SLOTS * largest < upload_work_module.upload_work.capacity


def _request(size: int, **headers: str) -> HttpRequest:
    request = RequestFactory().post("/", b"x", content_type="application/json", **headers)
    request.META["CONTENT_LENGTH"] = str(size)
    request.user = SimpleNamespace(is_authenticated=False)
    return request


def test_only_a_large_body_waits_and_finding_no_room_it_gets_a_503(work) -> None:
    middleware = LargeUploadMiddleware(lambda request: HttpResponse("ok"))

    with work.turn("someone", work.capacity, 0):
        small, refused = middleware(_request(LARGE - 1)), middleware(_request(LARGE))

    assert small.status_code == 200
    assert refused.status_code == 503
    assert refused["Retry-After"] == "5"
    assert json.loads(refused.content) == {"detail": "The server is busy with other large uploads. Retry in a moment."}
    assert middleware(_request(LARGE)).status_code == 200
    assert work.free == work.capacity


def test_the_wait_at_the_door_is_taken_off_the_wait_for_a_turn(work, monkeypatch) -> None:
    """Both run on the edge's clock, and test_request_body_limits holds the door's part to a third of it."""
    from sbomify.asgi import BODY_SLOT_WAIT_SECONDS

    assert WORK_WAIT_SECONDS <= BODY_SLOT_WAIT_SECONDS

    patience = []
    turn = work.turn
    monkeypatch.setattr(work, "turn", lambda *args: patience.append(args[-1]) or turn(*args))
    monkeypatch.setattr(upload_work_module, "WORK_WAIT_SECONDS", 10.0)
    request = _request(LARGE)
    request.scope = {DOOR_WAIT_SCOPE_KEY: 7.5}

    LargeUploadMiddleware(lambda request: HttpResponse("ok"))(request)

    assert patience == [2.5]


@pytest.mark.django_db
def test_a_compressed_upload_is_measured_by_what_it_inflates_to(
    work,
    authenticated_api_client,  # noqa: F811
    team_with_business_plan,
    sample_user,
    monkeypatch,
) -> None:
    from sbomify.apps.core.models import Component
    from sbomify.apps.core.object_store import StorageClient

    monkeypatch.setattr(StorageClient, "upload_sbom", lambda self, data, *args, **kwargs: "0" * 64 + ".json")
    client, token = authenticated_api_client
    component = Component.objects.create(name="Firmware", team=team_with_business_plan)
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": {"type": "firmware", "name": "Firmware", "version": "1.0"}},
        "components": [{"type": "library", "name": "lib", "description": "x" * 4 * LARGE}],
    }
    body = gzip.compress(json.dumps(document).encode())
    assert len(body) < settings.FILE_UPLOAD_MAX_MEMORY_SIZE

    def upload():
        return client.post(
            f"/api/v1/sboms/artifact/cyclonedx/{component.id}",
            data=body,
            content_type="application/json",
            headers={"Authorization": f"Bearer {token.encoded_token}", "Content-Encoding": "gzip"},
        )

    with work.turn("someone else", work.capacity, 0):
        refused = upload()
    assert (refused.status_code, refused["Retry-After"]) == (503, "5")
    assert not SBOM.objects.filter(component=component).exists()

    assert upload().status_code == 201
    assert SBOM.objects.filter(component=component).count() == 1


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_a_body_that_is_still_arriving_takes_no_turn(work, monkeypatch) -> None:
    from sbomify.asgi import MCPRouter, django_application

    free_while_arriving, sizes, answer = [], [], []
    turn = work.turn
    monkeypatch.setattr(work, "turn", lambda caller, size, patience: sizes.append(size) or turn(caller, size, patience))
    chunks = [b"[" * LARGE, b"[", b"["]
    needed = WorkingMemory(b"".join(chunks)).total

    async def receive():
        if not chunks:
            await asyncio.Event().wait()
        free_while_arriving.append(work.free)
        chunk = chunks.pop(0)
        return {"type": "http.request", "body": chunk, "more_body": bool(chunks)}

    async def send(message):
        answer.append(message)

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/v1/sboms/artifact/cyclonedx/nothing",
        "query_string": b"",
        "headers": [(b"host", b"testserver"), (b"transfer-encoding", b"chunked")],
    }
    await MCPRouter(django_application, None)(scope, receive, send)

    assert free_while_arriving == [work.capacity] * 3
    assert sizes == [needed]  # measured, since the headers do not state it
    assert answer[0]["status"] == 403  # it carries no credentials
    assert work.free == work.capacity
