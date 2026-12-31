"""A stored artifact is sent as it is read, so a slow client does not hold it in the worker's memory.

The app runs under its ASGI handler here and storage is a local HTTP server that
the real boto3 and google-cloud-storage talk to, because both decide whether
anything streams: Django drains a sync iterator before it sends a byte, and an SDK
may read more than it was asked for.
"""

from __future__ import annotations

import asyncio
import gc
import json
import re
import threading
import time
import tracemalloc
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

import pytest
from botocore.exceptions import ClientError
from django.conf import settings as django_settings
from django.core.cache import cache
from django.db import connection
from django.test import Client
from django.urls import reverse

from sbomify.apps.core.models import Product, Release, ReleaseArtifact
from sbomify.apps.core.object_store import GCSObjectStoreClient
from sbomify.apps.documents.access_models import AccessRequest
from sbomify.apps.documents.models import Document
from sbomify.apps.sboms.models import SBOM, Component
from sbomify.apps.sboms.utils import make_document_download_token, make_download_token

MIB = 1024 * 1024
# The most a download may read ahead of what the client has taken.
PIECE = MIB
LARGE = bytes(range(251)) * (6 * MIB // 251) + b"the end"
# As an SBOM, a CBOM and a VEX at once, a file that makes whatever is built from it large.
TEXT = "x" * (4 * MIB)
LARGE_BOM = json.dumps(
    {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "tls",
                "name": "tls",
                "cryptoProperties": {
                    "assetType": "protocol",
                    "protocolProperties": {"type": "tls", "version": "1.3", "cipherSuites": [{"name": TEXT}]},
                },
            }
        ],
        "vulnerabilities": [{"id": "CVE-2026-1", "analysis": {"state": "not_affected", "detail": TEXT}}],
    }
).encode()

# Stored under a hash of the content, and read from storage as the client takes it.
DOWNLOADS = [
    "sbom page",
    "sbom api",
    "sbom signed url",
    "document page",
    "document inline",
    "document api",
    "document signed url",
    "nda",
]
# Built for the request, or stored where a later upload can replace it.
READ_AT_ONCE = [
    "sbom signature",
    "sbom provenance",
    "product page",
    "product api",
    "product cbom",
    "release api",
    "release vex",
    "release cbom",
    "cipher suites",
]


class _Storage(ThreadingHTTPServer):
    """As much of S3 and of the GCS JSON API as reading one object takes. Every key holds ``content``."""

    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _StorageHandler)
        self.content = LARGE
        self.served = 0
        self.connections: set[Any] = set()
        # The answer to every read of the content after the first.
        self.fail_with: int | None = None

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_port}"


class _StorageHandler(BaseHTTPRequestHandler):
    server: _Storage
    protocol_version = "HTTP/1.1"

    def setup(self) -> None:
        super().setup()
        self.server.connections.add(self)

    def finish(self) -> None:
        self.server.connections.discard(self)
        super().finish()

    def log_message(self, *args: Any) -> None:
        pass

    def _answer(self, status: int, headers: dict[str, str], body: bytes | memoryview = b"") -> None:
        self.send_response(status)
        for name, value in {"Content-Length": str(len(body)), **headers}.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self) -> None:
        self._answer(200, {"Content-Length": str(len(self.server.content))})

    def do_GET(self) -> None:
        content = self.server.content
        if urlsplit(self.path).path.startswith("/storage/v1/"):
            self._answer(200, {"Content-Type": "application/json"}, json.dumps({"size": str(len(content))}).encode())
            return
        if self.server.fail_with and self.server.served:
            self._answer(self.server.fail_with, {})
            return
        first, last = 0, len(content) - 1
        if wanted := re.fullmatch(r"bytes=(\d+)-(\d+)", self.headers.get("Range", "")):
            first, last = int(wanted[1]), min(int(wanted[2]), last)
        body = memoryview(content)[first : last + 1]
        self.server.served += len(body)
        headers = {"Content-Range": f"bytes {first}-{last}/{len(content)}"} if wanted else {}
        self._answer(206 if wanted else 200, headers, body)


@pytest.fixture(params=["s3", "gcs"])
def storage(request, settings, monkeypatch):
    server = _Storage()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    settings.STORAGE_BACKEND = request.param
    settings.AWS_ENDPOINT_URL_S3 = server.url
    monkeypatch.setenv("STORAGE_EMULATOR_HOST", server.url)
    GCSObjectStoreClient._local.__dict__.clear()  # a client of an earlier test's server
    yield server
    GCSObjectStoreClient._local.__dict__.clear()
    server.shutdown()
    server.server_close()


@pytest.fixture
def url_of(team_with_business_plan, sample_user) -> Callable[[str], str]:
    """The address of each download, for public artifacts, or as ``sample_user`` where one is needed."""
    team = team_with_business_plan
    sboms, documents = (
        Component.objects.create(name=kind, team=team, component_type=kind, visibility=Component.Visibility.PUBLIC)
        for kind in (Component.ComponentType.BOM, Component.ComponentType.DOCUMENT)
    )
    sbom = SBOM.objects.create(
        name="acme/app",
        version="1",
        format="cyclonedx",
        format_version="1.6",
        sbom_filename="sbom.json",
        component=sboms,
        sha256_hash="a" * 64,
        signature_blob_key="sbom/a.sig",
        signature_type="cosign-bundle",
        provenance_blob_key="sbom/a.provenance.json",
    )
    product = Product.objects.create(name="app", team=team, is_public=True)
    product.components.add(sboms)
    release = Release.objects.create(product=product, name="v1")
    ReleaseArtifact.objects.create(release=release, sbom=sbom)
    for bom_type in (SBOM.BomType.CBOM, SBOM.BomType.VEX):
        bom = SBOM.objects.create(
            name=bom_type, version="1", format="cyclonedx", sbom_filename="b.json", component=sboms, bom_type=bom_type
        )
        ReleaseArtifact.objects.create(release=release, sbom=bom)
    document = Document.objects.create(
        name="€ report", version="1", document_filename="d.bin", component=documents, content_type="application/pdf"
    )
    nda = Document.objects.create(
        name="NDA", version="1", document_filename="nda.bin", component=documents, content_type="application/pdf"
    )
    team.branding_info["company_nda_document_id"] = nda.id
    team.save()
    access_request = AccessRequest.objects.create(team=team, user=sample_user)
    sbom_token = make_download_token(sbom.id, str(sample_user.id))
    document_token = make_document_download_token(document.id, str(sample_user.id))
    urls = {
        "sbom page": reverse("sboms:sbom_download", args=[sbom.id]),
        "sbom api": reverse("api-1:download_sbom", args=[sbom.id]),
        "sbom signed url": reverse("api-1:download_sbom_signed", args=[sbom.id]) + f"?token={sbom_token}",
        "sbom signature": reverse("api-1:download_signature", args=[sbom.id]),
        "sbom provenance": reverse("api-1:download_provenance", args=[sbom.id]),
        "product page": reverse("core:sbom_download_product", args=[product.id]),
        "product api": reverse("api-1:download_product_sbom", args=[product.id]),
        "product cbom": reverse("api-1:download_product_cbom", args=[product.id]),
        "release api": reverse("api-1:download_release", args=[release.id]),
        "release vex": reverse("api-1:download_release_vex", args=[release.id]),
        "release cbom": reverse("api-1:download_release_cbom", args=[release.id]),
        "cipher suites": reverse("api-1:download_cipher_suite_inventory_csv", args=[sbom.id]),
        "document page": reverse("documents:document_download", args=[document.id]),
        "document inline": reverse("documents:document_download", args=[document.id]) + "?view=inline",
        "document api": reverse("api-1:download_document", args=[document.id]),
        "document signed url": reverse("api-1:download_document_signed", args=[document.id])
        + f"?token={document_token}",
        "nda": reverse("api-1:get_nda_for_signing", args=[team.key, access_request.id]),
    }
    return urls.__getitem__


@pytest.fixture
def session_cookie(sample_user) -> bytes:
    client = Client()
    client.force_login(sample_user)
    name = django_settings.SESSION_COOKIE_NAME
    return f"{name}={client.cookies[name].value}".encode()


class _Download:
    """One request to the ASGI app, by a client that ``on_chunk`` can slow down or hang up."""

    def __init__(self, url: str, *, method: str = "GET", cookie: bytes = b"", on_chunk: Any = None) -> None:
        parts = urlsplit(url)
        self.scope = {
            "type": "http",
            "http_version": "1.1",
            "method": method,
            "scheme": "http",
            "path": parts.path,
            "raw_path": parts.path.encode(),
            "query_string": parts.query.encode(),
            "headers": [(b"host", b"testserver"), *([(b"cookie", cookie)] if cookie else [])],
            "client": ("127.0.0.1", 1),
            "server": ("testserver", 80),
        }
        self.on_chunk = on_chunk
        self.status = 0
        self.headers: dict[str, str] = {}
        self.received = 0
        self.matches = True
        self.complete = False
        self.asked = False
        self.hung_up = asyncio.Event()

    async def receive(self) -> dict[str, Any]:
        if self.asked:
            await self.hung_up.wait()
            return {"type": "http.disconnect"}
        self.asked = True
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(self, message: dict[str, Any]) -> None:
        if message["type"] == "http.response.start":
            self.status = message["status"]
            self.headers = {name.decode().title(): value.decode("latin1") for name, value in message["headers"]}
            return
        body = message.get("body", b"")
        if self.on_chunk and body:
            await self.on_chunk(self)
        # Compared and dropped, so that what the test keeps is not taken for what the app keeps.
        self.matches &= body == memoryview(LARGE)[self.received : self.received + len(body)]
        self.received += len(body)
        self.complete = not message.get("more_body", False)

    async def run(self) -> _Download:
        from sbomify.asgi import application

        await asyncio.wait_for(application(self.scope, self.receive, self.send), 60)
        return self


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("name", DOWNLOADS)
def test_storage_is_read_no_faster_than_the_client_takes_it(storage, url_of, session_cookie, name):
    ahead = []

    async def on_chunk(download):
        ahead.append(storage.served - download.received)

    download = asyncio.run(_Download(url_of(name), cookie=session_cookie, on_chunk=on_chunk).run())

    assert (download.status, download.complete, download.matches) == (200, True, True)
    assert download.received == len(LARGE)
    assert download.headers["Content-Length"] == str(len(LARGE))
    assert max(ahead) <= PIECE


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("name", DOWNLOADS + READ_AT_ONCE)
def test_a_streamed_download_has_the_headers_of_a_small_one(storage, url_of, session_cookie, name):
    cookie = session_cookie if name == "nda" else b""  # a member's release SBOM is not the stored one
    storage.content = LARGE_BOM
    large = asyncio.run(_Download(url_of(name), cookie=cookie).run())
    storage.content = LARGE_BOM.replace(TEXT.encode(), b"x")
    cache.clear()  # the merged documents
    small = asyncio.run(_Download(url_of(name), cookie=cookie).run())

    assert (large.status, small.status) == (200, 200)
    assert small.received < PIECE < large.received
    for download in (large, small):
        assert int(download.headers.pop("Content-Length")) == download.received
        download.headers.pop("X-Ratelimit-Remaining", None)
        download.headers.pop("X-Ratelimit-Reset", None)
    assert large.headers == small.headers
    assert large.headers["X-Content-Type-Options"] == "nosniff"


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("name", ["sbom page", "document api"])
def test_a_download_takes_a_few_pieces_of_memory(storage, url_of, name):
    storage.content = LARGE * 5
    asyncio.run(_Download(url_of(name)).run())  # imports and caches, once
    tracemalloc.start()
    try:
        asyncio.run(_Download(url_of(name)).run())
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert peak < 6 * PIECE < len(storage.content) / 4


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("name", READ_AT_ONCE)
def test_what_is_read_at_once_is_not_held_for_the_client(storage, url_of, name):
    storage.content = LARGE_BOM
    asyncio.run(_Download(url_of(name)).run())  # imports and caches, once
    held = []

    async def on_chunk(_download):
        held.append(tracemalloc.get_traced_memory()[0])

    tracemalloc.start()
    try:
        download = asyncio.run(_Download(url_of(name), on_chunk=on_chunk).run())
    finally:
        tracemalloc.stop()

    assert (download.status, download.complete) == (200, True)
    assert len(TEXT) < download.received == int(download.headers["Content-Length"])
    assert max(held) < 3 * PIECE


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("name", ["sbom signature", "sbom provenance"])
def test_a_file_replaced_during_its_download_is_sent_as_it_was(storage, url_of, name):
    async def on_chunk(_download):
        storage.content = LARGE[::-1]

    download = asyncio.run(_Download(url_of(name), on_chunk=on_chunk).run())

    assert download.received == len(LARGE)
    assert download.matches


@pytest.mark.django_db(transaction=True)
def test_nothing_more_is_read_for_a_client_that_hung_up(storage, url_of):
    async def on_chunk(download):
        download.hung_up.set()
        await asyncio.Event().wait()

    download = asyncio.run(_Download(url_of("sbom page"), on_chunk=on_chunk).run())

    assert not download.complete
    assert storage.served == PIECE
    if django_settings.STORAGE_BACKEND == "s3":
        gc.collect()  # Sentry's boto3 hook keeps the last response in a cycle
    deadline = time.monotonic() + 5
    while storage.connections and time.monotonic() < deadline:
        time.sleep(0.01)
    assert not storage.connections


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("name", ["sbom page", "document api"])
def test_a_client_that_is_still_reading_holds_no_database_connection(storage, url_of, name):
    with connection.cursor() as cursor:

        def others():
            cursor.execute(
                "SELECT count(*) - 1 FROM pg_stat_activity"
                " WHERE datname = current_database() AND backend_type = 'client backend'"
            )
            return cursor.fetchone()[0]

        async def on_chunk(_download):
            # Postgres lists a connection for a moment after the app has closed it.
            async with asyncio.timeout(5):
                while others() > before:
                    await asyncio.sleep(0.01)

        before = others()
        download = asyncio.run(_Download(url_of(name), on_chunk=on_chunk).run())

    assert download.complete


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize(("status", "error"), [(403, ClientError), (404, RuntimeError)])
def test_a_transfer_storage_cuts_short_does_not_look_complete(storage, url_of, status, error):
    storage.fail_with = status
    download = _Download(url_of("document page"))

    # The server closes the connection on an app that raises after its headers.
    with pytest.raises(error):
        asyncio.run(download.run())

    assert download.status == 200
    assert not download.complete
    assert download.received < int(download.headers["Content-Length"])


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("name", ["sbom page", "document page"])
def test_head_does_not_read_the_whole_object(storage, url_of, name):
    download = asyncio.run(_Download(url_of(name), method="HEAD").run())

    assert download.status == 200
    assert download.headers["Content-Length"] == str(len(LARGE))
    assert storage.served <= PIECE


@pytest.mark.django_db
def test_a_large_download_is_whole_under_wsgi(storage, url_of, client):
    for _ in range(2):  # the first response closes the storage client the second one uses
        response = client.get(url_of("document page"))
        assert response.streaming
        assert response.getvalue() == LARGE


@pytest.mark.django_db
def test_an_object_of_exactly_one_piece_is_whole(storage, url_of, client):
    storage.content = LARGE[:PIECE]

    assert client.get(url_of("sbom page")).content == LARGE[:PIECE]
