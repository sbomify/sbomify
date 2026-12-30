"""An uploaded document reaches a browser as a download, whatever it is called.

The uploader picks both the name and the declared content type. A name the
header cannot carry as written must not cost the response its ``attachment``
disposition, and a type that can run script is never sent back.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest
from django.http import HttpResponse
from django.test import Client
from django.urls import reverse
from pytest_mock import MockerFixture

from sbomify.apps.core.tests.s3_fixtures import create_documents_api_mock, create_documents_views_mock
from sbomify.apps.documents.content_safety import apply_safe_download_headers
from sbomify.apps.documents.models import Document
from sbomify.apps.sboms.models import Component
from sbomify.apps.sboms.utils import make_document_download_token


def _headers(content_type: str, filename: str, *, inline: bool = False) -> HttpResponse:
    return apply_safe_download_headers(HttpResponse(b""), content_type=content_type, filename=filename, inline=inline)


@pytest.mark.parametrize(
    ("filename", "expected"),
    [
        ("report.pdf", 'attachment; filename="report.pdf"'),
        ("€.html", "attachment; filename*=utf-8''%E2%82%AC.html"),
        ('a"b\\c.pdf', 'attachment; filename="a\\"b\\\\c.pdf"'),
        ("a\r\nSet-Cookie: x=1", 'attachment; filename="aSet-Cookie: x=1"'),
        # Alone at the end of a name, a line feed used to reach the header as written.
        ("report\n", 'attachment; filename="report"'),
        ("\n", 'attachment; filename="download"'),
        ("", 'attachment; filename="download"'),
    ],
)
def test_no_filename_changes_the_disposition(filename: str, expected: str):
    assert _headers("application/pdf", filename)["Content-Disposition"] == expected


@pytest.mark.parametrize(
    "declared",
    ["text/html", "TEXT/HTML; charset=utf-8", "image/svg+xml", "application/xhtml+xml", "application/json", ""],
)
@pytest.mark.parametrize("inline", [False, True])
def test_a_type_outside_the_allowlist_is_never_sent_back(declared: str, inline: bool):
    response = _headers(declared, "x.txt", inline=inline)

    assert response["Content-Type"] == "application/octet-stream"
    assert response["Content-Disposition"] == 'attachment; filename="x.txt"'
    assert response["Content-Security-Policy"] == "sandbox"
    assert response["X-Content-Type-Options"] == "nosniff"


def test_an_inert_type_keeps_its_type():
    download = _headers("application/pdf", "x.pdf")
    assert download["Content-Type"] == "application/pdf"
    assert download["Content-Disposition"] == 'attachment; filename="x.pdf"'
    assert download["Content-Security-Policy"] == "sandbox"

    inline = _headers("application/pdf", "x.pdf", inline=True)
    assert inline["Content-Type"] == "application/pdf"
    assert inline["Content-Disposition"] == 'inline; filename="x.pdf"'
    assert inline["X-Frame-Options"] == "SAMEORIGIN"
    # A sandboxed document cannot load the browser's PDF viewer, which the NDA preview relies on.
    assert "Content-Security-Policy" not in inline


def _public_document(team, *, name: str, content_type: str) -> Document:
    component = Component.objects.create(
        name="Public documents",
        team=team,
        component_type=Component.ComponentType.DOCUMENT,
        visibility=Component.Visibility.PUBLIC,
    )
    return Document.objects.create(
        name=name,
        version="1.0",
        document_filename="stored.bin",
        component=component,
        source="manual_upload",
        content_type=content_type,
        file_size=64,
    )


@pytest.mark.parametrize(
    ("declared", "filename", "expected"),
    [
        (
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "Quarterly Report",
            'attachment; filename="Quarterly Report.docx"',
        ),
        ("text/csv", "inventory", 'attachment; filename="inventory.csv"'),
        ("application/json", "€", "attachment; filename*=utf-8''%E2%82%AC.json"),
        # A name that already says what the file is keeps it.
        ("text/csv", "inventory.xlsx", 'attachment; filename="inventory.xlsx"'),
        # A type that names no extension adds none.
        ("application/octet-stream", "firmware", 'attachment; filename="firmware"'),
        ("application/x-not-a-type", "firmware", 'attachment; filename="firmware"'),
        ("", "firmware", 'attachment; filename="firmware"'),
        # An inert type is still sent, so a browser adds the extension itself.
        ("application/pdf", "Policy", 'attachment; filename="Policy"'),
    ],
)
def test_a_name_gets_the_extension_its_type_no_longer_tells_a_browser(declared: str, filename: str, expected: str):
    assert _headers(declared, filename)["Content-Disposition"] == expected


@pytest.fixture
def html_document(sample_team) -> Document:
    return _public_document(sample_team, name="€.html", content_type="text/html")


def _api_url(document: Document) -> str:
    return reverse("api-1:download_document", kwargs={"document_id": document.id})


def _signed_api_url(document: Document) -> str:
    token = make_document_download_token(document.id, "0")
    return reverse("api-1:download_document_signed", kwargs={"document_id": document.id}) + f"?token={token}"


def _view_url(document: Document) -> str:
    return reverse("documents:document_download", kwargs={"document_id": document.id})


def _inline_view_url(document: Document) -> str:
    return _view_url(document) + "?view=inline"


@pytest.mark.django_db
@pytest.mark.parametrize("url_for", [_api_url, _signed_api_url, _view_url, _inline_view_url])
def test_an_html_upload_with_a_name_outside_latin_1_is_downloaded(
    mocker: MockerFixture,
    client: Client,
    html_document: Document,
    url_for: Callable[[Document], str],
):
    create_documents_api_mock(mocker, scenario="success")
    create_documents_views_mock(mocker, scenario="success")

    response = client.get(url_for(html_document))

    assert response.status_code == 200
    assert response.content == b"test document content"
    assert response["Content-Disposition"] == "attachment; filename*=utf-8''%E2%82%AC.html"
    assert response["Content-Type"] == "application/octet-stream"
    assert response["Content-Security-Policy"] == "sandbox"
    assert response["X-Content-Type-Options"] == "nosniff"


@pytest.mark.django_db
def test_an_inert_document_is_viewed_inline_under_its_own_name(mocker: MockerFixture, client: Client, sample_team):
    create_documents_views_mock(mocker, scenario="success")
    document = _public_document(sample_team, name="€", content_type="application/pdf")

    response = client.get(_inline_view_url(document))

    assert response.status_code == 200
    assert response["Content-Disposition"] == "inline; filename*=utf-8''%E2%82%AC"
    assert response["Content-Type"] == "application/pdf"
    assert response["X-Frame-Options"] == "SAMEORIGIN"
    assert response.get("Content-Security-Policy") != "sandbox"
