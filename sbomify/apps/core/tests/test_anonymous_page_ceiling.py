"""page_size=-1 is every row to a signed-in caller and a page of bounded size to anyone else.

The public list endpoints take page_size from the query string without asking
who is reading. The rows behind them are batched too, so what an answer costs
in queries does not depend on how many it lists.
"""

from __future__ import annotations

import pytest
from django.db import connection
from django.test import Client
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from sbomify.apps.core.models import Component, Product, Release, ReleaseArtifact
from sbomify.apps.core.tests.shared_fixtures import get_api_headers
from sbomify.apps.documents.models import Document
from sbomify.apps.sboms.models import SBOM

CEILING = 3


@pytest.fixture
def published(sample_component, sample_product, monkeypatch):
    """A public product and component with five SBOMs and documents, each in its own release."""
    monkeypatch.setattr("sbomify.apps.core.apis.MAX_ANONYMOUS_PAGE_SIZE", CEILING, raising=False)
    Product.objects.filter(pk=sample_product.pk).update(is_public=True)
    Component.objects.filter(pk=sample_component.pk).update(visibility=Component.Visibility.PUBLIC)
    for i in range(5):
        _add_release(sample_product, sample_component, i)
    return sample_product, sample_component


def _add_release(product, component, i: int) -> None:
    release = Release.objects.create(product=product, name=f"v{i}")
    sbom = SBOM.objects.create(name=f"sbom {i}", version=str(i), format="cyclonedx", component=component)
    document = Document.objects.create(name=f"document {i}", version=str(i), component=component)
    ReleaseArtifact.objects.create(release=release, sbom=sbom)
    ReleaseArtifact.objects.create(release=release, document=document)


def _lists(product, component) -> list[str]:
    release = Release.objects.get(product=product, name="v0")
    for i in range(1, 5):
        ReleaseArtifact.objects.get_or_create(release=release, sbom=SBOM.objects.get(component=component, version=i))
    sbom = SBOM.objects.get(component=component, version="0")
    document = Document.objects.get(component=component, version="0")
    for other in Release.objects.filter(product=product).exclude(name__in=("v0", "latest")):
        ReleaseArtifact.objects.create(release=other, sbom=sbom)
        ReleaseArtifact.objects.create(release=other, document=document)
    return [
        reverse("api-1:list_all_releases") + f"?product_id={product.id}&",
        reverse("api-1:list_component_releases", args=[component.id]) + "?",
        reverse("api-1:list_component_sboms", args=[component.id]) + "?",
        reverse("api-1:list_component_documents", args=[component.id]) + "?",
        reverse("api-1:list_release_artifacts", args=[release.id]) + "?mode=existing&",
        reverse("api-1:list_sbom_releases", args=[sbom.id]) + "?",
        reverse("api-1:list_document_releases", args=[document.id]) + "?",
    ]


@pytest.mark.django_db
def test_an_anonymous_caller_gets_pages_and_can_walk_them(published):
    for url in _lists(*published):
        first = Client().get(url + "page_size=-1").json()
        total = first["pagination"]["total"]
        assert total > CEILING, url
        assert len(first["items"]) == CEILING, url
        assert first["pagination"]["page_size"] == CEILING
        assert first["pagination"]["has_next"] is True

        seen = len(first["items"])
        for page in range(2, first["pagination"]["total_pages"] + 1):
            seen += len(Client().get(url + f"page_size=-1&page={page}").json()["items"])
        assert seen == total, url


@pytest.mark.django_db
def test_a_signed_in_caller_still_gets_every_row(published, authenticated_api_client):
    client, token = authenticated_api_client
    for url in _lists(*published):
        body = client.get(url + "page_size=-1", **get_api_headers(token)).json()
        assert len(body["items"]) == body["pagination"]["total"] > CEILING, url
        assert body["pagination"]["has_next"] is False


@pytest.mark.django_db
def test_a_short_list_reads_the_same_to_everyone(published, authenticated_api_client, monkeypatch):
    monkeypatch.setattr("sbomify.apps.core.apis.MAX_ANONYMOUS_PAGE_SIZE", 100)
    client, token = authenticated_api_client
    for url in _lists(*published):
        anonymous = Client().get(url + "page_size=-1&page=2").json()
        assert (
            anonymous["pagination"] == client.get(url + "page_size=-1", **get_api_headers(token)).json()["pagination"]
        )


@pytest.mark.django_db
def test_our_own_public_pages_list_every_row(published):
    product, component = published
    pages = [
        (reverse("core:product_releases_public", args=[product.id]), "v{}"),
        (reverse("sboms:sboms_table_public", args=[component.id]) + "?full=1", "sbom {}"),
        (reverse("documents:documents_table_public", args=[component.id]), "document {}"),
    ]
    for url, name in pages:
        content = Client().get(url, HTTP_HX_REQUEST="true").content.decode()
        assert [i for i in range(5) if name.format(i) not in content] == [], url


@pytest.mark.django_db
def test_a_longer_list_takes_no_more_queries(published):
    product, component = published
    urls = [
        reverse("api-1:list_all_releases") + f"?product_id={product.id}",
        reverse("api-1:list_component_releases", args=[component.id]),
        reverse("api-1:list_component_documents", args=[component.id]),
    ]

    def queries(url: str) -> int:
        Client().get(url)
        with CaptureQueriesContext(
            connection,
        ) as captured:
            assert Client().get(url).status_code == 200
        return len(captured)

    before = [queries(url) for url in urls]
    for i in range(5, 10):
        _add_release(product, component, i)
    assert [queries(url) for url in urls] == before


@pytest.mark.django_db
def test_the_batched_counts_are_each_releases_own(published):
    product, component = published
    bare = Release.objects.create(product=product, name="empty")
    documents_only = Release.objects.create(product=product, name="documents")
    ReleaseArtifact.objects.create(
        release=documents_only, document=Document.objects.get(component=component, version="1")
    )

    items = Client().get(reverse("api-1:list_all_releases") + f"?product_id={product.id}&page_size=50").json()["items"]
    counts = {item["id"]: item["artifacts_count"] for item in items}

    assert counts[bare.id] == 0
    assert counts[documents_only.id] == 1
    assert counts[Release.objects.get(product=product, name="v0").id] == 2
