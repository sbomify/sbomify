"""The release editor's picker reads the page it was asked for, not everything the product holds."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import timedelta

import pytest
from django.db import connection
from django.db.models.signals import post_init
from django.test import Client
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from sbomify.apps.core.models import Component, Product, Release, ReleaseArtifact
from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.documents.models import Document
from sbomify.apps.sboms.models import SBOM
from sbomify.apps.teams.models import Member

pytestmark = pytest.mark.django_db

PAGE = 15


@pytest.fixture
def release(team_with_business_plan) -> Release:
    team = team_with_business_plan
    product = Product.objects.create(name="Product", team=team)
    for visibility in (Component.Visibility.PUBLIC, Component.Visibility.GATED, Component.Visibility.PRIVATE):
        product.components.add(Component.objects.create(name=visibility, team=team, visibility=visibility))
    return Release.objects.create(product=product, name="v1")


def _add_artifacts(release: Release, start: int, stop: int) -> None:
    """An SBOM and a document in every component per step, each step an hour older and all at one moment."""
    components = list(release.product.components.order_by("id"))
    SBOM.objects.bulk_create(
        SBOM(name=f"sbom {i}", version=str(i), format="cyclonedx", format_version="1.6", component=component)
        for i in range(start, stop)
        for component in components
    )
    Document.objects.bulk_create(
        Document(name=f"document {i}", version=str(i), document_type="attestation", component=component)
        for i in range(start, stop)
        for component in components
    )
    now = timezone.now()
    for i in range(start, stop):
        for model in (SBOM, Document):
            model.objects.filter(version=str(i), component__in=components).update(created_at=now - timedelta(hours=i))


def _url(release: Release, **params: int) -> str:
    query = "".join(f"&{key}={value}" for key, value in params.items())
    return reverse("api-1:list_release_artifacts", args=[release.id]) + f"?mode=available{query}"


@contextmanager
def _rows_read() -> Iterator[Counter]:
    """How many of each kind of row become an object."""
    read: Counter = Counter()

    def count(sender, **kwargs):
        read[sender.__name__] += 1

    for model in (SBOM, Document):
        post_init.connect(count, sender=model)
    try:
        yield read
    finally:
        for model in (SBOM, Document):
            post_init.disconnect(count, sender=model)


def test_more_artifacts_take_no_more_queries_or_rows(release, authenticated_web_client):
    _add_artifacts(release, 0, 3)
    with CaptureQueriesContext(connection) as few, _rows_read() as few_rows:
        assert len(authenticated_web_client.get(_url(release)).json()["items"]) == PAGE

    _add_artifacts(release, 3, 12)
    with CaptureQueriesContext(connection) as many, _rows_read() as many_rows:
        body = authenticated_web_client.get(_url(release)).json()

    assert (len(body["items"]), body["pagination"]["total"]) == (PAGE, 72)
    assert len(many) == len(few)
    assert many_rows.total() == few_rows.total() == PAGE


def test_the_pages_together_are_the_whole_list_newest_first(release, authenticated_web_client):
    _add_artifacts(release, 0, 6)
    in_release = SBOM.objects.filter(version="0").first()
    ReleaseArtifact.objects.create(release=release, sbom=in_release)

    whole = authenticated_web_client.get(_url(release, page_size=-1)).json()
    first = authenticated_web_client.get(_url(release, page_size=10)).json()
    walked = list(first["items"])
    for page in range(2, first["pagination"]["total_pages"] + 1):
        walked += authenticated_web_client.get(_url(release, page_size=10, page=page)).json()["items"]

    assert walked == whole["items"]
    assert {item["id"] for item in walked} == (
        {pk for model in (SBOM, Document) for pk in model.objects.values_list("id", flat=True)} - {in_release.id}
    )
    order = [(item["created_at"], item["artifact_type"]) for item in walked]
    assert order == sorted(order, reverse=True)  # an SBOM comes before a document of the same moment
    assert first["pagination"] == {
        "total": 35, "page": 1, "page_size": 10, "total_pages": 4, "has_previous": False, "has_next": True,
    }  # fmt: skip


def test_a_row_reads_as_before(release, authenticated_web_client):
    component = release.product.components.get(visibility=Component.Visibility.PRIVATE)
    sbom = SBOM.objects.create(
        name="crypto", version="2", format="cyclonedx", format_version="1.6", bom_type="cbom", component=component
    )
    document = Document.objects.create(name="audit", version="3", document_type="attestation", component=component)

    items = {item["id"]: item for item in authenticated_web_client.get(_url(release)).json()["items"]}

    owner = {"id": component.id, "name": component.name}
    assert items[sbom.id] == {
        "id": sbom.id, "artifact_type": "sbom", "name": "crypto", "component": owner, "format": "cyclonedx",
        "format_version": "1.6", "version": "2", "bom_type": "cbom", "document_type": None,
        "created_at": items[sbom.id]["created_at"],
    }  # fmt: skip
    assert items[document.id] == {
        "id": document.id, "artifact_type": "document", "name": "audit", "component": owner, "format": None,
        "format_version": None, "version": "3", "bom_type": None, "document_type": "attestation",
        "created_at": items[document.id]["created_at"],
    }  # fmt: skip


@pytest.mark.parametrize("page_size", [15, -1])
def test_an_empty_picker_says_so(release, authenticated_web_client, page_size):
    body = authenticated_web_client.get(_url(release, page_size=page_size)).json()

    assert body["items"] == []
    assert (body["pagination"]["total"], body["pagination"]["has_next"]) == (0, False)


@pytest.mark.parametrize(
    ("role", "allowed"), [("admin", True), ("member", True), ("operator", False), ("guest", False)]
)
def test_the_picker_is_for_those_who_can_edit_the_release(release, django_user_model, role, allowed):
    _add_artifacts(release, 0, 1)
    team = release.product.team
    user = django_user_model.objects.create_user(username=role, email=f"{role}@example.com")
    Member.objects.create(team=team, user=user, role=role)
    client = Client()
    setup_authenticated_client_session(client, team, user)

    response = client.get(_url(release))

    assert response.status_code == (200 if allowed else 403)
    if allowed:
        # The private component's artifacts are there too.
        assert {item["component"]["name"] for item in response.json()["items"]} == {"public", "gated", "private"}
