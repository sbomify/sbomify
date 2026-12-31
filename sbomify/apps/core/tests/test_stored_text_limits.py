"""What a component or release may store is bounded, and what is stored already stays editable."""

from __future__ import annotations

import json

import pytest
from django.urls import reverse

from sbomify.apps.core.models import Component, Release
from sbomify.apps.core.tests.shared_fixtures import get_api_headers

OVER = {"notes": "x" * 100_001}
LARGE = {"supplier": {"contacts": [{"name": f"Contact {i}", "email": f"c{i}@example.com"} for i in range(500)]}}


@pytest.fixture
def send(authenticated_api_client):
    client, token = authenticated_api_client

    def _send(method, url, payload):
        return getattr(client, method)(
            url, json.dumps(payload), content_type="application/json", **get_api_headers(token)
        )

    return _send


def _put_payload(metadata):
    return {"name": "test component", "component_type": "bom", "is_global": False, "metadata": metadata}


@pytest.mark.django_db
def test_component_metadata_over_the_limit_is_refused(send, sample_component):
    url = reverse("api-1:update_component", args=[sample_component.id])
    answers = [
        send("post", reverse("api-1:create_component"), {"name": "Another", "metadata": OVER}),
        send("put", url, _put_payload(OVER)),
        send("patch", url, {"metadata": OVER}),
    ]

    assert [a.status_code for a in answers] == [400, 400, 400]
    assert {a.json()["detail"] for a in answers} == {"Component metadata must be 100,000 characters of JSON or fewer"}
    assert not Component.objects.filter(name="Another").exists()
    sample_component.refresh_from_db()
    assert sample_component.metadata != OVER


@pytest.mark.django_db
def test_a_supplier_with_as_many_contacts_as_we_take_fits(send, sample_component):
    url = reverse("api-1:update_component", args=[sample_component.id])

    assert send("patch", url, {"metadata": LARGE}).status_code == 200
    assert send("put", url, _put_payload(LARGE)).json()["metadata"] == LARGE


@pytest.mark.django_db
def test_a_component_that_already_holds_more_can_still_be_edited(send, sample_component):
    Component.objects.filter(pk=sample_component.pk).update(metadata=OVER)
    url = reverse("api-1:update_component", args=[sample_component.id])

    assert send("patch", url, {"name": "renamed"}).json()["metadata"] == OVER
    assert send("put", url, {**_put_payload(OVER), "name": "again"}).status_code == 200
    assert send("patch", url, {"metadata": {**OVER, "more": 1}}).status_code == 400
    assert send("patch", url, {"metadata": {}}).json()["metadata"] == {}


@pytest.mark.django_db
def test_a_release_description_has_the_limit_create_has(send, sample_product):
    release = Release.objects.create(product=sample_product, name="v1", description="short")
    url = reverse("api-1:patch_release", args=[release.id])

    for too_long in ("x" * 1001, "short" + " " * 1000, " " * 1001):
        refused = send("patch", url, {"description": too_long})
        assert refused.status_code == 400
        assert refused.json()["detail"] == "Release description must be 1,000 characters or fewer"
    assert send("patch", url, {"description": "x" * 1000}).status_code == 200


@pytest.mark.django_db
def test_a_longer_description_stored_earlier_can_be_saved_back(send, sample_product):
    """The release editor sends every field, trimmed, whichever one was changed."""
    stored = "x" * 1500
    release = Release.objects.create(product=sample_product, name="v1", description=stored + "\n")
    url = reverse("api-1:patch_release", args=[release.id])

    assert send("patch", url, {"version": "1.0", "description": stored}).status_code == 200
    for changed in (stored + "y", stored + "  "):
        assert send("patch", url, {"description": changed}).status_code == 400
