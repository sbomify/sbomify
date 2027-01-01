"""Metadata the database cannot hold is refused before the file is stored."""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client
from django.urls import reverse

from sbomify.apps.core.tests.s3_fixtures import create_documents_api_mock
from sbomify.apps.documents.models import Document
from sbomify.apps.sboms.models import Component
from sbomify.apps.teams.models import Member

pytestmark = pytest.mark.django_db

UPLOAD = "api-1:create_document"

REFUSED = [
    ({"name": "n" * 256}, "Name must be 255 characters or fewer"),
    ({"name": "  "}, "Name is required"),
    ({"version": "v" * 256}, "Version must be 255 characters or fewer"),
    ({"document_type": "t" * 51}, "Document type must be 50 characters or fewer"),
    ({"description": "a\0b"}, "Description contains a character that cannot be stored"),
]


@pytest.fixture
def component(sample_team_with_owner_member: Member) -> Component:
    return Component.objects.create(
        name="Policies", team=sample_team_with_owner_member.team, component_type=Component.ComponentType.DOCUMENT
    )


@pytest.fixture
def owner(sample_team_with_owner_member: Member) -> Client:
    client = Client()
    client.force_login(sample_team_with_owner_member.user)
    return client


@pytest.fixture
def store(mocker: Any) -> MagicMock:
    return create_documents_api_mock(mocker, scenario="success")


def _upload(client: Client, component: Component, file_name: str = "policy.pdf", **fields: str) -> Any:
    file = SimpleUploadedFile(file_name, b"content", content_type="application/pdf")
    return client.post(reverse(UPLOAD), {"document_file": file, "component_id": component.id, **fields})


@pytest.mark.parametrize(("fields", "detail"), REFUSED)
def test_an_upload_is_refused_before_it_is_stored(
    owner: Client, component: Component, store: MagicMock, fields: dict[str, str], detail: str
) -> None:
    response = _upload(owner, component, **fields)

    assert (response.status_code, response.json()["detail"]) == (400, detail)
    store.upload_document.assert_not_called()


@pytest.mark.parametrize(("fields", "detail"), REFUSED)
def test_an_edit_is_held_to_the_same_limits(
    owner: Client, component: Component, fields: dict[str, str], detail: str
) -> None:
    document = Document.objects.create(name="Policy", version="1.0", component=component)
    url = reverse("api-1:update_document", kwargs={"document_id": document.id})

    response = owner.patch(url, fields, content_type="application/json")

    assert (response.status_code, response.json()["detail"]) == (400, detail)


def test_what_fits_is_stored_as_sent(owner: Client, component: Component, store: MagicMock) -> None:
    """A type this version does not list stays accepted: other tools send their own."""
    sent = {"name": "n" * 255, "version": "v" * 255, "document_type": "t" * 50}

    assert _upload(owner, component, **sent).status_code == 201
    assert _upload(owner, component, file_name=".env").status_code == 201
    assert Document.objects.filter(component=component, **sent).exists()
    assert Document.objects.filter(component=component, name=".env", document_type="").exists()
