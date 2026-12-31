"""A document download answers an API token by its person, its scope and its workspace.

The route is open to anonymous callers, so nothing authenticated the token before the
view ran and its owner was treated as a stranger.
"""

from __future__ import annotations

from unittest.mock import patch

import pytest
from django.urls import reverse

from sbomify.apps.core.authz import SCOPE_PRESETS
from sbomify.apps.core.models import Component
from sbomify.apps.core.tests.shared_fixtures import get_api_headers
from sbomify.apps.documents.access_models import AccessRequest
from sbomify.apps.documents.models import Document
from sbomify.apps.teams.models import Workspace

pytestmark = pytest.mark.django_db

ACCESS_REQUEST_DENIAL = "Access denied. Your access request is pending approval or has been rejected."


def _document(team: Workspace, visibility: str) -> Document:
    component = Component.objects.create(
        name=f"{visibility} docs", team=team, component_type=Component.ComponentType.DOCUMENT, visibility=visibility
    )
    return Document.objects.create(name="report", component=component, document_filename="report.pdf")


@pytest.fixture(autouse=True)
def storage():
    with patch("sbomify.apps.documents.apis.StorageClient") as storage:
        storage.return_value.get_document_data.return_value = b"report bytes"
        yield storage


def _download(
    authenticated_api_client, document: Document, scopes: list[str] | None, bound_to: Workspace | None = None
):
    client, token = authenticated_api_client
    token.scopes = scopes
    token.team = bound_to
    token.save(update_fields=["scopes", "team"])
    return client.get(reverse("api-1:download_document", kwargs={"document_id": document.id}), **get_api_headers(token))


@pytest.mark.parametrize("visibility", ["private", "gated"])
@pytest.mark.parametrize("scopes", [None, SCOPE_PRESETS["read_only"]], ids=["full", "read-only"])
def test_a_members_token_downloads_a_document_that_is_not_public(
    authenticated_api_client, team_with_business_plan, visibility, scopes
):
    document = _document(team_with_business_plan, visibility)

    response = _download(authenticated_api_client, document, scopes, bound_to=team_with_business_plan)

    assert response.status_code == 200


@pytest.mark.parametrize("scopes", [SCOPE_PRESETS["publish"], SCOPE_PRESETS["agent"], []])
def test_a_token_without_read_scope_downloads_public_documents_only(
    authenticated_api_client, team_with_business_plan, scopes
):
    assert _download(authenticated_api_client, _document(team_with_business_plan, "public"), scopes).status_code == 200
    for visibility in ("private", "gated"):
        response = _download(authenticated_api_client, _document(team_with_business_plan, visibility), scopes)
        assert response.status_code == 403
        assert response.json()["detail"] == "Access denied"


def test_a_token_bound_to_another_workspace_downloads_public_documents_only(
    authenticated_api_client, team_with_business_plan, sample_team
):
    for visibility, expected in (("public", 200), ("private", 403), ("gated", 403)):
        document = _document(team_with_business_plan, visibility)
        response = _download(authenticated_api_client, document, None, bound_to=sample_team)
        assert response.status_code == expected, visibility


def test_an_approved_readers_token_downloads_a_gated_document(authenticated_api_client, sample_team, sample_user):
    # sample_team has no members, so the grant is the only thing that lets the token in.
    document = _document(sample_team, "gated")

    refused = _download(authenticated_api_client, document, SCOPE_PRESETS["read_only"])
    assert (refused.status_code, refused.json()["detail"]) == (403, ACCESS_REQUEST_DENIAL)

    AccessRequest.objects.create(team=sample_team, user=sample_user, status=AccessRequest.Status.APPROVED)
    assert _download(authenticated_api_client, document, SCOPE_PRESETS["read_only"]).status_code == 200


def test_an_anonymous_reader_is_asked_to_request_access(client, sample_team):
    document = _document(sample_team, "gated")

    response = client.get(reverse("api-1:download_document", kwargs={"document_id": document.id}))

    assert response.status_code == 403
    assert response.json()["detail"] == "Access denied. Please request access to download this document."


def test_a_token_that_does_not_authenticate_is_told_so(client, sample_team):
    """As on every other route that takes an optional token."""
    document = _document(sample_team, "public")

    response = client.get(
        reverse("api-1:download_document", kwargs={"document_id": document.id}), HTTP_AUTHORIZATION="Bearer nonsense"
    )

    assert response.status_code == 401
