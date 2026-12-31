"""Tests for documents view functions."""

from unittest.mock import MagicMock, patch

import pytest
from django.contrib.auth.base_user import AbstractBaseUser
from django.test import Client
from django.urls import reverse
from pytest_mock import MockerFixture

from sbomify.apps.core.tests.s3_fixtures import create_documents_views_mock
from sbomify.apps.core.tests.shared_fixtures import (
    setup_authenticated_client_session,
)
from sbomify.apps.sboms.models import Component
from sbomify.apps.teams.fixtures import sample_team  # noqa: F401
from sbomify.apps.teams.models import Member

from ..models import Document


@pytest.fixture
def sample_document_component(sample_team, sample_user):
    """Create a sample document component for testing."""
    # Add sample_user as owner to the team for proper permissions
    Member.objects.get_or_create(user=sample_user, team=sample_team, defaults={"role": "owner"})

    return Component.objects.create(
        name="Test Document Component",
        team=sample_team,
        component_type=Component.ComponentType.DOCUMENT,
        visibility=Component.Visibility.PRIVATE,
    )


@pytest.fixture
def sample_document(sample_document_component):
    """Create a sample document for testing."""
    return Document.objects.create(
        name="Test Document",
        version="1.0",
        document_filename="test_file.pdf",
        component=sample_document_component,
        source="manual_upload",
        content_type="application/pdf",
        file_size=1024,
    )


@pytest.fixture
def public_document_component(sample_team):
    """Create a public document component for testing."""
    return Component.objects.create(
        name="Public Document Component",
        team=sample_team,
        component_type=Component.ComponentType.DOCUMENT,
        visibility=Component.Visibility.PUBLIC,
    )


@pytest.fixture
def public_document(public_document_component):
    """Create a public document for testing."""
    return Document.objects.create(
        name="Public Document",
        version="1.0",
        document_filename="public_doc.pdf",
        component=public_document_component,
        source="manual_upload",
        content_type="application/pdf",
        file_size=2048,
    )


@pytest.mark.django_db
def test_document_download_success(
    mocker: MockerFixture,
    client: Client,
    sample_user: AbstractBaseUser,  # noqa: F811
    sample_document,
):
    """Test successful document download."""
    create_documents_views_mock(mocker, scenario="success")

    client.force_login(sample_user)

    response = client.get(reverse("documents:document_download", kwargs={"document_id": sample_document.id}))

    assert response.status_code == 200
    assert response.content == b"test document content"
    assert response["Content-Type"] == "application/pdf"
    assert f'attachment; filename="{sample_document.name}"' in response["Content-Disposition"]


@pytest.mark.django_db
def test_document_download_public_success(
    mocker: MockerFixture,
    client: Client,
    public_document,
):
    """Test successful public document download without authentication."""
    create_documents_views_mock(mocker, scenario="success")

    response = client.get(reverse("documents:document_download", kwargs={"document_id": public_document.id}))

    assert response.status_code == 200
    assert response.content == b"test document content"
    assert response["Content-Type"] == "application/pdf"
    assert f'attachment; filename="{public_document.name}"' in response["Content-Disposition"]


@pytest.mark.django_db
def test_a_gated_download_from_the_public_page_explains_how_to_get_access(client: Client, public_document):
    """The link carries the hint, so a refused visitor is told what to do, session or not."""
    public_document.component.visibility = Component.Visibility.GATED
    public_document.component.save()
    table = client.get(
        reverse("documents:documents_table_public", kwargs={"component_id": public_document.component_id}),
        HTTP_HX_REQUEST="true",
    )
    assert "+ '?from_public=true'" in table.content.decode()

    download_url = reverse("documents:document_download", kwargs={"document_id": public_document.id})
    refused = client.get(download_url, {"from_public": "true"})

    assert refused.status_code == 403
    request_access = reverse("documents:request_access", kwargs={"workspace_key": public_document.component.team.key})
    assert request_access in refused.content.decode()
    assert request_access not in client.get(download_url).content.decode()


@pytest.mark.django_db
def test_document_download_not_found(
    client: Client,
    sample_user: AbstractBaseUser,  # noqa: F811
):
    """Test downloading non-existent document."""
    client.force_login(sample_user)

    response = client.get(reverse("documents:document_download", kwargs={"document_id": "non-existent"}))

    assert response.status_code == 404


@pytest.mark.django_db
def test_document_download_forbidden(
    client: Client,
    guest_user: AbstractBaseUser,  # noqa: F811
    sample_document,
):
    """Test that users without permission cannot download documents."""
    client.force_login(guest_user)

    response = client.get(reverse("documents:document_download", kwargs={"document_id": sample_document.id}))

    assert response.status_code == 403


@pytest.mark.django_db
def test_document_download_private_document_public_access_denied(
    client: Client,
    sample_document,
):
    """Test that private documents cannot be downloaded without authentication."""
    response = client.get(reverse("documents:document_download", kwargs={"document_id": sample_document.id}))

    assert response.status_code == 403


@pytest.mark.django_db
def test_document_download_s3_file_not_found(
    mocker: MockerFixture,
    client: Client,
    sample_user: AbstractBaseUser,  # noqa: F811
    sample_document,
):
    """Test download when S3 file doesn't exist."""
    create_documents_views_mock(mocker, scenario="not_found")

    client.force_login(sample_user)

    response = client.get(reverse("documents:document_download", kwargs={"document_id": sample_document.id}))

    assert response.status_code == 404


@pytest.mark.django_db
def test_document_download_s3_error(
    mocker: MockerFixture,
    client: Client,
    sample_user: AbstractBaseUser,  # noqa: F811
    sample_document,
):
    """Test download when S3 raises an error."""
    create_documents_views_mock(mocker, scenario="download_error")

    client.force_login(sample_user)

    response = client.get(reverse("documents:document_download", kwargs={"document_id": sample_document.id}))

    assert response.status_code == 500


@pytest.mark.django_db
def test_document_download_with_filename_fallback(
    mocker: MockerFixture,
    client: Client,
    sample_user: AbstractBaseUser,  # noqa: F811
    sample_document_component,
):
    """Test download with document that has no name (fallback to document_id)."""
    create_documents_views_mock(mocker, scenario="success")

    # Create document with empty name
    document = Document.objects.create(
        name="",
        version="1.0",
        document_filename="test_file.pdf",
        component=sample_document_component,
        source="manual_upload",
        content_type="application/pdf",
        file_size=1024,
    )

    client.force_login(sample_user)

    response = client.get(reverse("documents:document_download", kwargs={"document_id": document.id}))

    assert response.status_code == 200
    assert response.content == b"test document content"
    assert f'attachment; filename="document_{document.id}"' in response["Content-Disposition"]


@pytest.mark.django_db
def test_document_download_default_content_type(
    mocker: MockerFixture,
    client: Client,
    sample_user: AbstractBaseUser,  # noqa: F811
    sample_document_component,
):
    """Test download with document that has no content_type."""
    create_documents_views_mock(mocker, scenario="success")

    # Create document with no content_type
    document = Document.objects.create(
        name="Test Document",
        version="1.0",
        document_filename="test_file.pdf",
        component=sample_document_component,
        source="manual_upload",
        content_type="",
        file_size=1024,
    )

    client.force_login(sample_user)

    response = client.get(reverse("documents:document_download", kwargs={"document_id": document.id}))

    assert response.status_code == 200
    assert response.content == b"test document content"
    assert response["Content-Type"] == "application/octet-stream"


@pytest.mark.django_db
def test_document_download_inline(
    mocker: MockerFixture,
    client: Client,
    sample_user: AbstractBaseUser,
    sample_document,
):
    """Test document download with inline view parameter."""
    create_documents_views_mock(mocker, scenario="success")

    client.force_login(sample_user)

    response = client.get(
        reverse("documents:document_download", kwargs={"document_id": sample_document.id}) + "?view=inline"
    )

    assert response.status_code == 200
    assert response.content == b"test document content"
    assert response["Content-Type"] == "application/pdf"
    assert f'inline; filename="{sample_document.name}"' in response["Content-Disposition"]
    assert response["X-Frame-Options"] == "SAMEORIGIN"
    assert response["X-Content-Type-Options"] == "nosniff"


@pytest.mark.django_db
def test_document_download_html_never_served_inline(
    mocker: MockerFixture,
    client: Client,
    sample_user: AbstractBaseUser,  # noqa: F811
    sample_document_component,
):
    """A script-capable content type must be forced to attachment even when
    inline is requested, to prevent stored XSS on the sbomify origin."""
    create_documents_views_mock(mocker, scenario="success")

    document = Document.objects.create(
        name="evil",
        version="1.0",
        document_filename="evil.html",
        component=sample_document_component,
        source="manual_upload",
        content_type="text/html",
        file_size=64,
    )

    client.force_login(sample_user)

    response = client.get(reverse("documents:document_download", kwargs={"document_id": document.id}) + "?view=inline")

    assert response.status_code == 200
    assert response["Content-Disposition"].startswith("attachment;")
    assert "inline" not in response["Content-Disposition"]
    # Inline was denied, so the attacker-controlled type must not be echoed back.
    assert response["Content-Type"] == "application/octet-stream"
    assert response["X-Content-Type-Options"] == "nosniff"


@pytest.mark.django_db
class TestDocumentsTableView:
    """Tests for DocumentsTableView."""

    def test_documents_table_public_view_accessible(self, client, public_document_component):
        """Test that public view is accessible without auth."""
        url = reverse(
            "documents:documents_table_public",
            kwargs={"component_id": public_document_component.id},
        )
        response = client.get(url, HTTP_HX_REQUEST="true")
        assert response.status_code == 200

    def test_documents_table_private_view_requires_auth(self, client, sample_document_component):
        """Signed out, the table's own htmx read is sent to sign in."""
        url = reverse(
            "documents:documents_table",
            kwargs={"component_id": sample_document_component.id},
        )
        response = client.get(url, HTTP_HX_REQUEST="true")
        assert response.status_code == 302
        assert response["Location"].startswith("/login")

    def test_documents_table_direct_visit_is_a_404_even_signed_out(self, client, sample_document_component):
        """The URL is a fragment, not a page: a plain GET gets 404 whoever asks, before the login gate."""
        url = reverse(
            "documents:documents_table",
            kwargs={"component_id": sample_document_component.id},
        )
        assert client.get(url).status_code == 404

    def test_documents_table_private_view_accessible_auth(
        self, authenticated_web_client, sample_document_component, sample_user
    ):
        """Test that private view is accessible with auth."""
        setup_authenticated_client_session(authenticated_web_client, sample_document_component.team, sample_user)

        url = reverse(
            "documents:documents_table",
            kwargs={"component_id": sample_document_component.id},
        )
        response = authenticated_web_client.get(url, HTTP_HX_REQUEST="true")
        assert response.status_code == 200

    def test_documents_table_guest_restriction(self, authenticated_web_client, sample_document_component, guest_user):
        """Test that guest members are redirected from private view."""
        # Add guest member
        Member.objects.create(team=sample_document_component.team, user=guest_user, role="guest")
        setup_authenticated_client_session(authenticated_web_client, sample_document_component.team, guest_user)

        url = reverse(
            "documents:documents_table",
            kwargs={"component_id": sample_document_component.id},
        )
        response = authenticated_web_client.get(url, HTTP_HX_REQUEST="true")
        assert response.status_code == 302  # Redirect to workspace public
        # A plain visit is a 404 for a guest too: the URL is a fragment, not a page.
        assert authenticated_web_client.get(url).status_code == 404

    def test_documents_table_post_requires_auth(self, client, public_document_component):
        """Test that POST actions require authentication even on public view."""
        url = reverse(
            "documents:documents_table_public",
            kwargs={"component_id": public_document_component.id},
        )
        response = client.post(url, {"_method": "DELETE"})
        # HTMX error response puts message in HX-Trigger header, body is empty
        assert response.status_code == 200
        assert "Authentication required" in response["HX-Trigger"]

    def test_documents_table_post_guest_restriction(
        self, authenticated_web_client, public_document_component, guest_user
    ):
        """Test that guest members cannot modify documents."""
        # Add guest member
        Member.objects.create(team=public_document_component.team, user=guest_user, role="guest")
        setup_authenticated_client_session(authenticated_web_client, public_document_component.team, guest_user)

        url = reverse(
            "documents:documents_table_public",
            kwargs={"component_id": public_document_component.id},
        )
        response = authenticated_web_client.post(url, {"_method": "DELETE"})
        assert response.status_code == 200
        assert "Guest members cannot modify documents" in response["HX-Trigger"]

    @patch("sbomify.apps.documents.views.documents_table.delete_document_from_request")
    def test_documents_table_delete_success(
        self, mock_delete, authenticated_web_client, sample_document_component, sample_user
    ):
        """Test successful document deletion."""
        # Mock success result
        mock_delete.return_value = MagicMock(ok=True)

        setup_authenticated_client_session(authenticated_web_client, sample_document_component.team, sample_user)

        url = reverse(
            "documents:documents_table",
            kwargs={"component_id": sample_document_component.id},
        )
        response = authenticated_web_client.post(url, {"_method": "DELETE"})

        assert response.status_code == 200
        # HTMX success response has message in HX-Trigger header
        hx_trigger = response.get("HX-Trigger", "")
        assert "Document deleted successfully" in hx_trigger or "refreshDocumentsTable" in hx_trigger
