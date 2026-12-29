"""Tests for documents API endpoints."""

import json

import pytest
from django.contrib.auth.base_user import AbstractBaseUser
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, override_settings
from django.urls import reverse
from pytest_mock import MockerFixture

from sbomify.apps.core.tests.s3_fixtures import create_documents_api_mock
from sbomify.apps.core.tests.shared_fixtures import get_api_headers
from sbomify.apps.sboms.models import Component
from sbomify.apps.teams.fixtures import sample_team  # noqa: F401
from sbomify.apps.teams.models import Member

from ..models import Document


@pytest.fixture
def sample_document_component(sample_team, sample_user):  # noqa: F811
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


@pytest.mark.django_db
def test_create_document_unauthenticated(client: Client, sample_document_component):
    """Test that unauthenticated users cannot upload documents."""
    test_file = SimpleUploadedFile("test_document.pdf", b"test document content", content_type="application/pdf")

    response = client.post(
        reverse("api-1:create_document"),
        {"document_file": test_file, "component_id": sample_document_component.id, "version": "1.0"},
        format="multipart",
    )

    assert response.status_code == 401


@pytest.mark.django_db
def test_create_document_file_upload_success(
    mocker: MockerFixture,
    client: Client,
    sample_user: AbstractBaseUser,  # noqa: F811
    sample_document_component,
):
    """Test successful document upload via file upload."""
    create_documents_api_mock(mocker, scenario="success")

    client.force_login(sample_user)

    test_file = SimpleUploadedFile("test_document.pdf", b"test document content", content_type="application/pdf")

    response = client.post(
        reverse("api-1:create_document"),
        {
            "document_file": test_file,
            "component_id": sample_document_component.id,
            "version": "1.0",
            "document_type": "specification",
            "description": "Test document description",
        },
        format="multipart",
    )

    assert response.status_code == 201
    data = json.loads(response.content)
    assert "id" in data

    # Verify document was created
    document = Document.objects.get(id=data["id"])
    assert document.name == "test_document"
    assert document.version == "1.0"
    assert document.document_type == "specification"
    assert document.description == "Test document description"
    assert document.source == "manual_upload"
    assert document.content_type == "application/pdf"
    assert document.component == sample_document_component


@pytest.mark.django_db
def test_create_document_raw_data_success(
    mocker: MockerFixture,
    authenticated_api_client,
    sample_document_component,
):
    """Test successful document upload via raw data (API)."""
    create_documents_api_mock(mocker, scenario="success")

    client, access_token = authenticated_api_client
    headers = get_api_headers(access_token)

    url = reverse("api-1:create_document") + (
        f"?component_id={sample_document_component.id}&name=API Document&version=2.0"
        f"&document_type=manual&description=API uploaded document"
    )
    response = client.post(
        url,
        b"document content",  # Raw body content
        content_type="application/octet-stream",
        **headers,
    )

    assert response.status_code == 201
    data = json.loads(response.content)
    assert "id" in data

    # Verify document was created
    document = Document.objects.get(id=data["id"])
    assert document.name == "API Document"
    assert document.version == "2.0"
    assert document.document_type == "manual"
    assert document.description == "API uploaded document"
    assert document.source == "api"
    assert document.component == sample_document_component


def _raw_upload(client, access_token, component, body: bytes):
    url = reverse("api-1:create_document") + f"?component_id={component.id}&name=Large&version=1.0"
    return client.post(url, body, content_type="application/octet-stream", **get_api_headers(access_token))


@pytest.mark.django_db
def test_create_document_raw_data_is_not_held_to_the_json_body_ceiling(
    mocker: MockerFixture,
    authenticated_api_client,
    sample_document_component,
    settings,
):
    """A raw document is an artifact: its limit is the artifact ceiling, not the one for JSON calls."""
    create_documents_api_mock(mocker, scenario="success")
    client, access_token = authenticated_api_client

    body = b"x" * (settings.DATA_UPLOAD_MAX_MEMORY_SIZE + 1)
    response = _raw_upload(client, access_token, sample_document_component, body)

    assert response.status_code == 201, response.content[:300]


@pytest.mark.django_db
@pytest.mark.parametrize("version", ["v1", "v2"])
def test_create_document_raw_data_labelled_as_a_form_is_still_the_document(
    version: str,
    mocker: MockerFixture,
    authenticated_api_client,
    sample_document_component,
    settings,
):
    """curl labels a raw body as a form unless told otherwise. It is a document, not form fields."""
    create_documents_api_mock(mocker, scenario="success")
    client, access_token = authenticated_api_client
    body = b"# Notes\n" + b"plain text " * (settings.DATA_UPLOAD_MAX_MEMORY_SIZE // 10)
    assert len(body) > settings.DATA_UPLOAD_MAX_MEMORY_SIZE

    response = client.post(
        f"/api/{version}/documents/?component_id={sample_document_component.id}&name=Notes&version=1.0",
        body,
        content_type="application/x-www-form-urlencoded",
        **get_api_headers(access_token),
    )

    assert response.status_code == 201, response.content[:300]
    assert Document.objects.get(id=response.json()["id"]).file_size == len(body)


@pytest.mark.django_db
def test_create_document_raw_data_is_not_read_for_a_caller_who_may_not_publish(
    guest_user: AbstractBaseUser,  # noqa: F811
    sample_document_component,
    mocker: MockerFixture,
):
    """A valid token is not enough to have an artifact-sized body read into memory."""
    from sbomify.apps.access_tokens.models import AccessToken
    from sbomify.apps.access_tokens.utils import create_personal_access_token
    from sbomify.apps.documents import apis

    stranger = AccessToken(user=guest_user, encoded_token=create_personal_access_token(guest_user))
    stranger.save()
    read = mocker.spy(apis, "read_body")

    response = _raw_upload(Client(), stranger, sample_document_component, b"x" * 1024)

    assert response.status_code == 403
    read.assert_not_called()


@pytest.mark.django_db
@override_settings(ARTIFACT_MAX_UPLOAD_SIZE=1 * 1024 * 1024)
def test_create_document_raw_data_over_the_artifact_ceiling_is_refused(
    authenticated_api_client,
    sample_document_component,
):
    client, access_token = authenticated_api_client

    response = _raw_upload(client, access_token, sample_document_component, b"x" * (1024 * 1024 + 1))

    assert response.status_code == 400
    assert response.json()["detail"] == "File size must be 1MB or smaller"


@pytest.mark.django_db
def test_create_document_raw_data_accepts_a_compliance_document(
    mocker: MockerFixture,
    authenticated_api_client,
    sample_document_component,
):
    """A raw-body compliance upload is a valid request, so it is not a 400.

    ``subcategory_value`` used to be bound only in the multipart branch, so
    this request hit an unbound local that the blanket ``except Exception``
    reported as "Invalid request" — a crash wearing a validation error.
    """
    create_documents_api_mock(mocker, scenario="success")

    client, access_token = authenticated_api_client
    url = reverse("api-1:create_document") + (
        f"?component_id={sample_document_component.id}&name=ISO Report&version=1.0&document_type=compliance"
    )
    response = client.post(
        url,
        b"report content",
        content_type="application/octet-stream",
        **get_api_headers(access_token),
    )

    assert response.status_code == 201
    document = Document.objects.get(id=json.loads(response.content)["id"])
    assert document.document_type == Document.DocumentType.COMPLIANCE
    # Raw-body uploads carry no subcategory field, so the tag is set later.
    assert document.compliance_subcategory is None


@pytest.mark.django_db
def test_create_document_raw_data_missing_name(
    authenticated_api_client,
    sample_document_component,
):
    """Test raw data upload without required name parameter."""
    client, access_token = authenticated_api_client
    headers = get_api_headers(access_token)

    response = client.post(
        reverse("api-1:create_document") + f"?component_id={sample_document_component.id}&version=2.0",
        b"document content",
        content_type="application/octet-stream",
        **headers,
    )

    assert response.status_code == 400
    data = json.loads(response.content)
    assert "Name is required for raw data uploads" in data["detail"]


@pytest.mark.django_db
def test_create_document_component_not_found(
    client: Client,
    sample_user: AbstractBaseUser,  # noqa: F811
):
    """Test upload with non-existent component."""
    client.force_login(sample_user)

    test_file = SimpleUploadedFile("test_document.pdf", b"test document content", content_type="application/pdf")

    response = client.post(
        reverse("api-1:create_document"),
        {"document_file": test_file, "component_id": "non-existent", "version": "1.0"},
        format="multipart",
    )

    assert response.status_code == 404
    data = json.loads(response.content)
    assert "Document component not found" in data["detail"]


@pytest.mark.django_db
def test_create_document_wrong_component_type(
    client: Client,
    sample_user: AbstractBaseUser,  # noqa: F811
    sample_team,  # noqa: F811
):
    """Test upload with wrong component type."""
    # Create a non-document component (SBOM type)
    component = Component.objects.create(
        name="Non-Document Component",
        team=sample_team,
        component_type=Component.ComponentType.BOM,
    )

    client.force_login(sample_user)

    test_file = SimpleUploadedFile("test_document.pdf", b"test document content", content_type="application/pdf")

    response = client.post(
        reverse("api-1:create_document"),
        {"document_file": test_file, "component_id": component.id, "version": "1.0"},
        format="multipart",
    )

    assert response.status_code == 404
    data = json.loads(response.content)
    assert "Document component not found" in data["detail"]


@pytest.mark.django_db
def test_create_document_forbidden(
    client: Client,
    guest_user: AbstractBaseUser,  # noqa: F811
    sample_document_component,
):
    """Test that users without permission cannot upload documents."""
    client.force_login(guest_user)

    test_file = SimpleUploadedFile("test_document.pdf", b"test document content", content_type="application/pdf")

    response = client.post(
        reverse("api-1:create_document"),
        {"document_file": test_file, "component_id": sample_document_component.id, "version": "1.0"},
        format="multipart",
    )

    assert response.status_code == 403
    data = json.loads(response.content)
    assert "Forbidden" in data["detail"]


@pytest.mark.django_db
@override_settings(ARTIFACT_MAX_UPLOAD_SIZE=1 * 1024 * 1024)
def test_create_document_file_too_large(
    client: Client,
    sample_user: AbstractBaseUser,  # noqa: F811
    sample_document_component,
):
    """Test upload with file that exceeds size limit.

    The ceiling is lowered for the test rather than allocating one over the real
    one: at the 100 MB default that is 100 MB per run, and pytest-xdist would
    hold one per worker.
    """
    client.force_login(sample_user)

    limit_mb = 1
    large_content = b"x" * (limit_mb * 1024 * 1024 + 1)
    test_file = SimpleUploadedFile("large_document.pdf", large_content, content_type="application/pdf")

    response = client.post(
        reverse("api-1:create_document"),
        {"document_file": test_file, "component_id": sample_document_component.id, "version": "1.0"},
        format="multipart",
    )

    assert response.status_code == 400
    data = json.loads(response.content)
    assert f"File size must be {limit_mb}MB or smaller" in data["detail"]


@pytest.mark.django_db
def test_get_document_success(
    client: Client,
    sample_user: AbstractBaseUser,  # noqa: F811
    sample_document,
):
    """Test successful document retrieval."""
    client.force_login(sample_user)

    response = client.get(reverse("api-1:get_document", kwargs={"document_id": sample_document.id}))

    assert response.status_code == 200
    data = json.loads(response.content)
    assert data["id"] == sample_document.id
    assert data["name"] == sample_document.name
    assert data["version"] == sample_document.version
    assert data["component_id"] == sample_document.component.id
    assert data["source_display"] == "Manual Upload"


@pytest.mark.django_db
def test_get_document_not_found(
    client: Client,
    sample_user: AbstractBaseUser,  # noqa: F811
):
    """Test getting non-existent document."""
    client.force_login(sample_user)

    response = client.get(reverse("api-1:get_document", kwargs={"document_id": "non-existent"}))

    assert response.status_code == 404
    data = json.loads(response.content)
    assert "Document not found" in data["detail"]


@pytest.mark.django_db
def test_get_document_forbidden(
    client: Client,
    guest_user: AbstractBaseUser,  # noqa: F811
    sample_document,
):
    """Test that users without permission cannot get documents."""
    client.force_login(guest_user)

    response = client.get(reverse("api-1:get_document", kwargs={"document_id": sample_document.id}))

    assert response.status_code == 403
    data = json.loads(response.content)
    assert "Forbidden" in data["detail"]


@pytest.mark.django_db
def test_update_document_success(
    client: Client,
    sample_user: AbstractBaseUser,  # noqa: F811
    sample_document,
):
    """Test successful document metadata update."""
    client.force_login(sample_user)

    update_data = {
        "name": "Updated Document Name",
        "version": "2.0",
        "document_type": "manual",
        "description": "Updated description",
    }

    response = client.patch(
        reverse("api-1:update_document", kwargs={"document_id": sample_document.id}),
        json.dumps(update_data),
        content_type="application/json",
    )

    assert response.status_code == 200
    data = json.loads(response.content)
    assert data["name"] == "Updated Document Name"
    assert data["version"] == "2.0"
    assert data["document_type"] == "manual"
    assert data["description"] == "Updated description"

    # Verify document was updated in database
    document = Document.objects.get(id=sample_document.id)
    assert document.name == "Updated Document Name"
    assert document.version == "2.0"
    assert document.document_type == "manual"
    assert document.description == "Updated description"


@pytest.mark.django_db
def test_update_document_partial_update(
    client: Client,
    sample_user: AbstractBaseUser,  # noqa: F811
    sample_document,
):
    """Test partial document metadata update."""
    client.force_login(sample_user)

    # Only update name and version
    update_data = {
        "name": "Partially Updated Document",
        "version": "1.1",
    }

    response = client.patch(
        reverse("api-1:update_document", kwargs={"document_id": sample_document.id}),
        json.dumps(update_data),
        content_type="application/json",
    )

    assert response.status_code == 200
    data = json.loads(response.content)
    assert data["name"] == "Partially Updated Document"
    assert data["version"] == "1.1"
    # Other fields should remain unchanged
    assert data["document_type"] == sample_document.document_type
    assert data["description"] == sample_document.description


@pytest.mark.django_db
def test_update_document_not_found(
    client: Client,
    sample_user: AbstractBaseUser,  # noqa: F811
):
    """Test updating non-existent document."""
    client.force_login(sample_user)

    update_data = {"name": "Updated Name"}

    response = client.patch(
        reverse("api-1:update_document", kwargs={"document_id": "non-existent"}),
        json.dumps(update_data),
        content_type="application/json",
    )

    assert response.status_code == 404
    data = json.loads(response.content)
    assert "Document not found" in data["detail"]


@pytest.mark.django_db
def test_update_document_forbidden(
    client: Client,
    guest_user: AbstractBaseUser,  # noqa: F811
    sample_document,
):
    """Test that users without permission cannot update documents."""
    client.force_login(guest_user)

    update_data = {"name": "Updated Name"}

    response = client.patch(
        reverse("api-1:update_document", kwargs={"document_id": sample_document.id}),
        json.dumps(update_data),
        content_type="application/json",
    )

    assert response.status_code == 403
    data = json.loads(response.content)
    assert "don't have permission to update this document" in data["detail"]


@pytest.mark.django_db
def test_create_document_with_s3_error(
    mocker: MockerFixture,
    client: Client,
    sample_user: AbstractBaseUser,  # noqa: F811
    sample_document_component,
):
    """Test upload handling when S3 raises an error."""
    create_documents_api_mock(mocker, scenario="upload_error")

    client.force_login(sample_user)

    test_file = SimpleUploadedFile("test_document.pdf", b"test document content", content_type="application/pdf")

    response = client.post(
        reverse("api-1:create_document"),
        {"document_file": test_file, "component_id": sample_document_component.id, "version": "1.0"},
        format="multipart",
    )

    assert response.status_code == 400
    data = json.loads(response.content)
    assert "Invalid request" in data["detail"]


@pytest.mark.django_db
def test_create_document_with_access_token(
    mocker: MockerFixture,
    authenticated_api_client,
    sample_document_component,
):
    """Test document upload using access token authentication."""
    create_documents_api_mock(mocker, scenario="success")

    client, access_token = authenticated_api_client
    headers = get_api_headers(access_token)

    test_file = SimpleUploadedFile("test_document.pdf", b"test document content", content_type="application/pdf")

    response = client.post(
        reverse("api-1:create_document"),
        {"document_file": test_file, "component_id": sample_document_component.id, "version": "1.0"},
        format="multipart",
        **headers,
    )

    assert response.status_code == 201
    data = json.loads(response.content)
    assert "id" in data


@pytest.mark.django_db
def test_get_document_public_access(
    client: Client,
    sample_team,  # noqa: F811
):
    """Test getting public document without authentication."""
    # Create a public document component
    public_component = Component.objects.create(
        name="Public Document Component",
        team=sample_team,
        component_type=Component.ComponentType.DOCUMENT,
        visibility=Component.Visibility.PUBLIC,
    )

    public_document = Document.objects.create(
        name="Public Document",
        version="1.0",
        document_filename="public_doc.pdf",
        component=public_component,
        source="manual_upload",
    )

    # The current API requires authentication, so let's create a user and authenticate
    # This test verifies public documents can be accessed by any authenticated user
    from django.contrib.auth import get_user_model

    User = get_user_model()
    temp_user = User.objects.create_user(username="tempuser", password="temppass")
    client.force_login(temp_user)

    response = client.get(reverse("api-1:get_document", kwargs={"document_id": public_document.id}))

    assert response.status_code == 200
    data = json.loads(response.content)
    assert data["id"] == public_document.id
    assert data["name"] == public_document.name


@pytest.mark.django_db
def test_delete_document_success(
    client: Client,
    sample_user: AbstractBaseUser,  # noqa: F811
    sample_document,
):
    """Test successful document deletion."""
    client.force_login(sample_user)

    response = client.delete(reverse("api-1:delete_document", kwargs={"document_id": sample_document.id}))

    assert response.status_code == 204

    # Verify document was deleted
    assert not Document.objects.filter(id=sample_document.id).exists()


@pytest.mark.django_db
def test_delete_document_not_found(
    client: Client,
    sample_user: AbstractBaseUser,  # noqa: F811
):
    """Test deleting non-existent document."""
    client.force_login(sample_user)

    response = client.delete(reverse("api-1:delete_document", kwargs={"document_id": "non-existent"}))

    assert response.status_code == 404
    data = json.loads(response.content)
    assert "Document not found" in data["detail"]


@pytest.mark.django_db
def test_delete_document_forbidden(
    client: Client,
    guest_user: AbstractBaseUser,  # noqa: F811
    sample_document,
):
    """Test that users without permission cannot delete documents."""
    client.force_login(guest_user)

    response = client.delete(reverse("api-1:delete_document", kwargs={"document_id": sample_document.id}))

    assert response.status_code == 403
    data = json.loads(response.content)
    assert "Only workspace owners and admins can delete documents" in data["detail"]


@pytest.mark.django_db
def test_delete_document_admin_allowed(
    client: Client,
    guest_user: AbstractBaseUser,  # noqa: F811
    sample_document,
    sample_team,  # noqa: F811
):
    """Deleting a document is the DELETE tier (owner + admin)."""
    Member.objects.create(
        user=guest_user,
        team=sample_team,
        role="admin",
    )

    client.force_login(guest_user)

    response = client.delete(reverse("api-1:delete_document", kwargs={"document_id": sample_document.id}))

    assert response.status_code == 204
    assert not Document.objects.filter(id=sample_document.id).exists()


@pytest.mark.django_db
def test_download_document_public_success(
    mocker: MockerFixture,
    client: Client,
    sample_team,  # noqa: F811
):
    """Test successful public document download without authentication."""
    create_documents_api_mock(mocker, scenario="success")

    # Create a public document component
    public_component = Component.objects.create(
        name="Public Document Component",
        team=sample_team,
        component_type=Component.ComponentType.DOCUMENT,
        visibility=Component.Visibility.PUBLIC,
    )

    public_document = Document.objects.create(
        name="Public Document",
        version="1.0",
        document_filename="public_doc.pdf",
        component=public_component,
        source="manual_upload",
        content_type="application/pdf",
    )

    response = client.get(reverse("api-1:download_document", kwargs={"document_id": public_document.id}))

    assert response.status_code == 200
    assert response.content == b"test document content"
    assert response["Content-Type"] == "application/pdf"
    assert f'attachment; filename="{public_document.name}"' in response["Content-Disposition"]


@pytest.mark.django_db
def test_download_document_public_by_uuid(
    mocker: MockerFixture,
    client: Client,
    sample_team,  # noqa: F811
):
    """Test public document download using UUID instead of internal ID."""
    create_documents_api_mock(mocker, scenario="success")

    public_component = Component.objects.create(
        name="Public Document Component",
        team=sample_team,
        component_type=Component.ComponentType.DOCUMENT,
        visibility=Component.Visibility.PUBLIC,
    )

    public_document = Document.objects.create(
        name="Public Document",
        version="1.0",
        document_filename="public_doc.pdf",
        component=public_component,
        source="manual_upload",
        content_type="application/pdf",
    )

    response = client.get(reverse("api-1:download_document", kwargs={"document_id": str(public_document.uuid)}))

    assert response.status_code == 200
    assert response.content == b"test document content"
    assert response["Content-Type"] == "application/pdf"
    assert f'attachment; filename="{public_document.name}"' in response["Content-Disposition"]


@pytest.mark.django_db
def test_download_document_private_success(
    mocker: MockerFixture,
    client: Client,
    sample_user: AbstractBaseUser,  # noqa: F811
    sample_document,
):
    """Test successful private document download with authentication."""
    create_documents_api_mock(mocker, scenario="success")

    client.force_login(sample_user)

    response = client.get(reverse("api-1:download_document", kwargs={"document_id": sample_document.id}))

    assert response.status_code == 200
    assert response.content == b"test document content"
    assert response["Content-Type"] == "application/pdf"
    assert f'attachment; filename="{sample_document.name}"' in response["Content-Disposition"]


@pytest.mark.django_db
def test_download_document_private_forbidden(
    client: Client,
    sample_document,
):
    """Test that private documents cannot be downloaded without authentication."""
    response = client.get(reverse("api-1:download_document", kwargs={"document_id": sample_document.id}))

    assert response.status_code == 403
    data = json.loads(response.content)
    assert "Access denied" in data["detail"]


@pytest.mark.django_db
def test_download_document_not_found(
    client: Client,
    sample_user: AbstractBaseUser,  # noqa: F811
):
    """Test downloading non-existent document."""
    client.force_login(sample_user)

    response = client.get(reverse("api-1:download_document", kwargs={"document_id": "non-existent"}))

    assert response.status_code == 404
    data = json.loads(response.content)
    assert "Document not found" in data["detail"]


@pytest.mark.django_db
def test_download_document_not_found_by_uuid(
    client: Client,
    sample_user: AbstractBaseUser,  # noqa: F811
):
    """Test downloading document with valid UUID format that doesn't exist."""
    client.force_login(sample_user)

    response = client.get(
        reverse("api-1:download_document", kwargs={"document_id": "00000000-0000-0000-0000-000000000000"})
    )

    assert response.status_code == 404
    data = json.loads(response.content)
    assert "Document not found" in data["detail"]


@pytest.mark.django_db
def test_download_document_file_not_found(
    mocker: MockerFixture,
    client: Client,
    sample_user: AbstractBaseUser,  # noqa: F811
    sample_document,
):
    """Test download when S3 file doesn't exist."""
    create_documents_api_mock(mocker, scenario="not_found")

    client.force_login(sample_user)

    response = client.get(reverse("api-1:download_document", kwargs={"document_id": sample_document.id}))

    assert response.status_code == 404
    data = json.loads(response.content)
    assert "Document file not found" in data["detail"]


@pytest.mark.django_db
def test_download_document_s3_error(
    mocker: MockerFixture,
    client: Client,
    sample_user: AbstractBaseUser,  # noqa: F811
    sample_document,
):
    """Test download handling when S3 raises an error."""
    create_documents_api_mock(mocker, scenario="download_error")

    client.force_login(sample_user)

    response = client.get(reverse("api-1:download_document", kwargs={"document_id": sample_document.id}))

    assert response.status_code == 500
    data = json.loads(response.content)
    assert "Error retrieving document" in data["detail"]


@pytest.mark.django_db
def test_download_document_with_fallback_filename(
    mocker: MockerFixture,
    client: Client,
    sample_user: AbstractBaseUser,  # noqa: F811
    sample_document_component,
):
    """Test download with document that has no name (fallback to document_id)."""
    create_documents_api_mock(mocker, scenario="success")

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

    response = client.get(reverse("api-1:download_document", kwargs={"document_id": document.id}))

    assert response.status_code == 200
    assert response.content == b"test document content"
    assert f'attachment; filename="document_{document.id}"' in response["Content-Disposition"]


@pytest.mark.django_db
def test_download_document_default_content_type(
    mocker: MockerFixture,
    client: Client,
    sample_user: AbstractBaseUser,  # noqa: F811
    sample_document_component,
):
    """Test download with document that has no content_type."""
    create_documents_api_mock(mocker, scenario="success")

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

    response = client.get(reverse("api-1:download_document", kwargs={"document_id": document.id}))

    assert response.status_code == 200
    assert response.content == b"test document content"
    assert response["Content-Type"] == "application/octet-stream"


@pytest.mark.django_db
def test_get_document_denied_for_publish_only_token(sample_document):
    """get_document runs under PAT auth, so a publish-only token must be denied a
    private document's metadata (scope gate), not served it."""
    from sbomify.apps.access_tokens.models import AccessToken
    from sbomify.apps.access_tokens.utils import create_personal_access_token

    team = sample_document.component.team
    owner = Member.objects.filter(team=team, role="owner").first()
    assert owner is not None
    token_str = create_personal_access_token(owner.user)
    AccessToken.objects.create(
        user=owner.user, encoded_token=token_str, description="publish-only", team=team, scopes=["artifact:publish"]
    )

    url = reverse("api-1:get_document", kwargs={"document_id": sample_document.id})
    response = Client().get(url, HTTP_AUTHORIZATION=f"Bearer {token_str}")
    assert response.status_code == 403


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("payload", "expected", "status"),
    [
        ({"compliance_subcategory": "soc2-type1"}, "soc2-type1", 200),
        ({"compliance_subcategory": "soc2-type2"}, "soc2-type2", 200),
        ({"compliance_subcategory": ""}, None, 200),
        ({"compliance_subcategory": None}, None, 200),
        ({"name": "Renamed"}, "iso27001", 200),
        ({"document_type": "manual", "compliance_subcategory": "soc2-type2"}, None, 200),
        ({"compliance_subcategory": "soc2"}, "iso27001", 400),
        ({"compliance_subcategory": "unknown"}, "iso27001", 400),
    ],
)
def test_patch_compliance_subcategory(
    client: Client,
    sample_user: AbstractBaseUser,
    sample_document: Document,
    payload: dict[str, str | None],
    expected: str | None,
    status: int,
) -> None:
    sample_document.document_type = Document.DocumentType.COMPLIANCE
    sample_document.compliance_subcategory = Document.ComplianceSubcategory.ISO27001
    sample_document.save()
    client.force_login(sample_user)

    response = client.patch(
        reverse("api-1:update_document", kwargs={"document_id": sample_document.id}),
        json.dumps(payload),
        content_type="application/json",
    )

    assert response.status_code == status
    sample_document.refresh_from_db()
    assert sample_document.compliance_subcategory == expected

    # A caller that just set the tag has to be able to see it, so the success
    # response carries it rather than making them re-read the document.
    if status == 200:
        assert response.json()["compliance_subcategory"] == expected
        detail = client.get(reverse("api-1:get_document", kwargs={"document_id": sample_document.id}))
        assert detail.json()["compliance_subcategory"] == expected


@pytest.mark.django_db
@pytest.mark.parametrize("subcategory", ["soc2", "unknown"])
def test_upload_rejects_retired_or_unknown_compliance_subcategory(
    mocker: MockerFixture,
    client: Client,
    sample_user: AbstractBaseUser,
    sample_document_component: Component,
    subcategory: str,
) -> None:
    create_documents_api_mock(mocker, scenario="success")
    client.force_login(sample_user)
    before = Document.objects.count()

    response = client.post(
        reverse("api-1:create_document"),
        {
            "document_file": SimpleUploadedFile("report.pdf", b"report", content_type="application/pdf"),
            "component_id": sample_document_component.id,
            "document_type": Document.DocumentType.COMPLIANCE,
            "compliance_subcategory": subcategory,
        },
    )

    assert response.status_code == 400
    assert Document.objects.count() == before


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("document_type", "subcategory", "expected"),
    [
        ("compliance", "soc2-type1", "soc2-type1"),
        ("compliance", "soc2-type2", "soc2-type2"),
        ("compliance", "", None),
        ("manual", "", None),
    ],
)
def test_document_table_edit_persists_and_clears_subcategory(
    client: Client,
    sample_user: AbstractBaseUser,
    sample_document: Document,
    document_type: str,
    subcategory: str,
    expected: str | None,
) -> None:
    sample_document.document_type = Document.DocumentType.COMPLIANCE
    sample_document.compliance_subcategory = Document.ComplianceSubcategory.ISO27001
    sample_document.save()
    client.force_login(sample_user)
    url = reverse("documents:documents_table", kwargs={"component_id": sample_document.component_id})

    page = client.get(url, HTTP_HX_REQUEST="true")
    assert page.status_code == 200
    assert b"editForm.compliance_subcategory" in page.content
    assert b"soc2-type1" in page.content
    assert b"soc2-type2" in page.content

    response = client.post(
        url,
        {
            "_method": "PATCH",
            "document_id": sample_document.id,
            "name": sample_document.name,
            "version": sample_document.version,
            "document_type": document_type,
            "compliance_subcategory": subcategory,
        },
    )

    assert response.status_code == 200
    assert "refreshDocumentsTable" in response.headers.get("HX-Trigger", "")
    sample_document.refresh_from_db()
    assert sample_document.document_type == document_type
    assert sample_document.compliance_subcategory == expected


def test_the_upload_form_offers_every_document_type() -> None:
    """The upload form's options are hand-written; the edit modal's are not.

    ``edit_document_modal`` loops ``DocumentType.choices``, so it picks up a new
    type for free. The upload form spells its options out inside optgroups the
    enum has no notion of, so adding a type silently leaves it unselectable on
    the way in — which is what happened to NDA, whose only route was to upload
    it as Compliance and emit ``certification-report`` until someone edited it.
    """
    from pathlib import Path

    from django.conf import settings

    from sbomify.apps.documents.models import Document

    template = (
        Path(settings.BASE_DIR) / "sbomify/apps/documents/templates/documents/components/document_upload.html.j2"
    ).read_text(encoding="utf-8")

    missing = [value for value, _label in Document.DocumentType.choices if f'value="{value}"' not in template]

    assert not missing, f"document types with no option in the upload form: {missing}"


@pytest.mark.django_db
def test_the_documents_list_carries_the_description_the_edit_form_round_trips(
    client: Client, sample_user: AbstractBaseUser, sample_document: Document
) -> None:
    """The edit form reads this field and posts it straight back.

    It was absent from the payload, so the textarea bound to `undefined`,
    submitted an empty string, and every save cleared the description. That was
    invisible only because the modal's HTMX form was never wired, so no save
    reached the server at all.
    """
    sample_document.description = "The 2026 surveillance audit report."
    sample_document.save()
    client.force_login(sample_user)

    response = client.get(
        reverse("api-1:list_component_documents", kwargs={"component_id": sample_document.component_id})
    )

    assert response.status_code == 200
    documents = [item["document"] for item in response.json()["items"]]
    assert [d["description"] for d in documents if d["id"] == str(sample_document.id)] == [
        "The 2026 surveillance audit report."
    ]


@pytest.mark.django_db
def test_the_edit_modal_is_not_teleported_so_htmx_can_wire_its_form(
    client: Client, sample_user: AbstractBaseUser, sample_document: Document
) -> None:
    """A teleported dialog's hx-post is never wired, and the failure is silent.

    HTMX binds hx-* by walking the DOM at swap time; x-teleport keeps the dialog
    in a <template> until Alpine moves it, which is after every pass HTMX makes.
    The form then falls back to a native GET, the dialog still closes, and
    nothing persists — the same bug 12d8f187 fixed for the delete confirmation.
    Request-level tests post to the endpoint directly and cannot see it.
    """
    client.force_login(sample_user)
    url = reverse("documents:documents_table", kwargs={"component_id": sample_document.component_id})

    page = client.get(url, HTTP_HX_REQUEST="true")

    assert page.status_code == 200
    body = page.content.decode()
    assert 'id="edit-document-form"' in body, "precondition: the edit form is on the page"

    # Other dialogs on this page teleport legitimately, so count nothing
    # globally: ask whether the *edit* dialog's own wrapper is still open when
    # its markup begins.
    before_modal = body[: body.index('id="edit-document-modal"')]
    last_open = before_modal.rfind('<template x-teleport="body">')
    last_close = before_modal.rfind("</template>")

    assert last_open < last_close, (
        "the edit dialog is inside a teleported <template>, where HTMX cannot wire its hx-post"
    )
