"""Tests for SBOM CRUD API endpoints (Product, Component)."""

from __future__ import annotations

import json
import os

import pytest
from django.test import Client
from django.urls import reverse
from pytest_mock.plugin import MockerFixture

from sbomify.apps.access_tokens.models import AccessToken
from sbomify.apps.billing.models import BillingPlan
from sbomify.apps.core.models import Component, Product, User
from sbomify.apps.core.tests.fixtures import sample_user  # noqa: F401
from sbomify.apps.core.tests.shared_fixtures import get_api_headers
from sbomify.apps.sboms.models import ProductCLEEvent, ProductIdentifier, ProductLink
from sbomify.apps.sboms.tests.fixtures import (  # noqa: F401
    sample_access_token,
    sample_billing_plan,
    sample_component,
    sample_product,
)
from sbomify.apps.sboms.tests.test_views import setup_test_session
from sbomify.apps.teams.fixtures import sample_team_with_guest_member, sample_team_with_owner_member  # noqa: F401
from sbomify.apps.teams.models import ContactProfile, Member

# =============================================================================
# PRODUCT CRUD TESTS
# =============================================================================


@pytest.mark.django_db
def test_create_product_success(
    sample_team_with_owner_member: Member,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
    sample_billing_plan,  # noqa: F811
):
    """Test successful product creation."""
    client = Client()
    url = reverse("api-1:create_product")

    # Set up billing plan for the team
    team = sample_team_with_owner_member.team
    team.billing_plan = sample_billing_plan.key
    team.save()

    payload = {"name": "Test Product"}

    # Set up authentication
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])

    # Set up session with team
    setup_test_session(client, sample_team_with_owner_member.team, sample_team_with_owner_member.user)

    response = client.post(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 201
    data = response.json()
    assert data["name"] == "Test Product"
    assert data["team_id"] == str(sample_team_with_owner_member.team.id)
    assert data["is_public"] is False
    assert "id" in data
    assert "created_at" in data
    assert "component_count" in data

    # Verify product was created in database
    product = Product.objects.get(id=data["id"])
    assert product.name == "Test Product"
    assert product.team_id == sample_team_with_owner_member.team.id


@pytest.mark.django_db
def test_create_product_duplicate_name(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test product creation with duplicate name fails."""
    client = Client()
    url = reverse("api-1:create_product")

    payload = {"name": sample_product.name}

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    response = client.post(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 400
    assert "already exists" in response.json()["detail"]


@pytest.mark.django_db
def test_list_products(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test listing products for a team."""
    client = Client()
    url = reverse("api-1:list_products")

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    response = client.get(
        url,
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, dict)
    assert "items" in data
    assert "pagination" in data
    assert len(data["items"]) == 1
    assert data["items"][0]["id"] == sample_product.id
    assert data["items"][0]["name"] == sample_product.name


@pytest.mark.django_db
def test_get_product_success(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test getting a specific product."""
    client = Client()
    url = reverse("api-1:get_product", kwargs={"product_id": sample_product.id})

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    response = client.get(
        url,
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    data = response.json()
    assert data["id"] == sample_product.id
    assert data["name"] == sample_product.name
    assert data["team_id"] == str(sample_product.team_id)


@pytest.mark.django_db
def test_get_product_not_found(
    sample_access_token: AccessToken,  # noqa: F811
    sample_team_with_owner_member: Member,  # noqa: F811
):
    """Test getting non-existent product returns 404."""
    client = Client()
    url = reverse("api-1:get_product", kwargs={"product_id": "nonexistent"})

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_team_with_owner_member.team, sample_team_with_owner_member.user)

    response = client.get(
        url,
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 404


@pytest.mark.django_db
def test_update_product_success(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test successful product update."""
    client = Client()
    url = reverse("api-1:update_product", kwargs={"product_id": sample_product.id})

    payload = {"name": "Updated Product", "is_public": True}

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    response = client.put(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    data = response.json()
    assert data["name"] == "Updated Product"
    assert data["is_public"] is True

    # Verify update in database
    sample_product.refresh_from_db()
    assert sample_product.name == "Updated Product"
    assert sample_product.is_public is True


@pytest.mark.django_db
def test_delete_product_success(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test successful product deletion."""
    client = Client()
    url = reverse("api-1:delete_product", kwargs={"product_id": sample_product.id})

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    response = client.delete(
        url,
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 204

    # Verify deletion in database
    assert not Product.objects.filter(id=sample_product.id).exists()


# =============================================================================
# COMPONENT CRUD TESTS
# =============================================================================


@pytest.mark.django_db
def test_create_component_success(
    sample_team_with_owner_member: Member,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
    sample_billing_plan,  # noqa: F811
):
    """Test successful component creation."""
    client = Client()
    url = reverse("api-1:create_component")

    # Set up billing plan for the team
    team = sample_team_with_owner_member.team
    team.billing_plan = sample_billing_plan.key
    team.save()

    payload = {"name": "Test Component", "metadata": {"version": "1.0.0"}}

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_team_with_owner_member.team, sample_team_with_owner_member.user)

    response = client.post(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 201
    data = response.json()
    assert data["name"] == "Test Component"
    assert data["team_id"] == str(sample_team_with_owner_member.team.id)
    assert data["metadata"] == {"version": "1.0.0"}
    assert "sbom_count" in data
    assert "document_count" in data


@pytest.mark.django_db
def test_list_components(
    sample_component: Component,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test listing components for a team."""
    client = Client()
    url = reverse("api-1:list_components")

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_component.team, sample_component.team.members.first())

    response = client.get(
        url,
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, dict)
    assert "items" in data
    assert "pagination" in data
    assert len(data["items"]) == 1
    assert data["items"][0]["id"] == sample_component.id


@pytest.mark.django_db
def test_get_component_success(
    sample_component: Component,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test getting a specific component."""
    client = Client()
    url = reverse("api-1:get_component", kwargs={"component_id": sample_component.id})

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_component.team, sample_component.team.members.first())

    response = client.get(
        url,
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    data = response.json()
    assert data["id"] == sample_component.id
    assert data["name"] == sample_component.name

    # Nothing internal can be asked for in the query string.
    with_flag = client.get(url, {"return_instance": "true"}, **get_api_headers(sample_access_token))
    assert (with_flag.status_code, with_flag.json()) == (200, data)


@pytest.mark.django_db
def test_update_component_success(
    sample_component: Component,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test successful component update."""
    client = Client()
    url = reverse("api-1:update_component", kwargs={"component_id": sample_component.id})

    payload = {
        "name": "Updated Component",
        "visibility": "public",
        "is_global": False,
        "metadata": {"version": "2.0.0", "description": "Updated component"},
    }

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_component.team, sample_component.team.members.first())

    response = client.put(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    data = response.json()
    assert data["name"] == "Updated Component"
    assert data["visibility"] == "public"
    assert data["metadata"]["version"] == "2.0.0"


@pytest.mark.django_db
def test_delete_component_success(
    sample_component: Component,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test successful component deletion."""
    # Mock S3 operations
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.delete_object")

    client = Client()
    url = reverse("api-1:delete_component", kwargs={"component_id": sample_component.id})

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_component.team, sample_component.team.members.first())

    response = client.delete(
        url,
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 204

    # Verify deletion in database
    assert not Component.objects.filter(id=sample_component.id).exists()


# =============================================================================
# AUTHORIZATION TESTS
# =============================================================================


@pytest.mark.django_db
def test_crud_operations_require_authentication():
    """Test that create AND list operations require authentication (no anonymous enumeration)."""
    client = Client()

    create_urls = [
        reverse("api-1:create_product"),
        reverse("api-1:create_component"),
    ]

    for url in create_urls:
        response = client.post(url, json.dumps({"name": "test"}), content_type="application/json")
        assert response.status_code in [401, 403]  # Unauthorized or Forbidden

    list_urls = [
        reverse("api-1:list_products"),
        reverse("api-1:list_components"),
    ]

    for url in list_urls:
        # No header → 401
        response = client.get(url)
        assert response.status_code == 401, f"{url} must require authentication"
        # Invalid bearer token must not be silently downgraded to anonymous
        response = client.get(url, HTTP_AUTHORIZATION="Bearer not-a-real-token")
        assert response.status_code == 401, f"{url} must reject invalid bearer tokens"


@pytest.mark.django_db
def test_crud_operations_default_billing_plan_behavior(
    sample_access_token: AccessToken,  # noqa: F811
    sample_team_with_owner_member: Member,  # noqa: F811
):
    """Test that CRUD operations work with default (community) limits when no plan is set."""
    client = Client()

    # Create community plan to allow fallback
    BillingPlan.objects.create(
        key="community",
        name="Community",
        description="Default Plan",
        max_products=10,
        max_components=10,
    )

    # Set up authentication but no team session - API will fall back to user's first team
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])

    # Explicitly clear any team session data that might have been set up
    session = client.session
    session.pop("current_workspace", None)
    session.pop("user_workspaces", None)
    session.save()

    # Ensure team has no billing plan
    team = sample_team_with_owner_member.team
    team.billing_plan = None
    team.save()

    create_urls = [
        reverse("api-1:create_product"),
    ]

    payload = {"name": "Test Item"}

    # Test create operations - these should now SUCCEED with default community limits
    for url in create_urls:
        response = client.post(
            url,
            json.dumps(payload),
            content_type="application/json",
            **get_api_headers(sample_access_token),
        )
        assert response.status_code == 201


# =============================================================================
# ERROR HANDLING TESTS
# =============================================================================


@pytest.mark.django_db
def test_create_product_missing_required_fields(
    sample_team_with_owner_member: Member,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test product creation with missing required fields."""
    client = Client()
    url = reverse("api-1:create_product")

    payload = {}  # Missing name

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_team_with_owner_member.team, sample_team_with_owner_member.user)

    response = client.post(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 422  # Validation error


@pytest.mark.django_db
def test_update_nonexistent_item(
    sample_team_with_owner_member: Member,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test updating non-existent items returns 404."""
    client = Client()

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_team_with_owner_member.team, sample_team_with_owner_member.user)

    payload = {"name": "Updated Name", "is_public": False, "is_global": False}

    urls = [
        reverse("api-1:update_product", kwargs={"product_id": "nonexistent"}),
        reverse("api-1:update_component", kwargs={"component_id": "nonexistent"}),
    ]

    for url in urls:
        response = client.put(
            url,
            json.dumps(payload),
            content_type="application/json",
            **get_api_headers(sample_access_token),
        )
        assert response.status_code == 404


# =============================================================================
# PATCH ENDPOINT TESTS
# =============================================================================


@pytest.mark.django_db
def test_patch_product_partial_update(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test patching product with partial data."""
    client = Client()
    url = reverse("api-1:patch_product", kwargs={"product_id": sample_product.id})

    payload = {"name": "Patched Product"}

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    response = client.patch(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    data = response.json()
    assert data["name"] == "Patched Product"
    # Original is_public should remain unchanged
    assert data["is_public"] == sample_product.is_public


@pytest.mark.django_db
def test_patch_product_public_status_only(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test patching product with only public status."""
    client = Client()
    url = reverse("api-1:patch_product", kwargs={"product_id": sample_product.id})

    payload = {"is_public": True}

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    response = client.patch(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    data = response.json()
    assert data["is_public"] is True
    # Original name should remain unchanged
    assert data["name"] == sample_product.name


@pytest.mark.django_db
def test_patch_product_empty_body(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test patching product with empty body."""
    client = Client()
    url = reverse("api-1:patch_product", kwargs={"product_id": sample_product.id})

    payload = {}

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    response = client.patch(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    data = response.json()
    # Nothing should change
    assert data["name"] == sample_product.name
    assert data["is_public"] == sample_product.is_public


@pytest.mark.django_db
def test_patch_component_partial_update(
    sample_component: Component,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test patching component with partial data."""
    client = Client()
    url = reverse("api-1:patch_component", kwargs={"component_id": sample_component.id})

    payload = {"visibility": "public", "metadata": {"patched": True}}

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_component.team, sample_component.team.members.first())

    response = client.patch(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    data = response.json()
    assert data["visibility"] == "public"
    assert data["metadata"]["patched"] is True
    # Original name should remain unchanged
    assert data["name"] == sample_component.name


@pytest.mark.django_db
def test_patch_component_name_only(
    sample_component: Component,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test patching component with only name."""
    client = Client()
    url = reverse("api-1:patch_component", kwargs={"component_id": sample_component.id})

    payload = {"name": "Patched Component"}

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_component.team, sample_component.team.members.first())

    response = client.patch(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    data = response.json()
    assert data["name"] == "Patched Component"
    # Original fields should remain unchanged
    # Components use visibility, not is_public
    assert "visibility" in data
    assert data["visibility"] == sample_component.visibility
    assert data["metadata"] == sample_component.metadata


@pytest.mark.django_db
def test_patch_not_found(
    sample_team_with_owner_member: Member,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test patching non-existent entities."""
    client = Client()

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_team_with_owner_member.team, sample_team_with_owner_member.user)

    urls = [
        reverse("api-1:patch_product", kwargs={"product_id": "nonexistent"}),
        reverse("api-1:patch_component", kwargs={"component_id": "nonexistent"}),
    ]

    for url in urls:
        response = client.patch(
            url,
            json.dumps({"name": "Test"}),
            content_type="application/json",
            **get_api_headers(sample_access_token),
        )
        assert response.status_code == 404


@pytest.mark.django_db
def test_patch_unauthorized(
    sample_product: Product,  # noqa: F811
    sample_component: Component,  # noqa: F811
):
    """Test patching without proper authentication."""
    client = Client()
    # No authentication/session setup

    urls = [
        reverse("api-1:patch_product", kwargs={"product_id": sample_product.id}),
        reverse("api-1:patch_component", kwargs={"component_id": sample_component.id}),
    ]

    for url in urls:
        response = client.patch(
            url,
            json.dumps({"name": "Test"}),
            content_type="application/json",
        )
        assert response.status_code == 401


@pytest.mark.django_db
def test_patch_validation_errors(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test patching with invalid data."""
    client = Client()
    url = reverse("api-1:patch_product", kwargs={"product_id": sample_product.id})

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    # Test empty name
    payload = {"name": ""}
    response = client.patch(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )
    assert response.status_code == 422  # Validation error


@pytest.mark.django_db
def test_patch_component_empty_body(
    sample_component: Component,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test patching component with empty body should not change anything."""
    client = Client()
    url = reverse("api-1:patch_component", kwargs={"component_id": sample_component.id})

    payload = {}

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_component.team, sample_component.team.members.first())

    response = client.patch(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    data = response.json()
    # Nothing should change
    assert data["name"] == sample_component.name
    # Components use visibility, not is_public
    assert "visibility" in data
    assert data["visibility"] == sample_component.visibility
    assert data["metadata"] == sample_component.metadata


@pytest.mark.django_db
def test_update_component_duplicate_name_returns_duplicate_name_code(
    sample_component: Component,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Issue #953: PUT /components/{id} with a name that collides with an
    existing component in the same team must surface ``DUPLICATE_NAME``, not
    the generic ``INVALID_DATA`` that ``full_clean()``'s
    ``validate_unique()`` would otherwise produce."""
    client = Client()
    # Create a second component in the same team to collide with
    Component.objects.create(
        name="Existing Component",
        team=sample_component.team,
        component_type=sample_component.component_type,
    )

    url = reverse("api-1:update_component", kwargs={"component_id": sample_component.id})
    payload = {
        "name": "Existing Component",
        "visibility": "private",
        "is_global": False,
        "metadata": {},
    }

    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_component.team, sample_component.team.members.first())

    response = client.put(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 400
    body = response.json()
    assert body["error_code"] == "DUPLICATE_NAME"
    assert "already exists" in body["detail"].lower()


@pytest.mark.django_db
def test_patch_component_duplicate_name_returns_duplicate_name_code(
    sample_component: Component,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Issue #953: same invariant as the PUT case, but via PATCH (which goes
    through a separate handler with its own ``full_clean()`` call)."""
    client = Client()
    Component.objects.create(
        name="Other Component",
        team=sample_component.team,
        component_type=sample_component.component_type,
    )

    url = reverse("api-1:patch_component", kwargs={"component_id": sample_component.id})
    payload = {"name": "Other Component"}

    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_component.team, sample_component.team.members.first())

    response = client.patch(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 400
    body = response.json()
    assert body["error_code"] == "DUPLICATE_NAME"
    assert "already exists" in body["detail"].lower()


class TestValidationErrorResponseHelper:
    """Unit tests for the ``validation_error_response`` helper that drives
    issue #953's DUPLICATE_NAME / INVALID_DATA distinction."""

    @staticmethod
    def _unique_together_error(field: str, msg: str):
        """Build a ``ValidationError`` that mirrors what Django's
        ``validate_unique()`` actually raises — ``ValidationError(code=...)``
        nested inside an ``error_dict``. Plain ``ValidationError({field:
        [msg]})`` does NOT populate the ``code`` attribute, so unit tests
        that bypass real ``validate_unique`` MUST construct the nested
        error explicitly or they'll silently exercise the substring
        fallback rather than the code-based primary path."""
        from django.core.exceptions import ValidationError

        return ValidationError(
            {field: [ValidationError(msg, code="unique_together" if field == "__all__" else "unique")]}
        )

    def test_unique_violation_maps_to_duplicate_name(self):
        from sbomify.apps.core.services.validation_response import validation_error_response

        ve = self._unique_together_error("__all__", "Component with this Team and Name already exists.")
        status, body = validation_error_response(ve, "component")
        assert status == 400
        assert body["error_code"].value == "DUPLICATE_NAME"
        assert "already exists" in body["detail"].lower()
        assert "__all__" in body["errors"]

    def test_field_level_validation_error_keeps_invalid_data(self):
        from django.core.exceptions import ValidationError

        from sbomify.apps.core.services.validation_response import validation_error_response

        ve = ValidationError({"gating_mode": ["gating_mode can only be set when visibility is gated"]})
        status, body = validation_error_response(ve, "component")
        assert status == 400
        assert body["error_code"].value == "INVALID_DATA"
        assert body["detail"] == "Validation error"
        assert "gating_mode" in body["errors"]

    def test_all_key_without_unique_code_keeps_invalid_data(self):
        """Some non-uniqueness errors also land under ``__all__`` (custom
        model-level ``clean()`` rules that don't bind to a single field).
        The helper must NOT misclassify those as DUPLICATE_NAME — the
        ``code="unique"/"unique_together"`` is the disambiguator."""
        from django.core.exceptions import ValidationError

        from sbomify.apps.core.services.validation_response import validation_error_response

        # Plain string with no ``code`` set — represents a custom clean() rule.
        ve = ValidationError({"__all__": ["Mutually-exclusive fields A and B were both set."]})
        status, body = validation_error_response(ve, "component")
        assert status == 400
        assert body["error_code"].value == "INVALID_DATA"

    def test_already_exists_in_clean_rule_message_keeps_invalid_data(self):
        """R3 Copilot regression guard: ``ContactProfileContact.clean()``
        raises ``ValidationError("A security contact already exists in this
        profile. ...")`` to enforce a role-exclusivity rule, NOT name
        uniqueness. The previous substring-grep implementation would have
        misclassified this as ``DUPLICATE_NAME`` and told the API client
        "rename and retry" when the right fix is "demote the other
        security contact". Now we read ``ValidationError.code`` to
        disambiguate."""
        from django.core.exceptions import ValidationError

        from sbomify.apps.core.services.validation_response import validation_error_response

        # Mirrors the real raise in ``ContactProfileContact.clean()`` — a
        # plain-string ValidationError with NO unique code attached, even
        # though the prose contains "already exists".
        ve = ValidationError(
            {
                "__all__": [
                    ValidationError(
                        "A security contact already exists in this profile. "
                        "Each profile can have only one security/vulnerability reporting contact."
                    )
                ]
            }
        )
        status, body = validation_error_response(ve, "contact")
        assert status == 400
        assert body["error_code"].value == "INVALID_DATA", (
            f"misclassified non-uniqueness clean() rule as DUPLICATE_NAME: {body}"
        )

    def test_field_keyed_unique_violation_maps_to_duplicate_name(self):
        """Single-field ``unique=True`` constraints (as opposed to
        ``Meta.unique_together``) surface the validation error under the
        field name with ``code="unique"``. Pin both shapes so a future
        model adding ``unique=True`` to a slug/email keeps working."""
        from sbomify.apps.core.services.validation_response import validation_error_response

        ve = self._unique_together_error("name", "Component with this Name already exists.")
        status, body = validation_error_response(ve, "component")
        assert status == 400
        assert body["error_code"].value == "DUPLICATE_NAME"
        assert "already exists" in body["detail"].lower()
        assert "name" in body["errors"]

    def test_field_keyed_non_unique_error_keeps_invalid_data(self):
        """Symmetry-pin for the field-keyed branch: a field-level error
        whose code is NOT ``unique`` must stay on ``INVALID_DATA``."""
        from django.core.exceptions import ValidationError

        from sbomify.apps.core.services.validation_response import validation_error_response

        ve = ValidationError({"slug": ["Enter a valid slug consisting of letters, numbers, hyphens or underscores."]})
        status, body = validation_error_response(ve, "component")
        assert status == 400
        assert body["error_code"].value == "INVALID_DATA"

    def test_scope_label_overrides_default_team_wording(self):
        """``scope_label`` lets callers whose model isn't team-scoped
        produce an accurate duplicate detail. ContactEntity uses
        ``unique_together = ("profile", "name")``, so its handlers pass
        ``scope_label="contact profile"`` and the response should read
        "in this contact profile" — never "in this team"."""
        from sbomify.apps.core.services.validation_response import validation_error_response

        ve = self._unique_together_error("__all__", "Contact entity with this Profile and Name already exists.")
        status, body = validation_error_response(ve, "contact entity", scope_label="contact profile")
        assert status == 400
        assert body["error_code"].value == "DUPLICATE_NAME"
        assert "in this contact profile" in body["detail"]
        assert "team" not in body["detail"].lower()

    def test_dict_with_string_messages_and_no_code_is_invalid_data(self):
        """``ValidationError({"__all__": ["...already exists."]})`` (dict
        with plain string values) still populates ``error_dict``, but the
        inner errors carry ``code=None``. The R3 fix treats that as
        NOT-a-uniqueness violation — which is the correct strict reading:
        if the caller didn't wrap their string in
        ``ValidationError(msg, code="unique")``, there's no structured
        signal that it actually IS a uniqueness error. Real
        ``validate_unique()`` always sets the code, so production paths
        are unaffected; only synthetic ``ValidationError(dict_of_strings)``
        constructions land here, and INVALID_DATA is the safer default."""
        from django.core.exceptions import ValidationError

        from sbomify.apps.core.services.validation_response import validation_error_response

        ve = ValidationError({"__all__": ["Component with this Team and Name already exists."]})
        status, body = validation_error_response(ve, "component")
        assert status == 400
        assert body["error_code"].value == "INVALID_DATA"

    def test_plain_string_no_dict_falls_back_to_substring(self):
        """``ValidationError("...already exists.")`` (no dict, no code)
        is the ONLY shape that hits the substring fallback. Pin it so the
        fallback path doesn't silently disappear if someone refactors the
        helper — synthetic callers that rebuild a ValidationError from a
        DB exception's args still get the duplicate code mapped."""
        from django.core.exceptions import ValidationError

        from sbomify.apps.core.services.validation_response import validation_error_response

        ve = ValidationError("Component with this Team and Name already exists.")
        status, body = validation_error_response(ve, "component")
        assert status == 400
        # No error_dict on this shape → substring grep on message_dict.
        assert body["error_code"].value == "DUPLICATE_NAME"


# =============================================================================
# BUSINESS LOGIC TESTS (Moved from View Tests)
# =============================================================================


@pytest.mark.django_db
class TestDeleteOperationsAPI:
    """Test delete operations via API (migrated from view tests)."""

    def test_delete_product_api(
        self,
        sample_product: Product,
        sample_access_token: AccessToken,
    ):
        """Test product deletion via API."""
        client = Client()

        # Set up authentication and session
        assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
        setup_test_session(client, sample_product.team, sample_product.team.members.first())

        url = reverse("api-1:delete_product", kwargs={"product_id": sample_product.id})
        response = client.delete(
            url,
            **get_api_headers(sample_access_token),
        )

        assert response.status_code == 204

        # Verify product was deleted from database
        assert not Product.objects.filter(id=sample_product.id).exists()

    def test_delete_component_api(
        self,
        sample_component: Component,
        sample_access_token: AccessToken,
    ):
        """Test component deletion via API."""
        client = Client()

        # Set up authentication and session
        assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
        setup_test_session(client, sample_component.team, sample_component.team.members.first())

        url = reverse("api-1:delete_component", kwargs={"component_id": sample_component.id})
        response = client.delete(
            url,
            **get_api_headers(sample_access_token),
        )

        assert response.status_code == 204

        # Verify component was deleted from database
        assert not Component.objects.filter(id=sample_component.id).exists()

    def test_delete_nonexistent_items_api(
        self,
        sample_team_with_owner_member: Member,
        sample_access_token: AccessToken,
    ):
        """Test deleting non-existent items returns 404."""
        client = Client()

        # Set up authentication and session
        assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
        setup_test_session(client, sample_team_with_owner_member.team, sample_team_with_owner_member.user)

        # Test deleting non-existent product
        response = client.delete(
            reverse("api-1:delete_product", kwargs={"product_id": "nonexistent"}),
            **get_api_headers(sample_access_token),
        )
        assert response.status_code == 404

        # Test deleting non-existent component
        response = client.delete(
            reverse("api-1:delete_component", kwargs={"component_id": "nonexistent"}),
            **get_api_headers(sample_access_token),
        )
        assert response.status_code == 404


@pytest.mark.django_db
class TestDuplicateNamesAPI:
    """Test duplicate name validation at the API level."""

    def test_create_duplicate_product_name_api(
        self,
        sample_team_with_owner_member: Member,
        sample_access_token: AccessToken,
        sample_billing_plan: BillingPlan,
    ):
        """Test that creating a product with duplicate name fails via API."""
        client = Client()
        team = sample_team_with_owner_member.team
        team.billing_plan = sample_billing_plan.key
        team.save()

        # Set up authentication and session
        assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
        setup_test_session(client, team, sample_team_with_owner_member.user)

        # Create first product via API
        url = reverse("api-1:create_product")
        payload = {"name": "Duplicate Product"}

        response = client.post(
            url,
            json.dumps(payload),
            content_type="application/json",
            **get_api_headers(sample_access_token),
        )
        assert response.status_code == 201

        # Try to create second product with same name
        response = client.post(
            url,
            json.dumps(payload),
            content_type="application/json",
            **get_api_headers(sample_access_token),
        )
        assert response.status_code == 400
        assert "already exists" in response.json()["detail"]

        # Verify only one product exists
        assert Product.objects.filter(team=team, name="Duplicate Product").count() == 1

    def test_create_duplicate_component_name_api(
        self,
        sample_team_with_owner_member: Member,
        sample_access_token: AccessToken,
        sample_billing_plan: BillingPlan,
    ):
        """Test that creating a component with duplicate name fails via API."""
        client = Client()
        team = sample_team_with_owner_member.team
        team.billing_plan = sample_billing_plan.key
        team.save()

        # Set up authentication and session
        assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
        setup_test_session(client, team, sample_team_with_owner_member.user)

        # Create first component via API
        url = reverse("api-1:create_component")
        payload = {"name": "Duplicate Component", "metadata": {}}

        response = client.post(
            url,
            json.dumps(payload),
            content_type="application/json",
            **get_api_headers(sample_access_token),
        )
        assert response.status_code == 201

        # Try to create second component with same name
        response = client.post(
            url,
            json.dumps(payload),
            content_type="application/json",
            **get_api_headers(sample_access_token),
        )
        assert response.status_code == 400
        error_response = response.json()
        # Issue #953: full_clean() raises validate_unique() before the DB
        # IntegrityError ever fires, so the handler MUST surface
        # DUPLICATE_NAME directly rather than the generic INVALID_DATA.
        assert error_response["error_code"] == "DUPLICATE_NAME"
        assert "already exists" in error_response["detail"].lower()

        # Verify only one component exists
        assert Component.objects.filter(team=team, name="Duplicate Component").count() == 1


@pytest.mark.django_db
class TestBillingPlanLimitsAPI:
    """Test billing plan enforcement at the API level."""

    def _setup_team_with_plan(self, team: Member, plan_data: dict) -> BillingPlan:
        """Helper to set up team with billing plan."""
        if "description" not in plan_data:
            plan_data["description"] = f"Description for {plan_data.get('name', 'Plan')}"
        plan = BillingPlan.objects.create(**plan_data)
        team.billing_plan = plan.key
        team.save()
        return plan

    def test_product_creation_limits_api(
        self,
        sample_team_with_owner_member: Member,
        sample_access_token: AccessToken,
    ):
        """Test product creation limits via API."""
        client = Client()
        team = sample_team_with_owner_member.team

        # Set up limited billing plan
        plan = self._setup_team_with_plan(
            team,
            {
                "key": "limited_product_plan",
                "name": "Limited Product Plan",
                "max_products": 2,
                "max_components": 10,
            },
        )

        # Set up authentication and session
        assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
        setup_test_session(client, team, sample_team_with_owner_member.user)

        url = reverse("api-1:create_product")

        # Create up to limit
        for i in range(plan.max_products):
            payload = {"name": f"Product {i + 1}"}
            response = client.post(
                url,
                json.dumps(payload),
                content_type="application/json",
                **get_api_headers(sample_access_token),
            )
            assert response.status_code == 201

        # Try to exceed limit
        payload = {"name": "Over Limit Product"}
        response = client.post(
            url,
            json.dumps(payload),
            content_type="application/json",
            **get_api_headers(sample_access_token),
        )
        assert response.status_code == 403
        error_detail = response.json()["detail"]
        assert f"maximum {plan.max_products} products" in error_detail

    def test_component_creation_limits_api(
        self,
        sample_team_with_owner_member: Member,
        sample_access_token: AccessToken,
    ):
        """Test component creation limits via API."""
        client = Client()
        team = sample_team_with_owner_member.team

        # Set up limited billing plan
        plan = self._setup_team_with_plan(
            team,
            {
                "key": "limited_component_plan",
                "name": "Limited Component Plan",
                "max_products": 10,
                "max_components": 3,
            },
        )

        # Set up authentication and session
        assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
        setup_test_session(client, team, sample_team_with_owner_member.user)

        url = reverse("api-1:create_component")

        # Create up to limit
        for i in range(plan.max_components):
            payload = {"name": f"Component {i + 1}", "metadata": {}}
            response = client.post(
                url,
                json.dumps(payload),
                content_type="application/json",
                **get_api_headers(sample_access_token),
            )
            assert response.status_code == 201

        # Try to exceed limit
        payload = {"name": "Over Limit Component", "metadata": {}}
        response = client.post(
            url,
            json.dumps(payload),
            content_type="application/json",
            **get_api_headers(sample_access_token),
        )
        assert response.status_code == 403
        error_detail = response.json()["detail"]
        assert f"maximum {plan.max_components} components" in error_detail

    def test_unlimited_plan_allows_creation_api(
        self,
        sample_team_with_owner_member: Member,
        sample_access_token: AccessToken,
    ):
        """Test unlimited plan allows creation beyond default limits via API."""
        client = Client()
        team = sample_team_with_owner_member.team

        # Set up unlimited billing plan
        self._setup_team_with_plan(
            team, {"key": "unlimited", "name": "Unlimited Plan", "max_products": None, "max_components": None}
        )

        # Set up authentication and session
        assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
        setup_test_session(client, team, sample_team_with_owner_member.user)

        # Create multiple resources beyond typical limits
        for i in range(5):
            response = client.post(
                reverse("api-1:create_product"),
                json.dumps({"name": f"Product {i + 1}"}),
                content_type="application/json",
                **get_api_headers(sample_access_token),
            )
            assert response.status_code == 201

            response = client.post(
                reverse("api-1:create_component"),
                json.dumps({"name": f"Component {i + 1}", "metadata": {}}),
                content_type="application/json",
                **get_api_headers(sample_access_token),
            )
            assert response.status_code == 201

        assert Product.objects.filter(team=team).count() == 5
        assert Component.objects.filter(team=team).count() == 5

    def test_no_plan_blocks_creation_api(
        self,
        sample_team_with_owner_member: Member,
        sample_access_token: AccessToken,
    ):
        """Test resource creation fails when no billing plan exists via API."""
        client = Client()
        team = sample_team_with_owner_member.team

        # Remove billing plan
        team.billing_plan = None
        team.save()

        # Set up authentication and session
        assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
        setup_test_session(client, team, sample_team_with_owner_member.user)

        # Test product creation blocked
        response = client.post(
            reverse("api-1:create_product"),
            json.dumps({"name": "Test Product"}),
            content_type="application/json",
            **get_api_headers(sample_access_token),
        )
        assert response.status_code == 403
        assert "No active billing plan" in response.json()["detail"]

        # Test component creation blocked
        response = client.post(
            reverse("api-1:create_component"),
            json.dumps({"name": "Test Component", "metadata": {}}),
            content_type="application/json",
            **get_api_headers(sample_access_token),
        )
        assert response.status_code == 403
        assert "No active billing plan" in response.json()["detail"]


# =============================================================================
# PRODUCT IDENTIFIER CRUD TESTS
# =============================================================================


@pytest.mark.django_db
def test_create_product_identifier_success(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test successful product identifier creation."""
    client = Client()
    url = f"/api/v1/products/{sample_product.id}/identifiers"

    payload = {"identifier_type": "sku", "value": "SKU123456"}

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    response = client.post(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 201
    data = response.json()
    assert data["identifier_type"] == "sku"
    assert data["value"] == "SKU123456"
    assert "id" in data
    assert "created_at" in data

    # Verify identifier was created in database
    identifier = ProductIdentifier.objects.get(id=data["id"])
    assert identifier.identifier_type == "sku"
    assert identifier.value == "SKU123456"
    assert identifier.product_id == sample_product.id
    assert identifier.team_id == sample_product.team_id


@pytest.mark.django_db
def test_create_product_identifier_duplicate_value(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test creating duplicate identifier fails."""
    # Create initial identifier
    ProductIdentifier.objects.create(
        product=sample_product,
        team=sample_product.team,
        identifier_type="sku",
        value="SKU123456",
    )

    client = Client()
    url = f"/api/v1/products/{sample_product.id}/identifiers"

    payload = {"identifier_type": "sku", "value": "SKU123456"}

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    response = client.post(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 400
    assert "already exists" in response.json()["detail"]


@pytest.mark.django_db
def test_list_product_identifiers_authenticated(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test listing identifiers for authenticated users."""
    # Create test identifiers
    identifier1 = ProductIdentifier.objects.create(
        product=sample_product,
        team=sample_product.team,
        identifier_type="sku",
        value="SKU123456",
    )
    identifier2 = ProductIdentifier.objects.create(
        product=sample_product,
        team=sample_product.team,
        identifier_type="gtin_12",
        value="123456789012",
    )

    client = Client()
    url = f"/api/v1/products/{sample_product.id}/identifiers"

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    response = client.get(
        url,
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, dict)
    assert "items" in data
    assert "pagination" in data
    assert len(data["items"]) == 2

    # Check identifiers are in response
    identifier_ids = [item["id"] for item in data["items"]]
    assert identifier1.id in identifier_ids
    assert identifier2.id in identifier_ids


@pytest.mark.django_db
def test_list_product_identifiers_public_product(
    sample_team_with_owner_member: Member,  # noqa: F811
):
    """Test listing identifiers for public products without authentication."""
    # Create a public product
    product = Product.objects.create(
        name="Public Product",
        team=sample_team_with_owner_member.team,
        is_public=True,
    )

    # Create test identifier
    identifier = ProductIdentifier.objects.create(
        product=product,
        team=product.team,
        identifier_type="sku",
        value="PUBLIC-SKU-123",
    )

    client = Client()
    url = f"/api/v1/products/{product.id}/identifiers"

    response = client.get(url)

    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, dict)
    assert "items" in data
    assert "pagination" in data
    assert len(data["items"]) == 1
    assert data["items"][0]["id"] == identifier.id
    assert data["items"][0]["value"] == "PUBLIC-SKU-123"


@pytest.mark.django_db
def test_list_product_identifiers_private_product_no_auth(
    sample_team_with_owner_member: Member,  # noqa: F811
):
    """Test listing identifiers for private products requires authentication."""
    # Create a private product
    product = Product.objects.create(
        name="Private Product",
        team=sample_team_with_owner_member.team,
        is_public=False,
    )

    client = Client()
    url = f"/api/v1/products/{product.id}/identifiers"

    response = client.get(url)

    assert response.status_code == 403
    assert "Authentication required" in response.json()["detail"]


@pytest.mark.django_db
def test_update_product_identifier_success(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test successful product identifier update."""
    # Create test identifier
    identifier = ProductIdentifier.objects.create(
        product=sample_product,
        team=sample_product.team,
        identifier_type="sku",
        value="SKU123456",
    )

    client = Client()
    url = f"/api/v1/products/{sample_product.id}/identifiers/{identifier.id}"

    payload = {"identifier_type": "mpn", "value": "MPN789012"}

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    response = client.put(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    data = response.json()
    assert data["identifier_type"] == "mpn"
    assert data["value"] == "MPN789012"

    # Verify update in database
    identifier.refresh_from_db()
    assert identifier.identifier_type == "mpn"
    assert identifier.value == "MPN789012"


@pytest.mark.django_db
def test_delete_product_identifier_success(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test successful product identifier deletion."""
    # Create test identifier
    identifier = ProductIdentifier.objects.create(
        product=sample_product,
        team=sample_product.team,
        identifier_type="sku",
        value="SKU123456",
    )

    client = Client()
    url = f"/api/v1/products/{sample_product.id}/identifiers/{identifier.id}"

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    response = client.delete(
        url,
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 204

    # Verify deletion in database
    assert not ProductIdentifier.objects.filter(id=identifier.id).exists()


@pytest.mark.django_db
def test_bulk_update_product_identifiers_success(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test successful bulk update of product identifiers."""
    # Create existing identifiers
    identifier1 = ProductIdentifier.objects.create(
        product=sample_product,
        team=sample_product.team,
        identifier_type="sku",
        value="OLD-SKU",
    )
    identifier2 = ProductIdentifier.objects.create(
        product=sample_product,
        team=sample_product.team,
        identifier_type="mpn",
        value="OLD-MPN",
    )

    client = Client()
    url = f"/api/v1/products/{sample_product.id}/identifiers"

    payload = {
        "identifiers": [
            {"identifier_type": "sku", "value": "NEW-SKU-123"},
            {"identifier_type": "gtin_12", "value": "123456789012"},
            {"identifier_type": "asin", "value": "B08N5WRWNW"},
        ]
    }

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    response = client.put(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, list)
    assert len(data) == 3

    # Verify old identifiers are deleted
    assert not ProductIdentifier.objects.filter(id=identifier1.id).exists()
    assert not ProductIdentifier.objects.filter(id=identifier2.id).exists()

    # Verify new identifiers are created
    identifiers = ProductIdentifier.objects.filter(product=sample_product)
    assert identifiers.count() == 3

    values = list(identifiers.values_list("value", flat=True))
    assert "NEW-SKU-123" in values
    assert "123456789012" in values
    assert "B08N5WRWNW" in values


@pytest.mark.django_db
def test_product_identifier_permissions(
    sample_team_with_guest_member: Member,  # noqa: F811
):
    """Test that only owners and admins can manage product identifiers."""
    from sbomify.apps.access_tokens.models import AccessToken
    from sbomify.apps.access_tokens.utils import create_personal_access_token

    # Use the provided guest member
    guest_member = sample_team_with_guest_member

    # Create access token for the guest user
    guest_token_str = create_personal_access_token(guest_member.user)
    guest_access_token = AccessToken.objects.create(
        user=guest_member.user, encoded_token=guest_token_str, description="Guest Test API Token"
    )

    # Create product
    product = Product.objects.create(
        name="Test Product",
        team=guest_member.team,
    )

    client = Client()
    url = f"/api/v1/products/{product.id}/identifiers"

    payload = {"identifier_type": "sku", "value": "SKU123456"}

    # Test with guest user - should be forbidden due to role permissions
    assert client.login(username=guest_member.user.username, password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, guest_member.team, guest_member.user)

    response = client.post(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(guest_access_token),
    )

    assert response.status_code == 403
    error_detail = response.json()["detail"]
    # The wording differs by path (guest deny-check vs capability gate); the 403
    # is the contract, so accept either rather than couple the test to a sentence.
    assert "Guest members" in error_detail or "don't have permission" in error_detail

    # Clean up
    guest_access_token.delete()


@pytest.mark.django_db
def test_product_identifier_not_found(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test operations on non-existent identifiers."""
    client = Client()

    # Test update non-existent identifier
    url = f"/api/v1/products/{sample_product.id}/identifiers/nonexistent"
    payload = {"identifier_type": "sku", "value": "NEW-VALUE"}

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    response = client.put(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 404
    assert "not found" in response.json()["detail"]

    # Test delete non-existent identifier
    response = client.delete(
        url,
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 404
    assert "not found" in response.json()["detail"]


@pytest.mark.django_db(transaction=True)
def test_product_identifier_validation(
    sample_team_with_owner_member: Member,  # noqa: F811
):
    """Test validation of product identifier fields."""
    import uuid

    from django.db import IntegrityError, transaction

    from sbomify.apps.sboms.models import ProductIdentifier

    unique_suffix = str(uuid.uuid4())[:8]

    # Clean up any existing identifiers for this team to avoid conflicts
    ProductIdentifier.objects.filter(team=sample_team_with_owner_member.team).delete()

    product = Product.objects.create(
        name=f"Test Product {unique_suffix}",
        team=sample_team_with_owner_member.team,
    )

    # Test unique constraint within team
    identifier1 = ProductIdentifier.objects.create(
        product=product,
        team=sample_team_with_owner_member.team,
        identifier_type="sku",
        value=f"VALIDATION-SKU-{unique_suffix}",
    )

    # Creating another identifier with same type and value in same team should fail
    # Use separate atomic block for this test to handle the rollback
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            ProductIdentifier.objects.create(
                product=product,
                team=sample_team_with_owner_member.team,
                identifier_type="sku",
                value=f"VALIDATION-SKU-{unique_suffix}",
            )

    # But same value with different type should be allowed
    identifier2 = ProductIdentifier.objects.create(
        product=product,
        team=sample_team_with_owner_member.team,
        identifier_type="mpn",
        value=f"VALIDATION-MPN-{unique_suffix}",  # Use different value to avoid confusion
    )

    assert identifier1.id != identifier2.id


@pytest.mark.django_db
def test_product_with_identifiers_in_response(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test that product responses include identifiers."""
    # Create test identifiers
    identifier1 = ProductIdentifier.objects.create(
        product=sample_product,
        team=sample_product.team,
        identifier_type="sku",
        value="SKU123456",
    )
    identifier2 = ProductIdentifier.objects.create(
        product=sample_product,
        team=sample_product.team,
        identifier_type="gtin_12",
        value="123456789012",
    )

    client = Client()
    url = reverse("api-1:get_product", kwargs={"product_id": sample_product.id})

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    response = client.get(
        url,
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    data = response.json()
    assert "identifiers" in data
    assert isinstance(data["identifiers"], list)
    assert len(data["identifiers"]) == 2

    # Check identifiers data structure
    identifier_ids = [item["id"] for item in data["identifiers"]]
    assert identifier1.id in identifier_ids
    assert identifier2.id in identifier_ids

    # Check identifier fields
    for identifier_data in data["identifiers"]:
        assert "id" in identifier_data
        assert "identifier_type" in identifier_data
        assert "value" in identifier_data
        assert "created_at" in identifier_data


@pytest.mark.django_db
def test_product_identifier_billing_restrictions(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test that product identifiers are restricted to business and enterprise plans."""
    # Set product team to community plan
    sample_product.team.billing_plan = "community"
    sample_product.team.save()

    client = Client()
    url = f"/api/v1/products/{sample_product.id}/identifiers"

    payload = {"identifier_type": "sku", "value": "SKU123456"}

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    # Test create - should be forbidden for community plan
    response = client.post(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 403
    assert "business and enterprise plans" in response.json()["detail"]
    assert response.json()["error_code"] == "BILLING_LIMIT_EXCEEDED"

    # Create identifier directly for testing update/delete restrictions
    from sbomify.apps.sboms.models import ProductIdentifier

    identifier = ProductIdentifier.objects.create(
        product=sample_product,
        team=sample_product.team,
        identifier_type="sku",
        value="SKU123456",
    )

    # Test update - should be forbidden for community plan
    update_url = f"/api/v1/products/{sample_product.id}/identifiers/{identifier.id}"
    update_payload = {"identifier_type": "mpn", "value": "MPN789012"}

    response = client.put(
        update_url,
        json.dumps(update_payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 403
    assert "business and enterprise plans" in response.json()["detail"]

    # Test delete - should be forbidden for community plan
    response = client.delete(
        update_url,
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 403
    assert "business and enterprise plans" in response.json()["detail"]

    # Test bulk update - should be forbidden for community plan
    bulk_payload = {
        "identifiers": [
            {"identifier_type": "sku", "value": "NEW-SKU-123"},
            {"identifier_type": "gtin_12", "value": "123456789012"},
        ]
    }

    response = client.put(
        url,
        json.dumps(bulk_payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 403
    assert "business and enterprise plans" in response.json()["detail"]


@pytest.mark.django_db
def test_product_identifier_business_plan_allowed(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test that product identifiers work for business plan users."""
    # Set product team to business plan
    sample_product.team.billing_plan = "business"
    sample_product.team.save()

    client = Client()
    url = f"/api/v1/products/{sample_product.id}/identifiers"

    payload = {"identifier_type": "sku", "value": "SKU123456"}

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    # Test create - should work for business plan
    response = client.post(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 201
    assert response.json()["identifier_type"] == "sku"
    assert response.json()["value"] == "SKU123456"


@pytest.mark.django_db
def test_product_identifier_enterprise_plan_allowed(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test that product identifiers work for enterprise plan users."""
    # Set product team to enterprise plan
    sample_product.team.billing_plan = "enterprise"
    sample_product.team.save()

    client = Client()
    url = f"/api/v1/products/{sample_product.id}/identifiers"

    payload = {"identifier_type": "sku", "value": "SKU123456"}

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    # Test create - should work for enterprise plan
    response = client.post(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 201
    assert response.json()["identifier_type"] == "sku"
    assert response.json()["value"] == "SKU123456"


@pytest.mark.django_db
def test_product_identifier_billing_disabled(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
    mocker,  # noqa: F811
):
    """Test that product identifiers work when billing is disabled."""
    # Mock billing as disabled
    mocker.patch("sbomify.apps.core.apis.is_billing_enabled", return_value=False)

    # Set product team to community plan (should be ignored when billing is disabled)
    sample_product.team.billing_plan = "community"
    sample_product.team.save()

    client = Client()
    url = f"/api/v1/products/{sample_product.id}/identifiers"

    payload = {"identifier_type": "sku", "value": "SKU123456"}

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    # Test create - should work when billing is disabled
    response = client.post(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 201
    assert response.json()["identifier_type"] == "sku"
    assert response.json()["value"] == "SKU123456"


@pytest.mark.django_db
def test_product_identifier_public_access(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test that product identifiers are visible on public product pages."""
    # Set product to business plan and create some identifiers
    sample_product.team.billing_plan = "business"
    sample_product.team.save()

    # Make the product public
    sample_product.is_public = True
    sample_product.save()

    client = Client()

    # Set up authentication and session for creating identifiers
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    # Create a few identifiers
    url = f"/api/v1/products/{sample_product.id}/identifiers"

    identifiers_data = [
        {"identifier_type": "sku", "value": "SKU-PUBLIC-123"},
        {"identifier_type": "gtin_13", "value": "1234567890123"},
        {"identifier_type": "mpn", "value": "MPN-ABC-456"},
    ]

    for payload in identifiers_data:
        response = client.post(
            url,
            json.dumps(payload),
            content_type="application/json",
            **get_api_headers(sample_access_token),
        )
        assert response.status_code == 201

    # Now test public access (without authentication)
    client.logout()

    # Test that unauthenticated users can view identifiers for public products
    response = client.get(url)

    assert response.status_code == 200
    response_data = response.json()
    assert "items" in response_data
    assert "pagination" in response_data
    assert len(response_data["items"]) == 3

    # Verify the identifiers are returned correctly
    identifier_values = [item["value"] for item in response_data["items"]]
    assert "SKU-PUBLIC-123" in identifier_values
    assert "1234567890123" in identifier_values
    assert "MPN-ABC-456" in identifier_values

    # Verify all expected fields are present
    for identifier in response_data["items"]:
        assert "id" in identifier
        assert "identifier_type" in identifier
        assert "value" in identifier
        assert "created_at" in identifier


@pytest.mark.django_db
def test_product_identifier_private_access_denied(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test that identifiers for private products are not accessible without permissions."""
    from sbomify.apps.teams.models import Member, Workspace

    # Set product team to business plan to allow identifiers
    sample_product.team.billing_plan = "business"
    sample_product.team.save()

    # Make product private
    sample_product.is_public = False
    sample_product.save()

    # Create a test identifier
    ProductIdentifier.objects.create(
        product=sample_product,
        team=sample_product.team,
        identifier_type="sku",
        value="PRIVATE-SKU-123",
    )

    client = Client()
    url = f"/api/v1/products/{sample_product.id}/identifiers"

    # Test without authentication - should be forbidden
    response = client.get(url)
    assert response.status_code == 403
    assert "Authentication required" in response.json()["detail"]

    # Test with authentication but as a user from different team
    different_user = User.objects.create_user(
        username="different_user",
        email="different@example.com",
        password=os.environ["DJANGO_TEST_PASSWORD"],
    )

    # Create a different team for this user
    different_team = Workspace.objects.create(name="Different Team", billing_plan="business")
    Member.objects.create(user=different_user, team=different_team, role="owner")

    assert client.login(username="different_user", password=os.environ["DJANGO_TEST_PASSWORD"])

    # Set up session for the different user with their own team
    from sbomify.apps.sboms.tests.test_views import setup_test_session

    setup_test_session(client, different_team, different_user)

    response = client.get(url)

    assert response.status_code == 403
    assert "Access denied" in response.json()["detail"]


# =============================================================================
# PRODUCT LINK CRUD TESTS
# =============================================================================


@pytest.mark.django_db
def test_create_product_link_success(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test successful product link creation."""
    client = Client()
    url = f"/api/v1/products/{sample_product.id}/links"

    payload = {
        "link_type": "website",
        "title": "Official Website",
        "url": "https://example.com",
        "description": "The official company website",
    }

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    response = client.post(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 201
    data = response.json()
    assert data["link_type"] == "website"
    assert data["title"] == "Official Website"
    assert data["url"] == "https://example.com"
    assert data["description"] == "The official company website"
    assert "id" in data
    assert "created_at" in data

    # Verify link was created in database
    link = ProductLink.objects.get(id=data["id"])
    assert link.link_type == "website"
    assert link.title == "Official Website"
    assert link.url == "https://example.com"
    assert link.description == "The official company website"
    assert link.product_id == sample_product.id
    assert link.team_id == sample_product.team_id


@pytest.mark.django_db
def test_create_product_link_duplicate_url_allowed(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test creating duplicate link is allowed (multiple links to same target supported)."""
    # Create initial link
    ProductLink.objects.create(
        product=sample_product,
        team=sample_product.team,
        link_type="website",
        title="Official Website",
        url="https://example.com",
        description="Test description",
    )

    client = Client()
    url = f"/api/v1/products/{sample_product.id}/links"

    payload = {
        "link_type": "website",
        "title": "Another Website",
        "url": "https://example.com",
        "description": "Another description",
    }

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    response = client.post(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    # Duplicate links are now allowed
    assert response.status_code == 201
    data = response.json()
    assert data["title"] == "Another Website"


@pytest.mark.django_db
def test_list_product_links_authenticated(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test listing links for authenticated users."""
    # Create test links
    link1 = ProductLink.objects.create(
        product=sample_product,
        team=sample_product.team,
        link_type="website",
        title="Official Website",
        url="https://example.com",
        description="Company website",
    )
    link2 = ProductLink.objects.create(
        product=sample_product,
        team=sample_product.team,
        link_type="support",
        title="Support Portal",
        url="https://support.example.com",
        description="Get help and support",
    )

    client = Client()
    url = f"/api/v1/products/{sample_product.id}/links"

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    response = client.get(
        url,
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, dict)
    assert "items" in data
    assert "pagination" in data
    assert len(data["items"]) == 2

    # Check links are in response
    link_ids = [item["id"] for item in data["items"]]
    assert link1.id in link_ids
    assert link2.id in link_ids


@pytest.mark.django_db
def test_list_product_links_public_product(
    sample_team_with_owner_member: Member,  # noqa: F811
):
    """Test listing links for public products without authentication."""
    # Create a public product
    product = Product.objects.create(
        name="Public Product",
        team=sample_team_with_owner_member.team,
        is_public=True,
    )

    # Create test link
    link = ProductLink.objects.create(
        product=product,
        team=product.team,
        link_type="website",
        title="Public Website",
        url="https://public.example.com",
        description="Public website",
    )

    client = Client()
    url = f"/api/v1/products/{product.id}/links"

    response = client.get(url)

    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, dict)
    assert "items" in data
    assert "pagination" in data
    assert len(data["items"]) == 1
    assert data["items"][0]["id"] == link.id
    assert data["items"][0]["title"] == "Public Website"
    assert data["items"][0]["url"] == "https://public.example.com"


@pytest.mark.django_db
def test_list_product_links_private_product_no_auth(
    sample_team_with_owner_member: Member,  # noqa: F811
):
    """Test listing links for private products requires authentication."""
    # Create a private product
    product = Product.objects.create(
        name="Private Product",
        team=sample_team_with_owner_member.team,
        is_public=False,
    )

    client = Client()
    url = f"/api/v1/products/{product.id}/links"

    response = client.get(url)

    assert response.status_code == 403
    assert "Authentication required" in response.json()["detail"]


@pytest.mark.django_db
def test_update_product_link_success(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test successful product link update."""
    # Create test link
    link = ProductLink.objects.create(
        product=sample_product,
        team=sample_product.team,
        link_type="website",
        title="Old Website",
        url="https://old.example.com",
        description="Old description",
    )

    client = Client()
    url = f"/api/v1/products/{sample_product.id}/links/{link.id}"

    payload = {
        "link_type": "support",
        "title": "New Support Portal",
        "url": "https://support.example.com",
        "description": "Updated support portal",
    }

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    response = client.put(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    data = response.json()
    assert data["link_type"] == "support"
    assert data["title"] == "New Support Portal"
    assert data["url"] == "https://support.example.com"
    assert data["description"] == "Updated support portal"

    # Verify update in database
    link.refresh_from_db()
    assert link.link_type == "support"
    assert link.title == "New Support Portal"
    assert link.url == "https://support.example.com"
    assert link.description == "Updated support portal"


@pytest.mark.django_db
def test_delete_product_link_success(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test successful product link deletion."""
    # Create test link
    link = ProductLink.objects.create(
        product=sample_product,
        team=sample_product.team,
        link_type="website",
        title="Website to Delete",
        url="https://delete.example.com",
        description="This will be deleted",
    )

    client = Client()
    url = f"/api/v1/products/{sample_product.id}/links/{link.id}"

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    response = client.delete(
        url,
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 204

    # Verify deletion in database
    assert not ProductLink.objects.filter(id=link.id).exists()


@pytest.mark.django_db
def test_bulk_update_product_links_success(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test successful bulk update of product links."""
    # Create existing links
    link1 = ProductLink.objects.create(
        product=sample_product,
        team=sample_product.team,
        link_type="website",
        title="Old Website",
        url="https://old.example.com",
        description="Old website",
    )
    link2 = ProductLink.objects.create(
        product=sample_product,
        team=sample_product.team,
        link_type="support",
        title="Old Support",
        url="https://oldsupport.example.com",
        description="Old support",
    )

    client = Client()
    url = f"/api/v1/products/{sample_product.id}/links"

    payload = {
        "links": [
            {
                "link_type": "website",
                "title": "New Official Website",
                "url": "https://new.example.com",
                "description": "Our new website",
            },
            {
                "link_type": "documentation",
                "title": "Documentation",
                "url": "https://docs.example.com",
                "description": "Product documentation",
            },
            {
                "link_type": "repository",
                "title": "Source Code",
                "url": "https://github.com/example/product",
                "description": "Open source repository",
            },
        ]
    }

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    response = client.put(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, list)
    assert len(data) == 3

    # Verify old links are deleted
    assert not ProductLink.objects.filter(id=link1.id).exists()
    assert not ProductLink.objects.filter(id=link2.id).exists()

    # Verify new links are created
    links = ProductLink.objects.filter(product=sample_product)
    assert links.count() == 3

    titles = list(links.values_list("title", flat=True))
    assert "New Official Website" in titles
    assert "Documentation" in titles
    assert "Source Code" in titles


@pytest.mark.django_db
def test_product_link_permissions(
    sample_team_with_guest_member: Member,  # noqa: F811
):
    """Test that only owners and admins can manage product links."""
    from sbomify.apps.access_tokens.models import AccessToken
    from sbomify.apps.access_tokens.utils import create_personal_access_token

    # Use the provided guest member
    guest_member = sample_team_with_guest_member

    # Create access token for the guest user
    guest_token_str = create_personal_access_token(guest_member.user)
    guest_access_token = AccessToken.objects.create(
        user=guest_member.user, encoded_token=guest_token_str, description="Guest Test API Token"
    )

    # Create product
    product = Product.objects.create(
        name="Test Product",
        team=guest_member.team,
    )

    client = Client()
    url = f"/api/v1/products/{product.id}/links"

    payload = {
        "link_type": "website",
        "title": "Test Website",
        "url": "https://test.example.com",
        "description": "Test description",
    }

    # Test with guest user - should be forbidden due to role permissions
    assert client.login(username=guest_member.user.username, password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, guest_member.team, guest_member.user)

    response = client.post(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(guest_access_token),
    )

    assert response.status_code == 403
    error_detail = response.json()["detail"]
    # The wording differs by path (guest deny-check vs capability gate); the 403
    # is the contract, so accept either rather than couple the test to a sentence.
    assert "Guest members" in error_detail or "don't have permission" in error_detail

    # Clean up
    guest_access_token.delete()


@pytest.mark.django_db
def test_product_link_not_found(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test operations on non-existent links."""
    client = Client()

    # Test update non-existent link
    url = f"/api/v1/products/{sample_product.id}/links/nonexistent"
    payload = {
        "link_type": "website",
        "title": "Updated Title",
        "url": "https://new.example.com",
        "description": "Updated description",
    }

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    response = client.put(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 404
    assert "not found" in response.json()["detail"]

    # Test delete non-existent link
    response = client.delete(
        url,
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 404
    assert "not found" in response.json()["detail"]


@pytest.mark.django_db(transaction=True)
def test_product_link_allows_duplicates(
    sample_team_with_owner_member: Member,  # noqa: F811
):
    """Test that duplicate links (same type and URL) are allowed for the same product."""
    import uuid

    unique_suffix = str(uuid.uuid4())[:8]

    product = Product.objects.create(
        name=f"Test Product {unique_suffix}",
        team=sample_team_with_owner_member.team,
    )

    # Create first link
    link1 = ProductLink.objects.create(
        product=product,
        team=sample_team_with_owner_member.team,
        link_type="website",
        title="Website",
        url=f"https://unique-{unique_suffix}.example.com",
        description="First link",
    )

    # Creating another link with same type and URL for same product should succeed
    # (duplicate links are allowed to support multiple links to the same target)
    link2 = ProductLink.objects.create(
        product=product,
        team=sample_team_with_owner_member.team,
        link_type="website",
        title="Another Website",
        url=f"https://unique-{unique_suffix}.example.com",
        description="Duplicate URL - allowed",
    )

    assert link1.id != link2.id
    assert link1.url == link2.url
    assert link1.link_type == link2.link_type

    # Different type with different URL should also work
    link3 = ProductLink.objects.create(
        product=product,
        team=sample_team_with_owner_member.team,
        link_type="support",
        title="Support",
        url="https://different.example.com",
        description="Different URL",
    )

    assert link3.id not in [link1.id, link2.id]


@pytest.mark.django_db(transaction=True)
def test_product_link_allows_duplicate_across_products(
    sample_team_with_owner_member: Member,  # noqa: F811
):
    """Test that links can be duplicated across different products in the same team."""
    import uuid

    unique_suffix = str(uuid.uuid4())[:8]
    team = sample_team_with_owner_member.team

    product1 = Product.objects.create(name=f"Product 1 {unique_suffix}", team=team)
    product2 = Product.objects.create(name=f"Product 2 {unique_suffix}", team=team)

    link_type = "website"
    url = f"https://example-{unique_suffix}.com"

    link1 = ProductLink.objects.create(product=product1, team=team, link_type=link_type, title="Main Website", url=url)

    # This should succeed now (previously failed)
    link2 = ProductLink.objects.create(product=product2, team=team, link_type=link_type, title="Main Website", url=url)

    assert link1.id != link2.id


@pytest.mark.django_db
def test_product_with_links_in_response(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test that product responses include links."""
    # Create test links
    link1 = ProductLink.objects.create(
        product=sample_product,
        team=sample_product.team,
        link_type="website",
        title="Official Website",
        url="https://example.com",
        description="Company website",
    )
    link2 = ProductLink.objects.create(
        product=sample_product,
        team=sample_product.team,
        link_type="support",
        title="Support Portal",
        url="https://support.example.com",
        description="Get help",
    )

    client = Client()
    url = reverse("api-1:get_product", kwargs={"product_id": sample_product.id})

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    response = client.get(
        url,
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    data = response.json()
    assert "links" in data
    assert isinstance(data["links"], list)
    assert len(data["links"]) == 2

    # Check links data structure
    link_ids = [item["id"] for item in data["links"]]
    assert link1.id in link_ids
    assert link2.id in link_ids

    # Check link fields
    for link_data in data["links"]:
        assert "id" in link_data
        assert "link_type" in link_data
        assert "title" in link_data
        assert "url" in link_data
        assert "description" in link_data
        assert "created_at" in link_data


@pytest.mark.django_db
def test_product_link_no_billing_restrictions(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test that product links are available regardless of billing plan."""
    # Set product team to community plan
    sample_product.team.billing_plan = "community"
    sample_product.team.save()

    client = Client()
    url = f"/api/v1/products/{sample_product.id}/links"

    payload = {
        "link_type": "website",
        "title": "Community Website",
        "url": "https://community.example.com",
        "description": "Available on community plan",
    }

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    # Test create - should succeed even on community plan
    response = client.post(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 201
    data = response.json()
    assert data["title"] == "Community Website"

    # Test update - should also succeed
    link_id = data["id"]
    update_payload = {
        "link_type": "support",
        "title": "Community Support",
        "url": "https://support.community.example.com",
        "description": "Support for community users",
    }

    response = client.put(
        f"{url}/{link_id}",
        json.dumps(update_payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    assert response.json()["title"] == "Community Support"

    # Test delete - should also succeed
    response = client.delete(
        f"{url}/{link_id}",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 204


# =============================================================================
# PRODUCT LIFECYCLE EVENT TESTS
# =============================================================================


@pytest.mark.django_db
def test_product_lifecycle_events_in_response(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test that product response includes lifecycle event fields."""
    client = Client()
    url = f"/api/v1/products/{sample_product.id}"

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    response = client.get(
        url,
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    data = response.json()

    # Verify lifecycle fields exist and are null by default
    assert "release_date" in data
    assert "end_of_support" in data
    assert "end_of_life" in data
    assert data["release_date"] is None
    assert data["end_of_support"] is None
    assert data["end_of_life"] is None


@pytest.mark.django_db
def test_update_product_lifecycle_events(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test updating product with lifecycle event fields."""
    client = Client()
    url = f"/api/v1/products/{sample_product.id}"

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    payload = {
        "name": sample_product.name,
        "description": sample_product.description,
        "is_public": sample_product.is_public,
        "release_date": "2024-01-15",
        "end_of_support": "2025-06-30",
        "end_of_life": "2026-12-31",
    }

    response = client.put(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    data = response.json()

    assert data["release_date"] == "2024-01-15"
    assert data["end_of_support"] == "2025-06-30"
    assert data["end_of_life"] == "2026-12-31"

    # Verify in database
    sample_product.refresh_from_db()
    assert str(sample_product.release_date) == "2024-01-15"
    assert str(sample_product.end_of_support) == "2025-06-30"
    assert str(sample_product.end_of_life) == "2026-12-31"


@pytest.mark.django_db
def test_patch_product_lifecycle_events(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test partially updating product with lifecycle event fields."""
    client = Client()
    url = f"/api/v1/products/{sample_product.id}"

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    # Patch only release_date
    payload = {"release_date": "2024-03-01"}

    response = client.patch(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    data = response.json()

    assert data["release_date"] == "2024-03-01"
    assert data["end_of_support"] is None
    assert data["end_of_life"] is None

    # Patch end_of_support and end_of_life
    payload = {
        "end_of_support": "2025-12-31",
        "end_of_life": "2027-06-30",
    }

    response = client.patch(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    data = response.json()

    assert data["release_date"] == "2024-03-01"
    assert data["end_of_support"] == "2025-12-31"
    assert data["end_of_life"] == "2027-06-30"


@pytest.mark.django_db
@pytest.mark.parametrize("method", ["put", "patch"])
def test_a_product_edit_reads_the_dates_an_edit_committed_after_it_loaded(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
    mocker: MockerFixture,
    method: str,
):
    """Saving the copy it loaded put the other edit's date back on the column, while the
    events kept it, so the next lifecycle write brought the other date back."""
    from datetime import date, datetime, timezone

    from django.db import transaction

    from sbomify.apps.core import apis
    from sbomify.apps.core.services.cle import create_cle_event, set_product_dates

    with transaction.atomic():
        assert set_product_dates(sample_product, {"end_of_support": date(2025, 1, 1)}).ok
    can = apis.can
    landed: list[bool] = []

    def another_edit_lands_first(*args, **kwargs):
        if not landed:
            landed.append(True)
            with transaction.atomic():
                assert set_product_dates(
                    Product.objects.get(pk=sample_product.pk), {"end_of_support": date(2026, 1, 1)}
                ).ok
        return can(*args, **kwargs)

    mocker.patch.object(apis, "can", side_effect=another_edit_lands_first)
    client = Client()
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())
    payload = {"end_of_support": "2025-01-01"}
    if method == "put":
        payload |= {"name": sample_product.name, "description": "", "is_public": sample_product.is_public}

    response = getattr(client, method)(
        f"/api/v1/products/{sample_product.id}",
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    assert create_cle_event(
        sample_product, "endOfLife", datetime(2030, 1, 1, tzinfo=timezone.utc), versions=[{"range": "vers:generic/*"}]
    ).ok
    sample_product.refresh_from_db()
    assert sample_product.end_of_support == date(2025, 1, 1)


@pytest.mark.django_db
@pytest.mark.parametrize("method", ["patch", "put"])
def test_a_date_only_in_the_column_survives_an_edit_of_another(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
    method: str,
):
    """A product dated before its dates were events keeps them only in the column, and
    rebuilding the columns from the events after another date's edit cleared them."""
    from datetime import date

    Product.objects.filter(pk=sample_product.pk).update(end_of_support=date(2027, 1, 1), end_of_life=date(2028, 1, 1))
    client = Client()
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())
    payload = {"release_date": "2024-03-01"}
    if method == "put":
        # PUT resends the unchanged dates, which skipped the write that would record them.
        payload |= {
            "name": sample_product.name,
            "description": "",
            "is_public": sample_product.is_public,
            "end_of_support": "2027-01-01",
            "end_of_life": "2028-01-01",
        }

    response = getattr(client, method)(
        f"/api/v1/products/{sample_product.id}",
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    assert (response.json()["end_of_support"], response.json()["end_of_life"]) == ("2027-01-01", "2028-01-01")
    sample_product.refresh_from_db()
    assert (sample_product.end_of_support, sample_product.end_of_life) == (date(2027, 1, 1), date(2028, 1, 1))
    # Kept, not turned into events: releases inheriting them is a separate decision.
    dated = ProductCLEEvent.objects.filter(product=sample_product, event_type__in=["endOfSupport", "endOfLife"])
    assert not dated.exists()


@pytest.mark.django_db
def test_a_put_that_omits_the_dates_leaves_the_lifecycle_alone(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """PUT read a date the client left out as a null, and withdrew its published
    events: renaming a product from an older client erased its lifecycle history."""
    from datetime import date

    from django.db import transaction

    from sbomify.apps.core.services.cle import set_product_dates

    dates = {"release_date": date(2024, 1, 15), "end_of_support": date(2025, 6, 30), "end_of_life": date(2026, 12, 31)}
    with transaction.atomic():
        assert set_product_dates(sample_product, dates).ok
    events = ProductCLEEvent.objects.filter(product=sample_product).count()
    client = Client()
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    response = client.put(
        f"/api/v1/products/{sample_product.id}",
        json.dumps({"name": "Renamed", "is_public": sample_product.is_public}),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    assert ProductCLEEvent.objects.filter(product=sample_product).count() == events
    sample_product.refresh_from_db()
    assert sample_product.name == "Renamed"
    assert {field: getattr(sample_product, field) for field in dates} == dates


@pytest.mark.django_db
def test_a_put_with_a_null_date_clears_it_and_no_other(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """A null the client sent is still the client clearing that date."""
    from datetime import date

    from django.db import transaction

    from sbomify.apps.core.services.cle import set_product_dates

    with transaction.atomic():
        assert set_product_dates(
            sample_product, {"end_of_support": date(2025, 6, 30), "end_of_life": date(2026, 12, 31)}
        ).ok
    client = Client()
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    response = client.put(
        f"/api/v1/products/{sample_product.id}",
        json.dumps({"name": sample_product.name, "is_public": sample_product.is_public, "end_of_support": None}),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    assert (response.json()["end_of_support"], response.json()["end_of_life"]) == (None, "2026-12-31")
    sample_product.refresh_from_db()
    assert (sample_product.end_of_support, sample_product.end_of_life) == (None, date(2026, 12, 31))
    assert ProductCLEEvent.objects.filter(product=sample_product, event_type="withdrawn").count() == 1


@pytest.mark.django_db
def test_repeating_an_end_of_support_a_longer_policy_outlasts_records_it_once(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Under a named policy that ends later the column never shows the date sent, so
    every identical request appended the same event to the published lifecycle."""
    from datetime import date, datetime, timezone

    from sbomify.apps.core.services.cle import create_cle_event, create_support_definition

    assert create_support_definition(sample_product, "lts", "Long term support").ok
    assert create_cle_event(
        sample_product,
        "endOfSupport",
        datetime(2030, 1, 1, tzinfo=timezone.utc),
        versions=[{"range": "vers:generic/*"}],
        support_id="lts",
    ).ok
    client = Client()
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    def recorded_after_sending(day: str) -> list[date]:
        response = client.patch(
            f"/api/v1/products/{sample_product.id}",
            json.dumps({"end_of_support": day}),
            content_type="application/json",
            **get_api_headers(sample_access_token),
        )
        assert response.status_code == 200
        assert response.json()["end_of_support"] == "2030-01-01"
        unnamed = ProductCLEEvent.objects.filter(product=sample_product, event_type="endOfSupport", support_id="")
        return [event.effective.date() for event in unnamed.order_by("event_id")]

    assert recorded_after_sending("2026-01-01") == [date(2026, 1, 1)]
    assert recorded_after_sending("2026-01-01") == [date(2026, 1, 1)]
    # A correction is a new statement, and so is going back on it.
    assert recorded_after_sending("2027-01-01") == [date(2026, 1, 1), date(2027, 1, 1)]
    assert recorded_after_sending("2026-01-01") == [date(2026, 1, 1), date(2027, 1, 1), date(2026, 1, 1)]


@pytest.mark.django_db
def test_product_lifecycle_events_clear_values(
    sample_product: Product,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test clearing lifecycle event fields by setting them to null."""
    # First set values in the database
    from datetime import date

    sample_product.release_date = date(2024, 1, 15)
    sample_product.end_of_support = date(2025, 6, 30)
    sample_product.end_of_life = date(2026, 12, 31)
    sample_product.save()

    client = Client()
    url = f"/api/v1/products/{sample_product.id}"

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    # Verify initial values
    response = client.get(url, **get_api_headers(sample_access_token))
    assert response.status_code == 200
    data = response.json()
    assert data["release_date"] == "2024-01-15"

    # Clear values using PATCH with null
    payload = {
        "release_date": None,
        "end_of_support": None,
        "end_of_life": None,
    }

    response = client.patch(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    data = response.json()

    assert data["release_date"] is None
    assert data["end_of_support"] is None
    assert data["end_of_life"] is None

    # Verify in database
    sample_product.refresh_from_db()
    assert sample_product.release_date is None
    assert sample_product.end_of_support is None
    assert sample_product.end_of_life is None


@pytest.mark.django_db
def test_create_component_assigns_default_profile(
    sample_team_with_owner_member: Member,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
    sample_billing_plan,  # noqa: F811
):
    """Test that creating a component automatically assigns the default contact profile."""
    client = Client()
    url = reverse("api-1:create_component")

    # Set up billing plan for the team
    team = sample_team_with_owner_member.team
    team.billing_plan = sample_billing_plan.key
    team.save()

    # Create a default contact profile
    ContactProfile.objects.create(team=team, name="Security Team", is_default=True)

    payload = {"name": "Component With Default Profile", "metadata": {"version": "1.0.0"}}

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_team_with_owner_member.team, sample_team_with_owner_member.user)

    response = client.post(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 201
    data = response.json()

    # Verify component was created in database with profile assigned
    component = Component.objects.get(id=data["id"])
    assert component.contact_profile is not None
    assert component.contact_profile.name == "Security Team"
    assert component.contact_profile.is_default is True


@pytest.mark.django_db
def test_create_component_no_default_profile(
    sample_team_with_owner_member: Member,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
    sample_billing_plan,  # noqa: F811
):
    """Test that creating a component works when no default contact profile exists."""
    client = Client()
    url = reverse("api-1:create_component")

    # Set up billing plan for the team
    team = sample_team_with_owner_member.team
    team.billing_plan = sample_billing_plan.key
    team.save()

    # Ensure no default profile exists
    ContactProfile.objects.filter(team=team, is_default=True).delete()

    payload = {"name": "Component Without Profile", "metadata": {"version": "1.0.0"}}

    # Set up authentication and session
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, sample_team_with_owner_member.team, sample_team_with_owner_member.user)

    response = client.post(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 201
    data = response.json()

    # Verify component was created in database with NO profile assigned
    component = Component.objects.get(id=data["id"])
    assert component.contact_profile is None


# =============================================================================
# #468 — owner-only delete: admins are forbidden from destroying resources
# =============================================================================


@pytest.mark.django_db
def test_delete_product_admin_allowed(sample_team_with_owner_member: Member):  # noqa: F811
    """Deleting a product is the DELETE tier (owner + admin)."""
    team = sample_team_with_owner_member.team
    product = Product.objects.create(name="admin-del-product", team=team)
    admin = User.objects.create_user(username="admin-del-product-user", password="x")
    Member.objects.create(user=admin, team=team, role="admin")

    client = Client()
    client.force_login(admin)
    response = client.delete(reverse("api-1:delete_product", kwargs={"product_id": product.id}))

    assert response.status_code == 204
    assert not Product.objects.filter(id=product.id).exists()


@pytest.mark.django_db
def test_delete_component_admin_allowed(sample_team_with_owner_member: Member):  # noqa: F811
    """Deleting a component is the DELETE tier (owner + admin)."""
    team = sample_team_with_owner_member.team
    component = Component.objects.create(name="admin-del-comp", team=team)
    admin = User.objects.create_user(username="admin-del-comp-user", password="x")
    Member.objects.create(user=admin, team=team, role="admin")

    client = Client()
    client.force_login(admin)
    response = client.delete(reverse("api-1:delete_component", kwargs={"component_id": component.id}))

    assert response.status_code == 204
    assert not Component.objects.filter(id=component.id).exists()


@pytest.mark.django_db
def test_list_components_enforces_token_read_scope(sample_team_with_owner_member: Member):  # noqa: F811
    """#1028: the components-list endpoint now routes through can(), so a
    narrow-scoped token (no read scope) is denied — it previously bypassed the
    token-scope gate and could enumerate private workspace components.
    """
    from sbomify.apps.access_tokens.models import AccessToken
    from sbomify.apps.access_tokens.utils import create_personal_access_token
    from sbomify.apps.core.authz import SCOPE_PRESETS

    team = sample_team_with_owner_member.team
    user = sample_team_with_owner_member.user
    Component.objects.create(name="scope-gap-private", team=team)
    url = reverse("api-1:list_components")

    def tok(scopes):
        s = create_personal_access_token(user)
        AccessToken.objects.create(user=user, encoded_token=s, description="t", team=team, scopes=scopes)
        return s

    client = Client()
    # publish-only token: no read scope -> 403 (was 200 before the fix)
    pub = tok(["artifact:publish"])
    assert client.get(url, HTTP_AUTHORIZATION=f"Bearer {pub}").status_code == 403
    # read-only preset (includes component:read_internal) -> 200
    ro = tok(SCOPE_PRESETS["read_only"])
    assert client.get(url, HTTP_AUTHORIZATION=f"Bearer {ro}").status_code == 200
    # unscoped (full) token -> 200, unchanged
    full = tok(None)
    assert client.get(url, HTTP_AUTHORIZATION=f"Bearer {full}").status_code == 200


@pytest.mark.django_db
def test_list_products_enforces_token_read_scope(sample_team_with_owner_member: Member):  # noqa: F811
    """#1029: the products-list endpoint now routes through can(), so a
    narrow-scoped token (no read scope) is denied — it previously bypassed the
    token-scope gate and could enumerate private workspace products.
    """
    from sbomify.apps.access_tokens.models import AccessToken
    from sbomify.apps.access_tokens.utils import create_personal_access_token
    from sbomify.apps.core.authz import SCOPE_PRESETS

    team = sample_team_with_owner_member.team
    user = sample_team_with_owner_member.user
    Product.objects.create(name="scope-gap-private-product", team=team)
    url = reverse("api-1:list_products")

    def tok(scopes):
        s = create_personal_access_token(user)
        AccessToken.objects.create(user=user, encoded_token=s, description="t", team=team, scopes=scopes)
        return s

    client = Client()
    # publish-only token: no read scope -> 403 (was 200 before the fix)
    pub = tok(["artifact:publish"])
    assert client.get(url, HTTP_AUTHORIZATION=f"Bearer {pub}").status_code == 403
    # read-only preset (includes product:read) -> 200
    ro = tok(SCOPE_PRESETS["read_only"])
    assert client.get(url, HTTP_AUTHORIZATION=f"Bearer {ro}").status_code == 200
    # unscoped (full) token -> 200, unchanged
    full = tok(None)
    assert client.get(url, HTTP_AUTHORIZATION=f"Bearer {full}").status_code == 200


@pytest.mark.django_db
def test_public_product_hides_private_components_from_outsiders(
    sample_team_with_owner_member: Member,  # noqa: F811
):
    """A public product's response must not enumerate its private components.

    An anonymous caller can read a public product, but a private component
    attached to it does not exist to them: its name, id and visibility must not
    appear, and component_count must not count it. The owner still sees both.
    """
    from sbomify.apps.sboms.models import ProductComponent

    team = sample_team_with_owner_member.team
    user = sample_team_with_owner_member.user
    product = Product.objects.create(name="public-prod", team=team, is_public=True)
    public_c = Component.objects.create(name="public-comp", team=team, visibility="public")
    private_c = Component.objects.create(name="secret-comp", team=team, visibility="private")
    ProductComponent.objects.create(product=product, component=public_c)
    ProductComponent.objects.create(product=product, component=private_c)

    url = reverse("api-1:get_product", kwargs={"product_id": product.id})

    # Anonymous: only the public component is visible.
    anon = Client().get(url)
    assert anon.status_code == 200
    body = anon.json()
    names = {c["name"] for c in body["components"]}
    assert names == {"public-comp"}
    assert body["component_count"] == 1
    assert private_c.id not in {c["id"] for c in body["components"]}

    # Owner: sees every component and the full count.
    owner_client = Client()
    owner_client.force_login(user)
    owner_body = owner_client.get(url).json()
    assert {c["name"] for c in owner_body["components"]} == {"public-comp", "secret-comp"}
    assert owner_body["component_count"] == 2


@pytest.mark.django_db
def test_dashboard_summary_scoped_token_sees_only_its_workspace(
    sample_team_with_owner_member: Member,  # noqa: F811
):
    """A workspace-bound token's dashboard must aggregate only that workspace —
    not the user's other workspaces. Without the token_team filter, a token for
    workspace A would also count workspace B's products/components."""
    from sbomify.apps.access_tokens.models import AccessToken
    from sbomify.apps.access_tokens.utils import create_personal_access_token
    from sbomify.apps.teams.models import Workspace

    user = sample_team_with_owner_member.user
    team_a = sample_team_with_owner_member.team
    team_b = Workspace.objects.create(name="scope-gap-other-workspace")
    Member.objects.create(user=user, team=team_b, role="owner")

    Product.objects.create(name="ws-a-product", team=team_a)
    Product.objects.create(name="ws-b-product-1", team=team_b)
    Product.objects.create(name="ws-b-product-2", team=team_b)

    # Token bound to workspace A only.
    token_str = create_personal_access_token(user)
    AccessToken.objects.create(user=user, encoded_token=token_str, description="ws-a", team=team_a)

    url = reverse("api-1:get_dashboard_summary")
    resp = Client().get(url, HTTP_AUTHORIZATION=f"Bearer {token_str}")
    assert resp.status_code == 200
    # Sanity: workspace B has products that must be excluded from A's token view.
    assert Product.objects.filter(team=team_b).count() >= 2
    assert resp.json()["total_products"] == Product.objects.filter(team=team_a).count()
