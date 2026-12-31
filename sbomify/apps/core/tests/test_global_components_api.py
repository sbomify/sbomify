import json

import pytest
from django.urls import reverse

from sbomify.apps.core.models import Component, Product
from sbomify.apps.core.tests.shared_fixtures import get_api_headers


@pytest.mark.django_db
def test_create_component_can_be_global(authenticated_api_client, team_with_business_plan):  # noqa: F811
    client, access_token = authenticated_api_client
    headers = get_api_headers(access_token)

    payload = {
        "name": "Workspace SOC2",
        "component_type": "document",
        "is_global": True,
    }

    response = client.post(
        reverse("api-1:create_component"),
        data=json.dumps(payload),
        content_type="application/json",
        **headers,
    )

    assert response.status_code == 201
    data = response.json()
    assert data["is_global"] is True

    component = Component.objects.get(id=data["id"])
    assert component.is_global is True
    assert component.component_type == Component.ComponentType.DOCUMENT
    assert component.team == team_with_business_plan


@pytest.mark.django_db
def test_create_component_with_sbom_type_is_rejected(authenticated_api_client, team_with_business_plan):  # noqa: F811
    """component_type='sbom' was removed — API should reject it with 422."""
    client, access_token = authenticated_api_client
    headers = get_api_headers(access_token)

    payload = {
        "name": "Invalid SBOM Type",
        "component_type": "sbom",
    }

    response = client.post(
        reverse("api-1:create_component"),
        data=json.dumps(payload),
        content_type="application/json",
        **headers,
    )

    assert response.status_code == 422


@pytest.mark.django_db
@pytest.mark.parametrize("method", ["put", "patch"])
def test_a_refused_update_leaves_the_component_in_its_products(
    authenticated_api_client, team_with_business_plan, method
):
    client, access_token = authenticated_api_client
    Component.objects.create(team=team_with_business_plan, name="Taken", component_type="document")
    component = Component.objects.create(team=team_with_business_plan, name="Policy", component_type="document")
    product = Product.objects.create(team=team_with_business_plan, name="Appliance")
    component.products.add(product)

    response = getattr(client, method)(
        reverse(f"api-1:{'update' if method == 'put' else 'patch'}_component", args=[component.id]),
        data=json.dumps({"name": "Taken", "component_type": "document", "is_global": True}),
        content_type="application/json",
        **get_api_headers(access_token),
    )

    assert response.status_code == 400
    assert list(component.products.all()) == [product]


@pytest.mark.django_db
def test_create_global_bom_is_rejected(authenticated_api_client, team_with_business_plan):  # noqa: F811
    client, access_token = authenticated_api_client
    headers = get_api_headers(access_token)

    payload = {
        "name": "Global BOM",
        "component_type": "bom",
        "is_global": True,
    }

    response = client.post(
        reverse("api-1:create_component"),
        data=json.dumps(payload),
        content_type="application/json",
        **headers,
    )

    assert response.status_code == 400


@pytest.mark.django_db
def test_patch_component_scope(authenticated_api_client, team_with_business_plan):  # noqa: F811
    client, access_token = authenticated_api_client
    headers = get_api_headers(access_token)

    component = Component.objects.create(
        name="Scoped Component",
        team=team_with_business_plan,
        component_type=Component.ComponentType.DOCUMENT,
        is_global=False,
    )

    response = client.patch(
        reverse("api-1:patch_component", kwargs={"component_id": component.id}),
        data=json.dumps({"is_global": True}),
        content_type="application/json",
        **headers,
    )

    assert response.status_code == 200
    data = response.json()
    assert data["is_global"] is True

    component.refresh_from_db()
    assert component.is_global is True


@pytest.mark.django_db
def test_patch_global_bom_rejected(authenticated_api_client, team_with_business_plan):  # noqa: F811
    client, access_token = authenticated_api_client
    headers = get_api_headers(access_token)

    component = Component.objects.create(
        name="BOM",
        team=team_with_business_plan,
        component_type=Component.ComponentType.BOM,
        is_global=False,
    )

    response = client.patch(
        reverse("api-1:patch_component", kwargs={"component_id": component.id}),
        data=json.dumps({"is_global": True}),
        content_type="application/json",
        **headers,
    )

    assert response.status_code == 400


@pytest.mark.django_db
def test_put_change_type_to_bom_rejected_when_global(authenticated_api_client, team_with_business_plan):  # noqa: F811
    client, access_token = authenticated_api_client
    headers = get_api_headers(access_token)

    component = Component.objects.create(
        name="Global Doc",
        team=team_with_business_plan,
        component_type=Component.ComponentType.DOCUMENT,
        is_global=True,
        visibility=Component.Visibility.PUBLIC,
    )

    payload = {
        "name": component.name,
        "component_type": "bom",
        "is_public": True,
        "is_global": True,
        "metadata": {},
    }

    response = client.put(
        reverse("api-1:update_component", kwargs={"component_id": component.id}),
        data=json.dumps(payload),
        content_type="application/json",
        **headers,
    )

    assert response.status_code == 400


@pytest.mark.django_db
def test_list_components_returns_scope_flag(authenticated_api_client, team_with_business_plan):  # noqa: F811
    client, access_token = authenticated_api_client
    headers = get_api_headers(access_token)

    global_component = Component.objects.create(
        name="Workspace Artifact",
        team=team_with_business_plan,
        component_type=Component.ComponentType.DOCUMENT,
        is_global=True,
        visibility=Component.Visibility.PUBLIC,
    )
    scoped_component = Component.objects.create(
        name="Project Scoped",
        team=team_with_business_plan,
        component_type=Component.ComponentType.BOM,
        is_global=False,
        visibility=Component.Visibility.PUBLIC,
    )

    response = client.get(
        reverse("api-1:list_components") + "?page_size=-1",
        **headers,
    )

    assert response.status_code == 200
    items = response.json()["items"]
    by_id = {item["id"]: item for item in items}

    assert by_id[global_component.id]["is_global"] is True
    assert by_id[scoped_component.id]["is_global"] is False


@pytest.mark.django_db
def test_list_components_filter_excludes_global(authenticated_api_client, team_with_business_plan):  # noqa: F811
    client, access_token = authenticated_api_client
    headers = get_api_headers(access_token)

    Component.objects.create(
        name="Global Doc",
        team=team_with_business_plan,
        component_type=Component.ComponentType.DOCUMENT,
        is_global=True,
    )
    scoped = Component.objects.create(
        name="Scoped BOM",
        team=team_with_business_plan,
        component_type=Component.ComponentType.BOM,
        is_global=False,
    )

    response = client.get(
        reverse("api-1:list_components") + "?page_size=-1&is_global=false",
        **headers,
    )

    assert response.status_code == 200
    items = response.json()["items"]
    ids = {item["id"] for item in items}
    assert scoped.id in ids
    assert all(item["is_global"] is False for item in items)


@pytest.mark.django_db
def test_patch_product_rejects_global_components(authenticated_api_client, team_with_business_plan):  # noqa: F811
    client, access_token = authenticated_api_client
    headers = get_api_headers(access_token)

    product = Product.objects.create(
        name="Test Product",
        team=team_with_business_plan,
    )
    global_component = Component.objects.create(
        name="Workspace Doc",
        team=team_with_business_plan,
        component_type=Component.ComponentType.DOCUMENT,
        is_global=True,
    )

    response = client.patch(
        reverse("api-1:patch_product", kwargs={"product_id": product.id}),
        data=json.dumps({"component_ids": [global_component.id]}),
        content_type="application/json",
        **headers,
    )

    assert response.status_code == 400
    detail = response.json()["detail"]
    assert "workspace-scoped" in detail.lower()
    assert "Workspace Doc" in detail

    global_component.refresh_from_db()
    assert global_component.is_global is True


@pytest.mark.django_db
def test_list_components_filter_only_global(authenticated_api_client, team_with_business_plan):  # noqa: F811
    client, access_token = authenticated_api_client
    headers = get_api_headers(access_token)

    global_comp = Component.objects.create(
        name="Global Only",
        team=team_with_business_plan,
        component_type=Component.ComponentType.DOCUMENT,
        is_global=True,
    )
    Component.objects.create(
        name="Scoped Only",
        team=team_with_business_plan,
        component_type=Component.ComponentType.BOM,
        is_global=False,
    )

    response = client.get(
        reverse("api-1:list_components") + "?page_size=-1&is_global=true",
        **headers,
    )

    assert response.status_code == 200
    items = response.json()["items"]
    ids = {item["id"] for item in items}
    assert global_comp.id in ids
    assert all(item["is_global"] is True for item in items)


@pytest.mark.django_db
def test_list_components_filter_rejects_invalid_value(authenticated_api_client, team_with_business_plan):  # noqa: F811
    client, access_token = authenticated_api_client
    headers = get_api_headers(access_token)

    response = client.get(
        reverse("api-1:list_components") + "?is_global=banana",
        **headers,
    )

    assert response.status_code == 400
    assert "is_global" in response.json()["detail"]


@pytest.mark.django_db
def test_patch_product_rejects_mixed_global_components(authenticated_api_client, team_with_business_plan):  # noqa: F811
    client, access_token = authenticated_api_client
    headers = get_api_headers(access_token)

    product = Product.objects.create(
        name="Mixed Test Product",
        team=team_with_business_plan,
    )
    global_component = Component.objects.create(
        name="Global Artifact",
        team=team_with_business_plan,
        component_type=Component.ComponentType.DOCUMENT,
        is_global=True,
    )
    scoped_component = Component.objects.create(
        name="Scoped Artifact",
        team=team_with_business_plan,
        component_type=Component.ComponentType.BOM,
        is_global=False,
    )

    response = client.patch(
        reverse("api-1:patch_product", kwargs={"product_id": product.id}),
        data=json.dumps({"component_ids": [global_component.id, scoped_component.id]}),
        content_type="application/json",
        **headers,
    )

    assert response.status_code == 400
    assert "Global Artifact" in response.json()["detail"]

    product.refresh_from_db()
    assert product.components.count() == 0
