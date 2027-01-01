"""What an edit of a component or a product may set, over PUT and PATCH alike.

Visibility belongs to owners and admins and to the plan, an NDA belongs to the
same workspace, a workspace-wide component holds documents and is in no product,
and a TEA subscription keeps its type.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

import pytest

from sbomify.apps.core.models import Component, Product
from sbomify.apps.core.services.results import ServiceResult
from sbomify.apps.core.tests.api_caller import ApiCaller, api_caller, member_caller
from sbomify.apps.documents.models import Document
from sbomify.apps.teams.models import ContactProfile, Workspace

pytestmark = pytest.mark.django_db

Visibility = Component.Visibility


@pytest.fixture
def workspace(team_with_business_plan: Workspace) -> Workspace:
    return team_with_business_plan


@pytest.fixture
def owner(sample_user) -> ApiCaller:
    return api_caller(sample_user)


@pytest.fixture
def component(workspace: Workspace) -> Component:
    return Component.objects.create(name="Library", team=workspace, visibility=Visibility.PRIVATE)


@pytest.fixture(params=["PUT", "PATCH"])
def edit(request, component: Component):
    """Edit the component with either method, and read it back from the database."""

    def send(call: ApiCaller, **changes: Any):
        body = {"name": component.name, "component_type": component.component_type, "is_global": False}
        response = call(
            request.param, f"/components/{component.id}", body | changes if request.param == "PUT" else changes
        )
        component.refresh_from_db()
        return response

    return send


def _nda(workspace: Workspace) -> Document:
    holder = Component.objects.create(name="Policies", team=workspace, component_type="document")
    return Document.objects.create(component=holder, name="NDA", version="1", document_type="nda")


# --- Visibility ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        ({"visibility": "public"}, Visibility.PUBLIC),
        ({"visibility": "gated"}, Visibility.GATED),
        ({"is_public": True}, Visibility.PUBLIC),
        # The new field decides when a client sends both.
        ({"is_public": True, "visibility": "gated"}, Visibility.GATED),
        ({}, Visibility.PRIVATE),
    ],
)
def test_an_admin_sets_the_visibility(workspace: Workspace, component, edit, change, expected) -> None:
    response = edit(member_caller(workspace, "admin"), **change)

    assert response.status_code == 200, response.content
    assert response.json()["visibility"] == expected
    assert component.visibility == expected


def test_the_older_field_makes_a_public_component_private(owner: ApiCaller, component, edit) -> None:
    Component.objects.filter(pk=component.pk).update(visibility=Visibility.PUBLIC)

    assert edit(owner, is_public=False).status_code == 200
    assert component.visibility == Visibility.PRIVATE


@pytest.mark.parametrize("change", [{"visibility": "public"}, {"visibility": "gated"}, {"is_public": True}])
def test_a_member_edits_a_component_but_not_who_sees_it(workspace: Workspace, component, edit, change) -> None:
    member = member_caller(workspace, "member")

    response = edit(member, name="Renamed", **change)
    assert (response.status_code, response.json()["error_code"]) == (403, "FORBIDDEN")
    assert (component.name, component.visibility) == ("Library", Visibility.PRIVATE)

    # Sending the visibility it already has is not a change.
    assert edit(member, name="Renamed", visibility="private").status_code == 200
    assert component.name == "Renamed"


@pytest.mark.parametrize("visibility", ["private", "gated"])
def test_the_community_plan_keeps_a_public_component_public(
    workspace: Workspace, owner: ApiCaller, component, edit, visibility: str
) -> None:
    Component.objects.filter(pk=component.pk).update(visibility=Visibility.PUBLIC)
    Workspace.objects.filter(pk=workspace.pk).update(billing_plan="community")

    response = edit(owner, visibility=visibility)

    assert response.status_code == 403
    assert "Upgrade to a paid plan" in response.json()["detail"]
    assert component.visibility == Visibility.PUBLIC


def test_the_community_plan_does_not_gate_a_component_left_private_by_a_downgrade(
    workspace: Workspace, owner: ApiCaller, component, edit
) -> None:
    Workspace.objects.filter(pk=workspace.pk).update(billing_plan="community")

    response = edit(owner, visibility="gated")

    assert (response.status_code, response.json()["error_code"]) == (403, "BILLING_LIMIT_EXCEEDED")
    assert component.visibility == Visibility.PRIVATE


# --- The NDA of a gated component ---------------------------------------------


def test_a_gated_component_takes_and_loses_its_nda(workspace: Workspace, owner: ApiCaller, component, edit) -> None:
    nda = _nda(workspace)
    gated = {"visibility": "gated", "gating_mode": "approval_plus_nda"}

    response = edit(owner, nda_document_id=nda.id, **gated)
    assert response.status_code == 200, response.content
    assert (response.json()["nda_document_id"], component.nda_document) == (nda.id, nda)

    assert edit(owner, visibility="gated", gating_mode="approval_only", nda_document_id=None).status_code == 200
    assert component.nda_document is None


def test_leaving_gated_drops_the_nda_and_the_gating_mode(
    workspace: Workspace, owner: ApiCaller, component, edit
) -> None:
    edit(owner, visibility="gated", gating_mode="approval_plus_nda", nda_document_id=_nda(workspace).id)
    assert component.nda_document is not None

    assert edit(owner, visibility="public").status_code == 200

    assert (component.visibility, component.gating_mode, component.nda_document) == (Visibility.PUBLIC, None, None)


@pytest.mark.parametrize("whose", ["nobody's", "another workspace's"])
def test_an_nda_that_is_not_the_workspaces_is_refused(
    sample_team: Workspace, owner: ApiCaller, component, edit, whose: str
) -> None:
    nda_id = "no-such-id" if whose == "nobody's" else _nda(sample_team).id

    response = edit(owner, visibility="gated", gating_mode="approval_plus_nda", nda_document_id=nda_id)

    assert response.status_code == 400
    assert "NDA document not found" in response.json()["detail"]
    assert (component.visibility, component.nda_document) == (Visibility.PRIVATE, None)


# --- Type and scope -----------------------------------------------------------


@pytest.mark.parametrize(("current", "new"), [("tea_subscription", "bom"), ("bom", "tea_subscription")])
def test_a_tea_subscription_keeps_its_type(owner: ApiCaller, component, edit, current: str, new: str) -> None:
    Component.objects.filter(pk=component.pk).update(component_type=current)

    response = edit(owner, component_type=new)

    assert (response.status_code, response.json()["error_code"]) == (400, "INVALID_DATA")
    assert component.component_type == current


def test_only_a_document_component_is_workspace_wide(workspace: Workspace, owner: ApiCaller, component, edit) -> None:
    product = Product.objects.create(name="Gateway", team=workspace)
    component.products.add(product)

    refused = edit(owner, is_global=True)
    assert (refused.status_code, refused.json()["error_code"]) == (400, "INVALID_DATA")
    assert not component.is_global
    assert list(component.products.all()) == [product]

    assert edit(owner, is_global=True, component_type="document").status_code == 200
    assert component.is_global
    assert not component.products.exists()


def test_a_component_cannot_take_the_name_of_another(workspace: Workspace, owner: ApiCaller, component, edit) -> None:
    Component.objects.create(name="Taken", team=workspace)

    response = edit(owner, name="Taken")

    assert (response.status_code, response.json()["error_code"]) == (400, "DUPLICATE_NAME")
    assert component.name == "Library"


@pytest.mark.parametrize(
    ("pairs", "expected"), [({"owner": "security"}, {"owner": "security"}), (None, {}), ("left out", {"tier": "1"})]
)
def test_custom_metadata_is_replaced_cleared_or_left(owner: ApiCaller, component, edit, pairs, expected) -> None:
    Component.objects.filter(pk=component.pk).update(custom_metadata={"tier": "1"})

    response = edit(owner, **({} if pairs == "left out" else {"custom_metadata": pairs}))

    assert response.status_code == 200
    assert response.json()["custom_metadata"] == component.custom_metadata == expected


@pytest.mark.parametrize(
    "body",
    [{"component_type": "tea_subscription"}, {"component_type": "bom", "is_global": True}],
)
def test_a_component_is_not_created_against_these_rules(owner: ApiCaller, workspace: Workspace, body) -> None:
    response = owner("POST", "/components", {"name": "New"} | body)

    assert (response.status_code, response.json()["error_code"]) == (400, "INVALID_DATA")
    assert not Component.objects.exists()


def test_a_new_component_gets_the_default_contact_profile(
    owner: ApiCaller, workspace: Workspace, sample_team: Workspace
) -> None:
    """Of its own workspace. The others come first by name."""
    ContactProfile.objects.create(team=sample_team, name="Aardvark", is_default=True)
    ContactProfile.objects.create(team=workspace, name="Another")
    default = ContactProfile.objects.create(team=workspace, name="Main", is_default=True)

    response = owner("POST", "/components", {"name": "New"})

    assert response.status_code == 201
    assert Component.objects.get(pk=response.json()["id"]).contact_profile == default


def test_components_are_listed_by_scope(owner: ApiCaller, workspace: Workspace, component: Component) -> None:
    policies = Component.objects.create(name="Policies", team=workspace, component_type="document", is_global=True)

    def listed(query: str) -> set[str]:
        response = owner("GET", f"/components{query}")
        assert response.status_code == 200
        return {item["id"] for item in response.json()["items"]}

    assert listed("") == {component.id, policies.id}
    assert listed("?is_global=TRUE") == {policies.id}
    assert listed("?is_global=false") == {component.id}

    refused = owner("GET", "/components?is_global=maybe")
    assert (refused.status_code, refused.json()["error_code"]) == (400, "BAD_REQUEST")


# --- Products -----------------------------------------------------------------


@pytest.fixture
def product(workspace: Workspace) -> Product:
    return Product.objects.create(name="Gateway", team=workspace, is_public=False)


@pytest.mark.parametrize("method", ["PUT", "PATCH"])
def test_a_member_edits_a_product_but_not_who_sees_it(workspace: Workspace, product: Product, method: str) -> None:
    member = member_caller(workspace, "member")
    path = f"/products/{product.id}"

    response = member(method, path, {"name": "Renamed", "is_public": True})
    assert (response.status_code, response.json()["error_code"]) == (403, "FORBIDDEN")
    product.refresh_from_db()
    assert (product.name, product.is_public) == ("Gateway", False)

    assert member(method, path, {"name": "Renamed", "is_public": False}).status_code == 200
    product.refresh_from_db()
    assert product.name == "Renamed"


@pytest.mark.parametrize("method", ["PUT", "PATCH"])
def test_the_community_plan_keeps_a_public_product_public(
    workspace: Workspace, owner: ApiCaller, product: Product, method: str
) -> None:
    Product.objects.filter(pk=product.pk).update(is_public=True)
    Workspace.objects.filter(pk=workspace.pk).update(billing_plan="community")

    response = owner(method, f"/products/{product.id}", {"name": product.name, "is_public": False})

    assert response.status_code == 403
    assert "Upgrade to a paid plan" in response.json()["detail"]
    product.refresh_from_db()
    assert product.is_public


@pytest.mark.parametrize("method", ["PUT", "PATCH"])
def test_a_refused_date_takes_the_rest_of_the_edit_with_it(owner: ApiCaller, product: Product, method: str) -> None:
    body = {"name": "Renamed", "is_public": False, "end_of_life": "2030-01-01"}

    refusal = ServiceResult.failure("This date is refused", 400)
    with patch("sbomify.apps.core.apis.set_product_dates", return_value=refusal):
        response = owner(method, f"/products/{product.id}", body)

    assert (response.status_code, response.json()["error_code"]) == (400, "INVALID_DATA")
    assert response.json()["detail"] == "This date is refused"
    product.refresh_from_db()
    assert product.name == "Gateway"


def test_a_products_components_are_replaced_as_one_list(
    workspace: Workspace, owner: ApiCaller, product: Product, component: Component
) -> None:
    other = Component.objects.create(name="Other", team=workspace)
    component.products.add(product)

    response = owner("PATCH", f"/products/{product.id}", {"component_ids": [other.id]})

    assert response.status_code == 200
    assert [item["id"] for item in response.json()["components"]] == [other.id]
    assert list(product.components.all()) == [other]


def test_a_token_for_products_alone_does_not_attach_a_component(
    workspace: Workspace, sample_user, product: Product, component: Component
) -> None:
    def patch_with(*scopes: str) -> int:
        call = api_caller(sample_user, team=workspace, scopes=list(scopes))
        return call("PATCH", f"/products/{product.id}", {"name": "New", "component_ids": [component.id]}).status_code

    assert patch_with("product:manage") == 403
    product.refresh_from_db()
    assert (product.name, product.components.count()) == ("Gateway", 0)

    assert patch_with("product:manage", "component:manage") == 200
    assert list(product.components.all()) == [component]


@pytest.mark.parametrize("which", ["missing", "another workspace's", "workspace-wide"])
def test_a_list_with_a_component_that_cannot_be_attached_changes_nothing(
    workspace: Workspace, sample_team: Workspace, owner: ApiCaller, product: Product, component: Component, which: str
) -> None:
    component.products.add(product)
    other = Component.objects.create(name="Other", team=workspace)
    refused = {
        "missing": lambda: "no-such-id",
        "another workspace's": lambda: Component.objects.create(name="Theirs", team=sample_team).id,
        "workspace-wide": lambda: (
            Component.objects.create(name="Policies", team=workspace, component_type="document", is_global=True).id
        ),
    }[which]()

    response = owner("PATCH", f"/products/{product.id}", {"component_ids": [other.id, refused], "name": "Renamed"})

    assert response.status_code == 400
    product.refresh_from_db()
    assert product.name == "Gateway"
    assert list(product.components.all()) == [component]
