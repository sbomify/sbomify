"""Every endpoint that changes the inventory refuses before it writes.

One table of the write endpoints for products, identifiers, links, components and
releases. Each is called by people who may not use it, for things that do not
exist, and while the database fails. None of these calls may change a row.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any
from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model
from django.db import IntegrityError
from django.utils import timezone

from sbomify.apps.core.models import Component, Product, Release, ReleaseArtifact
from sbomify.apps.core.services.release_lifecycle import save_release_changes
from sbomify.apps.core.tests.api_caller import ApiCaller, api_caller, member_caller
from sbomify.apps.documents.models import Document
from sbomify.apps.sboms.models import SBOM, ComponentAuthor, ProductIdentifier, ProductLink
from sbomify.apps.teams.models import Workspace

pytestmark = pytest.mark.django_db

IDENTIFIER = {"identifier_type": "sku", "value": "NEW-1"}
LINK = {"link_type": "website", "title": "New site", "url": "https://example.com/new"}

# name: (method, path, body)
WRITES: dict[str, tuple[str, str, Any]] = {
    "create product": ("POST", "/products", {"name": "New product"}),
    "update product": ("PUT", "/products/{product}", {"name": "Renamed", "is_public": False}),
    "patch product": ("PATCH", "/products/{product}", {"name": "Renamed"}),
    "delete product": ("DELETE", "/products/{product}", None),
    "create identifier": ("POST", "/products/{product}/identifiers", IDENTIFIER),
    "update identifier": ("PUT", "/products/{product}/identifiers/{identifier}", IDENTIFIER),
    "delete identifier": ("DELETE", "/products/{product}/identifiers/{identifier}", None),
    "replace identifiers": ("PUT", "/products/{product}/identifiers", {"identifiers": [IDENTIFIER]}),
    "create link": ("POST", "/products/{product}/links", LINK),
    "update link": ("PUT", "/products/{product}/links/{link}", LINK),
    "delete link": ("DELETE", "/products/{product}/links/{link}", None),
    "replace links": ("PUT", "/products/{product}/links", {"links": [LINK]}),
    "create component": ("POST", "/components", {"name": "New component"}),
    "update component": ("PUT", "/components/{component}", {"name": "Renamed", "is_global": False}),
    "patch component": ("PATCH", "/components/{component}", {"name": "Renamed"}),
    "delete component": ("DELETE", "/components/{component}", None),
    "patch component metadata": ("PATCH", "/components/{component}/metadata", {"authors": [{"name": "New"}]}),
    "create release": ("POST", "/releases", {"name": "v2", "product_id": "{product}"}),
    "update release": ("PUT", "/releases/{release}", {"name": "Renamed"}),
    "patch release": ("PATCH", "/releases/{release}", {"name": "Renamed"}),
    "delete release": ("DELETE", "/releases/{release}", None),
    "withdraw release": ("POST", "/releases/{release}/lifecycle", {"action": "withdraw", "reason": "Broken"}),
    "add SBOM to release": ("POST", "/releases/{release}/artifacts", {"sbom_id": "{sbom}"}),
    "add document to release": ("POST", "/releases/{release}/artifacts", {"document_id": "{document}"}),
    "remove artifact from release": ("DELETE", "/releases/{release}/artifacts/{artifact}", None),
    "link release": ("POST", "/releases/{release}/links", {"release_id": "{linked}"}),
    "unlink release": ("DELETE", "/releases/{release}/links/{linked}", None),
    "tag SBOM": ("POST", "/sboms/{sbom}/releases", {"release_ids": ["{release}"]}),
    "untag SBOM": ("DELETE", "/sboms/{pinned}/releases/{release}", None),
    "tag document": ("POST", "/documents/{document}/releases", {"release_ids": ["{release}"]}),
    "untag document": ("DELETE", "/documents/{document}/releases/{release}", None),
}
CREATES_IN_THE_CALLERS_WORKSPACE = {"create product", "create component"}
IDENTIFIER_WRITES = [name for name in WRITES if "identifier" in name]


def _fill(value: Any, ids: dict[str, str]) -> Any:
    if isinstance(value, str):
        return value.format_map(ids)
    if isinstance(value, list):
        return [_fill(item, ids) for item in value]
    if isinstance(value, dict):
        return {key: _fill(item, ids) for key, item in value.items()}
    return value


def _send(call: ApiCaller, name: str, ids: dict[str, str]):
    method, path, body = WRITES[name]
    return call(method, _fill(path, ids), _fill(body, ids))


def _rows() -> dict[str, list[dict[str, Any]]]:
    """Everything these endpoints can change."""
    models = (
        *(Product, ProductIdentifier, ProductLink, Component, ComponentAuthor),
        *(Release, ReleaseArtifact, SBOM, Document),
    )
    return {model.__name__: list(model.objects.order_by("pk").values()) for model in models}


@pytest.fixture
def ids(team_with_business_plan: Workspace) -> dict[str, str]:
    """The id of each thing the paths and bodies name."""
    workspace = team_with_business_plan
    product = Product.objects.create(name="Gateway", team=workspace)
    linked_product = Product.objects.create(name="Firmware", team=workspace)
    component = Component.objects.create(name="Library", team=workspace, visibility="private")
    component.products.add(product)
    release = Release.objects.create(product=product, name="v1")
    pinned = SBOM.objects.create(component=component, name="pinned", format="cyclonedx", version="1")
    return {
        "product": product.id,
        "identifier": ProductIdentifier.objects.create(product=product, identifier_type="sku", value="OLD-1").id,
        "link": ProductLink.objects.create(product=product, link_type="website", title="Site", url="https://a.test").id,
        "component": component.id,
        "release": release.id,
        "linked": Release.objects.create(product=linked_product, name="v1").id,
        "sbom": SBOM.objects.create(component=component, name="loose", format="cyclonedx", version="2").id,
        "pinned": pinned.id,
        "artifact": ReleaseArtifact.objects.create(release=release, sbom=pinned).id,
        "document": Document.objects.create(component=component, name="Manual", version="1").id,
    }


@pytest.fixture
def owner(sample_user) -> ApiCaller:
    return api_caller(sample_user)


@pytest.mark.parametrize("name", WRITES)
@pytest.mark.parametrize("role", ["guest", "operator"])
def test_a_role_that_only_reads_changes_nothing(
    team_with_business_plan: Workspace, ids: dict[str, str], name: str, role: str
) -> None:
    call, before = member_caller(team_with_business_plan, role), _rows()

    response = _send(call, name, ids)

    assert response.status_code == 403, response.content
    assert response.json()["error_code"] == "FORBIDDEN"
    assert _rows() == before


@pytest.mark.parametrize("name", [name for name in WRITES if name not in CREATES_IN_THE_CALLERS_WORKSPACE])
def test_an_owner_of_another_workspace_changes_nothing(sample_team: Workspace, ids: dict[str, str], name: str) -> None:
    call, before = member_caller(sample_team, "owner"), _rows()

    response = _send(call, name, ids)

    assert response.status_code == 403, response.content
    assert response.json()["error_code"] == "FORBIDDEN"
    assert _rows() == before


@pytest.mark.parametrize(
    ("name", "missing"),
    [
        (name, part)
        for name, (_, path, body) in WRITES.items()
        for part in ("product", "identifier", "link", "component", "release", "linked", "sbom", "pinned", "document")
        # A release id in a list is reported per release, not as a 404.
        if f"{{{part}}}" in path or (f"{{{part}}}" in str(body) and "tag " not in name)
    ]
    + [("remove artifact from release", "artifact")],
)
def test_something_that_does_not_exist_is_not_found(
    owner: ApiCaller, ids: dict[str, str], name: str, missing: str
) -> None:
    before = _rows()

    response = _send(owner, name, ids | {missing: "no-such-id"})

    assert response.status_code == 404, response.content
    assert "not found" in response.json()["detail"].lower()
    assert _rows() == before


@pytest.mark.parametrize("name", IDENTIFIER_WRITES)
def test_the_community_plan_has_no_product_identifiers(
    team_with_business_plan: Workspace, owner: ApiCaller, ids: dict[str, str], name: str
) -> None:
    Workspace.objects.filter(pk=team_with_business_plan.pk).update(billing_plan="community")
    before = _rows()

    response = _send(owner, name, ids)

    assert response.status_code == 403
    assert response.json()["error_code"] == "BILLING_LIMIT_EXCEEDED"
    assert _rows() == before


@pytest.mark.parametrize("name", ["create product", "create component"])
def test_somebody_without_a_workspace_creates_nothing(name: str) -> None:
    user = get_user_model().objects.create_user(username="nobody", email="nobody@example.com")

    response = _send(api_caller(user), name, {})

    assert response.status_code == 403
    assert response.json()["error_code"] == "NO_CURRENT_TEAM"
    assert not Product.objects.exists() and not Component.objects.exists()


# --- Names and values that are taken ------------------------------------------


@pytest.mark.parametrize("method", ["PUT", "PATCH"])
def test_a_product_cannot_take_the_name_of_another(owner: ApiCaller, ids: dict[str, str], method: str) -> None:
    before = _rows()

    response = owner(method, f"/products/{ids['product']}", {"name": "Firmware", "is_public": False})

    assert response.status_code == 400
    assert response.json()["error_code"] == "DUPLICATE_NAME"
    assert _rows() == before


def test_an_identifier_cannot_take_the_value_of_another(owner: ApiCaller, ids: dict[str, str]) -> None:
    ProductIdentifier.objects.create(product_id=ids["product"], **IDENTIFIER)
    before = _rows()

    response = _send(owner, "update identifier", ids)

    assert response.status_code == 400
    assert "already exists" in response.json()["detail"]
    assert _rows() == before


def test_a_list_of_identifiers_with_a_repeat_keeps_the_old_list(owner: ApiCaller, ids: dict[str, str]) -> None:
    before = _rows()

    response = owner("PUT", f"/products/{ids['product']}/identifiers", {"identifiers": [IDENTIFIER, IDENTIFIER]})

    assert response.status_code == 400
    assert response.json()["error_code"] == "DUPLICATE_NAME"
    assert _rows() == before


# --- The database fails -------------------------------------------------------

# name: what to break
FAILURES: dict[str, tuple[type, str]] = {
    "create product": (Product, "save"),
    "update product": (Product, "save"),
    "patch product": (Product, "save"),
    "delete product": (Product, "delete"),
    "create identifier": (ProductIdentifier, "save"),
    "update identifier": (ProductIdentifier, "save"),
    "delete identifier": (ProductIdentifier, "delete"),
    "replace identifiers": (ProductIdentifier, "save"),
    "create link": (ProductLink, "save"),
    "update link": (ProductLink, "save"),
    "delete link": (ProductLink, "delete"),
    "replace links": (ProductLink, "save"),
    "create component": (Component, "save"),
    "update component": (Component, "save"),
    "patch component": (Component, "save"),
    "delete component": (Component, "delete"),
    "create release": (Release, "save"),
    "update release": (Release, "save"),
    "patch release": (Release, "save"),
    "delete release": (Release, "delete"),
}


@pytest.mark.parametrize("name", FAILURES)
def test_an_unexpected_failure_changes_nothing_and_says_nothing_about_itself(
    owner: ApiCaller, ids: dict[str, str], name: str
) -> None:
    model, method = FAILURES[name]
    before = _rows()

    with patch.object(model, method, side_effect=RuntimeError("db-7.internal is down")):
        response = _send(owner, name, ids)

    assert response.status_code == 500
    assert response.json()["error_code"] == "INTERNAL_ERROR"
    assert "db-7.internal" not in response.content.decode()
    assert _rows() == before


@pytest.mark.parametrize("name", ["update release", "patch release"])
def test_a_release_deleted_during_the_edit_is_not_found(owner: ApiCaller, ids: dict[str, str], name: str) -> None:
    def deleted_by_somebody_else(release_id: str, changes: dict[str, Any]):
        Release.objects.filter(pk=release_id).delete()
        return save_release_changes(release_id, changes)

    with patch("sbomify.apps.core.apis.save_release_changes", side_effect=deleted_by_somebody_else):
        response = _send(owner, name, ids)

    assert (response.status_code, response.json()["error_code"]) == (404, "RELEASE_NOT_FOUND")


@pytest.mark.parametrize(
    ("name", "status"),
    # A link has no value that has to be unique, so only replacing the list answers as for a duplicate.
    [("create link", 500), ("update link", 500), ("replace links", 400)],
)
def test_a_link_the_database_refuses_changes_nothing(
    owner: ApiCaller, ids: dict[str, str], name: str, status: int
) -> None:
    before = _rows()

    with patch.object(ProductLink, "save", side_effect=IntegrityError("some constraint")):
        response = _send(owner, name, ids)

    assert response.status_code == status
    assert "some constraint" not in response.content.decode()
    assert _rows() == before


# --- Rules of the releases sbomify manages ------------------------------------


@pytest.mark.parametrize(
    "name",
    [
        *("update release", "patch release", "delete release", "add SBOM to release", "remove artifact from release"),
        *("untag SBOM", "untag document"),
    ],
)
def test_the_latest_release_is_not_edited_by_hand(owner: ApiCaller, ids: dict[str, str], name: str) -> None:
    latest = Release.get_or_create_latest_release(Product.objects.get(pk=ids["product"]))
    artifact = ReleaseArtifact.objects.filter(release=latest).first() or ReleaseArtifact.objects.create(
        release=latest, sbom_id=ids["sbom"]
    )
    before = _rows()

    response = _send(owner, name, ids | {"release": latest.id, "artifact": artifact.id})

    assert response.status_code == 400, response.content
    assert response.json()["error_code"] in {"RELEASE_MODIFICATION_NOT_ALLOWED", "RELEASE_DELETION_NOT_ALLOWED"}
    assert _rows() == before


@pytest.mark.parametrize("name", ["create release", "update release", "patch release"])
def test_no_other_release_is_named_latest(owner: ApiCaller, ids: dict[str, str], name: str) -> None:
    method, path, body = WRITES[name]
    before = _rows()

    response = owner(method, _fill(path, ids), _fill(body, ids) | {"name": "LATEST"})

    assert response.status_code == 400
    assert response.json()["error_code"] == "DUPLICATE_NAME"
    assert _rows() == before


@pytest.mark.parametrize("name", ["create release", "update release", "patch release"])
def test_a_release_date_the_release_refuses_is_the_callers_mistake(
    owner: ApiCaller, ids: dict[str, str], name: str
) -> None:
    method, path, body = WRITES[name]
    before = _rows()
    now = timezone.now()

    response = owner(
        method,
        _fill(path, ids),
        _fill(body, ids)
        | {"created_at": now.isoformat(), "released_at": (now - timedelta(days=3650 * 20)).isoformat()},
    )

    assert response.status_code == 400, response.content
    assert response.json()["error_code"] == "VALIDATION_ERROR"
    assert _rows() == before
