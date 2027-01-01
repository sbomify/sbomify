"""The exports, the release diff and the account endpoints, asked for what they may not give."""

from __future__ import annotations

from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model
from django.test import Client

from sbomify.apps.core.models import Component, Product, Release
from sbomify.apps.core.services.results import ServiceResult
from sbomify.apps.core.tests.api_caller import ApiCaller, api_caller, member_caller
from sbomify.apps.sboms.models import SBOM
from sbomify.apps.teams.models import Workspace

pytestmark = pytest.mark.django_db

# Each export with each thing it can be narrowed to.
NARROWED = [
    ("/exports/inventory.csv", "product_id"),
    ("/exports/licenses.csv", "product_id"),
    ("/exports/licenses.csv", "release_id"),
    ("/exports/findings.csv", "sbom_id"),
    ("/exports/vulnerabilities.csv", "component_id"),
    ("/exports/vulnerabilities.csv", "release_id"),
    ("/exports/notice", "product_id"),
    ("/exports/notice", "release_id"),
]


def _inventory(workspace: Workspace) -> dict[str, str]:
    """One of everything, by the name of the query parameter."""
    product = Product.objects.create(name="Edge Gateway (EU)", team=workspace)
    component = Component.objects.create(name="Library", team=workspace)
    return {
        "product_id": product.id,
        "release_id": Release.objects.create(product=product, name="v1").id,
        "component_id": component.id,
        "sbom_id": SBOM.objects.create(component=component, name="inventory", format="cyclonedx", version="1").id,
    }


@pytest.fixture
def owner(sample_user) -> ApiCaller:
    return api_caller(sample_user)


@pytest.mark.parametrize(("path", "narrowed_by"), NARROWED)
def test_an_export_is_narrowed_only_to_something_of_the_workspace(
    owner: ApiCaller, team_with_business_plan: Workspace, sample_team: Workspace, path: str, narrowed_by: str
) -> None:
    mine, theirs = _inventory(team_with_business_plan), _inventory(sample_team)

    assert owner("GET", f"{path}?{narrowed_by}={mine[narrowed_by]}").status_code == 200
    for item_id in (theirs[narrowed_by], "no-such-id"):
        response = owner("GET", f"{path}?{narrowed_by}={item_id}")
        assert response.status_code == 404
        assert response.json()["detail"].endswith("not found")


def test_an_inventory_is_named_after_what_it_covers(owner: ApiCaller, team_with_business_plan: Workspace) -> None:
    product_id = _inventory(team_with_business_plan)["product_id"]

    def filename(query: str) -> str:
        return owner("GET", f"/exports/inventory.csv{query}").headers["Content-Disposition"]

    assert filename("") == 'attachment; filename="test-business-team-inventory.csv"'
    assert filename(f"?product_id={product_id}") == 'attachment; filename="edge-gateway-eu-inventory.csv"'


@pytest.mark.parametrize("path", sorted({path for path, _ in NARROWED}))
def test_an_export_needs_an_internal_role(team_with_business_plan: Workspace, path: str) -> None:
    query = f"?sbom_id={_inventory(team_with_business_plan)['sbom_id']}"
    nobody = get_user_model().objects.create_user(username="nobody", email="nobody@example.com")

    for call, reason in (
        (member_caller(team_with_business_plan, "guest"), "Forbidden"),
        (api_caller(nobody), "No workspace context"),
    ):
        response = call("GET", path + query)
        assert (response.status_code, response.json()["detail"]) == (403, reason)


def test_only_two_releases_of_one_product_are_compared(
    owner: ApiCaller, team_with_business_plan: Workspace, sample_team: Workspace
) -> None:
    gateway = Product.objects.create(name="Gateway", team=team_with_business_plan)
    firmware = Product.objects.create(name="Firmware", team=team_with_business_plan)
    old, new, other = (
        Release.objects.create(product=product, name=name)
        for product, name in ((gateway, "v1"), (gateway, "v2"), (firmware, "v1"))
    )

    def compare(call: ApiCaller, to_release_id: str):
        return call("GET", f"/release-diff?from_release_id={old.id}&to_release_id={to_release_id}")

    assert compare(owner, new.id).status_code == 200
    assert compare(owner, other.id).status_code == 400
    assert compare(owner, "no-such-id").status_code == 404
    assert compare(member_caller(sample_team, "owner"), new.id).status_code == 404


# --- The account --------------------------------------------------------------


@pytest.fixture
def signed_in(sample_user) -> Client:
    client = Client()
    client.force_login(sample_user)
    return client


@pytest.mark.parametrize(
    ("reason", "status", "error_code"), [(403, 403, "FORBIDDEN"), (409, 409, "CONFLICT"), (None, 500, "INTERNAL_ERROR")]
)
def test_an_account_that_cannot_be_deleted_says_why(
    signed_in: Client, reason: int | None, status: int, error_code: str
) -> None:
    refusal = ServiceResult.failure("Transfer the workspace first", reason)
    with patch("sbomify.apps.core.services.account_deletion.delete_user_account", return_value=refusal):
        response = signed_in.post("/api/v1/user/delete", {"confirmation": "Delete"}, content_type="application/json")

    assert (response.status_code, response.json()["error_code"]) == (status, error_code)
    assert response.json()["detail"] == "Transfer the workspace first"


def test_an_account_export_that_fails_says_nothing_about_why(signed_in: Client) -> None:
    assert signed_in.get("/api/v1/user/export").status_code == 200

    with patch(
        "sbomify.apps.core.services.data_export.export_user_data", side_effect=RuntimeError("db-7.internal is down")
    ):
        response = signed_in.get("/api/v1/user/export")

    assert (response.status_code, response.json()["error_code"]) == (500, "INTERNAL_ERROR")
    assert "db-7.internal" not in response.content.decode()
