"""Every endpoint that reads one private item asks who is reading.

One table of the read endpoints for products, components, releases and their
artifacts. A reader without a workspace role gets nothing, an id that does not
exist is not found, and a failure says nothing about itself.
"""

from __future__ import annotations

from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model
from django.core.paginator import Paginator
from django.db import OperationalError

from sbomify.apps.core.authz import SCOPE_PRESETS
from sbomify.apps.core.models import Component, Product, Release, ReleaseArtifact
from sbomify.apps.core.tests.api_caller import ApiCaller, api_caller, member_caller
from sbomify.apps.documents.models import Document
from sbomify.apps.sboms import cbom
from sbomify.apps.sboms.models import SBOM
from sbomify.apps.teams.models import Workspace
from sbomify.apps.vulnerability_scanning import vex

pytestmark = pytest.mark.django_db

LISTS = ["/products", "/components", "/releases"]
PAGED = [
    "/products/{product}/identifiers",
    "/products/{product}/links",
    "/components/{component}/sboms",
    "/components/{component}/documents",
    "/components/{component}/releases",
    "/releases?product_id={product}",
]
READS = [
    *PAGED,
    "/products/{product}",
    "/products/{product}/eol-readiness",
    "/products/{product}/download",
    "/products/{product}/cbom/download",
    "/components/{component}",
    "/components/{component}/vdr/download",
    "/releases/{release}",
    "/releases/{release}/download",
    "/releases/{release}/vex/download",
    "/releases/{release}/cbom/download",
    "/releases/{release}/vdr/download",
    "/releases/{release}/artifacts?mode=existing",
    "/releases/{release}/links",
    "/sboms/{sbom}/releases",
    "/documents/{document}/releases",
]
# These answer a reader who may not know of the item as if it did not exist.
HIDDEN = [path for path in READS if "/vdr/" in path]
SUMMARIES = ["/dashboard/summary?product_id={product}", "/dashboard/summary?component_id={component}"]


@pytest.fixture
def ids(team_with_business_plan: Workspace) -> dict[str, str]:
    workspace = team_with_business_plan
    product = Product.objects.create(name="Gateway", team=workspace, is_public=False)
    component = Component.objects.create(name="Library", team=workspace, visibility="private")
    component.products.add(product)
    release = Release.objects.create(product=product, name="v1")
    sbom = SBOM.objects.create(component=component, name="inventory", format="cyclonedx", version="1")
    document = Document.objects.create(component=component, name="Manual", version="1")
    for artifact in ({"sbom": sbom}, {"document": document}):
        ReleaseArtifact.objects.create(release=release, **artifact)
    return {
        "product": product.id,
        "component": component.id,
        "release": release.id,
        "sbom": sbom.id,
        "document": document.id,
    }


@pytest.fixture
def owner(sample_user) -> ApiCaller:
    return api_caller(sample_user)


@pytest.mark.parametrize("path", READS)
@pytest.mark.parametrize("reader", ["nobody", "guest", "owner elsewhere"])
def test_a_private_item_is_not_read_from_outside(
    team_with_business_plan: Workspace, sample_team: Workspace, ids: dict[str, str], path: str, reader: str
) -> None:
    call = {
        "nobody": lambda: api_caller(),
        "guest": lambda: member_caller(team_with_business_plan, "guest"),
        "owner elsewhere": lambda: member_caller(sample_team, "owner"),
    }[reader]()

    response = call("GET", path.format_map(ids))

    if path in HIDDEN:
        assert response.status_code == (401 if reader == "nobody" else 404)
    else:
        assert response.status_code in ({401, 403} if reader == "nobody" else {403}), response.content
    answer = response.content.decode()
    assert not [name for name in ("Gateway", "Library", "inventory", "Manual") if name in answer]


@pytest.mark.parametrize("path", [*READS, *SUMMARIES])
def test_an_id_that_does_not_exist_is_not_found(owner: ApiCaller, ids: dict[str, str], path: str) -> None:
    response = owner("GET", path.format_map(dict.fromkeys(ids, "no-such-id")))

    assert response.status_code == 404, response.content
    assert "not found" in response.json()["detail"].lower()


@pytest.mark.parametrize("path", LISTS)
def test_the_lists_of_a_workspace_need_a_role_in_it(team_with_business_plan: Workspace, path: str) -> None:
    Product.objects.create(name="Gateway", team=team_with_business_plan)

    guest = member_caller(team_with_business_plan, "guest")("GET", path)
    assert (guest.status_code, guest.json()["error_code"]) == (403, "FORBIDDEN")

    nobody = api_caller(get_user_model().objects.create_user(username="nobody", email="nobody@example.com"))
    response = nobody("GET", path)
    assert (response.status_code, response.json()["error_code"]) == (403, "NO_CURRENT_TEAM")


@pytest.mark.parametrize("path", LISTS)
def test_a_list_holds_only_what_belongs_to_the_workspace(
    owner: ApiCaller, sample_team: Workspace, ids: dict[str, str], path: str
) -> None:
    product = Product.objects.create(name="Theirs", team=sample_team)
    Component.objects.create(name="Theirs", team=sample_team)
    Release.objects.create(product=product, name="Theirs")

    response = owner("GET", path)

    assert response.status_code == 200
    assert ids[path[1:-1]] in [item["id"] for item in response.json()["items"]]
    assert "Theirs" not in response.content.decode()


@pytest.mark.parametrize("path", [*LISTS, "/releases?product_id={product}", "/dashboard/summary"])
def test_a_token_that_may_only_publish_reads_no_list(
    team_with_business_plan: Workspace, sample_user, ids: dict[str, str], path: str
) -> None:
    def read_with(scopes: list[str] | None) -> int:
        call = api_caller(sample_user, team=team_with_business_plan, scopes=scopes)
        return call("GET", path.format_map(ids)).status_code

    assert read_with(["artifact:publish"]) == 403
    assert read_with(SCOPE_PRESETS["read_only"]) == 200


@pytest.mark.parametrize("path", SUMMARIES)
def test_the_numbers_of_a_private_item_need_an_internal_role(
    team_with_business_plan: Workspace, sample_team: Workspace, owner: ApiCaller, ids: dict[str, str], path: str
) -> None:
    path = path.format_map(ids)
    for call in (api_caller(), member_caller(team_with_business_plan, "guest")):
        response = call("GET", path)
        assert (response.status_code, response.json()["error_code"]) == (403, "UNAUTHORIZED")

    mine = owner("GET", path).json()
    assert mine["total_components"] == 1
    assert [upload["sbom_name"] for upload in mine["latest_uploads"]] == ["inventory"]

    theirs = member_caller(sample_team, "owner")("GET", path)
    assert "inventory" not in theirs.content.decode()


@pytest.mark.parametrize("path", SUMMARIES)
def test_the_numbers_of_a_public_item_are_readable_but_empty_to_the_public(ids: dict[str, str], path: str) -> None:
    Product.objects.filter(pk=ids["product"]).update(is_public=True)
    Component.objects.filter(pk=ids["component"]).update(visibility="gated")

    response = api_caller()("GET", path.format_map(ids))

    assert response.status_code == 200
    assert response.json() == {"total_products": 0, "total_components": 0, "latest_uploads": []}


@pytest.mark.parametrize("path", [*LISTS, *PAGED])
def test_a_list_that_cannot_be_read_says_nothing_about_why(owner: ApiCaller, ids: dict[str, str], path: str) -> None:
    with patch.object(Paginator, "page", side_effect=OperationalError("db-7.internal is down")):
        response = owner("GET", path.format_map(ids))

    assert response.status_code == 500
    assert response.json()["error_code"] == "INTERNAL_ERROR"
    assert "db-7.internal" not in response.content.decode()


def test_a_product_is_readable_when_its_latest_release_cannot_be_made(owner: ApiCaller, ids: dict[str, str]) -> None:
    with patch.object(Release, "get_or_create_latest_release", side_effect=OperationalError("lock timeout")):
        response = owner("GET", f"/products/{ids['product']}")

    assert (response.status_code, response.json()["name"]) == (200, "Gateway")


# --- Downloads ----------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "/products/{product}/download?format=xml",
        "/products/{product}/download?version=9.9",
        "/products/{product}/cbom/download?version=1.4",
        "/releases/{release}/download?format=xml",
        "/releases/{release}/download?format=spdx&version=9.9",
        "/releases/{release}/cbom/download?version=1.4",
    ],
)
def test_a_format_that_is_not_offered_is_the_callers_mistake(owner: ApiCaller, ids: dict[str, str], path: str) -> None:
    response = owner("GET", path.format_map(ids))

    assert (response.status_code, response.json()["error_code"]) == (400, "BAD_REQUEST")


@pytest.mark.parametrize("item", ["product", "release"])
def test_an_sbom_that_cannot_be_built_says_nothing_about_why(owner: ApiCaller, ids: dict[str, str], item: str) -> None:
    with patch(f"sbomify.apps.core.apis.get_{item}_sbom_package", side_effect=OSError("/srv/secret is full")):
        response = owner("GET", f"/{item}s/{ids[item]}/download")

    assert response.status_code == 500
    assert response.json()["detail"] == f"Error generating {item} SBOM"
    assert "/srv/secret" not in response.content.decode()


@pytest.mark.parametrize(("kind", "module"), [("vex", vex), ("cbom", cbom)], ids=["vex", "cbom"])
def test_a_release_without_one_has_none_to_download(
    owner: ApiCaller, ids: dict[str, str], mocker, kind: str, module
) -> None:
    """That there is none is remembered too, so asking again does not search again."""
    build = mocker.spy(module, f"build_release_{kind}")

    for _ in range(2):
        response = owner("GET", f"/releases/{ids['release']}/{kind}/download")

        assert (response.status_code, response.json()["error_code"]) == (404, "NOT_FOUND")

    assert build.call_count == 1


def test_a_product_without_crypto_has_no_cbom(owner: ApiCaller, ids: dict[str, str]) -> None:
    response = owner("GET", f"/products/{ids['product']}/cbom/download")

    assert (response.status_code, response.json()["error_code"]) == (404, "NOT_FOUND")


def test_a_component_or_release_without_an_sbom_has_no_vulnerability_report(
    owner: ApiCaller, ids: dict[str, str]
) -> None:
    SBOM.objects.all().delete()

    for path in HIDDEN:
        response = owner("GET", path.format_map(ids))
        assert (response.status_code, response.json()["error_code"]) == (404, "NOT_FOUND")
