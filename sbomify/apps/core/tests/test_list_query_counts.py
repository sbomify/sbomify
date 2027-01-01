"""A list costs the same number of queries however many rows it returns, and answers each reader as before.

Every per-row query a list drops may have been an access decision, so next to
each count is a check that the rows still read as they do one at a time.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest
from django.contrib.auth import get_user_model
from django.db import connection
from django.test import Client, RequestFactory
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from sbomify.apps.access_tokens.models import AccessToken
from sbomify.apps.access_tokens.utils import create_personal_access_token
from sbomify.apps.core.models import Component, Product, Release, ReleaseArtifact
from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.documents.models import Document
from sbomify.apps.teams.models import Member, Workspace

pytestmark = pytest.mark.django_db

VISIBILITIES = (Component.Visibility.PUBLIC, Component.Visibility.GATED, Component.Visibility.PRIVATE)


def _queries(client: Client, url: str, **headers: str) -> int:
    client.get(url, **headers)  # the first read may create what the later ones only find
    with CaptureQueriesContext(connection) as captured:
        assert client.get(url, **headers).status_code == 200
    return len(captured)


def _add_rows(team: Workspace, start: int, stop: int) -> None:
    """Products of both visibilities, each with a public, a gated and a private component of its own."""
    for i in range(start, stop):
        product = Product.objects.create(
            name=f"Product {i:02d}", team=team, is_public=bool(i % 2), custom_metadata={"n": str(i)}
        )
        for visibility in VISIBILITIES:
            component = Component.objects.create(
                name=f"Component {i:02d} {visibility}", team=team, visibility=visibility, custom_metadata={"n": str(i)}
            )
            component.nda_document = Document.objects.create(name="NDA", component=component)
            component.save()
            product.components.add(component)


def _session(team: Workspace, role: str) -> Client:
    user = get_user_model().objects.create_user(username=f"list-{role}", email=f"list-{role}@example.com")
    Member.objects.create(team=team, user=user, role=role)
    client = Client()
    setup_authenticated_client_session(client, team, user)
    return client


def _token(*scopes: str) -> Callable[[Workspace], Client]:
    def client(team: Workspace) -> Client:
        owner = Member.objects.get(team=team, role="owner").user
        encoded = create_personal_access_token(owner)
        AccessToken.objects.create(
            user=owner, encoded_token=encoded, description="list", team=team, scopes=list(scopes) or None
        )
        return Client(HTTP_AUTHORIZATION=f"Bearer {encoded}")

    return client


READERS: dict[str, Callable[[Workspace], Client]] = {
    "admin": lambda team: _session(team, "admin"),
    "member": lambda team: _session(team, "member"),
    "operator": lambda team: _session(team, "operator"),
    "full_token": _token(),
    "product_token": _token("product:read"),
    "component_token": _token("component:read_internal"),
}


@pytest.fixture
def team(team_with_business_plan) -> Workspace:
    _add_rows(team_with_business_plan, 0, 3)
    return team_with_business_plan


@pytest.mark.parametrize("name", ["list_products", "list_components", "list_all_releases"])
def test_more_rows_take_no_more_queries(team, authenticated_web_client, name):
    url = reverse(f"api-1:{name}") + "?page_size=-1"
    before = _queries(authenticated_web_client, url)

    _add_rows(team, 3, 12)

    assert _queries(authenticated_web_client, url) == before


@pytest.mark.parametrize("reader", READERS)
@pytest.mark.parametrize(("many", "one"), [("products", "product"), ("components", "component")])
def test_a_list_shows_a_reader_what_the_single_item_does(team, reader, many, one):
    client = READERS[reader](team)
    listed = client.get(reverse(f"api-1:list_{many}") + "?page_size=-1")

    if (reader, many) in {("product_token", "components"), ("component_token", "products")}:
        assert listed.status_code == 403
        return
    items = listed.json()["items"]
    assert len(items) == {"products": 3, "components": 9}[many]
    for item in items:
        assert item == client.get(reverse(f"api-1:get_{one}", args=[item["id"]])).json()


def test_a_token_that_cannot_read_components_is_not_told_of_private_ones(team):
    items = READERS["product_token"](team).get(reverse("api-1:list_products")).json()["items"]

    assert {component["visibility"] for item in items for component in item["components"]} == {"public", "gated"}
    assert {item["component_count"] for item in items} == {2}


@pytest.mark.parametrize("name", ["list_products", "list_components", "list_all_releases"])
def test_guests_and_anonymous_callers_are_still_refused(team, name):
    url = reverse(f"api-1:{name}")

    assert _session(team, "guest").get(url).status_code == 403
    assert Client().get(url).status_code in (401, 403)


def test_one_workspace_does_not_answer_for_another(team, sample_user):
    from sbomify.apps.core.apis import _workspace_can

    other = Workspace.objects.create(name="Other")
    Member.objects.create(team=other, user=sample_user, role="guest")
    request = RequestFactory().get("/")
    request.user = sample_user
    allowed = _workspace_can(request)

    assert allowed("component:read_internal", Component.objects.filter(team=team).first()) is True
    assert allowed("component:read_internal", Component.objects.create(name="Theirs", team=other)) is False
    assert allowed("component:read_internal", Component.objects.filter(team=team).last()) is True


@pytest.mark.parametrize("name", ["list_products", "list_all_releases"])
def test_a_list_still_creates_the_missing_latest_releases(team, authenticated_web_client, name):
    products = list(Product.objects.filter(team=team))
    Release.objects.filter(product=products[0], name="latest").delete()

    authenticated_web_client.get(reverse(f"api-1:{name}"))

    latest = Release.objects.filter(product__in=products, name="latest", is_latest=True)
    assert set(latest.values_list("product_id", flat=True)) == {product.id for product in products}
    assert latest.get(product=products[0]).artifacts.count() == 3


@pytest.mark.parametrize("view", ["documents_table", "documents_table_public"])
def test_more_documents_take_no_more_queries_for_the_table(team, authenticated_web_client, view):
    component = Component.objects.filter(team=team, visibility=Component.Visibility.PUBLIC).first()
    release = Release.objects.create(product=component.products.first(), name="v1")
    url = reverse(f"documents:{view}", args=[component.id])

    def add_documents(start: int, stop: int) -> None:
        for i in range(start, stop):
            document = Document.objects.create(name=f"document {i}", version=str(i), component=component)
            ReleaseArtifact.objects.create(release=release, document=document)

    add_documents(0, 3)
    before = _queries(authenticated_web_client, url, HTTP_HX_REQUEST="true")
    add_documents(3, 12)

    assert _queries(authenticated_web_client, url, HTTP_HX_REQUEST="true") == before
