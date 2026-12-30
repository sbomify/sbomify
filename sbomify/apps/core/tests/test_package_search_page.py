"""The packages page and the search bar's package answers.

The page is where "which components and releases ship log4j 2.14?" is read;
the search bar's rows lead there. Both read the package index through
``search_packages`` and ``package_suggestions``.
"""

from __future__ import annotations

from urllib.parse import urlencode

import pytest
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from sbomify.apps.core.models import Component, Product, Release, ReleaseArtifact
from sbomify.apps.core.spotlight import search_destinations
from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.sboms.models import SBOM, ArtifactPackage
from sbomify.apps.teams.models import Member


def indexed(component: Component, version: str, *packages: tuple[str, str], indexed: bool | None = True) -> SBOM:
    sbom = SBOM.objects.create(
        name=component.name, version=version, format="cyclonedx", sbom_filename=f"{version}.json", component=component
    )
    ArtifactPackage.objects.bulk_create(
        ArtifactPackage(
            sbom=sbom,
            workspace_id=component.team_id,
            name=name,
            version=package_version,
            purl=f"pkg:maven/org.apache.logging.log4j/{name}@{package_version}",
            ecosystem="maven",
            namespace="org.apache.logging.log4j",
            match_name=name,
        )
        for name, package_version in packages
    )
    SBOM.objects.filter(pk=sbom.pk).update(packages_indexed=indexed)
    return sbom


@pytest.fixture
def member(sample_team_with_owner_member) -> Member:
    return sample_team_with_owner_member


@pytest.fixture
def client_for(member) -> Client:
    client = Client()
    setup_authenticated_client_session(client, member.team, member.user)
    return client


def page(client: Client, q: str | None = None, **headers: str) -> str:
    response = client.get(reverse("core:package_search"), {"q": q} if q is not None else {}, **headers)
    assert response.status_code == 200
    return response.content.decode()


@pytest.mark.django_db
def test_the_page_needs_a_sign_in(client):
    assert client.get(reverse("core:package_search")).status_code == 302


@pytest.mark.django_db
def test_a_guest_is_sent_away(member, guest_user):
    Member.objects.create(team=member.team, user=guest_user, role="guest")
    client = Client()
    setup_authenticated_client_session(client, member.team, guest_user)

    assert client.get(reverse("core:package_search"), {"q": "log4j"}).status_code == 302


@pytest.mark.django_db
def test_before_a_search_the_page_says_what_to_type(client_for):
    html = page(client_for)

    assert "Search by package name, name and version (log4j-core 2.14), or purl." in html


@pytest.mark.django_db
def test_a_search_lists_each_version_and_where_it_ships(client_for, member):
    component = Component.objects.create(name="payments", team=member.team)
    old = indexed(component, "3.2.0", ("log4j-core", "2.14.1"))
    indexed(component, "4.0.0", ("log4j-core", "2.17.1"))
    product = Product.objects.create(name="Shop", team=member.team)
    release = Release.objects.create(product=product, name="3.2", version="3.2", archived_at=timezone.now())
    ReleaseArtifact.objects.create(release=release, sbom=old)

    html = page(client_for, "log4j")

    assert "log4j-core" in html
    assert "2.14.1" in html and "2.17.1" in html
    assert reverse("core:component_details", kwargs={"component_id": component.id}) in html
    assert reverse("core:release_details", kwargs={"product_id": product.id, "release_id": release.id}) in html
    assert "Shop 3.2 (Archived)" in html


@pytest.mark.django_db
def test_no_results_say_so(client_for):
    html = page(client_for, "nothing-ships-this")

    assert "No component or release includes this package." in html


@pytest.mark.django_db
def test_unread_artifacts_are_counted(client_for, member):
    component = Component.objects.create(name="pending", team=member.team)
    indexed(component, "1.0", indexed=None)

    html = page(client_for, "log4j")

    assert "1 artifact was not searched yet, so these results may be incomplete." in html


@pytest.mark.django_db
def test_a_refresh_returns_the_results_alone(client_for, member):
    indexed(Component.objects.create(name="payments", team=member.team), "1.0", ("log4j-core", "2.14.1"))

    html = page(client_for, "log4j", HTTP_HX_REQUEST="true")

    assert "log4j-core" in html
    assert "<h1" not in html


@pytest.mark.django_db
def test_the_results_refresh_when_the_index_changes(client_for):
    html = page(client_for, "log4j")

    assert "packages_indexed" in html and "resync" in html


@pytest.mark.django_db
def test_the_search_bar_summarises_each_package(client_for, member):
    indexed(Component.objects.create(name="a", team=member.team), "1.0", ("log4j-core", "2.17.1"))
    indexed(Component.objects.create(name="b", team=member.team), "1.0", ("log4j-core", "2.14.1"))

    results = client_for.get(reverse("core:search"), {"q": "log4j"}).json()["results"]

    [row] = [row for row in results if row["section"] == "packages"]
    assert row["title"] == "log4j-core · 2.14.1, 2.17.1 · 2 components"
    assert row["url"] == reverse("core:package_search") + "?" + urlencode(
        {"q": "pkg:maven/org.apache.logging.log4j/log4j-core"}
    )
    assert row["section_label"] == "Packages"


@pytest.mark.django_db
def test_a_package_with_many_versions_names_the_first_few(client_for, member):
    component = Component.objects.create(name="a", team=member.team)
    indexed(component, "1.0", *(("log4j-core", f"2.{minor}.0") for minor in range(1, 7)))

    results = client_for.get(reverse("core:search"), {"q": "log4j"}).json()["results"]

    [row] = [row for row in results if row["section"] == "packages"]
    assert row["title"] == "log4j-core · 2.1.0, 2.2.0, 2.3.0 and 3 more · 1 component"


def test_the_page_is_a_destination():
    titles = [row["title"] for row in search_destinations("purl", role="member", workspace_key="abc")]

    assert "Package search" in titles
