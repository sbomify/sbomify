"""Searching the package index: what a query matches, and what an answer carries.

The question is "which of my components and releases ship this package?", so a
wrong "no" is the costly answer. These tests pin matching (name prefix, version
at a dot boundary, purl and namespace forms), the workspace and scope filters a
read applies whatever the rows say, and the count of artifacts not yet read.
"""

from __future__ import annotations

from io import StringIO

import pytest
from django.core.cache import cache
from django.core.management import call_command
from django.utils import timezone

from sbomify.apps.core.models import Component, Product, Release, ReleaseArtifact
from sbomify.apps.sboms import package_index
from sbomify.apps.sboms.models import ArtifactPackage
from sbomify.apps.sboms.package_index import sync_component_packages
from sbomify.apps.sboms.services.package_search import (
    PackageQuery,
    package_suggestions,
    parse_package_query,
    search_packages,
)
from sbomify.apps.sboms.tests.package_fixtures import cyclonedx, upload
from sbomify.apps.sboms.utils import SBOMContentMissingError
from sbomify.apps.teams.models import Workspace


def library(name: str, version: str, purl: str = "", **extra: object) -> dict[str, object]:
    return {"type": "library", "name": name, "version": version, "purl": purl, **extra}


def log4j(version: str, qualifiers: str = "") -> dict[str, object]:
    return library("log4j-core", version, f"pkg:maven/org.apache.logging.log4j/log4j-core@{version}{qualifiers}")


@pytest.fixture
def workspace(team_with_business_plan: Workspace) -> Workspace:
    cache.clear()
    return team_with_business_plan


def shipped(artifacts, workspace: Workspace, name: str, *components: dict[str, object]) -> Component:
    """A component whose newest SBOM declares ``components``, indexed."""
    component = Component.objects.create(name=name, team=workspace)
    upload(artifacts, component, "1.0", cyclonedx(*components))
    sync_component_packages(component.id)
    return component


def found(workspace: Workspace, text: str) -> dict[str, list[str]]:
    """``{package name: [versions]}`` for a search."""
    result = search_packages(workspace.id, text)
    assert result.ok, result.error
    return {item["name"]: [entry["version"] for entry in item["versions"]] for item in result.value["items"]}


# ---------------------------------------------------------------------------
# Reading a query
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Log4j", PackageQuery(name="log4j")),
        ("log4j 2.14", PackageQuery(name="log4j", version="2.14")),
        ("log4j-core@2.14", PackageQuery(name="log4j-core", version="2.14")),
        ("@angular/core", PackageQuery(name="core", namespace="@angular", whole="@angular/core")),
        ("@angular/core@17.1", PackageQuery(name="core", version="17.1", namespace="@angular", whole="@angular/core")),
        (
            "org.apache.logging.log4j:log4j-core",
            PackageQuery(
                name="log4j-core", namespace="org.apache.logging.log4j", whole="org.apache.logging.log4j:log4j-core"
            ),
        ),
        (
            "github.com/gin-gonic/gin",
            PackageQuery(name="gin", namespace="github.com/gin-gonic", whole="github.com/gin-gonic/gin"),
        ),
        (
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar",
            PackageQuery(
                name="log4j-core", version="2.14.1", ecosystem="maven", namespace="org.apache.logging.log4j", exact=True
            ),
        ),
        ("pkg:npm/left-pad", PackageQuery(name="left-pad", ecosystem="npm", namespace="", exact=True)),
        ("PKG:npm/left-pad", PackageQuery(name="left-pad", ecosystem="npm", namespace="", exact=True)),
    ],
)
def test_parse(text, expected):
    assert parse_package_query(text) == expected


@pytest.mark.parametrize("text", ["", " ", "a", " b ", "pkg:"])
def test_parse_refuses_what_cannot_be_searched(text):
    assert parse_package_query(text) is None


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_name_prefix(artifacts, workspace):
    shipped(artifacts, workspace, "payments", log4j("2.14.1"), library("log4j-api", "2.14.1"), library("slf4j", "1.7"))

    assert found(workspace, "log4j") == {"log4j-api": ["2.14.1"], "log4j-core": ["2.14.1"]}
    assert found(workspace, "LOG4J-C") == {"log4j-core": ["2.14.1"]}


@pytest.mark.django_db
def test_version_prefix_respects_the_dot(artifacts, workspace):
    shipped(artifacts, workspace, "a", log4j("2.14.1"))
    shipped(artifacts, workspace, "b", log4j("2.140.0"))
    shipped(artifacts, workspace, "c", log4j("12.14.0"))
    shipped(artifacts, workspace, "d", log4j("2.14"))

    assert found(workspace, "log4j-core 2.14") == {"log4j-core": ["2.14", "2.14.1"]}


@pytest.mark.django_db
def test_purl_matches_with_or_without_version_and_ignores_qualifiers(artifacts, workspace):
    shipped(artifacts, workspace, "a", log4j("2.14.1", "?type=jar"))
    shipped(artifacts, workspace, "b", library("log4j-core", "2.14.1", "pkg:maven/com.example/log4j-core@2.14.1"))

    base = "pkg:maven/org.apache.logging.log4j/log4j-core"
    assert found(workspace, base) == {"log4j-core": ["2.14.1"]}
    assert found(workspace, f"{base}@2.14.1")["log4j-core"] == ["2.14.1"]
    assert found(workspace, f"{base}@2.17.1") == {}
    [item] = search_packages(workspace.id, base).value["items"]
    assert item["namespace"] == "org.apache.logging.log4j", "the com.example fork is another package"


@pytest.mark.django_db
def test_namespace_forms_match_the_purl_namespace(artifacts, workspace):
    shipped(artifacts, workspace, "web", library("core", "17.1.0", "pkg:npm/%40angular/core@17.1.0"))
    shipped(artifacts, workspace, "other", library("core", "1.0.0", "pkg:npm/core@1.0.0"))
    shipped(artifacts, workspace, "java", log4j("2.14.1"))

    assert found(workspace, "@angular/core") == {"core": ["17.1.0"]}
    assert found(workspace, "org.apache.logging.log4j:log4j") == {"log4j-core": ["2.14.1"]}


@pytest.mark.django_db
def test_namespace_form_matches_a_whole_declared_name(artifacts, workspace):
    component = Component.objects.create(name="spdx", team=workspace)
    upload(
        artifacts,
        component,
        "1.0",
        {"packages": [{"name": "org.apache.logging.log4j:log4j-core", "versionInfo": "2.14.1"}]},
        format="spdx",
    )
    sync_component_packages(component.id)

    assert found(workspace, "org.apache.logging.log4j:log4j-core") == {
        "org.apache.logging.log4j:log4j-core": ["2.14.1"]
    }


@pytest.mark.django_db
def test_pypi_names_fold_separators(artifacts, workspace):
    shipped(artifacts, workspace, "py", library("zope.interface", "5.0", "pkg:pypi/zope.interface@5.0"))

    assert found(workspace, "zope_interface") == {"zope.interface": ["5.0"]}


# ---------------------------------------------------------------------------
# What a read filters, whatever the rows say
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_another_workspace_never_appears(artifacts, workspace, team_with_community_plan):
    shipped(artifacts, team_with_community_plan, "theirs", log4j("2.14.1"))

    assert found(workspace, "log4j") == {}


@pytest.mark.django_db
def test_a_moved_component_leaves_the_old_workspace(artifacts, workspace, team_with_community_plan):
    component = shipped(artifacts, workspace, "moving", log4j("2.14.1"))

    Component.objects.filter(pk=component.pk).update(team=team_with_community_plan)

    assert found(workspace, "log4j") == {}, "the rows still name the old workspace; the component does not"


@pytest.mark.django_db
def test_another_workspaces_releases_and_products_never_appear(artifacts, workspace, team_with_community_plan):
    """A component that moved keeps the old workspace's release pins; those are the old workspace's business."""
    component = shipped(artifacts, workspace, "payments", log4j("2.14.1"))
    theirs = Product.objects.create(name="Their product", team=team_with_community_plan)
    their_release = Release.objects.create(product=theirs, name="9.9", version="9.9")
    ReleaseArtifact.objects.create(release=their_release, sbom=component.sbom_set.get())

    [item] = search_packages(workspace.id, "log4j-core").value["items"]
    [version] = item["versions"]

    assert version["releases"] == []
    assert "Their product" not in [product["name"] for product in version["products"]]


@pytest.mark.django_db
def test_rows_of_an_out_of_scope_artifact_never_appear(artifacts, workspace):
    component = Component.objects.create(name="payments", team=workspace)
    old = upload(artifacts, component, "0.9", cyclonedx(log4j("2.14.1")))
    upload(artifacts, component, "1.0", cyclonedx(library("left-pad", "1.3.0")))
    sync_component_packages(component.id)
    ArtifactPackage.objects.create(
        sbom=old, workspace=workspace, name="log4j-core", version="2.14.1", match_name="log4j-core"
    )

    assert found(workspace, "log4j") == {}


# ---------------------------------------------------------------------------
# What an answer carries
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_components_releases_and_products(artifacts, workspace):
    shop = Product.objects.create(name="Shop", team=workspace)
    backend = Product.objects.create(name="Backend", team=workspace)
    component = Component.objects.create(name="payments", team=workspace)
    component.products.add(shop)
    old = upload(artifacts, component, "3.2.0", cyclonedx(log4j("2.14.1")))
    archived = Release.objects.create(product=backend, name="3.2", version="3.2", archived_at=timezone.now())
    ReleaseArtifact.objects.create(release=archived, sbom=old)
    current = upload(artifacts, component, "4.0.0", cyclonedx(log4j("2.17.1")))
    rolling = Release.objects.filter(product=shop, is_latest=True).first() or Release.objects.create(
        product=shop, name="latest", is_latest=True
    )
    ReleaseArtifact.objects.get_or_create(release=rolling, sbom=current)
    sync_component_packages(component.id)

    [item] = search_packages(workspace.id, "log4j-core").value["items"]
    old_version, new_version = item["versions"]

    assert old_version["version"] == "2.14.1"
    assert old_version["components"] == [
        {"id": component.id, "name": "payments", "artifact_id": old.id, "artifact_version": "3.2.0", "latest": False}
    ]
    assert old_version["releases"] == [
        {"id": archived.id, "version": "3.2", "product_id": backend.id, "product_name": "Backend", "state": "archived"}
    ]
    assert [product["name"] for product in old_version["products"]] == ["Backend"]

    assert new_version["components"][0]["latest"] is True
    assert new_version["releases"] == [], "the rolling latest release pins what components already list"
    assert [product["name"] for product in new_version["products"]] == ["Shop"]


@pytest.mark.django_db
def test_versions_sort_naturally(artifacts, workspace):
    shipped(artifacts, workspace, "a", log4j("2.14.1"))
    shipped(artifacts, workspace, "b", log4j("2.9.0"))

    assert found(workspace, "log4j-core") == {"log4j-core": ["2.9.0", "2.14.1"]}


@pytest.mark.django_db
def test_a_version_with_other_digits_still_sorts(artifacts, workspace):
    """str.isdigit() accepts superscripts that int() refuses; one such version must not break the search."""
    shipped(artifacts, workspace, "a", library("odd", "1\u00b2"), library("odd", "2.0"))

    assert found(workspace, "odd") == {"odd": ["1\u00b2", "2.0"]}


@pytest.mark.django_db
def test_a_page_past_the_end_is_empty_not_an_error(artifacts, workspace):
    shipped(artifacts, workspace, "a", log4j("2.14.1"))

    result = search_packages(workspace.id, "log4j", page=10**20)

    assert result.ok
    assert result.value["items"] == []


@pytest.mark.django_db
def test_pages_by_package(artifacts, workspace):
    shipped(artifacts, workspace, "a", library("lib-a", "1"), library("lib-b", "1"), library("lib-c", "1"))

    first = search_packages(workspace.id, "lib-", page=1, page_size=2).value
    second = search_packages(workspace.id, "lib-", page=2, page_size=2).value

    assert (first["total"], [i["name"] for i in first["items"]]) == (3, ["lib-a", "lib-b"])
    assert [i["name"] for i in second["items"]] == ["lib-c"]


@pytest.mark.django_db
def test_a_query_that_cannot_be_searched_is_refused(workspace):
    result = search_packages(workspace.id, " a ")

    assert not result.ok
    assert result.status_code == 400


# ---------------------------------------------------------------------------
# Artifacts not read yet
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_not_searched_counts_pending_and_unreadable(artifacts, workspace, mocker):
    mocker.patch.object(package_index, "enqueue_component_sync")
    shipped(artifacts, workspace, "read", log4j("2.14.1"))
    broken = Component.objects.create(name="broken", team=workspace)
    upload(artifacts, broken, "1.0", SBOMContentMissingError("gone"))
    sync_component_packages(broken.id)
    pending = Component.objects.create(name="pending", team=workspace)
    upload(artifacts, pending, "1.0", cyclonedx(log4j("2.14.1")))

    assert search_packages(workspace.id, "log4j").value["not_searched"] == 2


@pytest.mark.django_db
def test_a_search_enqueues_unread_components_once_per_window(artifacts, workspace, mocker):
    enqueue = mocker.patch.object(package_index, "enqueue_component_sync")
    pending = Component.objects.create(name="pending", team=workspace)
    upload(artifacts, pending, "1.0", cyclonedx(log4j("2.14.1")))
    enqueue.reset_mock()

    search_packages(workspace.id, "log4j")
    search_packages(workspace.id, "log4j")

    enqueue.assert_called_once_with(pending.id)


# ---------------------------------------------------------------------------
# The spotlight's summary
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_suggestions_summarise_each_package(artifacts, workspace):
    shipped(artifacts, workspace, "a", log4j("2.17.1"))
    shipped(artifacts, workspace, "b", log4j("2.14.1"), library("left-pad", "1.3.0"))

    assert package_suggestions("log4j", workspace.id, 10) == [
        {
            "name": "log4j-core",
            "ecosystem": "maven",
            "namespace": "org.apache.logging.log4j",
            "versions": ["2.14.1", "2.17.1"],
            "components": 2,
            "purl_base": "pkg:maven/org.apache.logging.log4j/log4j-core",
        }
    ]
    assert package_suggestions("x", workspace.id, 10) == []


# ---------------------------------------------------------------------------
# Backfill
# ---------------------------------------------------------------------------


def backfill(*args: str) -> str:
    out = StringIO()
    call_command("backfill_package_index", *args, stdout=out)
    return out.getvalue()


@pytest.mark.django_db
def test_backfill_indexes_what_is_searchable(artifacts, workspace, mocker):
    mocker.patch.object(package_index, "enqueue_component_sync")
    component = Component.objects.create(name="payments", team=workspace)
    old = upload(artifacts, component, "1.0", cyclonedx(log4j("2.14.1")))
    upload(artifacts, component, "2.0", cyclonedx(log4j("2.17.1")))

    output = backfill()

    assert found(workspace, "log4j-core") == {"log4j-core": ["2.17.1"]}
    assert old.id not in artifacts.reads, "an artifact no search returns is not read"
    assert "Indexed 1 artifacts (1 packages)" in output


@pytest.mark.django_db
def test_backfill_one_component(artifacts, workspace, mocker):
    mocker.patch.object(package_index, "enqueue_component_sync")
    one = Component.objects.create(name="one", team=workspace)
    upload(artifacts, one, "1.0", cyclonedx(log4j("2.14.1")))
    other = Component.objects.create(name="other", team=workspace)
    upload(artifacts, other, "1.0", cyclonedx(library("left-pad", "1.3.0")))

    backfill("--component", one.id)

    assert found(workspace, "log4j-core") == {"log4j-core": ["2.14.1"]}
    assert found(workspace, "left-pad") == {}


@pytest.mark.django_db
def test_backfill_retries_unreadable_artifacts_when_asked(artifacts, workspace, mocker):
    mocker.patch.object(package_index, "enqueue_component_sync")
    component = Component.objects.create(name="payments", team=workspace)
    sbom = upload(artifacts, component, "1.0", SBOMContentMissingError("gone"))
    backfill()
    artifacts.documents[sbom.id] = cyclonedx(log4j("2.14.1"))

    backfill()
    assert found(workspace, "log4j-core") == {}

    output = backfill("--retry-unreadable")
    assert found(workspace, "log4j-core") == {"log4j-core": ["2.14.1"]}
    assert "Indexed 1 artifacts" in output


@pytest.mark.django_db
def test_a_second_backfill_reads_nothing(artifacts, workspace, mocker):
    mocker.patch.object(package_index, "enqueue_component_sync")
    component = Component.objects.create(name="payments", team=workspace)
    sbom = upload(artifacts, component, "1.0", cyclonedx(log4j("2.14.1")))
    backfill()

    output = backfill()

    assert artifacts.reads[sbom.id] == 1
    assert "Indexed 0 artifacts (0 packages)" in output
