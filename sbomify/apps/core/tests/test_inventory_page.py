"""The unified inventory preserves workspace boundaries and assessment meaning."""

from __future__ import annotations

import re
from typing import Any

import pytest
from django.db import connection
from django.test import Client, RequestFactory
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from pytest_mock import MockerFixture

from sbomify.apps.core.models import Component, Product, Release, ReleaseArtifact
from sbomify.apps.core.services.inventory_page import build_inventory_context
from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.plugins.models import AssessmentRun
from sbomify.apps.sboms.models import SBOM
from sbomify.apps.teams.models import Member, Workspace

pytestmark = pytest.mark.django_db


def inventory(member: Member, **params: str) -> dict:
    request = RequestFactory().get("/products/", params)
    request.user = member.user
    request.session = {"current_workspace": {"key": member.team.key, "role": "owner"}}
    result = build_inventory_context(request)
    assert result.ok, result.error
    assert result.value is not None
    return result.value["inventory"]


def scan(component: Component, advisory: str | None = None, sbom: SBOM | None = None) -> SBOM:
    sbom = sbom or SBOM.objects.create(
        name="bom",
        component=component,
        version=str(SBOM.objects.filter(component=component).count() + 1),
        format="cyclonedx",
    )
    findings = [{"id": advisory, "severity": "high", "component": {"name": "pkg", "version": "1"}}] if advisory else []
    run = AssessmentRun.objects.create(
        sbom=sbom,
        plugin_name="osv",
        category="security",
        status="completed",
        result={"findings": findings, "summary": {"total_findings": len(findings)}},
    )
    from sbomify.apps.vulnerability_scanning.findings import sync_findings

    sync_findings(run)
    return sbom


def test_inventory_distinguishes_unassessed_clear_and_documents(sample_team_with_owner_member: Member) -> None:
    member = sample_team_with_owner_member
    empty = Component.objects.create(team=member.team, name="Unscanned")
    clean = Component.objects.create(team=member.team, name="Clean")
    document = Component.objects.create(team=member.team, name="Guide", component_type="document")
    scan(clean)
    assert [r["id"] for r in inventory(member, view="components", risk="unassessed")["rows"]] == [empty.id]
    assert [r["id"] for r in inventory(member, view="components", risk="clear")["rows"]] == [clean.id]
    rows = {r["id"]: r for r in inventory(member, view="components")["rows"]}
    assert not rows[document.id]["security_applicable"]
    # A component with nothing uploaded says so, rather than waiting on a scan that cannot run.
    assert rows[empty.id]["scan_label"] == "No SBOM"
    assert rows[clean.id]["scan_label"] == "Scanned"


def test_product_scope_and_security_rollup(sample_team_with_owner_member: Member) -> None:
    member = sample_team_with_owner_member
    local = Component.objects.create(team=member.team, name="Local")
    foreign = Component.objects.create(team=Workspace.objects.create(name="Other"), name="Secret")
    scan(local, "CVE-LOCAL")
    scan(foreign, "CVE-SECRET")
    product = Product.objects.create(team=member.team, name="Local product")
    product.components.add(local)
    Product.objects.create(team=foreign.team, name="Secret product").components.add(foreign)
    row = inventory(member)["rows"][0]
    assert row["component_count"] == 1
    assert row["counts"]["high"] == 1
    assert row["missing_sboms"] == 0
    assert "Secret" not in str(inventory(member, view="components"))


def test_release_uses_pinned_artifacts_and_excludes_foreign_joins(sample_team_with_owner_member: Member) -> None:
    member = sample_team_with_owner_member
    component = Component.objects.create(team=member.team, name="Library")
    old = scan(component, "CVE-PINNED")
    scan(component)  # The latest component SBOM is now clean.
    product = Product.objects.create(team=member.team, name="Product")
    release = Release.objects.create(product=product, name="v1")
    ReleaseArtifact.objects.create(release=release, sbom=old)
    foreign = Component.objects.create(team=Workspace.objects.create(name="Other"), name="Secret")
    ReleaseArtifact.objects.bulk_create([ReleaseArtifact(release=release, sbom=scan(foreign, "CVE-FOREIGN"))])
    row = next(r for r in inventory(member, view="releases")["rows"] if r["id"] == release.id)
    assert row["counts"]["high"] == 1
    assert row["unassessed"] == 0


def test_filters_sort_and_pagination_preserve_query(sample_team_with_owner_member: Member) -> None:
    member = sample_team_with_owner_member
    for n in range(12):
        Product.objects.create(team=member.team, name=f"Product {n:02}", is_public=True)
    Product.objects.create(team=member.team, name="Private")
    result = inventory(member, visibility="public", sort="name", direction="desc", page="2", search="Product")
    assert len(result["rows"]) == 2
    assert result["rows"][0]["name"] == "Product 01"
    assert result["page"].paginator.count == 12
    assert "visibility=public" in result["query"]
    assert "search=Product" in result["headers"][0]["href"]
    assert inventory(member, page="bogus", sort="bogus", per_page="0")["page"].number == 1


def test_live_membership_required_even_with_cached_owner_role(sample_team_with_owner_member: Member) -> None:
    member = sample_team_with_owner_member
    member.role = "guest"
    member.save(update_fields=["role"])
    request = RequestFactory().get("/products/")
    request.user = member.user
    request.session = {"current_workspace": {"key": member.team.key, "role": "owner"}}
    assert build_inventory_context(request).status_code == 404


@pytest.mark.parametrize("view", ["products", "releases", "components"])
def test_inventory_renders_full_and_partial_pages(
    client: Client,
    sample_team_with_owner_member: Member,
    mocker: MockerFixture,
    view: str,
    django_assert_max_num_queries: Any,
) -> None:
    member = sample_team_with_owner_member
    product = Product.objects.create(team=member.team, name="Example", is_public=True)
    component = Component.objects.create(team=member.team, name="Library")
    product.components.add(component)
    ReleaseArtifact.objects.create(
        release=Release.objects.create(product=product, name="v1"), sbom=scan(component, "CVE-EXAMPLE")
    )
    setup_authenticated_client_session(client, member.team, member.user)
    mocker.patch("sbomify.apps.billing.config.needs_plan_selection", return_value=False)
    response = client.get(reverse(f"core:{view}_dashboard"))
    assert response.status_code == 200
    assert b"<c-" not in response.content
    assert b'id="inventory-content"' in response.content
    assert b'name="view"' not in response.content
    assert f'action="{reverse(f"core:{view}_dashboard")}"'.encode() in response.content
    # Rendering nested components must not rerun workspace queries for each one.
    with django_assert_max_num_queries(40):
        partial = client.get(
            reverse(f"core:{view}_dashboard"),
            HTTP_HX_REQUEST="true",
            HTTP_HX_TARGET="inventory-content",
        )
    assert partial.status_code == 200
    assert b"<html" not in partial.content
    assert b'id="inventory-content"' in partial.content
    assert "HX-Target" in response["Vary"]
    assert "HX-Target" in partial["Vary"]
    if view == "releases":
        assert client.post(reverse("core:releases_dashboard")).status_code == 405


def test_release_summary_only_and_skipped_results(sample_team_with_owner_member: Member) -> None:
    member = sample_team_with_owner_member
    product = Product.objects.create(team=member.team, name="Product")
    component = Component.objects.create(team=member.team, name="Library")
    sbom = scan(component)
    release = Release.objects.create(product=product, name="v1")
    ReleaseArtifact.objects.create(release=release, sbom=sbom)
    run = AssessmentRun.objects.get(sbom=sbom)
    run.result = {"summary": {"total_findings": 5, "by_severity": {"high": 3}}}
    run.save()
    row = next(r for r in inventory(member, view="releases")["rows"] if r["id"] == release.id)
    assert row["counts"]["total"] == 5
    assert row["counts"]["unknown"] == 2
    run.result = {"metadata": {"skipped": True}, "findings": []}
    run.save()
    row = next(r for r in inventory(member, view="releases")["rows"] if r["id"] == release.id)
    assert row["unassessed"] == 1
    assert not row["assessed"]
    assert not any(r["id"] == release.id for r in inventory(member, view="releases", risk="clear")["rows"])


@pytest.mark.parametrize("kind", ["products", "releases", "components"])
@pytest.mark.parametrize("partial", [False, True])
def test_legacy_inventory_links_redirect_with_filters(
    client: Client, sample_team_with_owner_member: Member, kind: str, partial: bool
) -> None:
    member = sample_team_with_owner_member
    setup_authenticated_client_session(client, member.team, member.user)
    headers = {"HX-Request": "true", "HX-Target": "inventory-content"} if partial else {}
    response = client.get(
        reverse("core:products_dashboard"),
        {"view": kind, "search": "Example", "product": "selected", "page": "2"},
        headers=headers,
    )
    expected = reverse(f"core:{kind}_dashboard") + "?search=Example&product=selected&page=2"
    if partial:
        assert response.status_code == 200
        assert response["HX-Redirect"] == expected
    else:
        assert response.status_code == 302
        assert response.url == expected


@pytest.mark.parametrize("kind", ["products", "releases", "components"])
def test_inventory_links_use_dedicated_routes(sample_team_with_owner_member: Member, kind: str) -> None:
    from urllib.parse import parse_qs, urlsplit

    member = sample_team_with_owner_member
    product = Product.objects.create(team=member.team, name="Example")
    result = inventory(member, view=kind, product=product.id, search="Example")
    base = reverse(f"core:{kind}_dashboard")
    assert result["base_url"] == result["reset_url"] == base
    assert "view" not in result["params"]
    for url in [result["refresh_url"], *(header["href"] for header in result["headers"])]:
        parsed = urlsplit(url)
        assert parsed.path == base
        query = parse_qs(parsed.query)
        assert "view" not in query
        assert query["search"] == ["Example"]
        if kind != "products":
            assert query["product"] == [product.id]
    for tab in result["tabs"]:
        parsed = urlsplit(tab["href"])
        assert parsed.path == reverse(f"core:{tab['id']}_dashboard")
        query = parse_qs(parsed.query)
        assert "view" not in query
        if kind != "products" and tab["id"] != "products":
            assert query["product"] == [product.id]


@pytest.mark.parametrize("kind", ["products", "components", "releases"])
@pytest.mark.parametrize("scoped", [False, True])
def test_inventory_only_hydrates_models_used_by_selected_view(
    sample_team_with_owner_member: Member, mocker: MockerFixture, kind: str, scoped: bool
) -> None:
    from sbomify.apps.core.services.inventory_page import build_inventory_snapshot

    workspace = sample_team_with_owner_member.team
    product = Product.objects.create(team=workspace, name="Selected product")
    component = Component.objects.create(team=workspace, name="Selected component")
    product.components.add(component)
    Release.objects.create(product=product, name="v1")
    other = Product.objects.create(team=workspace, name="Other product")
    other.components.add(Component.objects.create(team=workspace, name="Other component"))
    release_count = Release.objects.filter(product=product).count() if scoped else Release.objects.count()
    component_loads = mocker.spy(Component, "from_db")
    release_loads = mocker.spy(Release, "from_db")

    snapshot = build_inventory_snapshot(workspace, kind, product_id=product.id if scoped else "")

    assert snapshot["counts"] == {
        "products": 1 if scoped else 2,
        "components": 1 if scoped else 2,
        "releases": release_count,
    }
    assert snapshot["rows"]
    if kind == "releases":
        component_loads.assert_not_called()
    else:
        release_loads.assert_not_called()


@pytest.fixture
def populated_inventory(sample_team_with_owner_member: Member) -> Member:
    member = sample_team_with_owner_member
    for index in range(13):
        product = Product.objects.create(
            team=member.team,
            name=f"Product {index:02}",
            description="Searchable description",
            is_public=index % 2 == 0,
        )
        component = Component.objects.create(
            team=member.team,
            name=f"Component {index:02}",
            visibility="public" if index % 2 == 0 else "private",
            component_type="document" if index == 12 else "bom",
        )
        product.components.add(component)
        release = Release.objects.create(product=product, name=f"Version {index:02}", is_prerelease=index % 2 == 0)
        if index % 3 != 0 and index != 12:
            sbom = scan(component, f"CVE-EXAMPLE-{index}" if index % 3 == 1 else None)
            ReleaseArtifact.objects.create(release=release, sbom=sbom)
    Component.objects.create(team=member.team, name="Unassigned Straße")
    return member


@pytest.mark.parametrize("kind", ["products", "components", "releases"])
def test_inventory_assesses_only_the_visible_page(
    populated_inventory: Member, mocker: MockerFixture, kind: str
) -> None:
    from sbomify.apps.core.services import inventory_page

    component_picture = mocker.spy(inventory_page, "build_component_security_picture")
    release_picture = mocker.spy(inventory_page, "build_release_vuln_postures")
    result = inventory(populated_inventory, view=kind, page="2")
    ids = {row["id"] for row in result["rows"]}
    assert result["page"].paginator.count > 10
    assert ids
    if kind == "releases":
        component_picture.assert_not_called()
        assert {release.id for release in release_picture.call_args.args[0]} == ids
    else:
        release_picture.assert_not_called()
        expected = (
            ids
            if kind == "components"
            else set(
                Component.objects.filter(team=populated_inventory.team, products__id__in=ids).values_list(
                    "id", flat=True
                )
            )
        )
        assert set(component_picture.call_args.args[0]) == expected


@pytest.mark.parametrize("params", [{}, {"sort": "vulnerabilities", "direction": "desc"}, {"risk": "attention"}])
def test_release_list_reads_no_stored_scan_result(populated_inventory: Member, params: dict[str, str]) -> None:
    """Ordering by vulnerabilities assesses every release, and one stored result can be many megabytes."""
    with CaptureQueriesContext(connection) as queries:
        rows = inventory(populated_inventory, view="releases", **params)["rows"]
    assert any(row["vulnerabilities"] for row in rows)
    assert not [query["sql"] for query in queries if '"result"' in query["sql"]]


def test_release_list_reads_only_the_findings_that_changed(populated_inventory: Member) -> None:
    """Ordering or filtering by risk needs the counts of every release, and keeps them for the next list."""
    from sbomify.apps.vulnerability_scanning.models import FindingRecord

    def finding_reads(**params: str) -> list[str]:
        with CaptureQueriesContext(connection) as queries:
            inventory(populated_inventory, view="releases", **params)
        return [query["sql"] for query in queries if FindingRecord._meta.db_table in query["sql"]]

    by_count = {"sort": "vulnerabilities", "direction": "desc"}
    assert len(finding_reads(**by_count)) == 1
    for params in (by_count, {"risk": "attention"}, {"risk": "clear"}, {"risk": "unassessed"}, {"page": "2"}):
        assert finding_reads(**params) == [], params

    pinned = ReleaseArtifact.objects.filter(release__name="Version 01").get()
    known = set(AssessmentRun.objects.values_list("id", flat=True))
    scan(pinned.sbom.component, "CVE-NEW", pinned.sbom)

    [read] = finding_reads(**by_count)
    assert not [run_id for run_id in known if str(run_id) in read]


@pytest.mark.parametrize("kind", ["products", "components", "releases"])
def test_paged_inventory_preserves_full_snapshot_filter_and_sort_contract(
    populated_inventory: Member, kind: str
) -> None:
    from sbomify.apps.core.services.inventory_page import COLUMNS, build_inventory_snapshot, build_inventory_table

    member = populated_inventory
    snapshot = build_inventory_snapshot(member.team, kind)
    cases = [
        {},
        {"page": "2"},
        {"page": "999"},
        {"page": "bad"},
        {"page": "-1"},
        {"per_page": "25"},
        {"search": "missing"},
        {"search": "strasse"},
        {"search": "Product 01"},
        {"search": "Searchable description"},
        {"visibility": "public"},
        {"visibility": "private"},
        {"risk": "attention"},
        {"risk": "clear"},
        {"risk": "unassessed"},
        {"search": "01", "risk": "attention", "direction": "desc"},
        {"sort": "bad", "direction": "bad", "per_page": "0", "risk": "bad", "visibility": "bad"},
        *({"sort": column, "direction": direction} for column, _ in COLUMNS[kind] for direction in ("asc", "desc")),
    ]
    if kind != "products":
        cases.append({"product": snapshot["products"][0]["id"]})
    if kind == "components":
        cases.append({"product": "unassigned"})
    for params in cases:
        request = RequestFactory().get("/products/", {"view": kind, **params})
        expected = build_inventory_table(request, snapshot, kind=kind)
        assert expected.ok and expected.value is not None
        actual = inventory(member, view=kind, **params)
        expected_table = expected.value["inventory"]
        assert actual["rows"] == expected_table["rows"], params
        assert actual["page"].number == expected_table["page"].number, params
        assert actual["page"].paginator.count == expected_table["page"].paginator.count, params
        for field in ("total", "products", "headers", "query", "refresh_url"):
            assert actual[field] == expected_table[field], (params, field)
        # A tab badge counts the scope its own link opens, which takes a count
        # the bare table builder is never handed. Under a product filter only
        # the links are comparable; the badges have their own test.
        if params.get("product", "") in ("", "unassigned"):
            assert actual["tabs"] == expected_table["tabs"], params
        else:
            assert [tab["href"] for tab in actual["tabs"]] == [
                tab["href"] for tab in expected_table["tabs"]
            ], params


@pytest.mark.parametrize("kind", ["products", "components", "releases"])
def test_inventory_narrows_security_work_before_risk_filter(
    populated_inventory: Member, mocker: MockerFixture, kind: str
) -> None:
    from sbomify.apps.core.services import inventory_page

    picture = mocker.spy(inventory_page, "build_component_security_picture")
    postures = mocker.spy(inventory_page, "build_release_vuln_postures")
    result = inventory(populated_inventory, view=kind, search="01", risk="attention")
    assert result["rows"]
    if kind == "releases":
        # Search includes the product name, so both its pinned and rolling
        # releases match. Both must be assessed before filtering by risk.
        expected_ids = set(
            Release.objects.filter(product__team=populated_inventory.team, product__name="Product 01").values_list(
                "id", flat=True
            )
        )
        assert {release.id for release in postures.call_args.args[0]} == expected_ids
    else:
        assert len(result["rows"]) == 1
        assert len(picture.call_args.args[0]) == 1


def test_tab_links_carry_the_slice_and_leave_the_list_behind(sample_team_with_owner_member: Member) -> None:
    from urllib.parse import parse_qs, urlsplit

    member = sample_team_with_owner_member
    Component.objects.create(team=member.team, name="Gated", visibility="gated")
    tabs = {
        tab["id"]: parse_qs(urlsplit(tab["href"]).query)
        for tab in inventory(
            member,
            view="components",
            search="Gated",
            page="2",
            risk="attention",
            visibility="gated",
            per_page="25",
            sort="scan_label",
            direction="desc",
        )["tabs"]
    }
    for kind, query in tabs.items():
        # The search box and the page number describe one list, not the slice.
        assert "search" not in query, kind
        assert "page" not in query, kind
        assert query["risk"] == ["attention"], kind
        assert query["per_page"] == ["25"], kind
    # Gated visibility and a scan sort exist on components alone, so the
    # other two tabs open on their own defaults rather than a reset arrival.
    assert tabs["components"]["visibility"] == ["gated"]
    assert tabs["components"]["sort"] == ["scan_label"]
    assert tabs["components"]["direction"] == ["desc"]
    assert "visibility" not in tabs["products"]
    assert "sort" not in tabs["products"]
    assert "direction" not in tabs["releases"]


def test_an_order_the_reader_chose_travels_even_when_it_matches_the_default(
    sample_team_with_owner_member: Member,
) -> None:
    from urllib.parse import parse_qs, urlsplit

    member = sample_team_with_owner_member
    chosen = {
        tab["id"]: parse_qs(urlsplit(tab["href"]).query)
        for tab in inventory(member, view="products", sort="name", direction="asc")["tabs"]
    }
    # Products already opens on name ascending, but the reader said so here, and
    # releases would otherwise open on their own newest-first default.
    assert chosen["releases"]["sort"] == ["name"]
    assert chosen["releases"]["direction"] == ["asc"]
    untouched = {
        tab["id"]: parse_qs(urlsplit(tab["href"]).query) for tab in inventory(member, view="products")["tabs"]
    }
    assert "sort" not in untouched["releases"]


def test_tab_badges_count_the_scope_their_link_opens(sample_team_with_owner_member: Member) -> None:
    member = sample_team_with_owner_member
    product = Product.objects.create(team=member.team, name="Filtered")
    other = Product.objects.create(team=member.team, name="Other")
    product.components.add(Component.objects.create(team=member.team, name="Inside"))
    other.components.add(Component.objects.create(team=member.team, name="Outside"))
    Release.objects.create(product=product, name="v1")
    Release.objects.create(product=other, name="v1")
    workspace_releases = Release.objects.filter(product__team=member.team).count()
    product_releases = Release.objects.filter(product=product).count()
    assert product_releases < workspace_releases
    unfiltered = {tab["id"]: tab["badge"] for tab in inventory(member, view="components")["tabs"]}
    assert unfiltered == {"products": "2", "components": "2", "releases": str(workspace_releases)}
    filtered = {tab["id"]: tab["badge"] for tab in inventory(member, view="components", product=product.id)["tabs"]}
    # Products drops the filter when it opens, so it still counts the workspace.
    assert filtered == {"products": "2", "components": "1", "releases": str(product_releases)}


@pytest.mark.parametrize("filtered", [False, True], ids=["unfiltered", "product-filter"])
def test_products_are_counted_from_the_list_already_loaded(
    sample_team_with_owner_member: Member, filtered: bool
) -> None:
    """The product choices are loaded whole for the filter, so a COUNT of the same rows is a wasted query."""
    from django.db import connection
    from django.test.utils import CaptureQueriesContext

    member = sample_team_with_owner_member
    product = Product.objects.create(team=member.team, name="One")
    Product.objects.create(team=member.team, name="Two")
    product.components.add(Component.objects.create(team=member.team, name="Inside"))
    params = {"product": product.id} if filtered else {}

    with CaptureQueriesContext(connection) as queries:
        tabs = {tab["id"]: tab["badge"] for tab in inventory(member, view="components", **params)["tabs"]}

    table = Product._meta.db_table
    recounts = [q["sql"] for q in queries.captured_queries if "COUNT(" in q["sql"] and f'FROM "{table}"' in q["sql"]]
    assert recounts == []
    assert tabs["products"] == "2"


def test_release_lists_open_on_their_newest(sample_team_with_owner_member: Member) -> None:
    member = sample_team_with_owner_member
    product = Product.objects.create(team=member.team, name="Product")
    for name in ("v2.0.0", "v10.0.0"):
        Release.objects.create(product=product, name=name)
    releases = inventory(member, view="releases")
    assert releases["params"]["sort"] == "created_at"
    assert releases["params"]["direction"] == "desc"
    assert [row["name"] for row in releases["rows"]][:2] == ["v10.0.0", "v2.0.0"]
    # A catalogue still opens by name; only the history reads newest first.
    for kind in ("products", "components"):
        assert inventory(member, view=kind)["params"] == {
            **inventory(member, view=kind)["params"],
            "sort": "name",
            "direction": "asc",
        }
    by_name = inventory(member, view="releases", sort="name", direction="asc")["rows"]
    assert [row["name"] for row in by_name][-2:] == ["v10.0.0", "v2.0.0"]


@pytest.mark.parametrize("kind", ["products", "components", "releases"])
def test_each_inventory_page_says_which_one_it_is(
    client: Client, sample_team_with_owner_member: Member, kind: str
) -> None:
    member = sample_team_with_owner_member
    setup_authenticated_client_session(client, member.team, member.user)
    html = client.get(reverse(f"core:{kind}_dashboard")).content.decode()
    heading = kind.title()
    title = re.search(r"<title>(.*?)</title>", html, re.S)
    page_heading = re.search(r"<h1[^>]*>(.*?)</h1>", html, re.S)
    assert title and title.group(1).strip() == f"{heading} · sbomify"
    assert page_heading and page_heading.group(1).strip() == heading
