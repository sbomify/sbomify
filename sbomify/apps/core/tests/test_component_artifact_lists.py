"""The SBOMs and documents of a component, with what the workspace knows about each.

An SBOM carries the newest result of every check that ran on it and the releases
it is in. A reader from outside the workspace does not see releases of a private
product, and a part that cannot be read does not take the list down.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

import pytest
from django.db import OperationalError
from django.test import RequestFactory

from sbomify.apps.core.apis import list_component_sboms
from sbomify.apps.core.models import Component, Product, Release, ReleaseArtifact
from sbomify.apps.core.tests.api_caller import ApiCaller, api_caller
from sbomify.apps.core.tests.shared_fixtures import register_plugin
from sbomify.apps.documents.models import Document
from sbomify.apps.plugins.models import AssessmentRun, TeamPluginSettings
from sbomify.apps.sboms.models import SBOM
from sbomify.apps.teams.models import Workspace

pytestmark = pytest.mark.django_db


@pytest.fixture
def owner(sample_user) -> ApiCaller:
    return api_caller(sample_user)


@pytest.fixture
def component(team_with_business_plan: Workspace) -> Component:
    return Component.objects.create(name="Library", team=team_with_business_plan, visibility="public")


@pytest.fixture
def sbom(component: Component) -> SBOM:
    return SBOM.objects.create(component=component, name="inventory", format="cyclonedx", version="1")


def _run(sbom: SBOM, plugin: str, status: str = "completed", category: str = "compliance", **result: Any) -> None:
    register_plugin(plugin, category)
    AssessmentRun.objects.create(
        sbom=sbom,
        plugin_name=plugin,
        plugin_version="1.0.0",
        plugin_config_hash="0" * 64,
        category=category,
        run_reason="manual",
        status=status,
        result=result or None,
    )


def _listed(call: ApiCaller, component: Component, kind: str = "sboms") -> dict[str, Any]:
    """The one row in the list."""
    response = call("GET", f"/components/{component.id}/{kind}")
    assert response.status_code == 200, response.content
    [item] = response.json()["items"]
    return item


def _on_the_page(component: Component, user: Any) -> dict[str, Any]:
    """The one row as the component page reads it: with the checks, which the API answer does not carry."""
    request = RequestFactory().get("/")
    request.user = user
    request.session = {}
    status, rows = list_component_sboms(request, component.id, page=1, page_size=-1)
    assert status == 200
    [item] = rows["items"]
    return item


def test_each_check_is_listed_with_its_newest_result(sample_user, component: Component, sbom: SBOM) -> None:
    _run(sbom, "ntia", summary={"total_findings": 7, "pass_count": 0, "fail_count": 7})
    _run(sbom, "ntia", summary={"total_findings": 7, "pass_count": 7, "fail_count": 0})
    _run(sbom, "cisa", summary={"total_findings": 5, "pass_count": 3, "fail_count": 2})
    _run(sbom, "osv", category="security", summary={"total_findings": 4, "by_severity": {"high": 4}})
    _run(sbom, "dtrack", category="security", metadata={"skipped": True}, summary={"total_findings": 0})
    _run(sbom, "fda", status="failed")
    _run(sbom, "bsi", status="pending")

    item = _on_the_page(component, sample_user)

    assert item["has_vulnerabilities_report"] is True
    checks = {check["name"]: (check["status"], check["findings_count"]) for check in item["assessments"]["plugins"]}
    assert checks == {
        "ntia": ("pass", 7),
        "cisa": ("fail", 5),
        "osv": ("fail", 4),
        "dtrack": ("skipped", 0),
        "fda": ("error", 0),
        "bsi": ("pending", 0),
    }
    counts = {key: value for key, value in item["assessments"].items() if key.endswith("_count")}
    assert counts == {"passing_count": 1, "failing_count": 3, "pending_count": 1, "skipped_count": 1}
    assert item["assessments"]["overall_status"] == "pending"


@pytest.mark.parametrize(
    ("enabled", "status"), [(None, "no_plugins_enabled"), ([], "no_plugins_enabled"), (["ntia"], "no_assessments")]
)
def test_an_sbom_nothing_checked_says_whether_anything_will(
    sample_user, component: Component, sbom: SBOM, enabled: list[str] | None, status: str
) -> None:
    if enabled is not None:
        TeamPluginSettings.objects.create(team=component.team, enabled_plugins=enabled)
    register_plugin("ntia", "compliance")

    item = _on_the_page(component, sample_user)

    assert item["has_vulnerabilities_report"] is False
    assert item["assessments"]["overall_status"] == status
    assert (item["assessments"]["total_assessments"], item["assessments"]["plugins"]) == (0, [])


def test_other_kinds_of_bom_are_listed_when_asked_for(owner: ApiCaller, component: Component, sbom: SBOM) -> None:
    SBOM.objects.create(component=component, name="statements", format="cyclonedx", version="1", bom_type="vex")

    assert _listed(owner, component)["sbom"]["name"] == "inventory"
    everything = owner("GET", f"/components/{component.id}/sboms?include_all_types=true").json()
    assert {item["sbom"]["bom_type"] for item in everything["items"]} == {"sbom", "vex"}
    assert everything["pagination"]["total"] == 2


@pytest.mark.parametrize("kind", ["sboms", "documents"])
def test_an_outside_reader_sees_only_the_releases_of_public_products(
    owner: ApiCaller, component: Component, sbom: SBOM, kind: str
) -> None:
    artifact = {"sbom": sbom} if kind == "sboms" else {"document": _document(component)}
    for name, is_public in (("Public gateway", True), ("Secret gateway", False)):
        product = Product.objects.create(name=name, team=component.team, is_public=is_public)
        ReleaseArtifact.objects.create(release=Release.objects.create(product=product, name="v1"), **artifact)

    def products(call: ApiCaller) -> set[str]:
        return {release["product_name"] for release in _listed(call, component, kind)["releases"]}

    assert products(owner) == {"Public gateway", "Secret gateway"}
    assert products(api_caller()) == {"Public gateway"}


def _document(component: Component) -> Document:
    return Document.objects.create(
        component=component, name="Manual", version="1", description="How to", document_type="license"
    )


def test_a_document_is_listed_with_the_fields_its_form_edits(owner: ApiCaller, component: Component) -> None:
    document = _document(component)

    listed = _listed(owner, component, "documents")["document"]

    assert {key: listed[key] for key in ("id", "name", "version", "description", "document_type")} == {
        "id": document.id,
        "name": "Manual",
        "version": "1",
        "description": "How to",
        "document_type": "license",
    }


@pytest.mark.parametrize(
    "broken",
    [
        "sbomify.apps.core.models.ReleaseArtifact.objects.filter",
        "sbomify.apps.plugins.models.AssessmentRun.objects.filter",
        "sbomify.apps.plugins.models.TeamPluginSettings.objects.filter",
        "sbomify.apps.plugins.models.RegisteredPlugin.objects.filter",
        "sbomify.apps.plugins.apis._compute_status_summary",
    ],
)
def test_a_part_that_cannot_be_read_leaves_the_sbom_in_the_list(
    owner: ApiCaller, component: Component, sbom: SBOM, broken: str
) -> None:
    _run(sbom, "ntia", summary={"total_findings": 7, "pass_count": 7, "fail_count": 0})

    with patch(broken, side_effect=OperationalError("db-7.internal is down")):
        item = _listed(owner, component)

    assert item["sbom"]["name"] == "inventory"
