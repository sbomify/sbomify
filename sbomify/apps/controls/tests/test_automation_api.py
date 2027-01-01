"""The automation endpoints: what a sync changes and reports, and the mappings it follows."""

from __future__ import annotations

import pytest

from sbomify.apps.controls.models import Control, ControlCatalog, ControlStatus
from sbomify.apps.controls.services.automation_service import PLUGIN_CONTROL_MAP
from sbomify.apps.core.models import Component
from sbomify.apps.core.tests.shared_fixtures import get_api_headers
from sbomify.apps.plugins.models import AssessmentRun
from sbomify.apps.plugins.sdk.enums import RunStatus
from sbomify.apps.sboms.models import SBOM
from sbomify.apps.teams.models import Workspace

pytestmark = pytest.mark.django_db

AUTOMATION = "/api/v1/controls/automation"


@pytest.fixture
def owner(sample_team_with_owner_member, authenticated_api_client):
    client, token = authenticated_api_client
    return client, get_api_headers(token)


def _passing_run(team: Workspace, plugin_name: str) -> None:
    component = Component.objects.create(team=team, name=f"scanned by {plugin_name}")
    AssessmentRun.objects.create(
        sbom=SBOM.objects.create(component=component, name="sbom"),
        plugin_name=plugin_name,
        status=RunStatus.COMPLETED.value,
        result={"summary": {"total_findings": 0, "fail_count": 0, "error_count": 0, "by_severity": {}}},
    )


def test_a_sync_sets_and_reports_the_controls_the_scans_of_this_workspace_prove(
    owner, sample_team, sample_catalog, sample_controls
):
    client, headers = owner
    other = Workspace.objects.create(name="Another workspace", key="another-workspace")
    other_catalog = ControlCatalog.objects.create(team=other, name="SOC 2 Type II", version="2024")
    Control.objects.create(catalog=other_catalog, group="Security", control_id="CC7.1", title="Not ours")
    Control.objects.create(catalog=sample_catalog, group="Security", control_id="CC2.1", title="Proven elsewhere")
    _passing_run(sample_team, "osv")
    _passing_run(other, "ntia-minimum-elements-2021")

    first, second = (client.post(f"{AUTOMATION}/sync/", **headers) for _ in range(2))

    assert (first.status_code, first.json()) == (200, {"total_updated": 1, "by_plugin": {"osv": 1}})
    monitoring = next(control for control in sample_controls if control.control_id == "CC7.1")
    assert list(ControlStatus.objects.values_list("control", "product", "status")) == [
        (monitoring.id, None, "compliant")
    ]
    assert (second.status_code, second.json()) == (200, {"total_updated": 0, "by_plugin": {}})


def test_the_mappings_name_the_controls_each_plugin_can_prove(owner):
    client, headers = owner

    response = client.get(f"{AUTOMATION}/mappings/", **headers)

    assert (response.status_code, response.json()) == (200, {"mappings": PLUGIN_CONTROL_MAP})
