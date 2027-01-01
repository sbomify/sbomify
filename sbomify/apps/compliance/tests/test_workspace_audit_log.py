"""CRA and controls changes reach the audit log the workspace reads."""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path

import pytest
from django.urls import reverse

from sbomify.apps.audit.context import AuditContext, audit_context
from sbomify.apps.audit.models import AuditEvent
from sbomify.apps.audit.presentation import action_label, describe
from sbomify.apps.compliance.models import CRAAssessment, CRAGeneratedDocument, OSCALFinding
from sbomify.apps.compliance.services.wizard_service import get_or_create_assessment, save_step_data
from sbomify.apps.controls.models import ControlCatalog, ControlStatus
from sbomify.apps.core.models import Product
from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.teams.models import ContactEntity, ContactProfile, Workspace

pytestmark = pytest.mark.django_db

# A 1x1 PNG.
PNG = (
    "data:image/png;base64,"
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkAAIAAAoAAv/lxKUAAAAASUVORK5CYII="
)


@pytest.fixture
def workspace(team_with_enterprise_plan) -> Workspace:
    return team_with_enterprise_plan


@pytest.fixture
def owner(client, workspace, sample_user, django_capture_on_commit_callbacks):
    """The owner's browser session. Its calls commit, which is when an event is written."""
    setup_authenticated_client_session(client, workspace, sample_user)

    def call(method: str, path: str, payload=None, status: int = 200):
        with django_capture_on_commit_callbacks(execute=True):
            body = {} if method == "get" else {"data": json.dumps(payload), "content_type": "application/json"}
            response = getattr(client, method)(path, **body)
        assert response.status_code == status, response.content
        return response.json() if response.content else None

    return call


@pytest.fixture
def assessment(workspace, sample_user):
    product = Product.objects.create(team=workspace, name="Router")
    return get_or_create_assessment(product.pk, sample_user, workspace).value


def _events(workspace: Workspace, action: str = "") -> list[AuditEvent]:
    events = AuditEvent.objects.filter(workspace_id=workspace.pk).order_by("id")
    return list(events.filter(action=action) if action else events)


def test_signing_the_declaration_is_recorded_without_the_signature(owner, workspace, assessment, sample_user):
    owner(
        "put",
        f"/api/v1/compliance/cra/{assessment.pk}/signature",
        {"place": "Berlin", "name": "Ada Signer", "function": "Managing Director", "image": PNG},
    )

    [event] = _events(workspace, "cra.declaration.signed")
    assert (event.actor_user_id, event.credential_kind) == (sample_user.pk, "session")
    assert (event.target_type, event.target_id, event.target_label) == ("cra_assessment", assessment.pk, "Router")
    assert "signed_at" in event.metadata
    for private in ("Berlin", "Ada Signer", "Managing Director", PNG):
        assert private not in json.dumps(event.metadata)


def test_answering_a_requirement_is_recorded_with_its_status_and_not_its_notes(owner, workspace, assessment):
    finding = OSCALFinding.objects.filter(assessment_result=assessment.oscal_assessment_result).first()

    owner(
        "put",
        f"/api/v1/compliance/cra/{assessment.pk}/findings/{finding.pk}",
        {"status": "satisfied", "notes": "Our lab measured it", "justification": ""},
    )

    [event] = _events(workspace, "cra.finding.update")
    assert event.metadata["changes"] == {"status": {"from": "unanswered", "to": "satisfied"}}
    assert event.metadata["changed"] == ["notes"]
    assert event.metadata["assessment_id"] == assessment.pk
    assert describe(event)["summary"] == "status: unanswered → satisfied; notes changed"
    # The answer also sets the matching control, which the workspace can publish.
    [mirrored] = _events(workspace, "control_status.created")
    assert mirrored.target_label == f"{finding.control.control_id} / Router"
    assert "Our lab measured it" not in json.dumps([e.metadata for e in _events(workspace)])


def test_every_way_to_generate_a_document_is_recorded(owner, workspace, assessment, sample_user, mocker):
    mocker.patch("sbomify.apps.core.object_store.StorageClient")
    base = f"/api/v1/compliance/cra/{assessment.pk}"
    owner("post", f"{base}/generate/declaration_of_conformity")
    CRAGeneratedDocument.objects.filter(assessment=assessment).update(is_stale=True)
    CRAAssessment.objects.filter(pk=assessment.pk).update(is_eu_established=True)

    assert owner("post", f"{base}/refresh") == {"refreshed_count": 1}

    events = _events(workspace, "cra.document.generated")
    assert [(e.metadata["kind"], e.metadata["version"]) for e in events] == [
        ("declaration_of_conformity", 1),
        ("declaration_of_conformity", 2),
    ]
    assert {e.actor_user_id for e in events} == {sample_user.pk}


def test_a_representative_is_recorded_by_field_name_in_both_trails(
    workspace, assessment, sample_user, django_capture_on_commit_callbacks
):
    profile = ContactProfile.objects.create(team=workspace, name="Default", is_default=True)
    ContactEntity.objects.create(profile=profile, name="Acme Ltd", email="legal@example.com", is_manufacturer=True)
    lines: list[str] = []
    handler = logging.Handler()
    handler.emit = lambda record: lines.append(record.getMessage())
    trail = logging.getLogger("sbomify.compliance.audit")
    trail.addHandler(handler)
    try:
        with audit_context(AuditContext(user=sample_user)), django_capture_on_commit_callbacks(execute=True):
            result = save_step_data(
                assessment,
                1,
                {
                    "product_category": "default",
                    "is_eu_established": False,
                    "authorized_rep_name": "Erika Mustermann",
                    "authorized_rep_address": "Musterstrasse 1, Berlin",
                    "authorized_rep_email": "erika@example.com",
                    "authorized_rep_mandate_date": "2026-01-02",
                    "authorized_rep_mandate_reference": "M-1",
                    "intended_use": "Home networking",
                    "support_period_end": "2036-01-01",
                },
                sample_user,
            )
    finally:
        trail.removeHandler(handler)
    assert result.ok, result.error

    [event] = _events(workspace, "cra.assessment.step_save")
    assert event.metadata["changes"]["is_eu_established"]["to"] is False
    assert event.metadata["changes"]["authorized_rep_mandate_date"]["to"] == "2026-01-02"
    assert {"authorized_rep_name", "authorized_rep_address", "authorized_rep_email"} <= set(event.metadata["changed"])
    assert lines
    for private in ("Erika", "Musterstrasse", "erika@example.com", "Home networking"):
        assert private not in json.dumps(event.metadata)
        assert private not in "".join(lines)


def test_a_report_is_recorded_when_it_is_started_and_deleted(owner, workspace, assessment):
    created = owner(
        "post",
        "/api/v1/compliance/cra-reports",
        {"kind": "incident", "product_id": assessment.product_id, "aware_at": "2026-10-01T09:00:00Z"},
        201,
    )
    owner("delete", f"/api/v1/compliance/cra-reports/{created['id']}", status=204)

    assert [e.action for e in _events(workspace) if e.target_type == "cra_report"] == [
        "cra.report.created",
        "cra.report.deleted",
    ]


def test_control_changes_in_a_session_are_recorded(owner, workspace):
    catalog = owner("post", "/api/v1/controls/catalogs/activate/", {"catalog_name": "soc2-type2"}, 201)
    control = ControlCatalog.objects.get(pk=catalog["id"]).controls.first()
    base = f"/api/v1/controls/controls/{control.pk}"
    owner("get", f"{base}/evidence/")
    owner("put", f"{base}/status/", {"status": "partial", "notes": "Half of it"})
    owner("put", f"{base}/status/", {"status": "compliant", "notes": "All of it"})
    owner("post", f"{base}/evidence/", {"evidence_type": "url", "title": "Policy", "url": "https://example.com/p"}, 201)
    owner("patch", f"/api/v1/controls/catalogs/{catalog['id']}/", {"is_active": False})
    owner("delete", f"/api/v1/controls/catalogs/{catalog['id']}/", status=204)

    # Reading the evidence list changes nothing, and what goes with the catalog is covered by its event.
    assert [event.action for event in _events(workspace)] == [
        "control_catalog.created",
        "control_status.created",
        "control_status.updated",
        "control_evidence.created",
        "control_catalog.updated",
        "control_catalog.deleted",
    ]
    [changed] = _events(workspace, "control_status.updated")
    assert changed.target_label == control.control_id
    assert changed.metadata == {
        "changes": {"status": {"from": "partial", "to": "compliant"}},
        "changed": ["notes"],
    }


def test_reading_the_evidence_of_a_control_creates_no_status(owner, workspace):
    catalog = owner("post", "/api/v1/controls/catalogs/activate/", {"catalog_name": "soc2-type2"}, 201)
    control = ControlCatalog.objects.get(pk=catalog["id"]).controls.first()

    assert owner("get", f"/api/v1/controls/controls/{control.pk}/evidence/") == []
    assert not ControlStatus.objects.filter(control=control).exists()


@pytest.mark.parametrize(
    ("form", "changes"),
    [
        (
            {"action": "update_support_period", "default_support_period_years": "7"},
            {"default_support_period_years": 7},
        ),
        (
            {"action": "update_advisory_ids", "advisory_id_prefix": "ACME", "advisory_id_start_at": "40"},
            {"advisory_id_prefix": "ACME", "advisory_id_start_at": 40},
        ),
    ],
)
def test_workspace_defaults_are_recorded_with_their_values(
    client, workspace, sample_user, django_capture_on_commit_callbacks, form, changes
):
    setup_authenticated_client_session(client, workspace, sample_user)

    with django_capture_on_commit_callbacks(execute=True):
        response = client.post(reverse("workspaces:team_general", args=[workspace.key]), form)

    assert response.status_code == 200, response.content
    [event] = _events(workspace, "workspace.updated")
    assert {name: change["to"] for name, change in event.metadata["changes"].items()} == changes


def test_every_cra_event_has_a_label():
    """An action with two dots does not read well when it is split into words."""
    root = Path(__file__).parents[1]
    sources = [root / "audit.py", root / "apis.py", *(root / "services").glob("*.py")]
    actions = {name for path in sources for name in re.findall(r'"(cra\.[a-z_]+\.[a-z_]+)"', path.read_text())}

    assert len(actions) > 10
    assert not [name for name in actions if "." in action_label(name)]
