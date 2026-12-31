"""CRA assessment findings mirrored onto the shared controls model."""

from __future__ import annotations

import importlib
import json
from typing import Any
from unittest.mock import patch

import pytest
from django.apps import apps as django_apps
from django.db import connection
from django.test import Client
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils.html import escape

from sbomify.apps.compliance.models import OSCALFinding
from sbomify.apps.compliance.services.oscal_service import update_finding
from sbomify.apps.compliance.services.wizard_service import get_or_create_assessment, save_step_data
from sbomify.apps.controls.models import Control, ControlCatalog, ControlStatus, ControlStatusLog
from sbomify.apps.controls.services.automation_service import auto_update_from_assessment
from sbomify.apps.controls.services.catalog_service import delete_catalog
from sbomify.apps.controls.services.cra_sync import ensure_cra_control_catalog, sync_cra_assessment
from sbomify.apps.controls.services.public_service import get_public_controls_list, get_public_product_controls_list
from sbomify.apps.controls.services.status_service import bulk_update_statuses, upsert_status
from sbomify.apps.core.models import Product
from sbomify.apps.core.tests.shared_fixtures import get_api_headers, setup_authenticated_client_session


@pytest.fixture
def team(sample_team_with_owner_member):
    """A Business workspace: CRA assessments, and the framework they feed, need that plan."""
    team = sample_team_with_owner_member.team
    team.billing_plan = "business"
    team.save(update_fields=["billing_plan"])
    return team


@pytest.fixture
def assessment(team, sample_user):
    product = Product.objects.create(name="Router firmware", team=team)
    result = get_or_create_assessment(product.id, sample_user, team)
    assert result.ok
    return result.value


def _finding(assessment, control_id: str) -> OSCALFinding:
    return OSCALFinding.objects.select_related("control", "assessment_result").get(
        assessment_result=assessment.oscal_assessment_result, control__control_id=control_id
    )


def _cra_catalog(team) -> ControlCatalog:
    return ControlCatalog.objects.get(team=team, source=ControlCatalog.Source.CRA)


@pytest.mark.django_db
class TestCatalog:
    def test_creating_an_assessment_creates_the_catalog(self, team, assessment) -> None:
        catalog = _cra_catalog(team)
        assert catalog.name == "EU CRA Annex I"
        assert catalog.external_id == assessment.oscal_assessment_result.catalog_id
        assert catalog.controls.count() == 21
        control = catalog.controls.get(control_id="cra-vh-1")
        assert control.group == "Vulnerability Handling"

    def test_catalog_starts_inactive_and_unpublished(self, team, assessment) -> None:
        catalog = _cra_catalog(team)
        assert not catalog.is_active
        assert not catalog.is_published

    def test_one_catalog_per_workspace_across_products(self, team, sample_user, assessment) -> None:
        other = Product.objects.create(name="Gateway", team=team)
        assert get_or_create_assessment(other.id, sample_user, team).ok
        assert ControlCatalog.objects.filter(team=team, source=ControlCatalog.Source.CRA).count() == 1

    def test_name_clash_with_an_imported_copy_keeps_both(self, team, assessment) -> None:
        oscal_catalog = assessment.oscal_assessment_result.catalog
        _cra_catalog(team).delete()
        ControlCatalog.objects.create(
            team=team, name=oscal_catalog.name, version=oscal_catalog.version, source=ControlCatalog.Source.CUSTOM
        )
        catalog = ensure_cra_control_catalog(team, oscal_catalog)
        assert catalog.source == ControlCatalog.Source.CRA
        assert catalog.version == f"{oscal_catalog.version} (assessment)"

    def test_name_clash_with_the_fallback_too_tries_the_next_version(self, team, assessment) -> None:
        oscal_catalog = assessment.oscal_assessment_result.catalog
        _cra_catalog(team).delete()
        for version in (oscal_catalog.version, f"{oscal_catalog.version} (assessment)"):
            ControlCatalog.objects.create(
                team=team, name=oscal_catalog.name, version=version, source=ControlCatalog.Source.CUSTOM
            )
        catalog = ensure_cra_control_catalog(team, oscal_catalog)
        assert catalog.source == ControlCatalog.Source.CRA
        assert catalog.version == f"{oscal_catalog.version} (assessment 2)"
        assert ensure_cra_control_catalog(team, oscal_catalog).pk == catalog.pk


@pytest.mark.django_db
class TestFindingSync:
    def test_satisfied_finding_becomes_compliant_product_status(self, team, assessment, sample_user) -> None:
        update_finding(_finding(assessment, "cra-sd-1"), "satisfied", notes="Threat model", actor=sample_user)

        status = ControlStatus.objects.get(control__catalog__source="cra", control__control_id="cra-sd-1")
        assert status.product_id == assessment.product_id
        assert status.status == ControlStatus.Status.COMPLIANT
        assert status.notes == "Threat model"
        assert status.updated_by == sample_user
        assert not ControlStatus.objects.filter(control=status.control, product__isnull=True).exists()

    def test_each_status_maps(self, assessment) -> None:
        update_finding(_finding(assessment, "cra-sd-1"), "not-satisfied")
        update_finding(_finding(assessment, "cra-sd-2"), "not-applicable", justification="No network interface")
        statuses = dict(
            ControlStatus.objects.filter(control__catalog__source="cra").values_list("control__control_id", "status")
        )
        assert statuses == {
            "cra-sd-1": ControlStatus.Status.NOT_IMPLEMENTED,
            "cra-sd-2": ControlStatus.Status.NOT_APPLICABLE,
        }
        assert ControlStatus.objects.get(control__control_id="cra-sd-2").notes == "No network interface"

    def test_unanswered_writes_nothing_new(self, assessment) -> None:
        update_finding(_finding(assessment, "cra-sd-1"), "unanswered")
        assert not ControlStatus.objects.filter(control__catalog__source="cra").exists()

    def test_withdrawing_an_answer_resets_and_logs(self, assessment) -> None:
        finding = _finding(assessment, "cra-sd-1")
        update_finding(finding, "satisfied")
        update_finding(finding, "unanswered")

        status = ControlStatus.objects.get(control__catalog__source="cra", control__control_id="cra-sd-1")
        assert status.status == ControlStatus.Status.NOT_IMPLEMENTED
        logs = list(
            ControlStatusLog.objects.filter(control=status.control)
            .order_by("created_at")
            .values_list("old_status", "new_status")
        )
        assert logs == [("", "compliant"), ("compliant", "not_implemented")]

    def test_resync_is_idempotent(self, assessment) -> None:
        update_finding(_finding(assessment, "cra-sd-1"), "satisfied")
        assert sync_cra_assessment(assessment.oscal_assessment_result) == 0
        assert ControlStatusLog.objects.filter(control__catalog__source="cra").count() == 1

    def test_sync_recreates_a_deleted_catalog(self, team, assessment) -> None:
        OSCALFinding.objects.filter(pk=_finding(assessment, "cra-dp-1").pk).update(status="satisfied")
        _cra_catalog(team).delete()

        assert sync_cra_assessment(assessment.oscal_assessment_result) == 1
        assert ControlStatus.objects.get(control__catalog__source="cra").status == ControlStatus.Status.COMPLIANT

    def test_a_failed_mirror_rolls_the_answer_back(self, assessment) -> None:
        finding = _finding(assessment, "cra-sd-1")
        with (
            patch("sbomify.apps.controls.services.cra_sync._write_status", side_effect=RuntimeError("boom")),
            pytest.raises(RuntimeError),
        ):
            update_finding(finding, "satisfied")
        finding.refresh_from_db()
        assert finding.status == "unanswered"

    def test_a_saved_answer_tells_open_pages_after_commit(
        self, team, assessment, django_capture_on_commit_callbacks: Any
    ) -> None:
        with (
            patch("sbomify.apps.teams.broadcasts.broadcast_to_workspace") as mock_broadcast,
            django_capture_on_commit_callbacks(execute=True),
        ):
            update_finding(_finding(assessment, "cra-sd-1"), "satisfied")
        mock_broadcast.assert_called_once_with(
            workspace_key=team.key,
            message_type="controls_updated",
            data={"product_id": str(assessment.product_id), "catalog_id": str(_cra_catalog(team).pk)},
        )

    def test_a_wizard_step_mirrors_its_answers_as_one_batch(
        self, team, sample_user, assessment, django_capture_on_commit_callbacks: Any
    ) -> None:
        findings = list(OSCALFinding.objects.filter(assessment_result=assessment.oscal_assessment_result))
        data = {"findings": [{"finding_id": f.pk, "status": "satisfied"} for f in findings]}
        with (
            patch("sbomify.apps.teams.broadcasts.broadcast_to_workspace") as mock_broadcast,
            django_capture_on_commit_callbacks(execute=True),
            CaptureQueriesContext(connection) as queries,
        ):
            assert save_step_data(assessment, 3, data, sample_user).ok

        statuses = ControlStatus.objects.filter(control__catalog=_cra_catalog(team), product=assessment.product)
        assert statuses.filter(status=ControlStatus.Status.COMPLIANT).count() == len(findings) == 21
        controls_calls = [
            mock_broadcast_call
            for mock_broadcast_call in mock_broadcast.call_args_list
            if mock_broadcast_call.kwargs["message_type"] == "controls_updated"
        ]
        assert len(controls_calls) == 1
        # The catalogue, its control list and the product's statuses are read
        # once for the step, not once per answer.
        control_reads = [q for q in queries.captured_queries if 'FROM "controls_control"' in q["sql"]]
        assert len(control_reads) <= 3
        catalog_reads = [q for q in queries.captured_queries if 'FROM "controls_controlcatalog"' in q["sql"]]
        assert len(catalog_reads) <= 2

    def test_a_repeated_answer_mirrors_its_last_save(self, team, sample_user, assessment) -> None:
        """A finding named twice in one step mirrors what it was saved as last, not a stale snapshot."""
        finding = _finding(assessment, "cra-sd-1")
        data = {
            "findings": [
                {"finding_id": finding.pk, "status": "satisfied"},
                {"finding_id": finding.pk, "status": "unanswered"},
            ]
        }
        assert save_step_data(assessment, 3, data, sample_user).ok
        finding.refresh_from_db()
        assert finding.status == "unanswered"
        assert not ControlStatus.objects.filter(
            control__catalog=_cra_catalog(team), product=assessment.product, status=ControlStatus.Status.COMPLIANT
        ).exists()

    def test_a_rejected_wizard_answer_still_mirrors_the_ones_before_it(self, team, sample_user, assessment) -> None:
        first = _finding(assessment, "cra-sd-1")
        mandatory = _finding(assessment, "cra-vh-1")
        data = {
            "findings": [
                {"finding_id": first.pk, "status": "satisfied"},
                {"finding_id": mandatory.pk, "status": "not-applicable", "justification": "n/a"},
            ]
        }
        assert not save_step_data(assessment, 3, data, sample_user).ok
        first.refresh_from_db()
        assert first.status == "satisfied"
        status = ControlStatus.objects.get(control__catalog__source="cra", control__control_id="cra-sd-1")
        assert status.status == ControlStatus.Status.COMPLIANT

    def test_starting_an_assessment_tells_open_pages_after_commit(
        self, team, sample_user, django_capture_on_commit_callbacks: Any
    ) -> None:
        """A new assessment adds a row to the workspace summary, so open Controls tabs refresh."""
        product = Product.objects.create(name="Gateway firmware", team=team)
        with (
            patch("sbomify.apps.teams.broadcasts.broadcast_to_workspace") as mock_broadcast,
            django_capture_on_commit_callbacks(execute=True),
        ):
            assert get_or_create_assessment(product.id, sample_user, team).ok
        mock_broadcast.assert_any_call(
            workspace_key=team.key,
            message_type="controls_updated",
            data={"product_id": str(product.pk), "catalog_id": str(_cra_catalog(team).pk)},
        )

    def test_the_first_assessment_tells_open_pages_the_framework_list_grew(
        self, team, sample_user, django_capture_on_commit_callbacks: Any
    ) -> None:
        """Only creating the catalogue announces it; a second product reuses it silently."""
        with (
            patch("sbomify.apps.teams.broadcasts.broadcast_to_workspace") as mock_broadcast,
            django_capture_on_commit_callbacks(execute=True),
        ):
            first = Product.objects.create(name="Gateway firmware", team=team)
            assert get_or_create_assessment(first.id, sample_user, team).ok
            second = Product.objects.create(name="Camera firmware", team=team)
            assert get_or_create_assessment(second.id, sample_user, team).ok
        created = [
            call for call in mock_broadcast.call_args_list if call.kwargs["message_type"] == "controls_catalogs_changed"
        ]
        assert [call.kwargs for call in created] == [
            {
                "workspace_key": team.key,
                "message_type": "controls_catalogs_changed",
                "data": {"catalog_id": str(_cra_catalog(team).pk)},
            }
        ]

    def test_name_clash_fallback_reuses_an_existing_assessment_copy(self, team, assessment) -> None:
        """Two products racing past the clash both land on one catalogue, not an IntegrityError."""
        from sbomify.apps.controls.services import cra_sync

        oscal_catalog = assessment.oscal_assessment_result.catalog
        _cra_catalog(team).delete()
        ControlCatalog.objects.create(
            team=team, name=oscal_catalog.name, version=oscal_catalog.version, source=ControlCatalog.Source.CUSTOM
        )
        first = cra_sync.ensure_cra_control_catalog(team, oscal_catalog)
        # The loser's lookup ran before the winner committed, so it sees no CRA catalogue.
        real_filter = ControlCatalog.objects.filter
        calls = {"n": 0}

        def stale_filter(*args: Any, **kwargs: Any) -> Any:
            calls["n"] += 1
            return ControlCatalog.objects.none() if calls["n"] <= 1 else real_filter(*args, **kwargs)

        with patch.object(ControlCatalog.objects, "filter", side_effect=stale_filter):
            second = cra_sync._create_catalog(team, oscal_catalog)
        assert second.pk == first.pk
        assert ControlCatalog.objects.filter(team=team, source=ControlCatalog.Source.CRA).count() == 1


@pytest.mark.django_db
class TestReadOnly:
    def test_manual_status_edit_is_refused(self, team, assessment, sample_user) -> None:
        control = Control.objects.get(catalog__source="cra", control_id="cra-sd-1")
        product = Product.objects.get(pk=assessment.product_id)

        result = upsert_status(control, product, ControlStatus.Status.COMPLIANT, sample_user)

        assert not result.ok
        assert result.status_code == 409
        assert not ControlStatus.objects.filter(control=control).exists()

    def test_bulk_edit_is_refused(self, team, assessment, sample_user) -> None:
        control = Control.objects.get(catalog__source="cra", control_id="cra-sd-1")
        result = bulk_update_statuses([{"control_id": control.id, "status": "compliant"}], sample_user, team=team)
        assert not result.ok
        assert not ControlStatus.objects.filter(control=control).exists()

    def test_rest_edit_is_refused_with_409(self, team, assessment, authenticated_api_client) -> None:
        client, access_token = authenticated_api_client
        control = Control.objects.get(catalog__team=team, catalog__source="cra", control_id="cra-sd-1")

        response = client.put(
            f"/api/v1/controls/controls/{control.id}/status/",
            data=json.dumps({"status": "compliant", "product_id": assessment.product_id}),
            content_type="application/json",
            **get_api_headers(access_token),
        )

        assert response.status_code == 409
        assert "CRA assessment" in response.json()["detail"]
        assert not ControlStatus.objects.filter(control=control).exists()

    def test_delete_is_refused_and_keeps_statuses(self, team, assessment) -> None:
        update_finding(_finding(assessment, "cra-sd-1"), "satisfied")
        catalog = _cra_catalog(team)

        result = delete_catalog(catalog.id, team)

        assert not result.ok
        assert result.status_code == 409
        assert ControlStatus.objects.filter(
            control__catalog=catalog, control__control_id="cra-sd-1", status=ControlStatus.Status.COMPLIANT
        ).exists()

    def test_rest_delete_is_refused_with_409(self, team, assessment, authenticated_api_client) -> None:
        client, access_token = authenticated_api_client
        catalog = _cra_catalog(team)

        response = client.delete(f"/api/v1/controls/catalogs/{catalog.id}/", **get_api_headers(access_token))

        assert response.status_code == 409
        assert "Deactivate it instead" in response.json()["detail"]
        assert ControlCatalog.objects.filter(pk=catalog.pk).exists()

    def test_plugin_results_never_promote_cra_controls(self, team, assessment, mocker) -> None:
        catalog = _cra_catalog(team)
        catalog.is_active = True
        catalog.save(update_fields=["is_active"])
        mocker.patch.dict(
            "sbomify.apps.controls.services.automation_service.PLUGIN_CONTROL_MAP", {"cra-test": ["cra-sd-1"]}
        )
        result = auto_update_from_assessment(team, "cra-test", passed=True)
        assert result.ok
        assert result.value == 0


@pytest.mark.django_db
class TestPlanGate:
    """A workspace whose plan no longer includes CRA keeps its framework, but cannot publish it.

    Its answers are frozen at the downgrade, since the assessments that set
    them need the plan it left, so activating would put stale statuses on the
    Trust Center. Every refusal says what the plan needs.
    """

    @pytest.fixture
    def downgraded(self, team, assessment):
        team.billing_plan = "community"
        team.save(update_fields=["billing_plan"])
        return team

    def _activate(self, client: Client, team) -> Any:
        catalog = _cra_catalog(team)
        return client.post(
            reverse("controls:catalog_action", args=[team.key]),
            {"controls_catalog_action": "activate", "catalog_name": "__custom__", "catalog_id": catalog.id},
        )

    def test_the_settings_tab_cannot_activate_it(self, downgraded, sample_user) -> None:
        from django.contrib.messages import get_messages

        client = Client()
        setup_authenticated_client_session(client, downgraded, sample_user)

        response = self._activate(client, downgraded)

        catalog = _cra_catalog(downgraded)
        assert not catalog.is_active
        assert not catalog.is_published
        assert any("Business plan" in str(message) for message in get_messages(response.wsgi_request))

    def test_the_api_cannot_activate_it(self, downgraded, authenticated_api_client) -> None:
        client, access_token = authenticated_api_client
        catalog = _cra_catalog(downgraded)

        response = client.patch(
            f"/api/v1/controls/catalogs/{catalog.id}/",
            data=json.dumps({"is_active": True}),
            content_type="application/json",
            **get_api_headers(access_token),
        )

        assert response.status_code == 403
        assert "Business plan" in response.json()["detail"]
        catalog.refresh_from_db()
        assert not catalog.is_active

    def test_it_can_still_be_deactivated(self, downgraded, authenticated_api_client) -> None:
        client, access_token = authenticated_api_client
        catalog = _cra_catalog(downgraded)
        catalog.is_active = True
        catalog.save(update_fields=["is_active"])

        response = client.patch(
            f"/api/v1/controls/catalogs/{catalog.id}/",
            data=json.dumps({"is_active": False}),
            content_type="application/json",
            **get_api_headers(access_token),
        )

        assert response.status_code == 200
        catalog.refresh_from_db()
        assert not catalog.is_active

    def test_the_settings_tab_offers_a_plan_change_instead(self, downgraded, sample_user) -> None:
        client = Client()
        setup_authenticated_client_session(client, downgraded, sample_user)

        content = client.get(
            reverse("workspaces:team_settings_tab", args=[downgraded.key, "controls"])
        ).content.decode()

        assert 'aria-label="Activate EU CRA Annex I"' not in content
        assert reverse("billing:select_plan", args=[downgraded.key]) in content
        assert 'aria-label="Activate SOC 2 Type II"' in content

    def test_a_status_edit_says_what_the_plan_needs(self, downgraded, assessment, sample_user) -> None:
        control = Control.objects.get(catalog__team=downgraded, catalog__source="cra", control_id="cra-sd-1")
        product = Product.objects.get(pk=assessment.product_id)

        result = upsert_status(control, product, ControlStatus.Status.COMPLIANT, sample_user)

        assert result.status_code == 409
        assert "Business plan" in (result.error or "")

    def test_a_business_workspace_still_activates_it(self, team, assessment, sample_user) -> None:
        client = Client()
        setup_authenticated_client_session(client, team, sample_user)

        assert self._activate(client, team).status_code == 302

        assert _cra_catalog(team).is_active


@pytest.mark.django_db
class TestTrustCenter:
    def _activate(self, client: Client, team, sample_user) -> None:
        setup_authenticated_client_session(client, team, sample_user)
        catalog = _cra_catalog(team)
        response = client.post(
            reverse("controls:catalog_action", args=[team.key]),
            {"controls_catalog_action": "activate", "catalog_name": "__custom__", "catalog_id": catalog.id},
        )
        assert response.status_code == 302

    def test_hidden_until_activated(self, assessment) -> None:
        update_finding(_finding(assessment, "cra-vh-1"), "satisfied")
        product = Product.objects.get(pk=assessment.product_id)
        assert not get_public_product_controls_list(product).ok

    def test_activating_publishes_passing_controls_on_the_product(self, team, sample_user, assessment) -> None:
        update_finding(_finding(assessment, "cra-vh-1"), "satisfied")
        update_finding(_finding(assessment, "cra-vh-2"), "not-satisfied")
        self._activate(Client(), team, sample_user)

        catalog = _cra_catalog(team)
        assert catalog.is_active and catalog.is_published
        product = Product.objects.get(pk=assessment.product_id)
        result = get_public_product_controls_list(product)
        assert result.ok
        (framework,) = result.value
        assert framework["catalog"]["source"] == "cra"
        assert framework["catalog"]["is_synced"] is False
        assert framework["categories"] == [
            {"name": "Vulnerability Handling", "controls": [{"control_id": "cra-vh-1", "title": _title("cra-vh-1")}]}
        ]

    def test_stale_assessment_is_not_published(self, team, sample_user, assessment) -> None:
        """A scope change that stales the assessment withdraws its claims; the statuses stay as evidence."""
        from sbomify.apps.compliance.models import CRAAssessment

        update_finding(_finding(assessment, "cra-vh-1"), "satisfied")
        self._activate(Client(), team, sample_user)
        product = Product.objects.get(pk=assessment.product_id)
        assert get_public_product_controls_list(product).ok

        CRAAssessment.objects.filter(pk=assessment.pk).update(status=CRAAssessment.WizardStatus.STALE)

        assert not get_public_product_controls_list(product).ok
        assert ControlStatus.objects.filter(
            control__control_id="cra-vh-1", product=product, status=ControlStatus.Status.COMPLIANT
        ).exists()

    def test_product_trust_center_page_renders_the_framework(self, team, sample_user, assessment) -> None:
        update_finding(_finding(assessment, "cra-vh-1"), "satisfied")
        self._activate(Client(), team, sample_user)
        team.is_public = True
        team.save(update_fields=["is_public"])
        Product.objects.filter(pk=assessment.product_id).update(is_public=True)

        response = Client().get(f"/public/product/{assessment.product_id}/")

        assert response.status_code == 200
        html = response.content.decode()
        assert "Compliance frameworks" in html
        assert "EU CRA Annex I" in html
        assert escape(_title("cra-vh-1")) in html
        assert escape(_title("cra-vh-2")) not in html

    def test_product_controls_tab_labels_assessment_answers(self, team, sample_user, assessment) -> None:
        update_finding(_finding(assessment, "cra-vh-1"), "satisfied")
        self._activate(client := Client(), team, sample_user)

        response = client.get(
            reverse("controls:product_controls", args=[team.key, assessment.product_id]), HTTP_HX_REQUEST="true"
        )

        html = response.content.decode()
        assert "From assessment" in html
        assert "Not answered" in html
        assert 'name="status"' not in html.split("EU CRA Annex I", 1)[1]

    def test_withdrawn_answer_reads_not_answered(self, team, sample_user, assessment) -> None:
        finding = _finding(assessment, "cra-vh-1")
        update_finding(finding, "satisfied")
        update_finding(finding, "unanswered")
        self._activate(client := Client(), team, sample_user)

        response = client.get(
            reverse("controls:product_controls", args=[team.key, assessment.product_id]), HTTP_HX_REQUEST="true"
        )

        assert ControlStatus.objects.filter(control__control_id="cra-vh-1").exists()
        assert "From assessment" not in response.content.decode()

    def test_settings_lists_product_progress_not_workspace_defaults(self, team, sample_user, assessment) -> None:
        update_finding(_finding(assessment, "cra-vh-1"), "satisfied")
        update_finding(_finding(assessment, "cra-vh-2"), "not-satisfied")
        self._activate(client := Client(), team, sample_user)

        response = client.get(reverse("workspaces:team_settings_tab", args=[team.key, "controls"]))

        html = response.content.decode()
        catalog = _cra_catalog(team)
        card = html.split(f'id="controls-table-{catalog.pk}"', 1)[1]
        assert "Router firmware" in card
        assert "2 of 21" in card
        assert "1 satisfied" in card
        assert f'aria-controls="controls-body-{catalog.pk}"' not in html

    def test_settings_summary_follows_answers_for_its_catalog(self, team, sample_user, assessment) -> None:
        """Saved elsewhere, an answer broadcasts controls_updated with the catalogue id; the card listens for it."""
        self._activate(client := Client(), team, sample_user)

        html = client.get(reverse("workspaces:team_settings_tab", args=[team.key, "controls"])).content.decode()

        catalog = _cra_catalog(team)
        region = html.split(f'id="assessment-summary-{catalog.pk}"', 1)[1].split(">", 1)[0]
        assert (
            "liveRegion({ refresh: ['controls_updated'], refreshAny: ['product_updated', 'product_deleted'], "
            f"key: 'catalog_id', id: '{catalog.pk}' }})"
        ) in region
        assert 'hx-trigger="live-refresh"' in region
        assert f'hx-select="#assessment-summary-{catalog.pk}"' in region

    def test_framework_list_follows_a_catalogue_created_elsewhere(self, team, sample_user) -> None:
        """A first CRA assessment started in another session adds its framework without a reload."""
        client = Client()
        setup_authenticated_client_session(client, team, sample_user)

        html = client.get(reverse("workspaces:team_settings_tab", args=[team.key, "controls"])).content.decode()

        region = html.split('id="controls-frameworks"', 1)[1].split(">", 1)[0]
        assert "refreshAny: ['controls_catalogs_changed', 'integration_synced']" in region
        assert 'hx-trigger="live-refresh"' in region
        assert 'hx-select="#controls-frameworks"' in region
        assert 'hx-target="this"' in region

    def test_framework_region_covers_the_active_framework_cards(self, team, sample_user, assessment) -> None:
        """Activated elsewhere, a framework needs its card as well as its Active badge, so one region holds both."""
        self._activate(client := Client(), team, sample_user)

        html = client.get(reverse("workspaces:team_settings_tab", args=[team.key, "controls"])).content.decode()

        region = html.split('id="controls-frameworks"', 1)[1]
        assert f'id="assessment-summary-{_cra_catalog(team).pk}"' in region
        assert "Import catalog" in region

    def test_not_on_the_workspace_page(self, team, sample_user, assessment) -> None:
        """CRA conformity is per product, so there is no workspace-wide claim to show."""
        update_finding(_finding(assessment, "cra-vh-1"), "satisfied")
        self._activate(Client(), team, sample_user)
        assert not get_public_controls_list(team).ok

    def test_activating_a_synced_catalog_does_not_publish_it(self, team, sample_user) -> None:
        catalog = ControlCatalog.objects.create(
            team=team,
            name="SOC 2",
            version="",
            source=ControlCatalog.Source.VANTA,
            external_id="soc2",
            is_active=False,
            is_published=False,
        )
        client = Client()
        setup_authenticated_client_session(client, team, sample_user)
        client.post(
            reverse("controls:catalog_action", args=[team.key]),
            {"controls_catalog_action": "activate", "catalog_name": "__custom__", "catalog_id": catalog.id},
        )
        catalog.refresh_from_db()
        assert catalog.is_active
        assert not catalog.is_published
        html = client.get(reverse("workspaces:team_settings_tab", args=[team.key, "controls"])).content.decode()
        assert "Synced from Vanta" in html


def _title(control_id: str) -> str:
    return Control.objects.get(catalog__source="cra", control_id=control_id).title


@pytest.mark.django_db
class TestBackfillMigration:
    def test_backfills_existing_assessments(self, team, assessment) -> None:
        OSCALFinding.objects.filter(pk=_finding(assessment, "cra-sd-1").pk).update(status="satisfied")
        OSCALFinding.objects.filter(pk=_finding(assessment, "cra-sd-2").pk).update(
            status="not-applicable", justification="Offline device"
        )
        _cra_catalog(team).delete()

        migration = importlib.import_module("sbomify.apps.controls.migrations.0012_backfill_cra_catalogs")
        migration.backfill_cra_catalogs(django_apps, None)
        migration.backfill_cra_catalogs(django_apps, None)

        catalog = _cra_catalog(team)
        assert not catalog.is_active and not catalog.is_published
        assert catalog.controls.count() == 21
        statuses = dict(
            ControlStatus.objects.filter(control__catalog=catalog, product_id=assessment.product_id).values_list(
                "control__control_id", "status"
            )
        )
        assert statuses == {"cra-sd-1": "compliant", "cra-sd-2": "not_applicable"}

    def test_backfill_skips_every_taken_version(self, team, assessment) -> None:
        oscal_catalog = assessment.oscal_assessment_result.catalog
        _cra_catalog(team).delete()
        for version in (oscal_catalog.version, f"{oscal_catalog.version} (assessment)"):
            ControlCatalog.objects.create(
                team=team, name=oscal_catalog.name, version=version, source=ControlCatalog.Source.CUSTOM
            )

        migration = importlib.import_module("sbomify.apps.controls.migrations.0012_backfill_cra_catalogs")
        migration.backfill_cra_catalogs(django_apps, None)
        migration.backfill_cra_catalogs(django_apps, None)

        assert _cra_catalog(team).version == f"{oscal_catalog.version} (assessment 2)"
