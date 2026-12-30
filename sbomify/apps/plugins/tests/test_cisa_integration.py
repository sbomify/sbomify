"""Integration tests for the CISA 2026 compliance plugin workflow.

Tests the complete workflow from SBOM creation through plugin assessment.
"""

import json
from unittest.mock import MagicMock, patch

import pytest
from django.test import TestCase
from django.utils import timezone

from sbomify.apps.billing.models import BillingPlan
from sbomify.apps.plugins.builtins.cisa_2026 import CISAMinimumElementsPlugin
from sbomify.apps.plugins.models import AssessmentRun, RegisteredPlugin
from sbomify.apps.plugins.sdk.enums import RunReason, RunStatus
from sbomify.apps.plugins.tasks import run_assessment_task
from sbomify.apps.sboms.models import SBOM, Component
from sbomify.apps.sboms.signals import trigger_plugin_assessments
from sbomify.apps.teams.models import Workspace


@pytest.fixture(autouse=True)
def _caller_may_see_security_runs(monkeypatch):
    """These tests stub the caller; the security-run visibility gate is tested in test_security_fix_plugins."""
    monkeypatch.setattr("sbomify.apps.plugins.apis._may_see_security_runs", lambda request, sbom: True)


@pytest.mark.django_db
class TestCISAPluginIntegration:
    """Integration tests for the CISA 2026 plugin workflow."""

    @pytest.fixture
    def team(self) -> Workspace:
        """Create a test team with business plan."""
        BillingPlan.objects.get_or_create(
            key="business",
            defaults={"name": "Business Plan"},
        )
        return Workspace.objects.create(
            name="Test Team",
            key="test-team-cisa",
            billing_plan="business",
        )

    @pytest.fixture
    def component(self, team: Workspace) -> Component:
        """Create a test component."""
        return Component.objects.create(
            name="test-component",
            team=team,
            component_type="bom",
            visibility=Component.Visibility.PUBLIC,
        )

    @pytest.fixture
    def cisa_plugin(self) -> RegisteredPlugin:
        """Register the CISA plugin."""
        plugin, _ = RegisteredPlugin.objects.update_or_create(
            name="cisa-minimum-elements-2026",
            defaults={
                "display_name": "CISA Minimum Elements (2026)",
                "description": "CISA 2026 SBOM compliance checking",
                "category": "compliance",
                "version": "2.0.0",
                "plugin_class_path": "sbomify.apps.plugins.builtins.cisa_2026.CISAMinimumElementsPlugin",
                "is_enabled": True,
            },
        )
        return plugin

    @pytest.fixture
    def compliant_cyclonedx_sbom(self) -> dict:
        """Sample compliant CycloneDX SBOM with every CISA 2026 element."""
        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            # The 2026 update added the document's own version and a
            # signature attributable to its author.
            "version": 1,
            "signature": {"algorithm": "RS512", "value": "signed"},
            "components": [
                {
                    "name": "example-component",
                    "version": "1.0.0",
                    "publisher": "Example Corp",
                    "purl": "pkg:pypi/example-component@1.0.0",
                    "hashes": [{"alg": "SHA-256", "content": "abc123def456"}],
                    "licenses": [{"license": {"id": "MIT"}}],
                }
            ],
            "dependencies": [{"ref": "pkg:pypi/example-component@1.0.0", "dependsOn": []}],
            "metadata": {
                "authors": [{"name": "Example Developer"}],
                "tools": [{"name": "sbom-generator", "version": "1.0.0"}],
                "timestamp": "2023-01-01T00:00:00Z",
                "properties": [{"name": "cdx:sbom:generationContext", "value": "build"}],
            },
        }

    @pytest.fixture
    def non_compliant_cyclonedx_sbom(self) -> dict:
        """Sample CycloneDX SBOM missing most CISA 2026 elements."""
        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [
                {
                    "name": "example-component",
                    # Missing: version, publisher, purl/cpe/swid, hashes, licenses
                }
            ],
            # Missing dependencies
            "metadata": {
                # Missing: authors, tools, timestamp, generation context
            },
        }

    def test_signal_triggers_plugin_assessments(
        self, team: Workspace, component: Component, cisa_plugin: RegisteredPlugin
    ) -> None:
        """Test that SBOM creation signal triggers plugin assessments."""
        from sbomify.apps.plugins.models import TeamPluginSettings

        # Enable the CISA plugin for this team
        TeamPluginSettings.objects.create(
            team=team,
            enabled_plugins=["cisa-minimum-elements-2026"],
        )

        sbom = SBOM.objects.create(
            name="test-sbom",
            component=component,
            format="cyclonedx",
            format_version="1.5",
            sbom_filename="test.json",
            source="test",
        )

        with patch("sbomify.apps.plugins.tasks.enqueue_assessments_for_sbom") as mock_enqueue:
            trigger_plugin_assessments(sender=SBOM, instance=sbom, created=True)

            # Scan-once-per-SBOM model: exactly one enqueue call, no category
            # filter — all enabled plugins run in one batch against the SBOM.
            # The orchestrator populates the releases M2M at run completion.
            mock_enqueue.assert_called_once()
            call_kwargs = mock_enqueue.call_args[1]
            assert call_kwargs["sbom_id"] == sbom.id
            assert call_kwargs["team_id"] == str(team.id)
            assert call_kwargs["run_reason"] == RunReason.ON_UPLOAD
            assert "only_categories" not in call_kwargs or call_kwargs.get("only_categories") is None

    def test_full_assessment_workflow_compliant(
        self,
        team: Workspace,
        component: Component,
        cisa_plugin: RegisteredPlugin,
        compliant_cyclonedx_sbom: dict,
    ) -> None:
        """Test complete workflow for compliant SBOM assessment."""
        sbom = SBOM.objects.create(
            name="compliant-sbom",
            component=component,
            format="cyclonedx",
            format_version="1.5",
            sbom_filename="compliant.json",
            source="test",
        )

        # Mock SBOM data retrieval
        mock_sbom_bytes = json.dumps(compliant_cyclonedx_sbom).encode("utf-8")

        with patch(
            "sbomify.apps.plugins.orchestrator.get_sbom_data_bytes",
            return_value=(sbom, mock_sbom_bytes),
        ):
            run_assessment_task(
                sbom_id=str(sbom.id),
                plugin_name="cisa-minimum-elements-2026",
                run_reason=RunReason.ON_UPLOAD.value,
            )

        # Verify assessment completed successfully
        assessment_run = AssessmentRun.objects.filter(sbom=sbom, plugin_name="cisa-minimum-elements-2026").first()
        assert assessment_run is not None
        assert assessment_run.status == RunStatus.COMPLETED.value
        assert assessment_run.result is not None
        assert assessment_run.result["summary"]["fail_count"] == 0
        assert assessment_run.result["summary"]["pass_count"] == 17  # every 2026 data field
        assert assessment_run.completed_at is not None

    def test_full_assessment_workflow_non_compliant(
        self,
        team: Workspace,
        component: Component,
        cisa_plugin: RegisteredPlugin,
        non_compliant_cyclonedx_sbom: dict,
    ) -> None:
        """Test complete workflow for non-compliant SBOM assessment."""
        sbom = SBOM.objects.create(
            name="non-compliant-sbom",
            component=component,
            format="cyclonedx",
            format_version="1.5",
            sbom_filename="non-compliant.json",
            source="test",
        )

        # Mock SBOM data retrieval
        mock_sbom_bytes = json.dumps(non_compliant_cyclonedx_sbom).encode("utf-8")

        with patch(
            "sbomify.apps.plugins.orchestrator.get_sbom_data_bytes",
            return_value=(sbom, mock_sbom_bytes),
        ):
            run_assessment_task(
                sbom_id=str(sbom.id),
                plugin_name="cisa-minimum-elements-2026",
                run_reason=RunReason.ON_UPLOAD.value,
            )

        # Verify assessment completed with failures
        assessment_run = AssessmentRun.objects.filter(sbom=sbom, plugin_name="cisa-minimum-elements-2026").first()
        assert assessment_run is not None
        assert assessment_run.status == RunStatus.COMPLETED.value
        assert assessment_run.result is not None
        assert assessment_run.result["summary"]["fail_count"] > 0

    def test_assessment_run_preserves_history(
        self,
        team: Workspace,
        component: Component,
        cisa_plugin: RegisteredPlugin,
        compliant_cyclonedx_sbom: dict,
    ) -> None:
        """Test that multiple assessment runs are preserved for audit trail."""
        sbom = SBOM.objects.create(
            name="history-test-sbom",
            component=component,
            format="cyclonedx",
            format_version="1.5",
            sbom_filename="history.json",
            source="test",
        )

        mock_sbom_bytes = json.dumps(compliant_cyclonedx_sbom).encode("utf-8")

        with patch(
            "sbomify.apps.plugins.orchestrator.get_sbom_data_bytes",
            return_value=(sbom, mock_sbom_bytes),
        ):
            # Run first assessment
            run_assessment_task(
                sbom_id=str(sbom.id),
                plugin_name="cisa-minimum-elements-2026",
                run_reason=RunReason.ON_UPLOAD.value,
            )

            # Run second assessment (manual re-run)
            run_assessment_task(
                sbom_id=str(sbom.id),
                plugin_name="cisa-minimum-elements-2026",
                run_reason=RunReason.MANUAL.value,
            )

        # Verify both runs exist
        runs = AssessmentRun.objects.filter(sbom=sbom, plugin_name="cisa-minimum-elements-2026")
        assert runs.count() == 2

        # Both should be completed
        for run in runs:
            assert run.status == RunStatus.COMPLETED.value

    def test_cisa_validates_new_elements(
        self,
        team: Workspace,
        component: Component,
        cisa_plugin: RegisteredPlugin,
    ) -> None:
        """A document missing the component elements fails each of them.

        Covers hash value, hash algorithm, licence, tool name and generation
        context, which is a subset of the seventeen the standard defines.
        """
        # A document missing the elements this test covers
        sbom_missing_new_elements = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [
                {
                    "name": "example-component",
                    "version": "1.0.0",
                    "publisher": "Example Corp",
                    "purl": "pkg:pypi/example-component@1.0.0",
                    # Missing: hashes, licenses
                }
            ],
            "dependencies": [{"ref": "pkg:pypi/example-component@1.0.0", "dependsOn": []}],
            "metadata": {
                "authors": [{"name": "Example Developer"}],
                # Missing: tools, properties (generation context)
                "timestamp": "2023-01-01T00:00:00Z",
            },
        }

        sbom = SBOM.objects.create(
            name="new-elements-test-sbom",
            component=component,
            format="cyclonedx",
            format_version="1.5",
            sbom_filename="new-elements.json",
            source="test",
        )

        mock_sbom_bytes = json.dumps(sbom_missing_new_elements).encode("utf-8")

        with patch(
            "sbomify.apps.plugins.orchestrator.get_sbom_data_bytes",
            return_value=(sbom, mock_sbom_bytes),
        ):
            run_assessment_task(
                sbom_id=str(sbom.id),
                plugin_name="cisa-minimum-elements-2026",
                run_reason=RunReason.ON_UPLOAD.value,
            )

        assessment_run = AssessmentRun.objects.filter(sbom=sbom, plugin_name="cisa-minimum-elements-2026").first()
        assert assessment_run is not None

        # Check that the new elements failed
        findings = assessment_run.result["findings"]
        failed_ids = [f["id"] for f in findings if f.get("status") == "fail"]

        # The elements the 2026 update added, and the hash split in two
        assert "cisa-2026:component-hash-value" in failed_ids
        assert "cisa-2026:component-hash-algorithm" in failed_ids
        assert "cisa-2026:component-license" in failed_ids
        assert "cisa-2026:sbom-tool-name" in failed_ids
        assert "cisa-2026:sbom-generation-context" in failed_ids


class TestCISAPluginAPIIntegration(TestCase):
    """Integration tests for CISA plugin API endpoints."""

    def setUp(self) -> None:
        """Set up test fixtures."""
        self.team = Workspace.objects.create(
            name="API Test Team",
            key="api-test-team-cisa",
            billing_plan="business",
        )
        BillingPlan.objects.get_or_create(
            key="business",
            defaults={"name": "Business Plan"},
        )
        self.component = Component.objects.create(
            name="api-test-component",
            team=self.team,
            component_type="bom",
            visibility=Component.Visibility.PUBLIC,
        )
        RegisteredPlugin.objects.update_or_create(
            name="cisa-minimum-elements-2026",
            defaults={
                "display_name": "CISA Minimum Elements (2026)",
                "description": "CISA 2026 compliance checking",
                "category": "compliance",
                "version": "2.0.0",
                "plugin_class_path": "sbomify.apps.plugins.builtins.cisa_2026.CISAMinimumElementsPlugin",
                "is_enabled": True,
            },
        )

    def test_assessment_api_returns_cisa_results(self) -> None:
        """Test that assessment API returns CISA plugin results."""
        from sbomify.apps.plugins.apis import get_sbom_assessments

        sbom = SBOM.objects.create(
            name="api-test-sbom",
            component=self.component,
            format="cyclonedx",
            format_version="1.5",
            sbom_filename="api-test.json",
            source="test",
        )

        # Create completed assessment run with all required fields
        AssessmentRun.objects.create(
            sbom=sbom,
            plugin_name="cisa-minimum-elements-2026",
            plugin_version=CISAMinimumElementsPlugin.VERSION,
            category="compliance",
            run_reason=RunReason.ON_UPLOAD.value,
            status=RunStatus.COMPLETED.value,
            completed_at=timezone.now(),
            result={
                "plugin_name": "cisa-minimum-elements-2026",
                "plugin_version": CISAMinimumElementsPlugin.VERSION,
                "category": "compliance",
                "assessed_at": timezone.now().isoformat(),
                "summary": {
                    "total_findings": 17,
                    "pass_count": 17,
                    "fail_count": 0,
                    "error_count": 0,
                    "info_count": 0,
                },
                "findings": [],
                "metadata": {
                    "standard_name": "CISA 2026 Minimum Elements",
                    "standard_version": "2026-07",
                },
            },
        )

        # Mock request
        mock_request = MagicMock()

        response = get_sbom_assessments(mock_request, str(sbom.id))

        assert response.status_summary.overall_status == "all_pass"
        assert len(response.latest_runs) == 1
        assert response.latest_runs[0].plugin_name == "cisa-minimum-elements-2026"

    def test_badge_api_returns_status_summary(self) -> None:
        """Test that badge API returns correct status summary for CISA plugin."""
        from sbomify.apps.plugins.apis import get_sbom_assessment_badge

        sbom = SBOM.objects.create(
            name="badge-test-sbom",
            component=self.component,
            format="cyclonedx",
            format_version="1.5",
            sbom_filename="badge-test.json",
            source="test",
        )

        # Create completed assessment with failures
        AssessmentRun.objects.create(
            sbom=sbom,
            plugin_name="cisa-minimum-elements-2026",
            plugin_version=CISAMinimumElementsPlugin.VERSION,
            category="compliance",
            run_reason=RunReason.ON_UPLOAD.value,
            status=RunStatus.COMPLETED.value,
            completed_at=timezone.now(),
            result={
                "summary": {
                    "total_findings": 17,
                    "pass_count": 12,
                    "fail_count": 5,  # the elements the 2026 update added
                    "error_count": 0,
                    "info_count": 0,
                },
            },
        )

        mock_request = MagicMock()
        response = get_sbom_assessment_badge(mock_request, str(sbom.id))

        assert response.overall_status == "has_failures"
        assert response.failing_count == 1

    def test_cisa_and_ntia_plugins_can_run_together(self) -> None:
        """Test that CISA and NTIA plugins can both run on the same SBOM."""
        from sbomify.apps.plugins.apis import get_sbom_assessments

        # Also register NTIA plugin
        RegisteredPlugin.objects.update_or_create(
            name="ntia-minimum-elements-2021",
            defaults={
                "display_name": "NTIA Minimum Elements (2021)",
                "description": "NTIA compliance checking",
                "category": "compliance",
                "version": "1.0.0",
                "plugin_class_path": "sbomify.apps.plugins.builtins.ntia.NTIAMinimumElementsPlugin",
                "is_enabled": True,
            },
        )

        sbom = SBOM.objects.create(
            name="multi-plugin-test-sbom",
            component=self.component,
            format="cyclonedx",
            format_version="1.5",
            sbom_filename="multi-plugin.json",
            source="test",
        )

        # Create CISA assessment
        AssessmentRun.objects.create(
            sbom=sbom,
            plugin_name="cisa-minimum-elements-2026",
            plugin_version=CISAMinimumElementsPlugin.VERSION,
            category="compliance",
            run_reason=RunReason.ON_UPLOAD.value,
            status=RunStatus.COMPLETED.value,
            completed_at=timezone.now(),
            result={
                "plugin_name": "cisa-minimum-elements-2026",
                "plugin_version": CISAMinimumElementsPlugin.VERSION,
                "category": "compliance",
                "assessed_at": timezone.now().isoformat(),
                "summary": {
                    "total_findings": 17,
                    "pass_count": 12,
                    "fail_count": 5,
                },
                "findings": [],
            },
        )

        # Create NTIA assessment
        AssessmentRun.objects.create(
            sbom=sbom,
            plugin_name="ntia-minimum-elements-2021",
            plugin_version="1.0.0",
            category="compliance",
            run_reason=RunReason.ON_UPLOAD.value,
            status=RunStatus.COMPLETED.value,
            completed_at=timezone.now(),
            result={
                "plugin_name": "ntia-minimum-elements-2021",
                "plugin_version": "1.0.0",
                "category": "compliance",
                "assessed_at": timezone.now().isoformat(),
                "summary": {
                    "total_findings": 7,
                    "pass_count": 7,
                    "fail_count": 0,
                },
                "findings": [],
            },
        )

        mock_request = MagicMock()
        response = get_sbom_assessments(mock_request, str(sbom.id))

        # Should have both plugins in results
        assert len(response.latest_runs) == 2
        plugin_names = {run.plugin_name for run in response.latest_runs}
        assert "cisa-minimum-elements-2026" in plugin_names
        assert "ntia-minimum-elements-2021" in plugin_names
