"""Tests for public assessment utilities."""

import pytest
from django.contrib.auth import get_user_model

from sbomify.apps.core.models import Component, Product
from sbomify.apps.plugins.models import AssessmentRun, RegisteredPlugin
from sbomify.apps.plugins.public_assessment_utils import (
    PassingAssessment,
    get_component_assessment_status,
    get_components_latest_sbom_assessments_batch,
    get_product_assessment_status,
    get_products_latest_sbom_assessments_batch,
    get_sbom_passing_assessments,
    passing_assessments_to_dict,
)
from sbomify.apps.plugins.sdk.enums import AssessmentCategory, RunReason, RunStatus
from sbomify.apps.sboms.models import SBOM
from sbomify.apps.teams.models import Member, Workspace

User = get_user_model()


@pytest.fixture
def user(db):
    """Create a test user."""
    return User.objects.create_user(
        username="testuser",
        email="test@example.com",
        password="testpass123",
    )


@pytest.fixture
def team(db, user):
    """Create a test team."""
    team = Workspace.objects.create(
        name="Test Team",
        key="test-team",
        is_public=True,
    )
    Member.objects.create(user=user, team=team, role="owner")
    return team


@pytest.fixture
def ntia_plugin(db):
    """Create a registered NTIA plugin."""
    plugin, _ = RegisteredPlugin.objects.get_or_create(
        name="ntia-minimum-elements-2021",
        defaults={
            "display_name": "NTIA Minimum Elements",
            "description": "NTIA minimum elements compliance check",
            "category": AssessmentCategory.COMPLIANCE.value,
            "version": "1.0.0",
            "plugin_class_path": "sbomify.apps.plugins.builtins.ntia.NTIAMinimumElementsPlugin",
            "is_enabled": True,
        },
    )
    return plugin


@pytest.fixture
def cisa_plugin(db):
    """Create a registered CISA plugin."""
    plugin, _ = RegisteredPlugin.objects.get_or_create(
        name="cisa-minimum-elements-2025",
        defaults={
            "display_name": "CISA Minimum Elements",
            "description": "CISA minimum elements compliance check",
            "category": AssessmentCategory.COMPLIANCE.value,
            "version": "1.0.0",
            "plugin_class_path": "sbomify.apps.plugins.builtins.cisa_2026.CISAMinimumElementsPlugin",
            "is_enabled": True,
        },
    )
    return plugin


@pytest.fixture
def public_component(db, team):
    """Create a public BOM component."""
    return Component.objects.create(
        name="Public Component",
        team=team,
        visibility=Component.Visibility.PUBLIC,
        component_type="bom",
    )


@pytest.fixture
def sbom(db, public_component):
    """Create an SBOM for the component."""
    return SBOM.objects.create(
        name="Test SBOM",
        component=public_component,
        format="cyclonedx",
        format_version="1.6",
    )


class TestGetSbomPassingAssessments:
    """Tests for get_sbom_passing_assessments function."""

    def test_no_assessments_returns_empty_list(self, sbom):
        """When SBOM has no assessments, returns empty list."""
        result = get_sbom_passing_assessments(str(sbom.id))
        assert result == []

    def test_passing_assessment_is_returned(self, sbom, ntia_plugin):
        """When SBOM has a passing assessment, it's included in result."""
        AssessmentRun.objects.create(
            sbom=sbom,
            plugin_name="ntia-minimum-elements-2021",
            plugin_version="1.0.0",
            plugin_config_hash="abc123",
            category=AssessmentCategory.COMPLIANCE.value,
            run_reason=RunReason.ON_UPLOAD.value,
            status=RunStatus.COMPLETED.value,
            result={
                "summary": {
                    "total_findings": 10,
                    "pass_count": 10,
                    "fail_count": 0,
                    "error_count": 0,
                }
            },
        )

        result = get_sbom_passing_assessments(str(sbom.id))
        assert len(result) == 1
        assert result[0].plugin_name == "ntia-minimum-elements-2021"
        # Display name comes from the registered plugin
        assert "NTIA" in result[0].plugin_display_name

    def test_failing_assessment_is_excluded(self, sbom, ntia_plugin):
        """When SBOM has a failing assessment, it's not included in result."""
        AssessmentRun.objects.create(
            sbom=sbom,
            plugin_name="ntia-minimum-elements-2021",
            plugin_version="1.0.0",
            plugin_config_hash="abc123",
            category=AssessmentCategory.COMPLIANCE.value,
            run_reason=RunReason.ON_UPLOAD.value,
            status=RunStatus.COMPLETED.value,
            result={
                "summary": {
                    "total_findings": 10,
                    "pass_count": 8,
                    "fail_count": 2,
                    "error_count": 0,
                }
            },
        )

        result = get_sbom_passing_assessments(str(sbom.id))
        assert result == []

    def test_pending_assessment_is_excluded(self, sbom, ntia_plugin):
        """Pending assessments are not included."""
        AssessmentRun.objects.create(
            sbom=sbom,
            plugin_name="ntia-minimum-elements-2021",
            plugin_version="1.0.0",
            plugin_config_hash="abc123",
            category=AssessmentCategory.COMPLIANCE.value,
            run_reason=RunReason.ON_UPLOAD.value,
            status=RunStatus.PENDING.value,
        )

        result = get_sbom_passing_assessments(str(sbom.id))
        assert result == []

    def test_latest_run_is_used(self, sbom, ntia_plugin):
        """When multiple runs exist, only latest is considered."""
        # Create an older failing run
        AssessmentRun.objects.create(
            sbom=sbom,
            plugin_name="ntia-minimum-elements-2021",
            plugin_version="1.0.0",
            plugin_config_hash="abc123",
            category=AssessmentCategory.COMPLIANCE.value,
            run_reason=RunReason.ON_UPLOAD.value,
            status=RunStatus.COMPLETED.value,
            result={"summary": {"fail_count": 5, "error_count": 0}},
        )

        # Create a newer passing run
        AssessmentRun.objects.create(
            sbom=sbom,
            plugin_name="ntia-minimum-elements-2021",
            plugin_version="1.0.0",
            plugin_config_hash="abc123",
            category=AssessmentCategory.COMPLIANCE.value,
            run_reason=RunReason.MANUAL.value,
            status=RunStatus.COMPLETED.value,
            result={"summary": {"pass_count": 7, "fail_count": 0, "error_count": 0}},
        )

        result = get_sbom_passing_assessments(str(sbom.id))
        assert len(result) == 1

    def test_security_run_with_vulnerabilities_is_not_passing(self, sbom, db):
        """Security scanners report via by_severity and never set fail_count —
        an SBOM with open criticals must not earn a public badge."""
        RegisteredPlugin.objects.get_or_create(
            name="osv",
            defaults={
                "display_name": "OSV Vulnerability Scan",
                "description": "OSV scanner",
                "category": AssessmentCategory.SECURITY.value,
                "version": "1.0.0",
                "plugin_class_path": "sbomify.apps.plugins.builtins.osv.OSVPlugin",
                "is_enabled": True,
            },
        )
        AssessmentRun.objects.create(
            sbom=sbom,
            plugin_name="osv",
            plugin_version="1.0.0",
            plugin_config_hash="abc123",
            category=AssessmentCategory.SECURITY.value,
            run_reason=RunReason.ON_UPLOAD.value,
            status=RunStatus.COMPLETED.value,
            result={
                "summary": {
                    "total_findings": 40,
                    "pass_count": 0,
                    "fail_count": 0,
                    "error_count": 0,
                    "by_severity": {"critical": 40, "high": 0, "medium": 0, "low": 0},
                }
            },
        )

        assert get_sbom_passing_assessments(str(sbom.id)) == []

    def test_clean_security_run_is_never_public(self, sbom, db):
        """A clean scan earns no badge, so a missing badge cannot reveal a dirty one."""
        RegisteredPlugin.objects.get_or_create(
            name="osv",
            defaults={
                "display_name": "OSV Vulnerability Scan",
                "description": "OSV scanner",
                "category": AssessmentCategory.SECURITY.value,
                "version": "1.0.0",
                "plugin_class_path": "sbomify.apps.plugins.builtins.osv.OSVPlugin",
                "is_enabled": True,
            },
        )
        AssessmentRun.objects.create(
            sbom=sbom,
            plugin_name="osv",
            plugin_version="1.0.0",
            plugin_config_hash="abc123",
            category=AssessmentCategory.SECURITY.value,
            run_reason=RunReason.ON_UPLOAD.value,
            status=RunStatus.COMPLETED.value,
            result={
                "summary": {
                    "total_findings": 0,
                    "pass_count": 0,
                    "fail_count": 0,
                    "error_count": 0,
                    "by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0},
                }
            },
        )

        assert get_sbom_passing_assessments(str(sbom.id)) == []

    def test_warnings_only_compliance_run_is_not_passing(self, sbom, ntia_plugin):
        """A compliance run with no actual passes asserts nothing badge-worthy."""
        AssessmentRun.objects.create(
            sbom=sbom,
            plugin_name="ntia-minimum-elements-2021",
            plugin_version="1.0.0",
            plugin_config_hash="abc123",
            category=AssessmentCategory.COMPLIANCE.value,
            run_reason=RunReason.ON_UPLOAD.value,
            status=RunStatus.COMPLETED.value,
            result={
                "summary": {
                    "total_findings": 3,
                    "pass_count": 0,
                    "fail_count": 0,
                    "warning_count": 3,
                    "error_count": 0,
                }
            },
        )

        assert get_sbom_passing_assessments(str(sbom.id)) == []

    def test_passing_run_carries_citable_facts(self, sbom, ntia_plugin):
        """The standard identity, check counts and verified date reach the badge."""
        from django.utils import timezone

        completed = timezone.now()
        AssessmentRun.objects.create(
            sbom=sbom,
            plugin_name="ntia-minimum-elements-2021",
            plugin_version="1.0.0",
            plugin_config_hash="abc123",
            category=AssessmentCategory.COMPLIANCE.value,
            run_reason=RunReason.ON_UPLOAD.value,
            status=RunStatus.COMPLETED.value,
            completed_at=completed,
            result={
                "summary": {
                    "total_findings": 7,
                    "pass_count": 7,
                    "fail_count": 0,
                    "error_count": 0,
                },
                "metadata": {
                    "standard_name": "NTIA Minimum Elements",
                    "standard_version": "2021-07",
                    "standard_url": "https://www.ntia.gov/page/minimum-elements-sbom",
                },
            },
        )

        (assessment,) = get_sbom_passing_assessments(str(sbom.id))
        assert assessment.standard_name == "NTIA Minimum Elements"
        assert assessment.standard_version == "2021-07"
        assert assessment.standard_url == "https://www.ntia.gov/page/minimum-elements-sbom"
        assert assessment.pass_count == 7
        assert assessment.total_findings == 7
        assert assessment.completed_at == completed


class TestGetComponentAssessmentStatus:
    """Tests for get_component_assessment_status function."""

    def test_component_without_sboms_has_no_assessments(self, public_component):
        """Component with no SBOMs has no assessments."""
        # Ensure no SBOMs exist for this component
        SBOM.objects.filter(component=public_component).delete()

        result = get_component_assessment_status(public_component)
        assert result.has_assessments is False
        assert result.all_pass is False
        assert result.passing_assessments == []

    def test_component_with_passing_assessment(self, public_component, sbom, ntia_plugin):
        """Component with all SBOMs passing shows passing assessments."""
        AssessmentRun.objects.create(
            sbom=sbom,
            plugin_name="ntia-minimum-elements-2021",
            plugin_version="1.0.0",
            plugin_config_hash="abc123",
            category=AssessmentCategory.COMPLIANCE.value,
            run_reason=RunReason.ON_UPLOAD.value,
            status=RunStatus.COMPLETED.value,
            result={"summary": {"pass_count": 7, "fail_count": 0, "error_count": 0}},
        )

        result = get_component_assessment_status(public_component)
        assert result.has_assessments is True
        assert result.all_pass is True
        assert len(result.passing_assessments) == 1

    def test_component_with_multiple_sboms_requires_all_to_pass(self, public_component, sbom, ntia_plugin):
        """All SBOMs in component must pass for component to pass."""
        # Create a second SBOM with different version to satisfy unique constraint
        sbom2 = SBOM.objects.create(
            name="Test SBOM 2",
            version="2.0.0",
            component=public_component,
            format="cyclonedx",
            format_version="1.6",
        )

        # First SBOM passes
        AssessmentRun.objects.create(
            sbom=sbom,
            plugin_name="ntia-minimum-elements-2021",
            plugin_version="1.0.0",
            plugin_config_hash="abc123",
            category=AssessmentCategory.COMPLIANCE.value,
            run_reason=RunReason.ON_UPLOAD.value,
            status=RunStatus.COMPLETED.value,
            result={"summary": {"pass_count": 7, "fail_count": 0, "error_count": 0}},
        )

        # Second SBOM fails
        AssessmentRun.objects.create(
            sbom=sbom2,
            plugin_name="ntia-minimum-elements-2021",
            plugin_version="1.0.0",
            plugin_config_hash="abc123",
            category=AssessmentCategory.COMPLIANCE.value,
            run_reason=RunReason.ON_UPLOAD.value,
            status=RunStatus.COMPLETED.value,
            result={"summary": {"fail_count": 2, "error_count": 0}},
        )

        result = get_component_assessment_status(public_component)
        # Should not be in passing_assessments since not all SBOMs pass
        assert result.has_assessments is True
        assert result.all_pass is False
        assert len(result.passing_assessments) == 0


class TestGetProductAssessmentStatus:
    """Tests for get_product_assessment_status function."""

    def test_product_with_all_passing_components(self, team, public_component, sbom, ntia_plugin):
        """Product shows passing when all directly-attached components pass."""
        product = Product.objects.create(
            name="Test Product",
            team=team,
            is_public=True,
        )
        product.components.add(public_component)

        AssessmentRun.objects.create(
            sbom=sbom,
            plugin_name="ntia-minimum-elements-2021",
            plugin_version="1.0.0",
            plugin_config_hash="abc123",
            category=AssessmentCategory.COMPLIANCE.value,
            run_reason=RunReason.ON_UPLOAD.value,
            status=RunStatus.COMPLETED.value,
            result={"summary": {"pass_count": 7, "fail_count": 0, "error_count": 0}},
        )

        result = get_product_assessment_status(product)
        assert result.has_assessments is True
        assert result.all_pass is True
        assert len(result.passing_assessments) == 1


class TestPassingAssessmentsToDictHelper:
    """Tests for passing_assessments_to_dict helper."""

    def test_converts_to_dict(self):
        """Converts list of PassingAssessment to list of dicts."""
        assessments = [
            PassingAssessment(
                plugin_name="test-plugin",
                plugin_display_name="Test Plugin",
                category="compliance",
            )
        ]
        result = passing_assessments_to_dict(assessments)
        assert result == [
            {
                "plugin_name": "test-plugin",
                "display_name": "Test Plugin",
                "category": "compliance",
                "standard_name": None,
                "standard_version": None,
                "standard_url": None,
                "pass_count": None,
                "total_findings": None,
                "warning_count": None,
                "completed_at": None,
            }
        ]

    def test_empty_list(self):
        """Returns empty list for empty input."""
        result = passing_assessments_to_dict([])
        assert result == []


class TestComponentIsJudgedOnItsLatestSbom:
    """Tests for get_components_latest_sbom_assessments_batch function."""

    def test_uses_only_latest_sbom(self, public_component, ntia_plugin):
        """Only the latest SBOM's assessments are considered."""
        # Create older SBOM that passes
        older_sbom = SBOM.objects.create(
            name="Older SBOM",
            version="0.8.0",
            component=public_component,
            format="cyclonedx",
            format_version="1.5",
        )
        AssessmentRun.objects.create(
            sbom=older_sbom,
            plugin_name="ntia-minimum-elements-2021",
            plugin_version="1.0.0",
            plugin_config_hash="abc123",
            category=AssessmentCategory.COMPLIANCE.value,
            run_reason=RunReason.ON_UPLOAD.value,
            status=RunStatus.COMPLETED.value,
            result={"summary": {"pass_count": 7, "fail_count": 0, "error_count": 0}},
        )

        # Create newer SBOM that fails
        newer_sbom = SBOM.objects.create(
            name="Newer SBOM",
            version="2.0.0",
            component=public_component,
            format="cyclonedx",
            format_version="1.6",
        )
        AssessmentRun.objects.create(
            sbom=newer_sbom,
            plugin_name="ntia-minimum-elements-2021",
            plugin_version="1.0.0",
            plugin_config_hash="abc123",
            category=AssessmentCategory.COMPLIANCE.value,
            run_reason=RunReason.ON_UPLOAD.value,
            status=RunStatus.COMPLETED.value,
            result={"summary": {"fail_count": 2, "error_count": 0}},
        )

        result = get_components_latest_sbom_assessments_batch([public_component])
        # Only latest (failing) SBOM should be considered
        assert result == {str(public_component.id): []}

    def test_latest_sbom_passing_returns_assessments(self, public_component, ntia_plugin):
        """When latest SBOM passes, assessments are returned."""
        # Create older SBOM that fails
        older_sbom = SBOM.objects.create(
            name="Older SBOM",
            version="0.8.0",
            component=public_component,
            format="cyclonedx",
            format_version="1.5",
        )
        AssessmentRun.objects.create(
            sbom=older_sbom,
            plugin_name="ntia-minimum-elements-2021",
            plugin_version="1.0.0",
            plugin_config_hash="abc123",
            category=AssessmentCategory.COMPLIANCE.value,
            run_reason=RunReason.ON_UPLOAD.value,
            status=RunStatus.COMPLETED.value,
            result={"summary": {"fail_count": 5, "error_count": 0}},
        )

        # Create newer SBOM that passes
        newer_sbom = SBOM.objects.create(
            name="Newer SBOM",
            version="2.0.0",
            component=public_component,
            format="cyclonedx",
            format_version="1.6",
        )
        AssessmentRun.objects.create(
            sbom=newer_sbom,
            plugin_name="ntia-minimum-elements-2021",
            plugin_version="1.0.0",
            plugin_config_hash="abc123",
            category=AssessmentCategory.COMPLIANCE.value,
            run_reason=RunReason.ON_UPLOAD.value,
            status=RunStatus.COMPLETED.value,
            result={"summary": {"pass_count": 7, "fail_count": 0, "error_count": 0}},
        )

        result = get_components_latest_sbom_assessments_batch([public_component])
        # Only latest (passing) SBOM should be considered
        assert [a.plugin_name for a in result[str(public_component.id)]] == [ntia_plugin.name]


class TestProductIsJudgedOnItsLatestSboms:
    """Tests for get_products_latest_sbom_assessments_batch function."""

    def test_uses_only_latest_sbom_per_component(self, team, public_component, ntia_plugin):
        """Only the latest SBOM of each component is considered."""
        product = Product.objects.create(
            name="Test Product",
            team=team,
            is_public=True,
        )
        product.components.add(public_component)

        # Create older SBOM that fails
        older_sbom = SBOM.objects.create(
            name="Older SBOM",
            version="0.8.0",
            component=public_component,
            format="cyclonedx",
            format_version="1.5",
        )
        AssessmentRun.objects.create(
            sbom=older_sbom,
            plugin_name="ntia-minimum-elements-2021",
            plugin_version="1.0.0",
            plugin_config_hash="abc123",
            category=AssessmentCategory.COMPLIANCE.value,
            run_reason=RunReason.ON_UPLOAD.value,
            status=RunStatus.COMPLETED.value,
            result={"summary": {"fail_count": 3, "error_count": 0}},
        )

        # Create newer SBOM that passes
        newer_sbom = SBOM.objects.create(
            name="Newer SBOM",
            version="2.0.0",
            component=public_component,
            format="cyclonedx",
            format_version="1.6",
        )
        AssessmentRun.objects.create(
            sbom=newer_sbom,
            plugin_name="ntia-minimum-elements-2021",
            plugin_version="1.0.0",
            plugin_config_hash="abc123",
            category=AssessmentCategory.COMPLIANCE.value,
            run_reason=RunReason.ON_UPLOAD.value,
            status=RunStatus.COMPLETED.value,
            result={"summary": {"pass_count": 7, "fail_count": 0, "error_count": 0}},
        )

        result = get_products_latest_sbom_assessments_batch([product])
        # Only latest (passing) SBOM should be considered
        assert [a.plugin_name for a in result[str(product.id)]] == [ntia_plugin.name]

    def test_all_components_latest_sbom_must_pass(self, team, ntia_plugin):
        """All components' latest SBOMs must pass for product to pass."""
        product = Product.objects.create(
            name="Test Product",
            team=team,
            is_public=True,
        )

        # Create first component with passing latest SBOM
        component1 = Component.objects.create(
            name="Component 1",
            team=team,
            visibility=Component.Visibility.PUBLIC,
            component_type="bom",
        )
        product.components.add(component1)
        sbom1 = SBOM.objects.create(
            name="SBOM 1",
            component=component1,
            format="cyclonedx",
            format_version="1.6",
        )
        AssessmentRun.objects.create(
            sbom=sbom1,
            plugin_name="ntia-minimum-elements-2021",
            plugin_version="1.0.0",
            plugin_config_hash="abc123",
            category=AssessmentCategory.COMPLIANCE.value,
            run_reason=RunReason.ON_UPLOAD.value,
            status=RunStatus.COMPLETED.value,
            result={"summary": {"pass_count": 7, "fail_count": 0, "error_count": 0}},
        )

        # Create second component with failing latest SBOM
        component2 = Component.objects.create(
            name="Component 2",
            team=team,
            visibility=Component.Visibility.PUBLIC,
            component_type="bom",
        )
        product.components.add(component2)
        sbom2 = SBOM.objects.create(
            name="SBOM 2",
            component=component2,
            format="cyclonedx",
            format_version="1.6",
        )
        AssessmentRun.objects.create(
            sbom=sbom2,
            plugin_name="ntia-minimum-elements-2021",
            plugin_version="1.0.0",
            plugin_config_hash="abc123",
            category=AssessmentCategory.COMPLIANCE.value,
            run_reason=RunReason.ON_UPLOAD.value,
            status=RunStatus.COMPLETED.value,
            result={"summary": {"fail_count": 2, "error_count": 0}},
        )

        result = get_products_latest_sbom_assessments_batch([product])
        # One component passes, one fails - no common passing assessments
        assert result == {str(product.id): []}

    def test_multiple_plugins_all_must_pass(self, team, ntia_plugin, cisa_plugin):
        """All plugins must pass on all components' latest SBOMs."""
        product = Product.objects.create(
            name="Test Product",
            team=team,
            is_public=True,
        )
        component = Component.objects.create(
            name="Component",
            team=team,
            visibility=Component.Visibility.PUBLIC,
            component_type="bom",
        )
        product.components.add(component)

        sbom = SBOM.objects.create(
            name="SBOM",
            component=component,
            format="cyclonedx",
            format_version="1.6",
        )

        # Both plugins pass
        AssessmentRun.objects.create(
            sbom=sbom,
            plugin_name="ntia-minimum-elements-2021",
            plugin_version="1.0.0",
            plugin_config_hash="abc123",
            category=AssessmentCategory.COMPLIANCE.value,
            run_reason=RunReason.ON_UPLOAD.value,
            status=RunStatus.COMPLETED.value,
            result={"summary": {"pass_count": 7, "fail_count": 0, "error_count": 0}},
        )
        AssessmentRun.objects.create(
            sbom=sbom,
            plugin_name="cisa-minimum-elements-2025",
            plugin_version="1.0.0",
            plugin_config_hash="def456",
            category=AssessmentCategory.COMPLIANCE.value,
            run_reason=RunReason.ON_UPLOAD.value,
            status=RunStatus.COMPLETED.value,
            result={"summary": {"pass_count": 7, "fail_count": 0, "error_count": 0}},
        )

        result = get_products_latest_sbom_assessments_batch([product])
        assert [a.plugin_name for a in result[str(product.id)]] == [cisa_plugin.name, ntia_plugin.name]


@pytest.mark.django_db
class TestGetProductsLatestSbomAssessmentsBatch:
    """Tests for get_products_latest_sbom_assessments_batch function."""

    def test_empty_product_list_returns_empty_dict(self):
        """Empty list of products returns empty dict."""
        from sbomify.apps.plugins.public_assessment_utils import get_products_latest_sbom_assessments_batch

        result = get_products_latest_sbom_assessments_batch([])
        assert result == {}

    def test_each_product_is_judged_on_its_own_components(self, team, ntia_plugin):
        """One product passes and the other fails in the same call."""
        # Create two products with components and SBOMs
        product1 = Product.objects.create(name="Product 1", team=team, is_public=True)
        product2 = Product.objects.create(name="Product 2", team=team, is_public=True)

        comp1 = Component.objects.create(
            name="Comp 1", team=team, visibility=Component.Visibility.PUBLIC, component_type="bom"
        )
        comp2 = Component.objects.create(
            name="Comp 2", team=team, visibility=Component.Visibility.PUBLIC, component_type="bom"
        )

        product1.components.add(comp1)
        product2.components.add(comp2)

        sbom1 = SBOM.objects.create(name="SBOM 1", component=comp1, format="cyclonedx", format_version="1.6")
        sbom2 = SBOM.objects.create(name="SBOM 2", component=comp2, format="cyclonedx", format_version="1.6")

        # Product 1 passes
        AssessmentRun.objects.create(
            sbom=sbom1,
            plugin_name="ntia-minimum-elements-2021",
            plugin_version="1.0.0",
            plugin_config_hash="abc",
            category=AssessmentCategory.COMPLIANCE.value,
            run_reason=RunReason.ON_UPLOAD.value,
            status=RunStatus.COMPLETED.value,
            result={"summary": {"pass_count": 7, "fail_count": 0, "error_count": 0}},
        )

        # Product 2 fails
        AssessmentRun.objects.create(
            sbom=sbom2,
            plugin_name="ntia-minimum-elements-2021",
            plugin_version="1.0.0",
            plugin_config_hash="abc",
            category=AssessmentCategory.COMPLIANCE.value,
            run_reason=RunReason.ON_UPLOAD.value,
            status=RunStatus.COMPLETED.value,
            result={"summary": {"fail_count": 3, "error_count": 0}},
        )

        result = get_products_latest_sbom_assessments_batch([product1, product2])

        assert [a.plugin_name for a in result[str(product1.id)]] == [ntia_plugin.name]
        assert result[str(product2.id)] == []

    def test_product_without_components_returns_empty_list(self, team):
        """Product with no public components returns empty list of assessments."""
        from sbomify.apps.plugins.public_assessment_utils import get_products_latest_sbom_assessments_batch

        product = Product.objects.create(name="Empty Product", team=team, is_public=True)
        # Don't attach any components

        result = get_products_latest_sbom_assessments_batch([product])
        assert result[str(product.id)] == []


@pytest.mark.django_db
class TestGetComponentsLatestSbomAssessmentsBatch:
    """Tests for get_components_latest_sbom_assessments_batch function."""

    def test_empty_component_list_returns_empty_dict(self):
        """Empty list of components returns empty dict."""
        from sbomify.apps.plugins.public_assessment_utils import get_components_latest_sbom_assessments_batch

        result = get_components_latest_sbom_assessments_batch([])
        assert result == {}

    def test_each_component_is_judged_on_its_own_sbom(self, team, ntia_plugin):
        """One component passes and the other fails in the same call."""
        # Create two components with SBOMs
        comp1 = Component.objects.create(
            name="Comp 1", team=team, visibility=Component.Visibility.PUBLIC, component_type="bom"
        )
        comp2 = Component.objects.create(
            name="Comp 2", team=team, visibility=Component.Visibility.PUBLIC, component_type="bom"
        )

        sbom1 = SBOM.objects.create(name="SBOM 1", component=comp1, format="cyclonedx", format_version="1.6")
        sbom2 = SBOM.objects.create(name="SBOM 2", component=comp2, format="cyclonedx", format_version="1.6")

        # Component 1 passes
        AssessmentRun.objects.create(
            sbom=sbom1,
            plugin_name="ntia-minimum-elements-2021",
            plugin_version="1.0.0",
            plugin_config_hash="abc",
            category=AssessmentCategory.COMPLIANCE.value,
            run_reason=RunReason.ON_UPLOAD.value,
            status=RunStatus.COMPLETED.value,
            result={"summary": {"pass_count": 7, "fail_count": 0, "error_count": 0}},
        )

        # Component 2 fails
        AssessmentRun.objects.create(
            sbom=sbom2,
            plugin_name="ntia-minimum-elements-2021",
            plugin_version="1.0.0",
            plugin_config_hash="abc",
            category=AssessmentCategory.COMPLIANCE.value,
            run_reason=RunReason.ON_UPLOAD.value,
            status=RunStatus.COMPLETED.value,
            result={"summary": {"fail_count": 3, "error_count": 0}},
        )

        result = get_components_latest_sbom_assessments_batch([comp1, comp2])

        assert [a.plugin_name for a in result[str(comp1.id)]] == [ntia_plugin.name]
        assert result[str(comp2.id)] == []

    def test_component_without_sboms_returns_empty_list(self, team):
        """Component with no SBOMs returns empty list of assessments."""
        from sbomify.apps.plugins.public_assessment_utils import get_components_latest_sbom_assessments_batch

        component = Component.objects.create(
            name="Empty Component", team=team, visibility=Component.Visibility.PUBLIC, component_type="bom"
        )

        result = get_components_latest_sbom_assessments_batch([component])
        assert result[str(component.id)] == []


@pytest.mark.django_db
def test_a_rerun_in_progress_takes_no_badge_off_the_page(team, public_component, sbom, ntia_plugin):
    """It has no outcome yet, so the last one still stands."""
    from sbomify.apps.plugins import public_assessment_utils as public

    product = Product.objects.create(name="Rerun", team=team, is_public=True)
    product.components.add(public_component)
    run = {"sbom": sbom, "plugin_name": ntia_plugin.name, "plugin_version": "1.0.0", "category": "compliance"}
    AssessmentRun.objects.create(
        **run, run_reason="on_upload", status="completed", result={"summary": {"pass_count": 7, "fail_count": 0}}
    )
    AssessmentRun.objects.create(**run, run_reason="manual", status="pending")

    for passing in (
        public.get_sbom_passing_assessments(str(sbom.id)),
        public.get_products_latest_sbom_assessments_batch([product])[str(product.id)],
        public.get_components_latest_sbom_assessments_batch([public_component])[str(public_component.id)],
    ):
        assert [assessment.plugin_name for assessment in passing] == [ntia_plugin.name]


@pytest.mark.django_db
class TestBatchVisibilityIncludesGated:
    """Regression test: get_products_latest_sbom_assessments_batch must include
    GATED components, not just PUBLIC, so the badges shown on the workspace
    listing match what workspace_public + product_details_public render.
    """

    def test_gated_component_produces_passing_badge(self, team, ntia_plugin):
        from sbomify.apps.plugins.public_assessment_utils import get_products_latest_sbom_assessments_batch

        product = Product.objects.create(name="Gated-Only", team=team, is_public=True)
        gated_comp = Component.objects.create(
            name="Gated Comp",
            team=team,
            visibility=Component.Visibility.GATED,
            component_type="bom",
        )
        product.components.add(gated_comp)

        sbom = SBOM.objects.create(name="Gated SBOM", component=gated_comp, format="cyclonedx", format_version="1.6")
        AssessmentRun.objects.create(
            sbom=sbom,
            plugin_name="ntia-minimum-elements-2021",
            plugin_version="1.0.0",
            plugin_config_hash="gated",
            category=AssessmentCategory.COMPLIANCE.value,
            run_reason=RunReason.ON_UPLOAD.value,
            status=RunStatus.COMPLETED.value,
            result={"summary": {"pass_count": 7, "fail_count": 0, "error_count": 0}},
        )

        result = get_products_latest_sbom_assessments_batch([product])

        assessments = result.get(str(product.id), [])
        plugin_names = [a.plugin_name for a in assessments]
        assert "ntia-minimum-elements-2021" in plugin_names, (
            f"GATED component should produce passing badge in batch result; got {plugin_names}"
        )
