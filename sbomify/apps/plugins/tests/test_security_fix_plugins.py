"""Regression tests for the plugins security fixes.

- A workspace cannot set operator-owned plugin config (OSV scanner path and
  timeout, the verification plugin's signer identity) through plugin_configs,
  neither when writing it nor when a plugin is built from it.
- Security scans of a public component are not served to readers without
  ``component:read_internal`` by the assessments API.
"""

from __future__ import annotations

import json

import pytest
from django.test import Client
from django.urls import reverse

from sbomify.apps.core.models import Component
from sbomify.apps.plugins.builtins.osv import OSVPlugin
from sbomify.apps.plugins.models import AssessmentRun, RegisteredPlugin, TeamPluginSettings
from sbomify.apps.plugins.orchestrator import PluginOrchestrator
from sbomify.apps.sboms.models import SBOM
from sbomify.apps.teams.models import Member

pytestmark = pytest.mark.django_db

DT_SCHEMA = [{"key": "dt_server_id", "label": "Dependency Track Server", "type": "select"}]


@pytest.fixture
def plugins():
    RegisteredPlugin.objects.update_or_create(
        name="osv",
        defaults={
            "display_name": "OSV",
            "category": "security",
            "version": "1.0.0",
            "plugin_class_path": "sbomify.apps.plugins.builtins.osv.OSVPlugin",
            "is_enabled": True,
            "default_config": {"timeout": 300, "scanner_path": "/usr/local/bin/osv-scanner"},
            "config_schema": [],
        },
    )
    RegisteredPlugin.objects.update_or_create(
        name="sbom-verification",
        defaults={
            "display_name": "SBOM Verification",
            "category": "attestation",
            "version": "1.0.0",
            "plugin_class_path": "sbomify.apps.plugins.builtins.verification.SBOMVerificationPlugin",
            "is_enabled": True,
            "default_config": {"certificate_oidc_issuer": "https://token.actions.githubusercontent.com"},
            "config_schema": [],
        },
    )
    RegisteredPlugin.objects.update_or_create(
        name="dependency-track",
        defaults={
            "display_name": "Dependency Track",
            "category": "security",
            "version": "1.0.0",
            "plugin_class_path": "sbomify.apps.plugins.builtins.dependency_track.DependencyTrackPlugin",
            "is_enabled": True,
            "default_config": {},
            "config_schema": DT_SCHEMA,
        },
    )


@pytest.fixture
def admin_client(sample_team_with_owner_member):
    member = sample_team_with_owner_member
    team = member.team
    team.billing_plan = "enterprise"
    team.save()
    TeamPluginSettings.objects.update_or_create(team=team, defaults={"enabled_plugins": []})
    client = Client()
    client.force_login(member.user)
    session = client.session
    session["current_workspace"] = {"id": team.id, "key": team.key, "role": "owner"}
    session.save()
    return client, team


def _put(client, team, plugin_configs):
    return client.put(
        f"/api/v1/plugins/workspaces/{team.key}/settings",
        data=json.dumps({"enabled_plugins": [], "plugin_configs": plugin_configs}),
        content_type="application/json",
    )


class TestWritingPluginConfig:
    @pytest.mark.parametrize(
        "plugin_configs",
        [
            {"osv": {"scanner_path": "/usr/bin/yes"}},
            {"osv": {"timeout": 100000}},
            {"sbom-verification": {"certificate_oidc_issuer": "https://attacker.example.com"}},
            {"sbom-verification": {"certificate_identity_regexp": ".*"}},
            {"dependency-track": {"dt_server_id": "x", "api_key": "x"}},
            {"osv": "not-an-object"},
        ],
    )
    def test_operator_owned_keys_are_refused(self, admin_client, plugins, plugin_configs):
        client, team = admin_client

        response = _put(client, team, plugin_configs)

        assert response.status_code == 400
        assert (TeamPluginSettings.objects.get(team=team).plugin_configs or {}) == {}

    def test_declared_keys_are_still_accepted(self, admin_client, plugins):
        client, team = admin_client

        response = _put(client, team, {"dependency-track": {"dt_server_id": "pinned", "sync_triage_vex": True}})

        assert response.status_code == 200
        assert TeamPluginSettings.objects.get(team=team).plugin_configs == {
            "dependency-track": {"dt_server_id": "pinned", "sync_triage_vex": True}
        }


class TestBuildingAPluginFromWorkspaceConfig:
    """Config already stored before the write check existed must still be ignored."""

    def test_osv_ignores_workspace_scanner_path_and_timeout(self, plugins):
        plugin = PluginOrchestrator().get_plugin_instance("osv", {"scanner_path": "/usr/bin/yes", "timeout": 99999})

        assert plugin.config["scanner_path"] == "/usr/local/bin/osv-scanner"
        assert plugin.config["timeout"] == 300

    def test_verification_ignores_workspace_signer_identity(self, plugins):
        plugin = PluginOrchestrator().get_plugin_instance(
            "sbom-verification",
            {"certificate_oidc_issuer": "https://attacker.example.com", "certificate_identity_regexp": ".*"},
        )

        assert plugin.certificate_oidc_issuer == "https://token.actions.githubusercontent.com"
        assert "certificate_identity_regexp" not in plugin.config

    def test_declared_workspace_keys_still_reach_the_plugin(self, plugins):
        plugin = PluginOrchestrator().get_plugin_instance(
            "dependency-track", {"dt_server_id": "pinned", "sync_triage_vex": True}
        )

        assert plugin.config["dt_server_id"] == "pinned"
        assert plugin.config["sync_triage_vex"] is True

    def test_operator_default_config_still_applies(self, plugins):
        RegisteredPlugin.objects.filter(name="osv").update(
            default_config={"timeout": 120, "scanner_path": "/opt/osv/osv-scanner"}
        )

        plugin = PluginOrchestrator().get_plugin_instance("osv", None)

        assert plugin.config == {"timeout": 120, "scanner_path": "/opt/osv/osv-scanner"}


class TestOsvTimeoutBound:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [(60, 60), (10**9, OSVPlugin.MAX_TIMEOUT), (0, OSVPlugin.DEFAULT_TIMEOUT), ("abc", OSVPlugin.DEFAULT_TIMEOUT)],
    )
    def test_timeout_is_bounded(self, raw, expected):
        assert OSVPlugin()._bounded_timeout(raw) == expected


def _component_sbom(team, visibility):
    component = Component.objects.create(name="c", team=team, visibility=visibility, component_type="bom")
    return SBOM.objects.create(name="s", component=component, format="cyclonedx", format_version="1.6")


def _run(sbom, plugin_name, category, summary):
    return AssessmentRun.objects.create(
        sbom=sbom,
        plugin_name=plugin_name,
        plugin_version="1.0.0",
        plugin_config_hash="h",
        category=category,
        run_reason="on_upload",
        status="completed",
        result={
            "plugin_name": plugin_name,
            "plugin_version": "1.0.0",
            "category": category,
            "assessed_at": "2026-07-01T00:00:00Z",
            "summary": {
                "total_findings": 1,
                "pass_count": 0,
                "fail_count": 0,
                "warning_count": 0,
                "error_count": 0,
                **summary,
            },
            "findings": [],
        },
    )


@pytest.fixture
def public_sbom_with_runs(sample_team_with_owner_member):
    RegisteredPlugin.objects.update_or_create(
        name="osv",
        defaults={
            "display_name": "OSV",
            "category": "security",
            "version": "1.0.0",
            "plugin_class_path": "sbomify.apps.plugins.builtins.osv.OSVPlugin",
            "is_enabled": True,
        },
    )
    RegisteredPlugin.objects.update_or_create(
        name="ntia-minimum-elements-2021",
        defaults={
            "display_name": "NTIA",
            "category": "compliance",
            "version": "1.0.0",
            "plugin_class_path": "sbomify.apps.plugins.builtins.ntia.NTIAMinimumElementsPlugin",
            "is_enabled": True,
        },
    )
    sbom = _component_sbom(sample_team_with_owner_member.team, Component.Visibility.PUBLIC)
    _run(sbom, "osv", "security", {"by_severity": {"critical": 1}})
    _run(sbom, "ntia-minimum-elements-2021", "compliance", {"pass_count": 1})
    return sbom, sample_team_with_owner_member


class TestPublicComponentSecurityRuns:
    def test_anonymous_reader_gets_no_security_runs(self, public_sbom_with_runs):
        sbom, _ = public_sbom_with_runs

        data = Client().get(f"/api/v1/plugins/assessments/{sbom.id}").json()

        assert [r["category"] for r in data["latest_runs"]] == ["compliance"]
        assert [r["category"] for r in data["all_runs"]] == ["compliance"]
        assert data["all_runs_total"] == 1
        assert data["status_summary"]["overall_status"] == "all_pass"

    def test_anonymous_badge_has_no_security_runs(self, public_sbom_with_runs):
        sbom, _ = public_sbom_with_runs

        data = Client().get(f"/api/v1/plugins/assessments/{sbom.id}/badge").json()

        assert [p["name"] for p in data["plugins"]] == ["ntia-minimum-elements-2021"]
        assert data["failing_count"] == 0

    def test_guest_member_gets_no_security_runs(self, public_sbom_with_runs, guest_user):
        sbom, member = public_sbom_with_runs
        Member.objects.create(user=guest_user, team=member.team, role="guest")
        client = Client()
        client.force_login(guest_user)

        data = client.get(f"/api/v1/plugins/assessments/{sbom.id}").json()

        assert {r["category"] for r in data["latest_runs"]} == {"compliance"}

    def test_workspace_member_still_sees_security_runs(self, public_sbom_with_runs):
        sbom, member = public_sbom_with_runs
        client = Client()
        client.force_login(member.user)

        data = client.get(f"/api/v1/plugins/assessments/{sbom.id}").json()
        badge = client.get(f"/api/v1/plugins/assessments/{sbom.id}/badge").json()

        assert {r["category"] for r in data["latest_runs"]} == {"security", "compliance"}
        assert data["all_runs_total"] == 2
        assert {p["name"] for p in badge["plugins"]} == {"osv", "ntia-minimum-elements-2021"}


class TestPublicComponentRunFindings:
    """The findings fragment follows the assessments API: no security scans without read_internal."""

    @staticmethod
    def _findings(client: Client, sbom: SBOM, category: str):  # type: ignore[no-untyped-def]
        run = AssessmentRun.objects.get(sbom=sbom, category=category)
        return client.get(reverse("plugins:assessment_run_findings", args=[run.id]), HTTP_HX_REQUEST="true")

    def test_user_from_another_workspace_gets_no_security_findings(self, public_sbom_with_runs, guest_user):
        from sbomify.apps.teams.models import Workspace

        sbom, _ = public_sbom_with_runs
        Member.objects.create(user=guest_user, team=Workspace.objects.create(name="Elsewhere"), role="owner")
        client = Client()
        client.force_login(guest_user)

        assert self._findings(client, sbom, "security").status_code == 404
        assert self._findings(client, sbom, "compliance").status_code == 200

    def test_workspace_member_still_gets_security_findings(self, public_sbom_with_runs):
        sbom, member = public_sbom_with_runs
        client = Client()
        client.force_login(member.user)

        assert self._findings(client, sbom, "security").status_code == 200
