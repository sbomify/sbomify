"""A workspace sets only what a plugin declares in its ``config_schema``. The rest is the operator's."""

from __future__ import annotations

import json

import pytest
from django.apps import apps
from django.test import Client
from django.urls import reverse

from sbomify.apps.core.tests.fixtures import sample_user  # noqa: F401
from sbomify.apps.plugins.models import RegisteredPlugin, TeamPluginSettings
from sbomify.apps.plugins.orchestrator import PluginOrchestrator
from sbomify.apps.sboms.tests.fixtures import sample_component, sample_product, sample_sbom  # noqa: F401
from sbomify.apps.teams.models import Member

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def builtins():
    apps.get_app_config("plugins")._register_builtin_plugins()


@pytest.fixture
def owner(sample_sbom, sample_user):  # noqa: F811
    team = sample_sbom.component.team
    team.billing_plan = "enterprise"
    team.save(update_fields=["billing_plan"])
    Member.objects.update_or_create(user=sample_user, team=team, defaults={"role": "owner"})
    client = Client()
    client.force_login(sample_user)
    session = client.session
    session["current_workspace"] = {"id": team.id, "key": team.key, "role": "owner"}
    session.save()
    return client, team


def _put(client, team, plugin_configs, enabled=("osv",)):
    return client.put(
        f"/api/v1/plugins/workspaces/{team.key}/settings",
        data=json.dumps({"enabled_plugins": list(enabled), "plugin_configs": plugin_configs}),
        content_type="application/json",
    )


class TestSaving:
    def test_an_operator_key_is_not_stored(self, owner):
        client, team = owner

        response = _put(
            client,
            team,
            {
                "osv": {"scanner_path": "/usr/bin/true", "timeout": 9999},
                "sbom-verification": {"certificate_identity_regexp": ".*"},
                "not-a-plugin": {"anything": 1},
            },
        )

        assert response.status_code == 200
        stored = TeamPluginSettings.objects.get(team=team).plugin_configs
        assert stored == {"osv": {}, "sbom-verification": {}}
        assert response.json()["plugin_configs"] == stored

    def test_the_settings_page_stores_no_operator_key_either(self, owner):
        client, team = owner

        response = client.post(
            reverse("plugins:team_plugin_settings", args=[team.key]),
            {"enabled_plugins": ["osv"], "plugin_config_osv_scanner_path": "/usr/bin/true"},
        )

        assert response.status_code == 200
        assert "refreshPluginSettings" in response.headers["HX-Trigger"]
        assert TeamPluginSettings.objects.get(team=team).plugin_configs == {"osv": {}}

    def test_the_settings_page_keeps_what_it_does_not_show(self, owner, ensure_billing_plans):
        """The page posts the fields it shows, and the save replaces everything that is stored."""
        client, team = owner
        stored = {"dependency-track": {"dt_server_id": "0a7b", "sync_triage_vex": True}, "osv": ["odd"]}
        TeamPluginSettings.objects.create(team=team, plugin_configs=stored)

        response = client.post(
            reverse("plugins:team_plugin_settings", args=[team.key]),
            {"enabled_plugins": ["dependency-track"], "plugin_config_dependency-track_dt_server_id": ""},
        )

        assert "refreshPluginSettings" in response.headers["HX-Trigger"]
        saved = TeamPluginSettings.objects.get(team=team).plugin_configs
        assert saved["dependency-track"] == {"dt_server_id": "", "sync_triage_vex": True}

    def test_the_api_can_still_take_a_hidden_setting_away(self, owner):
        client, team = owner
        TeamPluginSettings.objects.create(team=team, plugin_configs={"dependency-track": {"sync_triage_vex": True}})

        assert _put(client, team, {"dependency-track": {"dt_server_id": ""}}).status_code == 200
        assert TeamPluginSettings.objects.get(team=team).plugin_configs == {"dependency-track": {"dt_server_id": ""}}

    def test_declared_keys_are_stored(self, owner):
        client, team = owner
        config = {"dependency-track": {"dt_server_id": "0a7b", "sync_triage_vex": True}}

        assert _put(client, team, config).status_code == 200
        assert TeamPluginSettings.objects.get(team=team).plugin_configs == config

    def test_a_config_that_is_not_a_mapping_is_stored_empty(self, owner):
        client, team = owner

        assert _put(client, team, {"dependency-track": ["x"]}).status_code == 200
        assert TeamPluginSettings.objects.get(team=team).plugin_configs == {"dependency-track": {}}

    def test_a_config_too_long_to_queue_is_refused(self, owner):
        client, team = owner

        response = _put(client, team, {"dependency-track": {"dt_server_id": "x" * 20_000}})

        assert response.status_code == 400
        assert response.json()["detail"] == "The settings for dependency-track are too long."
        assert not TeamPluginSettings.objects.filter(team=team).exists()

    def test_a_plugin_named_twice_is_enabled_once(self, owner):
        client, team = owner

        assert _put(client, team, None, enabled=("osv", "osv")).status_code == 200
        assert TeamPluginSettings.objects.get(team=team).enabled_plugins == ["osv"]


class TestRunning:
    def test_a_stored_operator_key_is_ignored(self):
        plugin = PluginOrchestrator().get_plugin_instance("osv", {"scanner_path": "/usr/bin/true", "timeout": 9999})

        assert plugin.config == RegisteredPlugin.objects.get(name="osv").default_config

    def test_the_operators_default_applies(self):
        RegisteredPlugin.objects.filter(name="osv").update(default_config={"scanner_path": "/opt/osv", "timeout": 30})

        plugin = PluginOrchestrator().get_plugin_instance("osv", {"timeout": 9999})

        assert plugin.config == {"scanner_path": "/opt/osv", "timeout": 30}

    def test_a_declared_key_reaches_the_plugin(self):
        config = {"dt_server_id": "0a7b", "sync_triage_vex": True}

        assert PluginOrchestrator().get_plugin_instance("dependency-track", config).config == config

    def test_an_operator_can_open_a_key_of_their_own_plugin(self):
        RegisteredPlugin.objects.filter(name="osv").update(config_schema=[{"key": "timeout", "type": "number"}])

        plugin = PluginOrchestrator().get_plugin_instance("osv", {"timeout": 60, "scanner_path": "/usr/bin/true"})

        assert plugin.config["timeout"] == 60
        assert plugin.config["scanner_path"] != "/usr/bin/true"


def test_a_hidden_field_is_not_offered(owner):
    client, team = owner

    body = client.get(f"/api/v1/plugins/workspaces/{team.key}/settings").json()

    schema = next(p["config_schema"] for p in body["available_plugins"] if p["name"] == "dependency-track")
    assert [field["key"] for field in schema] == ["dt_server_id"]
