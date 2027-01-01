"""Manual assessment re-run.

Every layer below the API already supported a manual run (``RunReason.MANUAL``,
``AssessmentRun.triggered_by_user``, the task's ``triggered_by_user_id``) with
nothing able to call it, so these cover the endpoint that closes the gap and the
gates it has to hold.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest
from django.db import close_old_connections
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from sbomify.apps.core.tests.fixtures import sample_user  # noqa: F401
from sbomify.apps.plugins.models import AssessmentRun, RegisteredPlugin, TeamPluginSettings
from sbomify.apps.plugins.tasks import run_assessment_task
from sbomify.apps.sboms.models import SBOM, Component
from sbomify.apps.sboms.tests.fixtures import (  # noqa: F401
    sample_component,
    sample_product,
    sample_sbom,
)
from sbomify.apps.teams.models import Member

pytestmark = pytest.mark.django_db


def _url(sbom_id: str, plugin_name: str = "osv") -> str:
    return f"/api/v1/plugins/assessments/{sbom_id}/{plugin_name}/rerun"


@pytest.fixture
def enabled_plugin():
    plugin, _ = RegisteredPlugin.objects.update_or_create(
        name="osv",
        defaults={
            "display_name": "OSV Vulnerability Scanner",
            "category": "security",
            "version": "1.0.0",
            "plugin_class_path": "sbomify.apps.plugins.builtins.osv.OSVPlugin",
            "is_enabled": True,
        },
    )
    return plugin


@pytest.fixture
def owner_client(sample_sbom, sample_user):  # noqa: F811
    """A logged-in owner of the SBOM's workspace, with the plugin enabled.

    The enablement is part of the contract, not scenery: without a settings row
    the endpoint refuses, the same way every other path reads a missing row as
    "nothing enabled".
    """
    team = sample_sbom.component.team
    TeamPluginSettings.objects.update_or_create(team=team, defaults={"enabled_plugins": ["osv"]})
    Member.objects.get_or_create(user=sample_user, team=team, defaults={"role": "owner"})
    client = Client()
    client.force_login(sample_user)
    session = client.session
    session["current_workspace"] = {"id": team.id, "key": team.key, "role": "owner"}
    session.save()
    return client


class TestRerunSucceeds:
    def test_owner_queues_a_run(self, owner_client, sample_sbom, enabled_plugin, mocker):  # noqa: F811
        send = mocker.patch("sbomify.apps.plugins.apis.run_assessment_task.send")

        response = owner_client.post(_url(sample_sbom.id))

        assert response.status_code == 202
        assert response.json() == {"sbom_id": sample_sbom.id, "plugin_name": "osv", "status": "queued"}
        send.assert_called_once()

    def test_the_run_is_attributed_to_the_caller(self, owner_client, sample_sbom, sample_user, enabled_plugin, mocker):  # noqa: F811
        """Without this the timeline cannot say who asked for the re-run."""
        send = mocker.patch("sbomify.apps.plugins.apis.run_assessment_task.send")

        owner_client.post(_url(sample_sbom.id))

        kwargs = send.call_args.kwargs
        assert kwargs["run_reason"] == "manual"
        assert kwargs["triggered_by_user_id"] == sample_user.id

    def test_the_run_carries_the_workspace_config_for_the_plugin(
        self, owner_client, sample_sbom, enabled_plugin, mocker
    ):
        """The upload and the scheduled scans pass it, so a re-run scans with the same settings."""
        TeamPluginSettings.objects.filter(team=sample_sbom.component.team).update(
            plugin_configs={"osv": {"ecosystem": "PyPI"}, "dependency-track": {"dt_server_id": "pinned"}}
        )
        send = mocker.patch("sbomify.apps.plugins.apis.run_assessment_task.send")

        owner_client.post(_url(sample_sbom.id))

        assert send.call_args.kwargs["config"] == {"ecosystem": "PyPI"}

    def test_a_workspace_with_no_config_for_the_plugin_sends_none(
        self, owner_client, sample_sbom, enabled_plugin, mocker
    ):
        TeamPluginSettings.objects.filter(team=sample_sbom.component.team).update(
            plugin_configs={"dependency-track": {"dt_server_id": "pinned"}}
        )
        send = mocker.patch("sbomify.apps.plugins.apis.run_assessment_task.send")

        owner_client.post(_url(sample_sbom.id))

        assert send.call_args.kwargs["config"] is None


class TestRerunIsGated:
    def test_anonymous_is_rejected(self, sample_sbom, enabled_plugin, mocker):  # noqa: F811
        send = mocker.patch("sbomify.apps.plugins.apis.run_assessment_task.send")

        response = Client().post(_url(sample_sbom.id))

        assert response.status_code in (401, 403)
        send.assert_not_called()

    def test_a_non_member_cannot_spend_the_queue(self, sample_sbom, enabled_plugin, django_user_model, mocker):  # noqa: F811
        outsider = django_user_model.objects.create_user(username="outsider", password="x")  # noqa: S106
        client = Client()
        client.force_login(outsider)
        send = mocker.patch("sbomify.apps.plugins.apis.run_assessment_task.send")

        response = client.post(_url(sample_sbom.id))

        assert response.status_code == 403
        send.assert_not_called()

    def test_unknown_sbom_is_404(self, owner_client, enabled_plugin, mocker):
        send = mocker.patch("sbomify.apps.plugins.apis.run_assessment_task.send")

        response = owner_client.post(_url("does-not-exist"))

        assert response.status_code == 404
        send.assert_not_called()

    def test_unregistered_plugin_is_404(self, owner_client, sample_sbom, mocker):  # noqa: F811
        send = mocker.patch("sbomify.apps.plugins.apis.run_assessment_task.send")

        response = owner_client.post(_url(sample_sbom.id, "no-such-plugin"))

        assert response.status_code == 404
        send.assert_not_called()

    def test_globally_disabled_plugin_is_rejected(self, owner_client, sample_sbom, enabled_plugin, mocker):  # noqa: F811
        enabled_plugin.is_enabled = False
        enabled_plugin.save()
        send = mocker.patch("sbomify.apps.plugins.apis.run_assessment_task.send")

        response = owner_client.post(_url(sample_sbom.id))

        assert response.status_code == 400
        send.assert_not_called()

    def test_a_workspace_with_no_settings_row_is_rejected(self, owner_client, sample_sbom, enabled_plugin, mocker):  # noqa: F811
        """A missing row means nothing is enabled, matching the task and signal
        paths, so it must not read as "everything allowed"."""
        TeamPluginSettings.objects.filter(team=sample_sbom.component.team).delete()
        send = mocker.patch("sbomify.apps.plugins.apis.run_assessment_task.send")

        response = owner_client.post(_url(sample_sbom.id))

        assert response.status_code == 400
        send.assert_not_called()

    def test_a_plugin_the_workspace_turned_off_is_rejected(
        self, owner_client, sample_sbom, enabled_plugin, mocker
    ):  # noqa: F811
        """Otherwise a URL reaches past the workspace's own plugin settings and
        puts a result on a card it expects to stay empty."""
        TeamPluginSettings.objects.update_or_create(
            team=sample_sbom.component.team, defaults={"enabled_plugins": ["ntia-minimum-elements-2021"]}
        )
        send = mocker.patch("sbomify.apps.plugins.apis.run_assessment_task.send")

        response = owner_client.post(_url(sample_sbom.id))

        assert response.status_code == 400
        send.assert_not_called()


class TestOneRunAtATime:
    """A re-run is refused while the last one is queued or running, so a loop cannot fill the queue."""

    @pytest.fixture
    def send(self, enabled_plugin, mocker):
        return mocker.patch("sbomify.apps.plugins.apis.run_assessment_task.send")

    def test_a_second_request_is_refused(self, owner_client, sample_sbom, send):  # noqa: F811
        assert owner_client.post(_url(sample_sbom.id)).status_code == 202

        response = owner_client.post(_url(sample_sbom.id))

        assert response.status_code == 409
        assert response.json()["detail"].startswith("This assessment is already queued or running.")
        send.assert_called_once()

    def test_the_queued_run_is_on_record(self, owner_client, sample_sbom, sample_user, send):  # noqa: F811
        owner_client.post(_url(sample_sbom.id))

        run = AssessmentRun.objects.get(sbom=sample_sbom, plugin_name="osv")
        assert (run.status, run.run_reason, run.triggered_by_user_id) == ("pending", "manual", sample_user.id)
        assert send.call_args.kwargs["_existing_run_id"] == str(run.id)

    @pytest.mark.parametrize(
        ("state", "expected"),
        [
            ({"status": "completed"}, 202),
            ({"status": "failed"}, 202),
            ({"status": "running", "started": 0.5}, 409),
            # Nothing came back for it within the hour the sweep allows, so it must not refuse for ever.
            ({"status": "pending"}, 202),
            # Three hours old and waiting for its next attempt.
            ({"status": "pending", "retry_in": 0.5}, 409),
        ],
    )
    def test_what_counts_as_in_progress(self, owner_client, sample_sbom, send, state, expected):  # noqa: F811
        now = timezone.now()
        run = AssessmentRun.objects.create(
            sbom=sample_sbom,
            plugin_name="osv",
            plugin_version="1.0.0",
            category="security",
            run_reason="manual",
            status=state["status"],
            started_at=now - timedelta(hours=state["started"]) if "started" in state else None,
            retry_at=now + timedelta(hours=state["retry_in"]) if "retry_in" in state else None,
        )
        AssessmentRun.objects.filter(pk=run.pk).update(created_at=now - timedelta(hours=3))

        assert owner_client.post(_url(sample_sbom.id)).status_code == expected

    def test_another_plugin_is_not_held_up(self, owner_client, sample_sbom, send):  # noqa: F811
        RegisteredPlugin.objects.get_or_create(
            name="sbom-verification", defaults={"display_name": "Verification", "category": "attestation"}
        )
        TeamPluginSettings.objects.update(enabled_plugins=["osv", "sbom-verification"])
        owner_client.post(_url(sample_sbom.id))

        assert owner_client.post(_url(sample_sbom.id, "sbom-verification")).status_code == 202

    def test_a_request_that_could_not_be_queued_blocks_nothing(self, owner_client, sample_sbom, send):  # noqa: F811
        send.side_effect = ConnectionError("broker down")
        with pytest.raises(ConnectionError):
            owner_client.post(_url(sample_sbom.id))
        send.side_effect = None

        assert owner_client.post(_url(sample_sbom.id)).status_code == 202

    def test_a_run_that_cannot_start_leaves_no_row(self, owner_client, sample_sbom, enabled_plugin, send):  # noqa: F811
        """The plugin was disabled between the request and the worker."""
        owner_client.post(_url(sample_sbom.id))
        RegisteredPlugin.objects.filter(name="osv").update(is_enabled=False)

        run_assessment_task(**send.call_args.kwargs)

        assert not AssessmentRun.objects.filter(sbom=sample_sbom).exists()

    @pytest.mark.django_db(transaction=True)
    def test_only_one_of_several_requests_at_once_is_queued(self, owner_client, sample_sbom, send):  # noqa: F811
        def post(_):
            close_old_connections()
            try:
                client = Client()
                client.cookies = owner_client.cookies
                return client.post(_url(sample_sbom.id)).status_code
            finally:
                close_old_connections()

        with ThreadPoolExecutor(max_workers=4) as pool:
            statuses = sorted(pool.map(post, range(4)))

        assert statuses == [202, 409, 409, 409]
        assert AssessmentRun.objects.filter(sbom=sample_sbom).count() == 1


def test_component_and_sbom_models_are_importable():
    """Guards the fixture imports above from silently drifting."""
    assert SBOM is not None and Component is not None and reverse is not None
