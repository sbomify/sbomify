"""A run that waits for a worker is sent again when its message is gone.

The broker was down when it was queued, or lost what it held. Everything needed
to run it is in its row and the workspace's settings, so nobody has to notice.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any
from unittest.mock import MagicMock

import pytest
from django.utils import timezone

from sbomify.apps.core.models import Component
from sbomify.apps.plugins.models import AssessmentRun, RegisteredPlugin, TeamPluginSettings
from sbomify.apps.plugins.orchestrator import PluginOrchestrator
from sbomify.apps.plugins.stranded import is_run_in_progress, sweep_stranded_runs
from sbomify.apps.plugins.tasks import run_assessment_task, run_scheduled_assessment_task
from sbomify.apps.sboms.models import SBOM
from sbomify.apps.teams.models import Workspace

pytestmark = pytest.mark.django_db

PLUGIN = "lost-and-found"
CONFIG = {"level": "strict"}


@pytest.fixture
def sbom(team_with_business_plan, mocker) -> SBOM:
    mocker.patch("sbomify.apps.plugins.signals.enqueue_assessments_for_existing_sboms_task")
    RegisteredPlugin.objects.create(
        name=PLUGIN, display_name="Lost", category="security", version="1.0.0", plugin_class_path="x.Y", is_enabled=True
    )
    component = Component.objects.create(name="lost", team=team_with_business_plan)
    sbom = SBOM.objects.create(name="lost", version="1", format="cyclonedx", sbom_filename="l.json", component=component)
    TeamPluginSettings.objects.create(
        team=team_with_business_plan, enabled_plugins=[PLUGIN], plugin_configs={PLUGIN: CONFIG}
    )
    return sbom


@pytest.fixture
def send(mocker) -> MagicMock:
    send = mocker.patch.object(run_assessment_task, "send")
    mocker.patch.object(run_scheduled_assessment_task, "send", send)
    return send


def lost(sbom: SBOM, *, age: timedelta = timedelta(hours=2), **fields: Any) -> AssessmentRun:
    fields = {"run_reason": "on_upload", "status": "pending", **fields}
    run = AssessmentRun.objects.create(
        sbom=sbom, plugin_name=PLUGIN, plugin_version="1.0.0", category="security", **fields
    )
    AssessmentRun.objects.filter(id=run.id).update(created_at=timezone.now() - age)
    return run


@pytest.mark.parametrize("run_reason", ["on_upload", "manual", "scheduled_refresh", "dependency_changed"])
def test_a_waiting_run_is_sent_again_once_an_hour(sbom, send, run_reason) -> None:
    run = lost(sbom, run_reason=run_reason)

    assert sweep_stranded_runs() == 0
    assert sweep_stranded_runs() == 0

    send.assert_called_once()
    assert send.call_args.kwargs["_existing_run_id"] == str(run.id)
    assert send.call_args.kwargs["run_reason"] == run_reason
    assert send.call_args.kwargs["config"] == CONFIG
    assert is_run_in_progress(sbom.id, PLUGIN) is (run_reason in ("on_upload", "manual"))

    AssessmentRun.objects.update(retry_at=timezone.now() - timedelta(minutes=61))
    assert sweep_stranded_runs() == 0
    assert send.call_count == 2
    assert AssessmentRun.objects.get().status == "pending"


def test_a_run_whose_retry_was_lost_is_sent_again(sbom, send) -> None:
    earlier = timezone.now() - timedelta(hours=2)
    lost(sbom, age=timedelta(hours=3), started_at=earlier, retry_at=earlier)

    assert sweep_stranded_runs() == 0

    send.assert_called_once()


def test_a_run_that_could_not_be_sent_is_tried_by_the_next_sweep(sbom, send) -> None:
    send.side_effect = [ConnectionError("broker down"), None]
    lost(sbom)

    assert sweep_stranded_runs() == 0
    assert AssessmentRun.objects.get().status == "pending"
    assert sweep_stranded_runs() == 0

    assert send.call_count == 2


def _disable(sbom: SBOM) -> None:
    TeamPluginSettings.objects.update(enabled_plugins=[])


def _withdraw(sbom: SBOM) -> None:
    RegisteredPlugin.objects.filter(name=PLUGIN).update(is_enabled=False)


def _leave_the_plan(sbom: SBOM) -> None:
    AssessmentRun.objects.update(plugin_name="dependency-track")
    TeamPluginSettings.objects.update(enabled_plugins=["dependency-track"])
    RegisteredPlugin.objects.update_or_create(name="dependency-track", defaults={"is_enabled": True})
    Workspace.objects.filter(pk=sbom.component.team_id).update(billing_plan="community")


@pytest.mark.parametrize("change", [_disable, _withdraw, _leave_the_plan])
def test_a_plugin_the_workspace_no_longer_runs_is_not_started(sbom, send, change, settings) -> None:
    settings.BILLING = True
    run = lost(sbom)
    change(sbom)

    assert sweep_stranded_runs() == 1

    send.assert_not_called()
    run.refresh_from_db()
    assert run.status == "completed" and run.result["metadata"] == {"stranded": True}


def test_a_run_is_given_up_on_after_a_day(sbom, send) -> None:
    lost(sbom, age=timedelta(hours=25), retry_at=timezone.now() - timedelta(minutes=61))

    assert sweep_stranded_runs() == 1

    send.assert_not_called()
    assert AssessmentRun.objects.get().status == "completed"


def test_a_run_nobody_could_look_after_is_sent_before_it_is_given_up_on(sbom, send) -> None:
    """The workers were down all day, and the sweep with them."""
    lost(sbom, age=timedelta(hours=30))

    assert sweep_stranded_runs() == 0

    send.assert_called_once()
    assert AssessmentRun.objects.get().status == "pending"


def test_a_run_that_brought_its_workers_down_is_not_sent_again(sbom, send) -> None:
    earlier = timezone.now() - timedelta(hours=2)
    lost(sbom, status="running", started_at=earlier, retry_at=earlier)

    assert sweep_stranded_runs() == 1

    send.assert_not_called()


def test_a_run_a_worker_took_during_the_sweep_is_left_to_it(sbom, mocker) -> None:
    """The sweep reads its rows in batches and in any order, and settling one can take a while."""
    for _ in range(2):
        lost(sbom, status="running")
    settle = PluginOrchestrator.finalize_stranded

    def settle_while_the_other_is_taken(self: PluginOrchestrator, run_id: str, reason: str) -> AssessmentRun | None:
        AssessmentRun.objects.exclude(id=run_id).update(retry_at=timezone.now() + timedelta(minutes=8))
        return settle(self, run_id, reason)

    mocker.patch.object(PluginOrchestrator, "finalize_stranded", settle_while_the_other_is_taken)

    assert sweep_stranded_runs() == 1

    assert sorted(AssessmentRun.objects.values_list("status", flat=True)) == ["completed", "running"]


@pytest.mark.parametrize(
    ("status", "left"), [("pending", ["completed"]), ("running", ["completed", "failed"])], ids=["waiting", "started"]
)
@pytest.mark.parametrize("run_reason", ["manual", "scheduled_refresh", "dependency_changed"])
def test_a_refresh_nobody_finished_does_not_replace_the_result(sbom, send, run_reason, status, left) -> None:
    """Readers take the latest completed run, and an empty one there would read as a clean scan."""
    good = lost(sbom, age=timedelta(days=3), status="completed", completed_at=timezone.now() - timedelta(days=3))
    started = timezone.now() - timedelta(hours=25)
    lost(
        sbom,
        age=timedelta(hours=26),
        run_reason=run_reason,
        status=status,
        started_at=started if status == "running" else None,
        retry_at=timezone.now() - timedelta(minutes=61),
    )

    assert sweep_stranded_runs() == 1

    assert sorted(AssessmentRun.objects.values_list("status", flat=True)) == left
    assert AssessmentRun.objects.get(status="completed").id == good.id
