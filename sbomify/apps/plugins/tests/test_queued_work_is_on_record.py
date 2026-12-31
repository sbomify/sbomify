"""Work that was asked for is in the database until it is done.

A queued assessment used to exist only as a message. A broker that was down lost
it without a trace, and a scheduled scan could not tell that the same scan was
already waiting, so a backlog grew by a copy of itself with every tick.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import timedelta
from typing import Any
from unittest.mock import MagicMock

import pytest
from django.db import OperationalError, connection, transaction
from django.utils import timezone

from sbomify.apps.core.models import Component
from sbomify.apps.plugins.latest import latest_run_ids, shown_runs
from sbomify.apps.plugins.models import AssessmentRun, RegisteredPlugin, TeamPluginSettings
from sbomify.apps.plugins.sdk.enums import RunReason
from sbomify.apps.plugins.stranded import is_run_in_progress, sweep_stranded_runs
from sbomify.apps.plugins.tasks import (
    daily_osv_scan_task,
    enqueue_assessment,
    enqueue_assessments_for_existing_sboms_task,
    hourly_dt_scan_task,
    run_assessment_task,
    run_scheduled_assessment_task,
    weekly_osv_scan_task,
)
from sbomify.apps.sboms.models import SBOM

NTIA, CISA, PQC, DT = (
    "ntia-minimum-elements-2021",
    "cisa-minimum-elements-2025",
    "pqc-readiness",
    "dependency-track",
)


@pytest.fixture
def workspace(transactional_db, team_with_business_plan, mocker) -> Any:
    from django.apps import apps

    apps.get_app_config("plugins")._register_builtin_plugins()
    mocker.patch("sbomify.apps.plugins.signals.enqueue_assessments_for_existing_sboms_task")
    mocker.patch("sbomify.apps.vulnerability_scanning.services.dt_release_tree.queue_sync")
    return team_with_business_plan


@pytest.fixture
def send(mocker) -> MagicMock:
    """The upload and the scheduled scans send with options, the sweep without."""
    send = MagicMock()
    for actor in (run_assessment_task, run_scheduled_assessment_task):
        mocker.patch.object(actor, "send_with_options", send)
        mocker.patch.object(actor, "send", side_effect=lambda **kwargs: send(kwargs=kwargs))
    return send


def upload(workspace: Any, name: str = "app", **fields: Any) -> SBOM:
    component, _ = Component.objects.get_or_create(name=name, team=workspace)
    fields = {"format": "cyclonedx", "format_version": "1.6", "has_crypto_assets": False, **fields}
    with transaction.atomic():
        return SBOM.objects.create(name=name, version="1", sbom_filename=f"{name}.json", component=component, **fields)


def enable(workspace: Any, *plugins: str) -> None:
    TeamPluginSettings.objects.create(team=workspace, enabled_plugins=list(plugins))


def sent(send: MagicMock) -> list[tuple[str, str | None]]:
    return [
        (call.kwargs["kwargs"]["plugin_name"], call.kwargs["kwargs"]["_existing_run_id"]) for call in send.call_args_list
    ]


def rows() -> list[tuple[str, str]]:
    return [(name, str(run_id)) for name, run_id in AssessmentRun.objects.values_list("plugin_name", "id")]


def test_an_upload_records_a_run_for_every_message(workspace, send) -> None:
    enable(workspace, NTIA, CISA)

    upload(workspace)

    assert sorted(sent(send)) == sorted(rows())
    assert {name for name, _ in rows()} == {NTIA, CISA}


def test_an_upload_that_is_rolled_back_leaves_nothing(workspace, send) -> None:
    enable(workspace, NTIA)

    with pytest.raises(RuntimeError), transaction.atomic():
        upload(workspace)
        raise RuntimeError

    assert rows() == [] and sent(send) == []


def test_the_broker_being_down_costs_an_upload_nothing(workspace, send) -> None:
    """The next sweep sends what the upload could not, without waiting for the run to look stranded."""
    enable(workspace, NTIA, CISA)
    send.side_effect = ConnectionError("broker down")

    sbom = upload(workspace)

    assert SBOM.objects.filter(pk=sbom.pk).exists()
    assert send.call_count == 1, "every further attempt would keep the uploader waiting"
    assert {name for name, _ in rows()} == {NTIA, CISA}

    send.reset_mock(side_effect=True)
    assert sweep_stranded_runs() == 0
    assert sorted(sent(send)) == sorted(rows())

    send.reset_mock()
    assert sweep_stranded_runs() == 0
    send.assert_not_called()


def test_a_failure_to_queue_does_not_take_the_upload_with_it(workspace, send, mocker) -> None:
    enable(workspace, NTIA)

    def broken(*args: Any, **kwargs: Any) -> Any:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1 / 0")

    mocker.patch("sbomify.apps.plugins.tasks._create_pending_assessment_run", side_effect=broken)

    sbom = upload(workspace)

    assert SBOM.objects.filter(pk=sbom.pk).exists()


def test_a_plugin_that_does_not_assess_the_artifact_is_not_queued(workspace, send) -> None:
    enable(workspace, NTIA, PQC)

    upload(workspace, "plain")
    assert {name for name, _ in sent(send)} == {NTIA}

    send.reset_mock()
    upload(workspace, "crypto", bom_type="cbom", has_crypto_assets=True)
    assert PQC in {name for name, _ in sent(send)}


def test_an_upload_tells_open_pages_once(workspace, send, mocker) -> None:
    enable(workspace, NTIA, CISA)
    broadcast = mocker.patch("sbomify.apps.plugins.tasks.broadcast_to_workspace")

    upload(workspace)

    assert [call.kwargs["message_type"] for call in broadcast.call_args_list] == ["assessment_started"]


@pytest.mark.parametrize("waited_hours", [0, 5])
def test_a_scan_that_waits_is_not_queued_again(workspace, send, waited_hours) -> None:
    upload(workspace)
    enable(workspace, DT)

    assert hourly_dt_scan_task.fn()["assessments_enqueued"] == 1
    AssessmentRun.objects.update(created_at=timezone.now() - timedelta(hours=waited_hours))
    assert hourly_dt_scan_task.fn()["assessments_enqueued"] == 0

    assert sorted(sent(send)) == sorted(rows())


@pytest.mark.parametrize(
    ("sweep", "plan", "period"),
    [(daily_osv_scan_task, "business", timedelta(days=1)), (weekly_osv_scan_task, "community", timedelta(days=7))],
    ids=["daily", "weekly"],
)
def test_a_scan_is_due_at_every_tick(workspace, send, sweep, plan, period) -> None:
    """It begins some time after the tick that queued it, so it is younger than the period at the next one."""
    workspace.billing_plan = plan
    workspace.save()
    upload(workspace)
    enable(workspace, "osv")
    assert sweep.fn()["assessments_enqueued"] == 1

    began = timezone.now() - period + timedelta(hours=3)
    AssessmentRun.objects.update(status="completed", created_at=began, completed_at=began)
    assert sweep.fn(dry_run=True)["assessments_enqueued"] == 1

    # What an upload or a re-run scanned since is not scanned again.
    AssessmentRun.objects.update(created_at=timezone.now() - period / 2)
    assert sweep.fn(dry_run=True)["assessments_enqueued"] == 0


def test_two_schedulers_queue_a_scan_once(workspace, send) -> None:
    """Each of two overlapping sweeps reads what is recent before the other has queued anything."""
    upload(workspace)
    enable(workspace, DT)

    @contextmanager
    def held_by_the_other_scheduler() -> Any:
        other, lock = connection.copy(), "hashtextextended('scheduled-scans:hourly_dt_scan', 0)"
        try:
            with other.cursor() as cursor:
                cursor.execute(f"SELECT pg_advisory_lock({lock})")
                yield
                # The server drops the lock of a closed session a moment later, and the next sweep starts at once.
                cursor.execute(f"SELECT pg_advisory_unlock({lock})")
        finally:
            other.close()

    with held_by_the_other_scheduler():
        assert hourly_dt_scan_task.fn()["status"] == "skipped"
    assert sent(send) == []

    assert hourly_dt_scan_task.fn()["assessments_enqueued"] == 1


def test_a_broker_that_fails_stops_the_scheduled_scan(workspace, send) -> None:
    """It would wait for the broker once per SBOM. The next scan asks for the rest."""
    enable(workspace)
    upload(workspace, "one")
    upload(workspace, "two")
    TeamPluginSettings.objects.update(enabled_plugins=[DT])
    send.side_effect = ConnectionError("broker down")

    with pytest.raises(ConnectionError):
        hourly_dt_scan_task.fn()

    assert send.call_count == 1


@pytest.mark.parametrize("task", ["scheduled scan", "backfill"])
def test_a_lost_database_connection_does_not_cost_the_whole_run(workspace, send, mocker, task) -> None:
    """The weekly scan would not come again for a week, and the backfill never."""
    sbom = upload(workspace)
    enable(workspace, DT, NTIA)
    mocker.patch("tenacity.nap.time.sleep")
    enqueue = mocker.patch(
        "sbomify.apps.plugins.tasks.enqueue_assessment", side_effect=[OperationalError("gone"), True]
    )

    if task == "scheduled scan":
        hourly_dt_scan_task.fn()
    else:
        enqueue_assessments_for_existing_sboms_task.fn(workspace.id, [NTIA])

    assert [call.kwargs["sbom_id"] for call in enqueue.call_args_list] == [str(sbom.id)] * 2


@pytest.mark.parametrize(("status", "started"), [("pending", False), ("running", True), ("pending", True)])
def test_a_refresh_does_not_refuse_a_rerun(workspace, send, status, started) -> None:
    """No page shows the refresh, so nobody could tell what the re-run is waiting for."""
    sbom = upload(workspace)
    enqueue_assessment(sbom.id, DT, RunReason.SCHEDULED_REFRESH)
    AssessmentRun.objects.update(status=status, started_at=timezone.now() if started else None)

    assert not is_run_in_progress(sbom.id, DT)

    AssessmentRun.objects.update(run_reason="manual")
    assert is_run_in_progress(sbom.id, DT)


def test_a_rerun_that_a_later_scan_overtook_does_not_refuse_another(workspace, send) -> None:
    """The page shows what the scan found, and nothing that still waits."""
    sbom = upload(workspace)
    enqueue_assessment(sbom.id, DT, RunReason.MANUAL)
    assert is_run_in_progress(sbom.id, DT)

    enqueue_assessment(sbom.id, DT, RunReason.SCHEDULED_REFRESH)
    AssessmentRun.objects.filter(run_reason="scheduled_refresh").update(status="completed", completed_at=timezone.now())
    [shown] = latest_run_ids(shown_runs(), [sbom.id])
    assert AssessmentRun.objects.get(pk=shown).status == "completed"

    assert not is_run_in_progress(sbom.id, DT)


def test_an_upload_reads_its_sbom_once_for_all_its_checks(workspace, send) -> None:
    """The person uploading waits for these queries."""
    from django.test.utils import CaptureQueriesContext

    from sbomify.apps.plugins.tasks import enqueue_assessments_for_sbom

    sbom = upload(workspace)
    enable(workspace, NTIA, CISA)

    with CaptureQueriesContext(connection) as queries:
        assert enqueue_assessments_for_sbom(sbom.id, str(workspace.id), RunReason.ON_UPLOAD) == [NTIA, CISA]

    reads = [query["sql"] for query in queries if query["sql"].startswith("SELECT")]
    assert len([sql for sql in reads if 'FROM "sboms_sboms"' in sql]) == 1
    assert len([sql for sql in reads if 'FROM "plugins_registered_plugins"' in sql]) == 1
