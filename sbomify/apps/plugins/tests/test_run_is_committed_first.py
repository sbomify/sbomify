"""A run is in the database before its work starts, and its result lands at the end.

An assessment used to run inside one transaction. Nobody could see it, a worker
that died left no trace, and whoever looked in between started it again.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import timedelta
from typing import Any
from unittest.mock import patch

import dramatiq
import pytest
from django.db import connection
from django.db.utils import OperationalError
from django.utils import timezone
from dramatiq.middleware import TimeLimitExceeded
from tenacity import RetryError

from sbomify.apps.core.models import Component
from sbomify.apps.plugins.latest import latest_run_ids, shown_runs
from sbomify.apps.plugins.models import AssessmentRun, RegisteredPlugin, TeamPluginSettings
from sbomify.apps.plugins.orchestrator import PluginOrchestrator, RunTakenError
from sbomify.apps.plugins.sdk.base import AssessmentPlugin, RetryLaterError
from sbomify.apps.plugins.sdk.enums import AssessmentCategory, RunReason
from sbomify.apps.plugins.sdk.results import AssessmentResult, AssessmentSummary, Finding, PluginMetadata
from sbomify.apps.plugins.stranded import is_run_in_progress, sweep_stranded_runs
from sbomify.apps.plugins.tasks import _run_scheduled_security_scans, run_assessment_task
from sbomify.apps.sboms.models import SBOM

PLUGIN = "committed-first"


class WorkerKilled(BaseException):
    """Stands in for a worker that is gone: nothing after it runs."""


class WatchedPlugin(AssessmentPlugin):
    """Runs whatever the test put in ``during`` while it is at work."""

    VERSION = "1.0.0"
    during: Callable[[], None] = staticmethod(lambda: None)
    attempts = 0

    def get_metadata(self) -> PluginMetadata:
        return PluginMetadata(name=PLUGIN, version=self.VERSION, category=AssessmentCategory.COMPLIANCE)

    def assess(self, sbom_id: str, sbom_path: Any, *args: Any, **kwargs: Any) -> AssessmentResult:
        type(self).attempts += 1
        type(self).during()
        return AssessmentResult(
            plugin_name=PLUGIN,
            plugin_version=self.VERSION,
            category=AssessmentCategory.COMPLIANCE.value,
            assessed_at=timezone.now().isoformat(),
            summary=AssessmentSummary(total_findings=1, pass_count=1),
            findings=[],
        )


class WatchedScanner(WatchedPlugin):
    """The same for a scan, which finds one vulnerability."""

    def get_metadata(self) -> PluginMetadata:
        return PluginMetadata(name=PLUGIN, version=self.VERSION, category=AssessmentCategory.SECURITY)

    def assess(self, *args: Any, **kwargs: Any) -> AssessmentResult:
        result = super().assess(*args, **kwargs)
        result.category = AssessmentCategory.SECURITY.value
        result.summary = AssessmentSummary(total_findings=1, by_severity={"high": 1})
        result.findings = [Finding(id="CVE-2099-1", title="", description="", severity="high", component={"name": "x"})]
        return result


@contextmanager
def working(during: Callable[[], None]) -> Iterator[None]:
    with patch.object(WatchedPlugin, "during", staticmethod(during)):
        yield


@pytest.fixture
def sbom(transactional_db, team_with_business_plan, mocker) -> SBOM:
    RegisteredPlugin.objects.create(
        name=PLUGIN,
        display_name="Committed first",
        category="compliance",
        version="1.0.0",
        plugin_class_path=f"{__name__}.WatchedPlugin",
        is_enabled=True,
    )
    component = Component.objects.create(name="watched", team=team_with_business_plan)
    sbom = SBOM.objects.create(
        name="watched", version="1", format="cyclonedx", format_version="1.6", sbom_filename="w.json", component=component
    )
    mocker.patch("sbomify.apps.plugins.orchestrator.get_sbom_data_bytes", return_value=(sbom, b"{}"))
    mocker.patch.object(WatchedPlugin, "attempts", 0)
    return sbom


@pytest.fixture
def queued(sbom) -> AssessmentRun:
    return AssessmentRun.objects.create(
        sbom=sbom, plugin_name=PLUGIN, plugin_version="1.0.0", category="compliance", run_reason="on_upload"
    )


def deliver(sbom: SBOM, run: AssessmentRun | None = None, **kwargs: Any) -> dict[str, Any]:
    """One delivery of the message, without the pauses of the in-process retry."""
    task: Any = run_assessment_task.fn
    with patch.object(task.retry, "sleep"):
        return task(sbom.id, PLUGIN, RunReason.ON_UPLOAD.value, _existing_run_id=str(run.id) if run else None, **kwargs)


def seen_by_others(run_id: Any = None) -> list[str]:
    """The statuses another connection reads, which is what every other process sees."""
    other = connection.copy()
    try:
        with other.cursor() as cursor:
            cursor.execute(f"SELECT status FROM {AssessmentRun._meta.db_table}")
            return [status for (status,) in cursor.fetchall()]
    finally:
        other.close()


def end_claim(run: AssessmentRun) -> None:
    AssessmentRun.objects.filter(id=run.id).update(retry_at=timezone.now() - timedelta(seconds=1))


@pytest.mark.parametrize("has_row", [True, False])
def test_everyone_sees_a_run_while_it_is_at_work(sbom, queued, has_row) -> None:
    seen: list[Any] = []
    if not has_row:
        queued.delete()

    with working(lambda: seen.append((seen_by_others(), connection.in_atomic_block))):
        result = deliver(sbom, queued if has_row else None)

    assert seen == [(["running"], False)]
    assert result["status"] == "completed"
    assert seen_by_others() == ["completed"]


def test_a_run_whose_worker_died_is_taken_over_and_not_started_twice(sbom, queued) -> None:
    def die() -> None:
        raise WorkerKilled

    with working(die), pytest.raises(WorkerKilled):
        deliver(sbom, queued)
    assert seen_by_others() == ["running"]
    assert is_run_in_progress(sbom.id, PLUGIN)

    # The broker hands the message to another worker while the claim still stands.
    with pytest.raises(dramatiq.Retry) as waiting:
        deliver(sbom, queued)
    assert waiting.value.delay is not None and 7 * 60_000 < waiting.value.delay <= 8 * 60_000 + 1000

    end_claim(queued)
    assert deliver(sbom, queued)["assessment_run_id"] == str(queued.id)
    assert seen_by_others() == ["completed"]


def test_two_workers_with_one_message_do_the_work_once(sbom, queued) -> None:
    refused: list[BaseException] = []

    def second_worker() -> None:
        try:
            deliver(sbom, queued)
        except dramatiq.Retry as exc:
            refused.append(exc)

    with working(second_worker):
        assert deliver(sbom, queued)["status"] == "completed"

    assert len(refused) == 1
    assert WatchedPlugin.attempts == 1


def test_a_message_for_a_settled_run_changes_nothing_and_finishes_what_followed(sbom, queued, mocker) -> None:
    deliver(sbom, queued)
    before = AssessmentRun.objects.values().get(id=queued.id)
    announced = mocker.patch("sbomify.apps.plugins.tasks.announce_assessment_settled")
    dependents = mocker.patch("sbomify.apps.plugins.signals.enqueue_dependents_for_completion")

    assert deliver(sbom, queued)["status"] == "skipped"

    assert AssessmentRun.objects.values().get(id=queued.id) == before
    assert WatchedPlugin.attempts == 1
    announced.assert_called_once_with(sbom.id, PLUGIN, "completed")
    assert dependents.call_args.args[0].id == queued.id


def test_a_result_that_is_settled_first_stays(sbom, queued) -> None:
    """A worker that was given up on may still finish. The run was closed without it."""

    def swept() -> None:
        AssessmentRun.objects.filter(id=queued.id).update(retry_at=timezone.now() - timedelta(hours=2))
        assert sweep_stranded_runs() == 1

    with working(swept):
        assert deliver(sbom, queued)["status"] == "skipped"

    queued.refresh_from_db()
    assert queued.result["metadata"] == {"stranded": True}


def test_a_run_that_runs_out_of_time_says_so(sbom, queued, mocker) -> None:
    broadcast = mocker.patch("sbomify.apps.plugins.tasks.broadcast_to_workspace")

    def too_long() -> None:
        raise TimeLimitExceeded

    with working(too_long):
        assert deliver(sbom, queued)["status"] == "failed"

    queued.refresh_from_db()
    assert (queued.status, queued.error_message[:29]) == ("failed", "The assessment took too long ")
    assert broadcast.call_args.kwargs["data"]["status"] == "failed"


def test_a_database_fault_puts_the_run_back(sbom, queued) -> None:
    faults = [OperationalError("server closed the connection"), None]

    def fault_once() -> None:
        if fault := faults.pop(0):
            raise fault

    with working(fault_once):
        assert deliver(sbom, queued)["status"] == "completed"

    assert WatchedPlugin.attempts == 2
    assert seen_by_others() == ["completed"]


def test_a_worker_that_lost_its_claim_cannot_fail_the_run(sbom, queued) -> None:
    """It was stuck for longer than its claim lasts, and another worker has the run by now."""
    late: list[AssessmentRun] = []

    def first_worker_gives_up() -> None:
        stuck = AssessmentRun.objects.get(id=queued.id)
        stuck.retry_at = timezone.now() - timedelta(minutes=1)
        with pytest.raises(RunTakenError):
            PluginOrchestrator()._mark_failed(stuck, "too late")
        late.append(stuck)

    with working(first_worker_gives_up):
        assert deliver(sbom, queued)["status"] == "completed"

    assert late and seen_by_others() == ["completed"]


@pytest.mark.parametrize("finalize", ["finalize_retry_exhausted", "finalize_stranded"])
def test_a_run_that_a_worker_has_is_not_given_up_on(sbom, queued, finalize) -> None:
    """It was taken between the decision to give up on it and the write."""
    with working(lambda: getattr(PluginOrchestrator(), finalize)(str(queued.id), "gave up")):
        assert deliver(sbom, queued)["status"] == "completed"

    queued.refresh_from_db()
    assert (queued.status, queued.error_message) == ("completed", "")


def test_a_database_fault_leaves_no_run_behind_that_its_message_does_not_name(sbom) -> None:
    """A message from before runs were recorded names none, so its next delivery makes another."""
    faults: list[Exception | None] = [OperationalError("server closed the connection")] * 3 + [None]

    def fault_three_times() -> None:
        if fault := faults.pop(0):
            raise fault

    with working(fault_three_times):
        assert deliver(sbom)["status"] == "completed"

    assert seen_by_others() == ["completed"]


def test_copies_of_a_message_whose_run_is_gone_run_once(sbom, queued) -> None:
    AssessmentRun.objects.all().delete()

    assert deliver(sbom, queued)["assessment_run_id"] == str(queued.id)
    assert deliver(sbom, queued)["status"] == "skipped"

    assert WatchedPlugin.attempts == 1


def test_a_check_given_up_on_before_its_message_came_still_runs_once(sbom, queued) -> None:
    """The message waited behind a long queue. The result it was given up with stays as it is."""
    AssessmentRun.objects.update(created_at=timezone.now() - timedelta(hours=30))
    assert sweep_stranded_runs() == 1
    given_up_with = AssessmentRun.objects.values().get(id=queued.id)

    assert deliver(sbom, queued)["status"] == "completed"
    assert deliver(sbom, queued)["status"] == "skipped"

    assert WatchedPlugin.attempts == 1
    assert AssessmentRun.objects.values().get(id=queued.id) == given_up_with
    [latest] = latest_run_ids(AssessmentRun.objects.all(), [sbom.id])
    assert latest != queued.id


@pytest.mark.parametrize("run_reason", ["on_upload", "dependency_changed"])
@pytest.mark.parametrize(("deaths", "then"), [(1, "completed"), (2, "skipped")])
def test_a_check_given_up_on_after_its_worker_died_gets_one_more_run(sbom, queued, run_reason, deaths, then) -> None:
    """Every worker went down for hours, and the sweep came up before the message was handed out again."""
    AssessmentRun.objects.update(run_reason=run_reason)

    def die() -> None:
        raise WorkerKilled

    for _ in range(deaths):
        with working(die), pytest.raises(WorkerKilled):
            deliver(sbom, queued)
        AssessmentRun.objects.filter(status="running").update(retry_at=timezone.now() - timedelta(hours=2))
        assert sweep_stranded_runs() == 1

    assert deliver(sbom, queued)["status"] == then
    assert deliver(sbom, queued)["status"] == "skipped"
    assert WatchedPlugin.attempts == 2


@pytest.mark.parametrize("is_gone", [True, False], ids=["gone", "given-up-on"])
def test_a_scan_whose_message_came_late_shows_what_it_found(sbom, queued, is_gone) -> None:
    from sbomify.apps.vulnerability_scanning.models import Finding as FindingRow

    RegisteredPlugin.objects.filter(name=PLUGIN).update(plugin_class_path=f"{__name__}.WatchedScanner")
    AssessmentRun.objects.update(category="security", created_at=timezone.now() - timedelta(hours=30))
    if is_gone:
        AssessmentRun.objects.all().delete()
    else:
        assert sweep_stranded_runs() == 1

    run_assessment_task.fn(sbom.id, PLUGIN, RunReason.ON_UPLOAD.value, _existing_run_id=str(queued.id))

    assert FindingRow.objects.filter(sbom=sbom, is_current=True).count() == 1


@pytest.mark.parametrize("last", ["manual", "scheduled_refresh"])
def test_the_run_that_did_its_work_last_is_the_latest(sbom, last) -> None:
    """A re-run overtakes a scheduled scan that waits in the slower queue, or the other way round."""
    fields = {"sbom": sbom, "plugin_name": PLUGIN, "plugin_version": "1.0.0", "category": "compliance"}
    # In the order they were queued, which is the wrong one for the scan that is done last.
    first = "scheduled_refresh" if last == "manual" else "manual"
    late = AssessmentRun.objects.create(run_reason=last, **fields)
    early = AssessmentRun.objects.create(run_reason=first, **fields)

    deliver(sbom, early)
    deliver(sbom, late)

    assert latest_run_ids(AssessmentRun.objects.all(), [sbom.id]) == [late.id]


def test_a_rerun_at_work_shows_although_an_earlier_scan_has_ended(sbom, queued, mocker) -> None:
    """It waited for a retry while the scan ran. Nobody may ask for it twice once it is at work again."""
    mocker.patch.object(run_assessment_task, "send_with_options")
    asked_at = timezone.now() - timedelta(minutes=10)
    AssessmentRun.objects.update(run_reason="manual", created_at=asked_at)
    scan = AssessmentRun.objects.create(
        sbom=sbom, plugin_name=PLUGIN, plugin_version="1", category="compliance", run_reason="scheduled_refresh"
    )
    AssessmentRun.objects.filter(id=scan.id).update(status="completed", completed_at=timezone.now())
    seen: list[Any] = []

    def look() -> None:
        seen.append((latest_run_ids(shown_runs(), [sbom.id]), is_run_in_progress(sbom.id, PLUGIN)))

    def look_and_wait() -> None:
        look()
        raise RetryLaterError("busy")

    with working(look_and_wait):
        assert deliver(sbom, queued)["status"] == "pending_retry"
    look()
    queued.refresh_from_db()
    assert queued.created_at == asked_at, "how long it may be sent again counts from here"

    end_claim(queued)
    with working(look):
        assert deliver(sbom, queued, _retry_later_count=1)["status"] == "completed"

    assert seen == [([queued.id], True), ([scan.id], False), ([queued.id], True)]


def test_a_database_fault_does_not_make_a_run_younger(sbom, queued) -> None:
    """One that meets the same fault every time would otherwise be sent again for ever."""
    asked_at = timezone.now() - timedelta(hours=20)
    AssessmentRun.objects.update(created_at=asked_at)

    def fault() -> None:
        raise OperationalError("out of shared memory")

    first_attempt_only = patch.object(run_assessment_task.fn.retry, "stop", return_value=True)
    with first_attempt_only, working(fault), pytest.raises(RetryError):
        deliver(sbom, queued)

    queued.refresh_from_db()
    assert (queued.status, queued.created_at) == ("pending", asked_at)


def test_a_scan_that_waited_long_is_recent_once_it_is_done(sbom, queued) -> None:
    """Its hour counts from the work. From when it was queued, a backlog would queue every scan it just did again."""
    with patch("sbomify.apps.plugins.signals.enqueue_assessments_for_existing_sboms_task"):
        TeamPluginSettings.objects.create(team=sbom.component.team, enabled_plugins=[PLUGIN])
    AssessmentRun.objects.update(created_at=timezone.now() - timedelta(minutes=70), run_reason="scheduled_refresh")

    def tick() -> int:
        stats = _run_scheduled_security_scans(
            plugin_name=PLUGIN, plan_filter=lambda team: True, skip_hours=1, task_name="probe", dry_run=True
        )
        assert stats["sboms_found"] == 1
        return stats["assessments_enqueued"]

    assert deliver(sbom, queued)["status"] == "completed"
    assert tick() == 0

    AssessmentRun.objects.update(created_at=timezone.now() - timedelta(minutes=61))
    assert tick() == 1


def test_a_run_waiting_for_its_retry_is_not_started_by_another_message(sbom, queued, mocker) -> None:
    def busy() -> None:
        raise RetryLaterError("busy")

    send = mocker.patch.object(run_assessment_task, "send_with_options")
    with working(busy):
        assert deliver(sbom, queued)["status"] == "pending_retry"
    queued.refresh_from_db()
    assert queued.status == "pending" and queued.retry_at > timezone.now()

    assert deliver(sbom, queued)["status"] == "skipped"
    assert WatchedPlugin.attempts == 1

    end_claim(queued)
    assert deliver(sbom, queued, _retry_later_count=1)["status"] == "completed"
    assert send.call_count == 1


def test_a_retry_that_arrives_a_moment_early_is_the_retry(sbom, queued) -> None:
    """The row says when the retry is due by the clock of one host, and another one receives it."""
    AssessmentRun.objects.filter(id=queued.id).update(
        started_at=timezone.now(), retry_at=timezone.now() + timedelta(seconds=5)
    )

    assert deliver(sbom, queued, _retry_later_count=1)["status"] == "completed"


def test_a_claim_outlasts_the_longest_run() -> None:
    from sbomify.apps.plugins.orchestrator import CLAIM_LASTS

    assert CLAIM_LASTS.total_seconds() * 1000 > run_assessment_task.options["time_limit"]


@pytest.mark.parametrize(
    ("status", "started_after_upstream", "runs_again"),
    [("running", False, True), ("running", True, False), ("completed", False, True), ("completed", True, False)],
)
def test_a_dependent_that_looked_too_early_runs_again(sbom, status, started_after_upstream, runs_again) -> None:
    """Running or finished by now makes no difference: it read the upstream when it started."""
    RegisteredPlugin.objects.create(
        name="upstream", display_name="Upstream", category="attestation", version="1", plugin_class_path="x.Y"
    )
    RegisteredPlugin.objects.filter(name=PLUGIN).update(
        dependencies={"requires_one_of": [{"type": "category", "value": "attestation"}]}
    )
    with patch("sbomify.apps.plugins.signals.enqueue_assessments_for_existing_sboms_task"):
        TeamPluginSettings.objects.create(team=sbom.component.team, enabled_plugins=["upstream", PLUGIN])
    done = timezone.now()
    offset = timedelta(seconds=1 if started_after_upstream else -1)
    AssessmentRun.objects.create(
        sbom=sbom,
        plugin_name=PLUGIN,
        plugin_version="1",
        category="compliance",
        run_reason="on_upload",
        status=status,
        started_at=done + offset,
        completed_at=done + timedelta(seconds=5) if status == "completed" else None,
    )

    with patch("sbomify.apps.plugins.signals.enqueue_assessment") as enqueue:
        AssessmentRun.objects.create(
            sbom=sbom,
            plugin_name="upstream",
            plugin_version="1",
            category="attestation",
            run_reason="on_upload",
            status="completed",
            completed_at=done,
        )

    assert enqueue.called is runs_again


@pytest.mark.parametrize(
    ("run_reason", "shown"),
    [("scheduled_refresh", "completed"), ("dependency_changed", "completed"), ("manual", "running")],
)
def test_a_background_refresh_leaves_the_last_result_on_the_page(sbom, sample_user, run_reason, shown) -> None:
    """The refresh is in the database while it runs now, and as the newest run it would replace the result."""
    from django.test import Client

    from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
    from sbomify.apps.teams.models import Member

    team = sbom.component.team
    Member.objects.get_or_create(user=sample_user, team=team, defaults={"role": "owner"})
    client = Client()
    setup_authenticated_client_session(client, team, sample_user)
    deliver(sbom)
    AssessmentRun.objects.create(
        sbom=sbom, plugin_name=PLUGIN, plugin_version="1", category="compliance", run_reason=run_reason, status="running"
    )

    page = client.get(f"/api/v2/plugins/assessments/{sbom.id}").json()
    badge = client.get(f"/api/v2/plugins/assessments/{sbom.id}/badge").json()

    assert [run["status"] for run in page["latest_runs"]] == [shown]
    assert [plugin["status"] for plugin in badge["plugins"]] == [{"completed": "pass", "running": "pending"}[shown]]
    assert page["all_runs_total"] == (1 if shown == "completed" else 2)
