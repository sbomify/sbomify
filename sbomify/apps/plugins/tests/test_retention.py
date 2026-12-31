"""Assessment-run retention.

The table is append-only and had no policy at all: ~10,300 rows growing ~170/day
when #1120 was filed. The two rules have to compose, so most of these cover the
interaction rather than either rule alone.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from sbomify.apps.plugins.models import AssessmentRun
from sbomify.apps.plugins.retention import prunable_run_ids, prune_assessment_runs
from sbomify.apps.plugins.sdk.enums import RunReason, RunStatus

pytestmark = pytest.mark.django_db


def _run(sbom, plugin: str, *, days_ago: int) -> AssessmentRun:
    run = AssessmentRun.objects.create(
        sbom=sbom,
        plugin_name=plugin,
        plugin_version="1.0.0",
        plugin_config_hash="0" * 64,
        category="security",
        run_reason=RunReason.MANUAL.value,
        status=RunStatus.COMPLETED.value,
    )
    AssessmentRun.objects.filter(pk=run.pk).update(created_at=timezone.now() - timedelta(days=days_ago))
    return run


class TestKeepRule:
    def test_a_pair_under_quota_keeps_everything_however_old(self, sample_sbom):
        for age in (400, 500, 600):
            _run(sample_sbom, "osv", days_ago=age)

        assert prunable_run_ids(keep_per_plugin=10, min_age_days=30) == []

    def test_beyond_the_quota_the_oldest_go(self, sample_sbom):
        for age in range(100, 106):
            _run(sample_sbom, "osv", days_ago=age)

        doomed = prunable_run_ids(keep_per_plugin=3, min_age_days=30)

        assert len(doomed) == 3

    def test_the_quota_is_per_plugin_not_per_sbom(self, sample_sbom):
        """Otherwise a chatty scanner evicts a quiet one's only run."""
        for age in range(100, 110):
            _run(sample_sbom, "osv", days_ago=age)
        quiet = _run(sample_sbom, "dependency-track", days_ago=400)

        doomed = prunable_run_ids(keep_per_plugin=3, min_age_days=30)

        assert quiet.id not in doomed

    def test_the_newest_run_is_never_prunable(self, sample_sbom):
        """Deleting it would empty a card with no newer result to replace it."""
        newest = _run(sample_sbom, "osv", days_ago=100)
        for age in range(101, 120):
            _run(sample_sbom, "osv", days_ago=age)

        assert newest.id not in prunable_run_ids(keep_per_plugin=1, min_age_days=30)

    @pytest.mark.parametrize(
        "later",
        [
            {"status": RunStatus.FAILED.value},
            {"result_skipped": True},
            {"result_summary": {"error_count": 1}},
        ],
        ids=["failed", "skipped", "completed with an error"],
    )
    def test_the_last_known_result_outlives_later_runs_without_one(self, sample_sbom, later):
        """Its findings go with it, so the artifact would show nothing instead of what was last known."""
        older = _run(sample_sbom, "osv", days_ago=201)
        last_known = _run(sample_sbom, "osv", days_ago=200)
        for age in range(100, 105):
            AssessmentRun.objects.filter(pk=_run(sample_sbom, "osv", days_ago=age).pk).update(**later)

        doomed = prunable_run_ids(keep_per_plugin=3, min_age_days=30)

        assert last_known.id not in doomed
        assert older.id in doomed
        assert len(doomed) == 3

    def test_at_most_two_completed_runs_outlive_the_quota(self, sample_sbom):
        """The newest that scanned and the newest that did not, not one for each way a scan can end."""
        for _ in range(3):
            AssessmentRun.objects.filter(pk=_run(sample_sbom, "osv", days_ago=1).pk).update(
                status=RunStatus.FAILED.value
            )
        completed = []
        for age, outcome in enumerate(
            [
                {"result_skipped": False, "result_summary": {"error_count": 0}},
                {"result_summary": {"error_count": 1}},
                {"result_summary": {"error_count": 2}},
                {"result_skipped": True},
                {"result_summary": {}},
                {},  # from before the columns
            ]
        ):
            run = _run(sample_sbom, "osv", days_ago=100 + age)
            AssessmentRun.objects.filter(pk=run.pk).update(**outcome)
            completed.append(run.id)

        assert set(prunable_run_ids(keep_per_plugin=3, min_age_days=30)) == set(completed[2:])


class TestTtlFloor:
    def test_nothing_recent_is_touched_however_many_there_are(self, sample_sbom):
        """A retry storm this afternoon must not erase this morning's run."""
        for _ in range(50):
            _run(sample_sbom, "osv", days_ago=1)

        assert prunable_run_ids(keep_per_plugin=3, min_age_days=30) == []

    def test_the_two_rules_compose(self, sample_sbom):
        """Recent runs fill the quota, so the old ones become prunable even
        though the recent ones stay."""
        recent = [_run(sample_sbom, "osv", days_ago=1) for _ in range(3)]
        old = [_run(sample_sbom, "osv", days_ago=200) for _ in range(2)]

        doomed = set(prunable_run_ids(keep_per_plugin=3, min_age_days=30))

        assert doomed == {run.id for run in old}
        assert not doomed & {run.id for run in recent}


class TestPruning:
    def test_it_deletes_and_reports_the_count(self, sample_sbom):
        for age in range(100, 106):
            _run(sample_sbom, "osv", days_ago=age)

        removed = prune_assessment_runs(keep_per_plugin=3, min_age_days=30)

        assert removed == 3
        assert AssessmentRun.objects.count() == 3

    def test_a_dry_run_deletes_nothing(self, sample_sbom):
        for age in range(100, 106):
            _run(sample_sbom, "osv", days_ago=age)

        counted = prune_assessment_runs(keep_per_plugin=3, min_age_days=30, dry_run=True)

        assert counted == 3
        assert AssessmentRun.objects.count() == 6

    def test_batching_deletes_everything_it_selected(self, sample_sbom):
        """Batched so a first run against a large table holds short locks; the
        batch size must not change the outcome."""
        for age in range(100, 112):
            _run(sample_sbom, "osv", days_ago=age)

        removed = prune_assessment_runs(keep_per_plugin=2, min_age_days=30, batch_size=3)

        assert removed == 10
        assert AssessmentRun.objects.count() == 2

    def test_an_empty_table_is_a_no_op(self):
        assert prune_assessment_runs() == 0


class TestCost:
    """The prune walks the whole table every night, so what it reads matters as
    much as what it deletes."""

    def test_deleting_never_loads_a_scan_result(self, sample_sbom):
        """A run's result is a findings list of up to a few MB, and Django's
        delete collector loads each doomed run whole before deleting it."""
        for age in range(100, 106):
            _run(sample_sbom, "osv", days_ago=age)

        with CaptureQueriesContext(connection) as queries:
            prune_assessment_runs(keep_per_plugin=3, min_age_days=30)

        assert not [query["sql"] for query in queries if '"result"' in query["sql"]]

    def test_the_ranking_happens_in_postgres(self, sample_sbom):
        """Ranking in Python streamed every run to the worker through a
        server-side cursor, about 12 s end to end on a million runs. One window
        query ranks them in Postgres and returns only the doomed ids."""
        for age in range(100, 106):
            _run(sample_sbom, "osv", days_ago=age)

        with CaptureQueriesContext(connection) as queries:
            doomed = prunable_run_ids(keep_per_plugin=3, min_age_days=30)

        assert len(doomed) == 3
        assert len(queries) == 1
        assert "ROW_NUMBER()" in queries[0]["sql"]

    def test_a_pruned_runs_findings_go_with_it(self, sample_sbom):
        """Loading only the id must not cost the cascade: a run's finding rows
        point at it, and an orphaned row would keep counting in the overview."""
        from sbomify.apps.vulnerability_scanning.models import Finding, FindingRecord

        record = FindingRecord.objects.create(digest=b"d" * 32, advisory_id="CVE-2026-0001", severity="high")
        for age in range(100, 106):
            Finding.objects.create(
                run=_run(sample_sbom, "osv", days_ago=age),
                sbom=sample_sbom,
                component_id=sample_sbom.component_id,
                record=record,
                severity_rank=1,
            )

        prune_assessment_runs(keep_per_plugin=3, min_age_days=30)

        assert Finding.objects.count() == 3

    def test_the_daily_prune_collects_records_its_runs_left_unreferenced(self, sample_sbom, monkeypatch):
        """A record is shared, so pruning a run cannot delete it; the sweep after the prune does."""
        from sbomify.apps.plugins import result_store, retention
        from sbomify.apps.plugins.tasks import prune_assessment_runs_task
        from sbomify.apps.vulnerability_scanning.models import Finding, FindingRecord

        monkeypatch.setattr(result_store, "delete_orphaned_result_objects", lambda: 0)

        monkeypatch.setattr(result_store, "delete_unreferenced_findings_objects", lambda: 0)
        monkeypatch.setattr(
            retention, "prune_assessment_runs", lambda: prune_assessment_runs(keep_per_plugin=1, min_age_days=30)
        )

        shared = FindingRecord.objects.create(digest=b"s" * 32, advisory_id="CVE-2026-0001", severity="high")
        only_old = FindingRecord.objects.create(digest=b"o" * 32, advisory_id="CVE-2026-0002", severity="low")
        for age, records in ((100, [shared, only_old]), (101, [shared]), (2, [shared])):
            run = _run(sample_sbom, "osv", days_ago=age)
            for record in records:
                Finding.objects.create(
                    run=run, sbom=sample_sbom, component_id=sample_sbom.component_id, record=record, severity_rank=1
                )

        prune_assessment_runs_task.fn()

        assert set(FindingRecord.objects.values_list("advisory_id", flat=True)) == {"CVE-2026-0001"}

    def test_runs_sharing_a_timestamp_still_rank_by_id(self, sample_sbom):
        """Runs created in one transaction can share ``created_at``; the id
        breaks the tie, so the quota keeps exactly ``keep_per_plugin`` of them."""
        runs = [_run(sample_sbom, "osv", days_ago=100) for _ in range(5)]
        stamp = timezone.now() - timedelta(days=100)
        AssessmentRun.objects.filter(pk__in=[run.pk for run in runs]).update(created_at=stamp)
        newest_three = sorted((run.pk for run in runs), reverse=True)[:3]

        doomed = prunable_run_ids(keep_per_plugin=3, min_age_days=30)

        assert len(doomed) == 2
        assert not set(doomed) & set(newest_three)

    def test_daily_prune_waits_for_a_locked_legacy_table(self, sample_sbom, monkeypatch):
        from sbomify.apps.plugins import result_store
        from sbomify.apps.plugins.tasks import prune_assessment_runs_task
        from sbomify.apps.vulnerability_scanning import findings

        old = _run(sample_sbom, "osv", days_ago=60)
        for _ in range(10):
            _run(sample_sbom, "osv", days_ago=1)
        monkeypatch.setattr(findings, "drop_legacy_findings_table", lambda: False)
        monkeypatch.setattr(result_store, "delete_orphaned_result_objects", lambda: 0)
        monkeypatch.setattr(result_store, "delete_unreferenced_findings_objects", lambda: 0)

        prune_assessment_runs_task.fn()

        assert AssessmentRun.objects.filter(pk=old.pk).exists()
