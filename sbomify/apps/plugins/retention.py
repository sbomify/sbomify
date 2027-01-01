"""Retention for ``plugins_assessment_runs``.

The table only grows: every scan, every retry, every scheduled run. It was at
roughly 10,300 rows climbing ~170/day when #1120 was filed, with no policy at
all, which feeds TOAST bloat, index growth and the long checkpoints seen on
staging.

Two rules, deliberately both:

* **Keep the newest N runs per (sbom, plugin).** History is only interesting per
  scanner: keeping "the newest N for this SBOM" would let a chatty plugin evict
  a quiet one's only run.
* **Never delete anything inside the TTL floor**, however many runs there are. A
  burst of retries in one afternoon must not erase the run from that morning
  which someone is still looking at.

A run is deleted only when *both* rules agree, so the pair is a floor rather
than a race. The newest run per (sbom, plugin) can never qualify whatever its
age, because deleting it would empty a card with no newer result to replace it.
Neither can the newest one that scanned, nor the newest completed one that did
not: when every later run failed, they are the last known result.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from django.db import transaction
from django.utils import timezone

from sbomify.logging import getLogger

logger = getLogger(__name__)

# Enough to show a trend on a card without keeping every retry storm.
DEFAULT_KEEP_PER_PLUGIN = 10

# Nothing newer than this is touched, regardless of how many runs exist.
DEFAULT_MIN_AGE_DAYS = 30


def prunable_run_ids(
    *,
    keep_per_plugin: int = DEFAULT_KEEP_PER_PLUGIN,
    min_age_days: int = DEFAULT_MIN_AGE_DAYS,
) -> list[Any]:
    """Ids safe to delete under both rules.

    Returns ids rather than deleting them, so the policy can be counted or
    dry-run without being welded to the deletion.

    One window query ranks every run, newest first within each (sbom, plugin),
    and returns only the doomed ids. The sort breaks ties on id, because runs
    created in the same transaction can share a timestamp and an unstable order
    there would let a newer row rank below an older one and be pruned. Ranking
    against *all* runs rather than only the old ones is what makes the two rules
    compose: a pair whose quota is already filled by recent runs has its older
    ones prunable, while a pair with few runs keeps them however old they are.
    That is why the age test wraps the ranked query instead of joining its
    filter, where Django would apply it before ranking.

    ``outcome_rank`` ranks the completed runs of a pair that scanned, and apart
    from them those that were skipped or met an error, so it protects two runs
    at most. A run from before those columns reads as a scan.
    """
    from django.db.models import Case, F, Q, When, Window
    from django.db.models.functions import RowNumber

    from sbomify.apps.plugins.models import AssessmentRun
    from sbomify.apps.plugins.sdk.enums import RunStatus

    # A quota of 0 would make rank>=0 true for the newest run, contradicting the
    # guarantee above; a negative floor would push the cutoff into the future
    # and make everything eligible. Clamp rather than trust the caller, since
    # both mistakes delete data.
    keep_per_plugin = max(1, keep_per_plugin)
    min_age_days = max(0, min_age_days)

    cutoff = timezone.now() - timedelta(days=min_age_days)
    did_not_scan = Q(result_skipped=True) | Q(result_summary__error_count__gt=0)

    beyond_quota = (
        AssessmentRun.objects.order_by()
        .annotate(
            rank=Window(
                RowNumber(),
                partition_by=[F("sbom_id"), F("plugin_name")],
                order_by=[F("created_at").desc(), F("id").desc()],
            ),
            outcome_rank=Window(
                RowNumber(),
                partition_by=[
                    F("sbom_id"),
                    F("plugin_name"),
                    F("status"),
                    Case(When(did_not_scan, then=False), default=True),
                ],
                order_by=[F("created_at").desc(), F("id").desc()],
            ),
        )
        .filter(rank__gt=keep_per_plugin)
        .exclude(status=RunStatus.COMPLETED.value, outcome_rank=1)
        .values("id")
    )
    return list(
        AssessmentRun.objects.order_by().filter(created_at__lt=cutoff, id__in=beyond_quota).values_list("id", flat=True)
    )


def prune_assessment_runs(
    *,
    keep_per_plugin: int = DEFAULT_KEEP_PER_PLUGIN,
    min_age_days: int = DEFAULT_MIN_AGE_DAYS,
    batch_size: int = 500,
    dry_run: bool = False,
) -> int:
    """Delete prunable runs in batches. Returns how many were removed.

    Batched so the first run against a large table holds a series of short
    locks rather than one long one, which is the failure mode that made the
    original #1120 migration unrunnable on staging.
    """
    from sbomify.apps.plugins.models import AssessmentRun
    from sbomify.apps.plugins.result_store import delete_result_objects

    doomed = prunable_run_ids(keep_per_plugin=keep_per_plugin, min_age_days=min_age_days)
    if dry_run:
        logger.info(f"[RETENTION] dry run: {len(doomed)} assessment runs would be pruned")
        return len(doomed)

    batch_size = max(1, batch_size)
    removed = 0
    offloaded: list[str] = []
    for start in range(0, len(doomed), batch_size):
        batch = doomed[start : start + batch_size]
        with transaction.atomic():
            # Every row of the batch is locked while its key is read and the row
            # deleted, not only rows already offloaded: an offload writes its key
            # in one UPDATE that waits on the same lock, so one landing mid-batch
            # is either seen here or finds the row gone and writes nothing,
            # deleting what it stored.
            offloaded += [
                key
                for key in AssessmentRun.objects.select_for_update()
                .filter(id__in=batch)
                .values_list("result_object_key", flat=True)
                if key
            ]
            # Count what the delete actually removed, not what was asked for: a
            # concurrent sweep may already have taken some of these rows. Only
            # the id is loaded: the collector would otherwise read every doomed
            # run whole, findings blob included, just to delete it.
            _, per_model = AssessmentRun.objects.filter(id__in=batch).only("id").delete()
        removed += per_model.get("plugins.AssessmentRun", 0)
    if removed:
        logger.info(f"[RETENTION] pruned {removed} assessment runs")
    # Once every row has gone: no row ever points at a deleted object, and an
    # object store that does not answer cannot stop the prune. What a failure
    # leaves here, the orphan sweep in the daily task collects by run id.
    delete_result_objects(offloaded)
    return removed
