"""Settle assessment runs that were left mid-flight.

``overall_status`` is pending while any run is pending, and the artifact page
renders that as "Processing". So one row left in ``PENDING`` spins the page for
good, and there was nothing to notice.

Three things strand a row. The ordinary one is that the work for a delayed
assessment is scheduled after its run row is written: ``sbom-verification``
creates its row and queues the task 120 seconds later, so a worker restart or
an evicted message inside that window leaves a row nobody is coming back for.
The other two are in the retry-exhaustion branch of ``run_assessment_task``,
which skips finalising when the run id did not survive, and swallows a
finalisation that fails. Both were already known: the comment there says
leaving the row pending "leaves the SBOM detail page spinning indefinitely".

None of those are worth chasing individually, because they share a shape: a row
in a non-terminal state with nothing scheduled against it. This sweeps by that
shape, so a fourth way of stranding a row is covered before anyone finds it.
"""

from __future__ import annotations

from datetime import timedelta

from django.db.models.functions import Coalesce
from django.utils import timezone

from sbomify.apps.plugins.announce import announce_assessment_settled
from sbomify.apps.plugins.models import AssessmentRun
from sbomify.apps.plugins.sdk.enums import RunReason, RunStatus
from sbomify.logging import getLogger

logger = getLogger(__name__)

#: How long a run may sit in a non-terminal state before the sweep settles it.
#:
#: Runs without a scheduled retry get an hour from their first attempt (or
#: creation). Deferred runs get the same grace after their scheduled attempt,
#: since rate limits can legitimately ask the worker to wait longer than an hour.
STRANDED_AFTER = timedelta(hours=1)

_UNSETTLED = (RunStatus.PENDING.value, RunStatus.RUNNING.value)

#: When a run was last known to be on its way. A scheduled attempt has priority over the first
#: start: its wait may be longer than the normal retry ladder. Lost retry messages still expire
#: an hour after they were due.
_SINCE = Coalesce("retry_at", "started_at", "created_at")

_STRANDED_MESSAGE = (
    "This assessment never finished, so its result is unknown rather than failed. Re-run the plugin to try again."
)


def is_run_in_progress(sbom_id: str, plugin_name: str) -> bool:
    """Whether a run of the plugin on the SBOM is queued or running. A stranded one is neither."""
    return (
        AssessmentRun.objects.filter(sbom_id=sbom_id, plugin_name=plugin_name, status__in=_UNSETTLED)
        .annotate(since=_SINCE)
        .filter(since__gte=timezone.now() - STRANDED_AFTER)
        .exists()
    )


def sweep_stranded_runs() -> int:
    """Finalise every run stuck in a non-terminal state. Returns how many.

    Settles through ``finalize_stranded`` rather than writing status directly:
    it is idempotent and settles the row through a conditional update, so a
    worker that wakes up and completes the run honestly at the same moment wins
    rather than being clobbered.

    A re-run that never started is removed instead. It has no outcome, and as the
    latest completed run it would replace the result it was meant to renew.
    """
    from sbomify.apps.plugins.orchestrator import PluginOrchestrator
    from sbomify.apps.plugins.tasks import _drop_pending_run

    cutoff = timezone.now() - STRANDED_AFTER
    stale = (
        AssessmentRun.objects.filter(status__in=_UNSETTLED)
        .annotate(since=_SINCE)
        .filter(since__lt=cutoff)
        # The sweep takes rows in any order; the model's default would sort them.
        .order_by()
        .values_list("id", "sbom_id", "plugin_name", "run_reason", "started_at")
    )

    orchestrator = PluginOrchestrator()
    settled = 0
    for run_id, sbom_id, plugin_name, run_reason, started_at in stale.iterator():
        try:
            if run_reason == RunReason.MANUAL.value and started_at is None:
                if _drop_pending_run(str(run_id), sbom_id, plugin_name):
                    settled += 1
                    announce_assessment_settled(sbom_id, plugin_name, "skipped")
                continue
            run = orchestrator.finalize_stranded(str(run_id), _STRANDED_MESSAGE)
            # It hands back the row even when a worker finished the run between
            # the query above and the update, so count only this sweep's marker.
            if run is not None and ((run.result or {}).get("metadata") or {}).get("stranded"):
                settled += 1
                announce_assessment_settled(str(run.sbom_id), run.plugin_name, run.status)
                logger.info(
                    "[PLUGIN] settled stranded run %s (%s) for SBOM %s",
                    run_id,
                    run.plugin_name,
                    run.sbom_id,
                )
        except Exception:
            # One row that refuses to settle must not strand the rest of the
            # sweep, which is the failure this whole module exists to end.
            logger.exception("[PLUGIN] could not settle stranded run %s", run_id)

    if settled:
        logger.warning("[PLUGIN] settled %d stranded assessment run(s)", settled)
    return settled
