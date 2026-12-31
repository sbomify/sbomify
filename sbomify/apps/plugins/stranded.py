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

A run that is still waiting for a worker is sent again before it is given up on.
Its message was lost, or never sent because the broker was down, and everything
that is needed to run it is in the database.
"""

from __future__ import annotations

from datetime import timedelta

from django.db.models.functions import Coalesce
from django.utils import timezone

from sbomify.apps.plugins.announce import announce_assessment_settled
from sbomify.apps.plugins.latest import BACKGROUND_REFRESHES, shown_runs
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

#: How old a waiting run may be and still be sent again. Each run is sent at most once per
#: STRANDED_AFTER, and a message that was only slow finds its run dealt with and does nothing.
#: One the sweep did not get to for twice that long is sent whatever its age: the workers were
#: down or far behind, and the sweep with them, so it had no chance yet.
SEND_AGAIN_FOR = timedelta(hours=24)

_UNSETTLED = (RunStatus.PENDING.value, RunStatus.RUNNING.value)

#: When a run was last known to be on its way. A scheduled attempt has priority over the first
#: start: its wait may be longer than the normal retry ladder. Lost retry messages still expire
#: an hour after they were due.
_SINCE = Coalesce("retry_at", "started_at", "created_at")

#: What a run the sweep gave up on says, by which a worker tells it from one that has its outcome.
STRANDED_MESSAGE = (
    "This assessment never finished, so its result is unknown rather than failed. Re-run the plugin to try again."
)


def is_run_in_progress(sbom_id: str, plugin_name: str) -> bool:
    """Whether the run a page shows for the plugin on the SBOM is queued or running, and not stranded.

    Refusing a re-run because of any other would name a run nobody can see. A background refresh
    is not shown, not even at work or waiting for its retry, which can take hours. Neither is a
    re-run that still waits after a scan which began later has brought a result.
    """
    shown = shown_runs().filter(sbom_id=sbom_id, plugin_name=plugin_name).order_by("-created_at", "-id")[:1]
    return (
        AssessmentRun.objects.filter(id__in=shown.values("id"), status__in=_UNSETTLED)
        .annotate(since=_SINCE)
        .filter(since__gte=timezone.now() - STRANDED_AFTER)
        .exists()
    )


def _send_again(run: AssessmentRun) -> bool:
    """Queue a waiting run once more. Returns False when the workspace may no longer run the plugin."""
    from sbomify.apps.plugins.models import RegisteredPlugin, TeamPluginSettings
    from sbomify.apps.plugins.services.access import team_has_plugin_access
    from sbomify.apps.plugins.tasks import assessment_actor

    team = run.sbom.component.team
    settings = TeamPluginSettings.objects.filter(team=team).first()
    if (
        settings is None
        or not settings.is_plugin_enabled(run.plugin_name)
        or not RegisteredPlugin.objects.filter(name=run.plugin_name, is_enabled=True).exists()
        or not team_has_plugin_access(team, run.plugin_name)
    ):
        return False

    assessment_actor(run.run_reason).send(
        sbom_id=run.sbom_id,
        plugin_name=run.plugin_name,
        run_reason=run.run_reason,
        config=settings.get_plugin_config(run.plugin_name) or None,
        triggered_by_user_id=run.triggered_by_user_id,
        triggered_by_token_id=str(run.triggered_by_token_id) if run.triggered_by_token_id else None,
        _existing_run_id=str(run.id),
    )
    # After the send, so a run that could not be sent is tried again by the next sweep.
    AssessmentRun.objects.filter(id=run.id, status=RunStatus.PENDING.value).update(retry_at=timezone.now())
    logger.info("[PLUGIN] sent run %s (%s) for SBOM %s again", run.id, run.plugin_name, run.sbom_id)
    return True


def sweep_stranded_runs() -> int:
    """Send again or finalise every run stuck in a non-terminal state. Returns how many it finalised.

    Settles through ``finalize_stranded`` rather than writing status directly:
    it is idempotent and settles the row through a conditional update, so a
    worker that wakes up and completes the run honestly at the same moment wins
    rather than being clobbered.

    A re-run or a refresh that never started is removed instead. It has no outcome, and as the
    latest completed run it would replace the result it was meant to renew. For the same reason
    one that started and never finished is failed rather than completed with an error.
    """
    from sbomify.apps.plugins.orchestrator import PluginOrchestrator, RunTakenError
    from sbomify.apps.plugins.tasks import _drop_pending_run

    now = timezone.now()
    cutoff = now - STRANDED_AFTER
    stale = (
        AssessmentRun.objects.filter(status__in=_UNSETTLED)
        .annotate(since=_SINCE)
        .filter(since__lt=cutoff)
        # The sweep takes rows in any order; the model's default would sort them.
        .order_by()
        .select_related("sbom__component__team")
        .defer("result")
    )

    orchestrator = PluginOrchestrator()
    settled = sent_again = 0
    for waiting in stale.iterator():
        run_id = waiting.id
        try:
            # A long sweep reads its rows well before it gets to them, and a worker may have one by now.
            if not stale.filter(pk=run_id).exists():
                continue
            if (
                waiting.status == RunStatus.PENDING.value
                and (waiting.created_at > now - SEND_AGAIN_FOR or waiting.since < cutoff - STRANDED_AFTER)
                and _send_again(waiting)
            ):
                sent_again += 1
                continue
            renews = waiting.run_reason in (RunReason.MANUAL.value, *BACKGROUND_REFRESHES)
            if renews and waiting.started_at is None:
                if _drop_pending_run(str(run_id), waiting.sbom_id, waiting.plugin_name):
                    settled += 1
                    announce_assessment_settled(waiting.sbom_id, waiting.plugin_name, "skipped")
                continue
            if renews:
                orchestrator._mark_failed(waiting, STRANDED_MESSAGE)
                settled += 1
                announce_assessment_settled(waiting.sbom_id, waiting.plugin_name, waiting.status)
                continue
            run = orchestrator.finalize_stranded(str(run_id), STRANDED_MESSAGE)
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
        except RunTakenError:
            logger.info("[PLUGIN] run %s was settled by its worker first", run_id)
        except Exception:
            # One row that refuses to settle must not strand the rest of the
            # sweep, which is the failure this whole module exists to end.
            logger.exception("[PLUGIN] could not settle stranded run %s", run_id)

    if sent_again:
        logger.warning("[PLUGIN] sent %d waiting assessment run(s) again", sent_again)
    if settled:
        logger.warning("[PLUGIN] settled %d stranded assessment run(s)", settled)
    return settled
