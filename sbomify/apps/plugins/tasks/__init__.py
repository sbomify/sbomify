"""Dramatiq tasks for the plugin framework.

This module provides async task definitions for running assessments
in the background using Dramatiq workers.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from itertools import batched
from typing import Any, TypedDict

import dramatiq
from django.db import connection, transaction
from django.db.models import Q
from django.db.utils import DatabaseError, OperationalError
from django.utils import timezone
from tenacity import (
    before_sleep_log,
    retry,
    retry_if_exception_type,
    stop_after_delay,
    wait_exponential,
)

try:
    from dramatiq_crontab import cron
except ImportError:
    logging.getLogger(__name__).warning("dramatiq-crontab not installed - cron scheduling disabled for plugin tasks")

    def cron(schedule: str) -> Callable[..., Any]:
        """Fallback decorator when dramatiq-crontab is not installed."""

        def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
            return func

        return decorator


from sbomify.apps.access_tokens.models import AccessToken
from sbomify.apps.core.models import User
from sbomify.apps.core.utils import broadcast_to_workspace, push_notification
from sbomify.task_utils import format_task_error

from ..announce import announce_assessment_settled
from ..latest import BACKGROUND_REFRESHES
from ..orchestrator import (
    DocumentWaitsError,
    PluginOrchestrator,
    PluginOrchestratorError,
    RunTakenError,
    SBOMGoneError,
    load_plugin_class,
    plugin_applies_to,
)
from ..sdk.base import RetryLaterError
from ..sdk.enums import RunReason, RunStatus, ScanMode
from ..services.access import plugin_plan_requirement, team_has_plugin_access

logger = logging.getLogger(__name__)


class _PluginInfo(TypedDict):
    """Registry snapshot row used by enqueue_assessments_for_sbom."""

    category: str


# Default cutoff for backfilling SBOMs when plugins are enabled (in hours)
# Only SBOMs created within this window will be queued for assessment
BACKFILL_CUTOFF_HOURS = 24

# How long a scheduled sweep leaves an SBOM alone after a plugin reported it
# could not read the input at all (``metadata.unsupported_input``). Re-running
# sooner just repeats the rejection; a day still picks up a scanner upgrade
# that closes the gap without anyone having to intervene.
UNSUPPORTED_INPUT_SKIP_HOURS = 24

# How long a scheduled sweep leaves an SBOM alone after its last run *failed*,
# indexed by how many times in a row it has now failed.
#
# A failed run deliberately does not fill the ordinary skip window — a failure
# may well be transient, and waiting out a whole cadence to find out is the
# wrong default. What was missing is the other half: a failure that keeps
# happening. Without a backoff, an SBOM whose Dependency Track project cannot be
# polled is re-enqueued on every tick, which at ``skip_hours=1`` is an hourly
# retry for as long as the artifact exists, each attempt writing another run row
# and another error to the tracker.
#
# So the first failure is still retried on the very next sweep, and only a
# repeating one escalates. The ceiling matches UNSUPPORTED_INPUT_SKIP_HOURS for
# the same reason it does: a day is short enough that a server-side fix is picked
# up promptly and long enough that the retry cost stops mattering.
FAILURE_BACKOFF_HOURS = (0, 2, 4, 8, 24)

# How far back the consecutive-failure count is read. Comfortably past the
# ceiling above, so a run of failures is counted whole rather than truncated, and
# bounded so each probe's index descent has somewhere to stop even for an SBOM
# with years of history. Truncating would only shorten a backoff, never lengthen
# one.
#
# A week is sized for the sweep this backoff is for, the hourly one, where a
# five-deep streak spans a day or two even once the waits are stretching it. A
# slower sweep puts its failures further apart, but it is also the sweep this
# backoff cannot affect: the ladder tops out at 24 hours and
# ``weekly_osv_scan_task`` already skips anything scanned in the last 144, so
# whatever this returned for it would be a subset of what its own window
# excludes. If the ceiling ever grows past a sweep's ``skip_hours``, this
# horizon has to grow with it.
FAILURE_HISTORY_HOURS = 24 * 7


_FAILURE_STREAK_SQL = """
    SELECT driver.sbom_id, run.id, run.status, run.error_message, run.result_summary, run.settled_at
    FROM unnest(%s::text[]) AS driver(sbom_id)
    CROSS JOIN LATERAL (
        SELECT candidate.id,
               candidate.status,
               candidate.error_message,
               candidate.result_summary,
               COALESCE(candidate.completed_at, candidate.created_at) AS settled_at
        FROM {table} candidate
        WHERE candidate.plugin_name = %s
          AND candidate.sbom_id = driver.sbom_id
          AND candidate.status NOT IN ('pending', 'running')
          AND COALESCE(candidate.completed_at, candidate.created_at) >= %s
        ORDER BY COALESCE(candidate.completed_at, candidate.created_at) DESC, candidate.id DESC
        LIMIT %s
    ) run
    ORDER BY driver.sbom_id, run.settled_at DESC, run.id DESC
"""


def _decoded_summary(value: Any) -> Any:
    """``result_summary`` as a dict, however the driver handed it over.

    Django registers its own jsonb loader so that ``JSONField`` controls
    decoding, which means a column read through a plain cursor arrives as the
    undecoded string rather than as the dict the ORM would have given. Raw SQL
    is what buys the per-SBOM bound here (see ``_FAILURE_STREAK_SQL``), so this
    does the decoding the ORM would have done. Anything unparseable comes back as
    ``None``, which ``_run_failed`` reads as unknown -- and unknown can only
    shorten a backoff, never lengthen one.
    """
    if isinstance(value, str):
        try:
            return json.loads(value)
        except ValueError:
            return None
    return value


def _run_failed(status: str, error_message: str, result_summary: Any) -> bool:
    """Whether a terminal run is a failure, by any of the ways one is stored.

    ``status=failed`` is the obvious one, written by
    ``orchestrator._mark_failed``. The Dependency Track failures this backoff
    exists for mostly do not land there, and they do not all land in the same
    place as each other either:

    * ``finalize_retry_exhausted`` and ``finalize_stranded`` write a COMPLETED
      row with ``error_message`` set. That is deliberate -- the compliance gates
      and the SBOM page need a settled run rather than one stuck in PENDING.
    * A plugin that cannot reach, upload to or poll its server returns
      ``_create_error_result``: an ordinary result carrying one ``error``
      finding. The orchestrator stores that on its *success* path, which writes
      ``status``, ``completed_at`` and ``result`` and nothing else -- so these
      rows, which are the common case and the reason this backoff exists, have
      an empty ``error_message``. Keying on that column alone classified them as
      successes and the sweep kept re-enqueueing them every hour, which is
      exactly the defect being fixed.

      Their marker is ``summary.error_count``. The scanners' success paths leave
      it at zero (only ``build_single_finding_result`` raises it), and
      ``orchestrator._is_passing`` already treats a non-zero count as a failing
      run, so reading it here agrees with the rest of the codebase rather than
      inventing a second notion of failure.

    Both markers are small columns. ``result_summary`` is the denormalised copy
    of ``result.summary`` that exists precisely so readers like this one never
    de-TOAST the multi-MB blob, which keeps the promise that the fat payload is
    never fetched here.
    """
    if status == RunStatus.FAILED.value:
        return True
    if status != RunStatus.COMPLETED.value:
        return False
    if error_message:
        return True
    if not isinstance(result_summary, dict):
        # Rows written before the column existed read as "unknown" rather than
        # as a failure (``backfill_result_summaries`` fills them in). Unknown
        # can only ever shorten a backoff, never lengthen one.
        return False
    error_count = result_summary.get("error_count")
    # ``bool`` is an ``int`` subclass, and a junk ``true`` in the blob should not
    # read as one error.
    return isinstance(error_count, int) and not isinstance(error_count, bool) and error_count > 0


def _failure_backed_off_sbom_ids(plugin_name: str, sbom_ids: Sequence[str], now: Any) -> set[str]:
    """Which of ``sbom_ids`` have failed recently enough, and often enough in a
    row, that retrying now would just fail again.

    Keyed on each SBOM's *latest* run and on the length of the failure streak
    ending there, so the two cases the sweep has to tell apart stay apart:

    * One failure, or a failure followed by a success — nothing is held back.
      ``FAILURE_BACKOFF_HOURS`` starts at zero precisely so the common transient
      case keeps exactly the cadence it has today.
    * A streak — the wait grows with it, and a standing failure settles at one
      attempt a day instead of one an hour.

    Pending and running runs are excluded rather than counted either way. An
    in-flight run has not failed and has not succeeded, and treating it as
    either would make the streak depend on when the sweep happened to look: as a
    success it would clear the backoff the moment a retry was enqueued, as a
    failure it would extend it before the attempt had a verdict. The sweep's own
    skip window already covers in-flight work.

    Takes the SBOMs to ask about rather than a team filter, so the caller can
    hand it the batch it is about to enqueue and the cost stays proportional to
    that. See ``_FAILURE_STREAK_SQL`` for how the per-SBOM bound is enforced.
    """
    from ..models import AssessmentRun

    # dict.fromkeys rather than a set: one probe per SBOM is what the LATERAL
    # promises, and a duplicate in the driver array would quietly buy a second
    # one. The caller passes distinct ids today; this keeps the promise true
    # without depending on that.
    driver_ids = list(dict.fromkeys(str(sbom_id) for sbom_id in sbom_ids))
    if not driver_ids:
        return set()

    # ``settled_at``: when the run reached a verdict, not when its row was
    # created. Scheduled enqueueing writes the PENDING row and the worker picks
    # it up later, so the two differ by however long the queue is backed up.
    # Keying the wait on ``created_at`` meant a run could fail *now* while its
    # creation timestamp was already past the 24-hour ceiling, and the next
    # sweep retried it immediately -- the backoff was defeated by exactly the
    # queue delay that makes a failing scan expensive.
    #
    # ``completed_at`` is written by ``_mark_failed`` and by the success path,
    # so every terminal row this query can see has one, apart from rows written
    # before that was true; ``COALESCE`` falls back to ``created_at`` for those
    # rather than treating them as infinitely old.
    with connection.cursor() as cursor:
        cursor.execute(
            _FAILURE_STREAK_SQL.format(table=AssessmentRun._meta.db_table),
            [
                driver_ids,
                plugin_name,
                now - timedelta(hours=FAILURE_HISTORY_HOURS),
                len(FAILURE_BACKOFF_HOURS),
            ],
        )
        rows = cursor.fetchall()

    # Newest first within each SBOM, so the streak is the leading run of failures
    # and the first non-failure settles that SBOM for good. Ties break on id, for
    # the same reason the retention sweep breaks them there: runs created in one
    # transaction can share a timestamp, and an unstable order would let a
    # success sort below a failure it actually followed.
    streak: dict[str, int] = {}
    newest_failure_at: dict[str, Any] = {}
    settled: set[str] = set()
    for sbom_id, _run_id, status, error_message, result_summary, run_settled_at in rows:
        key = str(sbom_id)
        if key in settled:
            continue
        if not _run_failed(status, error_message or "", _decoded_summary(result_summary)):
            settled.add(key)
            continue
        streak[key] = streak.get(key, 0) + 1
        newest_failure_at.setdefault(key, run_settled_at)

    backed_off: set[str] = set()
    for key, count in streak.items():
        wait = FAILURE_BACKOFF_HOURS[min(count, len(FAILURE_BACKOFF_HOURS)) - 1]
        if wait and now - newest_failure_at[key] < timedelta(hours=wait):
            backed_off.add(key)
    return backed_off


def _backed_off_sbom_ids(plugin_name: str, team_ids: set[int], since: Any) -> set[str]:
    """SBOMs whose *latest* run said the scanner could not read the input.

    Keyed on the latest run rather than on any run in the window, because a
    later scan changes the answer: an SBOM rejected at 09:00, made scannable by
    a server upgrade, and scanned successfully at 10:00 would otherwise stay out
    of the sweep until the original rejection aged out — a paid workspace
    missing a full day of new advisories on an artifact the scanner can now
    read.

    Narrowed by ``result_skipped`` before the JSON path is touched. ``result``
    routinely runs to several MB and every JSON-path read de-TOASTs the whole
    value, which is why that column was denormalised in the first place; without
    the pre-filter this sweep would de-TOAST every completed run in the window,
    across every plugin and team, once an hour.
    """
    from ..models import AssessmentRun

    latest_run_id: dict[str, Any] = {}
    rows = (
        AssessmentRun.objects.filter(
            plugin_name=plugin_name,
            created_at__gte=since,
            status="completed",
            sbom__component__team_id__in=team_ids,
        )
        .order_by("sbom_id", "-created_at", "-id")
        .values_list("sbom_id", "id", "result_skipped")
    )
    for sbom_id, run_id, skipped in rows:
        # Only a skipped run can carry the marker, so an SBOM whose latest run
        # is anything else is out regardless of what it looked like earlier.
        latest_run_id.setdefault(str(sbom_id), run_id if skipped else None)

    # Selected by run id, not by SBOM id. Restricting the JSON read to a set of
    # SBOMs still matched any marked run in the window for them, so an SBOM
    # whose latest run is a *different* skip — no product membership, say —
    # stayed backed off on the strength of an older unsupported-input run. That
    # is the same "any run in the window" defect this function was written to
    # remove, one level down.
    candidate_ids = [run_id for run_id in latest_run_id.values() if run_id is not None]
    if not candidate_ids:
        return set()

    return {
        str(sbom_id)
        for sbom_id in AssessmentRun.objects.filter(
            id__in=candidate_ids,
            result__metadata__unsupported_input=True,
        ).values_list("sbom_id", flat=True)
    }


# Retry delays for RetryLaterError (in milliseconds): doubling from 2 minutes up
# to an hour, then hourly, about six hours in all. An external service under load,
# such as a Dependency Track working through a backlog, can take far longer than
# the half hour a shorter ladder gave it. Each wait is a delayed message, so no
# worker is held while it runs down.
RETRY_LATER_DELAYS_MS = [minutes * 60 * 1000 for minutes in (2, 4, 8, 16, 32, 60, 60, 60, 60, 60)]

#: How long a large document waits before it asks again whether the one before it is done.
DOCUMENT_WAITS_MS = 15_000


def _capture_scan_completed(
    sbom_id: str, plugin_name: str, status: str, run_reason: str, workspace_key: str | None = None
) -> None:
    """Send ``vulnerability_scan:completed`` for a run that ended, however it ended. Never raises.

    ``initiated`` goes out when the run is enqueued, so every ending the task
    returns from sends this, or the run reads as started and never finished.
    A scheduled refresh sends neither: it is background upkeep, not a run anyone caused.
    Callers that already hold the workspace key pass it to skip the lookup.
    """
    from sbomify.apps.core.posthog_service import capture

    if run_reason == RunReason.SCHEDULED_REFRESH:
        return
    try:
        if workspace_key is None:
            from sbomify.apps.sboms.models import SBOM

            workspace_key = SBOM.objects.filter(pk=sbom_id).values_list("component__team__key", flat=True).first()
        capture(
            workspace_key or "system",
            "vulnerability_scan:completed",
            {"sbom_id": sbom_id, "plugin": plugin_name, "status": status},
            groups={"workspace": workspace_key} if workspace_key else None,
        )
    except Exception:
        logger.warning("Could not capture completed scan for SBOM %s", sbom_id, exc_info=True)


@dramatiq.actor(
    queue_name="plugins",
    # Dramatiq-level retries for unhandled exceptions (e.g., DB errors).
    # RetryLaterError is handled separately and does not count toward this limit.
    max_retries=3,
    # Seven minutes: the OSV scanner's own five-minute timeout has to fire first,
    # with room left for fetching the SBOM before it and saving findings after.
    # At an equal limit the worker was killed mid-scan instead, which rolled the
    # run back and retried a scan that had already run out of time.
    time_limit=420000,
    store_results=True,
)
@retry(
    retry=retry_if_exception_type((OperationalError, DatabaseError)),
    wait=wait_exponential(multiplier=1, min=1, max=10),
    stop=stop_after_delay(60),
    before_sleep=before_sleep_log(logger, logging.WARNING),
)
def run_assessment_task(
    sbom_id: str,
    plugin_name: str,
    run_reason: str,
    config: dict[str, Any] | None = None,
    triggered_by_user_id: int | None = None,
    triggered_by_token_id: str | None = None,
    release_id: str | None = None,
    _retry_later_count: int = 0,
    _existing_run_id: str | None = None,
) -> dict[str, Any]:
    """Run an assessment asynchronously.

    This task is enqueued by the framework when an assessment needs to be run.
    It handles database connection management and error reporting.

    If a plugin raises RetryLaterError (e.g., attestation not yet available,
    external service still processing), the task will retry with increasing
    delays (``RETRY_LATER_DELAYS_MS``), or longer when the service asks us to wait.

    Args:
        sbom_id: The SBOM's primary key.
        plugin_name: The plugin identifier to run.
        run_reason: Why this assessment is being triggered (RunReason value).
        config: Optional configuration overrides for the plugin.
        triggered_by_user_id: Optional ID of user who triggered a manual run.
        triggered_by_token_id: Optional ID of API token used to trigger the run.
        release_id: Optional ID of the triggering Release. Passed as an
            informational hint via SBOMContext.release_id (not persisted on
            AssessmentRun — releases use the M2M populated at completion).
        _retry_later_count: Internal counter for RetryLaterError retries.
        _existing_run_id: Internal ID of existing AssessmentRun to reuse (for retries).

    Returns:
        Dictionary with assessment run details:
        - assessment_run_id: UUID of the created AssessmentRun
        - status: Final status of the run
        - plugin_name: Name of the plugin that was run
        - error: Error message if the run failed
    """
    logger.info(
        f"[TASK_run_assessment] Starting assessment for SBOM {sbom_id} with plugin {plugin_name} "
        f"(reason: {run_reason}, retry_later_count: {_retry_later_count}, existing_run: {_existing_run_id})"
    )

    # Ensure database connection is fresh
    connection.ensure_connection()

    retry_later_info: dict[str, Any] | None = None
    # Stays None only when the orchestrator skips: the retry branch below always returns.
    assessment_run = None

    try:
        # Convert string run_reason back to enum
        reason = RunReason(run_reason)

        # Look up user and token if provided
        triggered_by_user = None
        triggered_by_token = None

        if triggered_by_user_id:
            try:
                triggered_by_user = User.objects.get(id=triggered_by_user_id)
            except User.DoesNotExist:
                logger.warning(f"[TASK_run_assessment] User {triggered_by_user_id} not found")

        if triggered_by_token_id:
            try:
                triggered_by_token = AccessToken.objects.get(id=triggered_by_token_id)
            except AccessToken.DoesNotExist:
                logger.warning(f"[TASK_run_assessment] Token {triggered_by_token_id} not found")

        # Not in a transaction: the orchestrator commits the run before the work and the result after it.
        try:
            assessment_run = PluginOrchestrator().run_assessment_by_name(
                sbom_id=sbom_id,
                plugin_name=plugin_name,
                run_reason=reason,
                config=config,
                triggered_by_user=triggered_by_user,
                triggered_by_token=triggered_by_token,
                existing_run_id=_existing_run_id,
                release_id=release_id,
            )
        except RetryLaterError as e:
            retry_later_info = {
                "run_id": getattr(e, "assessment_run_id", None),
                "error": e,
            }

        if retry_later_info:
            run_id = retry_later_info["run_id"]
            retry_error = retry_later_info["error"]

            # Waiting for its turn is no attempt, so it uses up none.
            waits = isinstance(retry_error, DocumentWaitsError)
            if waits or _retry_later_count < len(RETRY_LATER_DELAYS_MS):
                delay_ms = DOCUMENT_WAITS_MS if waits else RETRY_LATER_DELAYS_MS[_retry_later_count]
                retry_count = _retry_later_count if waits else _retry_later_count + 1
                if retry_error.retry_after_seconds is not None:
                    delay_ms = max(delay_ms, retry_error.retry_after_seconds * 1000)
                logger.info(
                    f"[TASK_run_assessment] Transient condition for SBOM {sbom_id} "
                    f"(run: {run_id or 'unknown'}): {retry_error}. "
                    f"Scheduling retry {retry_count}/{len(RETRY_LATER_DELAYS_MS)} "
                    f"in {delay_ms // 1000}s"
                )

                # Prepare kwargs for the retry; include existing run ID only if we have one
                retry_kwargs: dict[str, Any] = {
                    "sbom_id": sbom_id,
                    "plugin_name": plugin_name,
                    "run_reason": run_reason,
                    "config": config,
                    "triggered_by_user_id": triggered_by_user_id,
                    "triggered_by_token_id": triggered_by_token_id,
                    "release_id": release_id,
                    "_retry_later_count": retry_count,
                }
                if run_id is not None:
                    retry_kwargs["_existing_run_id"] = run_id

                # Re-enqueue the task with incremented retry count. Sent before the
                # row says when: a worker that dies in between leaves two messages,
                # and the later one finds nothing to do. The other way round it
                # would leave none.
                assessment_actor(run_reason).send_with_options(
                    args=(),
                    kwargs=retry_kwargs,
                    delay=delay_ms,
                )

                # The stranded-run sweep must allow this wait, even when the
                # external service's reset is hours after the first attempt.
                if run_id is not None:
                    from ..models import AssessmentRun

                    AssessmentRun.objects.filter(id=run_id, status=RunStatus.PENDING.value).update(
                        retry_at=timezone.now() + timedelta(milliseconds=delay_ms)
                    )

                # Return a pending status - the task will continue later
                response: dict[str, Any] = {
                    "status": "pending_retry",
                    "plugin_name": plugin_name,
                    "message": f"Transient condition, retry scheduled in {delay_ms // 1000}s",
                    "retry_count": retry_count,
                }
                if run_id is not None:
                    response["assessment_run_id"] = run_id
                return response
            else:
                # All retries exhausted - finalise the run so it leaves PENDING.
                # Without this step the AssessmentRun row stays stuck on the
                # last ``status = PENDING`` write the orchestrator made when
                # propagating the RetryLaterError, which makes the run invisible
                # to ``_check_one_of`` (filters by status=COMPLETED) and leaves
                # the SBOM detail page spinning indefinitely.
                logger.warning(
                    f"[TASK_run_assessment] Transient condition persists for SBOM {sbom_id} "
                    f"(run: {run_id or 'unknown'}) "
                    f"after {len(RETRY_LATER_DELAYS_MS)} retries. Finalising run as completed-with-error."
                )

                if run_id is not None:
                    # Retry-exhaustion is meant to be terminal — never let a
                    # finalisation hiccup (DB blip, JSON serialisation issue,
                    # etc.) bubble up to the outer ``except Exception`` and
                    # cause Dramatiq to re-queue the task again. Log and
                    # carry on; the row stays in PENDING but at least the
                    # exhaustion event is recorded.
                    try:
                        PluginOrchestrator().finalize_retry_exhausted(
                            run_id, str(retry_error), title=getattr(retry_error, "title", None)
                        )
                    except Exception as finalize_err:  # noqa: BLE001
                        logger.error(
                            f"[TASK_run_assessment] finalize_retry_exhausted failed for run {run_id}: {finalize_err}",
                            exc_info=True,
                        )
                    else:
                        announce_assessment_settled(sbom_id, plugin_name, RunStatus.COMPLETED.value)

                _capture_scan_completed(sbom_id, plugin_name, "retry_exhausted", run_reason)
                response = {
                    "status": "retry_exhausted",
                    "plugin_name": plugin_name,
                    "error": str(retry_error),
                    "message": (
                        "Assessment could not complete after multiple retries. "
                        "The transient condition may have become permanent. "
                        f"Last error: {retry_error}"
                    ),
                }
                if run_id is not None:
                    response["assessment_run_id"] = run_id
                return response

        # If the plugin skipped this artifact (unsupported bom_type), return early.
        # A delayed enqueue materialised a PENDING row before the worker ran
        # (see _create_pending_assessment_run); without cleanup that orphan
        # reads "Pending" forever on the artifact page. Guard on status so a
        # row a concurrent retry already progressed is never deleted.
        if assessment_run is None:
            if _drop_pending_run(_existing_run_id, sbom_id, plugin_name):
                announce_assessment_settled(sbom_id, plugin_name, "skipped")
            _capture_scan_completed(sbom_id, plugin_name, "skipped", run_reason)
            return {
                "status": "skipped",
                "plugin_name": plugin_name,
                "message": f"Plugin '{plugin_name}' does not support this artifact's bom_type",
            }

        logger.info(
            f"[TASK_run_assessment] Completed assessment run {assessment_run.id} with status {assessment_run.status}"
        )

        # Broadcast assessment completion to workspace for real-time UI updates
        try:
            workspace_key: str = assessment_run.sbom.component.team.key or ""

            _capture_scan_completed(sbom_id, plugin_name, assessment_run.status, run_reason, workspace_key)

            if not workspace_key:
                logger.debug("[TASK_run_assessment] Skipping broadcast/notification — no workspace key")
            else:
                broadcast_to_workspace(
                    workspace_key=workspace_key,
                    message_type="assessment_complete",
                    data={
                        "sbom_id": sbom_id,
                        "component_id": str(assessment_run.sbom.component_id),
                        "plugin_name": plugin_name,
                        "status": assessment_run.status,
                    },
                )

                # Push notification for failed assessments
                if assessment_run.status == "failed":
                    push_notification(
                        workspace_key=workspace_key,
                        severity="warning",
                        notification_type="assessment",
                        **_failed_run_notification(assessment_run),
                    )
        except Exception as broadcast_error:
            # Don't fail the task if broadcast fails
            logger.warning(f"[TASK_run_assessment] Failed to broadcast assessment completion: {broadcast_error}")

        return {
            "assessment_run_id": str(assessment_run.id),
            "status": assessment_run.status,
            "plugin_name": plugin_name,
            "error": assessment_run.error_message or None,
        }

    except RunTakenError as e:
        logger.info(f"[TASK_run_assessment] Not ours to run: {e}")
        if e.free_at is not None:
            # The worker that has it may be gone. Looked at again once its claim has run
            # out, when the run is either settled or free to take over. The retries of the
            # message bound how many workers one artifact can bring down.
            wait = max(e.free_at - timezone.now(), timedelta())
            raise dramatiq.Retry(str(e), delay=int(wait.total_seconds() * 1000) + 1000) from e
        _announce_settled_again(e.run_id)
        return {"status": "skipped", "reason": str(e), "sbom_id": sbom_id, "task": "run_assessment"}

    except SBOMGoneError as e:
        # The artifact was deleted between queueing and running. Nothing to
        # assess and nothing to fix, so it is reported as the ordinary outcome
        # it is rather than raised as a fault — it was producing two error
        # lines apiece in the error tracker for a race the design allows.
        logger.info(f"[TASK_run_assessment] Nothing to assess: {e}")
        _capture_scan_completed(sbom_id, plugin_name, "skipped", run_reason)
        return {"status": "skipped", "reason": str(e), "sbom_id": sbom_id, "task": "run_assessment"}

    except PluginOrchestratorError as e:
        logger.error(f"[TASK_run_assessment] Orchestrator error: {e}")
        # The run never began, so nothing else will settle the row it was given.
        _drop_pending_run(_existing_run_id, sbom_id, plugin_name)
        announce_assessment_settled(sbom_id, plugin_name, RunStatus.FAILED.value)
        _capture_scan_completed(sbom_id, plugin_name, RunStatus.FAILED.value, run_reason)
        return format_task_error("run_assessment", sbom_id, str(e))

    except Exception as e:
        logger.exception(f"[TASK_run_assessment] Unexpected error: {e}")
        raise  # Re-raise for Dramatiq retry


#: The same work for a scheduled scan, on a queue of its own. A sweep queues one for every
#: tracked SBOM at once, and in the shared queue an upload or a re-run waited behind all of
#: them. A worker consumes every queue and takes the lowest number first, so these run
#: whenever nothing else is waiting.
run_scheduled_assessment_task = dramatiq.actor(
    run_assessment_task.fn,
    actor_name="run_scheduled_assessment_task",
    queue_name="plugins_scheduled",
    priority=10,
    **run_assessment_task.options,
)


def assessment_actor(run_reason: str) -> Any:
    """The actor whose queue a run asked for with this reason waits in."""
    return run_scheduled_assessment_task if run_reason == RunReason.SCHEDULED_REFRESH else run_assessment_task


def _announce_settled_again(run_id: str) -> None:
    """Repeat what follows a settled run, for a worker that died after the result was committed.

    Safe to repeat: pages only repaint, and a dependent that has seen the result is not run again.
    """
    from ..models import AssessmentRun
    from ..signals import enqueue_dependents_for_completion

    run = AssessmentRun.objects.defer("result").filter(id=run_id).first()
    if run is not None and run.status not in (RunStatus.PENDING.value, RunStatus.RUNNING.value):
        announce_assessment_settled(str(run.sbom_id), run.plugin_name, run.status)
        enqueue_dependents_for_completion(run)


def _drop_pending_run(run_id: str | None, sbom_id: str, plugin_name: str) -> bool:
    """Remove the row a queued run was given, unless the run got further than pending. Returns whether it did."""
    from ..models import AssessmentRun

    if run_id is None:
        return False
    with transaction.atomic():
        # delete() picks the rows first and then removes them by id, whatever became of them since.
        # A row that is locked belongs to a worker that is about to change it.
        run = (
            AssessmentRun.objects.select_for_update(skip_locked=True)
            .filter(id=run_id, sbom_id=sbom_id, plugin_name=plugin_name, status=RunStatus.PENDING.value)
            .first()
        )
        if run is None:
            return False
        run.delete()
    logger.info(f"[PLUGIN] Removed pending run {run_id} of '{plugin_name}' on SBOM {sbom_id}")
    return True


def announce_assessment_started(
    sbom_id: str, plugin_name: str, *, component_id: str | None = None, workspace_key: str | None = None
) -> None:
    """Broadcast ``assessment_started`` for one SBOM once the current transaction commits.

    Pages that show a run's state repaint on it, so a queued run reads as
    pending without a reload. Callers that already hold the SBOM's component
    and workspace pass them to skip the lookup. Never raises.
    """
    try:
        if component_id is None or workspace_key is None:
            from sbomify.apps.sboms.models import SBOM

            row = SBOM.objects.filter(pk=sbom_id).values("component_id", "component__team__key").first()
            if not row:
                return
            component_id = str(row["component_id"])
            workspace_key = row["component__team__key"]
        if not workspace_key:
            return
        key = workspace_key
        data = {"sbom_id": str(sbom_id), "component_id": str(component_id), "plugin_name": plugin_name}
        transaction.on_commit(
            lambda: broadcast_to_workspace(workspace_key=key, message_type="assessment_started", data=data)
        )
    except Exception:
        logger.warning("Could not announce started assessment for SBOM %s", sbom_id, exc_info=True)


def _failed_run_notification(assessment_run: Any) -> dict[str, str]:
    """Title, message and action for the notification a failed run raises.

    The run stopped on an error, so it recorded no result: the artifact keeps
    whatever an earlier run found. The message says that, and sends the reader
    to the artifact page, which shows the error itself.
    """
    from django.urls import reverse

    from ..models import RegisteredPlugin
    from ..sdk.enums import AssessmentCategory

    sbom = assessment_run.sbom
    plugin_label = (
        RegisteredPlugin.objects.filter(name=assessment_run.plugin_name).values_list("display_name", flat=True).first()
        or assessment_run.plugin_name
    )
    artifact = f"{sbom.name} {sbom.version}" if sbom.version else sbom.name

    if assessment_run.category == AssessmentCategory.SECURITY.value:
        title = "Vulnerability scan failed"
        message = (
            f"{plugin_label} could not scan {artifact}. "
            "Its vulnerability results were not updated, so new vulnerabilities may be missing. "
            "Open the SBOM to see the error."
        )
        action_label = "View SBOM"
    else:
        title = "Assessment failed"
        message = (
            f"{plugin_label} could not check {artifact}, so no new result was recorded. "
            "Open the artifact to see the error."
        )
        action_label = "View artifact"

    return {
        "title": title,
        "message": message,
        "action_label": action_label,
        "action_url": reverse("core:component_item", args=[sbom.component_id, "sboms", sbom.id]),
    }


def _create_pending_assessment_run(
    sbom_id: str,
    plugin_name: str,
    run_reason: RunReason,
    triggered_by_user: User | None,
    triggered_by_token: AccessToken | None,
    registered: Any = None,
) -> str | None:
    """Eagerly create an ``AssessmentRun`` in PENDING state.

    Called for a re-run and by ``enqueue_assessment``. While the run waits for
    a worker, the row is what the page shows, what keeps the next request or
    scheduled scan from asking for the same work again, and what the stranded
    sweep sends again if the message is lost.

    Returns the new run's ID on success so ``run_assessment_task`` can
    reuse the row via ``_existing_run_id`` instead of creating a fresh
    one. Callers that already hold the plugin's registry row pass it to skip
    the lookup. Returns ``None`` when the plugin isn't registered or eager
    creation fails: the task layer falls back to lazy creation in that
    case, so enqueueing is never blocked on the row.
    """
    from ..models import AssessmentRun, RegisteredPlugin
    from ..sdk.enums import RunStatus

    if registered is None:
        registered = RegisteredPlugin.objects.only("name", "version", "category").filter(name=plugin_name).first()
    if registered is None:
        logger.warning(f"[PLUGIN] Cannot eagerly create pending run — plugin '{plugin_name}' is not registered")
        return None

    try:
        # Its own savepoint: an upload writes these rows in the transaction that stores the SBOM.
        with transaction.atomic():
            run = AssessmentRun.objects.create(
                sbom_id=sbom_id,
                plugin_name=registered.name,
                plugin_version=registered.version,
                # Config hash is recomputed when the worker actually runs the
                # plugin (using the merged config), so leave it empty here.
                plugin_config_hash="",
                category=registered.category,
                run_reason=run_reason.value,
                status=RunStatus.PENDING.value,
                triggered_by_user=triggered_by_user,
                triggered_by_token=triggered_by_token,
            )
    except Exception as exc:
        logger.warning(f"[PLUGIN] Failed to eagerly create pending run for {plugin_name} on SBOM {sbom_id}: {exc}")
        return None

    return str(run.id)


@dataclass
class _Batch:
    """What the assessments queued together for one SBOM share."""

    sbom: Any = None
    registered: dict[str, Any] = field(default_factory=dict)
    announced: bool = False
    broker_down: bool = False


def _runs_on(registered: Any, sbom: Any) -> bool:
    """Whether the plugin would assess this artifact at all. One that cannot be asked runs, and reports why."""
    try:
        metadata = load_plugin_class(registered.plugin_class_path)().get_metadata()
    except Exception:
        return True
    return plugin_applies_to(metadata, sbom.bom_type, sbom.has_crypto_assets)


def enqueue_assessment(
    sbom_id: str,
    plugin_name: str,
    run_reason: RunReason,
    config: dict[str, Any] | None = None,
    triggered_by_user: User | None = None,
    triggered_by_token: AccessToken | None = None,
    delay_ms: int | None = None,
    release_id: str | None = None,
    _batch: _Batch | None = None,
) -> bool:
    """Enqueue an assessment to be run asynchronously.

    This is the primary interface for triggering assessments. It serializes
    the arguments and sends the task to the Dramatiq queue. It refuses a plugin
    the workspace's billing plan does not include or that does not assess this kind of
    artifact, and returns whether it accepted the request. Inside a transaction, the send
    still waits for the commit.

    The task dispatch is wrapped in transaction.on_commit() to ensure that
    the SBOM and any related data are visible to the worker when the task
    runs. If called outside a transaction, the task is sent immediately.

    An ``AssessmentRun`` row is created in PENDING state immediately and its ID
    is threaded through to the task. So a request that was accepted is never
    lost: a message that could not be sent is sent by the stranded sweep, and
    the row keeps the same work from being asked for twice while it waits.

    Args:
        sbom_id: The SBOM's primary key.
        plugin_name: The plugin identifier to run.
        run_reason: Why this assessment is being triggered.
        config: Optional configuration overrides for the plugin.
        triggered_by_user: Optional user who triggered a manual run.
        triggered_by_token: Optional API token used to trigger the run.
        delay_ms: Optional delay in milliseconds before the task runs.
            Useful for plugins that depend on external systems (e.g., attestation
            plugins that need to wait for GitHub to process attestations).
        release_id: Optional ID of the triggering Release. Passed as an
            informational hint via SBOMContext.release_id (not persisted on
            AssessmentRun — releases use the M2M populated at completion).
        _batch: Internal, shared by the assessments queued for one upload.

    Example:
        >>> from sbomify.apps.plugins.tasks import enqueue_assessment
        >>> from sbomify.apps.plugins.sdk import RunReason
        >>> enqueue_assessment(
        ...     sbom_id="abc123",
        ...     plugin_name="checksum",
        ...     run_reason=RunReason.ON_UPLOAD,
        ... )
    """
    # Every path that starts a run comes through here, so this is where the plan
    # decides. Checking only when a workspace enables a plugin let a workspace that
    # later left the plan keep running it.
    from sbomify.apps.sboms.models import SBOM

    from ..models import RegisteredPlugin

    batch = _batch or _Batch()
    sbom = batch.sbom or SBOM.objects.select_related("component__team").filter(id=sbom_id).first()
    if sbom is None:
        logger.info(f"[PLUGIN] Skipped {plugin_name}: SBOM {sbom_id} not found")
        return False
    batch.sbom = sbom
    if plugin_plan_requirement(plugin_name) is not None and not team_has_plugin_access(
        sbom.component.team, plugin_name
    ):
        logger.info(f"[PLUGIN] Skipped {plugin_name} for SBOM {sbom_id}: the workspace's plan does not include it")
        return False
    registered = batch.registered.get(plugin_name) or RegisteredPlugin.objects.filter(name=plugin_name).first()
    if registered is not None and not _runs_on(registered, sbom):
        logger.debug(f"[PLUGIN] Skipped {plugin_name} for SBOM {sbom_id}: it does not assess {sbom.bom_type} artifacts")
        return False
    workspace_key = sbom.component.team.key

    # Capture values at call time for the closure, as on_commit callbacks execute after this function returns
    task_sbom_id = sbom_id
    task_plugin_name = plugin_name
    task_run_reason = run_reason.value
    task_config = config
    task_user_id = triggered_by_user.id if triggered_by_user else None
    task_token_id = str(triggered_by_token.id) if triggered_by_token else None
    task_delay_ms = delay_ms
    task_release_id = release_id

    task_existing_run_id = _create_pending_assessment_run(
        sbom_id=sbom_id,
        plugin_name=plugin_name,
        run_reason=run_reason,
        triggered_by_user=triggered_by_user,
        triggered_by_token=triggered_by_token,
        registered=registered,
    )
    # Pages do not show a background refresh until it has a result, and one message
    # repaints everything they show about an SBOM.
    if task_existing_run_id and not batch.announced and task_run_reason not in BACKGROUND_REFRESHES:
        batch.announced = True
        announce_assessment_started(
            sbom_id, plugin_name, component_id=str(sbom.component_id), workspace_key=workspace_key
        )

    def _send_or_leave_to_the_sweep() -> None:
        """Send the task, or leave a run that cannot be sent for the next stranded sweep."""
        from ..models import AssessmentRun
        from ..stranded import STRANDED_AFTER

        # Each attempt waits for the broker, and the upload that asked waits with it.
        if not batch.broker_down:
            try:
                _send_task()
                return
            except Exception:
                batch.broker_down = True
                if run_reason is RunReason.SCHEDULED_REFRESH:
                    # The scan of every workspace stops here, and the next one asks for the rest.
                    raise
                logger.warning(f"[PLUGIN] Could not send {task_plugin_name} for SBOM {task_sbom_id}", exc_info=True)
        if task_existing_run_id is None:
            return
        try:
            AssessmentRun.objects.filter(id=task_existing_run_id, status=RunStatus.PENDING.value).update(
                retry_at=timezone.now() - STRANDED_AFTER
            )
        except DatabaseError:
            # Then it is an hour old before the sweep takes it.
            logger.warning(f"[PLUGIN] Could not mark run {task_existing_run_id} as unsent", exc_info=True)

    def _send_task() -> None:
        """Send the assessment task to the queue."""
        assessment_actor(task_run_reason).send_with_options(
            args=(),
            kwargs={
                "sbom_id": task_sbom_id,
                "plugin_name": task_plugin_name,
                "run_reason": task_run_reason,
                "config": task_config,
                "triggered_by_user_id": task_user_id,
                "triggered_by_token_id": task_token_id,
                "release_id": task_release_id,
                "_retry_later_count": 0,
                "_existing_run_id": task_existing_run_id,
            },
            delay=task_delay_ms,
        )
        delay_info = f", delay={task_delay_ms}ms" if task_delay_ms else ""
        logger.info(
            f"[PLUGIN] Enqueued assessment for SBOM {task_sbom_id} with plugin {task_plugin_name} "
            f"(reason: {task_run_reason}{delay_info}, run: {task_existing_run_id})"
        )

    # Defer task dispatch until after transaction commits to ensure SBOM is visible to workers.
    # If called outside a transaction (autocommit mode), the callback runs immediately.
    transaction.on_commit(_send_or_leave_to_the_sweep)

    from sbomify.apps.core.posthog_service import capture

    def _capture_scan_initiated() -> None:
        capture(
            workspace_key or "system",
            "vulnerability_scan:initiated",
            {"sbom_id": task_sbom_id, "plugin": task_plugin_name, "reason": task_run_reason},
            groups={"workspace": workspace_key} if workspace_key else None,
        )

    # Like vulnerability_scan:completed, a scheduled refresh is not counted.
    if run_reason != RunReason.SCHEDULED_REFRESH:
        transaction.on_commit(_capture_scan_initiated)
    return True


# Delay for attestation plugins in milliseconds (2 minutes)
# This allows time for external systems (e.g., GitHub) to process attestations
# before we attempt to verify them.
ATTESTATION_DELAY_MS = 120_000


def _reconcile_findings(sbom_id: str) -> None:
    """Re-align the SBOM's finding rows after a release change; a failure here never fails the task."""
    from sbomify.apps.vulnerability_scanning.findings import reconcile_sbom_findings

    try:
        reconcile_sbom_findings(sbom_id)
    except Exception:
        logger.warning("[TASK_release_runs] Could not reconcile finding rows for SBOM %s", sbom_id, exc_info=True)


def _scan_if_newly_tracked(sbom_id: str, release: Any) -> None:
    """Scan an SBOM Dependency Track skipped as not monitored, now that a release ships it.

    An upload queues the scan, and the uploader attaches the SBOM to its release
    in a later call. If a newer SBOM arrives in between, the scan finds this one
    unmonitored and records a skip. Attaching the release starts no scan of its
    own, so the SBOM would wait for the next scheduled scan, where one runs. A
    run newer than the skip, even one still in flight, means that scan has
    already been asked for.
    """
    from sbomify.apps.core.services.release_lifecycle import tracked_sboms
    from sbomify.apps.sboms.models import SBOM

    from ..models import AssessmentRun, TeamPluginSettings

    plugin_name = "dependency-track"
    team_id = release.product.team_id
    latest = AssessmentRun.objects.filter(sbom_id=sbom_id, plugin_name=plugin_name).order_by("-created_at")[:1]
    skipped = AssessmentRun.objects.filter(
        id__in=latest.values("id"),
        result_skipped=True,
        result__findings__contains=[{"id": "dependency-track:not-tracked"}],
    )
    if not skipped.exists() or not tracked_sboms(SBOM.objects.filter(pk=sbom_id), team_id=team_id).exists():
        return

    settings = TeamPluginSettings.objects.filter(team_id=team_id).first()
    enqueue_assessment(
        sbom_id=sbom_id,
        plugin_name=plugin_name,
        run_reason=RunReason.ON_RELEASE_ASSOCIATION,
        config=(settings.get_plugin_config(plugin_name) if settings else None) or None,
        release_id=str(release.pk),
    )


@dramatiq.actor(
    queue_name="plugins",
    max_retries=3,
    time_limit=120000,  # 2 minutes — lightweight M2M update + optional DT tag PATCH
    store_results=True,
)
@retry(
    retry=retry_if_exception_type((OperationalError, DatabaseError)),
    wait=wait_exponential(multiplier=1, min=1, max=10),
    stop=stop_after_delay(60),
    before_sleep=before_sleep_log(logger, logging.WARNING),
)
def attach_release_to_runs_task(sbom_id: str, release_id: str) -> dict[str, Any]:
    """Attach a newly-created release to existing AssessmentRuns for the SBOM.

    Called by the ReleaseArtifact post_save signal handler. Finds the most
    recent completed run per plugin for the given SBOM and adds the release
    to each run's ``releases`` M2M. It also calls each continuous plugin's
    ``sync_release_tags`` hook, so one that keeps release-scoped state outside
    sbomify can update it. No built-in plugin overrides the hook today.

    Race (Option A): if no completed run exists yet (the upload-triggered
    scan is still running), this task is a no-op. The orchestrator's
    run-completion step reads the current ReleaseArtifact set and will
    include the just-created row naturally.

    Args:
        sbom_id: The SBOM primary key.
        release_id: The Release primary key to attach.

    Returns:
        {"attached_runs": N, "synced_plugins": [...]}
    """
    connection.ensure_connection()

    from sbomify.apps.core.models import Release

    from ..models import AssessmentRun, AssessmentRunRelease
    from ..sdk.enums import RunStatus

    try:
        release = Release.objects.select_related("product").get(pk=release_id)
    except Release.DoesNotExist:
        logger.debug(
            "[TASK_attach_release] Release %s no longer exists, skipping attach for SBOM %s",
            release_id,
            sbom_id,
        )
        return {"attached_runs": 0, "synced_plugins": []}

    # One run per plugin — latest completed-or-failed wins per plugin_name.
    # Including FAILED runs ensures the M2M is populated even when the last
    # scan failed (e.g. DT server unreachable). Without this, a release
    # added after a failed scan would never get its tags synced until the
    # next successful cron re-scan. Tag sync only runs for COMPLETED runs
    # (see the sync_hook guard below).
    # Prefer COMPLETED over FAILED: if both exist for a plugin, use the
    # COMPLETED one (it has valid DT state to sync). Only fall back to
    # FAILED if no COMPLETED run exists (M2M still gets populated so the
    # next cron re-scan picks up the release).
    latest_run_ids_by_plugin: dict[str, str] = {}
    latest_run_statuses: dict[str, str] = {}
    runs_qs = (
        AssessmentRun.objects.filter(
            sbom_id=sbom_id,
            status__in=[RunStatus.COMPLETED.value, RunStatus.FAILED.value],
        )
        .order_by("plugin_name", "-created_at")
        .values("id", "plugin_name", "status")
    )
    seen_plugins: set[str] = set()
    for row in runs_qs:
        pname = row["plugin_name"]
        if pname in seen_plugins:
            # Already found a run for this plugin; only replace if the
            # existing pick was FAILED and this one is COMPLETED (prefer
            # COMPLETED for tag sync).
            if latest_run_statuses.get(pname) == RunStatus.FAILED.value and row["status"] == RunStatus.COMPLETED.value:
                latest_run_ids_by_plugin[pname] = str(row["id"])
                latest_run_statuses[pname] = row["status"]
            continue
        seen_plugins.add(pname)
        latest_run_ids_by_plugin[pname] = str(row["id"])
        latest_run_statuses[pname] = row["status"]

    if not latest_run_ids_by_plugin:
        logger.debug(
            "[TASK_attach_release] No completed/failed runs for SBOM %s yet; "
            "the in-flight scan will pick up release %s at completion",
            sbom_id,
            release_id,
        )
        return {"attached_runs": 0, "synced_plugins": []}

    # Bulk-create the M2M rows (idempotent via unique_together).
    # ignore_conflicts=True means rows that already exist are skipped silently.
    # Note: bulk_create with ignore_conflicts returns input list regardless of
    # how many were actually inserted, so we count before/after to get the
    # real number of new associations.
    new_associations = [
        AssessmentRunRelease(assessment_run_id=run_id, release_id=release_id)
        for run_id in latest_run_ids_by_plugin.values()
    ]
    with transaction.atomic():
        AssessmentRunRelease.objects.bulk_create(new_associations, ignore_conflicts=True)
    _reconcile_findings(sbom_id)

    # Continuous plugins maintain release-scoped downstream state (e.g. DT
    # project version tags). Ask them to re-sync after the M2M update, but
    # ONLY for COMPLETED runs — failed runs have no DT project version to
    # tag (the upload never succeeded). The M2M row is still attached so
    # that the next successful scan picks up the release at completion.
    synced: list[str] = []
    for plugin_name, run_id in latest_run_ids_by_plugin.items():
        if latest_run_statuses.get(plugin_name) != RunStatus.COMPLETED.value:
            continue
        try:
            plugin = _load_plugin_by_name(plugin_name)
        except Exception:
            logger.debug(
                "[TASK_attach_release] Plugin %s not loadable, skipping tag sync",
                plugin_name,
            )
            continue
        if plugin.get_metadata().scan_mode == ScanMode.CONTINUOUS:
            try:
                plugin.sync_release_tags(sbom_id=sbom_id, run_id=run_id, release=release)
                synced.append(plugin_name)
            except Exception:
                logger.warning(
                    "[TASK_attach_release] Plugin %s sync_release_tags raised for SBOM %s, "
                    "release %s — M2M row is still attached",
                    plugin_name,
                    sbom_id,
                    release_id,
                    exc_info=True,
                )

    _scan_if_newly_tracked(sbom_id, release)

    logger.info(
        "[TASK_attach_release] Attached release %s to %d run(s) for SBOM %s, synced plugins: %s",
        release_id,
        len(new_associations),
        sbom_id,
        synced,
    )
    return {"attached_runs": len(new_associations), "synced_plugins": synced}


@dramatiq.actor(
    queue_name="plugins",
    max_retries=3,
    time_limit=120000,
    store_results=True,
)
@retry(
    retry=retry_if_exception_type((OperationalError, DatabaseError)),
    wait=wait_exponential(multiplier=1, min=1, max=10),
    stop=stop_after_delay(60),
    before_sleep=before_sleep_log(logger, logging.WARNING),
)
def detach_release_from_runs_task(sbom_id: str, release_id: str) -> dict[str, Any]:
    """Detach a removed release from AssessmentRuns for an SBOM (Stage 5 Issue A).

    Called by the ReleaseArtifact post_delete signal handler. Removes the
    release from every AssessmentRun M2M for the SBOM and calls each
    continuous plugin's ``sync_release_tags`` hook with the canonical set
    (minus the just-removed release). It re-reads the full set, as the attach
    path does. No built-in plugin overrides the hook today.

    An SBOM can be back in the release before this runs, and the attach that
    put it back may have run already. Then there is nothing left to detach.

    Args:
        sbom_id: The SBOM primary key.
        release_id: The Release primary key whose association was removed.

    Returns:
        {"detached_runs": N, "synced_plugins": [...]}
    """
    connection.ensure_connection()

    from sbomify.apps.core.models import Release, ReleaseArtifact

    from ..models import AssessmentRun, AssessmentRunRelease
    from ..sdk.enums import RunStatus

    if ReleaseArtifact.objects.filter(sbom_id=sbom_id, release_id=release_id).exists():
        return {"detached_runs": 0, "synced_plugins": []}

    # Remove the M2M rows for this (sbom, release) pair across all runs.
    # Note: if the Release itself was deleted, the M2M rows are already
    # gone via CASCADE, so this delete is a no-op in that case.
    with transaction.atomic():
        detached_count, _ = AssessmentRunRelease.objects.filter(
            assessment_run__sbom_id=sbom_id,
            release_id=release_id,
        ).delete()
    _reconcile_findings(sbom_id)

    if detached_count == 0:
        logger.debug(
            "[TASK_detach_release] No M2M rows to detach for SBOM %s, release %s (already removed or never attached)",
            sbom_id,
            release_id,
        )

    # Find completed runs for this SBOM (one per plugin) whose tag state may
    # now be stale, and ask their plugins to re-sync from the updated M2M.
    latest_run_ids_by_plugin: dict[str, str] = {}
    runs_qs = (
        AssessmentRun.objects.filter(sbom_id=sbom_id, status=RunStatus.COMPLETED.value)
        .order_by("plugin_name", "-created_at")
        .values("id", "plugin_name")
    )
    seen_plugins: set[str] = set()
    for row in runs_qs:
        if row["plugin_name"] in seen_plugins:
            continue
        seen_plugins.add(row["plugin_name"])
        latest_run_ids_by_plugin[row["plugin_name"]] = str(row["id"])

    if not latest_run_ids_by_plugin:
        return {"detached_runs": detached_count, "synced_plugins": []}

    # Resolve a Release object to pass to sync_release_tags. If the release
    # was deleted outright (not just removed from this SBOM), pass None —
    # sync_release_tags re-reads the full canonical set from the M2M and
    # doesn't strictly need the triggering release.
    try:
        release_obj = Release.objects.get(pk=release_id)
    except Release.DoesNotExist:
        release_obj = None  # Release was deleted; canonical set is still valid

    synced: list[str] = []
    for plugin_name, run_id in latest_run_ids_by_plugin.items():
        try:
            plugin = _load_plugin_by_name(plugin_name)
        except Exception:
            logger.debug(
                "[TASK_detach_release] Plugin %s not loadable, skipping tag sync",
                plugin_name,
            )
            continue
        if plugin.get_metadata().scan_mode == ScanMode.CONTINUOUS:
            try:
                plugin.sync_release_tags(sbom_id=sbom_id, run_id=run_id, release=release_obj)
                synced.append(plugin_name)
            except Exception:
                logger.warning(
                    "[TASK_detach_release] Plugin %s sync_release_tags raised for SBOM %s, "
                    "release %s — M2M row is still detached",
                    plugin_name,
                    sbom_id,
                    release_id,
                    exc_info=True,
                )

    logger.info(
        "[TASK_detach_release] Detached release %s from %d M2M row(s) for SBOM %s, synced plugins: %s",
        release_id,
        detached_count,
        sbom_id,
        synced,
    )
    return {"detached_runs": detached_count, "synced_plugins": synced}


def _load_plugin_by_name(plugin_name: str) -> Any:
    """Instantiate a plugin by name from the registry.

    Used by attach/detach tasks to inspect metadata and call lifecycle hooks.
    Returns an instance with default config. Raises on any load failure.
    """
    from ..models import RegisteredPlugin

    plugin_record = RegisteredPlugin.objects.get(name=plugin_name)
    module_path, class_name = plugin_record.plugin_class_path.rsplit(".", 1)
    import importlib

    module = importlib.import_module(module_path)
    plugin_class = getattr(module, class_name)
    return plugin_class()


def enqueue_assessments_for_sbom(
    sbom_id: str,
    team_id: str,
    run_reason: RunReason,
    *,
    release_id: str | None = None,
    only_categories: set[str] | None = None,
    triggered_by_user: User | None = None,
    triggered_by_token: AccessToken | None = None,
) -> list[str]:
    """Enqueue all enabled assessments for an SBOM.

    Looks up the team's plugin settings and enqueues tasks for each enabled plugin,
    optionally filtered by category. Tasks are deferred via on_commit so the SBOM
    is visible to workers. Attestation plugins are delayed by ATTESTATION_DELAY_MS
    to give external systems (e.g., GitHub) time to process them.

    Args:
        sbom_id: The SBOM's primary key.
        team_id: The team's primary key.
        run_reason: Why assessments are being triggered.
        release_id: Optional ID of the triggering Release. Passed as an
            informational hint via SBOMContext.release_id. None means "not
            release-scoped" (upload, cron, manual).
        only_categories: Optional set of AssessmentCategory values (as strings)
            to restrict enqueueing. None means run all enabled plugins.
            See sbomify/sbomify#873 and #881.
        triggered_by_user: Optional user who triggered the assessments.
        triggered_by_token: Optional API token used to trigger the assessments.

    Returns:
        List of plugin names that were enqueued.
    """
    from ..models import RegisteredPlugin, TeamPluginSettings
    from ..sdk.enums import AssessmentCategory

    # Get team settings
    try:
        settings = TeamPluginSettings.objects.get(team_id=int(team_id))
        enabled_plugins = settings.enabled_plugins or []
    except TeamPluginSettings.DoesNotExist:
        # No settings configured, no plugins to run
        logger.debug(f"[PLUGIN] No settings for team {team_id}, skipping assessments")
        return []

    # Filter to only enabled plugins in the registry and get their categories
    available_plugins = {
        p.name: p
        for p in RegisteredPlugin.objects.filter(
            is_enabled=True,
            name__in=enabled_plugins,
        )
    }

    enqueued = []
    batch = _Batch(registered=available_plugins)
    for plugin_name in enabled_plugins:
        if plugin_name not in available_plugins:
            logger.warning(f"[PLUGIN] Plugin '{plugin_name}' enabled for team {team_id} but not available in registry")
            continue

        plugin_category = available_plugins[plugin_name].category

        # Filter by category when only_categories is specified
        if only_categories is not None and plugin_category not in only_categories:
            continue

        # Get plugin-specific config if any
        plugin_config = settings.get_plugin_config(plugin_name)

        # Apply delay for attestation plugins to allow external systems to process
        delay_ms = ATTESTATION_DELAY_MS if plugin_category == AssessmentCategory.ATTESTATION.value else None

        queued = enqueue_assessment(
            sbom_id=sbom_id,
            plugin_name=plugin_name,
            run_reason=run_reason,
            config=plugin_config or None,
            triggered_by_user=triggered_by_user,
            triggered_by_token=triggered_by_token,
            delay_ms=delay_ms,
            release_id=release_id,
            _batch=batch,
        )
        if queued:
            enqueued.append(plugin_name)

    logger.info(f"[PLUGIN] Enqueued {len(enqueued)} assessments for SBOM {sbom_id}: {enqueued}")

    return enqueued


@dramatiq.actor(
    queue_name="plugins",
    max_retries=1,
    time_limit=600000,  # 10 minutes for large teams
    store_results=True,
)
@retry(
    retry=retry_if_exception_type((OperationalError, DatabaseError)),
    wait=wait_exponential(multiplier=1, min=1, max=10),
    stop=stop_after_delay(60),
    before_sleep=before_sleep_log(logger, logging.WARNING),
)
def enqueue_assessments_for_existing_sboms_task(
    team_id: str,
    enabled_plugins: list[str],
    plugin_configs: dict[str, Any] | None = None,
    cutoff_hours: int = BACKFILL_CUTOFF_HOURS,
) -> dict[str, Any]:
    """Background task to enqueue assessments for existing SBOMs when plugins are enabled.

    This task runs in a worker process, not the web server, so it won't block
    HTTP requests. It handles the bulk work of:
    1. Querying SBOMs within the cutoff period
    2. Checking which SBOMs already have assessment runs
    3. Enqueueing individual assessment tasks for SBOMs that need them

    Args:
        team_id: The team's primary key.
        enabled_plugins: List of plugin names that are enabled.
        plugin_configs: Optional plugin-specific configuration overrides.
        cutoff_hours: Only assess SBOMs created within this many hours (default: 24).

    Returns:
        Dictionary with task results:
        - team_id: The team ID that was processed
        - sboms_found: Number of SBOMs found within the cutoff period
        - assessments_enqueued: Total number of assessment tasks enqueued
        - plugins_processed: List of plugins that were processed
    """
    # Imports inside function to avoid circular imports at module load time
    from sbomify.apps.sboms.models import SBOM, Component
    from sbomify.apps.teams.models import Workspace

    from ..models import AssessmentRun, RegisteredPlugin
    from ..sdk.enums import AssessmentCategory

    logger.info(
        f"[TASK_bulk_enqueue] Starting bulk assessment enqueuing for team {team_id}. "
        f"Plugins: {enabled_plugins}, cutoff: {cutoff_hours}h"
    )

    # Ensure database connection is fresh
    connection.ensure_connection()

    try:
        # Look up the team
        try:
            team = Workspace.objects.get(id=team_id)
        except Workspace.DoesNotExist:
            logger.error(f"[TASK_bulk_enqueue] Team {team_id} not found")
            return {
                "team_id": team_id,
                "error": "Team not found",
                "sboms_found": 0,
                "assessments_enqueued": 0,
                "plugins_processed": [],
            }

        # Calculate cutoff time
        cutoff_time = timezone.now() - timedelta(hours=cutoff_hours)

        # Query SBOMs within the cutoff period
        sboms = list(
            SBOM.objects.filter(
                component__team=team,
                component__component_type=Component.ComponentType.BOM,
                # CBOMs are first-class assessment targets (the crypto plugins
                # declare supported_bom_types=["cbom", "sbom"]); enabling a
                # plugin must backfill them too. Plugins that don't support a
                # bom_type skip at dispatch.
                bom_type__in=[SBOM.BomType.SBOM, SBOM.BomType.CBOM],
                created_at__gte=cutoff_time,
            )
            .exclude(sbom_filename="")
            .select_related("component")
        )
        sbom_ids = [sbom.id for sbom in sboms]

        logger.info(
            f"[TASK_bulk_enqueue] Found {len(sboms)} SBOMs for team {team.key} created within last {cutoff_hours} hours"
        )

        if not sbom_ids:
            logger.debug(f"[TASK_bulk_enqueue] No recent SBOMs found for team {team.key}")
            return {
                "team_id": team_id,
                "sboms_found": 0,
                "assessments_enqueued": 0,
                "plugins_processed": enabled_plugins,
            }

        # Fetch all existing assessment runs for these SBOMs and enabled plugins
        existing_runs = {
            (run["sbom_id"], run["plugin_name"])
            for run in AssessmentRun.objects.filter(
                sbom_id__in=sbom_ids,
                plugin_name__in=enabled_plugins,
            ).values("sbom_id", "plugin_name")
        }

        # Get plugin categories for filtering and delay calculation
        available_plugins: dict[str, _PluginInfo] = {
            p.name: {"category": p.category}
            for p in RegisteredPlugin.objects.filter(
                is_enabled=True,
                name__in=enabled_plugins,
            )
        }

        plugin_configs = plugin_configs or {}
        enqueued_count = 0

        for sbom in sboms:
            # Check which enabled plugins don't have runs for this SBOM
            plugins_needing_runs = [
                plugin
                for plugin in enabled_plugins
                if (sbom.id, plugin) not in existing_runs and plugin in available_plugins
            ]

            if not plugins_needing_runs:
                continue

            # Enqueue assessments for plugins that need runs
            for plugin_name in plugins_needing_runs:
                plugin_info = available_plugins.get(plugin_name)

                plugin_category = plugin_info["category"] if plugin_info else None

                # The backfill skips security category plugins (e.g., dependency-track,
                # osv) because vulnerability scanners need release context and are
                # handled by the scheduled cron tasks. Compliance/attestation plugins
                # are deterministic on SBOM bytes and safe to backfill immediately.
                if plugin_category == AssessmentCategory.SECURITY.value:
                    continue

                plugin_config = plugin_configs.get(plugin_name)

                # Apply delay for attestation plugins
                delay_ms = ATTESTATION_DELAY_MS if plugin_category == AssessmentCategory.ATTESTATION.value else None

                enqueue_assessment(
                    sbom_id=str(sbom.id),
                    plugin_name=plugin_name,
                    run_reason=RunReason.CONFIG_CHANGE,
                    config=plugin_config,
                    delay_ms=delay_ms,
                )
                enqueued_count += 1

        logger.info(
            f"[TASK_bulk_enqueue] Completed for team {team.key}: "
            f"enqueued {enqueued_count} assessments across {len(sboms)} SBOMs"
        )

        return {
            "team_id": team_id,
            "sboms_found": len(sboms),
            "assessments_enqueued": enqueued_count,
            "plugins_processed": enabled_plugins,
        }

    except Exception as e:
        logger.exception(f"[TASK_bulk_enqueue] Unexpected error for team {team_id}: {e}")
        # Raised so that it is retried: an SBOM that already has a run is skipped.
        raise


# --- Scheduled security plugin scanning tasks ---
# Scan-once-per-SBOM cron scans with plugin- and plan-based cadences:
# - OSV community teams: weekly (Sundays at 2 AM)
# - OSV business/enterprise teams: daily (at 2 AM)
# - DT business/enterprise teams: hourly
# Each SBOM is scanned at most once per skip window, regardless of how many
# releases it is linked to. Release tracking uses the AssessmentRun.releases M2M.


def _is_community_team(team: Any) -> bool:
    """Check if team is on Community plan (or no plan)."""
    return not team.billing_plan or team.billing_plan == "community"


def _is_paid_team(team: Any) -> bool:
    """Check if team is on a paid plan (Business or Enterprise)."""
    return team.billing_plan in ("business", "enterprise")


def _run_scheduled_security_scans(*, task_name: str, **sweep: Any) -> dict[str, Any]:
    """Run one scheduled sweep, unless the same one is already running.

    Two schedulers can run side by side during a deploy, and each starts every
    sweep. A sweep reads what was scanned recently once, before it queues
    anything, so two at a time would each queue every SBOM.
    """
    from sbomify.apps.vulnerability_scanning.services.dt_release_tree import try_lock

    with try_lock(f"scheduled-scans:{task_name}") as alone:
        if not alone:
            logger.info(f"[TASK_{task_name}] Skipped, the same sweep is already running")
            return {"status": "skipped", "error": "the same sweep is already running"}
        return _queue_scheduled_scans(task_name=task_name, **sweep)


def _queue_scheduled_scans(
    plugin_name: str,
    plan_filter: Callable[..., bool],
    skip_hours: int,
    task_name: str,
    only_cyclonedx: bool = False,
    workspace_key: str | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Generic helper for scheduled security plugin scans (scan-once-per-SBOM).

    Iterates unique SBOMs (with at least one ReleaseArtifact) for teams with the
    plugin enabled and matching the billing-plan filter. Enqueues one assessment
    per SBOM unless a recent AssessmentRun exists within the skip window. Release
    tracking is handled by the AssessmentRun.releases M2M at scan completion.

    Args:
        plugin_name: Registered plugin slug (e.g. "osv", "dependency-track").
        plan_filter: Callable(team) -> bool selecting teams for this cadence.
        skip_hours: Skip SBOMs scanned within this many hours. Shorter than the time
            between two sweeps by more than a scan waits in the queue: it counts from
            when the scan began, so one that is due at the next sweep is not skipped.
        task_name: Short label used in log messages.
        only_cyclonedx: If True, restrict to CycloneDX SBOMs (required for DT).
        workspace_key: Only this workspace.
        dry_run: Count what would be enqueued; enqueue nothing.

    Returns:
        Dictionary with scan statistics.
    """
    from sbomify.apps.sboms.models import SBOM

    from ..models import AssessmentRun, TeamPluginSettings

    logger.info(f"[TASK_{task_name}] Starting {plugin_name} scan")
    connection.ensure_connection()

    stats: dict[str, Any] = {
        "status": "completed",
        "plugin_name": plugin_name,
        "teams_scanned": 0,
        "sboms_found": 0,
        "assessments_enqueued": 0,
        "skipped_recent": 0,
        # Counted apart from skipped_recent rather than folded into it. The two
        # mean different things to whoever reads the logs: "recent" is the
        # cadence working as designed, while a backoff hold says a scanner has
        # been failing this artifact repeatedly. A rising number here is the
        # signal that something upstream is wrong, and it is invisible if it is
        # summed with the ordinary skips.
        "skipped_failure_backoff": 0,
    }

    try:
        # Find teams with this plugin enabled, filtered by billing plan.
        team_configs: dict[int, dict[str, Any]] = {}
        team_settings = TeamPluginSettings.objects.select_related("team")
        if workspace_key:
            team_settings = team_settings.filter(team__key=workspace_key)
        for settings_obj in team_settings:
            if not settings_obj.is_plugin_enabled(plugin_name):
                continue
            if not plan_filter(settings_obj.team):
                continue
            team_configs[settings_obj.team_id] = settings_obj.get_plugin_config(plugin_name) or {}

        if not team_configs:
            logger.info(f"[TASK_{task_name}] No teams with {plugin_name} enabled")
            return stats

        team_ids = set(team_configs.keys())
        stats["teams_scanned"] = len(team_ids)

        # Recent-run dedup: unique sbom_ids already scanned by this plugin
        # within the skip window. Scan-once-per-SBOM model — we no longer
        # dedup per (sbom, release) pair because one scan covers all the
        # SBOM's current releases via the AssessmentRun.releases M2M.
        now = timezone.now()
        cutoff = now - timedelta(hours=skip_hours)
        recent_sbom_ids: set[str] = set(
            AssessmentRun.objects.filter(
                # A scan that is waiting for a worker, at work or waiting out its
                # retries is in flight however long ago it was asked for. Without
                # this a backlog older than the window is queued once more by every
                # sweep. The stranded sweep keeps such a run from standing for good.
                # Both branches stay on the (status, created_at) index.
                Q(created_at__gte=cutoff) | Q(status__in=["pending", "running"]),
                plugin_name=plugin_name,
                status__in=["completed", "running", "pending"],
                sbom__component__team_id__in=team_ids,
            ).values_list("sbom_id", flat=True)
        )

        # An SBOM the scanner has declared itself incapable of reading will get
        # the same answer on the next sweep, so the ordinary skip window is the
        # wrong clock for it: at skip_hours=1 that is a full re-upload every
        # hour, rejected every hour, for as long as the artifact exists.
        #
        # Backed off rather than blocked, because the capability gap closes on
        # its own — Dependency Track gains CycloneDX 1.7 in a later release, and
        # the SBOM becomes scannable with no change here and no operator action.
        # A day is short enough that a server upgrade is picked up promptly and
        # long enough that the retry cost stops mattering.
        incapable_cutoff = now - timedelta(hours=UNSUPPORTED_INPUT_SKIP_HOURS)
        if incapable_cutoff < cutoff:
            recent_sbom_ids.update(_backed_off_sbom_ids(plugin_name, team_ids, incapable_cutoff))

        # Stream eligible SBOMs directly. The scans cover what sbomify tracks:
        # each component's newest SBOM of a format, and every SBOM a release it
        # still monitors ships, or one such a release links to. The same set
        # Dependency-Track keeps active, so the two cannot drift apart.
        from sbomify.apps.core.services.release_lifecycle import tracked_sboms

        sbom_qs = (
            tracked_sboms(
                SBOM.objects.filter(component__team_id__in=team_ids)
                # A row with no stored artifact can never be assessed; failed runs
                # do not count as recent, so without this it re-fails every sweep.
                .exclude(sbom_filename="")
            )
            .values("id", "component__team_id", "format")
            .distinct()
        )

        if only_cyclonedx:
            sbom_qs = sbom_qs.filter(format="cyclonedx")

        # The failure backoff is applied per batch rather than precomputed over
        # the whole table, and only to what has already survived the skip window
        # above. That ordering is the point: the SBOMs reaching it are the ones
        # this sweep would otherwise enqueue, which on a healthy fleet is a
        # small fraction of the rows an up-front sweep would have read. Asking
        # about them by name is also what lets the query be one indexed probe
        # per SBOM instead of a scan over everyone's history.
        for sbom_batch in batched(sbom_qs.iterator(chunk_size=500), 500):
            stats["sboms_found"] += len(sbom_batch)

            candidates = [row for row in sbom_batch if str(row["id"]) not in recent_sbom_ids]
            stats["skipped_recent"] += len(sbom_batch) - len(candidates)
            if not candidates:
                continue

            # A run that failed does not fill the skip window above, so without
            # this an SBOM that fails every time is re-enqueued every time. One
            # failure still retries on the next tick; a streak backs off. Only
            # ever removes candidates, so no cadence gets shorter than today's.
            backed_off = _failure_backed_off_sbom_ids(plugin_name, [str(row["id"]) for row in candidates], now)

            for sbom_row in candidates:
                sbom_id_str = str(sbom_row["id"])

                if sbom_id_str in backed_off:
                    stats["skipped_failure_backoff"] += 1
                    continue

                if dry_run:
                    stats["assessments_enqueued"] += 1
                    continue

                team_id = sbom_row["component__team_id"]
                plugin_config = team_configs.get(team_id) or None

                enqueue_assessment(
                    sbom_id=sbom_id_str,
                    plugin_name=plugin_name,
                    run_reason=RunReason.SCHEDULED_REFRESH,
                    config=plugin_config,
                )
                stats["assessments_enqueued"] += 1

        logger.info(
            "[TASK_%s] Completed%s: %d %s assessments enqueued across %d teams, "
            "%d skipped (recent), %d skipped (failing)",
            task_name,
            " (dry run, none actually enqueued)" if dry_run else "",
            stats["assessments_enqueued"],
            plugin_name,
            stats["teams_scanned"],
            stats["skipped_recent"],
            stats["skipped_failure_backoff"],
        )
        return stats

    except Exception as e:
        logger.exception(f"[TASK_{task_name}] Failed: {e}")
        # Raised so that it is retried: a scan that is already queued is not queued again.
        raise


@cron("0 2 * * Sun")  # type: ignore[untyped-decorator]  # Weekly on Sundays at 2 AM
@dramatiq.actor(
    queue_name="plugins",
    max_retries=2,
    time_limit=3600000,  # 1 hour
    store_results=True,
)
@retry(
    retry=retry_if_exception_type((OperationalError, DatabaseError)),
    wait=wait_exponential(multiplier=1, min=2, max=30),
    stop=stop_after_delay(120),
    before_sleep=before_sleep_log(logger, logging.WARNING),
)
def weekly_osv_scan_task(workspace_key: str | None = None, dry_run: bool = False) -> dict[str, Any]:
    """Weekly OSV vulnerability scan for Community teams.

    Scans eligible SBOMs (with at least one release association) for Community-plan
    teams. Skips SBOMs with an OSV run within 6 days.

    Returns:
        Dictionary with scan statistics.
    """
    return _run_scheduled_security_scans(
        plugin_name="osv",
        plan_filter=_is_community_team,
        skip_hours=144,  # 6 days
        task_name="weekly_osv_scan",
        workspace_key=workspace_key,
        dry_run=dry_run,
    )


@cron("0 2 * * *")  # type: ignore[untyped-decorator]  # Daily at 2 AM
@dramatiq.actor(
    queue_name="plugins",
    max_retries=2,
    time_limit=3600000,  # 1 hour
    store_results=True,
)
@retry(
    retry=retry_if_exception_type((OperationalError, DatabaseError)),
    wait=wait_exponential(multiplier=1, min=2, max=30),
    stop=stop_after_delay(120),
    before_sleep=before_sleep_log(logger, logging.WARNING),
)
def daily_osv_scan_task(workspace_key: str | None = None, dry_run: bool = False) -> dict[str, Any]:
    """Daily OSV vulnerability scan for Business/Enterprise teams.

    Scans eligible SBOMs (with at least one release association) for paid teams.
    Skips SBOMs with an OSV run within 20 hours.

    Returns:
        Dictionary with scan statistics.
    """
    return _run_scheduled_security_scans(
        plugin_name="osv",
        plan_filter=_is_paid_team,
        skip_hours=20,
        task_name="daily_osv_scan",
        workspace_key=workspace_key,
        dry_run=dry_run,
    )


# --- Scheduled Dependency Track scanning task ---


@cron("0 * * * *")  # type: ignore[untyped-decorator]  # Hourly at minute 0
@dramatiq.actor(
    queue_name="plugins",
    max_retries=2,
    time_limit=3600000,  # 1 hour
    store_results=True,
)
@retry(
    retry=retry_if_exception_type((OperationalError, DatabaseError)),
    wait=wait_exponential(multiplier=1, min=2, max=30),
    stop=stop_after_delay(120),
    before_sleep=before_sleep_log(logger, logging.WARNING),
)
def hourly_dt_scan_task(workspace_key: str | None = None, dry_run: bool = False) -> dict[str, Any]:
    """Hourly DT vulnerability scan for Business/Enterprise teams.

    Scans eligible CycloneDX SBOMs (with at least one release association) for paid
    teams with DT enabled. Skips SBOMs with a DT run within 1 hour.

    Returns:
        Dictionary with scan statistics.
    """
    return _run_scheduled_security_scans(
        plugin_name="dependency-track",
        plan_filter=_is_paid_team,
        skip_hours=1,
        task_name="hourly_dt_scan",
        only_cyclonedx=True,
        workspace_key=workspace_key,
        dry_run=dry_run,
    )


@cron("*/20 * * * *")  # type: ignore[untyped-decorator]  # Every 20 minutes
@dramatiq.actor(queue_name="plugins", max_retries=1, time_limit=600000)
def sweep_stranded_runs_task() -> None:
    """Send again, or settle, assessment runs that nothing will come back for.

    A run is written before its work is queued, so a lost message leaves a row
    in PENDING with nothing scheduled against it. overall_status is pending
    while any run is, and the artifact page renders that as "Processing", so
    one such row spins the page forever. Runs often enough that nobody watches
    a spinner for long, and the cutoff inside is well clear of the legitimate
    retry ladder.
    """
    from sbomify.apps.plugins.stranded import sweep_stranded_runs

    logger.info(f"[TASK_sweep_stranded_runs] settled {sweep_stranded_runs()} runs")


@cron("45 3 * * *")  # type: ignore[untyped-decorator]  # Daily, after the retention prune
@dramatiq.actor(queue_name="assessment_retention", max_retries=0, time_limit=4 * 3600 * 1000)
def offload_assessment_results_task() -> None:
    """Move superseded result payloads out of Postgres, findings stored once.

    Nothing ran the sweep before: it was a management command, and with its
    floor at a year it could not have reached the hourly rescans that fill the
    table anyway. It is resumable at any row, so it stops inside its time limit
    and the next night carries on from the oldest row left; a large backlog can
    be cleared faster with ``manage.py offload_assessment_results``.
    """
    from sbomify.apps.plugins.offload import offload_assessment_results

    moved = offload_assessment_results(max_seconds=3.5 * 3600)
    logger.info(f"[TASK_offload_assessment_results] offloaded {moved} results")


@cron("15 3 * * *")  # type: ignore[untyped-decorator]  # Daily, before the other sweeps
@dramatiq.actor(queue_name="assessment_retention", max_retries=1, time_limit=1800000)
def prune_assessment_runs_task() -> None:
    """Apply the assessment-run retention policy.

    plugins_assessment_runs is append-only and grows with every scan, retry and
    scheduled run, which feeds TOAST bloat and the long checkpoints seen on
    staging. See plugins/retention.py for the two rules.
    """
    from sbomify.apps.plugins import result_store, retention
    from sbomify.apps.vulnerability_scanning.findings import delete_orphaned_records, drop_legacy_findings_table

    # A deferred legacy drop can leave foreign keys that block run deletion.
    # Finish it before pruning, or leave retention for the next daily attempt.
    if not drop_legacy_findings_table():
        logger.warning("[TASK_prune_assessment_runs] Skipping retention while the legacy finding table is locked")
        return

    removed = retention.prune_assessment_runs()
    # A pruned run's finding rows go with it, and the records they shared with no
    # other run are left behind.
    records = delete_orphaned_records()
    # Last: an object store that does not answer must not let the table grow. When
    # the prune could not delete its objects, the retry has no rows left to prune
    # and gets here.
    orphans = result_store.delete_orphaned_result_objects()
    shared = result_store.delete_unreferenced_findings_objects()
    logger.info(
        f"[TASK_prune_assessment_runs] removed {removed} runs, {orphans} orphaned result objects, "
        f"{shared} unreferenced shared findings objects, {records} unreferenced finding records"
    )
