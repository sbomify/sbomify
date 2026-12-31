"""API endpoints for the plugins framework."""

import json
from collections.abc import Callable
from itertools import chain
from typing import Any
from uuid import UUID

from django.db import connection, transaction
from django.db.models import Func, JSONField
from django.http import HttpRequest
from ninja import Router
from ninja.decorators import decorate_view
from ninja.security import django_auth
from pydantic import BaseModel
from pydantic import ValidationError as PydanticValidationError

from sbomify.apps.access_tokens.auth import PersonalAccessTokenAuth, optional_auth
from sbomify.apps.access_tokens.throttling import (
    AccessTokenHeavyRateThrottle,
    AccessTokenRateThrottle,
    AnonymousIPRateThrottle,
)
from sbomify.apps.core.authz import can
from sbomify.apps.core.schemas import ErrorCode, ErrorResponse
from sbomify.apps.sboms.models import SBOM
from sbomify.apps.teams.models import Member, Workspace
from sbomify.logging import getLogger

from .latest import latest_run_ids, shown_runs, status_runs
from .models import AssessmentRun, RegisteredPlugin, TeamPluginSettings
from .public_assessment_utils import passing_public_runs, reads_every_result
from .schemas import (
    AssessmentBadgeData,
    AssessmentRunSchema,
    AssessmentStatusSummary,
    SBOMAssessmentsResponse,
)
from .sdk.enums import RunReason, RunStatus
from .services.access import plugin_plan_requirement, plugins_outside_plan, team_has_plugin_access
from .stranded import is_run_in_progress
from .tasks import (
    _create_pending_assessment_run,
    _drop_pending_run,
    announce_assessment_started,
    run_assessment_task,
)

logger = getLogger(__name__)

router = Router(tags=["plugins"])

# How many historical runs ``get_sbom_assessments`` returns when the caller does
# not say. A scheduled scanner writes one run per SBOM per cycle, so an SBOM's
# history is a function of how long it has existed rather than of anything the
# caller asked for: at an hourly cadence the unbounded response grew by 24 runs
# a day, each carrying its own findings array.
#
# Generous rather than tight, because this is a default on a published contract:
# enough that a history panel has something to page through, small enough that
# the response size stops tracking the artifact's age. It is also the ceiling:
# ``history_limit`` can lower it but not raise it, and ``all_runs_total`` tells a
# caller whether there is more.
DEFAULT_HISTORY_LIMIT = 50

# A workspace's settings for a plugin travel in every message that queues a run of it.
MAX_PLUGIN_CONFIG_LENGTH = 10_000


def _readable_sbom(request: HttpRequest, sbom_id: str) -> SBOM | None:
    """Return the SBOM when the caller may read its component (public or authorized), else None."""
    sbom = SBOM.objects.select_related("component").filter(id=sbom_id).first()
    if sbom is None or not can(request, "component:access", sbom.component):
        return None
    return sbom


def _is_run_skipped(run: AssessmentRun) -> bool:
    """Check if an assessment run was skipped by the plugin (not actually scanned).

    Release-per-pair plugins (e.g. Dependency Track) return a skipped result
    when their preconditions aren't met — for example, a cron-triggered DT
    scan on an SBOM with no release association. The run completes (no
    error, no findings) but it shouldn't be counted as "passing" because
    the plugin never actually scanned anything. The plugin signals this
    via ``result.metadata.skipped = True``.
    """
    if not run.result or not isinstance(run.result, dict):
        return False
    metadata = run.result.get("metadata")
    if not isinstance(metadata, dict):
        return False
    return bool(metadata.get("skipped"))


def _is_run_failing(run: AssessmentRun) -> bool:
    """Check if a completed assessment run has issues.

    For security plugins: any vulnerability (total_findings > 0 from by_severity) is a failure.

    For compliance/attestation/other plugins: a run is failing when it has
    explicit failures or errors, OR when it produced *no* positive
    findings (``pass_count == 0`` with warnings only). The latter case
    closes a UI-side mirror of the orchestrator's warnings-only false
    positive: a plugin that emitted only warnings (e.g. the legacy
    github-attestation "no VCS info" warning) was counted as passing
    in the dashboard, despite verifying nothing. The badge now matches
    the dependency-gate verdict — if BSI's ``requires_one_of`` does not
    treat the run as passing, neither does the UI summary.

    Skipped runs are NOT failing — they never scanned, so they produced no
    findings. They're not passing either (see ``_compute_status_summary``).
    """
    if _is_run_skipped(run):
        return False

    if not run.result or not isinstance(run.result, dict):
        return False

    summary = run.result.get("summary")
    if not isinstance(summary, dict):
        return False

    if run.category == "security":
        # An operational scan error (error_count > 0, no by_severity) must not read as a clean
        # pass — the scanner produced no verdict, so the posture is unknown, not good.
        if summary.get("error_count", 0) > 0:
            return True
        by_severity = summary.get("by_severity") or {}
        total_from_severity: int = sum(
            by_severity.get(sev, 0) for sev in ("critical", "high", "medium", "low", "info", "unknown")
        )
        return total_from_severity > 0

    fail_count: int = summary.get("fail_count", 0)
    error_count: int = summary.get("error_count", 0)
    # Legacy summaries (predating ``pass_count`` tracking) lack the key
    # entirely; treat that as the old contract. Modern runs always
    # include the key — present-and-zero is the warnings-only signal.
    pass_count = summary.get("pass_count")
    if pass_count is None:
        return fail_count > 0 or error_count > 0
    return fail_count > 0 or error_count > 0 or pass_count == 0


def _get_plugin_display_names_map(plugin_names: set[str]) -> dict[str, str]:
    """Fetch display names for a set of plugin names in a single query.

    Avoids the N+1 query pattern that would result from looking up each
    run's plugin_name individually during schema conversion. Returns a
    dict mapping plugin_name → display_name.
    """
    if not plugin_names:
        return {}
    return {
        p.name: p.display_name
        for p in RegisteredPlugin.objects.filter(name__in=plugin_names).only("name", "display_name")
    }


def _result_with_kev(
    run: AssessmentRun,
    kev_ids: frozenset[str] | None,
    euvd_ids: frozenset[str] | None = None,
    findings_limit: int | None = None,
) -> Any:
    """A copy of the run's result with the read-time finding flags stamped in.

    Three flags, all derived rather than stored: ``kev`` from the cached CISA
    feed, ``euvd`` from ENISA's exploited list, and ``malicious`` from evidence
    already inside the finding. Deriving them here means every run ever
    recorded carries them without a rescan.

    The stored blob is never mutated. Only the flags are security-only; the
    bound below applies to every category, because a compliance plugin checks
    each component and reports per component, so its list grows with the SBOM
    exactly as a scanner's does.

    The payload is loaded through the result store rather than read off the
    field, because a superseded run's payload may have been demoted to object
    storage. An unreadable one degrades to no payload — the run's status, plugin
    metadata and stored counts still render, the same treatment a result that
    fails schema validation already gets — rather than raising and blanking the
    whole response. A missing payload must never be shown as a run that found
    nothing, which is why the counts on every other surface come from
    ``result_summary`` and not from here.
    """
    from sbomify.apps.plugins.result_store import ResultObjectMissing, load_result

    try:
        result = load_result(run)
    except ResultObjectMissing:
        logger.warning(
            "AssessmentRun %s (plugin %s) has an offloaded result that could not be read; serialising without it",
            run.id,
            run.plugin_name,
        )
        return None
    if not isinstance(result, dict):
        return result
    findings = result.get("findings")

    # Bounded before the stamping below, so a caller that renders a count and one
    # title does not pay KEV lookup, schema validation and JSON serialisation per
    # finding for thousands it will never read.
    # Clamped at zero because the endpoint above takes this as a query parameter
    # from anyone: a negative limit would slice from the end and hand back all
    # but the last finding, which is the response this bound exists to prevent.
    if isinstance(findings, list) and findings_limit is not None:
        limit = max(findings_limit, 0)
        if len(findings) > limit:
            result = {**result, "findings": findings[:limit]}
            findings = result["findings"]

    if run.category != "security" or not isinstance(findings, list):
        return result

    from sbomify.apps.vulnerability_scanning.kev import stamp_exploited
    from sbomify.apps.vulnerability_scanning.malicious import stamp_malicious

    # Both stampers return the list they were given when nothing matched, so the
    # common case allocates nothing and the identity check below reads as "did
    # anything change".
    flagged = stamp_exploited(findings, kev_ids, euvd_ids)
    stamped: list[Any] | None = flagged if flagged is not findings else None

    findings_out, malicious_count = stamp_malicious(stamped if stamped is not None else findings)
    if findings_out is not (stamped if stamped is not None else findings):
        stamped = findings_out

    if stamped is None:
        return result

    # Surfaced on the summary so dashboards and posture cards can split the
    # class out without walking every finding again.
    summary = result.get("summary")
    if malicious_count and isinstance(summary, dict):
        return {**result, "findings": stamped, "summary": {**summary, "malicious_count": malicious_count}}
    return {**result, "findings": stamped}


def _run_to_schema(
    run: AssessmentRun,
    display_names: dict[str, str] | None = None,
    kev_ids: frozenset[str] | None = None,
    euvd_ids: frozenset[str] | None = None,
    findings_limit: int | None = None,
) -> AssessmentRunSchema:
    """Convert an AssessmentRun model to schema.

    Args:
        run: The AssessmentRun to serialize.
        display_names: Optional prefetched map of plugin_name → display_name.
            Callers that serialize multiple runs should prefetch this once
            via ``_get_plugin_display_names_map`` to avoid N+1 queries.
            When None, falls back to a per-call DB lookup for backward
            compatibility with single-run callers.
    """
    if display_names is not None:
        display_name = display_names.get(run.plugin_name)
    else:
        # Fallback: legacy single-run callers
        display_name = None
        try:
            plugin = RegisteredPlugin.objects.only("display_name").get(name=run.plugin_name)
            display_name = plugin.display_name
        except RegisteredPlugin.DoesNotExist:
            pass

    # Populate release_ids from the M2M. Callers that want to avoid an N+1
    # per-run lookup should prefetch ``releases`` on the queryset before
    # calling this function — both batch serialization sites in this module
    # do that via _get_latest_assessment_runs_for_sbom and the API endpoint
    # querysets.
    # Sort in Python (not .order_by) to preserve the prefetch cache
    releases = sorted(run.releases.all(), key=lambda r: r.name)
    release_ids = [str(rel.id) for rel in releases]
    release_names = [rel.name for rel in releases]

    fields: dict[str, Any] = {
        "id": str(run.id),
        "sbom_id": str(run.sbom_id),
        "release_ids": release_ids,
        "release_names": release_names,
        "plugin_name": run.plugin_name,
        "plugin_version": run.plugin_version,
        "plugin_display_name": display_name,
        "category": run.category,
        "run_reason": run.run_reason,
        "status": run.status,
        "started_at": run.started_at,
        "completed_at": run.completed_at,
        "error_message": run.error_message or None,
        "result": _result_with_kev(run, kev_ids, euvd_ids, findings_limit),
        "created_at": run.created_at,
    }
    try:
        return AssessmentRunSchema(**fields)
    except PydanticValidationError as e:
        # A result blob that predates (or drifted from) the current schema must
        # not fail the whole response — every batch caller serializes many runs,
        # so one bad row would blank the assessments for the entire SBOM.
        # Degrade this run to result=None; its status/plugin metadata still show.
        # Only the result payload gets this treatment: a validation failure on
        # any other field is a real bug and must surface, not be blamed on the
        # blob and re-raised from the second construction with a confusing trace.
        # ``loc`` can be present-but-empty (model-level errors), so guard with
        # ``or`` rather than a dict default before indexing.
        if not all((err.get("loc") or (None,))[0] == "result" for err in e.errors()):
            raise
        logger.warning(
            "AssessmentRun %s (plugin %s) has a result that fails schema validation; serializing without it",
            run.id,
            run.plugin_name,
        )
        fields["result"] = None
        return AssessmentRunSchema(**fields)


def _compute_status_summary(runs: list[AssessmentRun]) -> AssessmentStatusSummary:
    """Compute status summary from a list of runs.

    Skipped runs (see ``_is_run_skipped``) are tracked in their own count
    and do NOT inflate ``passing_count``. This prevents misleading "all
    green" reporting when a plugin like Dependency Track was triggered but
    didn't actually scan (e.g., SBOM had no release association).
    """
    if not runs:
        return AssessmentStatusSummary(overall_status="no_assessments")

    passing = 0
    failing = 0
    pending = 0
    in_progress = 0
    skipped = 0

    for run in runs:
        if run.status == RunStatus.COMPLETED.value:
            if _is_run_skipped(run):
                skipped += 1
            elif _is_run_failing(run):
                failing += 1
            else:
                passing += 1
        elif run.status == RunStatus.PENDING.value:
            pending += 1
        elif run.status == RunStatus.RUNNING.value:
            in_progress += 1
        elif run.status == RunStatus.FAILED.value:
            failing += 1

    # Determine overall status. Skipped is a neutral state — it does not
    # drive the overall_status field by itself; only pass/fail/pending do.
    if in_progress > 0:
        overall_status = "in_progress"
    elif pending > 0:
        overall_status = "pending"
    elif failing > 0:
        overall_status = "has_failures"
    elif passing > 0:
        overall_status = "all_pass"
    elif skipped > 0:
        # Only skipped runs — no real pass/fail signal. Treat as
        # "no assessments ran" from the user's perspective.
        overall_status = "no_assessments"
    else:
        overall_status = "no_assessments"

    return AssessmentStatusSummary(
        overall_status=overall_status,
        total_assessments=len(runs),
        passing_count=passing,
        failing_count=failing,
        pending_count=pending,
        in_progress_count=in_progress,
        skipped_count=skipped,
    )


class _ResultWithoutFindings(Func):
    """``result`` minus its findings array, cut by Postgres in one pass over the blob.

    Only an object can lose a key: ``jsonb - text`` raises on a scalar, which
    would fail the whole request over one malformed row. Any other shape comes
    back NULL, and the serializer degrades that run on its own.
    """

    template = "CASE WHEN jsonb_typeof(%(expressions)s) = 'object' THEN (%(expressions)s - 'findings'::text) END"
    output_field = JSONField()


def _history_runs(run_ids: list[UUID]) -> list[AssessmentRun]:
    """The runs for ``run_ids``, in that order, each holding its result without findings."""
    by_id = {
        run.id: run
        for run in AssessmentRun.objects.filter(id__in=run_ids)
        .defer("result")
        .annotate(envelope=_ResultWithoutFindings("result"))
        .prefetch_related("releases")
    }
    runs: list[AssessmentRun] = [by_id[run_id] for run_id in run_ids if run_id in by_id]
    from sbomify.apps.plugins.result_store import ResultObjectMissing, get_result_without_findings

    for run in runs:
        envelope = getattr(run, "envelope", None)
        if envelope is None and run.result_object_key:
            # A moved run's column is empty, so its envelope is the stored
            # payload's. Cut here like the inline ones: left as None, the
            # serializer would load the payload again, findings and all.
            try:
                envelope = get_result_without_findings(run.result_object_key)
            except ResultObjectMissing:
                envelope = None
        run.result = {**envelope, "findings": []} if isinstance(envelope, dict) else None
    return runs


def _public_assessments(sbom_id: str, history_limit: int) -> SBOMAssessmentsResponse:
    """What the public page shows of an SBOM's assessments, in the shape of the full answer."""
    runs = _history_runs([run.id for run in passing_public_runs([sbom_id])])
    runs.sort(key=lambda run: run.created_at, reverse=True)
    display_names = _get_plugin_display_names_map({run.plugin_name for run in runs})
    shown = []
    for run in runs:
        metadata = (run.result or {}).get("metadata")
        if isinstance(metadata, dict):
            # The rest of it is the plugin's own notes on the run, which the page leaves out.
            shown_metadata = {key: value for key, value in metadata.items() if key.startswith("standard_")}
            run.result = {**(run.result or {}), "metadata": shown_metadata}
        # A run that passed on a later attempt can still hold the error of an earlier one.
        run.error_message = ""
        # The page names no releases here, and one can belong to a private product.
        shown.append(_run_to_schema(run, display_names).model_copy(update={"release_ids": [], "release_names": []}))
    return SBOMAssessmentsResponse(
        sbom_id=sbom_id,
        status_summary=_compute_status_summary(runs),
        latest_runs=shown,
        # No older runs: a pass beside a missing latest one would say that the latest failed.
        all_runs=shown[:history_limit],
        all_runs_total=len(shown),
    )


@router.get("/assessments/{sbom_id}", response=SBOMAssessmentsResponse, auth=None)
@decorate_view(optional_auth)
def get_sbom_assessments(
    request: HttpRequest,
    sbom_id: str,
    *,
    findings_limit: int | None = None,
    include_history: bool = True,
    history_limit: int = DEFAULT_HISTORY_LIMIT,
) -> SBOMAssessmentsResponse:
    """Get assessment runs for an SBOM: the latest per plugin, plus recent history.

    Every run and its findings go to those who may read the component's results: its
    workspace, the CI token of a publisher the component trusts, and for a gated
    component the guests it approved. On a public component
    everyone else gets what its public page shows: the latest run of each check that
    passed, without its findings, and nothing about vulnerability scans. The status
    summary then covers those runs only.

    Three knobs, because the unbounded version of this response made the server
    de-TOAST an SBOM's entire scan history, and a scheduled scanner writes a run
    per SBOM per cycle, so that history grows for as long as the artifact exists.

    ``findings_limit`` bounds the findings carried per run. The artifact page's
    card shows counts from ``result.summary`` and exactly one title, and the
    findings list behind it reached 31 MB on a four-thousand-finding scan, which
    is a 504 at the gateway before the page is ever written.

    ``include_history`` drops ``all_runs``. Every finding was otherwise stamped,
    validated and serialized twice, once for the latest run per plugin and again
    for the same run inside the history, and the artifact page reads only the
    former.

    ``history_limit`` bounds how many runs ``all_runs`` carries, up to
    ``DEFAULT_HISTORY_LIMIT`` whatever the caller asks for. This is the one
    that makes the response size a function of the request rather than of how
    long the SBOM has existed. ``all_runs_total`` reports the true count so a
    caller can see that it was truncated.

    Only the latest runs carry their findings. A history row carries the run's
    status and its result without the findings array, which is what grows with
    the SBOM, so ``history_limit`` bounds the response's size as well as its
    length. The newest run per plugin is found on its own, so it shows even when
    it falls outside the history window: deriving it from the truncated history
    would hide a plugin whose last run predates the newest ``history_limit`` runs.
    """
    # Only expose results for an SBOM whose component the caller may read (public, or an
    # authorized member/token). Otherwise return the empty "no assessments" shape so neither
    # the findings nor the SBOM's existence leak.
    sbom = _readable_sbom(request, sbom_id)
    if sbom is None:
        return SBOMAssessmentsResponse(
            sbom_id=sbom_id,
            status_summary=AssessmentStatusSummary(overall_status="no_assessments"),
            latest_runs=[],
            all_runs=[],
            all_runs_total=0,
        )

    history_limit = min(max(history_limit, 0), DEFAULT_HISTORY_LIMIT)
    if not reads_every_result(request, sbom.component):
        return _public_assessments(sbom_id, history_limit if include_history else 0)

    # The newest run per plugin comes from latest_run_ids, an index probe per
    # plugin, so a plugin whose last run predates the history window is still
    # found. The window is one bounded query over ids, with the same ``-id``
    # tie-break for runs written in one transaction, which share a timestamp.
    runs = shown_runs().filter(sbom_id=sbom_id)
    latest_ids: list[UUID] = latest_run_ids(shown_runs(), [sbom_id])
    history_ids: list[UUID] = (
        list(runs.order_by("-created_at", "-id").values_list("id", flat=True)[:history_limit])
        if include_history
        else []
    )

    latest_runs = list(
        AssessmentRun.objects.filter(id__in=latest_ids).prefetch_related("releases").order_by("-created_at", "-id")
    )
    history_runs = _history_runs(history_ids)

    # Compute status summary from latest runs only
    status_summary = _compute_status_summary(latest_runs)

    # Prefetch display names for all plugin_names present in this response
    # in a single query so serialization stays O(n) without per-run lookups.
    display_names = _get_plugin_display_names_map({run.plugin_name for run in chain(latest_runs, history_runs)})

    from sbomify.apps.vulnerability_scanning.euvd import euvd_ids_for_serialization
    from sbomify.apps.vulnerability_scanning.kev import kev_ids_for_serialization

    # Catalogue lookups exist to stamp the findings being serialised, and only
    # the latest runs carry findings.
    has_security = any(run.category == "security" for run in latest_runs)
    kev_ids = kev_ids_for_serialization() if has_security else frozenset()
    euvd_ids = euvd_ids_for_serialization() if has_security else frozenset()

    return SBOMAssessmentsResponse(
        sbom_id=sbom_id,
        status_summary=status_summary,
        latest_runs=[_run_to_schema(run, display_names, kev_ids, euvd_ids, findings_limit) for run in latest_runs],
        all_runs=[_run_to_schema(run, display_names, kev_ids, euvd_ids, findings_limit) for run in history_runs],
        all_runs_total=runs.count(),
    )


@router.get("/assessments/{sbom_id}/badge", response=AssessmentBadgeData, auth=None)
@decorate_view(optional_auth)
def get_sbom_assessment_badge(request: HttpRequest, sbom_id: str) -> AssessmentBadgeData:
    """Get minimal assessment data for badge display.

    Returns only what's needed for the assessment badge component. It covers the
    same runs for the same readers as ``get_sbom_assessments``.
    """
    sbom = _readable_sbom(request, sbom_id)
    if sbom is None:
        empty = _compute_status_summary([])
        return AssessmentBadgeData(
            sbom_id=sbom_id,
            overall_status=empty.overall_status,
            total_assessments=0,
            passing_count=0,
            failing_count=0,
            pending_count=0,
            skipped_count=0,
            plugins=[],
        )
    # The latest run per plugin_name, without its findings: the status helpers
    # read only its summary and metadata.
    if reads_every_result(request, sbom.component):
        latest_runs = status_runs(latest_run_ids(shown_runs(), [sbom_id]), "-created_at")
    else:
        latest_runs = passing_public_runs([sbom_id])
    status_summary = _compute_status_summary(latest_runs)

    # Prefetch display names once — avoids N+1 in the per-plugin loop below.
    display_names = _get_plugin_display_names_map({run.plugin_name for run in latest_runs})

    # Build per-plugin summary
    plugins: list[dict[str, Any]] = []
    for run in latest_runs:
        display_name = display_names.get(run.plugin_name, run.plugin_name)

        # Determine plugin status. "skipped" is its own status (distinct
        # from "pass") so frontends can render a neutral badge for runs
        # that completed without actually scanning (e.g., DT with no
        # release association).
        if run.status == RunStatus.COMPLETED.value:
            result = run.result or {}
            summary = result.get("summary", {})
            if _is_run_skipped(run):
                plugin_status = "skipped"
                findings_count = 0
            elif _is_run_failing(run):
                plugin_status = "fail"
                findings_count = summary.get("total_findings", 0)
            else:
                plugin_status = "pass"
                findings_count = summary.get("total_findings", 0)
        elif run.status in (RunStatus.PENDING.value, RunStatus.RUNNING.value):
            plugin_status = "pending"
            findings_count = 0
        else:
            plugin_status = "error"
            findings_count = 0

        plugins.append(
            {
                "name": run.plugin_name,
                "display_name": display_name,
                "status": plugin_status,
                "findings_count": findings_count,
                "fail_count": (run.result or {}).get("summary", {}).get("fail_count", 0),
            }
        )

    return AssessmentBadgeData(
        sbom_id=sbom_id,
        overall_status=status_summary.overall_status,
        total_assessments=status_summary.total_assessments,
        passing_count=status_summary.passing_count,
        failing_count=status_summary.failing_count,
        pending_count=status_summary.pending_count,
        skipped_count=status_summary.skipped_count,
        plugins=plugins,
    )


@router.get("/registered", response=list[dict[str, Any]])
def get_registered_plugins(request: HttpRequest) -> list[dict[str, Any]]:
    """Get all registered and enabled plugins."""
    plugins = RegisteredPlugin.objects.filter(is_enabled=True)
    return [
        {
            "name": p.name,
            "display_name": p.display_name,
            "description": p.description,
            "category": p.category,
            "version": p.version,
            "is_beta": p.is_beta,
        }
        for p in plugins
    ]


# Team Plugin Settings API


class TeamPluginSettingsResponse(BaseModel):
    """Response schema for team plugin settings."""

    team_key: str
    enabled_plugins: list[str]
    plugin_configs: dict[str, Any]
    available_plugins: list[dict[str, Any]]
    # The handler has always returned this and the schema never declared it, so
    # it went undocumented while the settings page read it straight off the
    # dict. It says which plugins the workspace may enable at all, which is
    # exactly what an API caller needs before it tries.
    team_plan: str


class UpdateTeamPluginSettingsResponse(BaseModel):
    """What a workspace's plugin list looks like after an update."""

    message: str
    enabled_plugins: list[str]
    plugin_configs: dict[str, Any]


class UpdateTeamPluginSettingsRequest(BaseModel):
    """Request schema for updating team plugin settings."""

    enabled_plugins: list[str]
    plugin_configs: dict[str, Any] | None = None


_supported_bom_types_cache: dict[str, tuple[str, ...]] = {}


def _plugin_supported_bom_types(plugin_class_path: str) -> tuple[str, ...]:
    """BOM types a plugin declares in its metadata, for the artifact-type badges.

    Resolves through the orchestrator's loader so the badge and dispatch can
    never disagree. Falls back to ("sbom",) when the class cannot be loaded so
    a stale registry row never breaks the settings page — but only successful
    resolutions are cached, so a transient import failure does not pin the
    fallback for the process lifetime.
    """
    cached = _supported_bom_types_cache.get(plugin_class_path)
    if cached is not None:
        return cached
    from .orchestrator import load_plugin_class

    try:
        supported = load_plugin_class(plugin_class_path)().get_metadata().supported_bom_types
        result = tuple(supported) if supported else ("sbom",)
    except Exception:
        return ("sbom",)
    _supported_bom_types_cache[plugin_class_path] = result
    return result


def _resolve_dt_servers(team: Workspace | None = None) -> list[dict[str, Any]]:
    """Resolve available Dependency Track servers for select field.

    Only Enterprise teams can select a specific server.
    Business/Community teams use the default shared pool (no choices shown).
    """
    if team is None:
        return []

    plan_key = (team.billing_plan or "").strip().lower()
    if plan_key != "enterprise":
        return []

    from sbomify.apps.vulnerability_scanning.services import dt_servers_open_to

    return [
        {"value": str(s.id), "label": s.name or f"Server {s.id}"}
        for s in dt_servers_open_to(team).order_by("priority", "name")
    ]


CHOICE_RESOLVERS: dict[str, Callable[..., list[dict[str, Any]]]] = {
    "dt_servers": _resolve_dt_servers,
}


def _resolve_config_schema(schema: list[dict[str, Any]], team: Workspace | None = None) -> list[dict[str, Any]]:
    """Resolve dynamic choices in a config schema.

    Replaces `choices_source` keys with resolved `choices` lists, and leaves out the
    fields marked `hidden`, which a workspace may set but no page offers.

    Args:
        schema: List of field definitions from RegisteredPlugin.config_schema.
        team: The team to resolve choices for (used for plan-based filtering).

    Returns:
        Schema with dynamic choices resolved.
    """
    resolved = []
    for field in schema:
        if field.get("hidden"):
            continue
        field = {**field}  # shallow copy
        if field.get("choices_source"):
            resolver = CHOICE_RESOLVERS.get(field["choices_source"])
            if resolver:
                field["choices"] = resolver(team=team)
            del field["choices_source"]
        resolved.append(field)
    return resolved


def _token_may_manage_plugins(request: HttpRequest, team: Workspace) -> bool:
    """Whether a token caller's scope reaches this workspace's plugin settings.

    The Member check in both handlers is the authority on *who* may change
    them, and it is enough for the settings page, which posts a session. A token
    carries a second, narrower question: its owner may well be an admin, and the
    token may still be scoped to reads or to another workspace. ``can`` answers
    that, and is a no-op for a session because there is no token record on the
    request to narrow against.
    """
    if getattr(request, "access_token_record", None) is None:
        return True
    return bool(can(request, "workspace:manage", team))


@router.get(
    "/workspaces/{team_key}/settings",
    response={200: TeamPluginSettingsResponse, 403: ErrorResponse, 404: ErrorResponse},
    auth=(PersonalAccessTokenAuth(), django_auth),
    throttle=[AccessTokenRateThrottle(), AnonymousIPRateThrottle()],
)
def get_team_plugin_settings(request: HttpRequest, team_key: str) -> tuple[int, dict[str, Any]]:
    """Get plugin settings for a team.

    Returns a tuple of (status_code, data).
    """
    try:
        team = Workspace.objects.get(key=team_key)
    except Workspace.DoesNotExist:
        return 404, {"detail": "Team not found"}

    # Authorize against the URL team (see update_team_plugin_settings) rather than trusting the
    # caller's session-scoped guard.
    if not request.user.is_authenticated:
        return 403, {"detail": "You don't have permission to view this workspace's plugins"}
    if not Member.objects.filter(user=request.user, team=team, role__in=("owner", "admin")).exists():
        return 403, {"detail": "You don't have permission to view this workspace's plugins"}
    if not _token_may_manage_plugins(request, team):
        return 403, {"detail": "You don't have permission to view this workspace's plugins"}

    # Get or create team plugin settings
    settings, _ = TeamPluginSettings.objects.get_or_create(team=team)

    # Get all available plugins with plan availability info
    available_plugins = []
    for p in RegisteredPlugin.objects.filter(is_enabled=True):
        has_access = team_has_plugin_access(team, p.name)
        required_feature = plugin_plan_requirement(p.name)

        available_plugins.append(
            {
                "name": p.name,
                "display_name": p.display_name,
                "description": p.description,
                "category": p.category,
                "version": p.version,
                "default_config": p.default_config,
                "is_beta": p.is_beta,
                "supported_bom_types": list(_plugin_supported_bom_types(p.plugin_class_path)),
                "has_access": has_access,
                "requires_upgrade": required_feature is not None and not has_access,
                "required_plan": "Business" if required_feature else None,
                "config_schema": _resolve_config_schema(p.config_schema or [], team=team),
            }
        )

    # Sort: eligible plugins first, then ineligible (by display name within each group)
    available_plugins.sort(key=lambda p: (p["requires_upgrade"], p["display_name"]))

    return 200, {
        "team_key": team_key,
        "enabled_plugins": settings.enabled_plugins or [],
        "plugin_configs": settings.plugin_configs or {},
        "available_plugins": available_plugins,
        "team_plan": team.billing_plan or "community",
    }


@router.put(
    "/workspaces/{team_key}/settings",
    response={
        200: UpdateTeamPluginSettingsResponse,
        400: ErrorResponse,
        403: ErrorResponse,
        404: ErrorResponse,
    },
    auth=(PersonalAccessTokenAuth(), django_auth),
    throttle=[AccessTokenRateThrottle(), AnonymousIPRateThrottle()],
)
def update_team_plugin_settings(
    request: HttpRequest, team_key: str, payload: UpdateTeamPluginSettingsRequest
) -> tuple[int, dict[str, Any]]:
    """Update plugin settings for a team.

    Returns a tuple of (status_code, data).
    """
    try:
        team = Workspace.objects.get(key=team_key)
    except Workspace.DoesNotExist:
        return 404, {"detail": "Team not found"}

    # Authorize against the URL team. The calling view's TeamRoleRequiredMixin only checks the
    # actor's role in their SESSION workspace, so without this an owner/admin of workspace A
    # could rewrite an unrelated workspace B's plugin settings (cross-workspace IDOR).
    if not request.user.is_authenticated:
        return 403, {"detail": "You don't have permission to manage this workspace's plugins"}
    if not Member.objects.filter(user=request.user, team=team, role__in=("owner", "admin")).exists():
        return 403, {"detail": "You don't have permission to manage this workspace's plugins"}
    if not _token_may_manage_plugins(request, team):
        return 403, {"detail": "You don't have permission to manage this workspace's plugins"}

    # Validate that all enabled plugins are registered and enabled
    available_plugins = set(RegisteredPlugin.objects.filter(is_enabled=True).values_list("name", flat=True))
    invalid_plugins = set(payload.enabled_plugins) - available_plugins
    if invalid_plugins:
        return 400, {"detail": f"Invalid plugins: {', '.join(invalid_plugins)}"}

    # Validate that team has access to all enabled plugins based on billing plan
    inaccessible_plugins = [plugin for plugin in payload.enabled_plugins if not team_has_plugin_access(team, plugin)]
    if inaccessible_plugins:
        return 403, {
            "detail": f"Your plan does not include access to: {', '.join(inaccessible_plugins)}. "
            "Please upgrade to enable these plugins."
        }

    # Keep only what each plugin lets a workspace set. The response shows what was kept.
    plugin_configs: dict[str, dict[str, Any]] | None = None
    if payload.plugin_configs is not None:
        plugin_configs = {
            plugin.name: plugin.workspace_config(payload.plugin_configs[plugin.name])
            for plugin in RegisteredPlugin.objects.filter(name__in=payload.plugin_configs)
        }
        plan_key = (team.billing_plan or "").strip().lower()
        if plan_key != "enterprise":
            # Non-enterprise teams cannot select a specific DT server
            plugin_configs.get("dependency-track", {}).pop("dt_server_id", None)
        for name, config in plugin_configs.items():
            if len(json.dumps(config)) > MAX_PLUGIN_CONFIG_LENGTH:
                return 400, {"detail": f"The settings for {name} are too long."}

    # Get or create team plugin settings
    settings, _ = TeamPluginSettings.objects.get_or_create(team=team)

    # Update settings. The payload replaces only the plugins the caller could have
    # spoken for: a plugin the plan excludes cannot be in it (the check above refuses
    # it), and on the settings page it renders as a *disabled* checkbox, which submits
    # nothing at all. Assigning the payload wholesale therefore deleted those entries
    # on any save — including one made for an unrelated reason, reported as a success.
    # Carrying them over keeps the record of what the workspace asked for, so it takes
    # effect again on upgrade. Nothing runs them meanwhile: every path that starts a
    # run checks the plan (``enqueue_assessment``, the re-run endpoint), and anything
    # asking "what runs" filters through ``plugins_within_plan``.
    retained = plugins_outside_plan(team, settings.enabled_plugins or [])
    # Named once each: an upload queues a run per entry.
    settings.enabled_plugins = list(dict.fromkeys(payload.enabled_plugins)) + retained
    if plugin_configs is not None:
        settings.plugin_configs = plugin_configs
    settings.save()

    return 200, {
        "message": "Plugin settings updated successfully",
        "enabled_plugins": settings.enabled_plugins,
        "plugin_configs": settings.plugin_configs,
    }


class AssessmentRerunResponse(BaseModel):
    """Acknowledgment that a re-run was accepted onto the queue."""

    sbom_id: str
    plugin_name: str
    status: str


@router.post(
    "/assessments/{sbom_id}/{plugin_name}/rerun",
    response={
        202: AssessmentRerunResponse,
        400: ErrorResponse,
        403: ErrorResponse,
        404: ErrorResponse,
        409: ErrorResponse,
    },
    auth=(PersonalAccessTokenAuth(), django_auth),
    # A re-run enqueues a scan, so it carries the heavy limit as well as the
    # global ones. Passing a per-op throttle replaces the global list, hence
    # all three: the per-IP one is what counts a signed-in browser.
    throttle=[AccessTokenRateThrottle(), AccessTokenHeavyRateThrottle(), AnonymousIPRateThrottle()],
)
def rerun_assessment(request: HttpRequest, sbom_id: str, plugin_name: str) -> tuple[int, Any]:
    """Queue a fresh run of one plugin against one SBOM.

    The manual path existed on every layer but the top: ``RunReason.MANUAL``,
    ``AssessmentRun.triggered_by_user`` and the task's ``triggered_by_user_id``
    were all in place with nothing able to call them, so recovering from a
    misconfigured plugin or an outage meant re-uploading the SBOM.
    """
    sbom = SBOM.objects.select_related("component__team").filter(id=sbom_id).first()
    if sbom is None:
        return 404, {"detail": "SBOM not found", "error_code": ErrorCode.NOT_FOUND}

    # Re-running writes a new run against the component, so it needs the same
    # tier as managing it. A read-only member cannot spend the queue.
    if not can(request, "component:manage", sbom.component):
        return 403, {"detail": "Forbidden", "error_code": ErrorCode.FORBIDDEN}

    registered = RegisteredPlugin.objects.filter(name=plugin_name).only("name", "display_name", "is_enabled").first()
    if registered is None:
        return 404, {"detail": f"Plugin '{plugin_name}' is not registered", "error_code": ErrorCode.NOT_FOUND}
    if not registered.is_enabled:
        return 400, {"detail": f"Plugin '{plugin_name}' is disabled", "error_code": ErrorCode.BAD_REQUEST}

    # A plugin the workspace has not enabled must not be reachable by URL: the
    # orchestrator would happily run it, and the result would appear on a card
    # the workspace expects to be empty.
    #
    # A missing settings row means "nothing enabled", not "everything allowed".
    # That is what the rest of the codebase already does: the task layer returns
    # [] on DoesNotExist ("no plugins to run") and the signal path treats an
    # empty list as having opted out. Reading it the other way here would let a
    # re-run start the one thing no other path would.
    settings = TeamPluginSettings.objects.filter(team_id=sbom.component.team_id).first()
    if settings is None or not settings.is_plugin_enabled(plugin_name):
        return 400, {
            "detail": f"Plugin '{plugin_name}' is not enabled for this workspace",
            "error_code": ErrorCode.BAD_REQUEST,
        }

    # A downgrade leaves the plugin in the enabled list, so the plan is checked
    # here too, by the same rule that decides what the settings page offers.
    if not team_has_plugin_access(sbom.component.team, plugin_name):
        return 403, {
            "detail": f"Your plan does not include {registered.display_name or plugin_name}.",
            "error_code": ErrorCode.FORBIDDEN,
        }

    user = getattr(request, "user", None)
    if user is not None and not user.is_authenticated:
        user = None
    with transaction.atomic():
        # Two requests at once must not both find nothing in progress.
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", [f"assessment-rerun:{sbom.id}:{plugin_name}"]
            )
        if is_run_in_progress(sbom.id, plugin_name):
            return 409, {
                "detail": "This assessment is already queued or running. Wait for it to finish, then run it again.",
                "error_code": ErrorCode.CONFLICT,
            }
        # The row is what the next request finds, and it shows the run as pending on the page.
        run_id = _create_pending_assessment_run(sbom.id, plugin_name, RunReason.MANUAL, user, None)
        announce_assessment_started(
            sbom.id, plugin_name, component_id=str(sbom.component_id), workspace_key=sbom.component.team.key
        )
    try:
        run_assessment_task.send(
            sbom_id=sbom.id,
            plugin_name=plugin_name,
            run_reason=RunReason.MANUAL.value,
            # The workspace's settings for the plugin, as the upload and the
            # scheduled scans pass them. Without them a Dependency Track re-run
            # ignores the server the workspace pinned and picks one from the pool.
            config=settings.get_plugin_config(plugin_name) or None,
            triggered_by_user_id=user.id if user is not None else None,
            _existing_run_id=run_id,
        )
    except Exception:
        # Nothing will work on the row, and it would refuse every re-run until it is swept.
        _drop_pending_run(run_id, sbom.id, plugin_name)
        raise

    logger.info(f"[RERUN] Queued {plugin_name} for SBOM {sbom.id}")
    return 202, {"sbom_id": sbom.id, "plugin_name": plugin_name, "status": "queued"}
