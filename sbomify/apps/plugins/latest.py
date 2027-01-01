"""The newest run per (SBOM, plugin), without reading the run history.

Every page that shows a scan result asks this, and an SBOM rescanned hourly
carries up to 720 runs per plugin inside the retention window. ``DISTINCT ON``
answered it by sorting every run the SBOMs ever had to keep one per pair; on a
million-run table that took 333 ms for 65 SBOMs and 1.4 s for 1,300. One
``LIMIT 1`` probe per pair on the ``(sbom, plugin_name, -created_at)`` index
takes 1.4 ms and 27 ms.
"""

from __future__ import annotations

from typing import Any

from django.db.models import OuterRef, QuerySet, Subquery

from sbomify.apps.plugins.sdk.enums import RunReason, RunStatus

#: Refreshes of a result that nobody asked for. The result stands until a new one is there.
BACKGROUND_REFRESHES = (RunReason.SCHEDULED_REFRESH.value, RunReason.DEPENDENCY_CHANGED.value)


def shown_runs() -> QuerySet[Any]:
    """The runs a page shows: all but a refresh nobody asked for that has not settled.

    Taken as the newest run, such a refresh would put a spinner over the result
    it renews, every hour for a Dependency Track scan.
    """
    from sbomify.apps.plugins.models import AssessmentRun

    return AssessmentRun.objects.exclude(
        run_reason__in=BACKGROUND_REFRESHES,
        status__in=(RunStatus.PENDING.value, RunStatus.RUNNING.value),
    )


def latest_run_ids(runs: QuerySet[Any], sbom_ids: Any) -> list[Any]:
    """Ids of the newest of ``runs`` per (SBOM, plugin), grouped by SBOM, plugins in name order.

    ``runs`` carries the caller's filters, such as category and status, and
    ``sbom_ids`` is any iterable or queryset of SBOM ids. Ties on
    ``created_at`` go to the higher id.

    The plugin names come from the registry, so the runs of a plugin removed
    from it no longer count: they describe a check the platform stopped running.
    """
    from sbomify.apps.plugins.models import RegisteredPlugin
    from sbomify.apps.sboms.models import SBOM

    newest = runs.order_by("-created_at", "-id").values("id")
    probes = {
        f"run_{index}": Subquery(newest.filter(sbom_id=OuterRef("pk"), plugin_name=name)[:1])
        for index, name in enumerate(RegisteredPlugin.objects.order_by("name").values_list("name", flat=True))
    }
    if not probes:
        return []
    rows = SBOM.objects.filter(pk__in=sbom_ids).order_by("pk").annotate(**probes).values_list(*probes)
    return [run_id for row in rows for run_id in row if run_id is not None]


def release_run_ids(runs: QuerySet[Any], sbom_ids: Any, release_id: Any) -> tuple[list[Any], set[Any]]:
    """The runs a release reads for its SBOMs, and which of them cover the release itself.

    Two releases can share an SBOM yet each hold a live run of one scanner, because a
    run is annotated with its own releases' VEX. The newest run overall may then carry
    another release's suppressions, so a release reads the newest run that covers it,
    and falls back to the newest run for a scanner none of whose runs name it. Without
    a release this is :func:`latest_run_ids` and the second set is empty.

    The list, its Triage dialog and its fix prompt all select runs here, so an action
    never reads another scan than the row it was opened from.
    """
    from sbomify.apps.plugins.models import AssessmentRun

    sbom_ids = list(sbom_ids)
    latest_ids = latest_run_ids(runs, sbom_ids)
    if not release_id:
        return latest_ids, set()
    covering = set(latest_run_ids(runs.filter(releases=release_id), sbom_ids))
    candidates = list(
        AssessmentRun.objects.filter(id__in=[*latest_ids, *covering])
        .order_by("sbom_id", "plugin_name")
        .values_list("id", "sbom_id", "plugin_name")
    )
    covered = {(sbom_id, plugin) for run_id, sbom_id, plugin in candidates if run_id in covering}
    chosen = [
        run_id for run_id, sbom_id, plugin in candidates if run_id in covering or (sbom_id, plugin) not in covered
    ]
    return chosen, covering


def status_runs(run_ids: Any, order_by: str) -> list[Any]:
    """The runs with only what status readers use, so no findings list leaves the database.

    ``result`` is rebuilt from its ``summary`` and ``metadata`` slices. Reading
    either out of ``result`` makes Postgres load the whole value, findings
    included, so they come from the columns that copy them where those will do:
    the summary of any run, and the skip flag of a security scan, which is all a
    status reader wants of its metadata. A run saved before the columns existed
    holds both only in ``result`` until ``backfill_result_summaries`` runs. A run
    whose payload has moved has an empty ``result`` and reads as having neither.
    """
    from django.db.models import Case, F, Q, When
    from django.db.models.functions import JSONObject

    from sbomify.apps.plugins.models import AssessmentRun
    from sbomify.apps.plugins.sdk.enums import AssessmentCategory

    copied = Q(result_object_key="", result_summary__isnull=False)
    runs = list(
        AssessmentRun.objects.filter(id__in=run_ids)
        .only("id", "sbom_id", "plugin_name", "category", "status", "completed_at")
        .annotate(
            summary_slice=Case(When(copied, then=F("result_summary")), default=F("result__summary")),
            metadata_slice=Case(
                When(
                    copied & Q(category=AssessmentCategory.SECURITY.value),
                    then=JSONObject(skipped=F("result_skipped")),
                ),
                default=F("result__metadata"),
            ),
        )
        .order_by(order_by)
    )
    for run in runs:
        run.result = {
            key: value
            for key, value in (("summary", run.summary_slice), ("metadata", run.metadata_slice))
            if value is not None
        }
    return runs


# What a reader can still resolve to, defined once.
#
# Readers take the newest completed security run per (SBOM, plugin)
# (latest_run_ids), and a release takes the newest such run that covers it
# (release_run_ids). So a completed run stops being readable once a newer
# completed run of the same SBOM and plugin covers every release it covers: it
# is then neither the newest run nor the newest for any of its releases. A run
# with no releases is superseded by any newer completed run, and a run that did
# not complete supersedes nothing, because no reader resolves to it.
#
# The finding projection keeps rows only for readable runs, the backfill and
# migration 0017's copy project only those, and the VEX re-apply rewrites only
# those. 0017 carries a frozen copy of this rule, as migrations must, and
# test_findings_table checks the two still agree.
# The result offload deliberately keys on the exact release set instead (see
# offload.current_run_ids): it governs the payload, which other readers rank
# differently.


def superseded_run_ids(runs: Any) -> set[Any]:
    """Which of ``runs`` a newer run of the same pair supersedes.

    ``runs`` yields ``(run_id, sbom_id, plugin_name, releases)`` for completed
    security runs, newest first (``-created_at`` then ``-id``), and must hold
    every such run of each pair it mentions. ``releases`` is a frozenset of
    release ids. Answered in one pass, without a query per run.
    """
    # The distinct release sets seen so far per pair: runs of one pair nearly
    # always share a set, so this stays a handful long however many runs there are.
    covering: dict[tuple[Any, str], set[frozenset[Any]]] = {}
    superseded: set[Any] = set()
    for run_id, sbom_id, plugin_name, releases in runs:
        newer = covering.setdefault((sbom_id, plugin_name), set())
        if any(releases <= other for other in newer):
            superseded.add(run_id)
        newer.add(releases)
    return superseded


def readable_runs(completed: QuerySet[Any]) -> tuple[list[Any], dict[Any, frozenset[Any]], set[Any]]:
    """Split ``completed`` into the runs a reader can resolve to and the ones it cannot.

    ``completed`` is a queryset of completed security runs covering whole
    (SBOM, plugin) pairs, typically every such run of some SBOMs. Returns the
    readable run ids newest first, the release set of every run, and the
    superseded ids. Two queries, over small columns only, so no result payload
    is read to decide.
    """
    identities = list(completed.order_by("-created_at", "-id").values_list("id", "sbom_id", "plugin_name"))
    releases = release_sets(completed.values("id"))
    superseded = superseded_run_ids(
        (run_id, sbom_id, plugin_name, releases[run_id]) for run_id, sbom_id, plugin_name in identities
    )
    readable = [run_id for run_id, _sbom_id, _plugin in identities if run_id not in superseded]
    return readable, releases, superseded


def release_sets(run_ids: Any) -> dict[Any, frozenset[Any]]:
    """``{run id: frozenset of release ids}`` in one query; a run with no releases reads as an empty set.

    ``run_ids`` may be a queryset of ids, which goes to the database as a
    subquery rather than as a list of every id.
    """
    from collections import defaultdict

    from sbomify.apps.plugins.models import AssessmentRunRelease

    sets: dict[Any, set[Any]] = defaultdict(set)
    for run_id, release_id in AssessmentRunRelease.objects.filter(assessment_run_id__in=run_ids).values_list(
        "assessment_run_id", "release_id"
    ):
        sets[run_id].add(release_id)
    frozen: defaultdict[Any, frozenset[Any]] = defaultdict(frozenset)
    frozen.update((run_id, frozenset(releases)) for run_id, releases in sets.items())
    return frozen


def newer_than(run: Any, prefix: str = "") -> Any:
    """A Q for runs newer than ``run``: by ``created_at``, ties broken on id, the order every reader ranks in."""
    from django.db.models import Q

    return Q(**{f"{prefix}created_at__gt": run.created_at}) | Q(
        **{f"{prefix}created_at": run.created_at, f"{prefix}id__gt": run.id}
    )


def pair_superseded_run_ids(run: Any) -> set[Any]:
    """The superseded runs of ``run``'s (SBOM, plugin), by :func:`superseded_run_ids`, ``run`` itself included.

    ``run`` is ranked among the pair's completed security runs even when it has
    not completed itself, so a caller can ask about any run. Two queries over
    small columns: the pair's runs and their release sets.
    """
    from sbomify.apps.plugins.models import AssessmentRun
    from sbomify.apps.plugins.sdk.enums import AssessmentCategory

    pair = AssessmentRun.objects.filter(
        sbom_id=run.sbom_id,
        plugin_name=run.plugin_name,
        category=AssessmentCategory.SECURITY.value,
        status=RunStatus.COMPLETED.value,
    ) | AssessmentRun.objects.filter(pk=run.pk)
    _readable, _releases, superseded = readable_runs(pair)
    return superseded


def is_superseded(run: Any) -> bool:
    """Whether a newer completed security run of ``run``'s pair covers every release ``run`` covers."""
    return run.id in pair_superseded_run_ids(run)
