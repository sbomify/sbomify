"""Utility functions for computing public assessment status.

This module provides functions to aggregate assessment results for public display,
showing only passing assessments at component and product levels.

Key principle: Only show assessments that PASS. Never show failures on public pages.

Security scans are never shown. A badge that appears only when a scan is clean
discloses, by its absence, that open vulnerabilities exist.
"""

from dataclasses import dataclass
from dataclasses import replace as dataclass_replace
from typing import TYPE_CHECKING, Any

from django.db.utils import NotSupportedError

from .latest import latest_run_ids, status_runs
from .models import AssessmentRun, RegisteredPlugin
from .sdk.enums import AssessmentCategory, RunStatus

if TYPE_CHECKING:
    from django.db.models import QuerySet

    from sbomify.apps.core.models import Component, Product
    from sbomify.apps.sboms.models import SBOM


def _assessed_artifacts(queryset: "QuerySet[SBOM]") -> "QuerySet[SBOM]":
    """Drop the BOM types that are never assessed.

    A VEX is a statement about another SBOM, and no plugin assesses one. Left in,
    a triage VEX uploaded after a release becomes the component's latest artifact,
    carries no runs, and takes every badge the release earned off the page.
    """
    from sbomify.apps.sboms.models import SBOM

    return queryset.exclude(bom_type=SBOM.BomType.VEX)


@dataclass
class PassingAssessment:
    """Represents a passing assessment for display.

    The optional fields are the citable facts behind the badge — which standard
    was checked, how many checks passed, and when. They are populated when the
    assessment comes from a single run (SBOM- and component-level views); the
    product-level aggregates intersect runs across components, so their counts
    are dropped there rather than shown for the wrong SBOM.
    """

    plugin_name: str
    plugin_display_name: str
    category: str
    standard_name: str | None = None
    standard_version: str | None = None
    standard_url: str | None = None
    pass_count: int | None = None
    total_findings: int | None = None
    # Checks that warned. Often an optional thing that was absent — no signature,
    # no provenance — rather than a problem, which is why a run carrying them is
    # still shown. The badge needs the count because "All checks passed" beside
    # "1/7" is a contradiction.
    warning_count: int | None = None
    completed_at: Any = None


@dataclass
class ComponentAssessmentStatus:
    """Assessment status for a component."""

    component_id: str
    component_name: str
    all_pass: bool
    has_assessments: bool
    passing_assessments: list[PassingAssessment]


@dataclass
class ProductAssessmentStatus:
    """Aggregated assessment status for a product."""

    product_id: str
    product_name: str
    all_pass: bool  # True if all components pass all assessments
    has_assessments: bool
    passing_assessments: list[PassingAssessment]  # Assessments that pass for ALL components
    component_statuses: list[ComponentAssessmentStatus]


def _get_plugin_display_names() -> dict[str, tuple[str, str]]:
    """Get a mapping of plugin names to (display_name, category)."""
    plugins = RegisteredPlugin.objects.filter(is_enabled=True)
    return {p.name: (p.display_name, p.category) for p in plugins}


def _settled_runs() -> "QuerySet[AssessmentRun]":
    """The runs that have an outcome. A re-run in progress says nothing yet, so the last outcome still stands."""
    return AssessmentRun.objects.filter(status__in=(RunStatus.COMPLETED.value, RunStatus.FAILED.value))


def _public_runs(runs: list[AssessmentRun]) -> list[AssessmentRun]:
    """Drop the security scans, which public pages never reflect in any way.

    Dropped before aggregation, not after: a component whose scan found
    vulnerabilities would otherwise still empty the product-level intersection
    and take its compliance badges with it, which leaks the same fact.
    """
    return [run for run in runs if run.category != AssessmentCategory.SECURITY.value]


def reads_every_result(request: Any, component: Any) -> bool:
    """Whether the caller may read every assessment of a component, or only what its public page shows.

    A public component lets everyone in, so ``component:access`` says nothing about the reader there.
    On a gated one it does: a guest the workspace approved was given the vulnerability information too.
    """
    from sbomify.apps.core.authz import can
    from sbomify.apps.oidc.permissions import bound_component_id_for_request

    if component.visibility != component.Visibility.PUBLIC:
        return bool(can(request, "component:access", component))
    if can(request, "component:read_internal", component):
        return True
    # A trusted publisher's CI token holds no internal read, but its pipeline gates on the results
    # of the component it publishes to. Left out without a word, a failure would read as a pass.
    is_its_own = bound_component_id_for_request(request) == str(component.id)
    return is_its_own and bool(can(request, "artifact:publish", component))


def passing_public_runs(sbom_ids: list[str]) -> list[AssessmentRun]:
    """The runs a public page reflects, by plugin name, with their summary and metadata only.

    The latest run per SBOM and plugin is picked by id, one probe per pair,
    and only those runs are read. Only
    ``result.summary`` and ``result.metadata`` leave the database:
    scanner results carry the whole findings list, and a component with many
    SBOM versions would otherwise pull every one of them into memory.
    """
    runs = _public_runs(status_runs(latest_run_ids(_settled_runs(), sbom_ids), "plugin_name"))
    return [run for run in runs if _is_run_passing(run)]


def _get_latest_assessment_runs_for_sbom(sbom_id: str) -> list[AssessmentRun]:
    """Get the latest assessment run per plugin for an SBOM.

    Scan-once-per-SBOM model (sbomify/sbomify#881): one run per plugin,
    regardless of how many releases the SBOM is linked to. The per-release
    breakdown lives on ``AssessmentRun.releases`` M2M and is surfaced in the
    UI as badges on the single plugin card.

    Fetches only the newest row per plugin_name, picked with one probe per
    plugin. Prefetches ``releases`` so the card template can render the
    release badges without N+1 lookups.
    """
    latest_ids = latest_run_ids(_settled_runs(), [sbom_id])
    if not latest_ids:
        return []
    return sorted(
        AssessmentRun.objects.filter(id__in=latest_ids).prefetch_related("releases"),
        key=lambda r: r.plugin_name,
    )


def _is_run_skipped(run: AssessmentRun) -> bool:
    """Check if an assessment run was skipped by the plugin (not actually scanned).

    Release-per-pair plugins like Dependency Track return a skipped result
    (``result.metadata.skipped = True``) when their preconditions aren't
    met — for example, a cron-triggered DT scan on an SBOM with no release
    association. Skipped runs complete without error and without findings,
    but they shouldn't be counted as "passing" because the plugin never
    actually scanned anything.
    """
    if not run.result or not isinstance(run.result, dict):
        return False
    metadata = run.result.get("metadata")
    if not isinstance(metadata, dict):
        return False
    return bool(metadata.get("skipped"))


def _is_run_passing(run: AssessmentRun) -> bool:
    """Check if an assessment run is passing (completed and actually scanned clean).

    This is the one judgement the dependency gate, control promotion and the
    public badge all apply, so a run cannot satisfy one and be refused by
    another. Warnings never block: they are usually an optional thing that was
    absent, and the verification plugin's own aggregate finding is the fail
    signal when nothing verified.

    Skipped runs are NOT passing — the plugin never executed its scan, so
    "no findings" carries no signal. They're excluded from public "all
    clean" aggregations to avoid showing a green badge for an SBOM whose
    DT scan was skipped (e.g., no release association).

    Security scanners (OSV, Dependency Track) report vulnerabilities via
    ``by_severity`` and never set ``fail_count``, so a public "pass" for them
    additionally requires zero findings at every severity, and no package
    flagged as malicious. Otherwise an SBOM with open criticals would earn a
    green shield, or satisfy a gate.

    Compliance-style runs additionally require at least one actual pass:
    a warnings-only result (``pass_count == 0``) asserts nothing worth a badge.
    """
    if run.status != RunStatus.COMPLETED.value:
        return False
    if _is_run_skipped(run):
        return False

    result = run.result
    summary = result.get("summary") if isinstance(result, dict) else None
    if not isinstance(summary, dict):
        # A completed run with no summary graded nothing, so it asserts nothing.
        return False
    fail_count: int = summary.get("fail_count", 0)
    error_count: int = summary.get("error_count", 0)
    if fail_count != 0 or error_count != 0:
        return False

    if run.category == AssessmentCategory.SECURITY.value:
        by_severity = summary.get("by_severity") or {}
        findings_total = sum(v for v in by_severity.values() if isinstance(v, int))
        return findings_total == 0 and not summary.get("malicious_count")

    # ``pass_count`` was added to summary payloads later, so a run predating it
    # carries no key at all. That legacy run passes on no failures and no errors,
    # while a modern run that graded nothing (present and zero) does not.
    pass_count = summary.get("pass_count")
    if pass_count is None:
        return True
    return bool(pass_count)


def _passing_assessment_from_run(run: AssessmentRun, plugin_info: dict[str, tuple[str, str]]) -> PassingAssessment:
    """Project one passing run into its public shape, carrying the citable facts.

    ``standard_name``/``standard_version``/``standard_url`` come from the result
    metadata that nearly every compliance plugin already writes; ``pass_count``
    and ``total_findings`` come from the summary. Counts are withheld for
    security scanners — their positive claim is "no known vulnerabilities",
    not "0/0 checks".
    """
    display_name, category = plugin_info.get(run.plugin_name, (run.plugin_name, run.category))
    result = run.result if isinstance(run.result, dict) else {}
    raw_metadata = result.get("metadata")
    metadata: dict[str, Any] = raw_metadata if isinstance(raw_metadata, dict) else {}
    raw_summary = result.get("summary")
    summary: dict[str, Any] = raw_summary if isinstance(raw_summary, dict) else {}

    is_security = category == AssessmentCategory.SECURITY.value
    pass_count = summary.get("pass_count") if not is_security else None
    total_findings = summary.get("total_findings") if not is_security else None
    warning_count = summary.get("warning_count") if not is_security else None
    return PassingAssessment(
        plugin_name=run.plugin_name,
        plugin_display_name=display_name,
        category=category,
        standard_name=metadata.get("standard_name") or None,
        standard_version=metadata.get("standard_version") or None,
        standard_url=metadata.get("standard_url") or None,
        pass_count=pass_count if isinstance(pass_count, int) else None,
        total_findings=total_findings if isinstance(total_findings, int) else None,
        warning_count=warning_count if isinstance(warning_count, int) else None,
        completed_at=run.completed_at,
    )


def _aggregate_passing(
    common_passing: set[str],
    details_by_plugin: dict[str, PassingAssessment],
    plugin_info: dict[str, tuple[str, str]],
) -> list[PassingAssessment]:
    """Build the passing list for an intersection of plugin names.

    Per-SBOM counts are dropped — an aggregate spans several runs whose counts
    differ, and quoting one of them would attribute it to the wrong SBOM. The
    standard identity and the oldest verification time survive, because those
    hold for every run in the intersection.
    """
    aggregated = []
    for plugin_name in sorted(common_passing):
        detail = details_by_plugin.get(plugin_name)
        if detail is not None:
            aggregated.append(dataclass_replace(detail, pass_count=None, total_findings=None, warning_count=None))
        else:
            display_name, category = plugin_info.get(plugin_name, (plugin_name, AssessmentCategory.COMPLIANCE.value))
            aggregated.append(
                PassingAssessment(plugin_name=plugin_name, plugin_display_name=display_name, category=category)
            )
    return aggregated


def _collect_details(details_by_plugin: dict[str, PassingAssessment], assessments: list[PassingAssessment]) -> None:
    """Keep one representative per plugin, preferring the oldest verification.

    "Verified since" must not advance just because a second component was
    scanned more recently — the conservative claim is the earliest time every
    member of the aggregate had already passed.
    """
    for assessment in assessments:
        existing = details_by_plugin.get(assessment.plugin_name)
        if (
            existing is None
            or existing.completed_at is None
            or (assessment.completed_at is not None and assessment.completed_at < existing.completed_at)
        ):
            details_by_plugin[assessment.plugin_name] = assessment


def _get_passing_assessments_by_sbom(
    sbom_ids: list[str], plugin_info: dict[str, tuple[str, str]]
) -> dict[str, list[PassingAssessment]]:
    """Passing assessments for several SBOMs, each list sorted by plugin name."""
    passing_by_sbom: dict[str, list[PassingAssessment]] = {sbom_id: [] for sbom_id in sbom_ids}
    for run in passing_public_runs(sbom_ids):
        passing_by_sbom[str(run.sbom_id)].append(_passing_assessment_from_run(run, plugin_info))
    return passing_by_sbom


def get_sbom_passing_assessments(sbom_id: str) -> list[PassingAssessment]:
    """Get list of passing assessments for an SBOM.

    Only returns assessments that have completed successfully with no failures.
    """
    return _get_passing_assessments_by_sbom([sbom_id], _get_plugin_display_names())[sbom_id]


def get_component_assessment_status(component: "Component") -> ComponentAssessmentStatus:
    """Get aggregated assessment status for a component.

    A component passes an assessment if ALL its SBOMs pass that assessment.
    Only returns assessments where all SBOMs pass.
    """
    from sbomify.apps.sboms.models import SBOM

    sboms = _assessed_artifacts(SBOM.objects.filter(component=component))
    sbom_ids = list(sboms.values_list("id", flat=True))

    if not sbom_ids:
        return ComponentAssessmentStatus(
            component_id=str(component.id),
            component_name=component.name,
            all_pass=False,
            has_assessments=False,
            passing_assessments=[],
        )

    plugin_info = _get_plugin_display_names()
    passing_by_sbom = _get_passing_assessments_by_sbom([str(sbom_id) for sbom_id in sbom_ids], plugin_info)

    # Get passing assessments per SBOM
    sbom_passing: dict[str, set[str]] = {}  # sbom_id -> set of passing plugin names
    details_by_plugin: dict[str, PassingAssessment] = {}
    for sbom_id in sbom_ids:
        passing = passing_by_sbom[str(sbom_id)]
        sbom_passing[str(sbom_id)] = {p.plugin_name for p in passing}
        _collect_details(details_by_plugin, passing)

    # Find assessments that pass for ALL SBOMs
    if not sbom_passing:
        common_passing: set[str] = set()
    else:
        common_passing = set.intersection(*sbom_passing.values()) if sbom_passing else set()

    # Check if there are any assessments at all
    has_assessments = any(sbom_passing.values())

    passing_assessments = _aggregate_passing(common_passing, details_by_plugin, plugin_info)

    # all_pass is True if we have assessments and ALL of them pass
    # This means every SBOM passes every assessment that was run on it
    all_sboms_have_same_passing = len(common_passing) > 0 if has_assessments else False

    return ComponentAssessmentStatus(
        component_id=str(component.id),
        component_name=component.name,
        all_pass=all_sboms_have_same_passing,
        has_assessments=has_assessments,
        passing_assessments=passing_assessments,
    )


def get_product_assessment_status(product: "Product") -> ProductAssessmentStatus:
    """Get aggregated assessment status for a product.

    A product passes an assessment if ALL its public components pass that assessment.
    Visibility includes both PUBLIC and GATED so this matches the listing surface
    used by ``workspace_public`` and ``product_details_public``.
    """
    from sbomify.apps.core.models import Component

    public_visibilities = (Component.Visibility.PUBLIC, Component.Visibility.GATED)
    components = Component.objects.filter(
        products=product,
        visibility__in=public_visibilities,
    ).distinct()

    if not components.exists():
        return ProductAssessmentStatus(
            product_id=str(product.id),
            product_name=product.name,
            all_pass=False,
            has_assessments=False,
            passing_assessments=[],
            component_statuses=[],
        )

    component_statuses = []
    component_passing: list[set[str]] = []
    details_by_plugin: dict[str, PassingAssessment] = {}

    for component in components:
        status = get_component_assessment_status(component)
        component_statuses.append(status)
        if status.has_assessments:
            component_passing.append({p.plugin_name for p in status.passing_assessments})
            _collect_details(details_by_plugin, status.passing_assessments)

    if not component_passing:
        common_passing: set[str] = set()
    else:
        common_passing = set.intersection(*component_passing) if component_passing else set()

    has_assessments = any(cs.has_assessments for cs in component_statuses)

    plugin_info = _get_plugin_display_names()
    passing_assessments = _aggregate_passing(common_passing, details_by_plugin, plugin_info)

    all_pass = len(common_passing) > 0 if has_assessments else False

    return ProductAssessmentStatus(
        product_id=str(product.id),
        product_name=product.name,
        all_pass=all_pass,
        has_assessments=has_assessments,
        passing_assessments=passing_assessments,
        component_statuses=component_statuses,
    )


def get_latest_sbom_for_component(component: "Component") -> Any:
    """Get the most recent SBOM for a component.

    Returns None if the component has no SBOMs.
    """
    from sbomify.apps.sboms.models import SBOM

    return _assessed_artifacts(SBOM.objects.filter(component=component)).order_by("-created_at").first()


def get_component_latest_sbom_assessment_status(component: "Component") -> ComponentAssessmentStatus:
    """Get assessment status based on ONLY the latest SBOM for a component.

    Unlike get_component_assessment_status which checks ALL SBOMs,
    this only looks at the most recent SBOM.
    """
    latest_sbom = get_latest_sbom_for_component(component)

    if not latest_sbom:
        return ComponentAssessmentStatus(
            component_id=str(component.id),
            component_name=component.name,
            all_pass=False,
            has_assessments=False,
            passing_assessments=[],
        )

    # Check if any assessments were run (even failing ones)
    latest_runs = _public_runs(_get_latest_assessment_runs_for_sbom(str(latest_sbom.id)))
    has_assessments = len(latest_runs) > 0

    # Get only passing assessments for display
    passing = get_sbom_passing_assessments(str(latest_sbom.id))
    all_pass = len(passing) > 0 and len(passing) == len(latest_runs)

    return ComponentAssessmentStatus(
        component_id=str(component.id),
        component_name=component.name,
        all_pass=all_pass,
        has_assessments=has_assessments,
        passing_assessments=passing,
    )


def get_product_latest_sbom_assessment_status(product: "Product") -> ProductAssessmentStatus:
    """Get assessment status based on ONLY the latest SBOM per component in a product.

    A product passes an assessment if the latest SBOM of every public component
    in the product passes that assessment. Visibility includes both PUBLIC and
    GATED so this matches the listing surface (workspace_public + product_details).

    This differs from get_product_assessment_status which checks ALL SBOMs.
    """
    from sbomify.apps.core.models import Component

    public_visibilities = (Component.Visibility.PUBLIC, Component.Visibility.GATED)
    components = (
        Component.objects.filter(
            products=product,
            visibility__in=public_visibilities,
        )
        .distinct()
        .order_by("name")
    )

    if not components.exists():
        return ProductAssessmentStatus(
            product_id=str(product.id),
            product_name=product.name,
            all_pass=False,
            has_assessments=False,
            passing_assessments=[],
            component_statuses=[],
        )

    # Get latest SBOM assessment status for each component
    component_passing: list[set[str]] = []
    details_by_plugin: dict[str, PassingAssessment] = {}
    has_any_assessments = False

    for component in components:
        status = get_component_latest_sbom_assessment_status(component)
        if status.has_assessments:
            has_any_assessments = True
            # Always add the set of passing plugin names (even if empty)
            # This ensures intersection works correctly: if one component fails,
            # its empty set will result in empty intersection
            component_passing.append({p.plugin_name for p in status.passing_assessments})
            _collect_details(details_by_plugin, status.passing_assessments)

    # Find assessments that pass for ALL components' latest SBOMs
    if not component_passing:
        common_passing: set[str] = set()
    else:
        common_passing = set.intersection(*component_passing)

    plugin_info = _get_plugin_display_names()
    passing_assessments = _aggregate_passing(common_passing, details_by_plugin, plugin_info)

    all_pass = len(common_passing) > 0 if has_any_assessments else False

    return ProductAssessmentStatus(
        product_id=str(product.id),
        product_name=product.name,
        all_pass=all_pass,
        has_assessments=has_any_assessments,
        passing_assessments=passing_assessments,
        component_statuses=[],
    )


def get_products_latest_sbom_assessments_batch(
    products: list["Product"],
) -> dict[str, list[PassingAssessment]]:
    """Get latest SBOM assessments for multiple products in a single batch.

    This is an optimized version of get_product_latest_sbom_assessment_status
    for use when processing multiple products (e.g., workspace listing).

    Returns a dict mapping product_id -> list of PassingAssessment.
    """
    from sbomify.apps.core.models import Component
    from sbomify.apps.sboms.models import SBOM, ProductComponent

    if not products:
        return {}

    public_product_ids = [p.id for p in products if getattr(p, "is_public", False)]

    # Build mapping: component_id -> set of product_ids the component belongs to
    # (filtered to public products in the requested set). Walk the through table
    # directly so we don't materialise a Component list and avoid a redundant
    # DISTINCT-on-Component query.
    # Match the listing semantics in workspace_public + product_details_public:
    # both PUBLIC and GATED components are publicly visible. Filtering only on
    # PUBLIC here would leave gated components without passing-assessment badges
    # even though the listing surface includes them.
    public_visibilities = (Component.Visibility.PUBLIC, Component.Visibility.GATED)
    component_to_products: dict[str, set[str]] = {}
    if public_product_ids:
        for component_id, product_id in (
            ProductComponent.objects.filter(
                product_id__in=public_product_ids,
                component__visibility__in=public_visibilities,
            )
            .values_list("component_id", "product_id")
            .iterator(chunk_size=1000)
        ):
            component_to_products.setdefault(str(component_id), set()).add(str(product_id))

    if not component_to_products:
        return {str(p.id): [] for p in products}

    # Step 2: Get latest SBOM for each component (single query with window function simulation)
    component_ids = list(component_to_products.keys())
    latest_sboms = (
        _assessed_artifacts(SBOM.objects.filter(component_id__in=component_ids))
        .order_by("component_id", "-created_at")
        .distinct("component_id")
    )

    # Fallback for databases that don't support DISTINCT ON (e.g., SQLite in tests)
    try:
        latest_sbom_list = list(latest_sboms)
    except NotSupportedError:
        # Manual deduplication for SQLite which doesn't support DISTINCT ON
        seen_components: set[str] = set()
        latest_sbom_list = []
        for sbom in _assessed_artifacts(SBOM.objects.filter(component_id__in=component_ids)).order_by(
            "component_id", "-created_at"
        ):
            if str(sbom.component_id) not in seen_components:
                seen_components.add(str(sbom.component_id))
                latest_sbom_list.append(sbom)

    sbom_to_component = {str(sbom.id): str(sbom.component_id) for sbom in latest_sbom_list}
    sbom_ids = list(sbom_to_component.keys())

    if not sbom_ids:
        return {str(p.id): [] for p in products}

    # Step 3: Get all assessment runs for these SBOMs (batch query)
    latest_ids = latest_run_ids(_settled_runs(), sbom_ids)

    all_runs = _public_runs(status_runs(latest_ids, "-created_at"))

    # Step 4: Compute passing assessments per SBOM
    plugin_info = _get_plugin_display_names()
    sbom_passing: dict[str, list[PassingAssessment]] = {sbom_id: [] for sbom_id in sbom_ids}
    sbom_has_assessments: dict[str, bool] = {sbom_id: False for sbom_id in sbom_ids}
    details_by_plugin: dict[str, PassingAssessment] = {}

    for run in all_runs:
        sbom_id = str(run.sbom_id)
        sbom_has_assessments[sbom_id] = True
        if _is_run_passing(run):
            assessment = _passing_assessment_from_run(run, plugin_info)
            sbom_passing[sbom_id].append(assessment)
            _collect_details(details_by_plugin, [assessment])

    # Step 5: Aggregate per product
    result: dict[str, list[PassingAssessment]] = {}

    for product in products:
        product_id = str(product.id)
        # Find all components belonging to this product
        product_component_ids = [cid for cid, pids in component_to_products.items() if product_id in pids]

        if not product_component_ids:
            result[product_id] = []
            continue

        # Get passing plugin names for each component's latest SBOM
        component_passing_sets: list[set[str]] = []

        for component_id in product_component_ids:
            # Find the latest SBOM for this component
            comp_sbom_id: str | None = None
            for sid, cid in sbom_to_component.items():
                if cid == component_id:
                    comp_sbom_id = sid
                    break

            if comp_sbom_id and sbom_has_assessments.get(comp_sbom_id, False):
                passing_plugins = {a.plugin_name for a in sbom_passing.get(comp_sbom_id, [])}
                component_passing_sets.append(passing_plugins)

        if not component_passing_sets:
            result[product_id] = []
            continue

        # Intersection of all components' passing assessments
        common_passing = set.intersection(*component_passing_sets) if component_passing_sets else set()

        result[product_id] = _aggregate_passing(common_passing, details_by_plugin, plugin_info)

    return result


def get_components_latest_sbom_assessments_batch(
    components: list["Component"],
) -> dict[str, list[PassingAssessment]]:
    """Get latest SBOM assessments for multiple components in a single batch.

    This is an optimized version of get_component_latest_sbom_assessment_status
    for use when processing multiple components (e.g., product component listing).

    Returns a dict mapping component_id -> list of PassingAssessment.
    """
    from sbomify.apps.sboms.models import SBOM

    if not components:
        return {}

    component_ids = [str(c.id) for c in components]

    # Step 1: Get latest SBOM for each component (single query)
    latest_sboms = (
        _assessed_artifacts(SBOM.objects.filter(component_id__in=component_ids))
        .order_by("component_id", "-created_at")
        .distinct("component_id")
    )

    # Fallback for databases that don't support DISTINCT ON (e.g., SQLite in tests)
    try:
        latest_sbom_list = list(latest_sboms)
    except NotSupportedError:
        # Manual deduplication for SQLite which doesn't support DISTINCT ON
        seen_components: set[str] = set()
        latest_sbom_list = []
        for sbom in _assessed_artifacts(SBOM.objects.filter(component_id__in=component_ids)).order_by(
            "component_id", "-created_at"
        ):
            if str(sbom.component_id) not in seen_components:
                seen_components.add(str(sbom.component_id))
                latest_sbom_list.append(sbom)

    if not latest_sbom_list:
        return {cid: [] for cid in component_ids}

    sbom_to_component = {str(sbom.id): str(sbom.component_id) for sbom in latest_sbom_list}
    sbom_ids = list(sbom_to_component.keys())

    # Step 2: Get all assessment runs for these SBOMs (batch query)
    latest_ids = latest_run_ids(_settled_runs(), sbom_ids)

    all_runs = _public_runs(status_runs(latest_ids, "-created_at"))

    # Step 3: Compute passing assessments per SBOM
    plugin_info = _get_plugin_display_names()
    sbom_passing: dict[str, list[PassingAssessment]] = {sbom_id: [] for sbom_id in sbom_ids}

    for run in all_runs:
        sbom_id = str(run.sbom_id)
        if _is_run_passing(run):
            sbom_passing[sbom_id].append(_passing_assessment_from_run(run, plugin_info))

    # Step 4: Map back to component IDs
    result: dict[str, list[PassingAssessment]] = {cid: [] for cid in component_ids}
    for sbom_id, component_id in sbom_to_component.items():
        result[component_id] = sbom_passing.get(sbom_id, [])

    return result


def passing_assessments_to_dict(assessments: list[PassingAssessment]) -> list[dict[str, Any]]:
    """Convert list of PassingAssessment to dictionaries for template context."""
    return [
        {
            "plugin_name": a.plugin_name,
            "display_name": a.plugin_display_name,
            "category": a.category,
            "standard_name": a.standard_name,
            "standard_version": a.standard_version,
            "standard_url": a.standard_url,
            "pass_count": a.pass_count,
            "total_findings": a.total_findings,
            "warning_count": a.warning_count,
            "completed_at": a.completed_at,
        }
        for a in assessments
    ]
