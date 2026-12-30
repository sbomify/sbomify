"""The private component page's two security drill-downs.

The crypto half shows the fail/warning findings of the component's newest
crypto-bearing artifact: the newest CBOM when one exists, else the newest mixed
SBOM stamped ``has_crypto_assets=True`` (mixed documents keep ``bom_type=sbom``
so they retain NTIA and vulnerability assessment, but their crypto findings must
still surface here).

The vulnerability half builds the same page's findings panel, and is shared with
the HTMX endpoint the panel's own search, filters and pager call, so the first
render and every refresh of it resolve findings identically.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from sbomify.apps.vulnerability_scanning.services.finding_browse import FindingQuery
from sbomify.apps.vulnerability_scanning.utils import SEVERITY_RANK


@dataclass(frozen=True)
class CbomIssuesContext:
    issues: list[dict[str, Any]] = field(default_factory=list)
    terms: list[str] = field(default_factory=list)
    severities: list[str] = field(default_factory=list)
    artifact_version: str | None = None
    artifact_id: str | None = None
    # URL item_type of the artifact the issues came from: "cbom" for a CBOM
    # row, "sboms" for a mixed crypto-bearing SBOM.
    artifact_item_type: str = "cbom"


def build_latest_cbom_issues(component_id: str) -> CbomIssuesContext:
    from sbomify.apps.plugins.latest import latest_run_ids
    from sbomify.apps.plugins.models import AssessmentRun, RegisteredPlugin
    from sbomify.apps.sboms.models import SBOM

    artifact = (
        SBOM.objects.filter(component_id=component_id)
        .filter(models_q_crypto_bearing())
        .order_by("-created_at")
        .values("id", "version", "bom_type")
        .first()
    )
    if not artifact:
        return CbomIssuesContext()
    item_type = "cbom" if artifact["bom_type"] == SBOM.BomType.CBOM else "sboms"

    latest_ids = latest_run_ids(
        AssessmentRun.objects.filter(category="compliance", status="completed"), [artifact["id"]]
    )
    results = list(
        AssessmentRun.objects.filter(id__in=latest_ids).order_by("plugin_name").values_list("plugin_name", "result")
    )
    if not results:
        return CbomIssuesContext(
            artifact_version=artifact["version"], artifact_id=artifact["id"], artifact_item_type=item_type
        )

    display_names = dict(
        RegisteredPlugin.objects.filter(name__in=[name for name, _ in results]).values_list("name", "display_name")
    )
    issues: list[dict[str, Any]] = []
    for plugin_name, run_result in results:
        for finding in (run_result or {}).get("findings", []):
            if finding.get("status") not in ("fail", "warning"):
                continue
            issues.append(
                {
                    "status": finding["status"],
                    "severity": finding.get("severity") or "info",
                    "title": finding.get("title") or "Untitled finding",
                    "description": finding.get("description") or "",
                    "check": display_names.get(plugin_name, plugin_name),
                }
            )
    issues.sort(key=lambda row: (0 if row["status"] == "fail" else 1, SEVERITY_RANK.get(row["severity"], 5)))
    return CbomIssuesContext(
        issues=issues,
        terms=[f"{row['title']} {row['check']}".lower() for row in issues],
        severities=[row["severity"] for row in issues],
        artifact_version=artifact["version"],
        artifact_id=artifact["id"],
        artifact_item_type=item_type,
    )


def models_q_crypto_bearing() -> Any:
    """Q filter for artifacts whose crypto findings belong on the component page."""
    from django.db.models import Q

    from sbomify.apps.sboms.models import SBOM

    return Q(bom_type=SBOM.BomType.CBOM) | Q(bom_type=SBOM.BomType.SBOM, has_crypto_assets=True)


@dataclass(frozen=True)
class ComponentVulnerabilitiesContext:
    """The component page's vulnerabilities panel, as one request sees it.

    ``summary`` counts every finding of the newest SBOM; ``panel`` holds only the
    page of rows being rendered. Keeping them apart is the point: the header
    badge has to stay true whatever the reader has filtered the table down to,
    and computing it from the page would make it read "5 findings" on a
    component with two thousand.
    """

    summary: dict[str, Any] | None = None
    panel: dict[str, Any] | None = None
    sbom_id: str | None = None
    version: str | None = None


def build_component_vulnerabilities(
    component_id: str,
    query: FindingQuery,
    *,
    triage_identity: tuple[str, ...] | None = None,
    sbom_id: str | None = None,
    release_id: str | None = None,
) -> ComponentVulnerabilitiesContext:
    """The newest SBOM's findings, or ``sbom_id``'s when given, summarised whole and paged for display.

    ``release_id`` reads the SBOM at the runs that release reads, as the release-scoped
    list does. It is ignored unless the release shipped the SBOM in the component's workspace.

    Rows are derived on every request rather than cached. The derivation is the
    cheap half — 0.49 s against the 5.10 s of rendering them all, and most of
    that 0.49 s was the VEX fetch, which :func:`load_vex_suppressions` now caches
    across requests. What made the page time out was handing the template 2,390
    rows to show five of, and that is what paging removes.
    """
    from django.db.models import F

    from sbomify.apps.core.models import ReleaseArtifact
    from sbomify.apps.plugins.latest import release_run_ids
    from sbomify.apps.plugins.models import AssessmentRun
    from sbomify.apps.sboms.models import SBOM
    from sbomify.apps.vulnerability_scanning.kev import kev_ids_for_serialization
    from sbomify.apps.vulnerability_scanning.services.finding_browse import browse_finding_rows
    from sbomify.apps.vulnerability_scanning.triage import triage_decisions
    from sbomify.apps.vulnerability_scanning.utils import (
        extract_finding_rows,
        extract_severity_counts,
        merge_findings_by_alias,
        package_scopes,
    )
    from sbomify.apps.vulnerability_scanning.vex import triage_statements

    sboms = SBOM.objects.filter(component_id=component_id, bom_type=SBOM.BomType.SBOM)
    latest_sbom = (
        (sboms.filter(id=sbom_id) if sbom_id else sboms).order_by("-created_at").values("id", "version").first()
    )
    if not latest_sbom:
        return ComponentVulnerabilitiesContext()

    sbom_id = str(latest_sbom["id"])
    # The newest run of each provider (a release reads its own), and the blob only for those. An empty
    # list also answers "did anything scan this at all", which is what the
    # summary fallback needs.
    if (
        release_id
        and not ReleaseArtifact.objects.filter(
            release_id=release_id, sbom_id=sbom_id, release__product__team_id=F("sbom__component__team_id")
        ).exists()
    ):
        release_id = None
    latest_ids, _ = release_run_ids(
        AssessmentRun.objects.filter(category="security", status="completed"), [sbom_id], release_id
    )
    provider_runs = list(
        AssessmentRun.objects.filter(id__in=latest_ids).order_by("plugin_name").values_list("id", "result")
    )
    if not provider_runs:
        return ComponentVulnerabilitiesContext(sbom_id=sbom_id, version=latest_sbom["version"])

    # Triage stays a live overlay on top of what each run says for itself.
    provider_results = results_with_vex_fallback(component_id, sbom_id, provider_runs)
    rows = extract_finding_rows(
        merge_findings_by_alias(provider_results),
        vex_statements=triage_statements(component_id),
        kev_ids=kev_ids_for_serialization(),
        # Only the triage dialog reopens a decision, and it asks for one occurrence.
        triage_decisions=triage_decisions(component_id) if triage_identity is not None else None,
    )

    # The header badge counts the same merged view the table shows, minus what
    # VEX suppressed, matching the Trust Center posture, which lists suppressed
    # findings separately rather than inside the severity counts.
    summary: dict[str, Any] | None = None
    if rows:
        open_rows = [row for row in rows if not row["vex_suppressed"]]
        summary = {
            "total": len(open_rows),
            "critical": sum(1 for row in open_rows if row["severity"] == "critical"),
            "high": sum(1 for row in open_rows if row["severity"] == "high"),
            "medium": sum(1 for row in open_rows if row["severity"] == "medium"),
            "low": sum(1 for row in open_rows if row["severity"] == "low"),
            "suppressed": len(rows) - len(open_rows),
        }
    else:
        # A result can carry a summary but no findings list (summary-only
        # providers, legacy blobs), and the badge reads it rather than showing
        # "clean" for a scan that did find things.
        summary = max(
            (extract_severity_counts(result) for result in provider_results),
            key=lambda counts: counts["total"],
        )

    if triage_identity is not None:
        advisory, package, version, ecosystem, *rest = triage_identity
        # The purl tells two packages apart that share a name, such as two Maven groupIds.
        purl = rest[0] if rest else ""
        # Matched by package scope, not by label: the list merges findings in another
        # order than this view, so it can name OSV's "com.foo:shared" / "Maven" for the
        # occurrence this view names by Dependency-Track's "shared" / "maven".
        wanted, *row_scopes = package_scopes(
            [
                {"component": {"name": package, "version": version, "ecosystem": ecosystem, "purl": purl}},
                *(
                    {
                        "component": {
                            "name": row["package"],
                            "version": row["version"],
                            "ecosystem": row["ecosystem"],
                            "purl": row.get("purl"),
                        }
                    }
                    for row in rows
                ),
            ]
        )
        rows = [
            row
            for row, scope in zip(rows, row_scopes, strict=True)
            if scope == wanted and advisory in (row["id"], *row["aliases"])
        ]

    return ComponentVulnerabilitiesContext(
        summary=summary,
        panel=browse_finding_rows(rows, query),
        sbom_id=sbom_id,
        version=latest_sbom["version"],
    )


def results_with_vex_fallback(component_id: Any, sbom_id: Any, runs: list[tuple[Any, Any]]) -> list[Any]:
    """The results of one SBOM's ``(run id, result)`` pairs, each finding without a stored analysis read from VEX.

    Each run reads VEX in its own release context, as the finding rows behind
    the release list do, so a release that pins a VEX never falls back to the
    component's latest one. Only runs with a finding still missing its analysis
    are resolved: the fallback leaves annotated findings alone, and resolving
    reads an SPDX 3 artifact's embedded VEX from object storage every time.
    """
    from sbomify.apps.vulnerability_scanning.vex import resolve_vex_statements_for_runs

    statements = resolve_vex_statements_for_runs(
        component_id, sbom_id, [run_id for run_id, result in runs if _needs_vex_fallback(result)]
    )
    return [_with_vex_fallback(result, statements.get(run_id, [])) for run_id, result in runs]


def _needs_vex_fallback(result: Any) -> bool:
    """Whether ``result`` has a finding :func:`_with_vex_fallback` would read VEX for."""
    findings = result.get("findings") if isinstance(result, dict) else None
    return isinstance(findings, list) and any(
        isinstance(finding, dict) and not finding.get("analysis_state") for finding in findings
    )


def _with_vex_fallback(result: Any, statements: list[dict[str, Any]]) -> Any:
    """``result`` with each finding that carries no stored VEX analysis read from ``statements``.

    The fallback :func:`extract_finding_rows` applies, done per run so each run
    answers from its own release context before the providers are merged. A
    stored analysis is left as it is, and so is everything outside the findings.
    """
    from sbomify.apps.vulnerability_scanning.vex import find_in_index, statement_index

    findings = result.get("findings") if isinstance(result, dict) else None
    if not statements or not isinstance(findings, list):
        return result
    index = statement_index(statements)
    annotated: list[Any] = []
    for finding in findings:
        statement = None
        if isinstance(finding, dict) and not finding.get("analysis_state"):
            statement = find_in_index(finding, index)
        if statement is None:
            annotated.append(finding)
            continue
        annotated.append(
            {
                **finding,
                "analysis_state": statement.get("state") or "",
                "analysis_justification": finding.get("analysis_justification") or statement.get("justification") or "",
                "analysis_detail": finding.get("analysis_detail") or statement.get("detail") or "",
            }
        )
    return {**result, "findings": annotated}


def viewer_manages_component(request: Any, component_id: str) -> bool:
    """Whether this reader may see the component's *internal* security picture.

    ``get_component`` is not this check. It returns 200 for any PUBLIC or GATED
    component to anyone, because it also serves the trust-center read path, so a
    view that treats its 200 as authorization grants every authenticated user
    the findings of every published component in the install. The public
    component page deliberately shows no vulnerability data at all, so that is
    a disclosure rather than a redundancy: a workspace publishing a component to
    its trust center is not publishing its CVE inventory, its VEX dispositions
    or which of its findings are known-exploited.

    ``component:read_internal`` is the capability the private component page
    is for: seeing the internal picture is a read, and gating it on
    ``component:manage`` meant the one role that exists to read it -- the
    ``operator``, whose single write is ``artifact:publish_vex`` -- fell
    through to the public page. Its ``may_triage`` was then unreachable from
    any screen.
    """
    return viewer_rights(request, component_id).may_see


@dataclass(frozen=True)
class ViewerRights:
    """What one reader may do with one component's security picture.

    Both verdicts come from a single lookup because both views that ask want
    both: the panel has to know whether to render at all, and whether to offer
    the triage control on each row. Asking separately meant a second Component
    query on every filter change and page turn.
    """

    #: ``component:read_internal``: may see the internal security picture at
    #: all. A read, deliberately: an operator may look without being able to
    #: change anything but a VEX decision.
    may_see: bool
    #: ``artifact:publish_vex``: may record a VEX decision on what they see.
    may_triage: bool
    #: The component's own workspace, which a page may not share with the session.
    team_key: str = ""


def viewer_rights(request: Any, component_id: str) -> ViewerRights:
    """Both verdicts for this reader and this component, from one query."""
    from sbomify.apps.core.authz import can
    from sbomify.apps.core.models import Component

    component = (
        Component.objects.filter(pk=component_id)
        .select_related("team")
        .only("id", "team_id", "visibility", "team__key")
        .first()
    )
    if component is None:
        return ViewerRights(may_see=False, may_triage=False)
    return ViewerRights(
        may_see=bool(can(request, "component:read_internal", component)),
        may_triage=bool(can(request, "artifact:publish_vex", component)),
        team_key=component.team.key or "",
    )
