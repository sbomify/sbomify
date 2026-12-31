"""Vulnerability and risk-posture tools.

Vulnerability findings are produced by security-category assessment plugins (OSV,
Dependency-Track). The numbers an agent reports have to match the numbers a human
sees, so these tools read the same findings snapshot as the Vulnerabilities page,
the component inventory and the REST API
(``core.services.security_snapshot.build_component_security_picture``) rather
than re-deriving any of it:

* It reads the projected ``Finding`` rows, never a scan's stored result or a VEX
  document, so a call costs what is open now rather than the scan history.
* It reads each component at its newest SBOM, or at the SBOMs a release shipped,
  and each SBOM at the newest completed run per provider.
* It folds providers' findings by alias. Providers report the same issue under
  different ids (Dependency-Track the CVE, OSV the GHSA with the CVE as an
  alias), so summing them would report roughly double the real figure.
* It carries the VEX state scan completion and VEX re-annotation wrote onto the
  rows, so a finding a customer dispositioned as ``not_affected`` reads as
  suppressed, not live.
* It ranks findings the way the page does: malicious packages, known exploited,
  past the fix-by date, then severity.

Everything user-facing that originates in scanner output over supplier-supplied
SBOM content is passed through ``limits.untrusted`` before it reaches the model.
"""

from __future__ import annotations

from collections.abc import Callable
from functools import partial
from typing import TYPE_CHECKING, Any, Literal
from uuid import uuid4

from django.core.cache import cache
from mcp.server.fastmcp.exceptions import ToolError

from .. import serializers
from ..auth import Principal, require
from ..limits import untrusted
from ._base import MAX_PAGE_SIZE, clamp_page, mcp_tool, resolve_workspace, run_db
from .catalog import _get_release, _lookup_component, _lookup_product, _lookup_release

if TYPE_CHECKING:
    from mcp.server.fastmcp import FastMCP

# Mirrors utils.SEVERITY_RANK plus the no-severity bucket. Hand-written rather
# than derived so this module keeps its imports lazy; test_risk_semantics
# asserts the two stay in sync.
SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")


def _snapshot(
    team: Any,
    component_ids: list[Any] | None = None,
    *,
    sbom_overrides: dict[str, list[str]] | None = None,
    release_id: Any = None,
    include_suppressed: bool = False,
) -> dict[str, Any]:
    """The findings snapshot of ``team``'s BOM components, as the Vulnerabilities page reads it.

    ``component_ids`` narrows it; ``None`` reads every BOM component in the
    workspace. ``sbom_overrides`` and ``release_id`` read the SBOMs a release
    shipped instead of each component's newest, at the runs that cover that
    release. ``include_suppressed`` also returns the rows a VEX decision closed.
    """
    from sbomify.apps.core.models import Component
    from sbomify.apps.core.services.security_snapshot import build_component_security_picture
    from sbomify.apps.vulnerability_scanning import findings

    components = Component.objects.filter(team=team, component_type=Component.ComponentType.BOM)
    if component_ids is not None:
        components = components.filter(id__in=component_ids)
    names = dict(components.values_list("id", "name"))
    picture = build_component_security_picture(
        list(names),
        names,
        team.patch_sla_days or {},
        sbom_overrides=sbom_overrides,
        release_id=release_id,
        include_suppressed=include_suppressed,
    )
    picture["findings"] = _fold(picture["findings"])
    if unavailable := _unavailable(picture):
        # The page queues a re-projection for these, so a workspace only an
        # agent reads gets one too. It dedupes through the cache.
        findings.request_reindex(unavailable)
    return picture


def _fold(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per vulnerability per package per component, as the page lists them.

    A release can pin two SBOMs of one component, usually CycloneDX and SPDX of
    one build, and the snapshot reports each finding once per SBOM. Open and
    suppressed rows fold apart, like the page, and the snapshot's order stays.
    """
    from sbomify.apps.vulnerability_scanning.services.workspace_vulnerabilities import fold_occurrences

    kept = {id(row) for row in fold_occurrences([row for row in rows if not row.get("suppressed")])}
    kept |= {id(row) for row in fold_occurrences([row for row in rows if row.get("suppressed")])}
    return [row for row in rows if id(row) in kept]


def _release_snapshot(release_obj: Any, *, include_suppressed: bool = False) -> dict[str, Any]:
    """The snapshot of the ``bom_type=sbom`` artifacts a release shipped.

    The bom_type filter matches ``posture.build_release_vuln_posture``: a
    release also tags VEX rows (stored in the SBOM table), and reading those as
    SBOMs would report them forever "unscanned".
    """
    from sbomify.apps.sboms.models import SBOM

    overrides: dict[str, list[str]] = {}
    for sbom_id, component_id in release_obj.artifacts.filter(
        sbom__isnull=False, sbom__bom_type=SBOM.BomType.SBOM
    ).values_list("sbom_id", "sbom__component_id"):
        overrides.setdefault(component_id, []).append(sbom_id)
    return _snapshot(
        release_obj.product.team,
        list(overrides),
        sbom_overrides=overrides,
        release_id=release_obj.id,
        include_suppressed=include_suppressed,
    )


def _unavailable(picture: dict[str, Any]) -> set[str]:
    """SBOMs whose scans report findings that have no rows to list yet.

    Their findings are missing from the list and the counts, not absent, so
    the tools name them rather than read them as clean.
    """
    return {sbom_id for sbom_ids in picture["summary_only_sboms"].values() for sbom_id in sbom_ids}


def _severity_bucket(row: dict[str, Any]) -> str:
    """The severity bucket a row lands in; anything unrecognised is ``unknown``.

    Shared by the summary tally and the list filter so that a count read from
    `get_vulnerability_summary` is always reachable through
    `list_vulnerabilities(severity=...)` with the same name.
    """
    severity = row.get("severity")
    return severity if severity in SEVERITIES else "unknown"


def _counts(rows: list[dict[str, Any]]) -> dict[str, int]:
    """Severity tally over live (non-VEX-suppressed) findings."""
    counts = dict.fromkeys(("total", *SEVERITIES), 0)
    for row in rows:
        if row.get("vex_suppressed"):
            continue
        counts[_severity_bucket(row)] += 1
        counts["total"] += 1
    return counts


def _scoped_snapshot(
    principal: Principal,
    *,
    product_id: str | None,
    component_id: str | None,
    release_id: str | None,
) -> tuple[Callable[..., dict[str, Any]], dict[str, Any], Any]:
    """A reader of the findings snapshot narrowed to the requested scope, that scope, and its workspace.

    Each id is resolved first, so an unknown or out-of-workspace id raises a
    uniform not-found rather than silently matching nothing. Otherwise a typo
    would return an all-zero report that an agent would relay as "no known
    vulnerabilities".
    """
    if sum(1 for value in (product_id, component_id, release_id) if value is not None) > 1:
        # Silently honouring one and ignoring the rest would hand back numbers
        # for a scope the agent did not ask about, labelled plausibly enough to
        # be relayed as the answer.
        raise ToolError("Pass at most one of product_id, component_id or release_id.")

    team = resolve_workspace(principal)
    require(principal, "workspace:read", team)

    if release_id is not None:
        # Workspace-scoped lookup only: this tool's declared action is
        # workspace:read, which already covers every finding in the workspace.
        # Demanding release:read for the narrowing would advertise-then-refuse
        # a token scoped to exactly the declared action.
        release_obj = _lookup_release(principal, release_id)
        return partial(_release_snapshot, release_obj), {"release_id": release_id}, team

    if component_id is not None:
        component = _lookup_component(principal, component_id)
        return partial(_snapshot, team, [component.id]), {"component_id": component_id}, team

    if product_id is not None:
        from sbomify.apps.core.models import Component

        product = _lookup_product(principal, product_id)
        members = list(Component.objects.filter(team=team, products__id=product.id).values_list("id", flat=True))
        return partial(_snapshot, team, members), {"product_id": product_id}, team

    return partial(_snapshot, team), {"workspace": team.key}, team


#: How long the pages after the first are cut from the list the first one built.
LISTING_CACHE_SECONDS = 300


def _keep_listing(key: str, rows: list[dict[str, Any]], unavailable: int) -> None:
    """Keep a listing for its later pages, in blocks, so a page reads its own rows and not every row.

    A new listing is written over the one before it, so a caller who asks for the first page again
    and again leaves one behind. Each block names its listing, so a page never mixes two.
    """
    listing = uuid4().hex
    cache.set_many(
        {
            f"{key}:{start // MAX_PAGE_SIZE}": (listing, rows[start : start + MAX_PAGE_SIZE])
            for start in range(0, len(rows), MAX_PAGE_SIZE)
        },
        LISTING_CACHE_SECONDS,
    )
    cache.set(key, (listing, len(rows), unavailable), LISTING_CACHE_SECONDS)


def _kept_page(key: str, team: Any, start: int, size: int) -> tuple[list[dict[str, Any]], int, int] | None:
    """The rows from ``start`` of the listing kept under ``key``, its total and its unavailable SBOMs.

    ``None`` when any of it is gone, or when an SBOM on the page has left the workspace since.
    """
    from sbomify.apps.sboms.models import SBOM

    kept = cache.get(key)
    if kept is None:
        return None
    listing, total, unavailable = kept
    end = min(start + size, total)
    keys = [f"{key}:{block}" for block in range(start // MAX_PAGE_SIZE, -(-end // MAX_PAGE_SIZE))]
    held = cache.get_many(keys)
    blocks = [held[block][1] for block in keys if block in held and held[block][0] == listing]
    if len(blocks) != len(keys):
        return None
    offset = start % MAX_PAGE_SIZE
    rows = [row for block in blocks for row in block][offset : offset + size]
    sbom_ids = {row["sbom_id"] for row in rows}
    if SBOM.objects.filter(component__team=team, id__in=sbom_ids).count() != len(sbom_ids):
        return None
    return rows, total, unavailable


def _present(row: dict[str, Any], *, concise: bool = False) -> dict[str, Any]:
    """Shape one finding row for an agent.

    ``id``, ``package``, ``version`` and ``ecosystem`` originate in scanner
    output over supplier-supplied SBOM content, so each is truncated by
    ``untrusted``.

    ``concise`` keeps what an agent needs to decide whether a finding matters
    and drops what it needs to act on one. A page of twenty-five findings is
    the most context-hungry response this server produces, and an agent
    answering "is anything critical here?" pays for the identifiers of every
    row it is about to ignore.
    """
    if concise:
        return serializers.compact(
            {
                "id": untrusted(row.get("id"), limit=128),
                "severity": row.get("severity"),
                "package": untrusted(row.get("package"), limit=512),
                "version": untrusted(row.get("version"), limit=128),
                "malicious": row.get("malicious") or None,
                "known_exploited": row.get("kev") or None,
                "suppressed": row.get("vex_suppressed") or None,
            }
        )
    # Aliases are scanner output too, so their count is capped as well as
    # their length, at the bound the triage prompt uses.
    from sbomify.apps.vulnerability_scanning.services.fix_prompt import MAX_ALIASES

    aliases = row.get("aliases") or []
    advisory = untrusted(row.get("id"), limit=128)
    return serializers.compact(
        {
            "id": advisory,
            # The same id under the name get_fix_prompt takes, so a row passes to it as it is.
            "advisory": advisory,
            "severity": row.get("severity"),
            "package": untrusted(row.get("package"), limit=512),
            "version": untrusted(row.get("version"), limit=128),
            "ecosystem": untrusted(row.get("ecosystem"), limit=64),
            "purl": untrusted(row.get("purl"), limit=512) or None,
            "aliases": [untrusted(alias, limit=128) for alias in aliases[:MAX_ALIASES]] or None,
            "aliases_truncated": len(aliases) > MAX_ALIASES or None,
            "cvss_score": row.get("cvss_score"),
            "fixed_version": untrusted(row.get("fixed"), limit=128) or None,
            "suppressed": row.get("vex_suppressed") or None,
            "suppression_state": row.get("vex_state") or None,
            # The two flags the UI badges and ranks on. Malicious packages
            # (OpenSSF records) carry no severity, so without this marker they
            # would read as ignorable "unknown" findings; kev marks CISA
            # known-exploited CVEs.
            "malicious": row.get("malicious") or None,
            "known_exploited": row.get("kev") or None,
            "component_id": row.get("component_id"),
            "component_name": row.get("component_name"),
            "sbom_id": row.get("sbom_id"),
            "providers": row.get("sources") or None,
        }
    )


def register_tools(mcp: FastMCP) -> None:
    @mcp_tool(mcp, "get_vulnerability_summary", "workspace:read")
    async def get_vulnerability_summary(
        principal: Principal,
        product_id: str | None = None,
        component_id: str | None = None,
        release_id: str | None = None,
    ) -> dict[str, Any]:
        """Vulnerability severity counts, workspace-wide or narrowed to one scope.

        Pass at most one of `product_id`, `component_id` or `release_id`. With no
        filter, reports the whole workspace.

        Counts exclude findings the customer has dispositioned via VEX (reported
        separately as `suppressed`), and match what the sbomify Vulnerabilities
        page shows. `sboms_unavailable`, when present, counts SBOMs whose scans
        report findings that cannot be listed yet: their findings are missing
        from the counts, not absent.
        """

        def query() -> dict[str, Any]:
            snapshot, scope, _team = _scoped_snapshot(
                principal, product_id=product_id, component_id=component_id, release_id=release_id
            )
            picture = snapshot(include_suppressed=True)
            rows = picture["findings"]
            unavailable = _unavailable(picture)
            return {
                "scope": scope,
                "severity_counts": _counts(rows),
                "suppressed": sum(1 for row in rows if row.get("vex_suppressed")),
                "sboms_scanned": len(picture["assessed_sboms"]),
                **({"sboms_unavailable": len(unavailable)} if unavailable else {}),
            }

        return await run_db(query)

    @mcp_tool(mcp, "list_vulnerabilities", "workspace:read")
    async def list_vulnerabilities(
        principal: Principal,
        product_id: str | None = None,
        component_id: str | None = None,
        release_id: str | None = None,
        severity: str | None = None,
        include_suppressed: bool = False,
        response_format: Literal["detailed", "concise"] = "detailed",
        page: int = 1,
        page_size: int = 25,
    ) -> dict[str, Any]:
        """Individual vulnerability findings, in the order the Vulnerabilities page lists them.

        Malicious packages lead, then known-exploited findings, then those past
        their fix-by date, then severity.

        `severity` filters to one of critical, high, medium, low, info, unknown.
        Findings the customer has dispositioned via VEX are excluded unless
        `include_suppressed` is set; when included they carry `suppressed: true`
        and the state that suppressed them.

        Each finding names the package and version it affects plus the component
        and SBOM it was found in, so it can be traced back to what ships it. A
        detailed row carries `get_fix_prompt`'s arguments under its parameter
        names, `advisory` included, so pass them as they are.
        `response_format` "concise" drops the component, SBOM, provider, CVSS
        and fix fields, keeping the advisory, severity, package and the
        malicious and known-exploited markers. Use it when triaging what
        matters and "detailed" when acting on one.

        Narrow with `product_id` or `component_id` on a large workspace: the
        first page folds every open finding in scope across providers. The
        pages after it continue that list for a few minutes. Ask for page 1
        again to see what changed since. That starts a new list, so go on with
        its page 2, not with the page that was next, or rows are skipped. Calls
        with the same token and filters share one list. `sboms_unavailable`,
        when present, counts SBOMs whose scans report findings that cannot be
        listed yet, so they are not in the list.
        """

        def query() -> dict[str, Any]:
            snapshot, scope, team = _scoped_snapshot(
                principal, product_id=product_id, component_id=component_id, release_id=release_id
            )
            wanted = severity.strip().lower() if severity else ""
            if severity and wanted not in SEVERITIES:
                # An unrecognised name ("moderate", "warning") must not
                # read as an empty-but-valid result: the agent would
                # relay "none found" for findings that exist under a
                # bucket it did not guess.
                raise ToolError(f"Unknown severity {severity!r}; expected one of: {', '.join(SEVERITIES)}.")

            safe_page, safe_size = clamp_page(page, page_size)
            start = (safe_page - 1) * safe_size
            [(scope_name, scope_id)] = scope.items()
            key = (
                f"mcp-vulnerabilities:v1:{team.pk}:{principal.credential_kind}:{principal.credential_id}"
                f":{scope_name}:{scope_id}:{wanted}:{include_suppressed}"
            )
            # The first page always reads what is open now, so an agent that starts over sees its own changes.
            kept = _kept_page(key, team, start, safe_size) if safe_page > 1 else None
            if kept is None:
                picture = snapshot(include_suppressed=include_suppressed)
                rows = [row for row in picture["findings"] if not wanted or _severity_bucket(row) == wanted]
                kept = rows[start : start + safe_size], len(rows), len(_unavailable(picture))
                if len(rows) > safe_size:
                    _keep_listing(key, rows, kept[2])
                else:
                    cache.delete(key)
            shown, total, unavailable = kept
            page_of = serializers.paginated(
                [_present(row, concise=response_format == "concise") for row in shown],
                page=safe_page,
                page_size=safe_size,
                total=total,
            )
            if unavailable:
                page_of["sboms_unavailable"] = unavailable
            return page_of

        return await run_db(query)

    # also_requires workspace:read: the report folds in the vulnerability and
    # compliance posture that the sibling tools gate behind workspace:read —
    # release:read alone (a member of the `publish` preset, minted for CI
    # upload tokens) must not unlock the workspace's security posture.
    @mcp_tool(mcp, "get_release_risk_report", "release:read", also_requires=("workspace:read",))
    async def get_release_risk_report(principal: Principal, release_id: str) -> dict[str, Any]:
        """One-call risk posture for a release.

        Combines the release, its tagged artifacts, vulnerability severity counts
        and compliance assessment status. Prefer this over calling `get_release`,
        `get_vulnerability_summary` and `get_assessments` separately. It is the
        intended answer to "how risky is this release?".
        """

        def query() -> dict[str, Any]:
            from sbomify.apps.plugins.models import AssessmentRun
            from sbomify.apps.plugins.sdk.enums import AssessmentCategory
            from sbomify.apps.sboms.models import SBOM

            release_obj = _get_release(principal, release_id)
            # also_requires declares the scope; this is the role half of it.
            # _get_release checks release:read, which is READ_INTERNAL_OR_BOT and
            # so admits a bot, while the posture below is what workspace:read
            # guards everywhere else. Without this a CI token reads the security
            # posture that get_vulnerability_summary refuses it, which is the
            # leak the comment on this tool's registration warns about.
            require(principal, "workspace:read", release_obj.product.team)
            # Ids and the BOM type are all the counts need, so no row becomes a
            # model instance and no SBOM or document is joined in whole.
            artifacts = list(release_obj.artifacts.values_list("sbom_id", "sbom__bom_type", "document_id"))
            # Two scopes, split like the release surfaces split them. Security
            # scanning covers bom_type=sbom only (a tagged VEX or CBOM row can
            # never earn a security run, so counting one would report it
            # forever "unscanned" — posture.build_release_vuln_posture filters
            # the same way). Compliance keeps every SBOM-table artifact: the
            # crypto/PQC plugins are compliance-category and run on CBOMs.
            sbom_ids = [sbom_id for sbom_id, _, _ in artifacts if sbom_id]
            scannable_ids = [
                sbom_id for sbom_id, bom_type, _ in artifacts if sbom_id and bom_type == SBOM.BomType.SBOM.value
            ]

            picture = _release_snapshot(release_obj, include_suppressed=True)
            rows = picture["findings"]
            scanned = picture["assessed_sboms"]
            unavailable = _unavailable(picture)

            # Latest per (sbom, plugin) resolved in the database; only
            # plugin_name and status are read, so the result blob stays deferred.
            compliance_runs = (
                AssessmentRun.objects.filter(sbom_id__in=sbom_ids)
                .exclude(category=AssessmentCategory.SECURITY.value)
                .order_by("sbom_id", "plugin_name", "-created_at", "-id")
                .distinct("sbom_id", "plugin_name")
                .defer("result")
            )
            compliance: dict[str, list[str]] = {}
            for run in compliance_runs:
                compliance.setdefault(run.plugin_name, []).append(run.status)

            return serializers.compact(
                {
                    "release": serializers.release(release_obj, detail=True),
                    "product": {"id": release_obj.product.id, "name": release_obj.product.name},
                    "artifact_counts": {
                        # Every BOM kind the release ships, not just the
                        # scannable ones: this is the agent's answer to "what
                        # is in this release", and a release carrying a CBOM
                        # and a VEX alongside its SBOM ships three. The
                        # SBOM-only counts are the scan fields below.
                        "boms": len(sbom_ids),
                        "documents": sum(1 for _, _, document_id in artifacts if document_id),
                    },
                    "severity_counts": _counts(rows),
                    "suppressed": sum(1 for row in rows if row.get("vex_suppressed")),
                    "sboms_scanned": len(scanned),
                    "unscanned_sboms": len(set(scannable_ids) - scanned),
                    "sboms_unavailable": len(unavailable) or None,
                    "compliance": {
                        plugin: {"runs": len(statuses), "statuses": sorted(set(statuses))}
                        for plugin, statuses in compliance.items()
                    },
                }
            )

        return await run_db(query)
