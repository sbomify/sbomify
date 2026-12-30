"""One page of a single assessment run's findings.

The run card on the artifact page renders its header from ``result.summary``,
which is a handful of integers however large the scan was. The findings list is
the part that grows with the SBOM, and building every finding of every plugin
for a page of collapsed accordions is what took that page past the gateway
timeout. This resolves the list for one run, one page at a time, when a reader
opens the card.

Read-time flags are stamped here rather than stored, the same way the
assessments endpoint does it, so a page of findings carries the same KEV, EUVD
and malicious marks wherever it is read from.

Only the page leaves Postgres whole. Resolving the stored result to render
twenty-five rows meant de-TOASTing and parsing every finding the scan produced,
which is most of what opening a card costs: at 4,075 findings the blob is about
12 MB uncompressed and 22.7 ms of the 33 ms the page takes. Filtering and the
toolbar's counts read a small projection, including the title for name searches.
Descriptions and references stay in the database until the page is known.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any
from uuid import UUID

from django.db import connection

from sbomify.apps.core.services.results import ServiceResult
from sbomify.apps.vulnerability_scanning.services.finding_browse import (
    browse_finding_rows,
)

#: The card's filter controls. Its own endpoint, so nothing would collide with
#: the component panel's ``vuln_`` parameters, but naming them keeps a link that
#: carries both readable.
PARAM_PREFIX = "run_"

#: Findings per page in the card. The component panel shows five because it sits
#: in a page full of other cards; this one owns its accordion, so it shows more.
PAGE_SIZE = 25

_CHECK_ORDER = {"error": 0, "fail": 0, "warning": 1, "info": 2, "pass": 4}  # nosec B105 - check outcomes, not credentials


@dataclass(frozen=True)
class RunFindingsPage:
    """One page of a run's findings, plus what the template needs around it."""

    run: Any
    sbom: Any
    is_security: bool
    findings: list[dict[str, Any]]
    page: int
    page_count: int
    has_prev: bool
    has_next: bool
    #: Everything the toolbar renders: the active query, the option lists the
    #: filters offer, and the totals the counts read.
    panel: dict[str, Any]


def _filterable(finding: dict[str, Any]) -> dict[str, Any]:
    """A finding with the flat keys the browse layer reads added to it.

    The card renders raw findings, which carry the references, CVSS, EPSS,
    malicious flag and description its template needs. The browse layer reads a
    flatter shape: ``package``, ``ecosystem``, ``vex_state``, ``vex_suppressed``.
    Rather than convert the card to that shape and lose everything the flat one
    does not carry, the few keys are added alongside. None of them collide with
    a name the template already reads.

    Both the projection and the page pass through here, which is why the alias
    list is normalised here rather than in either of them.
    """
    from sbomify.apps.vulnerability_scanning.vex import SUPPRESSED_STATES

    component = finding.get("component") or {}
    state = finding.get("analysis_state") or ""
    # Only the projection gets aliases as a text array from SQL; the page gets
    # whatever was stored. The template iterates them for the badge list and
    # joins them into the triage payload, so a stored string would render one
    # badge per character and submit the same nonsense to the triage API.
    aliases = finding.get("aliases")
    return {
        **finding,
        "aliases": [str(alias) for alias in aliases] if isinstance(aliases, list) else [],
        "package": component.get("name") or "",
        "ecosystem": component.get("ecosystem") or "",
        "vex_state": state,
        "severity": str(finding.get("severity") or "unknown").lower(),
        "version": component.get("version") or "",
        "vex_suppressed": state in SUPPRESSED_STATES,
    }


#: Every finding in the run, carrying only what a filter or a count reads.
#:
#: ``_matches`` reads the severity, the VEX state, the KEV mark and the search
#: haystack; the haystack includes the advisory title and the package version.
#: The option lists and the KEV and suppressed totals read the same
#: keys again. Nothing in that set is large, and nothing outside it is needed
#: until a row renders, so the projection stops there.
#:
#: Ordinality carries the position in the stored array, which is how a page of
#: these maps back to the findings themselves. Everything is read out as a text
#: scalar or a text array: a raw cursor hands a jsonb column back as the JSON
#: source, so anything left as jsonb here would arrive as a string and quietly
#: iterate as its characters.
_PROJECTION_SQL = """
    SELECT t.ord - 1,
           t.finding ->> 'id',
           t.finding ->> 'status',
           CASE WHEN jsonb_typeof(t.finding -> 'aliases') = 'array'
                THEN ARRAY(SELECT jsonb_array_elements_text(t.finding -> 'aliases'))
                ELSE ARRAY[]::text[] END,
           t.finding ->> 'severity',
           t.finding ->> 'analysis_state',
           t.finding -> 'component' ->> 'name',
           t.finding -> 'component' ->> 'ecosystem',
           COALESCE(NULLIF(t.finding ->> 'title', ''), t.finding ->> 'summary'),
           t.finding -> 'component' ->> 'version'
    FROM {table} run
    CROSS JOIN LATERAL jsonb_array_elements(
        CASE WHEN jsonb_typeof(run.result -> 'findings') = 'array'
             THEN run.result -> 'findings'
             ELSE '[]'::jsonb END
    ) WITH ORDINALITY AS t(finding, ord)
    WHERE run.id = %s AND jsonb_typeof(t.finding) = 'object'
    ORDER BY t.ord
"""

#: The findings themselves, for the handful of positions a page renders. Guarded
#: the same way as the projection: a run rescanned between the two queries comes
#: back empty rather than raising, and a stored array holding anything that is
#: not an object skips it rather than handing the template a string.
_PAGE_SQL = """
    SELECT t.ord - 1, t.finding
    FROM {table} run
    CROSS JOIN LATERAL jsonb_array_elements(
        CASE WHEN jsonb_typeof(run.result -> 'findings') = 'array'
             THEN run.result -> 'findings'
             ELSE '[]'::jsonb END
    ) WITH ORDINALITY AS t(finding, ord)
    WHERE run.id = %s AND t.ord - 1 = ANY(%s) AND jsonb_typeof(t.finding) = 'object'
"""

#: Set on a projected finding, never on a stored one: where it sits in the
#: array. Leading underscore because it is plumbing between the two queries
#: above and not something a row carries onwards.
_POSITION = "_position"


def _stored_findings(run: Any) -> dict[int, dict[str, Any]] | None:
    """An offloaded run's findings by position in the stored array; ``None`` for an inline run.

    The two queries above read the ``result`` column, which an offloaded run no
    longer holds, so its page is cut from the payload itself, fetched once.
    Positions skip what is not an object, the rule the queries apply. Raises
    :class:`ResultObjectMissing` rather than reading an unreachable payload as
    a run that found nothing.
    """
    from sbomify.apps.plugins.result_store import get_result

    if not run.result_object_key:
        return None
    findings = get_result(run.result_object_key).get("findings")
    if not isinstance(findings, list):
        return {}
    return {position: finding for position, finding in enumerate(findings) if isinstance(finding, dict)}


def _text(value: Any) -> str | None:
    """A JSON value as ``->>`` reads it: a string as it is, anything else as its JSON."""
    if value is None:
        return None
    return value if isinstance(value, str) else json.dumps(value)


def _projection_row(position: int, finding: dict[str, Any]) -> tuple[Any, ...]:
    """The projection query's row for a finding already in memory."""
    component = finding.get("component")
    component = component if isinstance(component, dict) else {}
    aliases = finding.get("aliases")
    return (
        position,
        _text(finding.get("id")),
        _text(finding.get("status")),
        [_text(alias) for alias in aliases] if isinstance(aliases, list) else [],
        _text(finding.get("severity")),
        _text(finding.get("analysis_state")),
        _text(component.get("name")),
        _text(component.get("ecosystem")),
        _text(finding.get("title")) or _text(finding.get("summary")),
        _text(component.get("version")),
    )


def _projected_findings(
    run_id: UUID, table: str, stored: dict[int, dict[str, Any]] | None = None
) -> list[dict[str, Any]]:
    """One dict per stored finding, holding the projection and its position.

    ``table`` is formatted into the statement because a table name cannot be a
    bound parameter. It comes from the model's own ``_meta``, never from the
    request. ``stored`` is an offloaded run's findings, projected in memory.
    """
    if stored is not None:
        rows = [_projection_row(position, finding) for position, finding in stored.items()]
    else:
        with connection.cursor() as cursor:
            cursor.execute(_PROJECTION_SQL.format(table=table), [str(run_id)])
            rows = cursor.fetchall()

    return [
        {
            _POSITION: position,
            "id": advisory_id or "",
            "status": status,
            "aliases": aliases or [],
            "severity": severity,
            "analysis_state": state,
            "title": title or "",
            "component": {"name": name, "ecosystem": ecosystem, "version": version},
        }
        for position, advisory_id, status, aliases, severity, state, name, ecosystem, title, version in rows
    ]


def _findings_at(
    run_id: UUID,
    table: str,
    positions: list[int],
    kev_ids: frozenset[str],
    euvd_ids: frozenset[str],
    is_security: bool,
    stored: dict[int, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """The full findings at ``positions``, stamped and in that order.

    The order is taken from ``positions`` rather than from the array, so this
    keeps rendering the page the browse layer chose even if that layer ever
    starts sorting.

    All three read-time marks are security-only, which is where the assessments
    endpoint puts them too: a compliance check reports a standard's field, not
    a package, so there is nothing for KEV or a malicious-package database to
    match against.
    """
    from sbomify.apps.vulnerability_scanning.kev import stamp_exploited
    from sbomify.apps.vulnerability_scanning.malicious import stamp_malicious

    if not positions:
        return []

    if stored is not None:
        by_position = {position: stored[position] for position in positions if position in stored}
    else:
        with connection.cursor() as cursor:
            cursor.execute(_PAGE_SQL.format(table=table), [str(run_id), positions])
            # json.loads because this one is a jsonb column read through a raw
            # cursor, which arrives as the JSON source rather than as a dict.
            # The statement returns objects only, so there is nothing else.
            by_position = {position: json.loads(finding) for position, finding in cursor.fetchall()}

    findings = [by_position[position] for position in positions if position in by_position]
    if is_security:
        findings, _ = stamp_malicious(stamp_exploited(findings, kev_ids, euvd_ids))
    return [_filterable(finding) for finding in findings]


def build_run_findings_page(request: Any, run_id: str, params: Any = None) -> ServiceResult[RunFindingsPage]:
    """Resolve a page of findings for a run the caller may read.

    A run the caller may not read and a run that does not exist give the same
    404: for an assessment this reader has no business with, confirming one
    exists at that id is itself an answer.

    ``params`` is the request's query dict: the page, and the search and filters
    the toolbar posts back.
    """
    from sbomify.apps.plugins.apis import _may_see_security_runs, _readable_sbom
    from sbomify.apps.plugins.models import AssessmentRun
    from sbomify.apps.plugins.result_store import ResultObjectMissing
    from sbomify.apps.plugins.templatetags.plugins_extras import vulnerability_findings
    from sbomify.apps.vulnerability_scanning.euvd import euvd_ids_for_serialization
    from sbomify.apps.vulnerability_scanning.kev import kev_ids_for_serialization, stamp_exploited
    from sbomify.apps.vulnerability_scanning.services.finding_browse import parse_finding_query

    missing: ServiceResult[RunFindingsPage] = ServiceResult.failure("Assessment run not found", status_code=404)
    try:
        # The id reaches this from a template, so a value that is not a UUID at
        # all is a 404 rather than the ValidationError the field lookup raises.
        UUID(str(run_id))
    except ValueError:
        return missing

    # Deferred because the two queries below read it in pieces, and because the
    # card's template asks this object for its id and its category only. Loading
    # it here would put the whole blob back on the request.
    run = AssessmentRun.objects.defer("result").filter(id=run_id).first()
    if run is None:
        return missing
    sbom = _readable_sbom(request, str(run.sbom_id))
    if sbom is None:
        return missing
    is_security = run.category == "security"
    # A public component admits any reader, but not to its security scans.
    if is_security and not _may_see_security_runs(request, sbom):
        return missing

    kev_ids = kev_ids_for_serialization() if is_security else frozenset()
    euvd_ids = euvd_ids_for_serialization() if is_security else frozenset()

    table = AssessmentRun._meta.db_table
    try:
        stored = _stored_findings(run)
    except ResultObjectMissing:
        return ServiceResult.failure("This run's findings could not be loaded.", status_code=503)
    findings = _projected_findings(run.id, table, stored)
    if is_security:
        # Scanner status markers ride the same array and are not
        # vulnerabilities, the filter the eager list used to apply. Both signals
        # it reads, the id prefix and the status, are in the projection.
        findings = vulnerability_findings(findings)
        # The KEV filter and the KEV total are both counted over the whole run,
        # so the mark is stamped here as well as on the page. Its two inputs,
        # the advisory id and its aliases, are in the projection too.
        findings = stamp_exploited(findings, kev_ids, euvd_ids)
    else:
        # Checks come in the plugin's own order; the reader wants what failed
        # first. Stable, so checks of one outcome keep the plugin's order.
        findings = sorted(findings, key=lambda finding: _CHECK_ORDER.get(finding.get("status") or "", 3))

    query = parse_finding_query(params if params is not None else {}, prefix=PARAM_PREFIX, default_per_page=PAGE_SIZE)
    panel = browse_finding_rows([_filterable(finding) for finding in findings], query)
    positions = [row[_POSITION] for row in panel["rows"]]
    panel["rows"] = _findings_at(run.id, table, positions, kev_ids, euvd_ids, is_security, stored)
    return ServiceResult.success(
        RunFindingsPage(
            run=run,
            sbom=sbom,
            is_security=is_security,
            findings=panel["rows"],
            page=panel["page"],
            page_count=panel["page_count"],
            has_prev=panel["has_prev"],
            has_next=panel["has_next"],
            panel=panel,
        )
    )
