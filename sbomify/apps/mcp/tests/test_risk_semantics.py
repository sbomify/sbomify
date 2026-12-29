"""The risk tools' numbers must match what the sbomify Vulnerabilities page reports.

The tools read the same findings snapshot as the page, the inventory and the
REST API (``core.services.security_snapshot``): projected ``Finding`` rows,
never a scan's stored result or a VEX document. These pin the ways the module
could still diverge from the UI: a pending or failed rescan shadowing the last
completed result, a VEX decision being ignored, severity buckets an agent can
read in the summary but not reach through the list filter, and findings that
were counted but cannot be listed reading as clean.
"""

from __future__ import annotations

from typing import Any

import pytest

from sbomify.apps.core.models import Component, Product, Release, ReleaseArtifact
from sbomify.apps.mcp.tools import risk
from sbomify.apps.plugins.models import AssessmentRun
from sbomify.apps.sboms.models import SBOM
from sbomify.apps.vulnerability_scanning.findings import sync_findings

CRITICAL = {
    "id": "CVE-2025-11111",
    "severity": "critical",
    "cvss_score": 9.8,
    "component": {"name": "libexample", "version": "1.0.0", "purl": "pkg:pypi/libexample@1.0.0"},
}

# The shape derive_vex_suppressions produces: ids normalised to lowercase,
# packages as a set, product_scoped statements matching on id alone.
NOT_AFFECTED = {
    "ids": {"cve-2025-11111"},
    "state": "not_affected",
    "justification": "code_not_reachable",
    "source": "vex-import",
    "product_scoped": True,
    "packages": set(),
}


def _sbom(
    team,
    name: str = "risk-sbom",
    *,
    component: Component | None = None,
    version: str = "1.0.0",
    sbom_format: str = "cyclonedx",
) -> SBOM:
    component = component or Component.objects.create(name=f"{name}-component", team=team)
    return SBOM.objects.create(
        name=name,
        version=version,
        format=sbom_format,
        format_version="1.6" if sbom_format == "cyclonedx" else "2.3",
        sbom_filename=f"{name}-{version}.json",
        component=component,
    )


def _scan(
    sbom: SBOM,
    findings: list[dict[str, Any]] | None = None,
    *,
    status: str = "completed",
    plugin: str = "osv",
    skipped: bool = False,
    project: bool = True,
    statements: list[dict[str, Any]] | None = None,
) -> AssessmentRun:
    """A security run, projected into Finding rows the way scan completion does it."""
    findings = [CRITICAL] if findings is None else findings
    result: dict[str, Any] = {"summary": {"total_findings": len(findings)}, "findings": findings}
    if skipped:
        result = {"summary": {"total_findings": 0}, "findings": [], "metadata": {"skipped": True}}
    run = AssessmentRun.objects.create(
        sbom=sbom,
        plugin_name=plugin,
        plugin_version="1.0.0",
        plugin_config_hash="",
        category="security",
        run_reason="on_upload",
        status=status,
        result=result if status == "completed" else None,
    )
    if status == "completed" and project:
        sync_findings(run, statements=statements or [])
    return run


@pytest.mark.django_db
def test_pending_rescan_does_not_shadow_the_last_completed_result(mcp_owner):
    """A queued or failed rescan must not make an SBOM read as scanned-and-clean."""
    _, bound, _ = mcp_owner
    sbom = _sbom(bound)
    _scan(sbom)
    _scan(sbom, status="pending")

    picture = risk._snapshot(bound)

    assert picture["assessed_sboms"] == {sbom.id}
    assert risk._counts(picture["findings"])["critical"] == 1

    _scan(sbom, status="failed")
    assert risk._counts(risk._snapshot(bound)["findings"])["critical"] == 1


@pytest.mark.django_db
def test_a_vex_decision_suppresses_the_finding(mcp_owner):
    """A finding the customer dispositioned via VEX must not be reported live.

    Scan completion and VEX re-annotation write the decision onto the projected
    rows, which is where the page reads it, so the agent agrees with the page.
    """
    _, bound, _ = mcp_owner
    sbom = _sbom(bound)
    run = _scan(sbom)
    # A VEX uploaded after the scan re-annotates the run's rows.
    sync_findings(run, statements=[NOT_AFFECTED])

    assert risk._snapshot(bound)["findings"] == []

    rows = risk._snapshot(bound, include_suppressed=True)["findings"]
    assert len(rows) == 1
    assert rows[0]["vex_suppressed"] is True
    assert risk._counts(rows)["total"] == 0


@pytest.mark.django_db
def test_every_summary_bucket_is_reachable_through_the_list_filter(mcp_owner):
    """The name a count appears under is the name the list filter accepts."""
    _, bound, _ = mcp_owner
    _scan(
        _sbom(bound),
        [
            {"id": "CVE-2025-1", "severity": "info", "component": {"name": "a"}},
            {"id": "CVE-2025-2", "severity": "moderate", "component": {"name": "b"}},
        ],
    )

    rows = risk._snapshot(bound)["findings"]
    counts = risk._counts(rows)

    assert counts["info"] == 1
    assert counts["unknown"] == 1
    for row in rows:
        assert risk._severity_bucket(row) in risk.SEVERITIES


def test_severities_mirror_the_shared_rank():
    """SEVERITIES is hand-written to keep imports lazy; hold it to the source."""
    from sbomify.apps.vulnerability_scanning.utils import SEVERITY_RANK

    assert risk.SEVERITIES == (*SEVERITY_RANK, "unknown")


@pytest.mark.django_db
def test_only_the_latest_sbom_per_component_counts(mcp_owner):
    """An older upload of a component must not add its findings to the totals."""
    _, bound, _ = mcp_owner
    old = _sbom(bound, "rolling", version="1.0.0")
    new = _sbom(bound, "rolling", component=old.component, version="2.0.0")
    _scan(old)
    _scan(new, [])

    picture = risk._snapshot(bound)

    assert picture["findings"] == []
    assert picture["assessed_sboms"] == {new.id}


@pytest.mark.django_db
def test_a_release_reads_the_sboms_it_shipped(mcp_owner):
    """A release scope is the artifacts it pinned, not each component's newest upload."""
    _, bound, _ = mcp_owner
    shipped = _sbom(bound, "pinned", version="1.0.0")
    newer = _sbom(bound, "pinned", component=shipped.component, version="2.0.0")
    _scan(shipped)
    _scan(newer, [])
    product = Product.objects.create(name="Pinned product", team=bound)
    release = Release.objects.create(product=product, name="1.0.0")
    ReleaseArtifact.objects.create(release=release, sbom=shipped)

    in_release = risk._release_snapshot(release)

    assert [row["sbom_id"] for row in in_release["findings"]] == [shipped.id]
    assert risk._snapshot(bound)["findings"] == []


@pytest.mark.django_db
def test_two_formats_of_one_build_in_a_release_count_once(mcp_owner):
    """A release often ships CycloneDX and SPDX of one build. The page lists each
    finding once, so the release report, the summary and the list must too."""
    _, bound, _ = mcp_owner
    cyclonedx = _sbom(bound, "twin-cdx")
    spdx = _sbom(bound, "twin-spdx", component=cyclonedx.component, sbom_format="spdx")
    _scan(cyclonedx)
    _scan(spdx)
    product = Product.objects.create(name="Twin product", team=bound)
    release = Release.objects.create(product=product, name="1.0.0")
    ReleaseArtifact.objects.create(release=release, sbom=cyclonedx)
    ReleaseArtifact.objects.create(release=release, sbom=spdx)

    rows = risk._release_snapshot(release, include_suppressed=True)["findings"]

    assert [row["id"] for row in rows] == ["CVE-2025-11111"]
    assert risk._counts(rows)["critical"] == 1


@pytest.mark.django_db
def test_findings_counted_but_not_listed_ask_for_a_reindex(mcp_owner, monkeypatch):
    """The page queues a re-projection for these SBOMs; an agent-only workspace needs it too."""
    from sbomify.apps.vulnerability_scanning import findings

    _, bound, _ = mcp_owner
    sbom = _sbom(bound)
    _scan(sbom, project=False)
    asked: list[set[str]] = []
    monkeypatch.setattr(findings, "request_reindex", lambda sbom_ids: asked.append(set(sbom_ids)) or set())

    risk._snapshot(bound)

    assert asked == [{sbom.id}]


@pytest.mark.django_db
def test_no_tool_path_reads_a_stored_result_or_a_vex_document(mcp_owner, monkeypatch):
    """The point of reading the projection: no scan payload and no VEX file per call."""
    from sbomify.apps.plugins import result_store
    from sbomify.apps.vulnerability_scanning import vex

    _, bound, _ = mcp_owner
    _scan(_sbom(bound))

    def refuse(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("the risk tools must read Finding rows, not stored payloads")

    monkeypatch.setattr(result_store, "load_result", refuse)
    monkeypatch.setattr(vex, "load_vex_suppressions", refuse)

    assert risk._counts(risk._snapshot(bound)["findings"])["critical"] == 1


@pytest.mark.django_db
def test_malicious_packages_lead_the_list(mcp_owner):
    """A malicious package carries no severity, so ranking on severity alone would bury it."""
    _, bound, _ = mcp_owner
    _scan(
        _sbom(bound),
        [
            CRITICAL,
            {"id": "MAL-2025-1", "severity": "unknown", "component": {"name": "evil", "version": "0.0.1"}},
        ],
    )

    rows = risk._snapshot(bound)["findings"]

    assert [row["id"] for row in rows] == ["MAL-2025-1", "CVE-2025-11111"]


@pytest.mark.django_db
def test_a_skipped_run_does_not_count_as_scanned(mcp_owner):
    """A plugin that could not read the artifact stores zero findings; that is not a clean scan."""
    _, bound, _ = mcp_owner
    _scan(_sbom(bound), skipped=True)

    picture = risk._snapshot(bound)

    assert picture["findings"] == []
    assert picture["assessed_sboms"] == set()


@pytest.mark.django_db
def test_one_provider_skipping_leaves_the_sbom_scanned(mcp_owner):
    _, bound, _ = mcp_owner
    sbom = _sbom(bound)
    _scan(sbom, plugin="dependency-track", skipped=True)
    _scan(sbom, plugin="osv")

    picture = risk._snapshot(bound)

    assert picture["assessed_sboms"] == {sbom.id}
    assert risk._counts(picture["findings"])["critical"] == 1


@pytest.mark.django_db
def test_findings_counted_but_not_listed_read_as_unavailable(mcp_owner):
    """A scan whose findings were never projected has totals and no rows.

    Reporting it as clean would be the worst reading available, so its SBOM is
    named as unavailable instead.
    """
    _, bound, _ = mcp_owner
    sbom = _sbom(bound)
    _scan(sbom, project=False)

    picture = risk._snapshot(bound)

    assert picture["findings"] == []
    assert risk._unavailable(picture) == {sbom.id}


def test_a_finding_with_more_aliases_than_fit_says_it_was_cut():
    """Aliases come from scanner output, so their count is the supplier's to choose.

    Each alias was clipped but the list was not, so one finding could push a
    page of ``list_vulnerabilities`` past the response cap after all the work
    was done. The list is capped at the bound the triage prompt uses.
    """
    from sbomify.apps.mcp.tools.risk import _present
    from sbomify.apps.vulnerability_scanning.services.fix_prompt import MAX_ALIASES

    row = {"id": "CVE-2026-1", "aliases": [f"GHSA-{i:04d}-aaaa-bbbb" for i in range(MAX_ALIASES + 40)]}

    shaped = _present(row)

    assert len(shaped["aliases"]) == MAX_ALIASES
    assert shaped["aliases_truncated"] is True
    assert "aliases_truncated" not in _present({"id": "CVE-2026-1", "aliases": ["GHSA-aaaa-bbbb-cccc"]})


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_the_tools_say_when_findings_could_not_be_listed(mcp_owner, make_token):
    """The agent relays the counts, so they must carry the gap, not hide it."""
    from asgiref.sync import sync_to_async

    from .test_artifact_surface import _call
    from .test_protocol import structured

    _, bound, _ = mcp_owner

    def setup() -> None:
        _scan(_sbom(bound), project=False)

    await sync_to_async(setup)()
    token = await sync_to_async(make_token)(["workspace:read"])

    summary = structured(await _call(token, "get_vulnerability_summary"))
    listing = structured(await _call(token, "list_vulnerabilities"))

    assert summary["sboms_unavailable"] == 1
    assert listing["sboms_unavailable"] == 1
    assert listing["items"] == []
