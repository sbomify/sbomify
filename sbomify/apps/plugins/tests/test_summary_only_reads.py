"""Readers that show a run's status or counts read the newest runs, and no findings.

A run's ``result`` holds its whole findings list, up to a few MB, and an SBOM
rescanned hourly has hundreds of runs. A badge, a card or a Trust Center row
needs each plugin's newest run, and from it only the summary and metadata.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from random import Random
from typing import Any

import pytest
from django.contrib.auth.models import AnonymousUser
from django.db import connection
from django.test import RequestFactory
from django.test.utils import CaptureQueriesContext

from sbomify.apps.core.models import Component, Product
from sbomify.apps.core.tests.shared_fixtures import register_plugin
from sbomify.apps.plugins.apis import get_sbom_assessment_badge, get_sbom_assessments
from sbomify.apps.plugins.latest import status_runs
from sbomify.apps.plugins.models import AssessmentRun
from sbomify.apps.plugins.public_assessment_utils import (
    get_component_assessment_status,
    get_components_latest_sbom_assessments_batch,
    get_products_latest_sbom_assessments_batch,
    get_sbom_passing_assessments,
)
from sbomify.apps.sboms.models import SBOM, ProductComponent

pytestmark = pytest.mark.django_db

# The whole column, as opposed to a ``result -> 'summary'`` slice of it.
WHOLE_RESULT = re.compile(r'"plugins_assessment_runs"\."result"(?!\s*->)')

VULNERABLE = {
    "summary": {"total_findings": 1, "by_severity": {"high": 1}},
    "findings": [{"id": "CVE-2026-0001", "severity": "high"}],
}
PASSING = {
    "summary": {"total_findings": 3, "pass_count": 3, "fail_count": 0, "error_count": 0, "warning_count": 0},
    "metadata": {"standard_name": "NTIA Minimum Elements", "standard_version": "2021"},
    "findings": [{"id": f"check-{i}", "status": "pass"} for i in range(3)],
}
SKIPPED = {"summary": {"total_findings": 0}, "metadata": {"skipped": True}, "findings": []}


def _run(sbom: SBOM, plugin: str, category: str, result: dict[str, Any]) -> None:
    register_plugin(plugin, category)
    AssessmentRun.objects.create(
        sbom=sbom,
        plugin_name=plugin,
        plugin_version="1.0.0",
        plugin_config_hash="",
        category=category,
        run_reason="on_upload",
        status="completed",
        result=result,
    )


@pytest.fixture
def scanned(sample_team_with_owner_member) -> SBOM:
    """A public SBOM rescanned five times, plus one passing compliance check."""
    component = Component.objects.create(
        name="scanned", team=sample_team_with_owner_member.team, visibility=Component.Visibility.PUBLIC
    )
    sbom = SBOM.objects.create(
        name="app",
        version="1.0.0",
        format="cyclonedx",
        format_version="1.6",
        sbom_filename="a.json",
        component=component,
    )
    for _ in range(5):
        _run(sbom, "osv", "security", VULNERABLE)
    _run(sbom, "ntia-minimum-elements-2021", "compliance", PASSING)
    return sbom


def _whole_result_reads(queries: CaptureQueriesContext) -> list[str]:
    return [query["sql"] for query in queries if WHOLE_RESULT.search(query["sql"])]


def test_without_history_only_the_newest_runs_are_read_whole(scanned, sample_team_with_owner_member):
    request = RequestFactory().get(f"/api/v1/plugins/assessments/{scanned.id}")
    request.user = sample_team_with_owner_member.user

    with CaptureQueriesContext(connection) as queries:
        response = get_sbom_assessments(request, str(scanned.id), findings_limit=1, include_history=False)

    assert {run.plugin_name for run in response.latest_runs} == {"osv", "ntia-minimum-elements-2021"}
    reads = _whole_result_reads(queries)
    assert reads
    assert all('"plugins_assessment_runs"."id" IN' in sql for sql in reads)


def test_the_badge_reads_no_findings(scanned, sample_team_with_owner_member):
    request = RequestFactory().get(f"/api/v1/plugins/assessments/{scanned.id}/badge")
    request.user = sample_team_with_owner_member.user

    with CaptureQueriesContext(connection) as queries:
        badge = get_sbom_assessment_badge(request, str(scanned.id))

    assert (badge.failing_count, badge.passing_count) == (1, 1)
    assert not _whole_result_reads(queries)


def test_the_badge_counts_runs_saved_before_the_summary_columns(scanned, sample_team_with_owner_member):
    """Runs saved before migration 0015 hold their summary and skip flag only
    inside ``result`` until ``backfill_result_summaries`` runs, so for them the
    badge reads the slices of ``result`` and not the stored columns."""
    _run(scanned, "dependency-track", "security", SKIPPED)
    request = RequestFactory().get(f"/api/v1/plugins/assessments/{scanned.id}/badge")
    request.user = sample_team_with_owner_member.user
    from_the_columns = get_sbom_assessment_badge(request, str(scanned.id))

    AssessmentRun.objects.filter(sbom=scanned).update(result_summary=None, result_skipped=None)
    badge = get_sbom_assessment_badge(request, str(scanned.id))

    assert (badge.failing_count, badge.passing_count, badge.skipped_count) == (1, 1, 1)
    assert badge == from_the_columns


def test_trust_center_batches_read_no_findings(scanned):
    component = scanned.component
    product = Product.objects.create(name="p", team=component.team, is_public=True)
    ProductComponent.objects.create(product=product, component=component)

    with CaptureQueriesContext(connection) as queries:
        by_product = get_products_latest_sbom_assessments_batch([product])
        by_component = get_components_latest_sbom_assessments_batch([component])

    assert [a.plugin_name for a in by_product[str(product.id)]] == ["ntia-minimum-elements-2021"]
    [passing] = by_component[str(component.id)]
    assert (passing.standard_name, passing.pass_count) == ("NTIA Minimum Elements", 3)
    assert not _whole_result_reads(queries)


def test_a_moved_run_keeps_its_counts_out_of_the_status(scanned):
    """Its columns stay behind when the payload moves, but a status is only read from a run that is whole."""
    run = AssessmentRun.objects.get(sbom=scanned, plugin_name="ntia-minimum-elements-2021")
    AssessmentRun.objects.filter(pk=run.pk).update(result=None, result_object_key="assessment-results/moved.json")

    assert [moved.result for moved in status_runs([run.pk], "plugin_name")] == [{}]
    assert get_sbom_passing_assessments(str(scanned.id)) == []


def test_the_newest_run_decides_whether_a_plugin_is_public(scanned):
    """Scans are left out after the newest run is picked: a plugin that records scans now shows no older check."""
    _run(scanned, "ntia-minimum-elements-2021", "security", PASSING)

    assert get_sbom_passing_assessments(str(scanned.id)) == []


def _blocks_read(call: Callable[[], Any]) -> int:
    """How many database pages the run queries of ``call`` read, those of a value stored out of line included."""
    with CaptureQueriesContext(connection) as queries:
        call()
    selects = [q["sql"] for q in queries if AssessmentRun._meta.db_table in q["sql"] and q["sql"].startswith("SELECT")]
    assert selects
    blocks = 0
    with connection.cursor() as cursor:
        for sql in selects:
            cursor.execute("EXPLAIN (ANALYZE, BUFFERS, SERIALIZE TEXT, FORMAT JSON) " + sql)
            [plan] = cursor.fetchone()[0]
            blocks += sum(
                part["Shared Hit Blocks"] + part["Shared Read Blocks"] for part in (plan["Plan"], plan["Serialization"])
            )
    return blocks


@pytest.mark.parametrize(
    "reader", ["component page", "artifact page", "product rows", "component rows", "public badge", "member badge"]
)
def test_no_page_of_a_scan_result_is_read_for_a_status(scanned, sample_team_with_owner_member, reader):
    """A key read out of ``result`` makes Postgres load all of it, so leaving the
    findings out of the answer did not leave them on disk."""
    component = scanned.component
    product = Product.objects.create(name="p", team=component.team, is_public=True)
    ProductComponent.objects.create(product=product, component=component)
    outsider, member = RequestFactory().get("/"), RequestFactory().get("/")
    outsider.user, member.user = AnonymousUser(), sample_team_with_owner_member.user
    read = {
        "component page": lambda: get_component_assessment_status(component),
        "artifact page": lambda: get_sbom_passing_assessments(str(scanned.id)),
        "product rows": lambda: get_products_latest_sbom_assessments_batch([product]),
        "component rows": lambda: get_components_latest_sbom_assessments_batch([component]),
        "public badge": lambda: get_sbom_assessment_badge(outsider, str(scanned.id)),
        "member badge": lambda: get_sbom_assessment_badge(member, str(scanned.id)),
    }[reader]
    before = _blocks_read(read)

    # Random text hardly compresses, so the value fills some 100 pages of its own.
    noise = Random(1)
    findings = [{"id": f"CVE-2026-{i:04}", "description": noise.randbytes(1000).hex()} for i in range(400)]
    scan = AssessmentRun.objects.filter(sbom=scanned, plugin_name="osv").latest("created_at", "id")
    scan.result = {**VULNERABLE, "findings": findings}
    scan.save()

    one_key = _blocks_read(lambda: AssessmentRun.objects.values_list("result__summary").get(pk=scan.pk))
    assert one_key > 50
    assert _blocks_read(read) < before + 10

    if reader != "member badge":
        # Without its summary column a scan has only ``result`` to read, and no public page wants a scan at all.
        AssessmentRun.objects.filter(pk=scan.pk).update(result_summary=None)
        assert _blocks_read(read) < before + 10
