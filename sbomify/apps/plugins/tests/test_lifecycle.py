"""Vulnerability lifecycle: first-seen, resolved, age and MTTR.

Most of these guard one rule: **absent from a scan does not mean fixed**. The
naive reading marks a component remediated exactly when scanning breaks, which
makes MTTR look best at the worst moment.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from django.utils import timezone

from sbomify.apps.plugins.lifecycle import record_run, run_scanned
from sbomify.apps.plugins.models import AssessmentRun, VulnerabilityLifecycle

pytestmark = pytest.mark.django_db


def _result(*advisory_ids, skipped: bool = False, error: bool = False, severity: str = "high") -> dict:
    findings = [{"id": aid, "severity": severity} for aid in advisory_ids]
    result: dict = {"summary": {"total_findings": len(findings)}, "findings": findings}
    if error:
        # What every scanner stores when it could not scan: a completed run
        # carrying one operational finding, told apart by the summary alone.
        result["findings"] = [{"id": "scanner:error", "status": "error", "severity": "high"}]
        result["summary"] = {"total_findings": 1, "error_count": 1}
        result["metadata"] = {"error": True}
    if skipped:
        result["metadata"] = {"skipped": True}
    return result


def _run(sbom, *, plugin: str = "osv", status: str = "completed", **kwargs) -> AssessmentRun:
    return AssessmentRun.objects.create(
        sbom=sbom,
        plugin_name=plugin,
        plugin_version="1.0.0",
        category="security",
        status=status,
        result=_result(**kwargs) if "advisory_ids" not in kwargs else None,
    )


def _scan(
    sbom, *advisory_ids, plugin: str = "osv", status: str = "completed", skipped: bool = False, error: bool = False
):
    run = AssessmentRun.objects.create(
        sbom=sbom,
        plugin_name=plugin,
        plugin_version="1.0.0",
        category="security",
        status=status,
        result=_result(*advisory_ids, skipped=skipped, error=error),
    )
    return record_run(run)


class TestEvidence:
    def test_a_completed_scan_carries_evidence(self, sample_sbom):
        run = _run(sample_sbom)

        assert run_scanned(run) is True

    def test_a_skipped_run_carries_none(self, sample_sbom):
        """Dependency Track handed an SPDX SBOM returns exactly this."""
        run = AssessmentRun.objects.create(
            sbom=sample_sbom,
            plugin_name="dependency-track",
            plugin_version="1.0.0",
            category="security",
            status="completed",
            result=_result(skipped=True),
        )

        assert run_scanned(run) is False

    def test_a_failed_run_carries_none(self, sample_sbom):
        run = AssessmentRun.objects.create(
            sbom=sample_sbom, plugin_name="osv", plugin_version="1.0.0", category="security", status="failed"
        )

        assert run_scanned(run) is False


class TestOpening:
    def test_a_first_sighting_opens_a_row(self, sample_sbom, sample_component):
        counts = _scan(sample_sbom, "CVE-2021-44228")

        assert counts["opened"] == 1
        row = VulnerabilityLifecycle.objects.get(advisory_id="CVE-2021-44228")
        assert row.is_open is True
        assert row.first_seen_at == row.last_seen_at

    def test_a_second_sighting_does_not_restart_the_clock(self, sample_sbom):
        """first_seen_at is the point of the table; a rescan must not reset it."""
        _scan(sample_sbom, "CVE-2021-44228")
        first_seen = VulnerabilityLifecycle.objects.get().first_seen_at

        counts = _scan(sample_sbom, "CVE-2021-44228")

        row = VulnerabilityLifecycle.objects.get()
        assert counts["seen"] == 1
        assert row.first_seen_at == first_seen
        assert row.last_seen_at >= first_seen

    def test_the_key_is_the_component_not_the_sbom(self, sample_sbom, sample_component):
        """A component publishes many SBOMs and the same CVE persists across
        them; keying per SBOM would make every finding look a day old."""
        from sbomify.apps.sboms.models import SBOM

        second = SBOM.objects.create(
            component=sample_component, name="v2", version="2.0", format="cyclonedx", bom_type="sbom"
        )
        _scan(sample_sbom, "CVE-2021-44228")
        first_seen = VulnerabilityLifecycle.objects.get().first_seen_at

        _scan(second, "CVE-2021-44228")

        assert VulnerabilityLifecycle.objects.count() == 1
        assert VulnerabilityLifecycle.objects.get().first_seen_at == first_seen


class TestResolution:
    def test_a_scan_that_ran_closes_what_it_no_longer_reports(self, sample_sbom):
        _scan(sample_sbom, "CVE-2021-44228", "CVE-2021-45046")

        counts = _scan(sample_sbom, "CVE-2021-44228")

        assert counts["resolved"] == 1
        assert VulnerabilityLifecycle.objects.get(advisory_id="CVE-2021-45046").is_open is False
        assert VulnerabilityLifecycle.objects.get(advisory_id="CVE-2021-44228").is_open is True

    def test_a_skipped_run_resolves_nothing(self, sample_sbom):
        """The trap. Dependency Track handed an SPDX SBOM drops every finding
        at once; the naive rule would mark the component fully remediated."""
        _scan(sample_sbom, "CVE-2021-44228", plugin="dependency-track")

        counts = _scan(sample_sbom, plugin="dependency-track", skipped=True)

        assert counts == {"opened": 0, "seen": 0, "resolved": 0}
        assert VulnerabilityLifecycle.objects.get().is_open is True

    def test_a_failed_run_resolves_nothing(self, sample_sbom):
        _scan(sample_sbom, "CVE-2021-44228")

        counts = _scan(sample_sbom, status="failed")

        assert counts["resolved"] == 0
        assert VulnerabilityLifecycle.objects.get().is_open is True

    def test_one_scanner_does_not_close_another_scanners_findings(self, sample_sbom):
        """OSV and Dependency Track see different things."""
        _scan(sample_sbom, "CVE-2021-44228", plugin="dependency-track")

        _scan(sample_sbom, "CVE-2021-45046", plugin="osv")

        assert VulnerabilityLifecycle.objects.get(advisory_id="CVE-2021-44228").is_open is True

    def test_a_finding_a_peer_still_reports_stays_open(self, sample_sbom):
        """Both saw it and only OSV stopped, so the component still has it.

        The harder half of the rule above: OSV had reported this one, so "did
        my plugin ever see it" is not enough to license closing it.
        """
        _scan(sample_sbom, "CVE-2021-44228", plugin="dependency-track")
        _scan(sample_sbom, "CVE-2021-44228", plugin="osv")

        counts = _scan(sample_sbom, plugin="osv")

        assert counts["resolved"] == 0
        assert VulnerabilityLifecycle.objects.get().is_open is True

    def test_a_peers_skipped_run_does_not_erase_its_earlier_evidence(self, sample_sbom):
        """Dependency Track handed an SPDX SBOM reports nothing, which is not DT
        saying the finding went away."""
        _scan(sample_sbom, "CVE-2021-44228", plugin="dependency-track")
        _scan(sample_sbom, "CVE-2021-44228", plugin="osv")
        _scan(sample_sbom, plugin="dependency-track", skipped=True)

        counts = _scan(sample_sbom, plugin="osv")

        assert counts["resolved"] == 0
        assert VulnerabilityLifecycle.objects.get().is_open is True

    @pytest.mark.parametrize(("failing", "running"), [("dependency-track", "osv"), ("osv", "dependency-track")])
    def test_a_peers_failed_scan_does_not_erase_its_earlier_evidence(self, sample_sbom, failing, running):
        """A scanner that could not reach its server said nothing about what is
        still there, however often it tried."""
        _scan(sample_sbom, "CVE-2021-44228", plugin=failing)
        _scan(sample_sbom, plugin=failing, error=True)
        _scan(sample_sbom, plugin=failing, error=True)

        counts = _scan(sample_sbom, "CVE-2021-45046", plugin=running)

        assert counts == {"opened": 1, "seen": 0, "resolved": 0}
        assert VulnerabilityLifecycle.objects.get(advisory_id="CVE-2021-44228").is_open is True

    def test_a_peer_that_never_scanned_does_not_hold_findings_open(self, sample_sbom):
        """A scanner whose every run failed has no evidence to respect, so a
        broken one does not freeze the figures of the one that works."""
        _scan(sample_sbom, plugin="dependency-track", error=True)
        _scan(sample_sbom, "CVE-2021-44228", plugin="osv")

        assert _scan(sample_sbom, plugin="osv")["resolved"] == 1

    def test_a_peers_last_real_scan_is_read_from_storage(self, sample_sbom, mocker):
        """The failure supersedes it, so the offload sweep moves its payload."""
        self._offloaded_peer_scan(sample_sbom)
        stored = {"findings": [{"id": "CVE-2021-44228", "severity": "high"}], "summary": {"total_findings": 1}}
        mocker.patch("sbomify.apps.plugins.result_store.get_result", return_value=stored)

        assert _scan(sample_sbom, "CVE-2021-45046", plugin="osv")["resolved"] == 0

    def test_a_peers_unreadable_scan_resolves_nothing(self, sample_sbom, mocker):
        """Not knowing what the peer still reports is no reason to close it, and
        no reason to lose what this scan did find."""
        from sbomify.apps.plugins.result_store import ResultObjectMissing

        self._offloaded_peer_scan(sample_sbom)
        mocker.patch("sbomify.apps.plugins.result_store.get_result", side_effect=ResultObjectMissing("gone"))

        counts = _scan(sample_sbom, "CVE-2021-45046", plugin="osv")

        assert counts == {"opened": 1, "seen": 0, "resolved": 0}

    @staticmethod
    def _offloaded_peer_scan(sbom):
        _scan(sbom, "CVE-2021-44228", plugin="dependency-track")
        AssessmentRun.objects.update(result=None, result_object_key="assessment-results/x/y.json")
        _scan(sbom, plugin="dependency-track", error=True)

    def test_it_resolves_once_the_last_scanner_stops_reporting_it(self, sample_sbom):
        _scan(sample_sbom, "CVE-2021-44228", plugin="dependency-track")
        _scan(sample_sbom, "CVE-2021-44228", plugin="osv")
        _scan(sample_sbom, plugin="osv")

        counts = _scan(sample_sbom, plugin="dependency-track")

        assert counts["resolved"] == 1
        assert VulnerabilityLifecycle.objects.get().is_open is False

    def test_a_returning_finding_reopens_rather_than_duplicating(self, sample_sbom):
        _scan(sample_sbom, "CVE-2021-44228")
        _scan(sample_sbom)
        assert VulnerabilityLifecycle.objects.get().is_open is False

        _scan(sample_sbom, "CVE-2021-44228")

        assert VulnerabilityLifecycle.objects.count() == 1
        assert VulnerabilityLifecycle.objects.get().is_open is True


class TestMetrics:
    def test_age_counts_from_first_sighting_while_open(self, sample_sbom):
        _scan(sample_sbom, "CVE-2021-44228")
        row = VulnerabilityLifecycle.objects.get()
        VulnerabilityLifecycle.objects.filter(pk=row.pk).update(
            first_seen_at=timezone.now() - timedelta(days=45)
        )

        assert VulnerabilityLifecycle.objects.get().age_days == 45

    def test_age_stops_at_resolution_which_is_the_mttr(self, sample_sbom):
        _scan(sample_sbom, "CVE-2021-44228")
        row = VulnerabilityLifecycle.objects.get()
        now = timezone.now()
        VulnerabilityLifecycle.objects.filter(pk=row.pk).update(
            first_seen_at=now - timedelta(days=100), resolved_at=now - timedelta(days=70)
        )

        assert VulnerabilityLifecycle.objects.get().age_days == 30


class TestNonVulnerabilities:
    def test_operational_findings_do_not_open_rows(self, sample_sbom):
        """A scanner's own bookkeeping is not a vulnerability with a lifetime."""
        _scan(sample_sbom, "dependency-track:unsupported-format")

        assert VulnerabilityLifecycle.objects.count() == 0
