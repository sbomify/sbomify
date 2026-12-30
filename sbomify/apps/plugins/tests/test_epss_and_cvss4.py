"""EPSS capture and CVSS 4.0 support across both scanner paths.

Two prioritisation signals were being dropped: the OSV parser returned None for
any `CVSS:4.0` vector, and the Dependency Track converter read only the v3/v2
base scores, so EPSS and the publish timestamps never left the payload.
"""

from __future__ import annotations

import json

import pytest

from sbomify.apps.plugins.builtins.dependency_track import DependencyTrackPlugin, _first_float
from sbomify.apps.plugins.builtins.osv import OSVPlugin

CVSS3 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"  # 10.0
CVSS3_LOW = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"  # 3.7
CVSS3_ZERO = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"  # 0.0
CVSS4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"  # 9.3
CVSS4_ZERO = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"  # 0.0
CVSS4_LOW = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"  # 6.9


class TestFirstFloat:
    def test_takes_the_first_real_number(self):
        assert _first_float(None, "", 7.5) == 7.5

    def test_coerces_a_string(self):
        assert _first_float("9.8") == 9.8

    def test_zero_is_a_value_not_a_miss(self):
        """0.0 is a legitimate EPSS score, so `or` chaining would drop it."""
        assert _first_float(0.0, 9.9) == 0.0

    def test_booleans_are_not_numbers(self):
        assert _first_float(True, 4.0) == 4.0

    def test_all_missing_is_none(self):
        assert _first_float(None, "not a number") is None


class TestOsvCvss4:
    @pytest.fixture
    def plugin(self):
        return OSVPlugin(config={})

    @staticmethod
    def _scan(plugin, records, max_severity):
        """(severity, score) of the first record, scanned with the others in one group."""
        package = {
            "package": {"name": "pkg", "version": "1.0", "ecosystem": "PyPI"},
            "vulnerabilities": [
                {"id": vuln_id, "severity": [{"type": kind, "score": vector} for kind, vector in vectors.items()]}
                for vuln_id, vectors in records.items()
            ],
            "groups": [{"ids": sorted(records), "max_severity": max_severity}],
        }
        findings = plugin._parse_scan_output(json.dumps({"results": [{"packages": [package]}]}), returncode=1)
        return findings[0].severity, findings[0].cvss_score

    def test_v3_is_preferred_when_a_record_carries_both(self, plugin):
        """Keeps a finding's score stable across a rescan once OSV adds a v4
        entry to a record that already had v3."""
        records = {"GHSA-1": {"CVSS_V4": CVSS4, "CVSS_V3": CVSS3_LOW}}

        assert self._scan(plugin, records, "9.3") == ("low", 3.7)

    def test_a_zero_v3_score_does_not_hide_the_v4_one(self, plugin):
        """GHSA-f96h-pmfr-66vw (starlette) and its PyPI copy, as published."""
        record = {
            "CVSS_V3": CVSS3_ZERO,
            "CVSS_V4": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N",
        }

        assert self._scan(plugin, {"GHSA-f96h-pmfr-66vw": record, "PYSEC-2026-1943": record}, "8.7") == ("high", 8.7)

    def test_a_zero_v3_score_does_not_stand_in_for_an_unsettled_v4_one(self, plugin):
        """The 4.0 vector has an impact, so "info" would be wrong."""
        records = {"GHSA-1": {"CVSS_V3": CVSS3_ZERO, "CVSS_V4": CVSS4}, "X-1": {"CVSS_V3": CVSS3}}

        assert self._scan(plugin, records, "10.0") == ("medium", None)

    @pytest.mark.parametrize("other", [{"CVSS_V3": CVSS3_ZERO}, {"CVSS_V2": "AV:N/AC:L/Au:N/C:N/I:N/A:N"}, {}])
    def test_a_v4_vector_with_no_impact_scores_zero(self, plugin, other):
        """The group's maximum is 0.0 too, so it cannot say which vector it belongs to."""
        assert self._scan(plugin, {"GHSA-1": {**other, "CVSS_V4": CVSS4_ZERO}}, "0.0") == ("info", 0.0)

    def test_a_modified_metric_can_give_a_v4_vector_its_impact_back(self, plugin):
        assert self._scan(plugin, {"GHSA-1": {"CVSS_V4": f"{CVSS4_ZERO}/MVA:H"}}, "8.7") == ("high", 8.7)

    def test_v4_is_read_past_another_v4_vector_with_no_impact(self, plugin):
        records = {"GHSA-1": {"CVSS_V4": CVSS4}, "X-1": {"CVSS_V4": CVSS4_ZERO}}

        assert self._scan(plugin, records, "9.3") == ("critical", 9.3)

    def test_v4_alone_takes_the_scanner_score(self, plugin):
        assert self._scan(plugin, {"GHSA-1": {"CVSS_V4": CVSS4}}, "9.3") == ("critical", 9.3)

    def test_v4_is_read_past_an_alias_that_scores_lower(self, plugin):
        """The group's maximum is 9.3 and the alias accounts for 3.7, so 9.3 is the v4 score."""
        records = {"GHSA-1": {"CVSS_V4": CVSS4}, "PYSEC-1": {"CVSS_V3": CVSS3_LOW}, "GO-1": {"CVSS_V4": CVSS4}}

        assert self._scan(plugin, records, "9.3") == ("critical", 9.3)

    def test_undefined_metrics_do_not_make_it_another_vector(self, plugin):
        """NVD spells out what GitHub leaves out: ``E:X`` is the same as no ``E``."""
        records = {"PYSEC-1": {"CVSS_V4": f"{CVSS4}/E:X/CR:X/MAV:X/U:X"}, "GHSA-1": {"CVSS_V4": CVSS4}}

        assert self._scan(plugin, records, "9.3") == ("critical", 9.3)

    @pytest.mark.parametrize(
        ("other", "max_severity"),
        [
            pytest.param({"CVSS_V3": CVSS3}, "10.0", id="the maximum is the other record's"),
            pytest.param({"CVSS_V4": CVSS4_LOW}, "9.3", id="either v4 vector could be the maximum"),
        ],
    )
    def test_v4_has_no_score_when_the_group_does_not_say(self, plugin, other, max_severity):
        records = {"GHSA-1": {"CVSS_V4": CVSS4}, "X-1": other}

        assert self._scan(plugin, records, max_severity) == ("medium", None)

    def test_v4_has_no_score_when_the_scanner_gave_none(self, plugin):
        assert self._scan(plugin, {"GHSA-1": {"CVSS_V4": CVSS4}}, "")[1] is None
        assert plugin._map_severity({"id": "GHSA-1", "severity": [{"type": "CVSS_V4", "score": CVSS4}]})[1] is None


class TestDependencyTrackCapture:
    @pytest.fixture
    def plugin(self):
        return DependencyTrackPlugin(config={})

    @staticmethod
    def _payload(**vuln) -> list[dict]:
        base = {"vulnId": "CVE-2021-44228", "severity": "CRITICAL", "description": "rce"}
        return [{"vulnerability": {**base, **vuln}, "component": {"name": "log4j-core", "version": "2.14.1"}}]

    def test_epss_is_captured(self, plugin):
        findings = plugin._convert_dt_findings(self._payload(epssScore=0.97, epssPercentile=0.999))

        assert findings[0].epss_score == 0.97
        assert findings[0].epss_percentile == 0.999

    def test_timestamps_are_captured(self, plugin):
        """Finding age could never render for a DT finding without these."""
        findings = plugin._convert_dt_findings(
            self._payload(published="2021-12-10T00:00:00Z", updated="2021-12-14T00:00:00Z")
        )

        assert findings[0].published_at == "2021-12-10T00:00:00Z"
        assert findings[0].modified_at == "2021-12-14T00:00:00Z"

    def test_cvss_v4_is_accepted(self, plugin):
        findings = plugin._convert_dt_findings(self._payload(cvssV4BaseScore=9.3))

        assert findings[0].cvss_score == 9.3

    def test_v3_wins_over_v4_and_v2(self, plugin):
        findings = plugin._convert_dt_findings(
            self._payload(cvssV3BaseScore=10.0, cvssV4BaseScore=9.3, cvssV2BaseScore=7.5)
        )

        assert findings[0].cvss_score == 10.0

    def test_v2_is_still_the_last_resort(self, plugin):
        findings = plugin._convert_dt_findings(self._payload(cvssV2BaseScore=7.5))

        assert findings[0].cvss_score == 7.5

    def test_absent_signals_stay_none(self, plugin):
        findings = plugin._convert_dt_findings(self._payload())

        assert findings[0].epss_score is None
        assert findings[0].cvss_score is None
        assert findings[0].published_at is None
