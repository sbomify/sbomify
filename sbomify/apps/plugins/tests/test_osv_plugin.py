"""Tests for the OSV vulnerability scanning plugin.

Tests scanning SBOMs for vulnerabilities using mocked osv-scanner subprocess.
"""

import json
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest

from sbomify.apps.plugins.builtins.osv import OSVPlugin
from sbomify.apps.plugins.sdk.enums import AssessmentCategory
from sbomify.apps.plugins.sdk.results import AssessmentResult

CVSS4_WORST = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H"

# Sample osv-scanner output with vulnerabilities
SAMPLE_OSV_OUTPUT = {
    "results": [
        {
            "source": {"path": "/tmp/test.cdx.json", "type": "sbom"},
            "packages": [
                {
                    "package": {
                        "name": "lodash",
                        "version": "4.17.20",
                        "ecosystem": "npm",
                    },
                    "vulnerabilities": [
                        {
                            "id": "GHSA-jf85-cpcp-j695",
                            "summary": "Prototype Pollution in lodash",
                            "details": "Lodash versions prior to 4.17.21 are vulnerable to prototype pollution.",
                            "aliases": ["CVE-2021-23337"],
                            "severity": [
                                {
                                    "type": "CVSS_V3",
                                    "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
                                }
                            ],
                            "references": [
                                {"type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-23337"},
                                {"type": "WEB", "url": "https://github.com/lodash/lodash/issues/5261"},
                            ],
                            "published": "2021-02-19T16:23:00Z",
                            "modified": "2021-08-16T00:00:00Z",
                            "affected": [],
                        },
                    ],
                },
                {
                    "package": {
                        "name": "express",
                        "version": "4.17.1",
                        "ecosystem": "npm",
                    },
                    "vulnerabilities": [
                        {
                            "id": "GHSA-rv95-896h-c2vc",
                            "summary": "Express vulnerable to open redirect",
                            "details": "Express.js open redirect vulnerability.",
                            "aliases": ["CVE-2024-29041"],
                            "severity": [],
                            "references": [],
                            "affected": [
                                {
                                    "ranges": [
                                        {
                                            "type": "SEMVER",
                                            "database_specific": {"severity": "medium"},
                                        }
                                    ]
                                }
                            ],
                        },
                    ],
                },
            ],
        }
    ]
}

# Sample output with CVSS numeric scores in database_specific
SAMPLE_OSV_OUTPUT_CVSS_SCORE = {
    "results": [
        {
            "packages": [
                {
                    "package": {"name": "pkg", "version": "1.0", "ecosystem": "npm"},
                    "vulnerabilities": [
                        {
                            "id": "CVE-2024-9999",
                            "summary": "Critical vuln",
                            "details": "",
                            "severity": [],
                            "affected": [
                                {
                                    "ranges": [
                                        {
                                            "type": "SEMVER",
                                            "database_specific": {"cvss_score": 9.8},
                                        }
                                    ]
                                }
                            ],
                        },
                    ],
                }
            ]
        }
    ]
}


class TestOSVPluginMetadata:
    """Tests for plugin metadata."""

    def test_plugin_metadata(self) -> None:
        """Test that plugin returns correct metadata."""
        plugin = OSVPlugin()
        metadata = plugin.get_metadata()

        assert metadata.name == "osv"
        assert metadata.version == "1.2.0"
        assert metadata.category == AssessmentCategory.SECURITY

    def test_default_config(self) -> None:
        """Test that plugin has correct default config values."""
        plugin = OSVPlugin()
        assert plugin.config.get("timeout", 300) == 300
        assert plugin.config.get("scanner_path", "/usr/local/bin/osv-scanner") == "/usr/local/bin/osv-scanner"

    def test_custom_config(self) -> None:
        """Test that plugin accepts custom config."""
        plugin = OSVPlugin(config={"timeout": 600, "scanner_path": "/opt/bin/osv-scanner"})
        assert plugin.config["timeout"] == 600
        assert plugin.config["scanner_path"] == "/opt/bin/osv-scanner"


class TestOSVPluginFileSuffix:
    """Tests for SBOM format detection and file suffix determination."""

    def test_cyclonedx_suffix(self) -> None:
        """Test CycloneDX format is detected correctly."""
        plugin = OSVPlugin()
        sbom = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5"}).encode()
        assert plugin._determine_file_suffix(sbom) == ".cdx.json"

    def test_spdx_suffix(self) -> None:
        """Test SPDX format is detected correctly."""
        plugin = OSVPlugin()
        sbom = json.dumps({"spdxVersion": "SPDX-2.3"}).encode()
        assert plugin._determine_file_suffix(sbom) == ".spdx.json"

    def test_unknown_format_suffix(self) -> None:
        """Test unknown format falls back to .json."""
        plugin = OSVPlugin()
        sbom = json.dumps({"unknown": "format"}).encode()
        assert plugin._determine_file_suffix(sbom) == ".json"

    def test_invalid_json_suffix(self) -> None:
        """Test invalid JSON falls back to .json."""
        plugin = OSVPlugin()
        assert plugin._determine_file_suffix(b"not json") == ".json"

    def test_format_name_detection(self) -> None:
        """Test format name detection."""
        plugin = OSVPlugin()
        assert plugin._detect_format_name(json.dumps({"bomFormat": "CycloneDX"}).encode()) == "cyclonedx"
        assert plugin._detect_format_name(json.dumps({"spdxVersion": "SPDX-2.3"}).encode()) == "spdx"
        assert plugin._detect_format_name(json.dumps({"foo": "bar"}).encode()) == "unknown"
        assert plugin._detect_format_name(b"bad") == "unknown"


class TestOSVPluginAssess:
    """Tests for the assess() method with mocked subprocess."""

    def _make_sbom_file(self, sbom_data: dict) -> Path:
        """Create a temporary SBOM file and return its path."""
        f = tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False)
        json.dump(sbom_data, f)
        f.flush()
        return Path(f.name)

    def test_no_vulnerabilities(self) -> None:
        """Test scan with no vulnerabilities found."""
        plugin = OSVPlugin()
        sbom_path = self._make_sbom_file({"bomFormat": "CycloneDX", "specVersion": "1.5"})

        mock_process = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")

        try:
            with patch("subprocess.run", return_value=mock_process):
                result = plugin.assess("sbom-123", sbom_path)
        finally:
            sbom_path.unlink(missing_ok=True)

        assert isinstance(result, AssessmentResult)
        assert result.plugin_name == "osv"
        assert result.category == "security"
        assert result.summary.total_findings == 0
        assert len(result.findings) == 0

    def test_with_vulnerabilities(self) -> None:
        """Test scan with vulnerabilities found."""
        plugin = OSVPlugin()
        sbom_path = self._make_sbom_file({"bomFormat": "CycloneDX", "specVersion": "1.5"})

        mock_process = subprocess.CompletedProcess(
            args=[], returncode=1, stdout=json.dumps(SAMPLE_OSV_OUTPUT), stderr=""
        )

        try:
            with patch("subprocess.run", return_value=mock_process):
                result = plugin.assess("sbom-123", sbom_path)
        finally:
            sbom_path.unlink(missing_ok=True)

        assert result.summary.total_findings == 2
        assert len(result.findings) == 2

        # Check first finding (lodash)
        lodash_finding = next(f for f in result.findings if f.id == "GHSA-jf85-cpcp-j695")
        assert lodash_finding.title == "Prototype Pollution in lodash"
        assert lodash_finding.component["name"] == "lodash"
        assert lodash_finding.component["version"] == "4.17.20"
        assert lodash_finding.component["ecosystem"] == "npm"
        assert lodash_finding.aliases == ["CVE-2021-23337"]
        assert lodash_finding.published_at == "2021-02-19T16:23:00Z"
        assert lodash_finding.modified_at == "2021-08-16T00:00:00Z"
        assert any("nvd.nist.gov" in ref for ref in lodash_finding.references)

    def test_severity_mapping_cvss_vector(self) -> None:
        """Test CVSS vector severity mapping."""
        plugin = OSVPlugin()
        sbom_path = self._make_sbom_file({"bomFormat": "CycloneDX", "specVersion": "1.5"})

        mock_process = subprocess.CompletedProcess(
            args=[], returncode=1, stdout=json.dumps(SAMPLE_OSV_OUTPUT), stderr=""
        )

        try:
            with patch("subprocess.run", return_value=mock_process):
                result = plugin.assess("sbom-123", sbom_path)
        finally:
            sbom_path.unlink(missing_ok=True)

        # lodash vuln has a CVSS v3 vector whose base score is 7.2
        lodash_finding = next(f for f in result.findings if f.id == "GHSA-jf85-cpcp-j695")
        assert (lodash_finding.severity, lodash_finding.cvss_score) == ("high", 7.2)

    def test_severity_mapping_database_specific(self) -> None:
        """Test severity from database_specific field."""
        plugin = OSVPlugin()
        sbom_path = self._make_sbom_file({"bomFormat": "CycloneDX", "specVersion": "1.5"})

        mock_process = subprocess.CompletedProcess(
            args=[], returncode=1, stdout=json.dumps(SAMPLE_OSV_OUTPUT), stderr=""
        )

        try:
            with patch("subprocess.run", return_value=mock_process):
                result = plugin.assess("sbom-123", sbom_path)
        finally:
            sbom_path.unlink(missing_ok=True)

        # express vuln uses database_specific severity
        express_finding = next(f for f in result.findings if f.id == "GHSA-rv95-896h-c2vc")
        assert express_finding.severity == "medium"

    def test_severity_mapping_cvss_score(self) -> None:
        """Test CVSS numeric score mapping."""
        plugin = OSVPlugin()
        sbom_path = self._make_sbom_file({"bomFormat": "CycloneDX", "specVersion": "1.5"})

        mock_process = subprocess.CompletedProcess(
            args=[], returncode=1, stdout=json.dumps(SAMPLE_OSV_OUTPUT_CVSS_SCORE), stderr=""
        )

        try:
            with patch("subprocess.run", return_value=mock_process):
                result = plugin.assess("sbom-123", sbom_path)
        finally:
            sbom_path.unlink(missing_ok=True)

        finding = result.findings[0]
        assert finding.severity == "critical"
        assert finding.cvss_score == 9.8

    def test_summary_counts(self) -> None:
        """Test by_severity summary counts."""
        plugin = OSVPlugin()
        sbom_path = self._make_sbom_file({"bomFormat": "CycloneDX", "specVersion": "1.5"})

        mock_process = subprocess.CompletedProcess(
            args=[], returncode=1, stdout=json.dumps(SAMPLE_OSV_OUTPUT), stderr=""
        )

        try:
            with patch("subprocess.run", return_value=mock_process):
                result = plugin.assess("sbom-123", sbom_path)
        finally:
            sbom_path.unlink(missing_ok=True)

        assert result.summary.by_severity is not None
        total_from_severity = sum(result.summary.by_severity.values())
        assert total_from_severity == result.summary.total_findings

    def test_scanner_timeout(self) -> None:
        """Test scanner timeout produces error result."""
        plugin = OSVPlugin(config={"timeout": 5})
        sbom_path = self._make_sbom_file({"bomFormat": "CycloneDX", "specVersion": "1.5"})

        try:
            with patch("subprocess.run", side_effect=subprocess.TimeoutExpired(cmd="osv-scanner", timeout=5)):
                result = plugin.assess("sbom-123", sbom_path)
        finally:
            sbom_path.unlink(missing_ok=True)

        assert result.summary.error_count == 1
        assert result.summary.total_findings == 1
        assert result.findings[0].id == "osv:error"
        assert "timed out" in result.findings[0].description

    def test_scanner_not_found(self) -> None:
        """Test missing scanner binary produces error result."""
        plugin = OSVPlugin()
        sbom_path = self._make_sbom_file({"bomFormat": "CycloneDX", "specVersion": "1.5"})

        try:
            with patch("subprocess.run", side_effect=FileNotFoundError("osv-scanner not found")):
                result = plugin.assess("sbom-123", sbom_path)
        finally:
            sbom_path.unlink(missing_ok=True)

        assert result.summary.error_count == 1
        assert "not found" in result.findings[0].description

    def test_temp_file_cleanup(self) -> None:
        """Test that temporary copy is cleaned up after scanning."""
        plugin = OSVPlugin()
        sbom_path = self._make_sbom_file({"bomFormat": "CycloneDX", "specVersion": "1.5"})

        mock_process = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")

        try:
            with patch("subprocess.run", return_value=mock_process):
                plugin.assess("sbom-123", sbom_path)

            # Check no .cdx.json file remains in parent dir
            parent = sbom_path.parent
            cdx_files = list(parent.glob("*.cdx.json"))
            # Filter to only files that match our pattern
            matching = [f for f in cdx_files if sbom_path.stem in f.stem]
            assert len(matching) == 0, f"Temp copy not cleaned up: {matching}"
        finally:
            sbom_path.unlink(missing_ok=True)

    def test_vex_fields_are_none(self) -> None:
        """Test that VEX fields are None in OSV findings."""
        plugin = OSVPlugin()
        sbom_path = self._make_sbom_file({"bomFormat": "CycloneDX", "specVersion": "1.5"})

        mock_process = subprocess.CompletedProcess(
            args=[], returncode=1, stdout=json.dumps(SAMPLE_OSV_OUTPUT), stderr=""
        )

        try:
            with patch("subprocess.run", return_value=mock_process):
                result = plugin.assess("sbom-123", sbom_path)
        finally:
            sbom_path.unlink(missing_ok=True)

        for finding in result.findings:
            assert finding.analysis_state is None
            assert finding.analysis_justification is None
            assert finding.analysis_response is None
            assert finding.analysis_detail is None

    def test_spdx_format_creates_correct_temp_copy(self) -> None:
        """Test SPDX SBOM creates .spdx.json temp copy."""
        plugin = OSVPlugin()
        sbom_path = self._make_sbom_file({"spdxVersion": "SPDX-2.3", "packages": []})

        mock_process = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")

        with patch("subprocess.run", return_value=mock_process) as mock_run:
            try:
                plugin.assess("sbom-123", sbom_path)
            finally:
                sbom_path.unlink(missing_ok=True)

            # Verify the command used a .spdx.json file
            call_args = mock_run.call_args
            cmd = call_args[0][0]
            sbom_arg = cmd[cmd.index("--lockfile") + 1]
            assert sbom_arg.endswith(".spdx.json")

    def test_metadata_includes_format(self) -> None:
        """Test result metadata includes SBOM format."""
        plugin = OSVPlugin()
        sbom_path = self._make_sbom_file({"bomFormat": "CycloneDX", "specVersion": "1.5"})

        mock_process = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")

        try:
            with patch("subprocess.run", return_value=mock_process):
                result = plugin.assess("sbom-123", sbom_path)
        finally:
            sbom_path.unlink(missing_ok=True)

        assert result.metadata["sbom_format"] == "cyclonedx"
        assert result.metadata["scanner"] == "osv-scanner"


class TestOSVSeverityMapping:
    """Tests for severity mapping logic in isolation."""

    def test_score_to_severity_critical(self) -> None:
        assert OSVPlugin._score_to_severity(9.0) == "critical"
        assert OSVPlugin._score_to_severity(10.0) == "critical"

    def test_score_to_severity_high(self) -> None:
        assert OSVPlugin._score_to_severity(7.0) == "high"
        assert OSVPlugin._score_to_severity(8.9) == "high"

    def test_score_to_severity_medium(self) -> None:
        assert OSVPlugin._score_to_severity(4.0) == "medium"
        assert OSVPlugin._score_to_severity(6.9) == "medium"

    def test_score_to_severity_low(self) -> None:
        assert OSVPlugin._score_to_severity(0.1) == "low"
        assert OSVPlugin._score_to_severity(3.9) == "low"

    def test_score_to_severity_zero_is_not_low(self) -> None:
        """CVSS rates 0.0 as None. Low starts at 0.1."""
        assert OSVPlugin._score_to_severity(0.0) == "info"

    # Expected scores come from go-cvss, the library osv-scanner itself scores with.
    @pytest.mark.parametrize(
        ("kind", "vector", "severity", "score"),
        [
            ("CVSS_V3", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", "low", 3.7),
            ("CVSS_V3", "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "high", 7.8),
            ("CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "critical", 9.1),
            ("CVSS_V3", "CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:L/I:N/A:N", "low", 2.2),
            ("CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "critical", 10.0),
            ("CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", "info", 0.0),
            ("CVSS_V3", "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "medium", 6.1),
            ("CVSS_V3", "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", "critical", 9.9),
            # Temporal metrics do not move the base score.
            ("CVSS_V3", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N/E:P/RL:O/RC:C", "low", 3.7),
            ("CVSS_V2", "AV:N/AC:L/Au:N/C:P/I:P/A:P", "high", 7.5),
            ("CVSS_V2", "AV:N/AC:M/Au:N/C:N/I:P/A:N", "medium", 4.3),
            ("CVSS_V2", "AV:L/AC:H/Au:M/C:N/I:N/A:P", "low", 0.8),
            ("CVSS_V4", f"{CVSS4_WORST}/SC:H/SI:H/SA:H", "critical", 10.0),
            ("CVSS_V4", f"{CVSS4_WORST}/SC:N/SI:N/SA:N", "critical", 9.3),
            # With the E:P one, these six notice a change to any constant of the interpolation.
            ("CVSS_V4", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:L/SA:H", "critical", 9.9),
            ("CVSS_V4", "CVSS:4.0/AV:A/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:L/SC:N/SI:L/SA:L", "high", 7.5),
            ("CVSS_V4", "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:P/VC:H/VI:N/VA:L/SC:H/SI:N/SA:N/MSI:S", "critical", 9.3),
            ("CVSS_V4", "CVSS:4.0/AV:L/AC:H/AT:N/PR:N/UI:A/VC:L/VI:H/VA:N/SC:H/SI:L/SA:N/MSA:S", "high", 8.4),
            (
                "CVSS_V4",
                "CVSS:4.0/AV:P/AC:L/AT:P/PR:N/UI:P/VC:H/VI:N/VA:N/SC:N/SI:H/SA:H/CR:L/IR:M/AR:M",
                "medium",
                4.1,
            ),
            ("CVSS_V4", "CVSS:4.0/AV:A/AC:L/AT:P/PR:L/UI:P/VC:H/VI:H/VA:L/SC:L/SI:N/SA:L/CR:L/IR:L/AR:L", "low", 3.5),
            # Threat, requirement and modified metrics do move a 4.0 score.
            ("CVSS_V4", f"{CVSS4_WORST}/SC:N/SI:N/SA:N/E:P", "high", 8.9),
            ("CVSS_V4", f"{CVSS4_WORST}/SC:N/SI:N/SA:N/E:U", "high", 8.1),
            ("CVSS_V4", f"{CVSS4_WORST}/SC:N/SI:N/SA:N/CR:M/IR:M/AR:M", "critical", 9.0),
            ("CVSS_V4", f"{CVSS4_WORST}/SC:N/SI:N/SA:N/MAV:L/MPR:H", "high", 8.4),
            ("CVSS_V4", f"{CVSS4_WORST}/SC:N/SI:N/SA:N/MVC:N/MVI:N/MVA:N", "info", 0.0),
            ("CVSS_V4", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N/MVA:H", "high", 8.7),
            ("CVSS_V4", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N/MSI:S", "high", 8.9),
            ("CVSS_V4", "CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N/E:U", "low", 0.1),
            (
                "CVSS_V4",
                "CVSS:4.0/AV:N/AC:H/AT:P/PR:L/UI:N/VC:L/VI:H/VA:L/SC:L/SI:H/SA:N/E:P/CR:M/IR:M/AR:L/MAV:A/MUI:P/MSA:S"
                "/S:P/AU:Y/R:I/V:C/RE:M/U:Amber",
                "low",
                3.9,
            ),
        ],
    )
    def test_the_vector_decides_the_score(self, kind: str, vector: str, severity: str, score: float) -> None:
        vuln = {"severity": [{"type": kind, "score": vector}]}

        assert OSVPlugin()._map_severity(vuln) == (severity, score)

    @pytest.mark.parametrize(
        ("rest", "expected"),
        [
            ({"database_specific": {"severity": "HIGH"}}, ("high", None)),
            ({"affected": [{"ranges": [{"database_specific": {"cvss_score": 9.8}}]}]}, ("critical", 9.8)),
            ({}, ("info", 0.0)),
        ],
    )
    def test_a_zero_score_stands_only_when_nothing_else_rates_the_record(self, rest: dict, expected: tuple) -> None:
        zero = {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"}

        assert OSVPlugin()._map_severity({"severity": [zero], **rest}) == expected

    @pytest.mark.parametrize("order", [1, -1])
    def test_the_highest_of_several_v3_scores_wins(self, order: int) -> None:
        """UBUNTU-CVE-2025-15467 lists 8.8 from one source and 9.8 from another."""
        vectors = [f"CVSS:3.1/AV:N/AC:L/PR:N/UI:{ui}/S:U/C:H/I:H/A:H" for ui in "RN"][::order]
        vuln = {"severity": [{"type": "CVSS_V3", "score": vector} for vector in vectors]}

        assert OSVPlugin()._map_severity(vuln) == ("critical", 9.8)

    @pytest.mark.parametrize(
        ("scanned", "expected"),
        [
            ({"name": "python", "ecosystem": "Bitnami"}, ("critical", 9.8)),
            # The rating of another package is not this one's.
            ({"name": "python-min", "ecosystem": "Bitnami"}, ("low", None)),
            ({"name": "python", "ecosystem": "PyPI"}, ("low", None)),
        ],
    )
    def test_a_rating_on_the_affected_package_is_read(self, scanned: dict, expected: tuple) -> None:
        """Bitnami rates each affected package and leaves the record's own list out."""
        vuln = {
            "id": "BIT-python-2007-4559",
            "database_specific": {"severity": "Low"},
            "affected": [
                {
                    "package": {"name": "python", "ecosystem": "Bitnami", "purl": "pkg:bitnami/python"},
                    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
                }
            ],
        }

        assert OSVPlugin()._map_severity(vuln, {"package": scanned}) == expected

    @pytest.mark.parametrize(
        ("vuln_id", "label", "base", "expected"),
        [
            ("BIT-python-2026-19445", "Critical", "AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:L", ("critical", 9.2)),
            ("BIT-python-2026-3298", "High", "AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:H", ("high", 8.8)),
            ("BIT-python-2026-7774", "Medium", "AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:H/VA:N", ("medium", 6.9)),
            ("BIT-python-2025-1795", "Low", "AV:N/AC:H/AT:P/PR:L/UI:N/VC:L/VI:N/VA:N", ("low", 2.3)),
            ("BIT-python-2026-19552", "None", "AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N", ("info", 0.0)),
        ],
    )
    def test_a_v4_vector_on_the_affected_package_is_scored(
        self, vuln_id: str, label: str, base: str, expected: tuple
    ) -> None:
        """Real records. osv-scanner gives no score for one rated this way."""
        undefined = (
            "E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X"
            "/S:X/AU:X/R:X/V:X/RE:X/U:X"
        )
        package = {"name": "python", "ecosystem": "Bitnami"}
        rating = {"type": "CVSS_V4", "score": f"CVSS:4.0/{base}/SC:N/SI:N/SA:N/{undefined}"}
        vuln = {
            "id": vuln_id,
            "database_specific": {"severity": label},
            "affected": [{"package": package, "severity": [rating]}],
        }
        scanned = {"package": package, "groups": [{"ids": [vuln_id], "max_severity": ""}]}

        assert OSVPlugin()._map_severity(vuln, scanned) == expected

    def test_a_cvss2_vector_with_no_impact_is_not_negative_zero(self) -> None:
        """The two compare equal, so the text form is what tells them apart."""
        assert str(OSVPlugin()._extract_cvss_score("AV:L/AC:H/Au:N/C:N/I:N/A:N")) == "0.0"

    @pytest.mark.parametrize(
        "vector",
        [
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",  # no A
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:X",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/7.5",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/A:N",
            "CVSS:3.9/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "AV:N/AC:L/Au:N/C:P/I:P",
            f"{CVSS4_WORST}/SC:N/SI:N",  # no SA
            f"{CVSS4_WORST}/SC:N/SI:N/MSA:N",
            f"{CVSS4_WORST}/SC:N/SI:N/SA:X",
            f"{CVSS4_WORST}/SC:N/SI:N/SA:S",  # only MSI and MSA have a "safety" value
            f"{CVSS4_WORST}/SC:N/SI:N/SA:N/SA:H",
            f"{CVSS4_WORST}/SC:N/SI:N/SA:N/E:Z",
            f"{CVSS4_WORST}/SC:N/SI:N/SA:N/ME:P",
            f"{CVSS4_WORST}/SC:N/SI:N/SA:N\n",
            f"{CVSS4_WORST}/SA:N/SI:N/SC:N",  # 4.0 fixes the order
            f"{CVSS4_WORST}/SC:N/SI:N/SA:N".replace("4.0", "4.1"),
            7.5,
        ],
    )
    def test_a_vector_that_cannot_be_scored_has_no_score(self, vector: object) -> None:
        assert OSVPlugin()._extract_cvss_score(vector) is None

    def test_an_unscorable_vector_falls_back_to_the_label_without_a_score(self) -> None:
        vuln = {
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L"}],
            "database_specific": {"severity": "LOW"},
        }

        assert OSVPlugin()._map_severity(vuln) == ("low", None)

    def test_the_label_github_puts_on_the_record_is_read(self) -> None:
        """GitHub says MODERATE where every reader here says medium."""
        plugin = OSVPlugin()

        assert plugin._map_severity({"database_specific": {"severity": "CRITICAL"}}) == ("critical", None)
        assert plugin._map_severity({"database_specific": {"severity": "MODERATE"}}) == ("medium", None)

    def test_ubuntu_cves_in_one_notice_keep_their_own_scores(self) -> None:
        """osv-scanner groups a USN with every CVE it covers, so the group's
        max_severity is right for one of them and wrong for the rest."""
        stdout = json.dumps(
            {
                "results": [
                    {
                        "packages": [
                            {
                                "package": {"name": "openssl", "version": "3.0.2", "ecosystem": "Ubuntu:22.04:LTS"},
                                "vulnerabilities": [
                                    {
                                        "id": "UBUNTU-CVE-0000-0001",
                                        "severity": [
                                            {
                                                "type": "CVSS_V3",
                                                "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                                            },
                                            {"type": "Ubuntu", "score": "high"},
                                        ],
                                    },
                                    {
                                        "id": "UBUNTU-CVE-0000-0002",
                                        "severity": [
                                            {
                                                "type": "CVSS_V3",
                                                "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
                                            },
                                            {"type": "Ubuntu", "score": "low"},
                                        ],
                                    },
                                ],
                                "groups": [
                                    {"ids": ["UBUNTU-CVE-0000-0001", "UBUNTU-CVE-0000-0002"], "max_severity": "9.1"}
                                ],
                            }
                        ]
                    }
                ]
            }
        )

        findings = OSVPlugin()._parse_scan_output(stdout, returncode=1)

        assert [(f.severity, f.cvss_score) for f in findings] == [("critical", 9.1), ("low", 3.7)]

    def test_map_severity_no_data_defaults_to_medium(self) -> None:
        plugin = OSVPlugin()
        severity, score = plugin._map_severity({"severity": [], "affected": []})
        assert severity == "medium"
        assert score is None

    def test_map_severity_cvss_v3_vector(self) -> None:
        plugin = OSVPlugin()
        vuln = {
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}],
            "affected": [],
        }
        severity, score = plugin._map_severity(vuln)
        assert severity == "critical"
        assert score == 10.0

    def test_map_severity_database_specific_string(self) -> None:
        plugin = OSVPlugin()
        vuln = {
            "severity": [],
            "affected": [{"ranges": [{"type": "SEMVER", "database_specific": {"severity": "HIGH"}}]}],
        }
        severity, score = plugin._map_severity(vuln)
        assert severity == "high"

    def test_map_severity_database_specific_list(self) -> None:
        plugin = OSVPlugin()
        vuln = {
            "severity": [],
            "affected": [{"ranges": [{"type": "SEMVER", "database_specific": {"severity": ["Low", "Medium"]}}]}],
        }
        severity, score = plugin._map_severity(vuln)
        assert severity == "low"

    def test_extract_cvss_score_none(self) -> None:
        plugin = OSVPlugin()
        assert plugin._extract_cvss_score("") is None
        assert plugin._extract_cvss_score(None) is None
        assert plugin._extract_cvss_score("not-cvss") is None


class TestSPDX3Handling:
    """Tests for SPDX 3.0 handling in OSV plugin."""

    def test_spdx3_detected_by_is_spdx3(self) -> None:
        """Test that SPDX 3.0 content is detected by _is_spdx3."""
        spdx3_content = json.dumps(
            {
                "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
                "@graph": [],
            }
        ).encode("utf-8")

        assert OSVPlugin._is_spdx3(spdx3_content) is True

    def test_spdx3_context_as_list(self) -> None:
        """Test that SPDX 3.0 @context as list is detected."""
        spdx3_content = json.dumps(
            {
                "@context": [
                    "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
                    {"@vocab": "https://spdx.org/rdf/3.0/terms/"},
                ],
                "@graph": [],
            }
        ).encode("utf-8")

        assert OSVPlugin._is_spdx3(spdx3_content) is True

    def test_spdx2_not_detected_as_spdx3(self) -> None:
        """Test that SPDX 2.x is not detected as SPDX 3.0."""
        spdx2_content = json.dumps(
            {
                "spdxVersion": "SPDX-2.3",
                "packages": [],
            }
        ).encode("utf-8")

        assert OSVPlugin._is_spdx3(spdx2_content) is False

    def test_spdx3_is_scanned_through_a_derived_copy(self) -> None:
        """SPDX 3.0 used to come back as a warning telling the uploader to
        convert the file themselves. It is converted and scanned now, and the
        result says so."""
        plugin = OSVPlugin()
        spdx3_sbom = json.dumps(
            {
                "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
                "@graph": [
                    {"type": "software_Package", "name": "test-pkg"},
                ],
            }
        ).encode("utf-8")

        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            f.write(spdx3_sbom)
            f.flush()
            sbom_path = Path(f.name)

        try:
            with patch.object(plugin, "_execute_scanner", return_value=('{"results": []}', "", 0)) as scanner:
                result = plugin.assess("test-sbom-id", sbom_path)

            assert isinstance(result, AssessmentResult)
            scanner.assert_called_once()
            assert result.metadata["sbom_format"] == "spdx3", "the format reported is the one that was uploaded"
            assert result.metadata["converted_from"] == "SPDX-3.0"
            assert result.metadata.get("unsupported_format") is not True
        finally:
            sbom_path.unlink(missing_ok=True)

    def test_spdx2_still_detected(self) -> None:
        """Test that SPDX 2.x detection still works."""
        plugin = OSVPlugin()
        spdx2_content = json.dumps(
            {
                "spdxVersion": "SPDX-2.3",
                "packages": [],
            }
        ).encode("utf-8")

        assert plugin._determine_file_suffix(spdx2_content) == ".spdx.json"
        assert plugin._detect_format_name(spdx2_content) == "spdx"

    def test_cyclonedx_still_detected(self) -> None:
        """Test that CycloneDX detection still works."""
        plugin = OSVPlugin()
        cdx_content = json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
            }
        ).encode("utf-8")

        assert plugin._determine_file_suffix(cdx_content) == ".cdx.json"
        assert plugin._detect_format_name(cdx_content) == "cyclonedx"


@pytest.mark.parametrize("escape_slashes", [False, True])
def test_go_stdlib_version_normalized_only_in_scanner_copy(tmp_path: Path, escape_slashes: bool) -> None:
    source = tmp_path / "bundle.cdx.json"
    stdlib = {"name": "stdlib", "version": "go1.27.5", "purl": "pkg:golang/stdlib@1.27.5", "bom-ref": "original"}
    unrelated = {**stdlib, "purl": "pkg:npm/stdlib@1.27.5"}
    mismatch = {**stdlib, "purl": "pkg:golang/stdlib@1.26.0"}
    original = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [stdlib, unrelated, mismatch]})
    if escape_slashes:
        original = original.replace("/", r"\/")
    source.write_text(original)
    captured = []

    def scan(scanner: str, path: Path, timeout: int) -> tuple[str, str, int]:
        captured.append((path, json.loads(path.read_bytes())))
        return '{"results":[]}', "", 0

    plugin = OSVPlugin()
    with patch.object(plugin, "_execute_scanner", side_effect=scan):
        plugin.assess("go", source)
    path, bom = captured[0]
    assert bom["components"] == [{**stdlib, "version": "1.27.5"}, unrelated, mismatch]
    assert source.read_text() == original
    assert not path.exists()
