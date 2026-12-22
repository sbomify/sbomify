"""Go writes its own version as ``go1.22.3``, and OSV cannot order that.

OSV answers a version it cannot order with every advisory the package has, so an
up to date Go standard library was reported as affected by all of them. The
scanner is handed a copy with the versions OSV understands, and the findings
come back under the version the SBOM wrote.

The tests image has no osv-scanner, so ``FakeScanner`` stands in for it. Each
rule it applies was measured against osv-scanner 2.7.1 and api.osv.dev.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from sbomify.apps.plugins.builtins.osv import OSVPlugin
from sbomify.apps.plugins.sdk.results import AssessmentResult
from sbomify.apps.vulnerability_scanning.vex import annotate_findings_with_vex, derive_vex_suppressions
from sbomify.apps.vulnerability_scanning.vex_formats import pkg_from_purl

# Advisory id to the versions it affects, from the first up to but not including the second.
ADVISORIES = {
    "GO-0000-0001": ((1, 0, 0), (1, 20, 1)),
    "GO-0000-0002": ((1, 20, 0), (1, 22, 3)),
    "GO-0000-0003": ((1, 22, 0), (1, 23, 0)),
}


def cyclonedx(purl: str, version: str | None, name: str = "stdlib") -> dict[str, Any]:
    component = {"type": "library", "name": name, "purl": purl}
    if version is not None:
        component["version"] = version
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [component]}


def spdx(purl: str, version: str | None, name: str = "stdlib") -> dict[str, Any]:
    ref = {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": purl}
    package = {"SPDXID": "SPDXRef-1", "name": name, "downloadLocation": "NOASSERTION", "externalRefs": [ref]}
    if version is not None:
        package["versionInfo"] = version
    return {"spdxVersion": "SPDX-2.3", "packages": [package]}


both_formats = pytest.mark.parametrize("make_sbom", [cyclonedx, spdx])


class FakeScanner:
    """osv-scanner's answer for the Go standard library, and what it was given to read."""

    def __init__(self) -> None:
        self.read: bytes = b""

    def __call__(self, scanner_path: str, scan_path: Path, timeout: int) -> tuple[str, str, int]:
        self.read = scan_path.read_bytes()
        document = json.loads(self.read)
        packages: dict[tuple[str, str], dict[str, Any]] = {}
        for name, version in self._packages(document):
            if name != "stdlib":
                continue
            # A version with no patch level is read as the newest patch.
            version = f"{version}.99" if version.count(".") == 1 else version
            matched = [advisory for advisory, affected in ADVISORIES.items() if self._matches(version, affected)]
            # Two components with one name and version come back as one package.
            packages[name, version] = {
                "package": {"name": name, "version": version, "ecosystem": "Go"},
                "vulnerabilities": [{"id": advisory} for advisory in matched],
            }
        found = [package for package in packages.values() if package["vulnerabilities"]]
        return json.dumps({"results": [{"packages": found}]}), "found 1 package", 1 if found else 0

    @staticmethod
    def _packages(document: dict[str, Any]) -> list[tuple[str, str]]:
        packages = []
        pending = list(document.get("components", []))
        while pending:
            component = pending.pop(0)
            pending += component.get("components", [])
            # CycloneDX: the version field, and the purl only when it is empty.
            packages.append((component["name"], component.get("version") or pkg_from_purl(component["purl"])[2]))
        for package in document.get("packages", []):
            # SPDX: the purl, and versionInfo only when the purl has no version.
            _, name, version = pkg_from_purl(package["externalRefs"][0]["referenceLocator"])
            packages.append((name, version or package["versionInfo"]))
        return packages

    @staticmethod
    def _matches(version: str, affected: tuple[tuple[int, ...], tuple[int, ...]]) -> bool:
        ordered = re.match(r"v?(\d+)\.(\d+)\.(\d+)", version)
        if ordered is None:
            return True
        return affected[0] <= tuple(int(part) for part in ordered.groups()) < affected[1]


@pytest.fixture
def scanner() -> FakeScanner:
    return FakeScanner()


def scan(scanner: FakeScanner, document: dict[str, Any], directory: Path) -> AssessmentResult:
    path = directory / "sbom.json"
    path.write_text(json.dumps(document))
    plugin = OSVPlugin()
    with patch.object(plugin, "_execute_scanner", side_effect=scanner):
        return plugin.assess("sbom-1", path)


def reported(result: AssessmentResult) -> set[tuple[str, str]]:
    return {(finding.id, (finding.component or {})["version"]) for finding in result.findings}


class TestWhatGetsReported:
    @both_formats
    def test_a_current_version_reports_nothing(self, scanner: FakeScanner, tmp_path: Path, make_sbom: Any) -> None:
        result = scan(scanner, make_sbom("pkg:golang/stdlib@go1.27.5", "go1.27.5"), tmp_path)

        assert result.findings == []
        assert result.summary.total_findings == 0

    @both_formats
    def test_an_affected_version_reports_only_the_advisories_that_cover_it(
        self, scanner: FakeScanner, tmp_path: Path, make_sbom: Any
    ) -> None:
        result = scan(scanner, make_sbom("pkg:golang/stdlib@go1.20.0", "go1.20.0"), tmp_path)

        assert reported(result) == {("GO-0000-0001", "go1.20.0"), ("GO-0000-0002", "go1.20.0")}

    def test_syft_writes_the_prefix_in_the_version_field_alone(self, scanner: FakeScanner, tmp_path: Path) -> None:
        """The scanner reads the version field first, so a clean purl does not help."""
        result = scan(scanner, cyclonedx("pkg:golang/stdlib@1.22.2", "go1.22.2"), tmp_path)

        assert reported(result) == {("GO-0000-0002", "go1.22.2"), ("GO-0000-0003", "go1.22.2")}

    @both_formats
    def test_a_version_written_only_in_the_purl_is_read_from_there(
        self, scanner: FakeScanner, tmp_path: Path, make_sbom: Any
    ) -> None:
        result = scan(scanner, make_sbom("pkg:golang/stdlib@go1.22.2?type=module", None), tmp_path)

        assert reported(result) == {("GO-0000-0002", "go1.22.2"), ("GO-0000-0003", "go1.22.2")}

    def test_a_component_inside_another_is_found(self, scanner: FakeScanner, tmp_path: Path) -> None:
        document = cyclonedx("pkg:golang/example.com/app@v1.0.0", "v1.0.0", name="app")
        document["components"][0]["components"] = cyclonedx("pkg:golang/stdlib@go1.27.5", "go1.27.5")["components"]

        assert scan(scanner, document, tmp_path).findings == []

    @both_formats
    def test_two_spellings_of_one_version_each_keep_their_findings(
        self, scanner: FakeScanner, tmp_path: Path, make_sbom: Any
    ) -> None:
        """The scanner merges them once they read the same."""
        document = make_sbom("pkg:golang/stdlib@go1.22.2", "go1.22.2")
        plain = make_sbom("pkg:golang/stdlib@1.22.2", "1.22.2")
        for key in ("components", "packages"):
            document.get(key, []).extend(plain.get(key, []))

        result = scan(scanner, document, tmp_path)

        assert reported(result) == {
            ("GO-0000-0002", "go1.22.2"),
            ("GO-0000-0003", "go1.22.2"),
            ("GO-0000-0002", "1.22.2"),
            ("GO-0000-0003", "1.22.2"),
        }
        assert result.summary.total_findings == 4

    def test_an_spdx_3_document_is_covered_through_its_conversion(self, scanner: FakeScanner, tmp_path: Path) -> None:
        converted = json.dumps(cyclonedx("pkg:golang/stdlib@go1.27.5", "go1.27.5")).encode()
        document = {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": []}

        with patch("sbomify.apps.plugins.builtins.osv.to_cyclonedx", return_value=converted):
            result = scan(scanner, document, tmp_path)

        assert result.findings == []
        assert result.metadata["converted_from"] == "SPDX-3.0"


class TestVexKeepsApplying:
    @both_formats
    def test_a_ruling_on_the_version_the_sbom_wrote_still_clears_the_finding(
        self, scanner: FakeScanner, tmp_path: Path, make_sbom: Any
    ) -> None:
        purl = "pkg:golang/stdlib@go1.20.0"
        vex = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [{"type": "library", "name": "stdlib", "bom-ref": purl, "purl": purl}],
            "vulnerabilities": [
                {"id": "GO-0000-0001", "analysis": {"state": "not_affected"}, "affects": [{"ref": purl}]}
            ],
        }
        result = scan(scanner, make_sbom(purl, "go1.20.0"), tmp_path)

        assert annotate_findings_with_vex(result, derive_vex_suppressions(vex)) == 1
        assert {finding.id: finding.analysis_state for finding in result.findings} == {
            "GO-0000-0001": "not_affected",
            "GO-0000-0002": None,
        }


class TestTheVersionTheScannerReads:
    @pytest.mark.parametrize(
        ("written", "handed_over"),
        [
            ("go1.22.3", "1.22.3"),
            # The first release of a line had no patch number before Go 1.21, and
            # the scanner reads a bare 1.20 as the last patch rather than the first.
            ("go1.20", "1.20.0"),
            ("go1", "1.0.0"),
            ("go1.23rc1", "1.23.0-rc.1"),
            ("go1.23beta2", "1.23.0-beta.2"),
            # A suffix left in place reads as a pre-release, which is older than the release.
            ("go1.22.3-custom", "1.22.3"),
            ("go1.22.3 X:boringcrypto", "1.22.3"),
        ],
    )
    @both_formats
    def test_a_release_name_becomes_a_version_osv_can_order(
        self, scanner: FakeScanner, tmp_path: Path, make_sbom: Any, written: str, handed_over: str
    ) -> None:
        purl = f"pkg:golang/stdlib@{written.replace(' ', '%20')}"

        scan(scanner, make_sbom(purl, written), tmp_path)

        assert json.loads(scanner.read) == make_sbom(f"pkg:golang/stdlib@{handed_over}", handed_over)

    @pytest.mark.parametrize(
        ("purl", "version"),
        [
            ("pkg:golang/stdlib@1.27.5", "1.27.5"),
            ("pkg:golang/stdlib@v1.27.5", "v1.27.5"),
            ("pkg:golang/stdlib@gopher", "gopher"),
            ("pkg:golang/example.com/stdlib@go1.27.5", "go1.27.5"),
            ("pkg:golang/toolchain@go1.27.5", "go1.27.5"),
            ("pkg:npm/stdlib@go1.27.5", "go1.27.5"),
            ("pkg:generic/tool@go1.27.5", "go1.27.5"),
        ],
    )
    @both_formats
    def test_nothing_else_is_rewritten(
        self, scanner: FakeScanner, tmp_path: Path, make_sbom: Any, purl: str, version: str
    ) -> None:
        scan(scanner, make_sbom(purl, version), tmp_path)

        assert scanner.read == (tmp_path / "sbom.json").read_bytes()

    def test_a_document_with_the_wrong_shapes_still_reaches_the_scanner(self, tmp_path: Path) -> None:
        document = {
            "bomFormat": "CycloneDX",
            "components": ["stdlib", {"purl": 7}, {"purl": "pkg:golang/stdlib@go1.2", "version": 3, "components": 1}],
            "packages": [None, {"externalRefs": "stdlib"}, {"externalRefs": [None, {"referenceLocator": None}]}],
        }
        path = tmp_path / "sbom.json"
        path.write_text(json.dumps(document))
        plugin = OSVPlugin()

        with patch.object(plugin, "_execute_scanner", return_value=('{"results": []}', "", 0)) as execute:
            result = plugin.assess("sbom-1", path)

        execute.assert_called_once()
        assert result.findings == []


class TestTheStoredArtifact:
    @both_formats
    def test_its_bytes_do_not_change_and_the_copy_is_removed(
        self, scanner: FakeScanner, tmp_path: Path, make_sbom: Any
    ) -> None:
        document = make_sbom("pkg:golang/stdlib@go1.20.0", "go1.20.0")

        scan(scanner, document, tmp_path)

        stored = tmp_path / "sbom.json"
        assert stored.read_bytes() == json.dumps(document).encode()
        assert scanner.read != stored.read_bytes()
        assert list(tmp_path.iterdir()) == [stored]
