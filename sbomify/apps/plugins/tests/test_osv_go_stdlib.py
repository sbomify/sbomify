"""Go writes its own version as ``go1.22.3``, and OSV cannot order that.

OSV answers a version it cannot order with every advisory the package has. The
scanner is handed a copy with a version OSV can order, and the findings come
back under the version the SBOM wrote, which is what recorded VEX rulings and
the other scanners' findings carry.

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
from sbomify.apps.vulnerability_scanning.utils import merge_findings_by_alias
from sbomify.apps.vulnerability_scanning.vex import annotate_findings_with_vex, derive_vex_suppressions
from sbomify.apps.vulnerability_scanning.vex_formats import pkg_from_purl

# Advisory id to the versions it affects, from the first up to but not including the second.
ADVISORIES = {
    "GO-0000-0001": ((1, 0, 0), (1, 20, 1)),
    "GO-0000-0002": ((1, 20, 0), (1, 22, 3)),
    "GO-0000-0003": ((1, 22, 0), (1, 23, 0)),
}


def cyclonedx(purl: str, version: str | None) -> dict[str, Any]:
    component = {"type": "library", "name": "stdlib", "purl": purl}
    if version is not None:
        component["version"] = version
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [component]}


def spdx(purl: str, version: str | None) -> dict[str, Any]:
    ref = {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": purl}
    package = {"SPDXID": "SPDXRef-1", "name": "stdlib", "downloadLocation": "NOASSERTION", "externalRefs": [ref]}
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
        found = {}
        for version in self.versions():
            # A version with no patch level is read as the newest patch, and reported that way.
            version = f"{version}.99" if version.count(".") == 1 else version
            if matched := [{"id": advisory} for advisory in ADVISORIES if self._affects(advisory, version)]:
                # Two components with one name and version come back as one package.
                package = {"name": "stdlib", "version": version, "ecosystem": "Go"}
                found[version] = {"package": package, "vulnerabilities": matched}
        return json.dumps({"results": [{"packages": list(found.values())}]}), "", 1 if found else 0

    def versions(self) -> list[str]:
        """The version it takes from each component."""
        document = json.loads(self.read)
        versions = []
        pending = list(document.get("components", []))
        while pending:
            component = pending.pop(0)
            pending += component.get("components", [])
            # CycloneDX: the version field, and the purl only when it is empty.
            versions.append(component.get("version") or pkg_from_purl(component["purl"])[2])
        for package in document.get("packages", []):
            # SPDX: the purl, and versionInfo only when the purl has no version.
            purl = package["externalRefs"][0]["referenceLocator"]
            versions.append(pkg_from_purl(purl)[2] or package["versionInfo"])
        return versions

    @staticmethod
    def _affects(advisory: str, version: str) -> bool:
        ordered = re.match(r"(\d+)\.(\d+)\.(\d+)", version)
        if ordered is None:
            return True
        first, fixed = ADVISORIES[advisory]
        return first <= tuple(int(part) for part in ordered.groups()) < fixed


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


def ruling_on(purl: str) -> list[dict[str, Any]]:
    """The statements of a VEX that rules GO-0000-0002 out for the package ``purl`` names."""
    analysis = {"state": "not_affected", "justification": "code_not_reachable"}
    return derive_vex_suppressions(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [{"type": "library", "name": "stdlib", "bom-ref": purl, "purl": purl}],
            "vulnerabilities": [{"id": "GO-0000-0002", "analysis": analysis, "affects": [{"ref": purl}]}],
        }
    )


class TestTheVersionTheScannerReads:
    @pytest.mark.parametrize(
        ("written", "read"),
        [
            ("go1.22.3", "1.22.3"),
            # The first release of a line had no patch number before Go 1.21. The scanner reads a
            # bare 1.20 as the last patch, which hides what the later patches fixed.
            ("go1.20", "1.20.0"),
            ("go1.23rc1", "1.23.0-rc.1"),
            ("go1.23beta2", "1.23.0-beta.2"),
            # Left in place, what a toolchain adds reads as a pre-release, older than the release.
            ("go1.22.3-X:boringcrypto", "1.22.3"),
            ("go1.22.3 X:boringcrypto", "1.22.3"),
            ("go1.22.3-custom", "1.22.3"),
        ],
    )
    @pytest.mark.parametrize("purl_has_prefix", [True, False])
    @both_formats
    def test_a_go_release_name_is_read_as_a_version_osv_can_order(
        self, scanner: FakeScanner, tmp_path: Path, make_sbom: Any, purl_has_prefix: bool, written: str, read: str
    ) -> None:
        in_purl = written if purl_has_prefix else written.removeprefix("go")
        purl = f"pkg:golang/stdlib@{in_purl.replace(' ', '%20').replace(':', '%3A')}"

        scan(scanner, make_sbom(purl, written), tmp_path)

        assert scanner.versions() == [read]

    @pytest.mark.parametrize(
        ("purl", "version"),
        [("pkg:golang/stdlib@go1.22.3?type=module", None), ("pkg:golang/stdlib", "go1.22.3")],
    )
    @both_formats
    def test_a_version_written_in_one_place_only_is_read_from_there(
        self, scanner: FakeScanner, tmp_path: Path, make_sbom: Any, purl: str, version: str | None
    ) -> None:
        scan(scanner, make_sbom(purl, version), tmp_path)

        assert scanner.versions() == ["1.22.3"]

    def test_a_component_inside_another_is_covered(self, scanner: FakeScanner, tmp_path: Path) -> None:
        document = cyclonedx("pkg:golang/stdlib@1.27.5", "1.27.5")
        document["components"][0]["components"] = cyclonedx("pkg:golang/stdlib@go1.27.5", "go1.27.5")["components"]

        scan(scanner, document, tmp_path)

        assert scanner.versions() == ["1.27.5", "1.27.5"]

    @pytest.mark.parametrize(
        ("purl", "version"),
        [
            ("pkg:golang/stdlib@1.27.5", "1.27.5"),
            ("pkg:golang/stdlib@1.20", "1.20"),
            ("pkg:golang/stdlib@v1.27.5", "v1.27.5"),
            ("pkg:golang/stdlib@gopher", "gopher"),
            # The two places name different releases, so neither is trusted over the other.
            ("pkg:golang/stdlib@1.26.0", "go1.27.5"),
            ("pkg:golang/stdlib@go1.26.0", "1.27.5"),
            ("pkg:golang/example.com/stdlib@go1.27.5", "go1.27.5"),
            ("pkg:golang/toolchain@go1.27.5", "go1.27.5"),
            ("pkg:npm/stdlib@go1.27.5", "go1.27.5"),
        ],
    )
    @both_formats
    def test_nothing_else_is_rewritten(
        self, scanner: FakeScanner, tmp_path: Path, make_sbom: Any, purl: str, version: str
    ) -> None:
        scan(scanner, make_sbom(purl, version), tmp_path)

        assert scanner.read == (tmp_path / "sbom.json").read_bytes()

    def test_a_document_with_the_wrong_shapes_still_reaches_the_scanner(self, tmp_path: Path) -> None:
        stdlib = {"purl": "pkg:golang/stdlib@go1.2", "version": 3, "components": 1}
        path = tmp_path / "sbom.json"
        plugin = OSVPlugin()

        for document in (
            {"bomFormat": "CycloneDX", "components": ["stdlib", {"purl": 7}, stdlib]},
            {"bomFormat": "CycloneDX", "components": "stdlib"},
            {"spdxVersion": "SPDX-2.3", "packages": [None, {"externalRefs": "x"}, {"externalRefs": [None, {}]}]},
            {"spdxVersion": "SPDX-2.3", "packages": "stdlib"},
        ):
            path.write_text(json.dumps(document))
            with patch.object(plugin, "_execute_scanner", return_value=('{"results": []}', "", 0)) as execute:
                assert plugin.assess("sbom-1", path).findings == []
            execute.assert_called_once()


class TestTheVersionAFindingCarries:
    @pytest.mark.parametrize("version", ["go1.22.2", "go1.22", "go1.22rc1", "go1.22.2-X:boringcrypto"])
    @both_formats
    def test_it_is_the_one_the_sbom_wrote(
        self, scanner: FakeScanner, tmp_path: Path, make_sbom: Any, version: str
    ) -> None:
        result = scan(scanner, make_sbom(f"pkg:golang/stdlib@{version}", version), tmp_path)

        assert reported(result) == {("GO-0000-0002", version), ("GO-0000-0003", version)}

    @both_formats
    def test_two_spellings_of_one_version_each_keep_their_findings(
        self, scanner: FakeScanner, tmp_path: Path, make_sbom: Any
    ) -> None:
        """The scanner merges them once they read the same."""
        document = make_sbom("pkg:golang/stdlib@go1.20", "go1.20")
        for key, more in make_sbom("pkg:golang/stdlib@1.20.0", "1.20.0").items():
            if isinstance(more, list):
                document[key] += more

        result = scan(scanner, document, tmp_path)

        ids = ("GO-0000-0001", "GO-0000-0002")
        assert reported(result) == {(advisory, version) for advisory in ids for version in ("go1.20", "1.20.0")}
        assert result.summary.total_findings == 4

    @both_formats
    def test_a_document_full_of_spellings_does_not_multiply_the_findings(
        self, scanner: FakeScanner, tmp_path: Path, make_sbom: Any
    ) -> None:
        """Anyone can invent suffixes, and each one would copy every finding on the version."""
        document = make_sbom("pkg:golang/stdlib@go1.22.2", "go1.22.2")
        rows = document["components" if make_sbom is cyclonedx else "packages"]
        for number in range(500):
            spelling = f"go1.22.2-{number}"
            for more in make_sbom(f"pkg:golang/stdlib@{spelling}", spelling).values():
                if isinstance(more, list):
                    rows += more

        result = scan(scanner, document, tmp_path)

        assert reported(result) == {("GO-0000-0002", "1.22.2"), ("GO-0000-0003", "1.22.2")}
        assert result.summary.total_findings == 2

    def test_it_folds_with_dependency_track_on_the_same_package(self, scanner: FakeScanner, tmp_path: Path) -> None:
        """Dependency-Track keeps the version field as the SBOM wrote it, and the lists fold on that."""
        purl = "pkg:golang/stdlib@1.22.2"
        osv = scan(scanner, cyclonedx(purl, "go1.22.2"), tmp_path).to_dict()
        component = {"name": "stdlib", "version": "go1.22.2", "purl": purl}
        dependency_track = {"findings": [{"id": "GO-0000-0002", "severity": "high", "component": component}]}

        merged = merge_findings_by_alias([dependency_track, osv])["findings"]

        assert sorted(finding["id"] for finding in merged) == ["GO-0000-0002", "GO-0000-0003"]


class TestVexKeepsApplying:
    @pytest.mark.parametrize("ruled_on", ["go1.22.2", "1.22.2"])
    def test_a_ruling_holds_under_either_spelling(self, scanner: FakeScanner, tmp_path: Path, ruled_on: str) -> None:
        """The app records the version a finding shows, and a VEX author copies the purl Syft writes."""
        result = scan(scanner, cyclonedx("pkg:golang/stdlib@1.22.2", "go1.22.2"), tmp_path)

        assert annotate_findings_with_vex(result, ruling_on(f"pkg:golang/stdlib@{ruled_on}")) == 1
        assert {finding.id: finding.analysis_state for finding in result.findings} == {
            "GO-0000-0002": "not_affected",
            "GO-0000-0003": None,
        }

    def test_a_ruling_on_another_version_does_not(self, scanner: FakeScanner, tmp_path: Path) -> None:
        result = scan(scanner, cyclonedx("pkg:golang/stdlib@1.22.2", "go1.22.2"), tmp_path)

        assert annotate_findings_with_vex(result, ruling_on("pkg:golang/stdlib@go1.22.1")) == 0


@both_formats
def test_the_stored_artifact_does_not_change_and_the_copy_is_removed(
    scanner: FakeScanner, tmp_path: Path, make_sbom: Any
) -> None:
    document = make_sbom("pkg:golang/stdlib@go1.20", "go1.20")

    scan(scanner, document, tmp_path)

    stored = tmp_path / "sbom.json"
    assert stored.read_bytes() == json.dumps(document).encode()
    assert scanner.read != stored.read_bytes()
    assert list(tmp_path.iterdir()) == [stored]
