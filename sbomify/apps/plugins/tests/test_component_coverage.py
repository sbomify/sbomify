"""Every component a document lists is checked, each of them once, and a document that lists none does not pass."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from sbomify.apps.plugins.builtins._components import cyclonedx_components
from sbomify.apps.plugins.builtins.bsi import BSICompliancePlugin
from sbomify.apps.plugins.builtins.cisa_2025 import CISA2025MinimumElementsPlugin
from sbomify.apps.plugins.builtins.cisa_2026 import CISAMinimumElementsPlugin
from sbomify.apps.plugins.builtins.fda_medical_device_cybersecurity import FDAMedicalDevicePlugin
from sbomify.apps.plugins.builtins.ntia import NTIAMinimumElementsPlugin
from sbomify.apps.sboms.spdx3_validation import spdx3_schema_errors

NTIA, CISA, FDA, BSI = (
    NTIAMinimumElementsPlugin,
    CISA2025MinimumElementsPlugin,
    FDAMedicalDevicePlugin,
    BSICompliancePlugin,
)
FOUR = [NTIA, CISA, FDA, BSI]
FIVE = [*FOUR, CISAMinimumElementsPlugin]

FILE_ELEMENTS = {"filename", "hash_value", "executable_property", "archive_property", "structured_property"}

#: The field of a component that each element of each check reads.
READS = [
    (NTIA, "supplier_name", "supplier"),
    (NTIA, "version", "version"),
    (NTIA, "unique_identifiers", "purl"),
    (CISA, "software_producer", "supplier"),
    (CISA, "component_version", "version"),
    (CISA, "software_identifiers", "purl"),
    (CISA, "component_hash", "hashes"),
    (CISA, "license", "licenses"),
    (FDA, "supplier_name", "supplier"),
    (FDA, "version", "version"),
    (FDA, "unique_identifiers", "purl"),
    (FDA, "support_status", "properties"),
    (FDA, "end_of_support", "properties"),
    (BSI, "component_version", "version"),
    (BSI, "component_creator", "manufacturer"),
    (BSI, "distribution_licences", "licenses"),
    (BSI, "hash_value", "hashes"),
    (BSI, "filename", "properties"),
    (BSI, "executable_property", "properties"),
    (BSI, "archive_property", "properties"),
    (BSI, "structured_property", "properties"),
]


def _component(name: str, structured: str = "unstructured", **fields: Any) -> dict[str, Any]:
    """A component that states every field any of the checks asks for."""
    return {
        "type": "library",
        "bom-ref": f"ref-{name}",
        "name": name,
        "version": "1.0.0",
        "supplier": {"name": "Example Corp"},
        "manufacturer": {"name": "Example Corp", "url": ["https://example.com"]},
        "purl": f"pkg:generic/{name}@1.0.0",
        "licenses": [{"expression": "MIT", "acknowledgement": "concluded"}],
        "hashes": [{"alg": "SHA-512", "content": "ab" * 64}],
        "properties": [
            {"name": "bsi:component:filename", "value": f"{name}.so"},
            {"name": "bsi:component:executable", "value": "executable"},
            {"name": "bsi:component:archive", "value": "no archive"},
            {"name": "bsi:component:structured", "value": structured},
            {"name": "cdx:lifecycle:milestone:endOfSupport", "value": "2030-01-01"},
        ],
        **fields,
    }


def _document() -> dict[str, Any]:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": _component("product", type="firmware")},
        "components": [_component("library", structured="structured", components=[_component("nested")])],
        "dependencies": [{"ref": "ref-product", "dependsOn": ["ref-library"]}],
    }


def _spdx3_package(name: str, type_: str = "software_Package", **fields: Any) -> list[dict[str, Any]]:
    """An SPDX 3 package and the elements that state every field any of the checks asks for."""
    spdx_id = f"urn:{name}"
    return [
        {
            "type": type_,
            "spdxId": spdx_id,
            "creationInfo": "_:info",
            "name": name,
            "software_packageVersion": "1.0.0",
            "software_packageUrl": f"pkg:generic/{name}@1.0.0",
            "software_downloadLocation": f"https://example.com/{name}",
            "software_primaryPurpose": "library",
            "originatedBy": ["urn:maker"],
            "suppliedBy": "urn:maker",
            "releaseTime": "2026-01-01T00:00:00Z",
            "validUntilTime": "2030-01-01T00:00:00Z",
            "verifiedUsing": [{"type": "Hash", "algorithm": "sha512", "hashValue": "ab" * 64}],
            **fields,
        },
        {
            "type": "software_File",
            "spdxId": f"{spdx_id}:file",
            "creationInfo": "_:info",
            "name": f"{name}.so",
            "software_additionalPurpose": ["executable", "firmware"],
            "verifiedUsing": [{"type": "Hash", "algorithm": "sha512", "hashValue": "ab" * 64}],
        },
        {
            "type": "Annotation",
            "spdxId": f"{spdx_id}:support",
            "creationInfo": "_:info",
            "annotationType": "other",
            "subject": spdx_id,
            "statement": "cle:supportStatus=active",
        },
        _relationship(spdx_id, "hasConcludedLicense", "https://spdx.org/licenses/MIT"),
        _relationship(spdx_id, "hasDistributionArtifact", f"{spdx_id}:file"),
    ]


def _relationship(source: str, kind: str, *targets: str) -> dict[str, Any]:
    return {
        "type": "Relationship",
        "spdxId": f"{source}:{kind}",
        "creationInfo": "_:info",
        "from": source,
        "relationshipType": kind,
        "to": list(targets),
        "completeness": "complete",
    }


def _spdx3_document(*elements: dict[str, Any]) -> dict[str, Any]:
    info = {
        "type": "CreationInfo",
        "@id": "_:info",
        "specVersion": "3.0.1",
        "created": "2026-01-01T00:00:00Z",
        "createdBy": ["urn:maker"],
    }
    site = {
        "type": "ExternalIdentifier",
        "externalIdentifierType": "urlScheme",
        "identifier": "https://example.com",
    }
    maker = {
        "type": "Organization",
        "spdxId": "urn:maker",
        "creationInfo": "_:info",
        "name": "Example Corp",
        "externalIdentifier": [site],
    }
    document = {
        "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
        "@graph": [info, maker, *elements],
    }
    assert spdx3_schema_errors(document, "3.0.1") == []
    return document


def _results(plugin: type, document: Any, tmp_path: Path) -> dict[str, Any]:
    path = tmp_path / "sbom.json"
    path.write_text(json.dumps(document))
    result = plugin().assess("sbom", path)
    assert result.summary.error_count == 0
    assert result.summary.fail_count == sum(f.status == "fail" for f in result.findings)
    return {(f.metadata or {}).get("element"): f for f in result.findings}


def _failed(plugin: type, document: Any, tmp_path: Path) -> set[str]:
    found = _results(plugin, document, tmp_path)
    return {element for element in plugin.COMPONENT_ELEMENTS if found[element].status == "fail"}


class TestEveryComponentIsChecked:
    @pytest.mark.parametrize("plugin", FOUR)
    def test_a_document_that_states_everything_passes(self, plugin: type, tmp_path: Path) -> None:
        assert _failed(plugin, _document(), tmp_path) == set()

    @pytest.mark.parametrize("name", ["product", "library", "nested"])
    @pytest.mark.parametrize(("plugin", "element", "field"), READS)
    def test_a_field_missing_on_any_of_them_fails(
        self, plugin: type, element: str, field: str, name: str, tmp_path: Path
    ) -> None:
        document = _document()
        listed = document["components"][0]
        where = {"product": document["metadata"]["component"], "library": listed, "nested": listed["components"][0]}
        del where[name][field]
        finding = _results(plugin, document, tmp_path)[element]
        assert finding.status == "fail"
        assert f"Missing for: {name}" in finding.description

    @pytest.mark.parametrize("plugin", FIVE)
    @pytest.mark.parametrize("count", [100, 3000])
    def test_a_finding_names_so_many_and_counts_the_rest(self, plugin: type, count: int, tmp_path: Path) -> None:
        """The text is stored and shown with every run, so it does not grow with the document."""
        document = _document()
        document["components"] = [{"type": "library", "name": f"part-{i}"} for i in range(count)]
        found = _results(plugin, document, tmp_path)
        version = next(f for element, f in found.items() if element in {"version", "component_version"})
        assert version.status == "fail"
        assert "part-0" in version.description
        assert len(version.description) < 2000
        if count == 3000:
            assert version.description.rstrip(")").endswith("more")

    @pytest.mark.parametrize("plugin", FOUR)
    def test_a_component_nested_in_the_primary_is_checked(self, plugin: type, tmp_path: Path) -> None:
        document = _document()
        parts = [{"type": "library", "name": "part"}]
        document["metadata"]["component"] = _component("product", structured="structured", components=parts)
        document["components"] = []
        assert _failed(plugin, document, tmp_path) == set(plugin.COMPONENT_ELEMENTS) - {"component_name"}

    @pytest.mark.parametrize("plugin", FOUR)
    def test_a_nested_component_without_a_name_fails(self, plugin: type, tmp_path: Path) -> None:
        document = _document()
        del document["components"][0]["components"][0]["name"]
        assert _failed(plugin, document, tmp_path) == {"component_name"}


class TestAIAndDatasetPackages:
    """SPDX 3.0.1 makes both a SubclassOf /Software/Package."""

    @staticmethod
    def _document(**dataset: Any) -> dict[str, Any]:
        return _spdx3_document(
            *_spdx3_package("model", "ai_AIPackage"),
            *_spdx3_package("data", "dataset_DatasetPackage", dataset_datasetType=["text"], **dataset),
            _relationship("urn:model", "dependsOn", "urn:data"),
        )

    @pytest.mark.parametrize("plugin", FIVE)
    def test_a_document_made_of_them_passes(self, plugin: type, tmp_path: Path) -> None:
        assert _failed(plugin, self._document(), tmp_path) == set()

    @pytest.mark.parametrize("plugin", FIVE)
    def test_a_field_missing_on_one_of_them_fails(self, plugin: type, tmp_path: Path) -> None:
        version = "version" if plugin in (NTIA, FDA) else "component_version"
        document = self._document(software_packageVersion="")
        assert _failed(plugin, document, tmp_path) == {version}
        assert _results(plugin, document, tmp_path)[version].description.endswith("Missing for: data")

    @pytest.mark.parametrize("path", ["Software/Package", "AI/AIPackage", "Dataset/DatasetPackage"])
    def test_a_type_written_as_a_full_iri_is_read_too(self, path: str, tmp_path: Path) -> None:
        document = {"@graph": [{"type": f"https://spdx.org/rdf/3.0.1/terms/{path}", "name": "a"}]}
        assert _failed(NTIA, document, tmp_path) == {"supplier_name", "version", "unique_identifiers"}


class TestAComponentCountsOnce:
    @pytest.mark.parametrize("plugin", FOUR)
    def test_the_primary_written_into_components_as_well(self, plugin: type, tmp_path: Path) -> None:
        """One place names it, the other describes it. Both speak of one component."""
        document = _document()
        full = document["metadata"]["component"]
        document["metadata"]["component"] = {k: full[k] for k in ("type", "bom-ref", "name")}
        document["components"].insert(0, full)
        assert _failed(plugin, document, tmp_path) == set()

    @pytest.mark.parametrize("plugin", FOUR)
    def test_it_is_named_once_among_those_that_fail(self, plugin: type, tmp_path: Path) -> None:
        document = _document()
        del document["metadata"]["component"]["version"]
        document["components"].insert(0, copy.deepcopy(document["metadata"]["component"]))
        found = _results(plugin, document, tmp_path)
        version = found.get("component_version") or found["version"]
        assert version.description.count("product") == 1

    def test_the_components_of_a_primary_written_twice(self) -> None:
        document = _document()
        document["metadata"]["component"]["components"] = [_component("part")]
        document["components"].insert(0, copy.deepcopy(document["metadata"]["component"]))
        assert [c["name"] for c in cyclonedx_components(document)] == ["product", "part", "library", "nested"]

    @pytest.mark.parametrize(
        ("listed", "expected"),
        [
            ({"bom-ref": "p"}, 1),
            ({"bom-ref": "other", "purl": "pkg:generic/p@1"}, 1),
            ({"type": "application", "version": "1"}, 1),
            # Nothing says these are the primary, or something says they are not.
            ({}, 2),
            ({"type": "application"}, 2),
            ({"type": "library", "version": "1"}, 2),
            ({"bom-ref": "p", "version": "2"}, 2),
            ({"bom-ref": "p", "purl": "pkg:generic/other@1"}, 2),
            ({"type": "application", "version": "1", "group": "other"}, 2),
            ({"type": "application", "version": "1", "bom-ref": "other"}, 2),
            ({"bom-ref": "p", "name": "renamed"}, 2),
        ],
    )
    def test_only_what_is_plainly_the_primary_is_joined_with_it(self, listed: dict[str, Any], expected: int) -> None:
        primary = {"type": "application", "bom-ref": "p", "name": "p", "version": "1", "purl": "pkg:generic/p@1"}
        document = {"metadata": {"component": primary}, "components": [{"name": "p", **listed}]}
        assert len(cyclonedx_components(document)) == expected

    @pytest.mark.parametrize("plugin", FIVE)
    def test_a_namesake_does_not_answer_for_the_primary(self, plugin: type, tmp_path: Path) -> None:
        document = _document()
        document["metadata"]["component"] = {"type": "library", "bom-ref": "root", "name": "core", "version": "1.0.0"}
        document["components"] = [_component("core")]
        version = "version" if plugin in (NTIA, FDA) else "component_version"
        assert _failed(plugin, document, tmp_path) == set(plugin.COMPONENT_ELEMENTS) - {
            "component_name",
            "component_dependency_relationship",
            version,
        }

    def test_what_is_stated_in_both_places_is_kept(self) -> None:
        primary = {"name": "p", "bom-ref": "p", "properties": [{"name": "a"}], "version": ""}
        listed = {"name": "p", "bom-ref": "p", "properties": [{"name": "b"}], "version": "1", "cpe": "cpe:/a:p"}
        document = {"metadata": {"component": primary}, "components": [listed]}
        before = copy.deepcopy(document)
        (joined,) = cyclonedx_components(document)
        assert joined["properties"] == [{"name": "a"}, {"name": "b"}]
        assert (joined["version"], joined["cpe"]) == ("1", "cpe:/a:p")
        assert document == before


class TestThePrimaryIsDescribedInTheMetadata:
    """metadata.supplier and metadata.manufacture are about "the component that the BOM describes"."""

    @pytest.mark.parametrize("plugin", FOUR)
    def test_they_speak_for_the_primary(self, plugin: type, tmp_path: Path) -> None:
        document = _document()
        primary = document["metadata"]["component"]
        document["metadata"]["supplier"] = primary.pop("supplier")
        document["metadata"]["manufacture"] = primary.pop("manufacturer")
        assert _failed(plugin, document, tmp_path) == set()

    @pytest.mark.parametrize("plugin", [NTIA, CISA, FDA])
    def test_they_do_not_speak_for_a_listed_one(self, plugin: type, tmp_path: Path) -> None:
        document = _document()
        document["metadata"]["supplier"] = document["components"][0].pop("supplier")
        assert len(_failed(plugin, document, tmp_path)) == 1

    @pytest.mark.parametrize("plugin", FOUR)
    def test_who_made_the_bom_is_not_who_made_the_product(self, plugin: type, tmp_path: Path) -> None:
        document = _document()
        primary = document["metadata"]["component"]
        del primary["supplier"]
        document["metadata"]["manufacturer"] = primary.pop("manufacturer")
        assert len(_failed(plugin, document, tmp_path)) == 1

    def test_the_end_of_support_of_the_document_holds_for_a_primary_without_a_bom_ref(self, tmp_path: Path) -> None:
        document = _document()
        primary = document["metadata"]["component"]
        document["metadata"]["properties"] = primary.pop("properties")
        del primary["bom-ref"]
        assert _failed(FDA, document, tmp_path) == set()
        del document["components"][0]["properties"]
        assert _failed(FDA, document, tmp_path) == {"support_status", "end_of_support"}


class TestNothingToCheckIsNoPass:
    @pytest.mark.parametrize("plugin", FOUR)
    @pytest.mark.parametrize(
        "document",
        [
            {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []},
            {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": "none", "metadata": {"component": None}},
            {"spdxVersion": "SPDX-2.3", "packages": []},
            {"spdxVersion": "SPDX-2.3", "files": [{"SPDXID": "SPDXRef-a", "fileName": "./a.c"}]},
            {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": []},
            {"@graph": [{"type": "software_File", "spdxId": "urn:a", "name": "a.c"}]},
        ],
        ids=["cyclonedx", "cyclonedx malformed", "spdx 2", "spdx 2 files", "spdx 3", "spdx 3 files"],
    )
    def test_a_document_that_lists_no_component_fails_every_component_element(
        self, plugin: type, document: dict[str, Any], tmp_path: Path
    ) -> None:
        found = _results(plugin, document, tmp_path)
        assert {found[e].status for e in plugin.COMPONENT_ELEMENTS} == {"fail"}
        listed = "component" if "bomFormat" in document else "package"
        assert f"lists no {listed}" in found["component_name"].description
        assert found["component_name"].remediation

    @pytest.mark.parametrize("plugin", FOUR)
    def test_a_product_that_is_one_file_is_checked(self, plugin: type, tmp_path: Path) -> None:
        document = {**_document(), "components": [], "metadata": {"component": _component("tool.bin", type="file")}}
        assert _failed(plugin, document, tmp_path) == set()
        document["metadata"]["component"] = {"type": "file", "name": "tool.bin"}
        assert _failed(plugin, document, tmp_path) == set(plugin.COMPONENT_ELEMENTS) - {"component_name"}

    @pytest.mark.parametrize("plugin", FIVE)
    def test_so_is_one_that_has_other_components_beside_it(self, plugin: type, tmp_path: Path) -> None:
        document = {**_document(), "metadata": {"component": _component("tool.bin", type="file")}}
        assert _failed(plugin, document, tmp_path) == set()
        document["metadata"]["component"] = {"type": "file", "name": "tool.bin"}
        asked = set(plugin.COMPONENT_ELEMENTS) - {"component_name", "component_dependency_relationship"}
        assert _failed(plugin, document, tmp_path) == asked

    @pytest.mark.parametrize("plugin", FIVE)
    def test_a_file_beside_real_components_is_still_left_alone(self, plugin: type, tmp_path: Path) -> None:
        document = _document()
        document["components"].append({"type": "file", "name": "uv.lock"})
        assert _failed(plugin, document, tmp_path) == set()

    @pytest.mark.parametrize("plugin", FIVE)
    def test_spdx_2_files_count_only_where_there_is_nothing_else(self, plugin: type, tmp_path: Path) -> None:
        lockfile = {"SPDXID": "SPDXRef-DocumentRoot-File-uv.lock", "name": "uv.lock"}
        package = {"SPDXID": "SPDXRef-Package-a", "name": "a", "versionInfo": "1", "supplier": "Organization: A"}
        version = "version" if plugin in (NTIA, FDA) else "component_version"
        document = {"spdxVersion": "SPDX-2.3", "packages": [lockfile, package]}
        assert version not in _failed(plugin, document, tmp_path)
        assert version in _failed(plugin, {**document, "packages": [lockfile]}, tmp_path)
        # Or where the document is about the file.
        described = {**document, "documentDescribes": [lockfile["SPDXID"]]}
        assert version in _failed(plugin, described, tmp_path)
        described["documentDescribes"] = [package["SPDXID"]]
        assert version not in _failed(plugin, described, tmp_path)


class TestBSILogicalComponents:
    """Section 3.2.2: a logical component "combines multiple components" and is asked for no file fields."""

    @staticmethod
    def _with_primary(**fields: Any) -> dict[str, Any]:
        primary = _component("product", type="application")
        del primary["hashes"], primary["properties"]
        document = _document()
        document["metadata"]["component"] = {**primary, **fields}
        return document

    def test_a_product_that_groups_components_passes_and_says_so(self, tmp_path: Path) -> None:
        found = _results(BSI, self._with_primary(), tmp_path)
        for element in FILE_ELEMENTS:
            assert found[element].status == "pass"
            assert "Not required of logical components (§3.2.2): product" in found[element].description

    def test_so_does_a_listed_one_with_components_in_it(self, tmp_path: Path) -> None:
        document = _document()
        document["components"][0]["type"] = "framework"
        del document["components"][0]["hashes"], document["components"][0]["properties"]
        assert _failed(BSI, document, tmp_path) == set()

    def test_the_other_fields_are_still_asked_of_it(self, tmp_path: Path) -> None:
        document = self._with_primary(version="", licenses=[], manufacturer={})
        assert _failed(BSI, document, tmp_path) == {"component_version", "distribution_licences", "component_creator"}

    @pytest.mark.parametrize(
        "fields",
        [
            {"type": "library"},
            {"type": "firmware"},
            {"type": None},
            {"hashes": [{"alg": "SHA-256", "content": "ab" * 32}]},
            {"properties": [{"name": "bsi:component:archive", "value": "archive"}]},
        ],
    )
    def test_a_file_is_not_a_logical_component(self, fields: dict[str, Any], tmp_path: Path) -> None:
        failed = _failed(BSI, self._with_primary(**fields), tmp_path)
        assert {"filename", "hash_value", "executable_property", "structured_property"} <= failed

    @pytest.mark.parametrize("components", [[], [{"type": "file", "name": "uv.lock"}]])
    def test_nor_is_one_that_groups_nothing(self, components: list[Any], tmp_path: Path) -> None:
        document = {**self._with_primary(), "components": components}
        assert _failed(BSI, document, tmp_path) == FILE_ELEMENTS

    @pytest.mark.parametrize(
        ("purpose", "relation", "target", "expected"),
        [
            ("application", "contains", "urn:lib", {"library"}),
            ("operatingSystem", "contains", "urn:lib", {"library"}),
            ("library", "contains", "urn:lib", {"library", "product"}),
            ("application", "dependsOn", "urn:lib", {"library", "product"}),
            ("application", "contains", "urn:product", {"library", "product"}),
            (["application"], "contains", "urn:lib", {"library", "product"}),
        ],
    )
    def test_spdx_3_states_the_parts_with_contains(
        self, purpose: Any, relation: str, target: str, expected: set[str], tmp_path: Path
    ) -> None:
        graph = [
            {"type": "software_Package", "spdxId": "urn:product", "name": "product", "software_primaryPurpose": purpose},
            {"type": "software_Package", "spdxId": "urn:lib", "name": "library"},
            {"type": "Relationship", "from": "urn:product", "relationshipType": relation, "to": [target]},
        ]
        document = {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": graph}
        description = _results(BSI, document, tmp_path)["filename"].description
        assert set(description.split("Missing for: ")[1].split(", ")) == expected


class TestBSIPartsOfAnUnstructuredComponent:
    """Section 3.2.1: what "is not available due to the way a component is assembled has to be omitted"."""

    NOTE = "Not required of the parts of an unstructured component (§3.2.1): zlib"

    @staticmethod
    def _part(name: str = "zlib", **fields: Any) -> dict[str, Any]:
        """A library linked into something else: described, but with no file of its own."""
        part = _component(name)
        del part["hashes"], part["properties"]
        return {**part, **fields}

    @pytest.mark.parametrize("place", ["primary", "listed"])
    def test_it_may_leave_out_what_describes_a_file(self, place: str, tmp_path: Path) -> None:
        document = _document()
        firmware = _component("firmware", type="firmware", components=[self._part()])
        if place == "primary":
            document["metadata"]["component"] = firmware
        else:
            document["components"] = [firmware]
        found = _results(BSI, document, tmp_path)
        for element in FILE_ELEMENTS:
            assert found[element].status == "pass"
            assert found[element].description.endswith(self.NOTE)

    @pytest.mark.parametrize("structured", ["structured", "", "other"])
    def test_not_where_the_one_around_it_does_not_say_so(self, structured: str, tmp_path: Path) -> None:
        document = _document()
        document["components"] = [_component("archive", structured=structured, components=[self._part()])]
        failed = _failed(BSI, document, tmp_path)
        assert failed == FILE_ELEMENTS
        assert "Missing for: zlib" in _results(BSI, document, tmp_path)["filename"].description

    def test_not_where_it_is_listed_openly_as_well(self, tmp_path: Path) -> None:
        document = _document()
        document["components"] = [_component("firmware", components=[self._part()]), self._part()]
        assert _failed(BSI, document, tmp_path) == FILE_ELEMENTS

    @pytest.mark.parametrize(
        ("structured", "failed"), [(None, set()), ("unstructured", set()), ("structured", FILE_ELEMENTS)]
    )
    def test_a_part_of_a_part(self, structured: str | None, failed: set[str], tmp_path: Path) -> None:
        """One that says nothing is no more open than what it is in."""
        inner = self._part("inner") if structured is None else _component("inner", structured=structured)
        inner["components"] = [self._part()]
        document = {**_document(), "components": [_component("firmware", components=[inner])]}
        assert _failed(BSI, document, tmp_path) == failed

    @pytest.mark.parametrize(
        ("fields", "failed"),
        [
            ({"version": ""}, "component_version"),
            ({"licenses": []}, "distribution_licences"),
            ({"hashes": [{"alg": "SHA-256", "content": "ab" * 32}]}, "hash_value"),
            ({"properties": [{"name": "bsi:component:archive", "value": "maybe"}]}, "archive_property"),
        ],
    )
    def test_what_it_states_has_to_be_right(self, fields: dict[str, Any], failed: str, tmp_path: Path) -> None:
        document = {**_document(), "components": [_component("firmware", components=[self._part(**fields)])]}
        assert _failed(BSI, document, tmp_path) == {failed}

    @pytest.mark.parametrize(
        ("purposes", "also_in", "failed"),
        [
            (["firmware"], [], set()),
            (["container"], [], FILE_ELEMENTS),
            (["firmware"], [_relationship("urn:other", "contains", "urn:zlib")], FILE_ELEMENTS),
            (["firmware"], [_relationship("urn:zlib", "contains", "urn:zlib")], FILE_ELEMENTS),
        ],
        ids=["unstructured", "structured", "also in another", "in itself"],
    )
    def test_spdx_3_states_the_parts_with_contains(
        self, purposes: list[str], also_in: list[Any], failed: set[str], tmp_path: Path
    ) -> None:
        firmware, file, *rest = _spdx3_package("firmware")
        file["software_additionalPurpose"] = purposes
        zlib, _, support, licence, _ = _spdx3_package("zlib")
        inside = _relationship("urn:firmware", "contains", "urn:zlib")
        document = _spdx3_document(firmware, file, *rest, zlib, support, licence, inside, *also_in)
        assert _failed(BSI, document, tmp_path) == failed
        assert (self.NOTE in _results(BSI, document, tmp_path)["filename"].description) is (not failed)

    def test_spdx_3_follows_a_part_of_a_part(self, tmp_path: Path) -> None:
        inner, _, *of_inner, _ = _spdx3_package("inner")
        zlib, _, *of_zlib, _ = _spdx3_package("zlib")
        document = _spdx3_document(
            *_spdx3_package("firmware"),
            *(inner, *of_inner, zlib, *of_zlib),
            _relationship("urn:inner", "contains", "urn:zlib"),
            _relationship("urn:firmware", "contains", "urn:inner"),
        )
        assert _failed(BSI, document, tmp_path) == set()


class TestTheWalk:
    @pytest.mark.parametrize("value", [None, "components", {"name": "a"}, [None, "a", 1, ["b"]]])
    def test_other_shapes_hold_no_component(self, value: Any) -> None:
        assert cyclonedx_components({"components": value, "metadata": value}) == []
        assert len(cyclonedx_components({"components": [{"name": "a", "components": value}]})) == 1

    @pytest.mark.parametrize("bom_ref", [["a"], {"a": 1}, 1])
    def test_a_malformed_identity_does_not_stop_it(self, bom_ref: Any) -> None:
        entry = {"name": "a", "bom-ref": bom_ref}
        assert len(cyclonedx_components({"components": [entry, dict(entry)]})) == 2

    def test_nesting_is_followed_however_deep(self) -> None:
        deepest: dict[str, Any] = {"name": "0"}
        for i in range(1, 20_000):
            deepest = {"name": str(i), "components": [deepest]}
        assert len(cyclonedx_components({"components": [deepest]})) == 20_000

    @pytest.mark.parametrize("same", [True, False])
    def test_the_reads_follow_the_size_of_the_document(self, same: bool) -> None:
        """For one component repeated, and for as many different ones."""

        class Counted(dict[str, Any]):
            reads = 0

            def get(self, *args: Any) -> Any:
                Counted.reads += 1
                return super().get(*args)

        def reads(size: int) -> int:
            Counted.reads = 0
            entries = [Counted({"name": "a", "bom-ref": "a" if same else str(i)}) for i in range(size)]
            document = {"metadata": {"component": {"name": "a", "bom-ref": "a"}}, "components": entries}
            assert len(cyclonedx_components(document)) == (1 if same else size + 1)
            return Counted.reads

        assert reads(80) < 2.5 * reads(40)


@pytest.mark.parametrize("listed_as_well", [True, False])
def test_cisa_2026_counts_the_primary_once(listed_as_well: bool, tmp_path: Path) -> None:
    document = _document()
    primary = document["metadata"]["component"]
    del primary["version"]
    if listed_as_well:
        document["components"].insert(0, dict(primary))
    description = _results(CISAMinimumElementsPlugin, document, tmp_path)["component_version"].description
    assert description.endswith("Missing for: product")
