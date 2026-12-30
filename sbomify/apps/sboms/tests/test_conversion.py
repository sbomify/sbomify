"""The scanner-readable copy, and what it is allowed to lose.

The copy exists so a scanner that cannot read the stored format still sees the
packages. What it must carry is therefore exactly what a scanner matches on:
the package, its version, its purl and its CPE. What it may drop is everything
read from the stored original instead.
"""

from __future__ import annotations

import json
import random
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft7Validator

from sbomify.apps.sboms.conversion import (
    CYCLONEDX_1_6,
    ConversionFailed,
    _cyclonedx_validator,
    downgrade_cyclonedx,
    to_cyclonedx,
)

OSV_SCANNER = Path("/usr/local/bin/osv-scanner")


def spdx3(*packages: dict) -> bytes:
    return json.dumps(
        {
            "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
            "@graph": [
                {"type": "SpdxDocument", "spdxId": "urn:doc", "name": "doc"},
                {"type": "software_Sbom", "spdxId": "urn:sbom", "software_sbomType": "build"},
                *packages,
            ],
        }
    ).encode()


def spdx2(*packages: dict) -> bytes:
    return json.dumps(
        {
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "documentNamespace": "https://acme.example/1",
            "creationInfo": {"created": "2026-09-07T00:00:00Z", "creators": ["Organization: Acme"]},
            "packages": list(packages),
        }
    ).encode()


def components(data: bytes) -> list[dict]:
    return json.loads(to_cyclonedx(data))["components"]


class TestTheCopyIsCycloneDX:
    def test_it_declares_the_version_dependency_track_reads(self) -> None:
        out = json.loads(to_cyclonedx(spdx3({"type": "software_Package", "spdxId": "urn:p", "name": "openssl"})))

        assert out["bomFormat"] == "CycloneDX"
        assert out["specVersion"] == "1.6"
        assert CYCLONEDX_1_6.endswith(out["specVersion"])

    def test_it_says_what_it_was_derived_from(self) -> None:
        """A copy that outlives its scan directory must not read as an upload."""
        out = json.loads(to_cyclonedx(spdx3({"type": "software_Package", "spdxId": "urn:p", "name": "openssl"})))

        properties = {p["name"]: p["value"] for p in out["metadata"]["properties"]}
        assert properties["sbomify:derived_from"] == "SPDX-3.0"


class TestWhatTheScannerMatchesOnSurvives:
    def test_spdx3_carries_the_purl(self) -> None:
        got = components(
            spdx3(
                {
                    "type": "software_Package",
                    "spdxId": "urn:p",
                    "name": "jinja2",
                    "software_packageVersion": "2.11.2",
                    "software_packageUrl": "pkg:pypi/jinja2@2.11.2",
                }
            )
        )

        assert got == [
            {
                "type": "library",
                "name": "jinja2",
                "bom-ref": "urn:p",
                "version": "2.11.2",
                "purl": "pkg:pypi/jinja2@2.11.2",
            }
        ]

    def test_spdx3_carries_the_cpe_a_converter_would_drop(self) -> None:
        """The whole of the CPE-preservation problem, solved by emitting it."""
        got = components(
            spdx3(
                {
                    "type": "software_Package",
                    "spdxId": "urn:p",
                    "name": "openssl",
                    "software_packageVersion": "3.0.11",
                    "externalIdentifier": [
                        {
                            "externalIdentifierType": "cpe23",
                            "identifier": "cpe:2.3:a:openssl:openssl:3.0.11:*:*:*:*:*:*:*",
                        }
                    ],
                }
            )
        )

        assert got[0]["cpe"] == "cpe:2.3:a:openssl:openssl:3.0.11:*:*:*:*:*:*:*"

    def test_spdx2_carries_both_from_external_refs(self) -> None:
        got = components(
            spdx2(
                {
                    "name": "openssl",
                    "SPDXID": "SPDXRef-a",
                    "versionInfo": "3.0.11",
                    "externalRefs": [
                        {"referenceType": "purl", "referenceLocator": "pkg:generic/openssl@3.0.11"},
                        {
                            "referenceType": "cpe23Type",
                            "referenceLocator": "cpe:2.3:a:openssl:openssl:3.0.11:*:*:*:*:*:*:*",
                        },
                    ],
                }
            )
        )

        assert got[0]["purl"] == "pkg:generic/openssl@3.0.11"
        assert got[0]["cpe"].startswith("cpe:2.3:a:openssl")

    @pytest.mark.parametrize(
        "reference_type",
        ["cpe23Type", "http://spdx.org/rdf/references/cpe23Type"],
    )
    def test_the_type_is_read_whether_or_not_it_is_written_as_an_iri(self, reference_type: str) -> None:
        """Yocto writes the IRI form for every reference in every document it emits."""
        got = components(
            spdx2(
                {
                    "name": "openssl",
                    "SPDXID": "SPDXRef-Recipe-openssl",
                    "versionInfo": "3.2.3",
                    "externalRefs": [
                        {
                            "referenceCategory": "SECURITY",
                            "referenceType": reference_type,
                            "referenceLocator": "cpe:2.3:*:openssl:openssl:3.2.3:*:*:*:*:*:*:*",
                        }
                    ],
                }
            )
        )

        assert got[0]["cpe"] == "cpe:2.3:*:openssl:openssl:3.2.3:*:*:*:*:*:*:*"

    def test_a_bare_purl_on_an_spdx2_package_counts(self) -> None:
        """Not in the spec, but producers write it and the plugins read it."""
        got = components(spdx2({"name": "jinja2", "SPDXID": "SPDXRef-a", "purl": "pkg:pypi/jinja2@2.11.2"}))

        assert got[0]["purl"] == "pkg:pypi/jinja2@2.11.2"

    @pytest.mark.parametrize("spelling", ["software_Package", "Package", "software:Package"])
    def test_every_spelling_of_the_type_is_read(self, spelling: str) -> None:
        got = components(spdx3({"type": spelling, "spdxId": "urn:p", "name": "openssl"}))

        assert len(got) == 1


class TestWhatIsRefused:
    @pytest.mark.parametrize("junk", [b"", b"not json", b"[]", b'"text"', b"\xff\xfe"])
    def test_a_document_that_is_not_an_object_is_refused(self, junk: bytes) -> None:
        with pytest.raises(ConversionFailed):
            to_cyclonedx(junk)

    def test_a_format_that_is_not_spdx_is_refused(self) -> None:
        with pytest.raises(ConversionFailed, match="not an SPDX document"):
            to_cyclonedx(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6"}).encode())

    def test_a_document_naming_no_package_is_refused(self) -> None:
        """An empty bill would report as a clean scan."""
        with pytest.raises(ConversionFailed, match="names no package"):
            to_cyclonedx(spdx3())

    def test_a_package_without_a_name_is_not_a_component(self) -> None:
        got = components(
            spdx3(
                {"type": "software_Package", "spdxId": "urn:a", "name": "  "},
                {"type": "software_Package", "spdxId": "urn:b", "name": "real"},
            )
        )

        assert [c["name"] for c in got] == ["real"]

    @pytest.mark.parametrize("junk", [None, 5, "text", {"a": 1}])
    def test_a_malformed_package_list_does_not_raise_out(self, junk) -> None:
        """Uploads are untrusted, so a wrong type is a refusal, not a traceback."""
        document = json.loads(spdx2())
        document["packages"] = junk

        with pytest.raises(ConversionFailed):
            to_cyclonedx(json.dumps(document).encode())


@pytest.mark.skipif(not OSV_SCANNER.exists(), reason="osv-scanner is not installed here")
class TestTheRealScannerReadsIt:
    """The claim this whole approach rests on, checked against the binary."""

    def _scan(self, data: bytes, tmp_path: Path) -> dict:
        path = tmp_path / "derived.cdx.json"
        path.write_bytes(data)
        proc = subprocess.run(
            # The plugin's own invocation, so a flag the scanner stops
            # accepting fails here rather than passing under a form the
            # plugin does not use.
            [str(OSV_SCANNER), "scan", "source", "--lockfile", str(path), "--format", "json"],
            capture_output=True,
            text=True,
            timeout=300,
        )
        return json.loads(proc.stdout) if proc.stdout.strip().startswith("{") else {}

    def test_osv_scanner_finds_vulnerabilities_in_a_derived_copy(self, tmp_path: Path) -> None:
        derived = to_cyclonedx(
            spdx3(
                {
                    "type": "software_Package",
                    "spdxId": "urn:p",
                    "name": "jinja2",
                    "software_packageVersion": "2.11.2",
                    "software_packageUrl": "pkg:pypi/jinja2@2.11.2",
                }
            )
        )

        found = self._scan(derived, tmp_path)

        matched = [pkg for res in found.get("results", []) for pkg in res.get("packages", [])]
        assert matched, "osv-scanner matched nothing in the derived copy"
        assert matched[0]["package"]["name"] == "jinja2"
        assert len(matched[0].get("vulnerabilities", [])) > 0


TEST_DATA = Path(__file__).parent / "test_data"


class TestDowngradingCycloneDX:
    """A copy at an older spec version, for a scanner that refuses the newer one."""

    @pytest.fixture
    def sbom_1_7(self) -> bytes:
        return (TEST_DATA / "sbom_sample_1.7.cdx.json").read_bytes()

    def test_the_fixture_is_valid_1_7_and_not_1_6(self, sbom_1_7: bytes) -> None:
        document = json.loads(sbom_1_7)
        assert not list(_cyclonedx_validator("1.7").iter_errors(document))
        assert list(_cyclonedx_validator("1.6").iter_errors(document))

    @pytest.mark.parametrize("version", ["1.6", "1.5"])
    def test_the_copy_validates_at_the_target_version(self, sbom_1_7: bytes, version: str) -> None:
        copy = json.loads(downgrade_cyclonedx(sbom_1_7, version))

        assert copy["specVersion"] == version
        assert copy["$schema"] == f"http://cyclonedx.org/schema/bom-{version}.schema.json"
        assert not list(_cyclonedx_validator(version).iter_errors(copy))

    def test_what_1_6_does_not_define_is_dropped(self, sbom_1_7: bytes) -> None:
        copy = json.loads(downgrade_cyclonedx(sbom_1_7, "1.6"))
        requests, lodash = copy["components"]

        assert "citations" not in copy
        assert "distributionConstraints" not in copy["metadata"]
        assert "isExternal" not in requests
        assert {"isExternal", "versionRange"}.isdisjoint(lodash)
        # A hash or reference whose enum value 1.6 does not list loses its
        # required member, so the entry goes and its siblings stay.
        assert [h["alg"] for h in requests["hashes"]] == ["SHA-256"]
        assert [r["type"] for r in requests["externalReferences"]] == ["vcs"]

    def test_what_a_scanner_matches_on_is_kept(self, sbom_1_7: bytes) -> None:
        original = json.loads(sbom_1_7)
        copy = json.loads(downgrade_cyclonedx(sbom_1_7, "1.6"))

        assert [c.get("purl") for c in copy["components"]] == [c.get("purl") for c in original["components"]]
        assert copy["dependencies"] == original["dependencies"]
        assert copy["metadata"]["component"] == original["metadata"]["component"]

    def test_a_1_7_cbom_validates_at_1_6(self) -> None:
        copy = json.loads(downgrade_cyclonedx((TEST_DATA / "cbom_sample_1.7.cdx.json").read_bytes(), "1.6"))

        assert not list(_cyclonedx_validator("1.6").iter_errors(copy))

    def test_a_1_7_cbom_is_checked_at_its_own_version(self) -> None:
        # Only 1.7 names algorithm families and curves, in a side file of its own.
        original = json.loads((TEST_DATA / "cbom_sample_1.7.cdx.json").read_bytes())
        copy = json.loads(downgrade_cyclonedx(json.dumps(original).encode(), "1.7"))

        assert copy["components"] == original["components"]

    def test_a_copy_that_would_still_be_invalid_is_refused(self) -> None:
        broken = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.7", "components": "not a list"})

        with pytest.raises(ConversionFailed, match="not valid CycloneDX 1.6"):
            downgrade_cyclonedx(broken.encode(), "1.6")

    # What Dependency-Track 5.2.1 answered when each was the only url in a BOM.
    @pytest.mark.parametrize(
        "url, accepted",
        [
            ("git@github.com:acme/auth.git", False),
            ("https://example.com/a b", False),
            ("https://example.com/{owner}/x", False),
            ("https://example.com/%zz", False),
            ("https://example.com/a|b", False),
            ("https://example.com/a\\b", False),
            ("https://example.com/a^b", False),
            ("https://example.com/[x]", False),
            ("git+ssh://git@github.com/acme/auth.git", True),
            ("github:acme/auth", True),
            ("https://github.com/acme/auth#readme", True),
            ("", True),
            ("https://example.com/ä", True),
        ],
    )
    def test_a_copy_keeps_exactly_the_urls_dependency_track_accepts(self, url: str, accepted: bool) -> None:
        references = [{"type": "website", "url": url}, {"type": "vcs", "url": "https://github.com/acme/auth"}]
        component = {"type": "library", "name": "auth", "purl": "pkg:npm/auth@1", "externalReferences": references}
        bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [component]}

        copy = json.loads(downgrade_cyclonedx(json.dumps(bom).encode(), "1.6"))

        (kept,) = copy["components"]
        assert kept["purl"] == "pkg:npm/auth@1"
        assert [r["url"] for r in kept["externalReferences"]] == [url] * accepted + ["https://github.com/acme/auth"]

    def test_a_url_list_loses_only_the_entry_that_is_not_an_iri(self) -> None:
        supplier = {"name": "Acme", "url": ["https://acme.example", "git@github.com:acme/auth.git"]}
        bom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [{"type": "library", "name": "auth", "supplier": supplier}],
        }

        copy = json.loads(downgrade_cyclonedx(json.dumps(bom).encode(), "1.6"))

        assert copy["components"][0]["supplier"]["url"] == ["https://acme.example"]

    def test_only_cyclonedx_json_is_accepted(self) -> None:
        with pytest.raises(ConversionFailed):
            downgrade_cyclonedx(json.dumps({"spdxVersion": "SPDX-2.3"}).encode(), "1.6")
        with pytest.raises(ConversionFailed):
            downgrade_cyclonedx(b"<bom xmlns='http://cyclonedx.org/schema/bom/1.7'/>", "1.6")


class TestUniqueItems:
    """The validator finds duplicates by hashing, and must answer as ``jsonschema`` does by comparing pairs."""

    UNIQUE = {"uniqueItems": True}

    def _messages(self, items: Any, schema: dict[str, Any] = UNIQUE) -> list[str]:
        """What the CycloneDX validator says of ``items``, checked against the stock validator."""
        messages = [error.message for error in _cyclonedx_validator("1.6").evolve(schema=schema).iter_errors(items)]
        assert messages == [error.message for error in Draft7Validator(schema).iter_errors(items)], items
        return messages

    @pytest.mark.parametrize(
        "one, other, same",
        [
            (1, 1.0, True),
            (0, -0.0, True),
            (2**53 + 1, float(2**53), False),
            (True, 1, False),
            (False, 0, False),
            (True, True, True),
            (None, False, False),
            ("1", 1, False),
            ([], {}, False),
            ([1, 2], [2, 1], False),
            ([1, [2.0]], [1.0, [2]], True),
            ([[True]], [[1]], False),
            ({"a": 1, "b": 2}, {"b": 2, "a": 1}, True),
            ({"a": {"b": 1, "c": [0]}}, {"a": {"c": [0.0], "b": 1.0}}, True),
            ({"a": {"b": True}}, {"a": {"b": 1}}, False),
            ({"a": None}, {}, False),
        ],
    )
    def test_equality_is_json_schemas(self, one: Any, other: Any, same: bool) -> None:
        assert bool(self._messages([{"v": one}, {"w": 0}, {"v": other}])) is same
        assert bool(self._messages([one, {"w": 0}, other])) is same
        assert bool(self._messages([one, other])) is same

    def test_random_values_get_the_stock_answer(self) -> None:
        rng = random.Random(7)
        leaves = [0, 1, 2, 0.0, 1.0, 1.5, -0.0, True, False, None, "", "0", "1", "true"]

        def value(depth: int) -> Any:
            kind = rng.random() if depth else 0
            if kind < 0.4:
                return rng.choice(leaves)
            if kind < 0.6:
                return [value(depth - 1) for _ in range(rng.randrange(3))]
            return {key: value(depth - 1) for key in rng.sample("abc", rng.randrange(3))}

        answers = [bool(self._messages([value(3) for _ in range(rng.randrange(9))])) for _ in range(5000)]

        assert 1000 < sum(answers) < 4000, "one answer dominates, so the comparison says little"

    def test_a_list_that_sorts_is_left_to_jsonschema(self) -> None:
        """It compares neighbours once sorted, and [1] and [true] tie, so it misses this duplicate."""
        assert self._messages([[1], [True], [1]]) == []

    @pytest.mark.parametrize("items", [{"a": 1}, "aa", 11, None])
    def test_only_a_list_is_checked(self, items: Any) -> None:
        assert self._messages(items) == []

    def test_a_schema_can_leave_duplicates_alone(self) -> None:
        assert self._messages([{"a": 1}, {"a": 1}], {"uniqueItems": False}) == []

    def test_a_duplicate_component_is_refused_in_the_same_words(self) -> None:
        listed = [{"type": "library", "name": name} for name in ("a", "b", "a")]
        bom = {"bomFormat": "CycloneDX", "specVersion": "1.7", "components": listed}

        with pytest.raises(ConversionFailed) as refused:
            downgrade_cyclonedx(json.dumps(bom).encode(), "1.6")

        assert str(refused.value) == f"not valid CycloneDX 1.6: {listed!r} has non-unique elements"

    def test_a_value_too_deep_to_hash_is_still_dropped(self) -> None:
        """1.6 does not know the member, so nothing but the duplicate check would ever descend into it."""
        deep: list[Any] = []
        for _ in range(sys.getrecursionlimit()):
            deep = [deep]
        listed = [{"type": "library", "name": "a", "unknown": deep}, {"type": "library", "name": "b"}]
        bom = {"bomFormat": "CycloneDX", "specVersion": "1.7", "components": listed}

        copy = json.loads(downgrade_cyclonedx(json.dumps(bom).encode(), "1.6"))

        assert copy["components"] == [{"type": "library", "name": "a"}, {"type": "library", "name": "b"}]

    def test_the_work_grows_with_the_document_and_not_with_its_square(self) -> None:
        """Counted in function calls, which a busy machine does not change."""

        def calls(size: int) -> int:
            listed = [{"type": "library", "name": f"c{i}", "purl": f"pkg:npm/c{i}@1"} for i in range(size)]
            data = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.7", "components": listed}).encode()
            count = 0

            def profile(frame: Any, event: str, arg: Any) -> None:
                nonlocal count
                count += event == "call"

            previous = sys.getprofile()
            sys.setprofile(profile)
            try:
                downgrade_cyclonedx(data, "1.6")
            finally:
                sys.setprofile(previous)
            return count

        calls(1)  # Reads the schema, once per process.

        assert calls(800) < 2.5 * calls(400)
