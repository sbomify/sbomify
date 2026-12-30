"""Reading the packages an artifact declares, in every format sbomify stores.

The package index and the MCP package listing both read through this walker,
so a package it misses is missing from search and from the agent's answer.
"""

from __future__ import annotations

from sbomify.apps.sboms.packages import DeclaredPackage, iter_declared_packages


def _names(payload: dict, sbom_format: str) -> list[str]:
    return [package.name for package in iter_declared_packages(payload, sbom_format)]


def test_nested_cyclonedx_components_are_walked():
    payload = {
        "components": [
            {
                "type": "container",
                "name": "app-image",
                "components": [
                    {
                        "type": "library",
                        "name": "log4j-core",
                        "version": "2.14.1",
                        "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                    }
                ],
            }
        ]
    }

    packages = list(iter_declared_packages(payload, "cyclonedx"))

    assert packages[1] == DeclaredPackage(
        name="log4j-core",
        version="2.14.1",
        purl="pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
        licenses=(),
        kind="library",
    )
    assert packages[0].kind == "container"


def test_cyclonedx_licences_by_id_name_and_expression():
    payload = {
        "components": [
            {
                "name": "lib",
                "licenses": [
                    {"license": {"id": "MIT"}},
                    {"license": {"name": "Custom Licence"}},
                    {"expression": "Apache-2.0 OR GPL-2.0-only"},
                    {"license": None},
                ],
            }
        ]
    }

    [package] = iter_declared_packages(payload, "CycloneDX")

    assert package.licenses == ("MIT", "Custom Licence", "Apache-2.0 OR GPL-2.0-only")


def test_spdx2_purl_and_licence_fallback():
    payload = {
        "packages": [
            {
                "name": "left-pad",
                "versionInfo": "1.3.0",
                "licenseDeclared": "NOASSERTION",
                "licenseConcluded": "MIT",
                "externalRefs": [
                    {"referenceType": "cpe23Type", "referenceLocator": "cpe:2.3:a:x:left-pad:1.3.0:*:*:*:*:*:*:*"},
                    {"referenceType": "purl", "referenceLocator": "pkg:npm/left-pad@1.3.0"},
                ],
            },
            {"name": "unknown", "versionInfo": "9", "licenseDeclared": "NOASSERTION"},
        ]
    }

    first, second = iter_declared_packages(payload, "spdx")

    assert first == DeclaredPackage(
        name="left-pad", version="1.3.0", purl="pkg:npm/left-pad@1.3.0", licenses=("MIT",), kind=""
    )
    assert second.licenses == ()


def test_spdx3_packages_take_licences_from_relationships():
    payload = {
        "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
        "@graph": [
            {
                "type": "software_Package",
                "spdxId": "urn:pkg:busybox",
                "name": "busybox",
                "software_packageVersion": "1.36.1",
            },
            {
                "type": "software_Package",
                "spdxId": "urn:pkg:zlib",
                "name": "zlib",
                "software_packageVersion": "1.3",
                "externalIdentifier": [{"externalIdentifierType": "packageUrl", "identifier": "pkg:generic/zlib@1.3"}],
            },
            {
                "type": "simplelicensing_LicenseExpression",
                "spdxId": "urn:lic:gpl",
                "simplelicensing_licenseExpression": "GPL-2.0-only",
            },
            {
                "type": "Relationship",
                "spdxId": "urn:rel:1",
                "from": "urn:pkg:busybox",
                "relationshipType": "hasConcludedLicense",
                "to": ["urn:lic:gpl"],
            },
            {
                "type": "Relationship",
                "spdxId": "urn:rel:2",
                "from": "urn:pkg:zlib",
                "relationshipType": "hasDeclaredLicense",
                "to": ["https://spdx.org/licenses/Zlib"],
            },
        ],
    }

    busybox, zlib = iter_declared_packages(payload, "spdx")

    assert busybox == DeclaredPackage(name="busybox", version="1.36.1", purl="", licenses=("GPL-2.0-only",), kind="")
    assert zlib.purl == "pkg:generic/zlib@1.3"
    assert zlib.licenses == ("Zlib",)


def test_spdx3_compound_licence_sets_are_not_composed():
    """Only a package's simple licence elements are read; a licence set is left out."""
    member = {
        "type": "simplelicensing_LicenseExpression",
        "spdxId": "urn:lic:mit",
        "simplelicensing_licenseExpression": "MIT",
    }
    sets = [
        {
            "type": "expandedlicensing_ConjunctiveLicenseSet",
            "spdxId": f"urn:set:{level}",
            "expandedlicensing_member": [previous, previous],
        }
        for level, previous in enumerate(["urn:lic:mit", "urn:set:0", "urn:set:1"])
    ]
    payload = {
        "@graph": [
            {"type": "software_Package", "spdxId": "urn:pkg:a", "name": "a"},
            member,
            *sets,
            {
                "type": "Relationship",
                "from": "urn:pkg:a",
                "relationshipType": "hasDeclaredLicense",
                "to": ["urn:set:2"],
            },
            {
                "type": "Relationship",
                "from": "urn:pkg:a",
                "relationshipType": "hasConcludedLicense",
                "to": ["urn:lic:mit"],
            },
        ]
    }

    [package] = iter_declared_packages(payload, "spdx")

    assert package.licenses == ("MIT",), "the set is skipped and the simple concluded licence read instead"


def test_spdx3_licences_are_resolved_once_per_package_id(monkeypatch):
    """Packages sharing one id share its relationships: resolving them once each made a crafted document quadratic."""
    from sbomify.apps.plugins.builtins import _spdx3_helpers

    calls = []
    resolve = _spdx3_helpers.resolve_spdx3_license_expression
    monkeypatch.setattr(
        _spdx3_helpers,
        "resolve_spdx3_license_expression",
        lambda target, licensing: calls.append(target) or resolve(target, licensing),
    )
    payload = {
        "@graph": [
            *({"type": "software_Package", "spdxId": "urn:same", "name": f"p{n}"} for n in range(50)),
            {
                "type": "Relationship",
                "from": "urn:same",
                "relationshipType": "hasDeclaredLicense",
                "to": [f"urn:nothing:{n}" for n in range(20)],
            },
        ]
    }

    packages = list(iter_declared_packages(payload, "spdx"))

    assert len(packages) == 50
    assert all(package.licenses == () for package in packages)
    assert len(calls) == 20


def test_legacy_spdx3_elements_are_read():
    """An spdxVersion/elements document is accepted at upload and stored as it came."""
    payload = {
        "spdxVersion": "SPDX-3.0",
        "elements": [
            {"type": "software_Package", "spdxId": "urn:a", "name": "busybox", "software_packageVersion": "1.36"}
        ],
    }

    assert _names(payload, "spdx") == ["busybox"]


def test_a_malformed_entry_is_skipped():
    payload = {
        "components": ["a string where an object was expected", None, {"name": "real", "version": 3, "licenses": 5}]
    }

    [package] = iter_declared_packages(payload, "cyclonedx")

    assert package.name == "real"
    assert package.version == "", "a version that is not a string is no version"


def test_missing_lists_yield_nothing():
    assert _names({}, "cyclonedx") == []
    assert _names({"components": None}, "cyclonedx") == []
    assert _names({"packages": "nope"}, "spdx") == []
    assert _names({"@graph": [None, 4]}, "spdx") == []
