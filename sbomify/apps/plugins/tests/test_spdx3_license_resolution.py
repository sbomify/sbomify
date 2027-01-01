"""SPDX 3 licence relationships resolve to a licence, not to any target.

The plugins used to check only that a ``hasConcludedLicense`` /
``hasDeclaredLicense`` relationship *existed*; a relationship pointing at
nothing resolvable scored the same as a real licence. These pin the
resolver across the element kinds the spec allows and the failure the
plugins must now report for a dangling target.
"""

from __future__ import annotations

from typing import Any

import pytest

from sbomify.apps.plugins.builtins._spdx3_helpers import (
    extract_spdx3_licenses,
    has_spdx3_package_license,
    resolvable_spdx3_licenses,
    resolve_spdx3_license_expression,
    spdx3_licensed_elements,
)
from sbomify.apps.plugins.tests import spdx3_corpus


def _graph(*elements: dict[str, Any]) -> dict[str, Any]:
    return {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": list(elements)}


EXPRESSION = {
    "type": "simplelicensing_LicenseExpression",
    "spdxId": "urn:acme:lic1",
    "simplelicensing_licenseExpression": "Apache-2.0 OR MIT",
}
LISTED = {
    "type": "expandedlicensing_ListedLicense",
    "spdxId": "https://spdx.org/licenses/MIT",
    "name": "MIT",
}
NOASSERTION = {
    "type": "expandedlicensing_NoAssertionLicense",
    "spdxId": "urn:acme:noassert",
}


class TestResolver:
    def test_license_expression_resolves_to_its_expression(self):
        licenses = extract_spdx3_licenses(_graph(EXPRESSION))
        assert resolve_spdx3_license_expression("urn:acme:lic1", licenses) == "Apache-2.0 OR MIT"

    def test_listed_license_resolves_to_its_name(self):
        licenses = extract_spdx3_licenses(_graph(LISTED))
        assert resolve_spdx3_license_expression("https://spdx.org/licenses/MIT", licenses) == "MIT"

    def test_spdx_listed_url_without_an_element_resolves_to_the_id_tail(self):
        assert resolve_spdx3_license_expression("https://spdx.org/licenses/BSD-3-Clause", {}) == "BSD-3-Clause"

    def test_noassertion_resolves_to_nothing(self):
        licenses = extract_spdx3_licenses(_graph(NOASSERTION))
        assert resolve_spdx3_license_expression("urn:acme:noassert", licenses) is None

    def test_dangling_reference_resolves_to_nothing(self):
        assert resolve_spdx3_license_expression("urn:acme:missing", {}) is None

    def test_inline_target_resolves_without_a_graph_element(self):
        assert resolve_spdx3_license_expression(dict(EXPRESSION), {}) == "Apache-2.0 OR MIT"


class TestCompoundShapes:
    """The ExpandedLicensing sets and operators resolve through their members.

    A package whose hasDeclaredLicense points at a ConjunctiveLicenseSet used
    to resolve to nothing and fail the check as unresolvable, though the
    document declared its licence exactly as the 3.0.1 model prescribes.
    """

    APACHE = {
        "type": "expandedlicensing_ListedLicense",
        "spdxId": "https://spdx.org/licenses/Apache-2.0",
        "name": "Apache-2.0",
    }
    GPL = {
        "type": "expandedlicensing_ListedLicense",
        "spdxId": "https://spdx.org/licenses/GPL-2.0-only",
        "name": "GPL-2.0-only",
    }
    EXCEPTION = {
        "type": "expandedlicensing_ListedLicenseException",
        "spdxId": "urn:acme:classpath",
        "name": "Classpath-exception-2.0",
    }

    def test_a_set_of_licences_resolves(self):
        conj = {
            "type": "expandedlicensing_ConjunctiveLicenseSet",
            "spdxId": "urn:acme:conj",
            "expandedlicensing_member": [LISTED["spdxId"], self.APACHE["spdxId"]],
        }
        licenses = extract_spdx3_licenses(_graph(conj, LISTED, self.APACHE))
        assert "urn:acme:conj" in resolvable_spdx3_licenses(licenses)

    def test_a_set_of_sets_resolves(self):
        disj = {
            "type": "expandedlicensing_DisjunctiveLicenseSet",
            "spdxId": "urn:acme:disj",
            "expandedlicensing_member": [LISTED["spdxId"], self.APACHE["spdxId"]],
        }
        conj = {
            "type": "expandedlicensing_ConjunctiveLicenseSet",
            "spdxId": "urn:acme:conj",
            "expandedlicensing_member": ["urn:acme:disj", self.GPL["spdxId"]],
        }
        licenses = extract_spdx3_licenses(_graph(conj, disj, LISTED, self.APACHE, self.GPL))
        assert "urn:acme:conj" in resolvable_spdx3_licenses(licenses)

    def test_or_later_resolves_through_its_licence(self):
        later = {
            "type": "expandedlicensing_OrLaterOperator",
            "spdxId": "urn:acme:later",
            "expandedlicensing_subjectLicense": self.GPL["spdxId"],
        }
        licenses = extract_spdx3_licenses(_graph(later, self.GPL))
        assert "urn:acme:later" in resolvable_spdx3_licenses(licenses)

    def test_with_addition_needs_the_licence_and_the_exception(self):
        with_op = {
            "type": "expandedlicensing_WithAdditionOperator",
            "spdxId": "urn:acme:with",
            "expandedlicensing_subjectLicense": self.GPL["spdxId"],
            "expandedlicensing_subjectAddition": "urn:acme:classpath",
        }
        licenses = extract_spdx3_licenses(_graph(with_op, self.GPL, self.EXCEPTION))
        assert "urn:acme:with" in resolvable_spdx3_licenses(licenses)

        del licenses["urn:acme:classpath"]
        assert "urn:acme:with" not in resolvable_spdx3_licenses(licenses)

    def test_a_set_with_an_unresolvable_member_resolves_to_nothing(self):
        conj = {
            "type": "expandedlicensing_ConjunctiveLicenseSet",
            "spdxId": "urn:acme:conj",
            "expandedlicensing_member": [LISTED["spdxId"], "urn:acme:missing"],
        }
        licenses = extract_spdx3_licenses(_graph(conj, LISTED))
        assert "urn:acme:conj" not in resolvable_spdx3_licenses(licenses)

    def test_a_spoofed_licenses_url_does_not_resolve(self):
        """spdx.org/licenses/ buried in a hostile URL must not score."""
        assert resolve_spdx3_license_expression("https://evil.example/spdx.org/licenses/MIT", {}) is None
        assert resolve_spdx3_license_expression("https://spdx.org.evil.example/licenses/MIT", {}) is None
        assert resolve_spdx3_license_expression("https://spdx.org/licenses/", {}) is None

    def test_a_named_simple_licensing_text_resolves_to_its_name(self):
        """Free-text licences with a name score by that name; a nameless one
        has no expression to score and stays None."""
        named = {
            "type": "simplelicensing_SimpleLicensingText",
            "spdxId": "urn:acme:freetext",
            "name": "Acme Proprietary 1.0",
            "simplelicensing_licenseText": "You may...",
        }
        licenses = extract_spdx3_licenses(_graph(named))
        assert resolve_spdx3_license_expression("urn:acme:freetext", licenses) == "Acme Proprietary 1.0"

        nameless = dict(named)
        del nameless["name"]
        nameless["spdxId"] = "urn:acme:nameless"
        licenses = extract_spdx3_licenses(_graph(nameless))
        # Still a licence: it resolves to its id, the one string that
        # identifies it without dumping the text into a report.
        assert resolve_spdx3_license_expression("urn:acme:nameless", licenses) == "urn:acme:nameless"

    def test_compact_iri_types_are_collected_and_resolved(self):
        """JSON-LD compact IRIs spell the type with a colon; the tail reader
        must see through that as it does the slash and underscore forms."""
        expr = {
            "type": "simplelicensing:LicenseExpression",
            "spdxId": "urn:acme:compact",
            "simplelicensing_licenseExpression": "BSD-2-Clause",
        }
        noassert = {"type": "expandedlicensing:NoAssertionLicense", "spdxId": "urn:acme:na"}
        licenses = extract_spdx3_licenses(_graph(expr, noassert))
        assert resolve_spdx3_license_expression("urn:acme:compact", licenses) == "BSD-2-Clause"
        assert resolve_spdx3_license_expression("urn:acme:na", licenses) is None

    def test_a_self_citing_set_terminates(self):
        conj = {
            "type": "expandedlicensing_ConjunctiveLicenseSet",
            "spdxId": "urn:acme:conj",
            "expandedlicensing_member": ["urn:acme:conj", LISTED["spdxId"]],
        }
        licenses = extract_spdx3_licenses(_graph(conj, LISTED))
        assert "urn:acme:conj" not in resolvable_spdx3_licenses(licenses)

    def test_an_inline_member_counts_like_a_referenced_one(self):
        conj = {
            "type": "expandedlicensing_ConjunctiveLicenseSet",
            "spdxId": "urn:acme:conj",
            "expandedlicensing_member": [
                {"type": "expandedlicensing_DisjunctiveLicenseSet", "expandedlicensing_member": [LISTED, "urn:acme:gpl"]},
                self.APACHE["spdxId"],
            ],
        }
        gpl = {"type": "expandedlicensing_CustomLicense", "spdxId": "urn:acme:gpl", "name": "GPL-2.0-only"}
        assert "urn:acme:conj" in resolvable_spdx3_licenses(extract_spdx3_licenses(_graph(conj, gpl)))
        assert "urn:acme:conj" not in resolvable_spdx3_licenses(extract_spdx3_licenses(_graph(conj)))

    def test_a_cycle_that_names_itself_resolves_whatever_the_order(self):
        """``a`` and ``b`` cite each other, but ``b`` has a name of its own."""
        a = {
            "type": "expandedlicensing_ConjunctiveLicenseSet",
            "spdxId": "urn:acme:a",
            "expandedlicensing_member": ["urn:acme:b", LISTED["spdxId"]],
        }
        b = {**a, "spdxId": "urn:acme:b", "name": "Acme bundle", "expandedlicensing_member": ["urn:acme:a", "x"]}
        for elements in ((a, b), (b, a)):
            assert resolvable_spdx3_licenses(extract_spdx3_licenses(_graph(*elements))) == {"urn:acme:a", "urn:acme:b"}

    def test_sets_that_share_members_are_read_once_each(self, mocker):
        """A chain of sets that each list the next one twice.

        Walked member by member, sixty levels are 2**60 visits.
        """
        from sbomify.apps.plugins.builtins import _spdx3_helpers

        chain = [
            {
                "type": "expandedlicensing_ConjunctiveLicenseSet",
                "spdxId": f"urn:acme:{level}",
                "expandedlicensing_member": [f"urn:acme:{level + 1}"] * 2,
            }
            for level in range(60)
        ]
        leaf = {"type": "expandedlicensing_CustomLicense", "spdxId": "urn:acme:60", "name": "Acme"}
        read = mocker.spy(_spdx3_helpers, "resolve_spdx3_license_expression")
        assert "urn:acme:0" in resolvable_spdx3_licenses(extract_spdx3_licenses(_graph(*chain, leaf)))
        assert read.call_count == 61


class TestPackageLicense:
    def test_declared_license_resolves_through_the_relationship(self):
        package = {"type": "software_Package", "spdxId": "urn:acme:pkg1", "name": "my-app"}
        relationships = [
            {
                "type": "Relationship",
                "relationshipType": "hasDeclaredLicense",
                "from": "urn:acme:pkg1",
                "to": ["urn:acme:lic1"],
            }
        ]
        licenses = extract_spdx3_licenses(_graph(EXPRESSION))
        licensed = spdx3_licensed_elements(relationships, licenses)
        assert has_spdx3_package_license(package, licensed, "hasDeclaredLicense")
        assert not has_spdx3_package_license(package, licensed, "hasConcludedLicense")

    def test_relationship_to_nothing_resolvable_yields_none(self):
        package = {"type": "software_Package", "spdxId": "urn:acme:pkg1", "name": "my-app"}
        relationships = [
            {
                "type": "Relationship",
                "relationshipType": "hasConcludedLicense",
                "from": "urn:acme:pkg1",
                "to": ["urn:acme:missing"],
            }
        ]
        licensed = spdx3_licensed_elements(relationships, {})
        assert not has_spdx3_package_license(package, licensed, "hasConcludedLicense")


class TestPluginsFailOnDanglingLicence:
    def _dangling(self) -> dict[str, Any]:
        """The conformant corpus doc with its licence element removed — the
        relationships still point at urn:acme:lic1, now dangling."""
        doc = spdx3_corpus.minimal_conformant()
        doc["@graph"] = [element for element in doc["@graph"] if "License" not in str(element.get("type", ""))]
        return doc

    def _licence_statuses(self, findings: list[Any]) -> list[str]:
        return [finding.status for finding in findings if "licen" in finding.id.lower()]

    def test_bsi_licence_check_fails(self):
        from sbomify.apps.plugins.builtins.bsi import BSICompliancePlugin

        findings = BSICompliancePlugin()._validate_spdx3(self._dangling())
        assert "fail" in self._licence_statuses(findings)

    def test_cisa_licence_check_fails(self):
        from sbomify.apps.plugins.builtins.cisa_2026 import CISAMinimumElementsPlugin

        findings = CISAMinimumElementsPlugin()._validate_spdx3(self._dangling())
        assert "fail" in self._licence_statuses(findings)

    def test_conformant_corpus_still_passes_licence_checks(self):
        from sbomify.apps.plugins.builtins.bsi import BSICompliancePlugin
        from sbomify.apps.plugins.builtins.cisa_2026 import CISAMinimumElementsPlugin

        doc = spdx3_corpus.minimal_conformant()
        for plugin in (BSICompliancePlugin(), CISAMinimumElementsPlugin()):
            statuses = self._licence_statuses(plugin._validate_spdx3(doc))
            assert "fail" not in statuses


class TestThePackageIdIsReadHonestly:
    """The relationship's ``from`` is a string, so anything else can only fail
    to match, and a miss reads back as "no licence" rather than as a bad id."""

    def _graph(self, package):
        return (
            [
                {
                    "from": "urn:pkg",
                    "relationshipType": "hasDeclaredLicense",
                    "to": ["urn:lic"],
                }
            ],
            {"urn:lic": {"type": "expandedlicensing_ListedLicense", "spdxId": "https://spdx.org/licenses/MIT"}},
            package,
        )

    def test_an_id_given_only_as_at_id_resolves(self):
        rels, lics, package = self._graph({"@id": "urn:pkg"})
        assert has_spdx3_package_license(package, spdx3_licensed_elements(rels, lics), "hasDeclaredLicense")

    def test_a_null_spdx_id_falls_back_to_at_id(self):
        """A default argument does not fire when the key is there holding null."""
        rels, lics, package = self._graph({"spdxId": None, "@id": "urn:pkg"})
        assert has_spdx3_package_license(package, spdx3_licensed_elements(rels, lics), "hasDeclaredLicense")

    def test_an_id_that_is_not_a_string_resolves_to_nothing(self):
        rels, lics, package = self._graph({"spdxId": {"nested": "urn:pkg"}})
        assert not has_spdx3_package_license(package, spdx3_licensed_elements(rels, lics), "hasDeclaredLicense")


IRI = "https://spdx.org/rdf/3.0.1/terms/"


class TestAnUnknownLicenceIsAnAnswer:
    """The licence of an SPDX 3 package scores like the same statement in SPDX 2."""

    def _status(self, plugin: Any, document: dict[str, Any]) -> str:
        findings = plugin._validate_spdx3(document)
        return next(f.status for f in findings if (f.metadata or {}).get("element") in {"license", "component_license"})

    def _document(self, *targets: Any, elements: tuple[dict[str, Any], ...] = ()) -> dict[str, Any]:
        return _graph(
            {"type": "software_Package", "spdxId": "urn:pkg", "name": "app"},
            {
                "type": "Relationship",
                "from": "urn:pkg",
                "relationshipType": "hasDeclaredLicense",
                "to": list(targets),
            },
            *elements,
        )

    @pytest.mark.parametrize(
        ("target", "elements", "cisa_2025", "cisa_2026"),
        [
            ("urn:acme:noassert", (NOASSERTION,), "pass", "warning"),
            (f"{IRI}Licensing/NoAssertion", (), "pass", "warning"),
            (f"{IRI}ExpandedLicensing/NoAssertionLicense", (), "pass", "warning"),
            ("expandedlicensing_NoAssertionLicense", (), "pass", "warning"),
            ({"type": "expandedlicensing_NoAssertionLicense"}, (), "pass", "warning"),
            ("urn:no", ({"type": "expandedlicensing_NoneLicense", "spdxId": "urn:no"},), "pass", "pass"),
            (f"{IRI}Licensing/None", (), "pass", "pass"),
            ("urn:acme:none", (), "fail", "fail"),
            ("urn:acme:noassertion", (), "fail", "fail"),
            (7, (), "fail", "fail"),
        ],
    )
    def test_what_each_check_makes_of_it(
        self, target: Any, elements: tuple[dict[str, Any], ...], cisa_2025: str, cisa_2026: str
    ) -> None:
        from sbomify.apps.plugins.builtins.bsi import BSICompliancePlugin
        from sbomify.apps.plugins.builtins.cisa_2025 import CISA2025MinimumElementsPlugin
        from sbomify.apps.plugins.builtins.cisa_2026 import CISAMinimumElementsPlugin

        document = self._document(target, elements=elements)

        assert self._status(CISA2025MinimumElementsPlugin(), document) == cisa_2025
        assert self._status(CISAMinimumElementsPlugin(), document) == cisa_2026
        # BSI asks for the licence itself, and "unknown" is not one.
        bsi = BSICompliancePlugin()._validate_spdx3(document)
        assert {f.status for f in bsi if f.metadata.get("element") == "distribution_licences"} == {"fail"}

    def test_a_licence_beside_it_still_counts(self) -> None:
        from sbomify.apps.plugins.builtins.cisa_2026 import CISAMinimumElementsPlugin

        document = self._document("urn:acme:noassert", "urn:acme:lic1", elements=(NOASSERTION, EXPRESSION))

        assert self._status(CISAMinimumElementsPlugin(), document) == "pass"
