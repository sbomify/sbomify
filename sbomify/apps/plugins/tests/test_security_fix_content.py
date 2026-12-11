"""Bounded work on uploaded text (ReDoS, licence expansion) and http(s)-only reference links."""

from __future__ import annotations

import time
from typing import Any

import pytest

from sbomify.apps.plugins.builtins._spdx3_helpers import resolve_spdx3_license_expression
from sbomify.apps.plugins.builtins.cisa_2026 import _looks_versioned
from sbomify.apps.plugins.templatetags.plugins_extras import advisory_prose, vulnerability_table_rows

# Each of these took 15 to 30 seconds before the inner runs were capped.
_PATHOLOGICAL_PROSE = {
    "underscore italic": " _x" * 33_000,
    "asterisk italic": " *x" * 33_000,
    "unclosed links": "[" * 99_000,
    "unclosed images": "![a" * 33_000,
    "underscore bold": " __x" * 24_000,
}


@pytest.mark.parametrize("body", _PATHOLOGICAL_PROSE.values(), ids=_PATHOLOGICAL_PROSE.keys())
def test_advisory_prose_is_not_quadratic(body: str) -> None:
    started = time.monotonic()
    advisory_prose(body)
    assert time.monotonic() - started < 3


def test_advisory_prose_still_flattens_markup() -> None:
    assert advisory_prose("**Critical** and _urgent_, see [the advisory](https://example.test/a)") == (
        "Critical and urgent, see the advisory"
    )


def test_looks_versioned_is_linear_on_a_long_digit_run() -> None:
    started = time.monotonic()
    assert _looks_versioned("x" + "1" * 200_000) is False
    assert time.monotonic() - started < 1


@pytest.mark.parametrize(
    ("name", "expected"),
    [("tool-1.2", True), ("tool v1.2", True), ("tool (1)", True), ("a1.2.3", True), ("tool", False)],
)
def test_looks_versioned_keeps_its_answers(name: str, expected: bool) -> None:
    assert _looks_versioned(name) is expected


def _doubling_chain(depth: int, kind: str = "ConjunctiveLicenseSet") -> dict[str, dict[str, Any]]:
    licenses: dict[str, dict[str, Any]] = {
        f"L{i}": {
            "type": f"expandedlicensing_{kind}",
            "spdxId": f"L{i}",
            "expandedlicensing_member": [f"L{i + 1}", f"L{i + 1}"],
        }
        for i in range(depth)
    }
    licenses[f"L{depth}"] = {"type": "expandedlicensing_ListedLicense", "spdxId": f"L{depth}", "name": "MIT"}
    return licenses


def test_shared_licence_members_do_not_expand_exponentially() -> None:
    started = time.monotonic()
    assert resolve_spdx3_license_expression("L0", _doubling_chain(60)) is None
    assert time.monotonic() - started < 1


def test_with_addition_chain_is_bounded_too() -> None:
    licenses: dict[str, dict[str, Any]] = {
        f"W{i}": {
            "type": "expandedlicensing_WithAdditionOperator",
            "spdxId": f"W{i}",
            "expandedlicensing_subjectLicense": f"W{i + 1}",
            "expandedlicensing_subjectAddition": f"W{i + 1}",
        }
        for i in range(60)
    }
    licenses["W60"] = {"type": "expandedlicensing_ListedLicense", "spdxId": "W60", "name": "MIT"}
    started = time.monotonic()
    assert resolve_spdx3_license_expression("W0", licenses) is None
    assert time.monotonic() - started < 1


def test_a_small_shared_member_still_resolves() -> None:
    licenses: dict[str, dict[str, Any]] = {
        "A": {"type": "expandedlicensing_ConjunctiveLicenseSet", "spdxId": "A", "expandedlicensing_member": ["B", "B"]},
        "B": {
            "type": "expandedlicensing_DisjunctiveLicenseSet",
            "spdxId": "B",
            "expandedlicensing_member": ["https://spdx.org/licenses/MIT", "https://spdx.org/licenses/Apache-2.0"],
        },
    }
    assert resolve_spdx3_license_expression("A", licenses) == "(MIT OR Apache-2.0) AND (MIT OR Apache-2.0)"


def test_licence_cycle_still_resolves_to_none() -> None:
    licenses: dict[str, dict[str, Any]] = {
        "A": {"type": "expandedlicensing_ConjunctiveLicenseSet", "spdxId": "A", "expandedlicensing_member": ["B", "A"]},
        "B": {"type": "expandedlicensing_ListedLicense", "spdxId": "B", "name": "MIT"},
    }
    assert resolve_spdx3_license_expression("A", licenses) is None


def _near_limit_expression(element_id: str) -> dict[str, Any]:
    return {
        "type": "simplelicensing_LicenseExpression",
        "spdxId": element_id,
        "simplelicensing_licenseExpression": " AND ".join(["MIT"] * 1_190),  # ~6,000 chars
    }


def test_a_set_repeating_one_cached_member_is_refused_early() -> None:
    licenses: dict[str, dict[str, Any]] = {
        "S": {
            "type": "expandedlicensing_ConjunctiveLicenseSet",
            "spdxId": "S",
            "expandedlicensing_member": ["E"] * 100_000,
        },
        "E": _near_limit_expression("E"),
    }
    started = time.monotonic()
    assert resolve_spdx3_license_expression("S", licenses) is None
    assert time.monotonic() - started < 1


def test_a_set_of_repeated_small_members_hits_the_node_limit() -> None:
    licenses: dict[str, dict[str, Any]] = {
        "S": {
            "type": "expandedlicensing_DisjunctiveLicenseSet",
            "spdxId": "S",
            "expandedlicensing_member": ["https://spdx.org/licenses/MIT"] * 1_500,
        },
    }
    assert resolve_spdx3_license_expression("S", licenses) is None


def test_with_addition_of_two_near_limit_operands_is_refused() -> None:
    licenses: dict[str, dict[str, Any]] = {
        "W": {
            "type": "expandedlicensing_WithAdditionOperator",
            "spdxId": "W",
            "expandedlicensing_subjectLicense": "A",
            "expandedlicensing_subjectAddition": "B",
        },
        "A": _near_limit_expression("A"),
        "B": _near_limit_expression("B"),
    }
    assert resolve_spdx3_license_expression("W", licenses) is None
    assert resolve_spdx3_license_expression("A", licenses) is not None


def test_an_oversized_root_expression_is_refused() -> None:
    licenses: dict[str, dict[str, Any]] = {
        "E": {
            "type": "simplelicensing_LicenseExpression",
            "spdxId": "E",
            "simplelicensing_licenseExpression": " OR ".join(["MIT"] * 3_000),
        },
    }
    assert resolve_spdx3_license_expression("E", licenses) is None


def _or_later_chain(depth: int) -> dict[str, dict[str, Any]]:
    licenses: dict[str, dict[str, Any]] = {
        f"P{i}": {
            "type": "expandedlicensing_OrLaterOperator",
            "spdxId": f"P{i}",
            "expandedlicensing_subjectLicense": f"P{i + 1}",
        }
        for i in range(depth)
    }
    licenses[f"P{depth}"] = {"type": "expandedlicensing_ListedLicense", "spdxId": f"P{depth}", "name": "MIT"}
    return licenses


def test_a_deep_licence_chain_is_refused_not_a_recursion_error() -> None:
    # Flat in the JSON and under the node limit, but deep enough to exhaust
    # Python's stack if every level were followed.
    assert resolve_spdx3_license_expression("P0", _or_later_chain(900)) is None


def test_deeply_nested_inline_licences_are_refused_too() -> None:
    element: dict[str, Any] = {"type": "expandedlicensing_ListedLicense", "name": "MIT"}
    for _ in range(900):
        element = {"type": "expandedlicensing_OrLaterOperator", "expandedlicensing_subjectLicense": element}
    assert resolve_spdx3_license_expression(element, {}) is None


def test_a_shallow_licence_chain_still_resolves() -> None:
    assert resolve_spdx3_license_expression("P0", _or_later_chain(1)) == "MIT+"
    assert resolve_spdx3_license_expression("P0", _or_later_chain(20)) is not None


def test_vulnerability_rows_keep_only_http_references() -> None:
    findings = [
        {
            "id": "CVE-2026-1",
            "severity": "high",
            "component": {"name": "lodash", "version": "4.17.15"},
            "references": [
                "https://osv.dev/CVE-2026-1",
                "http://example.com/advisory",
                "javascript:alert(document.domain)",
                " javascript:alert(1)",
                "data:text/html,<script>alert(1)</script>",
                "",
                42,
            ],
        }
    ]

    rows = vulnerability_table_rows(findings)

    assert rows[0]["references"] == ["https://osv.dev/CVE-2026-1", "http://example.com/advisory"]
