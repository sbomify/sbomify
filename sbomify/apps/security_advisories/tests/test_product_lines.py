"""One product, several lines, a status for each.

A hardware product can ship on several OS lines, and one kernel bug can hit
one line and miss the others. With one status per product, the only honest
row said "Affected" for all of them. ``applies_to`` names the line a row
speaks for, so each line gets its own status, range and fix, and the Trust
Center and CSAF list each one.
"""

from __future__ import annotations

import pytest
from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction

from sbomify.apps.core.models import Component
from sbomify.apps.security_advisories.models import AdvisoryComponent, AdvisoryProductStatus
from sbomify.apps.security_advisories.services.advisories import status_subject

pytestmark = pytest.mark.django_db


def _line(vulnerability, advisory_product, applies_to: str, **fields) -> AdvisoryProductStatus:
    return AdvisoryProductStatus.objects.create(
        vulnerability=vulnerability, advisory_product=advisory_product, applies_to=applies_to, **fields
    )


class TestTheLineOnTheRow:
    def test_two_lines_of_one_product_can_coexist(self, vulnerability, advisory_product):
        _line(vulnerability, advisory_product, "Core 24", status="exploitable")
        _line(vulnerability, advisory_product, "Core 22", status="not_affected", justification="code_not_present")

        assert AdvisoryProductStatus.objects.filter(advisory_product=advisory_product).count() == 2

    def test_a_case_variant_of_a_line_is_refused(self, vulnerability, advisory_product):
        _line(vulnerability, advisory_product, "Core 22")

        with pytest.raises(IntegrityError), transaction.atomic():
            _line(vulnerability, advisory_product, "core 22")

    def test_one_whole_product_row_per_vulnerability_still_holds(self, vulnerability, advisory_product):
        _line(vulnerability, advisory_product, "")

        with pytest.raises(IntegrityError), transaction.atomic():
            _line(vulnerability, advisory_product, "")

    def test_the_line_is_stored_stripped(self, vulnerability, advisory_product):
        row = _line(vulnerability, advisory_product, "  Core 22 ")

        row.refresh_from_db()
        assert row.applies_to == "Core 22"

    def test_a_portfolio_row_names_no_line(self, vulnerability):
        with pytest.raises(ValidationError, match="Only a product status names a line"):
            AdvisoryProductStatus.objects.create(vulnerability=vulnerability, applies_to="Core 22")

    def test_a_component_row_names_no_line(self, team, advisory, vulnerability):
        component = Component.objects.create(name="kernel", team=team)
        subject = AdvisoryComponent.objects.create(advisory=advisory, component=component)

        with pytest.raises(ValidationError, match="Only a product status names a line"):
            AdvisoryProductStatus.objects.create(
                vulnerability=vulnerability, advisory_component=subject, applies_to="Core 22"
            )

    def test_the_subject_names_the_line(self, vulnerability, advisory_product):
        assert status_subject(_line(vulnerability, advisory_product, "Core 22")) == "Acme Gateway (Core 22)"
        assert status_subject(_line(vulnerability, advisory_product, "")) == "Acme Gateway"
