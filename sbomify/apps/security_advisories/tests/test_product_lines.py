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
from django.test import Client
from django.urls import reverse

from sbomify.apps.access_tokens.models import AccessToken
from sbomify.apps.access_tokens.utils import create_personal_access_token
from sbomify.apps.core import authz
from sbomify.apps.core.models import Component, Product
from sbomify.apps.core.tests.shared_fixtures import get_api_headers, setup_authenticated_client_session
from sbomify.apps.security_advisories.models import (
    AdvisoryComponent,
    AdvisoryEvent,
    AdvisoryProductStatus,
    AdvisoryProposal,
    SecurityAdvisory,
    validate_publishable,
)
from sbomify.apps.security_advisories.services.advisories import (
    add_advisory_product,
    create_advisory,
    status_subject,
    update_product_status,
    update_product_statuses,
)
from sbomify.apps.security_advisories.csaf import render_csaf
from sbomify.apps.security_advisories.services.advisories import get_advisory
from sbomify.apps.security_advisories.services.proposals import approve_proposal
from sbomify.apps.security_advisories.services.trust_center import anonymous_projection

from .conftest import publish
from .test_csaf import validate_csaf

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


@pytest.fixture
def user(sample_team_with_owner_member):
    return sample_team_with_owner_member.user


@pytest.fixture
def gateway(team) -> Product:
    """A product the Trust Center lists: public, with a public component."""
    product = Product.objects.create(name="Acme Gateway", team=team, is_public=True)
    product.components.add(
        Component.objects.create(name="Acme Gateway image", team=team, visibility=Component.Visibility.PUBLIC)
    )
    return product


@pytest.fixture
def kernel_advisory(team, user, gateway) -> SecurityAdvisory:
    """What create_advisory leaves: one whole-product row, under investigation."""
    result = create_advisory(team, user, title="Kernel use-after-free", identifier="CVE-2026-0101", products=[gateway])
    assert result.ok, result.error
    return SecurityAdvisory.objects.get(pk=result.value)


def _rows(advisory: SecurityAdvisory) -> dict[str, AdvisoryProductStatus]:
    return {r.applies_to: r for r in AdvisoryProductStatus.objects.filter(vulnerability__advisory=advisory)}


NOT_AFFECTED = {"status": "not_affected", "justification": "code_not_present"}


def _lines(team, user, advisory: SecurityAdvisory, gateway: Product) -> None:
    """The issue's shape: the whole-product row named Core 24 and fixed, two lines not affected."""
    assert update_product_statuses(
        team,
        user,
        advisory.id,
        gateway.id,
        changes={
            "applies_to": "Core 24",
            "status": "resolved",
            "introduced_version": "6.8.0",
            "fixed_version": "6.8.0-149.149",
            "action_statement": "Update to kernel 6.8.0-149.149.",
        },
    ).ok
    for line in ("Core 22", "Core 20"):
        result = add_advisory_product(
            team, user, advisory.id, product=gateway, changes={"applies_to": line, **NOT_AFFECTED}
        )
        assert result.ok, result.error


class TestWritingLines:
    def test_adding_a_line_to_a_listed_product_creates_its_rows(self, team, user, kernel_advisory, gateway):
        result = add_advisory_product(
            team, user, kernel_advisory.id, product=gateway, changes={"applies_to": "Core 22", **NOT_AFFECTED}
        )

        assert result.ok, result.error
        rows = _rows(kernel_advisory)
        assert set(rows) == {"", "Core 22"}
        assert (rows["Core 22"].status, rows["Core 22"].justification) == ("not_affected", "code_not_present")
        added = AdvisoryEvent.objects.filter(advisory=kernel_advisory, event_type="product_added").last()
        assert added.body == "Acme Gateway (Core 22) added."

    def test_a_new_product_can_start_on_a_line(self, team, user, kernel_advisory):
        router = Product.objects.create(name="Acme Router", team=team)

        assert add_advisory_product(
            team, user, kernel_advisory.id, product=router, changes={"applies_to": "Core 24"}
        ).ok

        row = AdvisoryProductStatus.objects.get(vulnerability__advisory=kernel_advisory, advisory_product__product=router)
        assert (row.applies_to, row.status) == ("Core 24", "in_triage")

    def test_adding_a_line_it_already_has_refuses_a_status(self, team, user, kernel_advisory, gateway):
        add_advisory_product(team, user, kernel_advisory.id, product=gateway, changes={"applies_to": "Core 22"})

        result = add_advisory_product(
            team, user, kernel_advisory.id, product=gateway, changes={"applies_to": "core 22", **NOT_AFFECTED}
        )

        assert not result.ok
        assert "Acme Gateway (Core 22) is already on this advisory" in (result.error or "")
        assert _rows(kernel_advisory)["Core 22"].status == "in_triage"

    def test_adding_a_line_it_already_has_with_nothing_new_is_a_409(self, team, user, kernel_advisory, gateway):
        add_advisory_product(team, user, kernel_advisory.id, product=gateway, changes={"applies_to": "Core 22"})

        result = add_advisory_product(team, user, kernel_advisory.id, product=gateway, changes={"applies_to": "Core 22"})

        assert result.status_code == 409

    def test_renaming_into_a_sibling_line_is_a_409(self, team, user, kernel_advisory, gateway):
        add_advisory_product(team, user, kernel_advisory.id, product=gateway, changes={"applies_to": "Core 22"})
        whole = _rows(kernel_advisory)[""]

        result = update_product_status(team, user, kernel_advisory.id, whole.id, changes={"applies_to": "core 22"})

        assert result.status_code == 409
        assert result.error == "Acme Gateway already has a status for core 22."
        whole.refresh_from_db()
        assert whole.applies_to == ""

    def test_renaming_a_line_is_on_the_timeline(self, team, user, kernel_advisory, gateway):
        whole = _rows(kernel_advisory)[""]

        assert update_product_status(team, user, kernel_advisory.id, whole.id, changes={"applies_to": "Core 24"}).ok

        body = AdvisoryEvent.objects.filter(advisory=kernel_advisory, event_type="field_change").get().body
        assert body == "Acme Gateway (Core 24): Applies to set to “Core 24”."

    def test_a_product_wide_edit_on_two_lines_needs_a_selector(self, team, user, kernel_advisory, gateway):
        add_advisory_product(team, user, kernel_advisory.id, product=gateway, changes={"applies_to": "Core 22"})

        result = update_product_statuses(team, user, kernel_advisory.id, gateway.id, changes={"status": "exploitable"})

        assert result.status_code == 409
        assert result.error == (
            "Acme Gateway has a status for more than one line: the whole product, Core 22. "
            "Say which with applies_to."
        )
        assert {r.status for r in _rows(kernel_advisory).values()} == {"in_triage"}

    def test_the_selector_narrows_to_one_line(self, team, user, kernel_advisory, gateway):
        add_advisory_product(team, user, kernel_advisory.id, product=gateway, changes={"applies_to": "Core 22"})

        assert update_product_statuses(
            team, user, kernel_advisory.id, gateway.id, changes=NOT_AFFECTED, applies_to="core 22"
        ).ok

        rows = _rows(kernel_advisory)
        assert (rows["Core 22"].status, rows[""].status) == ("not_affected", "in_triage")

    def test_a_blank_selector_picks_the_whole_product_row(self, team, user, kernel_advisory, gateway):
        add_advisory_product(team, user, kernel_advisory.id, product=gateway, changes={"applies_to": "Core 22"})

        assert update_product_statuses(
            team, user, kernel_advisory.id, gateway.id, changes={"status": "exploitable"}, applies_to=""
        ).ok

        rows = _rows(kernel_advisory)
        assert (rows[""].status, rows["Core 22"].status) == ("exploitable", "in_triage")

    def test_a_selector_naming_no_line_is_a_404(self, team, user, kernel_advisory, gateway):
        result = update_product_statuses(
            team, user, kernel_advisory.id, gateway.id, changes={"status": "exploitable"}, applies_to="Core 18"
        )

        assert result.status_code == 404

    def test_publishing_refuses_a_whole_product_row_beside_lines(self, team, user, kernel_advisory, gateway):
        add_advisory_product(team, user, kernel_advisory.id, product=gateway, changes={"applies_to": "Core 22"})

        assert (
            "Acme Gateway has a status for the whole product and for Core 22. "
            "Name the line the whole-product status covers."
        ) in validate_publishable(kernel_advisory)

    def test_the_issue_flow_publishes(self, team, user, kernel_advisory, gateway):
        _lines(team, user, kernel_advisory, gateway)

        assert validate_publishable(kernel_advisory) == []
        rows = _rows(kernel_advisory)
        assert set(rows) == {"Core 24", "Core 22", "Core 20"}
        assert [str(r) for r in rows["Core 24"].version_ranges.all()] == ["[6.8.0, 6.8.0-149.149)"]


def _agent(user) -> AccessToken:
    return AccessToken.objects.create(
        user=user,
        encoded_token=create_personal_access_token(user),
        description="Triage agent",
        scopes=authz.SCOPE_PRESETS["agent"],
    )


def _v2(advisory_id: str, suffix: str = "") -> str:
    return f"/api/v2/advisories/{advisory_id}{suffix}"


class TestLinesOverTheApi:
    def test_the_selector_is_a_query_parameter(self, user, kernel_advisory, gateway, team):
        add_advisory_product(team, user, kernel_advisory.id, product=gateway, changes={"applies_to": "Core 22"})

        response = Client().patch(
            _v2(kernel_advisory.id, f"/products/{gateway.id}/status?applies_to=Core%2022"),
            data=NOT_AFFECTED,
            content_type="application/json",
            **get_api_headers(_agent(user)),
        )

        assert response.status_code == 200, response.content
        listed = {s["applies_to"]: s for s in response.json()["statuses"]}
        assert (listed["Core 22"]["status"], listed[""]["status"]) == ("not_affected", "in_triage")

    def test_without_a_selector_two_lines_are_a_409(self, user, kernel_advisory, gateway, team):
        add_advisory_product(team, user, kernel_advisory.id, product=gateway, changes={"applies_to": "Core 22"})

        response = Client().patch(
            _v2(kernel_advisory.id, f"/products/{gateway.id}/status"),
            data={"status": "exploitable"},
            content_type="application/json",
            **get_api_headers(_agent(user)),
        )

        assert response.status_code == 409

    def test_add_product_takes_a_line(self, user, kernel_advisory, gateway):
        response = Client().post(
            _v2(kernel_advisory.id, "/products"),
            data={"product_id": gateway.id, "applies_to": "Core 22", **NOT_AFFECTED},
            content_type="application/json",
            **get_api_headers(_agent(user)),
        )

        assert response.status_code == 200, response.content
        assert set(_rows(kernel_advisory)) == {"", "Core 22"}


class TestLineProposals:
    """An agent's write to a published advisory waits for a person, line by line."""

    @pytest.fixture
    def published(self, team, user, kernel_advisory, gateway) -> SecurityAdvisory:
        _lines(team, user, kernel_advisory, gateway)
        return publish(kernel_advisory, visibility=SecurityAdvisory.Visibility.PUBLIC)

    def test_two_lines_from_one_token_both_stay_pending(self, user, published, gateway):
        headers = get_api_headers(_agent(user))
        for line in ("Core 18", "Core 16"):
            response = Client().post(
                _v2(published.id, "/products"),
                data={"product_id": gateway.id, "applies_to": line, **NOT_AFFECTED},
                content_type="application/json",
                **headers,
            )
            assert response.status_code == 202, response.content

        pending = AdvisoryProposal.objects.filter(advisory=published, status="pending")
        assert pending.count() == 2

    def test_a_line_proposal_replays_with_its_selector(self, team, user, published, gateway):
        response = Client().patch(
            _v2(published.id, f"/products/{gateway.id}/status?applies_to=Core%2022"),
            data={"impact_statement": "The vulnerable code was added in Linux 6.5."},
            content_type="application/json",
            **get_api_headers(_agent(user)),
        )
        assert response.status_code == 202, response.content

        approved = approve_proposal(team, user, published.id, response.json()["id"])

        assert approved.ok, approved.error
        rows = _rows(published)
        assert rows["Core 22"].impact_statement == "The vulnerable code was added in Linux 6.5."
        assert rows["Core 20"].impact_statement == ""


class TestReadingLines:
    @pytest.fixture
    def published(self, team, user, kernel_advisory, gateway) -> SecurityAdvisory:
        _lines(team, user, kernel_advisory, gateway)
        return publish(kernel_advisory, visibility=SecurityAdvisory.Visibility.PUBLIC)

    def test_the_trust_center_heads_each_line(self, team, published):
        headings = sorted(row["product"] for row in anonymous_projection(team, published)["statuses"])

        assert headings == ["Acme Gateway (Core 20)", "Acme Gateway (Core 22)", "Acme Gateway (Core 24)"]

    def test_csaf_lists_each_line_as_its_own_product(self, team, published):
        document = render_csaf(
            anonymous_projection(team, published),
            publisher_name="Acme",
            publisher_namespace="https://acme.example",
            self_url="https://acme.example/advisory.json",
            generator="sbomify",
        )

        validate_csaf(document)
        names = {entry["product_id"]: entry["name"] for entry in document["product_tree"]["full_product_names"]}
        vulnerability = document["vulnerabilities"][0]
        groups = {group: {names[i] for i in ids} for group, ids in vulnerability["product_status"].items()}
        assert groups["known_not_affected"] == {"Acme Gateway (Core 22)", "Acme Gateway (Core 20)"}
        assert groups["known_affected"] == {"Acme Gateway (Core 24) >= 6.8.0, < 6.8.0-149.149"}
        assert groups["fixed"] == {"Acme Gateway (Core 24) >= 6.8.0-149.149"}
        flags = {flag["label"]: {names[i] for i in flag["product_ids"]} for flag in vulnerability["flags"]}
        assert flags == {"vulnerable_code_not_present": {"Acme Gateway (Core 22)", "Acme Gateway (Core 20)"}}

    def test_the_api_product_stays_the_bare_name(self, user, published):
        response = Client().get(_v2(published.id), **get_api_headers(_agent(user)))

        assert response.status_code == 200, response.content
        rows = {s["applies_to"]: s for s in response.json()["statuses"]}
        assert (rows["Core 22"]["product"], rows["Core 22"]["label"]) == ("Acme Gateway", "Acme Gateway (Core 22)")

    def test_the_public_api_product_stays_the_bare_name(self, team, published):
        response = Client().get(f"/api/v1/advisories/public/{team.key}/{published.id}")

        assert response.status_code == 200, response.content
        rows = {s["applies_to"]: s for s in response.json()["statuses"]}
        assert set(rows) == {"Core 24", "Core 22", "Core 20"}
        assert {s["product"] for s in rows.values()} == {"Acme Gateway"}

    def test_the_detail_lists_affected_versions_by_line(self, team, published):
        products = get_advisory(team, published.id).value["products"]

        assert products[0]["affected_versions"] == ["Core 24: From 6.8.0, fixed in 6.8.0-149.149"]

    def test_a_report_counts_a_vulnerability_affected_on_any_line(self, team, user, published, gateway):
        from sbomify.apps.compliance.services.report_service import applicable_vulnerabilities

        assert [v.cve_id for v in applicable_vulnerabilities(published, gateway)] == ["CVE-2026-0101"]

    def test_a_report_skips_a_vulnerability_no_line_is_affected_by(self, team, user, kernel_advisory, gateway):
        assert update_product_statuses(
            team, user, kernel_advisory.id, gateway.id, changes={"applies_to": "Core 22", **NOT_AFFECTED}
        ).ok
        add_advisory_product(
            team, user, kernel_advisory.id, product=gateway, changes={"applies_to": "Core 20", **NOT_AFFECTED}
        )

        from sbomify.apps.compliance.services.report_service import applicable_vulnerabilities

        assert applicable_vulnerabilities(kernel_advisory, gateway) == []

    def test_a_report_counts_a_line_affected_after_one_that_is_not(self, team, user, kernel_advisory, gateway):
        """The first row is not the product's answer: any affected line puts the vulnerability in scope."""
        assert update_product_statuses(
            team, user, kernel_advisory.id, gateway.id, changes={"applies_to": "Core 22", **NOT_AFFECTED}
        ).ok
        add_advisory_product(
            team, user, kernel_advisory.id, product=gateway, changes={"applies_to": "Core 24", "status": "exploitable"}
        )

        from sbomify.apps.compliance.services.report_service import applicable_vulnerabilities

        assert [v.cve_id for v in applicable_vulnerabilities(kernel_advisory, gateway)] == ["CVE-2026-0101"]


class TestTheDialogs:
    @pytest.fixture
    def page(self, client, sample_team_with_owner_member):
        setup_authenticated_client_session(
            client, sample_team_with_owner_member.team, sample_team_with_owner_member.user
        )
        return client

    def test_the_add_dialog_adds_a_not_affected_line_to_a_resolved_published_advisory(
        self, team, user, page, kernel_advisory, gateway
    ):
        _lines(team, user, kernel_advisory, gateway)
        SecurityAdvisory.objects.filter(pk=kernel_advisory.pk).update(remediation_status="resolved")
        publish(kernel_advisory, visibility=SecurityAdvisory.Visibility.PUBLIC)

        response = page.post(
            reverse("core:security_advisory_detail", args=[kernel_advisory.id]),
            {
                "intent": "add_product",
                "product": gateway.id,
                "applies_to": "Core 18",
                "status": "not_affected",
                "justification": "code_not_present",
                "introduced_version": "",
                "fixed_version": "",
                "action_statement": "",
            },
            follow=True,
        )

        shown = [str(m) for m in response.context["messages"]]
        assert shown == ['Added "Acme Gateway (Core 18)".']
        row = _rows(kernel_advisory)["Core 18"]
        assert (row.status, row.justification) == ("not_affected", "code_not_present")

    def test_the_add_dialog_adds_releases_to_a_listed_line(self, team, user, page, kernel_advisory, gateway):
        from sbomify.apps.core.models import Release

        release = Release.objects.create(product=gateway, name="2026.11", version="2026.11")

        page.post(
            reverse("core:security_advisory_detail", args=[kernel_advisory.id]),
            {"intent": "add_product", "product": gateway.id, "applies_to": "", "affected_releases": [release.id]},
            follow=True,
        )

        assert [str(r) for r in _rows(kernel_advisory)[""].version_ranges.all()] == ["[2026.11, 2026.11]"]

    def test_the_edit_dialog_renames_a_line(self, page, kernel_advisory):
        whole = _rows(kernel_advisory)[""]

        page.post(
            reverse("core:security_advisory_detail", args=[kernel_advisory.id]),
            {"intent": "product_status", "status_id": whole.id, "applies_to": "Core 24", "status": "in_triage"},
            follow=True,
        )

        whole.refresh_from_db()
        assert whole.applies_to == "Core 24"

    def test_the_page_knows_each_products_lines(self, team, user, page, kernel_advisory, gateway):
        _lines(team, user, kernel_advisory, gateway)

        response = page.get(reverse("core:security_advisory_detail", args=[kernel_advisory.id]))

        assert response.context["advisory_product_lines"] == {gateway.id: ["core 24", "core 22", "core 20"]}
        content = response.content.decode()
        assert 'id="advisory-product-lines"' in content
        assert "Acme Gateway (Core 22)" in content


class TestTheReviewFindings:
    def test_a_line_too_long_to_store_is_refused_before_it_is_queued(self, user, kernel_advisory, gateway, team):
        _lines(team, user, kernel_advisory, gateway)
        published = publish(kernel_advisory, visibility=SecurityAdvisory.Visibility.PUBLIC)

        response = Client().post(
            _v2(published.id, "/products"),
            data={"product_id": gateway.id, "applies_to": "x" * 300, **NOT_AFFECTED},
            content_type="application/json",
            **get_api_headers(_agent(user)),
        )

        assert response.status_code == 422
        assert not AdvisoryProposal.objects.filter(advisory=published).exists()

    def test_a_selector_too_long_to_be_a_line_is_refused(self, user, kernel_advisory, gateway, team):
        _lines(team, user, kernel_advisory, gateway)
        published = publish(kernel_advisory, visibility=SecurityAdvisory.Visibility.PUBLIC)

        response = Client().patch(
            _v2(published.id, f"/products/{gateway.id}/status?applies_to={'x' * 300}"),
            data={"impact_statement": "None."},
            content_type="application/json",
            **get_api_headers(_agent(user)),
        )

        assert response.status_code == 422

    def test_the_clash_check_folds_case_the_way_the_constraint_does(self, team, user, kernel_advisory, gateway):
        """The Kelvin sign upper-cases apart from k but lower-cases to it: the check must agree with lower()."""
        from django.db import connection

        add_advisory_product(team, user, kernel_advisory.id, product=gateway, changes={"applies_to": "k8s"})
        whole = _rows(kernel_advisory)[""]
        with connection.cursor() as cursor:
            cursor.execute("SELECT lower(%s) = lower(%s)", ["K8s", "k8s"])
            same_line = cursor.fetchone()[0]

        result = update_product_status(team, user, kernel_advisory.id, whole.id, changes={"applies_to": "K8s"})

        assert result.status_code == (409 if same_line else None)

    def test_a_blank_selector_and_none_are_one_proposal(self, user, kernel_advisory):
        published = publish(kernel_advisory, visibility=SecurityAdvisory.Visibility.PUBLIC)
        headers = get_api_headers(_agent(user))
        product_id = kernel_advisory.products.get().product_id

        for suffix in ("?applies_to=", ""):
            response = Client().patch(
                _v2(published.id, f"/products/{product_id}/status{suffix}"),
                data={"status": "exploitable"},
                content_type="application/json",
                **headers,
            )
            assert response.status_code == 202, response.content

        assert AdvisoryProposal.objects.filter(advisory=published, status="pending").count() == 1

    def test_publishing_refuses_a_line_that_skips_a_vulnerability(self, team, user, kernel_advisory, gateway):
        from sbomify.apps.security_advisories.models import AdvisoryVulnerability

        second = AdvisoryVulnerability.objects.create(advisory=kernel_advisory, cve_id="CVE-2026-0102")
        link = kernel_advisory.products.get()
        _rows(kernel_advisory)[""].delete()
        _line(kernel_advisory.vulnerabilities.get(cve_id="CVE-2026-0101"), link, "Core 24", **NOT_AFFECTED)
        _line(second, link, "Core 22", **NOT_AFFECTED)

        problems = validate_publishable(kernel_advisory)

        assert "CVE-2026-0102 has no status for Acme Gateway (Core 24)." in problems
        assert "CVE-2026-0101 has no status for Acme Gateway (Core 22)." in problems

    def test_adding_a_line_fills_the_vulnerabilities_it_skips(self, team, user, kernel_advisory, gateway):
        from sbomify.apps.security_advisories.models import AdvisoryVulnerability

        second = AdvisoryVulnerability.objects.create(advisory=kernel_advisory, cve_id="CVE-2026-0102")
        link = kernel_advisory.products.get()
        _rows(kernel_advisory)[""].delete()
        _line(kernel_advisory.vulnerabilities.get(cve_id="CVE-2026-0101"), link, "Core 24", **NOT_AFFECTED)

        result = add_advisory_product(
            team, user, kernel_advisory.id, product=gateway, changes={"applies_to": "Core 24", **NOT_AFFECTED}
        )

        assert result.ok, result.error
        assert AdvisoryProductStatus.objects.get(vulnerability=second).status == "not_affected"


class TestAddingWithNoLine:
    """A product whose rows all name a line has no whole-product row to add to.

    A new one beside the lines could never publish, and a status row can't be
    deleted, so an add that names no line asks which one instead.
    """

    @pytest.fixture
    def on_core_24(self, team, user, kernel_advisory) -> SecurityAdvisory:
        whole = _rows(kernel_advisory)[""]
        assert update_product_status(team, user, kernel_advisory.id, whole.id, changes={"applies_to": "Core 24"}).ok
        return kernel_advisory

    @pytest.fixture
    def release(self, gateway):
        from sbomify.apps.core.models import Release

        return Release.objects.create(product=gateway, name="2026.11", version="2026.11")

    def test_the_service_asks_for_the_line(self, team, user, on_core_24, gateway, release):
        events = AdvisoryEvent.objects.filter(advisory=on_core_24).count()

        result = add_advisory_product(team, user, on_core_24.id, product=gateway, affected_releases=[release])

        assert result.status_code == 409
        assert result.error == "Acme Gateway has a status per line: Core 24. Say which with applies_to."
        assert set(_rows(on_core_24)) == {"Core 24"}
        assert AdvisoryEvent.objects.filter(advisory=on_core_24).count() == events

    def test_the_api_asks_for_the_line(self, user, on_core_24, gateway, release):
        response = Client().post(
            _v2(on_core_24.id, "/products"),
            data={"product_id": gateway.id, "affected_release_ids": [release.id]},
            content_type="application/json",
            **get_api_headers(_agent(user)),
        )

        assert response.status_code == 409, response.content
        assert "Core 24" in response.content.decode()
        assert set(_rows(on_core_24)) == {"Core 24"}

    def test_an_agent_on_a_published_advisory_is_asked_before_it_queues(self, user, on_core_24, gateway):
        published = publish(on_core_24, visibility=SecurityAdvisory.Visibility.PUBLIC)

        response = Client().post(
            _v2(published.id, "/products"),
            data={"product_id": gateway.id},
            content_type="application/json",
            **get_api_headers(_agent(user)),
        )

        assert response.status_code == 409, response.content
        assert not AdvisoryProposal.objects.filter(advisory=published).exists()

    def test_the_dialog_asks_for_the_line(self, client, sample_team_with_owner_member, on_core_24, gateway):
        setup_authenticated_client_session(
            client, sample_team_with_owner_member.team, sample_team_with_owner_member.user
        )

        response = client.post(
            reverse("core:security_advisory_detail", args=[on_core_24.id]),
            {"intent": "add_product", "product": gateway.id, "applies_to": "", "status": "in_triage"},
            follow=True,
        )

        shown = [str(m) for m in response.context["messages"]]
        assert shown == ["Product not added: Acme Gateway has a status per line: Core 24. Say which with applies_to."]
        assert set(_rows(on_core_24)) == {"Core 24"}

    def test_the_dialog_knows_when_to_ask(self, client, sample_team_with_owner_member, on_core_24):
        setup_authenticated_client_session(
            client, sample_team_with_owner_member.team, sample_team_with_owner_member.user
        )

        content = client.get(reverse("core:security_advisory_detail", args=[on_core_24.id])).content.decode()

        assert "get needsLine()" in content
        assert "This product has a status per line. Name the line in Applies to." in content

    def test_a_product_with_a_whole_product_row_still_takes_no_line(self, team, user, kernel_advisory, gateway, release):
        add_advisory_product(team, user, kernel_advisory.id, product=gateway, changes={"applies_to": "Core 22"})

        assert add_advisory_product(team, user, kernel_advisory.id, product=gateway, affected_releases=[release]).ok

        assert [str(r) for r in _rows(kernel_advisory)[""].version_ranges.all()] == ["[2026.11, 2026.11]"]


class TestFillingInALineKeepsItsSpelling:
    def test_the_new_row_takes_the_lines_stored_spelling(self, team, user, kernel_advisory, gateway):
        from sbomify.apps.security_advisories.models import AdvisoryVulnerability

        second = AdvisoryVulnerability.objects.create(advisory=kernel_advisory, cve_id="CVE-2026-0102")
        link = kernel_advisory.products.get()
        _rows(kernel_advisory)[""].delete()
        _line(kernel_advisory.vulnerabilities.get(cve_id="CVE-2026-0101"), link, "Core 22", **NOT_AFFECTED)

        result = add_advisory_product(
            team, user, kernel_advisory.id, product=gateway, changes={"applies_to": "core 22", **NOT_AFFECTED}
        )

        assert result.ok, result.error
        assert AdvisoryProductStatus.objects.get(vulnerability=second).applies_to == "Core 22"
        added = AdvisoryEvent.objects.filter(advisory=kernel_advisory, event_type="product_added").last()
        assert added.payload["applies_to"] == "Core 22"
