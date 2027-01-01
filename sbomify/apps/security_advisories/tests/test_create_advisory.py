"""The New Advisory write path: the modal's submission mapped onto the model.

The interesting property is the shape of the initial graph: one vulnerability
from birth, an in_triage status per product, and affected releases stored as
pinned single-version ranges — exactly what validate_publishable will demand
later, so nothing created here needs restructuring before publish.
"""

from __future__ import annotations

from html.parser import HTMLParser

import pytest
from django.urls import reverse

from sbomify.apps.core.models import Product, Release
from sbomify.apps.security_advisories.forms import AdvisoryCreateForm
from sbomify.apps.security_advisories.models import (
    AdvisoryProductStatus,
    AdvisoryReference,
    SecurityAdvisory,
)
from sbomify.apps.security_advisories.services.advisories import create_advisory, creation_options

pytestmark = pytest.mark.django_db


@pytest.fixture
def release(product):
    return Release.objects.create(product=product, name="v1.2.0", version="1.2.0")


@pytest.fixture
def user(sample_team_with_owner_member):
    return sample_team_with_owner_member.user


class TestCreateAdvisory:
    def test_full_graph_with_cve_product_and_release(self, team, user, product, release):
        result = create_advisory(
            team,
            user,
            title="Improper authentication in SAML assertion handling",
            severity="high",
            description="Signature validation can be bypassed.",
            identifier="CVE-2026-12345",
            products=[product],
            affected_releases=[release],
        )

        assert result.ok
        advisory = SecurityAdvisory.objects.get(pk=result.value)
        assert advisory.team == team
        assert advisory.created_by == user
        assert advisory.severity == "high"

        vulnerability = advisory.vulnerabilities.get()
        assert vulnerability.cve_id == "CVE-2026-12345"

        advisory_product = advisory.products.get()
        assert advisory_product.product == product
        assert advisory_product.product_name == product.name

        status = vulnerability.product_statuses.get()
        assert status.advisory_product == advisory_product
        assert status.status == AdvisoryProductStatus.Status.IN_TRIAGE

        version_range = status.version_ranges.get()
        assert version_range.introduced == "1.2.0"
        assert version_range.last_affected == "1.2.0"
        assert version_range.introduced_release == release
        assert version_range.last_affected_release == release

        event = advisory.events.get()
        assert event.event_type == "status_change"
        assert event.payload == {"to": "identified"}
        assert event.actor == user

    def test_lowercase_cve_is_normalised_without_the_form(self, team, user):
        result = create_advisory(team, user, title="Direct call", identifier="cve-2026-0001")

        vulnerability = SecurityAdvisory.objects.get(pk=result.value).vulnerabilities.get()
        assert vulnerability.cve_id == "CVE-2026-0001"

    def test_non_cve_identifier_becomes_a_reference(self, team, user):
        result = create_advisory(team, user, title="Prototype pollution", identifier="GHSA-abcd-1234-wxyz")

        advisory = SecurityAdvisory.objects.get(pk=result.value)
        # A GHSA cannot live in cve_id, which validates strictly, so the
        # vulnerability keeps the advisory title as its working name.
        vulnerability = advisory.vulnerabilities.get()
        assert vulnerability.cve_id == ""
        assert vulnerability.title == "Prototype pollution"

        reference = advisory.references.get()
        assert reference.external_id == "GHSA-abcd-1234-wxyz"
        assert reference.reference_type == "ghsa"

    def test_url_identifier_lands_in_the_url_field(self, team, user):
        result = create_advisory(team, user, title="Vendor bulletin", identifier="https://example.com/vsa-1")

        reference = AdvisoryReference.objects.get(advisory_id=result.value)
        assert reference.url == "https://example.com/vsa-1"
        assert reference.external_id == ""

    def test_release_of_unselected_product_rolls_everything_back(self, team, user, product, release):
        result = create_advisory(team, user, title="Bad mapping", products=[], affected_releases=[release])

        assert not result.ok
        assert SecurityAdvisory.objects.count() == 0

    def test_latest_release_rejected_without_the_form(self, team, user, product):
        floating = Release.objects.create(product=product, name="latest", is_latest=True)
        result = create_advisory(team, user, title="Pin latest", products=[product], affected_releases=[floating])

        assert not result.ok
        assert SecurityAdvisory.objects.count() == 0

    def test_foreign_product_rejected_by_the_model_guard(self, team, other_team, user):
        # The service leans on AdvisoryProduct.clean for tenancy, so a direct
        # caller with another workspace's product blows up rather than writing.
        from django.core.exceptions import ValidationError

        foreign = Product.objects.create(name="Not yours", team=other_team)
        with pytest.raises(ValidationError, match="Cross-tenant"):
            create_advisory(team, user, title="x", products=[foreign])
        assert SecurityAdvisory.objects.count() == 0

    def test_cvss_lands_on_the_vulnerability(self, team, user):
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        result = create_advisory(team, user, title="Scored", cvss_score=9.8, cvss_vector=vector)

        vulnerability = SecurityAdvisory.objects.get(pk=result.value).vulnerabilities.get()
        assert vulnerability.cvss_scores == [{"version": "3.1", "vector": vector, "base_score": 9.8}]

    def test_a_bare_cvss_score_stores_no_version(self, team, user):
        result = create_advisory(team, user, title="Scored", cvss_score=7.5)

        vulnerability = SecurityAdvisory.objects.get(pk=result.value).vulnerabilities.get()
        assert vulnerability.cvss_scores == [{"version": "", "vector": "", "base_score": 7.5}]

    def test_no_cvss_stores_no_entry(self, team, user):
        result = create_advisory(team, user, title="Unscored")

        vulnerability = SecurityAdvisory.objects.get(pk=result.value).vulnerabilities.get()
        assert vulnerability.cvss_scores == []

    @pytest.mark.parametrize(
        ("field", "value", "error"),
        [
            ("title", "  ", "An advisory needs a title."),
            ("title", "x" * 256, "at most 255 characters"),
            ("severity", "urgent", "Unknown severity."),
            ("remediation_status", "done", "Unknown remediation status."),
            ("cvss_score", 99.0, "from 0 to 10"),
            ("cvss_score", -1.0, "from 0 to 10"),
            ("cvss_score", float("nan"), "from 0 to 10"),
            ("identifier", "X" * 101, "at most 100 characters"),
            ("identifier", "CVE-2026-" + "1" * 60, "at most 64 characters"),
            ("identifier", "https://", "valid URL"),
        ],
    )
    def test_a_value_the_form_refuses_is_refused_here_too(self, team, user, field, value, error):
        result = create_advisory(team, user, **{"title": "Direct call", field: value})

        assert result.status_code == 400
        assert error in result.error
        assert SecurityAdvisory.objects.count() == 0

    @pytest.mark.parametrize("score", [0.0, 10.0])
    def test_the_ends_of_the_cvss_scale_are_scores(self, team, user, score):
        assert create_advisory(team, user, title="Scored", cvss_score=score).ok

    def test_release_with_no_version_string_falls_back_to_its_name(self, team, user, product):
        legacy = Release.objects.create(product=product, name="spring-drop", version="")
        result = create_advisory(team, user, title="Legacy", products=[product], affected_releases=[legacy])

        advisory = SecurityAdvisory.objects.get(pk=result.value)
        version_range = advisory.vulnerabilities.get().product_statuses.get().version_ranges.get()
        assert version_range.introduced == "spring-drop"


class TestAdvisoryCreateForm:
    def test_rejects_a_release_whose_product_is_not_selected(self, team, product, release):
        other = Product.objects.create(name="Acme Router", team=team)
        form = AdvisoryCreateForm(team, {"title": "x", "products": [other.id], "affected_releases": [release.id]})

        assert not form.is_valid()
        assert "affected_releases" in form.errors

    def test_rejects_another_workspaces_product(self, team, other_team):
        foreign = Product.objects.create(name="Not yours", team=other_team)
        form = AdvisoryCreateForm(team, {"title": "x", "products": [foreign.id]})

        assert not form.is_valid()
        assert "products" in form.errors

    def test_normalises_cve_case(self, team):
        form = AdvisoryCreateForm(team, {"title": "x", "vulnerability_id": "cve-2026-0001"})

        assert form.is_valid()
        assert form.cleaned_data["vulnerability_id"] == "CVE-2026-0001"

    def test_a_cvss_vector_without_a_score_is_refused(self, team):
        form = AdvisoryCreateForm(team, {"title": "x", "cvss_vector": "CVSS:3.1/AV:N"})

        assert not form.is_valid()
        assert form.errors["cvss_score"] == ["Enter the CVSS score for the vector."]

    def test_an_out_of_range_cvss_score_is_refused(self, team):
        form = AdvisoryCreateForm(team, {"title": "x", "cvss_score": "10.1"})

        assert not form.is_valid()
        assert form.errors["cvss_score"] == ["CVSS score must be a number from 0 to 10."]

    def test_a_cvss_score_alone_is_valid(self, team):
        form = AdvisoryCreateForm(team, {"title": "x", "cvss_score": "9.8"})

        assert form.is_valid()
        assert form.cleaned_data["cvss_score"] == 9.8

    def test_latest_release_is_not_offered_or_accepted(self, team, product):
        floating = Release.objects.create(product=product, name="latest", is_latest=True)
        form = AdvisoryCreateForm(team, {"title": "x", "products": [product.id], "affected_releases": [floating.id]})

        assert not form.is_valid()
        assert all(r["id"] != floating.id for p in creation_options(team).value for r in p["releases"])


class TestDashboardCreatePost:
    def test_post_creates_and_redirects_to_detail(self, sample_team_with_owner_member, product, release, client):
        from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session

        member = sample_team_with_owner_member
        setup_authenticated_client_session(client, member.team, member.user)

        response = client.post(
            reverse("core:security_advisories_dashboard"),
            {
                "title": "Improper authentication",
                "severity": "critical",
                "vulnerability_id": "CVE-2026-99999",
                "products": [product.id],
                "affected_releases": [release.id],
            },
        )

        advisory = SecurityAdvisory.objects.get()
        assert response.status_code == 302
        assert response.url == reverse("core:security_advisory_detail", args=[advisory.id])
        assert advisory.products.get().product == product

    def test_posted_cvss_reaches_the_vulnerability(self, sample_team_with_owner_member, client):
        from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session

        member = sample_team_with_owner_member
        setup_authenticated_client_session(client, member.team, member.user)

        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        client.post(
            reverse("core:security_advisories_dashboard"),
            {"title": "Scored", "cvss_score": "9.8", "cvss_vector": vector},
        )

        vulnerability = SecurityAdvisory.objects.get().vulnerabilities.get()
        assert vulnerability.cvss_scores == [{"version": "3.1", "vector": vector, "base_score": 9.8}]

    def test_invalid_post_creates_nothing(self, sample_team_with_owner_member, client):
        from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session

        member = sample_team_with_owner_member
        setup_authenticated_client_session(client, member.team, member.user)

        response = client.post(reverse("core:security_advisories_dashboard"), {"title": ""})

        assert response.status_code == 302
        assert response.url == reverse("core:security_advisories_dashboard")
        assert SecurityAdvisory.objects.count() == 0

    def test_detail_chip_shows_affected_releases(self, team, user, product, release):
        from sbomify.apps.security_advisories.services.advisories import get_advisory

        result = create_advisory(team, user, title="Chip", products=[product], affected_releases=[release])
        detail = get_advisory(team, result.value).value

        assert detail["products"][0]["affected_ranges"] == ["1.2.0"]


class _ListItems(HTMLParser):
    """The items of the list carrying one accessible name, and whether each is folded."""

    def __init__(self, label: str):
        super().__init__()
        self.label = label
        self.depth = 0
        self.items: list[tuple[str, bool]] = []
        self._folded: bool | None = None
        self.toggle = ""
        self._in_summary = False

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "ul":
            self.depth = self.depth + 1 if self.depth else int(attributes.get("aria-label") == self.label)
        elif tag == "li" and self.depth:
            self._folded = "[display:none]" in (attributes.get("class") or "").split()
            self.items.append(("", self._folded))
        elif tag == "summary":
            self._in_summary = True

    def handle_endtag(self, tag):
        if tag == "ul" and self.depth:
            self.depth -= 1
        elif tag == "summary":
            self._in_summary = False

    def handle_data(self, data):
        if self.depth and self.items and self._folded is not None:
            text, folded = self.items[-1]
            self.items[-1] = (text + data.strip(), folded)
        elif self._in_summary:
            self.toggle += data


def _list_items(content: str, label: str) -> _ListItems:
    parser = _ListItems(label)
    parser.feed(content)
    return parser


class TestDetailPageAffectedReleases:
    """Affected versions render one per line and fold past five, so an advisory
    naming dozens of releases no longer runs off the sidebar as a single line."""

    def _get_detail(self, client, member, advisory_id):
        from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session

        setup_authenticated_client_session(client, member.team, member.user)
        return client.get(reverse("core:security_advisory_detail", args=[advisory_id]))

    def test_many_releases_render_as_a_folded_list(self, sample_team_with_owner_member, team, user, product, client):
        releases = [Release.objects.create(product=product, name=f"v1.{n}.0", version=f"1.{n}.0") for n in range(8)]
        result = create_advisory(team, user, title="Many", products=[product], affected_releases=releases)

        content = self._get_detail(client, sample_team_with_owner_member, result.value).content.decode()
        listed = _list_items(content, f"Affected versions of {product.name}")

        assert sorted(text for text, _ in listed.items) == sorted(release.version for release in releases)
        assert [folded for _, folded in listed.items] == [False] * 5 + [True] * 3
        assert "Show all 8" in listed.toggle
        assert "1.0.0, 1.1.0" not in content

    def test_a_few_releases_render_without_a_toggle(self, sample_team_with_owner_member, team, user, product, client):
        release = Release.objects.create(product=product, name="v1.2.0", version="1.2.0")
        result = create_advisory(team, user, title="Few", products=[product], affected_releases=[release])

        content = self._get_detail(client, sample_team_with_owner_member, result.value).content.decode()
        listed = _list_items(content, f"Affected versions of {product.name}")

        assert listed.items == [("1.2.0", False)]
        assert "Show all" not in content


@pytest.mark.parametrize(
    ("introduced", "fixed", "last_affected", "label"),
    [
        ("1.2.0", "", "1.2.0", "1.2.0"),
        ("1.0.0", "2.0.0", "", "From 1.0.0, fixed in 2.0.0"),
        ("1.0.0", "", "1.4.2", "1.0.0 to 1.4.2"),
        ("", "2.0.0", "", "Before 2.0.0"),
        ("", "", "1.4.2", "1.4.2 and earlier"),
        ("1.0.0", "", "", "1.0.0 and later"),
        ("", "", "", "All versions"),
    ],
)
def test_a_range_reads_as_words_not_interval_notation(introduced, fixed, last_affected, label):
    from sbomify.apps.security_advisories.models import AdvisoryVersionRange
    from sbomify.apps.security_advisories.services.advisories import version_range_label

    version_range = AdvisoryVersionRange(introduced=introduced, fixed=fixed, last_affected=last_affected)

    assert version_range_label(version_range) == label


class TestDetailPageCvss:
    """The edit modal prefills from the projection, and a missing score must
    render as an empty input rather than the string "None"."""

    def _get_detail(self, client, member, advisory_id):
        from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session

        setup_authenticated_client_session(client, member.team, member.user)
        return client.get(reverse("core:security_advisory_detail", args=[advisory_id]))

    def test_the_modal_prefills_score_and_vector(self, sample_team_with_owner_member, team, user, client):
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        result = create_advisory(team, user, title="Scored", cvss_score=8.6, cvss_vector=vector)

        response = self._get_detail(client, sample_team_with_owner_member, result.value)

        content = response.content.decode()
        assert 'value="8.6"' in content
        assert vector in content

    def test_an_unscored_advisory_renders_an_empty_input(self, sample_team_with_owner_member, team, user, client):
        result = create_advisory(team, user, title="Unscored")

        response = self._get_detail(client, sample_team_with_owner_member, result.value)

        content = response.content.decode()
        assert "Not set" in content
        assert 'value="None"' not in content
