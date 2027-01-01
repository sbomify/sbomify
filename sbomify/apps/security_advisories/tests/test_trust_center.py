"""Who may read which advisory on the trust center.

Every test here is about the visibility rule, because that is the part where a
mistake discloses something. The projection's shape is checked only where a
leak would hide in it (internal comments, withheld product names).
"""

from __future__ import annotations

import re
from datetime import timedelta
from urllib.parse import urlencode

import pytest
from django.db import connection
from django.http import HttpRequest, QueryDict
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from sbomify.apps.core.models import Component, Product
from sbomify.apps.documents.access_models import AccessRequest
from sbomify.apps.security_advisories.models import (
    AdvisoryEvent,
    AdvisoryProduct,
    AdvisoryProductStatus,
    AdvisoryReference,
    AdvisoryVersionRange,
    AdvisoryVulnerability,
    SecurityAdvisory,
)
from sbomify.apps.security_advisories.services.advisories import REMEDIATION_META
from sbomify.apps.security_advisories.services.trust_center import (
    AdvisoryQuery,
    browse_public_advisories,
    get_public_advisory,
    list_public_advisories,
    parse_advisory_query,
    public_advisory_summary,
    resolve_viewer_scope,
)
from sbomify.apps.teams.models import Member

from .conftest import publish

pytestmark = pytest.mark.django_db


# --- helpers -----------------------------------------------------------------


class _AnonymousUser:
    is_authenticated = False


def make_request(user: object | None = None) -> HttpRequest:
    """A bare request carrying just a user, which is all the service reads."""
    request = HttpRequest()
    request.user = user or _AnonymousUser()  # type: ignore[assignment]
    request.session = {}  # type: ignore[assignment]
    return request


def listed_ids(request: HttpRequest, team: object) -> list[str]:
    payload = list_public_advisories(request, team).value or {}
    return [a["pk"] for a in payload["advisories"]]


@pytest.fixture
def public_product(team):
    """A product the trust center lists: public, with a public component."""
    product = Product.objects.create(name="Acme Gateway", team=team, is_public=True)
    component = Component.objects.create(name="gateway-core", team=team, visibility=Component.Visibility.PUBLIC)
    product.components.add(component)
    return product


@pytest.fixture
def gated_product(team):
    """Public product whose only component is gated — NDA holders only."""
    product = Product.objects.create(name="Acme Vault", team=team, is_public=True)
    component = Component.objects.create(name="vault-core", team=team, visibility=Component.Visibility.GATED)
    product.components.add(component)
    return product


@pytest.fixture
def unlisted_product(team):
    """A product the trust center never lists at all."""
    return Product.objects.create(name="Skunkworks", team=team, is_public=False)


def advisory_for(team, product, *, visibility: str, title: str = "Advisory") -> SecurityAdvisory:
    advisory = SecurityAdvisory.objects.create(team=team, title=title)
    AdvisoryProduct.objects.create(advisory=advisory, product=product)
    return publish(advisory, visibility=visibility)


def grant_gated_access(team, user) -> None:
    """An external customer approved for the workspace, with no NDA configured."""
    AccessRequest.objects.create(team=team, user=user, status=AccessRequest.Status.APPROVED, decided_at=timezone.now())


# --- the three visibilities --------------------------------------------------


def test_private_advisory_is_never_listed(team, public_product, sample_user):
    """Not even to an owner: the trust center is the outside view."""
    advisory_for(team, public_product, visibility=SecurityAdvisory.Visibility.PRIVATE)
    assert listed_ids(make_request(sample_user), team) == []


def test_draft_advisory_is_never_listed(team, public_product):
    """Draft outranks visibility — an unpublished public advisory is still unpublished."""
    advisory = SecurityAdvisory.objects.create(team=team, title="Unfinished")
    AdvisoryProduct.objects.create(advisory=advisory, product=public_product)
    assert advisory.status == SecurityAdvisory.Status.DRAFT
    assert listed_ids(make_request(), team) == []


def test_public_advisory_is_listed_to_anonymous_visitors(team, public_product):
    advisory = advisory_for(team, public_product, visibility=SecurityAdvisory.Visibility.PUBLIC)
    assert listed_ids(make_request(), team) == [advisory.id]


def test_gated_advisory_is_hidden_from_anonymous_visitors(team, public_product):
    advisory_for(team, public_product, visibility=SecurityAdvisory.Visibility.GATED)
    payload = list_public_advisories(make_request(), team).value or {}
    assert payload["advisories"] == []
    # Counted, not merely dropped: the page tells the reader it exists.
    assert payload["hidden_count"] == 1


def test_gated_advisory_is_hidden_from_a_logged_in_stranger(team, public_product, guest_user):
    """Authentication alone is not the grant."""
    advisory_for(team, public_product, visibility=SecurityAdvisory.Visibility.GATED)
    assert listed_ids(make_request(guest_user), team) == []


def test_gated_advisory_is_visible_to_an_approved_customer(team, public_product, guest_user):
    advisory = advisory_for(team, public_product, visibility=SecurityAdvisory.Visibility.GATED)
    grant_gated_access(team, guest_user)
    assert listed_ids(make_request(guest_user), team) == [advisory.id]


def test_gated_advisory_is_visible_to_a_workspace_owner(team, public_product, sample_user):
    advisory = advisory_for(team, public_product, visibility=SecurityAdvisory.Visibility.GATED)
    assert listed_ids(make_request(sample_user), team) == [advisory.id]


# --- the per-product half of the gate ----------------------------------------


def test_gated_advisory_on_an_unlisted_product_is_hidden_from_a_customer(team, unlisted_product, guest_user):
    """The grant is workspace-wide; the advisory is not.

    An approved customer holds access to what the trust center shows them. An
    advisory about a product that was never shown to anyone is not part of that,
    which is the whole reason the product check exists.
    """
    advisory_for(team, unlisted_product, visibility=SecurityAdvisory.Visibility.GATED)
    grant_gated_access(team, guest_user)
    assert listed_ids(make_request(guest_user), team) == []


def test_gated_advisory_on_an_unlisted_product_is_visible_to_an_owner(team, unlisted_product, sample_user):
    """The people who wrote it can still read it; nobody else can."""
    advisory = advisory_for(team, unlisted_product, visibility=SecurityAdvisory.Visibility.GATED)
    assert listed_ids(make_request(sample_user), team) == [advisory.id]


def test_one_reachable_product_is_enough(team, public_product, unlisted_product, guest_user):
    """An advisory covering several products is readable via any one of them."""
    advisory = SecurityAdvisory.objects.create(team=team, title="Multi-product")
    AdvisoryProduct.objects.create(advisory=advisory, product=public_product)
    AdvisoryProduct.objects.create(advisory=advisory, product=unlisted_product)
    publish(advisory, visibility=SecurityAdvisory.Visibility.GATED)
    grant_gated_access(team, guest_user)

    assert listed_ids(make_request(guest_user), team) == [advisory.id]


def test_products_the_reader_cannot_see_are_not_named(team, public_product, unlisted_product, guest_user):
    """Passing the gate on one product does not disclose the others' names."""
    advisory = SecurityAdvisory.objects.create(team=team, title="Multi-product")
    AdvisoryProduct.objects.create(advisory=advisory, product=public_product)
    AdvisoryProduct.objects.create(advisory=advisory, product=unlisted_product)
    publish(advisory, visibility=SecurityAdvisory.Visibility.GATED)
    grant_gated_access(team, guest_user)

    payload = list_public_advisories(make_request(guest_user), team).value or {}
    row = payload["advisories"][0]
    assert [p["name"] for p in row["products"]] == ["Acme Gateway"]
    assert row["withheld_product_count"] == 1


def test_a_gated_product_needs_the_grant_to_be_named(team, gated_product):
    """A public advisory can name a gated product only to readers who hold it."""
    advisory = SecurityAdvisory.objects.create(team=team, title="Vault issue")
    AdvisoryProduct.objects.create(advisory=advisory, product=gated_product)
    publish(advisory, visibility=SecurityAdvisory.Visibility.PUBLIC)

    row = (list_public_advisories(make_request(), team).value or {})["advisories"][0]
    assert row["products"] == []
    assert row["withheld_product_count"] == 1


def test_a_workspace_notice_needs_only_the_grant(team, guest_user):
    """A notice names no products, so there is nothing narrower to test."""
    advisory = SecurityAdvisory.objects.create(
        team=team,
        title="We investigated CVE-2021-44228",
        advisory_type=SecurityAdvisory.AdvisoryType.WORKSPACE_NOTICE,
    )
    publish(advisory, visibility=SecurityAdvisory.Visibility.GATED)

    assert listed_ids(make_request(guest_user), team) == []
    grant_gated_access(team, guest_user)
    assert listed_ids(make_request(guest_user), team) == [advisory.id]


def test_deleting_its_product_does_not_open_a_gated_advisory(team, unlisted_product, guest_user, sample_user):
    """With no product left to check it is still about one, not a notice for every NDA holder."""
    advisory = advisory_for(team, unlisted_product, visibility=SecurityAdvisory.Visibility.GATED)
    grant_gated_access(team, guest_user)

    unlisted_product.delete()

    payload = list_public_advisories(make_request(guest_user), team).value or {}
    assert (payload["advisories"], payload["hidden_count"]) == ([], 1)
    assert get_public_advisory(make_request(guest_user), team, advisory.id).status_code == 404
    assert listed_ids(make_request(sample_user), team) == [advisory.id]


@pytest.mark.parametrize("retired", ["public_product", "gated_product"])
def test_a_gated_advisory_outlives_a_product_its_readers_could_see(team, guest_user, request, retired):
    """Retiring a product takes nothing from the NDA holder who could already read about it."""
    product = request.getfixturevalue(retired)
    advisory = advisory_for(team, product, visibility=SecurityAdvisory.Visibility.GATED)
    grant_gated_access(team, guest_user)

    product.delete()

    assert listed_ids(make_request(guest_user), team) == [advisory.id]
    assert listed_ids(make_request(), team) == []


def test_a_hidden_product_left_on_a_gated_advisory_does_not_close_it(
    team, gated_product, unlisted_product, guest_user
):
    """Its readers could see one of the two, and deleting that one takes nothing from them."""
    advisory = advisory_for(team, gated_product, visibility=SecurityAdvisory.Visibility.GATED)
    AdvisoryProduct.objects.create(advisory=advisory, product=unlisted_product)
    grant_gated_access(team, guest_user)

    for product in (gated_product, unlisted_product):
        product.delete()
        assert listed_ids(make_request(guest_user), team) == [advisory.id]


def test_deleting_one_of_two_hidden_products_does_not_open_a_gated_advisory(team, unlisted_product, guest_user):
    advisory = advisory_for(team, unlisted_product, visibility=SecurityAdvisory.Visibility.GATED)
    AdvisoryProduct.objects.create(advisory=advisory, product=Product.objects.create(name="Hidden too", team=team))
    grant_gated_access(team, guest_user)

    unlisted_product.delete()

    assert listed_ids(make_request(guest_user), team) == []


def test_a_gated_advisory_on_a_typed_in_product_needs_only_the_grant(team, guest_user):
    advisory = SecurityAdvisory.objects.create(team=team, title="OEM appliance")
    AdvisoryProduct.objects.create(advisory=advisory, product_name="Acme Appliance (OEM)")
    publish(advisory, visibility=SecurityAdvisory.Visibility.GATED)
    grant_gated_access(team, guest_user)

    assert listed_ids(make_request(guest_user), team) == [advisory.id]


@pytest.mark.parametrize("recorded", [True, False], ids=["recorded", "deleted-before-it-was-recorded"])
def test_a_typed_in_name_does_not_open_an_advisory_on_an_unlisted_product(
    team, unlisted_product, guest_user, sample_user, recorded
):
    advisory = SecurityAdvisory.objects.create(team=team, title="Embargoed")
    AdvisoryProduct.objects.create(advisory=advisory, product=unlisted_product)
    AdvisoryProduct.objects.create(advisory=advisory, product_name="Acme Appliance (OEM)")
    publish(advisory, visibility=SecurityAdvisory.Visibility.GATED)
    grant_gated_access(team, guest_user)

    assert listed_ids(make_request(guest_user), team) == []

    unlisted_product.delete()
    if not recorded:
        AdvisoryProduct.objects.filter(advisory=advisory).update(gated_access_snapshot=None)

    assert listed_ids(make_request(guest_user), team) == []
    assert get_public_advisory(make_request(guest_user), team, advisory.id).status_code == 404
    assert listed_ids(make_request(sample_user), team) == [advisory.id]


def test_a_typed_in_name_does_not_close_an_advisory_on_a_deleted_gated_product(team, gated_product, guest_user):
    advisory = advisory_for(team, gated_product, visibility=SecurityAdvisory.Visibility.GATED)
    AdvisoryProduct.objects.create(advisory=advisory, product_name="Acme Appliance (OEM)")
    grant_gated_access(team, guest_user)

    gated_product.delete()

    assert listed_ids(make_request(guest_user), team) == [advisory.id]


# --- the detail page ---------------------------------------------------------


def test_detail_404s_rather_than_403s_for_a_gated_advisory(team, public_product, guest_user):
    """A 403 would confirm the advisory exists, which is what the embargo hides."""
    advisory = advisory_for(team, public_product, visibility=SecurityAdvisory.Visibility.GATED)
    result = get_public_advisory(make_request(guest_user), team, advisory.id)
    assert not result.ok
    assert result.status_code == 404


def test_detail_is_reachable_by_tracking_id(team, public_product):
    advisory = advisory_for(team, public_product, visibility=SecurityAdvisory.Visibility.PUBLIC)
    result = get_public_advisory(make_request(), team, advisory.tracking_id)
    assert result.ok
    assert result.value["pk"] == advisory.id


def test_another_workspaces_advisory_is_not_reachable(team, other_team, public_product):
    advisory = advisory_for(team, public_product, visibility=SecurityAdvisory.Visibility.PUBLIC)
    assert not get_public_advisory(make_request(), other_team, advisory.id).ok


def test_internal_comments_never_reach_the_timeline(team, public_product, sample_user):
    """COMMENT is workspace-only; UPDATE is the public-facing kind."""
    advisory = advisory_for(team, public_product, visibility=SecurityAdvisory.Visibility.PUBLIC)
    AdvisoryEvent.objects.create(
        advisory=advisory, event_type=AdvisoryEvent.EventType.COMMENT, body="Do not tell customers yet"
    )
    AdvisoryEvent.objects.create(
        advisory=advisory, event_type=AdvisoryEvent.EventType.UPDATE, body="Patch shipped in 1.4.3"
    )

    # Read as an owner, the widest reader there is — even they get the public feed.
    result = get_public_advisory(make_request(sample_user), team, advisory.id)
    notes = [entry["note"] for entry in result.value["timeline"]]
    assert "Patch shipped in 1.4.3" in notes
    assert "Do not tell customers yet" not in notes


def test_a_withdrawn_advisory_is_marked_withdrawn_on_the_browse_list(team, public_product, client):
    """The list is the surface a reader scans, and it has two row variants.

    An advisory naming affected product rows lands on one, an advisory naming
    none lands on the other, and only the first carried the badge. A retracted
    advisory that reads as current on the list is worse than one that is
    missing, so both variants have to say so.
    """
    from django.urls import reverse

    naming_no_product = advisory_for(team, public_product, visibility=SecurityAdvisory.Visibility.PUBLIC)
    AdvisoryProduct.objects.filter(advisory=naming_no_product).delete()
    naming_no_product.status = SecurityAdvisory.Status.WITHDRAWN
    naming_no_product.withdrawn_at = timezone.now()
    naming_no_product.withdrawal_reason = "Reissued."
    naming_no_product.save()

    response = client.get(reverse("core:workspace_advisories_public", kwargs={"workspace_key": team.key}))

    assert response.status_code == 200
    assert "Withdrawn" in response.content.decode()


def test_withdrawn_advisories_stay_readable(team, public_product):
    """Retracting a disclosure means saying so, not deleting the page."""
    advisory = advisory_for(team, public_product, visibility=SecurityAdvisory.Visibility.PUBLIC)
    advisory.status = SecurityAdvisory.Status.WITHDRAWN
    advisory.withdrawn_at = timezone.now()
    advisory.withdrawal_reason = "Reissued as ACME-SA-2026-0002."
    advisory.save()

    result = get_public_advisory(make_request(), team, advisory.id)
    assert result.ok
    assert result.value["is_withdrawn"]


def test_a_withdrawn_header_says_withdrawn_instead_of_a_live_status(team, public_product, client):
    """A retracted advisory has no "where is this now", so Withdrawn replaces
    the status rather than sitting beside it, and the facts the header carries
    are not repeated down the side."""
    from django.urls import reverse

    advisory = advisory_for(team, public_product, visibility=SecurityAdvisory.Visibility.PUBLIC)
    advisory.remediation_status = SecurityAdvisory.RemediationStatus.INVESTIGATING
    advisory.status = SecurityAdvisory.Status.WITHDRAWN
    advisory.withdrawn_at = timezone.now()
    advisory.withdrawal_reason = "Reissued."
    advisory.save()

    url = reverse(
        "core:advisory_details_public", kwargs={"workspace_key": team.key, "advisory_id": advisory.tracking_id}
    )
    page = client.get(url).content.decode()

    assert re.search(r"border-dashed[^>]*>\s*<i class=\"fas fa-rotate-left\"[^>]*></i>Withdrawn", page)
    assert "Investigating" not in page
    assert ">Details<" not in page


# --- viewer scope and the landing-page summary -------------------------------


def test_a_guest_member_without_the_grant_has_no_gated_reach(team, public_product, guest_user):
    """Guest membership is not the same as an approved, NDA-signed grant."""
    Member.objects.create(team=team, user=guest_user, role="guest")
    scope = resolve_viewer_scope(make_request(guest_user), team)
    assert not scope.is_insider


def test_owner_scope_includes_unlisted_products(team, unlisted_product, sample_user):
    scope = resolve_viewer_scope(make_request(sample_user), team)
    assert scope.is_insider
    assert str(unlisted_product.id) in scope.product_ids


def test_member_scope_matches_owner_scope(team, unlisted_product, django_user_model):
    """Insider status follows ``product:read``, which every internal role holds.

    A member can already read every advisory internally — the views in
    core/views/security_advisories.py carry no role tier at all — so gating this
    page above that only meant the same person saw different inventory depending
    on which page they opened.
    """
    contributor = django_user_model.objects.create_user(
        username="scope-member", email="scope-member@test.com", password="password"
    )
    Member.objects.create(team=team, user=contributor, role="member")

    scope = resolve_viewer_scope(make_request(contributor), team)

    assert scope.is_insider
    assert str(unlisted_product.id) in scope.product_ids


def test_a_non_member_is_not_an_insider(team, unlisted_product, django_user_model):
    """Authenticated is not the same as internal — the widening stops at the workspace."""
    outsider = django_user_model.objects.create_user(
        username="scope-outsider", email="scope-outsider@test.com", password="password"
    )

    scope = resolve_viewer_scope(make_request(outsider), team)

    assert not scope.is_insider
    assert str(unlisted_product.id) not in scope.product_ids


def test_anonymous_scope_excludes_gated_products(team, public_product, gated_product):
    scope = resolve_viewer_scope(make_request(), team)
    assert str(public_product.id) in scope.product_ids
    assert str(gated_product.id) not in scope.product_ids


def test_summary_counts_what_it_shows_and_what_it_withholds(team, public_product):
    advisory_for(team, public_product, visibility=SecurityAdvisory.Visibility.PUBLIC, title="Public one")
    advisory_for(team, public_product, visibility=SecurityAdvisory.Visibility.GATED, title="Gated one")

    summary = public_advisory_summary(make_request(), team)
    assert summary["total"] == 1
    assert summary["hidden_count"] == 1
    assert not summary["viewer_is_authenticated"]


def test_summary_limit_does_not_change_the_total(team, public_product):
    for index in range(5):
        advisory_for(team, public_product, visibility=SecurityAdvisory.Visibility.PUBLIC, title=f"Advisory {index}")

    summary = public_advisory_summary(make_request(), team, limit=3)
    assert len(summary["recent"]) == 3
    assert summary["total"] == 5


@pytest.mark.parametrize(
    "shown",
    [
        lambda team: public_advisory_summary(make_request(), team, limit=2)["recent"],
        lambda team: browse_public_advisories(make_request(), team, AdvisoryQuery(per_page=2)).value["advisories"],
    ],
    ids=["landing-page", "index"],
)
def test_only_the_advisories_shown_are_loaded_in_full(team, public_product, shown):
    every = {
        advisory_for(
            team, public_product, visibility=SecurityAdvisory.Visibility.PUBLIC, title=f"Advisory {index}"
        ).id
        for index in range(5)
    }

    with CaptureQueriesContext(connection) as queries:
        ids = {row["pk"] for row in shown(team)}

    assert len(ids) == 2
    timelines = "".join(q["sql"] for q in queries if 'FROM "security_advisories_events"' in q["sql"])
    assert {pk for pk in every if pk in timelines} == ids


# --- the index: version columns, filters, facets, sorting, pagination --------


def severities(team, public_product, values):
    for index, severity in enumerate(values):
        advisory = SecurityAdvisory.objects.create(team=team, title=f"Advisory {index}", severity=severity)
        AdvisoryProduct.objects.create(advisory=advisory, product=public_product)
        publish(advisory, visibility=SecurityAdvisory.Visibility.PUBLIC)


def browse(request, team, **params):
    """Run the index the way the view does, from query parameters."""
    query = parse_advisory_query(QueryDict(urlencode(params, doseq=True)))
    return browse_public_advisories(request, team, query).value or {}


def test_version_ranges_render_as_affected_and_unaffected(team, public_product):
    """The index answers "am I on an affected version", not "what is the interval"."""
    advisory = SecurityAdvisory.objects.create(team=team, title="Range test")
    advisory_product = AdvisoryProduct.objects.create(advisory=advisory, product=public_product)
    vulnerability = AdvisoryVulnerability.objects.create(advisory=advisory, cve_id="CVE-2026-30001")
    status = AdvisoryProductStatus.objects.create(
        vulnerability=vulnerability,
        advisory_product=advisory_product,
        status=AdvisoryProductStatus.Status.EXPLOITABLE,
        action_statement="Upgrade.",
    )
    AdvisoryVersionRange.objects.create(product_status=status, introduced="2.0.0", fixed="2.4.1")
    publish(advisory, visibility=SecurityAdvisory.Visibility.PUBLIC)

    row = (list_public_advisories(make_request(), team).value or {})["advisories"][0]["affected_rows"][0]
    assert row["affected"] == ">= 2.0.0, < 2.4.1"
    assert row["unaffected"] == ">= 2.4.1"


def test_a_not_affected_product_reads_none_and_all(team, public_product):
    """No range can express "no version is affected", so the status short-circuits."""
    advisory = SecurityAdvisory.objects.create(team=team, title="Not affected")
    advisory_product = AdvisoryProduct.objects.create(advisory=advisory, product=public_product)
    vulnerability = AdvisoryVulnerability.objects.create(advisory=advisory, cve_id="CVE-2026-30002")
    AdvisoryProductStatus.objects.create(
        vulnerability=vulnerability,
        advisory_product=advisory_product,
        status=AdvisoryProductStatus.Status.NOT_AFFECTED,
        justification=AdvisoryProductStatus.Justification.CODE_NOT_PRESENT,
    )
    publish(advisory, visibility=SecurityAdvisory.Visibility.PUBLIC)

    row = (list_public_advisories(make_request(), team).value or {})["advisories"][0]["affected_rows"][0]
    assert (row["affected"], row["unaffected"]) == ("None", "All")


def test_cvss_score_is_the_worst_across_vulnerabilities(team, public_product):
    """A three-CVE advisory must not read as its mildest CVE."""
    advisory = SecurityAdvisory.objects.create(team=team, title="Multi-CVE")
    AdvisoryProduct.objects.create(advisory=advisory, product=public_product)
    for cve, score in (("CVE-2026-30003", 4.2), ("CVE-2026-30004", 9.8)):
        AdvisoryVulnerability.objects.create(
            advisory=advisory, cve_id=cve, cvss_scores=[{"version": "3.1", "base_score": score}]
        )
    publish(advisory, visibility=SecurityAdvisory.Visibility.PUBLIC)

    assert (list_public_advisories(make_request(), team).value or {})["advisories"][0]["cvss_score"] == 9.8


def test_a_malformed_cvss_entry_does_not_break_the_page(team, public_product):
    advisory = SecurityAdvisory.objects.create(team=team, title="Bad score")
    AdvisoryProduct.objects.create(advisory=advisory, product=public_product)
    AdvisoryVulnerability.objects.create(
        advisory=advisory, cve_id="CVE-2026-30005", cvss_scores=[{"version": "3.1"}, "nonsense"]
    )
    publish(advisory, visibility=SecurityAdvisory.Visibility.PUBLIC)

    assert (list_public_advisories(make_request(), team).value or {})["advisories"][0]["cvss_score"] is None


def test_detail_cvss_chips_label_their_version_or_fall_back_to_plain_cvss(team, public_product):
    """A hand-entered score may carry no version, and "CVSS : 9.8" would read
    as a broken label; the projection builds the label so the template cannot."""
    advisory = SecurityAdvisory.objects.create(team=team, title="Labelled")
    AdvisoryProduct.objects.create(advisory=advisory, product=public_product)
    AdvisoryVulnerability.objects.create(
        advisory=advisory,
        cve_id="CVE-2026-30006",
        cvss_scores=[
            {"version": "3.1", "vector": "CVSS:3.1/AV:N", "base_score": 9.8},
            {"version": "", "vector": "", "base_score": 7.5},
            "nonsense",
        ],
    )
    publish(advisory, visibility=SecurityAdvisory.Visibility.PUBLIC)

    detail = get_public_advisory(make_request(), team, advisory.id).value
    assert detail["vulnerabilities"][0]["cvss_scores"] == [
        {"label": "CVSS 3.1", "base_score": 9.8, "version": "3.1", "vector": "CVSS:3.1/AV:N"},
        {"label": "CVSS", "base_score": 7.5, "version": "", "vector": ""},
    ]


def test_severity_filter_narrows_the_list(team, public_product):
    severities(team, public_product, ["critical", "high", "low"])
    payload = browse(make_request(), team, severity=["critical", "high"])
    assert payload["total"] == 2
    assert {a["severity"] for a in payload["advisories"]} == {"critical", "high"}


def test_severity_facet_counts_ignore_the_severity_filter(team, public_product):
    """Ticking one severity must not zero the others, or the filter is a dead end."""
    severities(team, public_product, ["critical", "high", "high"])
    payload = browse(make_request(), team, severity=["critical"])
    counts = {f["value"]: f["count"] for f in payload["facets"]["severity"]}
    assert counts["critical"] == 1
    assert counts["high"] == 2


def test_product_facet_counts_only_visible_products(team, public_product, gated_product):
    """A facet must never name a product the reader cannot be shown."""
    advisory = SecurityAdvisory.objects.create(team=team, title="Vault only")
    AdvisoryProduct.objects.create(advisory=advisory, product=gated_product)
    publish(advisory, visibility=SecurityAdvisory.Visibility.PUBLIC)

    payload = browse(make_request(), team)
    assert [f["label"] for f in payload["facets"]["product"]] == []


def test_unknown_severity_values_are_dropped(team, public_product):
    """A hand-edited query string cannot smuggle a filter value past the facets."""
    severities(team, public_product, ["critical"])
    query = parse_advisory_query(QueryDict("severity=critical&severity=bogus"))
    assert query.severities == frozenset({"critical"})


def test_sorting_by_severity_puts_the_worst_first(team, public_product):
    severities(team, public_product, ["low", "critical", "medium"])
    payload = browse(make_request(), team, sort="severity")
    assert [a["severity"] for a in payload["advisories"]] == ["critical", "medium", "low"]


def test_pagination_reports_a_stable_window(team, public_product):
    severities(team, public_product, ["low"] * 30)
    first = browse(make_request(), team)
    assert (first["start_index"], first["end_index"], first["total"]) == (1, 25, 30)
    assert first["has_next"] and not first["has_prev"]

    second = browse(make_request(), team, page=2)
    assert (second["start_index"], second["end_index"]) == (26, 30)
    assert second["has_prev"] and not second["has_next"]


def test_an_out_of_range_page_clamps_to_the_last_one(team, public_product):
    """A stale bookmark should land on the last page, not on an empty one."""
    severities(team, public_product, ["low"] * 3)
    payload = browse(make_request(), team, page=99)
    assert payload["page"] == 1
    assert len(payload["advisories"]) == 3


def test_a_published_date_range_filters_the_list(team, public_product):
    severities(team, public_product, ["low"])
    today = timezone.now().date().isoformat()
    assert browse(make_request(), team, **{"from": today})["total"] == 1
    assert browse(make_request(), team, to="2000-01-01")["total"] == 0


def test_an_unparseable_date_drops_the_filter_rather_than_raising(team, public_product):
    severities(team, public_product, ["low"])
    assert browse(make_request(), team, **{"from": "not-a-date"})["total"] == 1


# --- the timeline ------------------------------------------------------------


def timeline_for(team, advisory, request=None):
    return get_public_advisory(request or make_request(), team, advisory.id).value["timeline"]


def backdate(event: AdvisoryEvent, when) -> None:
    """Move an event in time.

    ``created_at`` is auto_now_add and the manager is append-only, so neither
    save() nor update() can do this — the test writes the column directly.
    """
    with connection.cursor() as cursor:
        cursor.execute("UPDATE security_advisories_events SET created_at = %s WHERE id = %s", [when, event.id])


def test_each_event_kind_gets_its_own_icon(team, public_product):
    advisory = advisory_for(team, public_product, visibility=SecurityAdvisory.Visibility.PUBLIC)
    AdvisoryEvent.objects.create(advisory=advisory, event_type=AdvisoryEvent.EventType.PUBLISHED, body="Out.")
    AdvisoryEvent.objects.create(advisory=advisory, event_type=AdvisoryEvent.EventType.UPDATE, body="Patched.")

    icons = {entry["kind"]: entry["icon"] for entry in timeline_for(team, advisory)}
    assert icons["published"] == "fas fa-bullhorn"
    assert icons["update"] == "fas fa-comment-dots"
    # No entry falls through to a generic dot.
    assert "fas fa-circle-info" not in icons.values()


def test_a_status_change_borrows_the_icon_of_the_state_it_moved_to(team, public_product):
    """The rail should read as the remediation story, not as generic churn."""
    advisory = advisory_for(team, public_product, visibility=SecurityAdvisory.Visibility.PUBLIC)
    AdvisoryEvent.objects.create(
        advisory=advisory,
        event_type=AdvisoryEvent.EventType.STATUS_CHANGE,
        payload={"from": "investigating", "to": "resolved"},
    )

    entry = timeline_for(team, advisory)[0]
    assert entry["label"] == "Resolved"
    assert entry["icon"] == REMEDIATION_META["resolved"]["icon"]
    assert entry["variant"] == "success"


def test_the_gap_measures_against_the_previous_entry(team, public_product):
    advisory = advisory_for(team, public_product, visibility=SecurityAdvisory.Visibility.PUBLIC)
    first = AdvisoryEvent.objects.create(advisory=advisory, event_type=AdvisoryEvent.EventType.PUBLISHED, body="Out.")
    second = AdvisoryEvent.objects.create(advisory=advisory, event_type=AdvisoryEvent.EventType.UPDATE, body="Patched.")
    now = timezone.now()
    backdate(first, now - timedelta(days=14))
    backdate(second, now - timedelta(days=3))

    newest, oldest = timeline_for(team, advisory)
    assert newest["gap"] == "1 week later"
    assert newest["age"] == "3 days ago"
    # The oldest entry starts the story; there is nothing behind it to measure.
    assert oldest["gap"] == ""


def test_a_sub_minute_gap_reads_as_words_not_as_zero(team, public_product):
    """timesince renders "0 minutes" — and joins with a non-breaking space, so a
    naive check for "0 " never fires and the phrase leaks to the page."""
    advisory = advisory_for(team, public_product, visibility=SecurityAdvisory.Visibility.PUBLIC)
    AdvisoryEvent.objects.create(advisory=advisory, event_type=AdvisoryEvent.EventType.PUBLISHED, body="Out.")
    AdvisoryEvent.objects.create(advisory=advisory, event_type=AdvisoryEvent.EventType.UPDATE, body="Patched.")

    newest = timeline_for(team, advisory)[0]
    assert newest["gap"] == "moments later"
    assert newest["age"] == "just now"
    assert "0" not in newest["gap"]


def test_a_timeline_entry_carries_both_absolute_and_relative_time(team, public_product):
    advisory = advisory_for(team, public_product, visibility=SecurityAdvisory.Visibility.PUBLIC)
    event = AdvisoryEvent.objects.create(advisory=advisory, event_type=AdvisoryEvent.EventType.UPDATE, body="Patched.")
    backdate(event, timezone.now() - timedelta(days=2))

    entry = timeline_for(team, advisory)[0]
    assert entry["date_display"]
    assert re.fullmatch(r"\d{2}:\d{2}", entry["time_display"])
    assert entry["age"] == "2 days ago"


def test_the_advisory_reports_how_stale_it_is(team, public_product):
    advisory = advisory_for(team, public_product, visibility=SecurityAdvisory.Visibility.PUBLIC)
    event = AdvisoryEvent.objects.create(advisory=advisory, event_type=AdvisoryEvent.EventType.UPDATE, body="Patched.")
    backdate(event, timezone.now() - timedelta(days=11))

    result = get_public_advisory(make_request(), team, advisory.id)
    assert result.value["updated_age"] == "1 week ago"


def test_a_redirect_cannot_be_steered_by_the_advisory_id(team, public_product):
    """The id reaches a redirect target before anything has validated it.

    A custom-domain redirect is built before the advisory is looked up, so at
    that point the id is an arbitrary string off the URL. The path converter
    already excludes slashes, so no host can be forged, but "?" and "#" would
    still move where the URL points — so the segment is percent-encoded.
    """
    from urllib.parse import quote

    from django.test import RequestFactory

    from sbomify.apps.core.views.trust_center_advisories import TrustCenterAdvisoryDetailView

    view = TrustCenterAdvisoryDetailView()
    captured: dict[str, str] = {}

    def capture(request, team_arg, path):
        captured["path"] = path
        return None

    view._redirect_if_needed = capture  # type: ignore[method-assign]

    request = RequestFactory().get("/")
    request.user = _AnonymousUser()  # type: ignore[assignment]
    hostile = "abc?next=evil#frag"

    # The lookup 404s; the redirect path is built first and is what matters here.
    view.get(request, advisory_id=hostile, workspace_key=team.key)

    assert "?" not in captured["path"]
    assert "#" not in captured["path"]
    assert quote(hostile, safe="") in captured["path"]


def test_the_trust_center_links_an_advisory_by_its_tracking_id(team, public_product, client):
    """The address a reader sees and shares is the id they would quote, not the primary key."""
    from django.urls import reverse

    advisory = advisory_for(team, public_product, visibility=SecurityAdvisory.Visibility.PUBLIC)

    page = client.get(reverse("core:workspace_advisories_public", kwargs={"workspace_key": team.key}))
    content = page.content.decode()

    assert f"/advisories/{advisory.tracking_id}/" in content
    assert f"/advisories/{advisory.id}/" not in content


@pytest.mark.parametrize("scoped", [True, False])
def test_a_primary_key_link_redirects_to_the_tracking_id(team, public_product, client, scoped):
    """Links shared before tracking ids were the address keep working, and land on the one URL."""
    from django.urls import reverse

    advisory = advisory_for(team, public_product, visibility=SecurityAdvisory.Visibility.PUBLIC)

    if scoped:
        old = reverse("core:advisory_details_public", kwargs={"workspace_key": team.key, "advisory_id": advisory.id})
        new = f"/public/workspace/{team.key}/advisories/{advisory.tracking_id}/"
    else:
        session = client.session
        session["current_workspace"] = {"key": team.key}
        session.save()
        old = reverse("core:advisory_details_public_current", kwargs={"advisory_id": advisory.id})
        new = f"/advisories/{advisory.tracking_id}/"

    response = client.get(old)

    assert response.status_code == 301
    assert response["Location"] == new
    assert client.get(new).status_code == 200


def test_a_hidden_advisory_does_not_redirect_by_primary_key(team, public_product, client):
    """A redirect would confirm the advisory exists, which is what the 404 keeps quiet."""
    from django.urls import reverse

    advisory = advisory_for(team, public_product, visibility=SecurityAdvisory.Visibility.GATED)

    response = client.get(
        reverse("core:advisory_details_public", kwargs={"workspace_key": team.key, "advisory_id": advisory.id})
    )

    assert response.status_code == 404


# --- the redirect target -----------------------------------------------------
#
# The redirect host comes from team.custom_domain, which an owner types in and
# which ends up in a Location header. These pin that a target is only followed
# when it is a host this workspace is actually entitled to.


def test_only_a_validated_custom_domain_is_redirected_to(team):
    from django.test import RequestFactory

    from sbomify.apps.core.views.trust_center_advisories import TrustCenterAdvisoriesView

    team.custom_domain = "evil.example.com"
    team.custom_domain_validated = False
    team.save()

    request = RequestFactory().get("/")
    request.user = _AnonymousUser()  # type: ignore[assignment]
    assert TrustCenterAdvisoriesView()._redirect_if_needed(request, team, "/advisories/") is None


def test_a_validated_custom_domain_is_an_allowed_host(team):
    from sbomify.apps.core.url_utils import custom_domain_redirect

    team.custom_domain = "trust.acme.example"
    team.custom_domain_validated = True
    team.save()

    response = custom_domain_redirect(team, "/advisories/")
    assert response is not None
    assert response.url == "https://trust.acme.example/advisories/"


def test_allowed_hosts_come_from_the_team_not_the_request(team):
    """A visitor cannot widen the set: nothing in it is read off the request."""
    from sbomify.apps.core.url_utils import custom_domain_redirect

    team.custom_domain = ""
    team.custom_domain_validated = False
    team.save()

    # With no custom domain and no TRUST_CENTER_DOMAIN configured in tests,
    # there is nowhere this workspace may redirect to at all.
    assert custom_domain_redirect(team, "/advisories/") is None


def test_a_timeline_note_renders_as_markdown_on_the_trust_center(team, public_product, client):
    """The note arrives as Markdown and the page renders it, escaping any raw HTML."""
    from django.urls import reverse

    advisory = advisory_for(team, public_product, visibility=SecurityAdvisory.Visibility.PUBLIC)
    AdvisoryEvent.objects.create(
        advisory=advisory,
        event_type=AdvisoryEvent.EventType.UPDATE,
        body="**Patched** in `1.4.3`.\n\n- [Notes](https://example.com/notes?a=1&b=2)\n\n<script>alert(1)</script>",
    )

    response = client.get(
        reverse("core:advisory_details_public", kwargs={"workspace_key": team.key, "advisory_id": advisory.tracking_id})
    )

    content = response.content.decode()
    assert response.status_code == 200
    assert "<strong>Patched</strong> in <code>1.4.3</code>." in content
    assert '<li><a href="https://example.com/notes?a=1&amp;b=2"' in content
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in content
    assert "<script>alert(1)</script>" not in content


def test_the_description_and_vulnerability_text_render_as_markdown_on_the_trust_center(team, public_product, client):
    """Advisories drafted from triage carry Markdown bodies; the page renders them, escaping any raw HTML."""
    from django.urls import reverse

    advisory = SecurityAdvisory.objects.create(
        team=team,
        title="Markdown",
        description="## Summary\n\nUpgrade **now**.\n\n- `pkg:pypi/uv@0.12.19`\n\n<script>alert(1)</script>",
    )
    AdvisoryProduct.objects.create(advisory=advisory, product=public_product)
    AdvisoryVulnerability.objects.create(
        advisory=advisory,
        cve_id="CVE-2026-30007",
        description="### Impact\n\nA *crafted* path.",
        recommendation="- Upgrade to `1.4.3`",
    )
    publish(advisory, visibility=SecurityAdvisory.Visibility.PUBLIC)

    response = client.get(
        reverse("core:advisory_details_public", kwargs={"workspace_key": team.key, "advisory_id": advisory.tracking_id})
    )

    content = response.content.decode()
    assert response.status_code == 200
    assert "<h2>Summary</h2>" in content
    assert "<p>Upgrade <strong>now</strong>.</p>" in content
    assert "<li><code>pkg:pypi/uv@0.12.19</code></li>" in content
    assert "<h3>Impact</h3>" in content
    assert "<p>A <em>crafted</em> path.</p>" in content
    assert "<li>Upgrade to <code>1.4.3</code></li>" in content
    assert "## Summary" not in content
    assert "<script>alert(1)</script>" not in content


def test_affected_versions_name_a_pinned_commit_once_and_fold_a_long_list(team, public_product, client):
    """Triage records each affected commit as a range pinned to itself; the table
    names it once, and dozens of them fold behind a count rather than run down the page."""
    from django.urls import reverse

    advisory = SecurityAdvisory.objects.create(team=team, title="Pinned")
    advisory_product = AdvisoryProduct.objects.create(advisory=advisory, product=public_product)
    vulnerability = AdvisoryVulnerability.objects.create(advisory=advisory, cve_id="CVE-2026-30008")
    status = AdvisoryProductStatus.objects.create(
        vulnerability=vulnerability, advisory_product=advisory_product, status=AdvisoryProductStatus.Status.EXPLOITABLE
    )
    commits = [f"c0ffee{i}" for i in range(9)]
    for commit in commits:
        AdvisoryVersionRange.objects.create(product_status=status, introduced=commit, last_affected=commit)
    AdvisoryVersionRange.objects.create(product_status=status, introduced="2.0.0", fixed="2.4.1")
    publish(advisory, visibility=SecurityAdvisory.Visibility.PUBLIC)

    detail = get_public_advisory(make_request(), team, advisory.id).value
    assert detail["statuses"][0]["affected_versions"] == [*commits, ">= 2.0.0, < 2.4.1"]

    response = client.get(
        reverse("core:advisory_details_public", kwargs={"workspace_key": team.key, "advisory_id": advisory.tracking_id})
    )
    content = response.content.decode()
    assert response.status_code == 200
    assert "Show all 10" in content
    assert "[c0ffee0, c0ffee0]" not in content


def test_a_recommended_version_without_ranges_still_names_the_affected_versions(team, public_product, client):
    """With no ranges, the recommendation is all that says what is affected.
    The table reads it as "Before 2.0.0" rather than showing nothing."""
    from django.urls import reverse

    advisory = SecurityAdvisory.objects.create(team=team, title="Recommended only")
    advisory_product = AdvisoryProduct.objects.create(advisory=advisory, product=public_product)
    vulnerability = AdvisoryVulnerability.objects.create(advisory=advisory, cve_id="CVE-2026-30010")
    AdvisoryProductStatus.objects.create(
        vulnerability=vulnerability,
        advisory_product=advisory_product,
        status=AdvisoryProductStatus.Status.EXPLOITABLE,
        recommended_version="2.0.0",
    )
    publish(advisory, visibility=SecurityAdvisory.Visibility.PUBLIC)

    detail = get_public_advisory(make_request(), team, advisory.id).value
    assert detail["statuses"][0]["version_labels"] == ["Before 2.0.0"]

    response = client.get(
        reverse("core:advisory_details_public", kwargs={"workspace_key": team.key, "advisory_id": advisory.tracking_id})
    )
    assert "Before 2.0.0" in response.content.decode()


def test_the_version_check_gets_the_bounds_behind_each_label(team, public_product, client):
    """The page tests a typed version in the browser, so each row sends the
    bounds behind its labels, one per label and in the same order. A row that is
    not affected says so rather than sending nothing to match against."""
    from django.urls import reverse

    advisory = SecurityAdvisory.objects.create(team=team, title="Checkable")
    advisory_product = AdvisoryProduct.objects.create(advisory=advisory, product=public_product)
    exploitable = AdvisoryProductStatus.objects.create(
        vulnerability=AdvisoryVulnerability.objects.create(advisory=advisory, cve_id="CVE-2026-30011"),
        advisory_product=advisory_product,
        status=AdvisoryProductStatus.Status.EXPLOITABLE,
    )
    AdvisoryVersionRange.objects.create(product_status=exploitable, introduced="2.0.0", fixed="2.4.1")
    AdvisoryVersionRange.objects.create(product_status=exploitable, introduced="6282ec8", last_affected="6282ec8")
    not_affected = AdvisoryProductStatus.objects.create(
        vulnerability=AdvisoryVulnerability.objects.create(advisory=advisory, cve_id="CVE-2026-30012"),
        advisory_product=advisory_product,
        status=AdvisoryProductStatus.Status.NOT_AFFECTED,
        justification=AdvisoryProductStatus.Justification.CODE_NOT_PRESENT,
    )
    publish(advisory, visibility=SecurityAdvisory.Visibility.PUBLIC)

    detail = get_public_advisory(make_request(), team, advisory.id).value
    checks = detail["version_checks"]
    row = next(r for r in detail["statuses"] if r["id"] == exploitable.id)
    assert [r["label"] for r in checks[exploitable.id]["ranges"]] == row["version_labels"]
    assert {"label": "From 2.0.0, fixed in 2.4.1", "introduced": "2.0.0", "fixed": "2.4.1", "last_affected": ""} in (
        checks[exploitable.id]["ranges"]
    )
    assert checks[exploitable.id]["suppressed"] is False
    assert checks[not_affected.id] == {"suppressed": True, "ranges": []}

    content = client.get(
        reverse("core:advisory_details_public", kwargs={"workspace_key": team.key, "advisory_id": advisory.tracking_id})
    ).content.decode()
    assert 'id="advisory-version-checks"' in content
    assert "versionCheck('advisory-version-checks')" in content


def test_the_index_lists_versions_one_per_range(team, public_product):
    """The index used to print every range on one unbreakable line; it now
    lists them, names a pinned commit once and claims no unaffected version for it."""
    advisory = SecurityAdvisory.objects.create(team=team, title="Pinned index")
    advisory_product = AdvisoryProduct.objects.create(advisory=advisory, product=public_product)
    vulnerability = AdvisoryVulnerability.objects.create(advisory=advisory, cve_id="CVE-2026-30009")
    status = AdvisoryProductStatus.objects.create(
        vulnerability=vulnerability, advisory_product=advisory_product, status=AdvisoryProductStatus.Status.EXPLOITABLE
    )
    AdvisoryVersionRange.objects.create(product_status=status, introduced="6282ec8", last_affected="6282ec8")
    AdvisoryVersionRange.objects.create(product_status=status, introduced="2.0.0", fixed="2.4.1")
    publish(advisory, visibility=SecurityAdvisory.Visibility.PUBLIC)

    row = (list_public_advisories(make_request(), team).value or {})["advisories"][0]["affected_rows"][0]
    assert row["affected_versions"] == ["6282ec8", ">= 2.0.0, < 2.4.1"]
    assert row["unaffected_versions"] == [">= 2.4.1"]
    # The API reads the joined strings, which keep their old shape.
    assert row["affected"] == ">= 6282ec8, <= 6282ec8, >= 2.0.0, < 2.4.1"


def test_a_zero_cvss_score_renders_rather_than_reading_as_unscored(team, public_product, client):
    """0.0 is a real score. A truthiness check would print it as the dash an
    unscored advisory gets, and drop the CVSS fact from the detail page."""
    from django.urls import reverse

    advisory = SecurityAdvisory.objects.create(team=team, title="Informational")
    AdvisoryProduct.objects.create(advisory=advisory, product=public_product)
    AdvisoryVulnerability.objects.create(
        advisory=advisory, cve_id="CVE-2026-30007", cvss_scores=[{"version": "3.1", "base_score": 0.0}]
    )
    publish(advisory, visibility=SecurityAdvisory.Visibility.PUBLIC)

    index = client.get(reverse("core:workspace_advisories_public", kwargs={"workspace_key": team.key}))
    detail = client.get(
        reverse("core:advisory_details_public", kwargs={"workspace_key": team.key, "advisory_id": advisory.tracking_id})
    )

    assert re.search(r"tabular-nums[^>]*>\s*0\.0\s*<", index.content.decode())
    assert re.search(r"CVSS.{0,400}?>\s*0\.0\s*<", detail.content.decode(), re.S)


def test_cve_ids_and_references_link_to_insights_on_the_trust_center(team, public_product, client):
    """A CVE on the page links to its Insights page, and so does a reference whose id Insights
    publishes, even when it stored another URL. A reference Insights does not cover keeps its own."""
    from django.urls import reverse

    advisory = advisory_for(team, public_product, visibility=SecurityAdvisory.Visibility.PUBLIC)
    AdvisoryVulnerability.objects.create(advisory=advisory, cve_id="CVE-2026-30020")
    AdvisoryReference.objects.create(
        advisory=advisory, external_id="GHSA-6q48-6c7w-9gw2", url="https://github.com/advisories/GHSA-6q48-6c7w-9gw2"
    )
    AdvisoryReference.objects.create(advisory=advisory, external_id="CVE-2026-30021")
    AdvisoryReference.objects.create(advisory=advisory, external_id="DSA-5020-1", url="https://example.com/dsa-5020-1")

    content = client.get(
        reverse("core:advisory_details_public", kwargs={"workspace_key": team.key, "advisory_id": advisory.tracking_id})
    ).content.decode()

    assert 'href="https://insights.sbomify.com/CVE-2026-30020/"' in content
    assert 'href="https://insights.sbomify.com/GHSA-6q48-6c7w-9gw2/"' in content
    assert 'href="https://insights.sbomify.com/CVE-2026-30021/"' in content
    assert 'href="https://example.com/dsa-5020-1"' in content
    assert "github.com/advisories" not in content


def test_the_index_marks_a_missing_value_with_a_word_never_a_dash(team, public_product, client, sample_user):
    """Copy uses no em or en dash: the count reads "1 to 2 of 2", a missing score or version reads as a word.

    The advisory goes through the service, so its product row exists and lists no versions.
    """
    import html as html_lib

    from django.urls import reverse

    from sbomify.apps.security_advisories.services.advisories import create_advisory, publish_advisory

    created = create_advisory(team, sample_user, title="No score yet", severity="high", products=[public_product])
    assert created.ok, created.error
    assert publish_advisory(team, sample_user, created.value, visibility="public").ok
    notice = SecurityAdvisory.objects.create(
        team=team,
        title="Investigated a report",
        advisory_type=SecurityAdvisory.AdvisoryType.WORKSPACE_NOTICE,
    )
    publish(notice, visibility=SecurityAdvisory.Visibility.PUBLIC)

    content = client.get(reverse("core:workspace_advisories_public", kwargs={"workspace_key": team.key})).content
    page = re.sub(r"<(script|style)\b.*?</\1>", " ", content.decode(), flags=re.S)
    text = html_lib.unescape(re.sub(r"<[^>]+>", " ", page))

    assert "1 to 2 of 2" in " ".join(text.split())
    assert "No score" in text
    # Versions nobody stated are "Not specified": "None" under Affected means no version is affected.
    assert "Not specified" in text
    assert "\u2014" not in text
    assert "\u2013" not in text
