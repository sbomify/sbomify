"""What a synced framework looks like on the public trust center."""

from __future__ import annotations

import re
from datetime import timedelta

import pytest
from django.test import Client
from django.urls import reverse
from django.utils import timezone
from django.utils.html import strip_tags

from sbomify.apps.controls.models import Control, ControlCatalog, ControlStatus
from sbomify.apps.integrations.models import Integration
from sbomify.apps.integrations.tasks import SYNC_INTERVAL, SYNC_SLACK
from sbomify.apps.teams.fixtures import sample_team_with_owner_member  # noqa: F401

pytestmark = pytest.mark.django_db


@pytest.fixture
def public_team(sample_team_with_owner_member):  # noqa: F811
    team = sample_team_with_owner_member.team
    team.is_public = True
    team.save()
    return team


def _framework(team, *, source: str, is_published: bool = True, synced: bool = True) -> ControlCatalog:
    catalog = ControlCatalog.objects.create(
        team=team,
        name="SOC 2 Type II",
        version="" if source == ControlCatalog.Source.VANTA else "2024",
        source=source,
        external_id="fw_soc2" if source == ControlCatalog.Source.VANTA else "",
        is_active=True,
        is_published=is_published,
    )
    met = Control.objects.create(
        catalog=catalog, group="Security", control_id="CC1.1", title="Control environment", sort_order=0
    )
    Control.objects.create(catalog=catalog, group="Security", control_id="CC1.2", title="Board oversight", sort_order=1)
    ControlStatus.objects.create(control=met, product=None, status=ControlStatus.Status.COMPLIANT)
    if source == ControlCatalog.Source.VANTA and synced:
        _completed_sync(team)
    return catalog


def _completed_sync(team, at=None) -> Integration:
    """A Vanta connection whose last run finished after the catalogs above were written."""
    integration, _ = Integration.objects.get_or_create(team=team, provider=Integration.Provider.VANTA)
    integration.last_sync_status = Integration.SyncStatus.OK
    integration.last_sync_at = at or timezone.now()
    integration.last_sync_summary = {
        "refreshed_catalog_ids": list(
            ControlCatalog.objects.filter(team=team, source=ControlCatalog.Source.VANTA).values_list("id", flat=True)
        )
    }
    integration.save()
    return integration


def _page(team) -> bytes:
    response = Client().get(reverse("core:workspace_public", kwargs={"workspace_key": team.key}))
    assert response.status_code == 200
    return b" ".join(response.content.split())


class TestFrameworksSection:
    def test_a_workspace_with_no_frameworks_shows_no_section(self, public_team) -> None:
        """An empty section at the top of a trust center announces an absence."""
        assert b"Compliance frameworks" not in _page(public_team)

    @pytest.mark.parametrize(
        "source", [ControlCatalog.Source.VANTA, ControlCatalog.Source.BUILTIN, ControlCatalog.Source.CUSTOM]
    )
    def test_a_published_framework_shows_only_passing_controls(self, public_team, source) -> None:
        _framework(public_team, source=source)

        content = _page(public_team)

        assert b"Compliance frameworks" in content
        assert b"SOC 2 Type II" in content
        assert b"Control environment" in content
        assert b"Board oversight" not in content
        section = content.split(b'id="frameworks"', 1)[1].split(b"</section>", 1)[0]
        assert "%" not in strip_tags(section.decode())
        assert b"Addressed" not in section
        assert b"of 2" not in section

    def test_a_synced_framework_says_where_it_comes_from(self, public_team) -> None:
        _framework(public_team, source=ControlCatalog.Source.VANTA)

        assert b"Monitored via Vanta" in _page(public_team)

    def test_a_hand_maintained_framework_claims_no_source(self, public_team) -> None:
        _framework(public_team, source=ControlCatalog.Source.BUILTIN)

        content = _page(public_team)

        assert b"SOC 2 Type II" in content
        assert b"Monitored via" not in content

    def test_an_unpublished_framework_stays_off_the_page(self, public_team) -> None:
        _framework(public_team, source=ControlCatalog.Source.VANTA, is_published=False)

        assert b"Compliance frameworks" not in _page(public_team)

    def test_the_domain_breakdown_is_listed(self, public_team) -> None:
        _framework(public_team, source=ControlCatalog.Source.VANTA)

        assert b"Security" in _page(public_team)

    def test_a_passing_control_is_listed_without_claiming_certification(self, public_team) -> None:
        catalog = ControlCatalog.objects.create(
            team=public_team,
            name="ISO 27001",
            version="",
            source=ControlCatalog.Source.VANTA,
            external_id="fw_iso",
            is_active=True,
            is_published=True,
        )
        control = Control.objects.create(
            catalog=catalog, group="People Controls", control_id="A.6.1", title="Screening", sort_order=0
        )
        ControlStatus.objects.create(control=control, product=None, status=ControlStatus.Status.COMPLIANT)
        _completed_sync(public_team)

        content = _page(public_team)
        assert b"Screening" in content
        assert b"Fully addressed" not in content

    @pytest.mark.parametrize(
        "status",
        [
            ControlStatus.Status.PARTIAL,
            ControlStatus.Status.NOT_IMPLEMENTED,
            ControlStatus.Status.NOT_APPLICABLE,
        ],
    )
    def test_non_passing_controls_and_their_empty_categories_are_omitted(self, public_team, status) -> None:
        catalog = _framework(public_team, source=ControlCatalog.Source.VANTA)
        control = Control.objects.create(
            catalog=catalog, group="Private category", control_id="PRIVATE", title="Private control", sort_order=2
        )
        ControlStatus.objects.create(control=control, product=None, status=status)

        content = _page(public_team)

        assert b"Control environment" in content
        assert b"Private category" not in content
        assert b"Private control" not in content
        assert b"PRIVATE" not in content

    def test_frameworks_with_no_passing_controls_are_omitted(self, public_team) -> None:
        catalog = _framework(public_team, source=ControlCatalog.Source.VANTA)
        ControlStatus.objects.filter(control__catalog=catalog).delete()

        content = _page(public_team)

        assert b"Compliance frameworks" not in content
        assert b"SOC 2 Type II" not in content

    def test_category_names_are_readable(self, public_team) -> None:
        catalog = _framework(public_team, source=ControlCatalog.Source.VANTA)
        catalog.controls.update(group="IDENTIFICATION_&_AUTHENTICATION")

        content = _page(public_team)

        assert b"Identification &amp; authentication" in content
        assert b"IDENTIFICATION_" not in content


class TestTrackingIsNotPublishing:
    """The section that never existed must not publish what was already there.

    Every workspace that activated a framework internally has a catalogue with
    is_active=True and has never had it rendered anywhere public, because
    nothing rendered it. Turning the section on must not turn their compliance
    score into a public page on deploy.
    """

    def test_an_internally_tracked_framework_stays_off_the_page(self, public_team) -> None:
        catalog = _framework(public_team, source=ControlCatalog.Source.BUILTIN, is_published=False)

        assert catalog.is_active is True
        assert b"Compliance frameworks" not in _page(public_team)

    def test_publishing_it_puts_it_on(self, public_team) -> None:
        catalog = _framework(public_team, source=ControlCatalog.Source.BUILTIN, is_published=False)

        catalog.is_published = True
        catalog.save(update_fields=["is_published"])

        assert b"Compliance frameworks" in _page(public_team)


@pytest.mark.parametrize("version", ["v1", "v2"])
@pytest.mark.parametrize("product_view", [False, True])
def test_public_json_uses_the_same_passing_only_projection(public_team, version, product_view) -> None:
    from sbomify.apps.core.models import Product

    catalog = _framework(public_team, source=ControlCatalog.Source.VANTA)
    hidden = Control.objects.create(catalog=catalog, group="Hidden group", control_id="HIDDEN", title="Hidden partial")
    ControlStatus.objects.create(
        control=hidden, product=None, status=ControlStatus.Status.PARTIAL, notes="Private note"
    )
    suffix = ""
    if product_view:
        product = Product.objects.create(team=public_team, name="Public product", is_public=True)
        suffix = f"{product.id}/"
    response = Client().get(f"/api/{version}/controls/public/{public_team.key}/{suffix}")
    assert response.status_code == 200
    data = response.json()
    assert data["passing_count"] == 1
    assert data["source_label"] == "Vanta"
    assert data["is_synced"] is True
    assert data["is_monitored"] is True
    assert data["categories"] == [
        {"name": "Security", "controls": [{"control_id": "CC1.1", "title": "Control environment"}]}
    ]
    assert set(data) == {
        "catalog_name",
        "catalog_version",
        "source_label",
        "is_synced",
        "is_monitored",
        "passing_count",
        "categories",
    }
    assert "Private note" not in response.content.decode()
    assert response["Cache-Control"] == "public, max-age=60"

    # The first eight characters of a key are random, the rest encode its number.
    other_key = f"AAAAAAAA{public_team.key[8:]}"
    assert Client().get(f"/api/{version}/controls/public/{other_key}/{suffix}").status_code == 404


@pytest.mark.parametrize(
    "status,sync_status,age,expected",
    [
        ("connected", "ok", timedelta(hours=1), True),
        ("connected", "ok", SYNC_INTERVAL + SYNC_SLACK - timedelta(minutes=1), True),
        ("connected", "ok", SYNC_INTERVAL + SYNC_SLACK + timedelta(seconds=1), False),
        ("connected", "failed", timedelta(hours=1), False),
        ("connected", "running", timedelta(hours=1), False),
        ("revoked", "ok", timedelta(hours=1), False),
        ("connected", "never", None, False),
        ("connected", "ok", timedelta(hours=-1), False),
    ],
)
def test_monitoring_claim_requires_a_live_recent_success(public_team, status, sync_status, age, expected) -> None:
    catalog = _framework(public_team, source=ControlCatalog.Source.VANTA)
    ControlCatalog.objects.filter(pk=catalog.pk).update(created_at=timezone.now() - timedelta(days=2))
    Integration.objects.filter(team=public_team, provider="vanta").update(
        status=status,
        last_sync_status=sync_status,
        last_sync_at=timezone.now() - age if age is not None else None,
    )
    content = _page(public_team)
    if age is None:
        assert b"SOC 2 Type II" not in content
        assert Client().get(f"/api/v2/controls/public/{public_team.key}/").status_code == 404
        return
    assert (b"Monitored via Vanta" in content) is expected
    assert b"SOC 2 Type II" in content
    if not expected:
        assert b"Synced from Vanta" in content
    response = Client().get(f"/api/v2/controls/public/{public_team.key}/")
    assert response.json()["is_monitored"] is expected


@pytest.mark.parametrize(("own_status", "monitored"), [("compliant", False), ("partial", True), (None, True)])
def test_a_product_status_set_by_hand_is_not_shown_as_monitored(public_team, own_status, monitored) -> None:
    from sbomify.apps.core.models import Product

    catalog = _framework(public_team, source=ControlCatalog.Source.VANTA)
    product = Product.objects.create(team=public_team, name="Router", is_public=True)
    if own_status:
        ControlStatus.objects.create(
            control=catalog.controls.get(control_id="CC1.2"), product=product, status=own_status
        )

    data = Client().get(f"/api/v2/controls/public/{public_team.key}/{product.id}/").json()
    page = Client().get(reverse("core:product_details_public", kwargs={"product_id": product.id})).content

    assert data["is_monitored"] is monitored
    assert (b"Monitored via" in page) is monitored
    # The workspace's own statuses still come from the sync.
    assert b"Monitored via Vanta" in _page(public_team)


class TestOnlyACompletedSyncIsPublic:
    """A sync writes one framework at a time, so the page waits for the run to finish."""

    def test_a_framework_still_in_its_first_sync_stays_off_the_page(self, public_team) -> None:
        _framework(public_team, source=ControlCatalog.Source.VANTA, synced=False)
        Integration.objects.create(
            team=public_team, provider=Integration.Provider.VANTA, last_sync_status=Integration.SyncStatus.RUNNING
        )

        assert b"SOC 2 Type II" not in _page(public_team)

    def test_it_appears_once_the_run_that_wrote_it_finishes(self, public_team) -> None:
        _framework(public_team, source=ControlCatalog.Source.VANTA)

        assert b"SOC 2 Type II" in _page(public_team)

    def test_a_framework_added_during_a_later_sync_waits_for_that_sync(self, public_team) -> None:
        """The frameworks a completed run wrote stay up; one it had not reached yet does not jump in."""
        _completed_sync(public_team, at=timezone.now() - timedelta(hours=6))
        _framework(public_team, source=ControlCatalog.Source.VANTA, synced=False)

        assert b"SOC 2 Type II" not in _page(public_team)

    def test_a_hand_maintained_framework_needs_no_sync(self, public_team) -> None:
        _framework(public_team, source=ControlCatalog.Source.BUILTIN)

        assert b"SOC 2 Type II" in _page(public_team)

    def test_a_legacy_success_without_refresh_evidence_makes_no_monitoring_claim(self, public_team) -> None:
        _framework(public_team, source=ControlCatalog.Source.VANTA)
        Integration.objects.filter(team=public_team).update(last_sync_summary={})

        content = _page(public_team)

        assert b"Control environment" in content
        assert b"Synced from Vanta" in content
        assert b"Monitored via" not in content


class TestTheFrameworksListStaysCompact:
    """A real account is three frameworks and a few hundred controls; the section must still scan."""

    def _section(self, team) -> str:
        content = _page(team).decode()
        return content.split('id="frameworks"', 1)[1].split("</section>", 1)[0]

    def test_frameworks_are_tabs_and_only_the_first_panel_shows_at_first(self, public_team) -> None:
        """A second framework is one click away, not a collapsed row below the first."""
        _framework(public_team, source=ControlCatalog.Source.VANTA)
        second = _framework(public_team, source=ControlCatalog.Source.BUILTIN)
        second.name = "ISO 27001"
        second.save()

        section = self._section(public_team)

        assert 'role="tablist"' in section
        assert section.count('role="tab"') == 2
        assert section.count('role="tabpanel"') == 2
        panels = section.split('role="tabpanel"')[1:]
        assert "x-cloak" not in panels[0].split(">", 1)[0]
        assert "x-cloak" in panels[1].split(">", 1)[0]

    def test_the_tab_strip_scrolls_and_panels_take_focus(self, public_team) -> None:
        """Later tabs stay reachable on a phone, and Tab lands in the chosen framework."""
        _framework(public_team, source=ControlCatalog.Source.VANTA)

        section = self._section(public_team)

        strip = section.split('role="tablist"', 1)[0].rsplit("<div", 1)[1]
        assert "overflow-x-auto" in strip
        panel = section.split('role="tabpanel"', 1)[1].split(">", 1)[0]
        assert 'tabindex="0"' in panel
        # The card minimum never exceeds the column, so a 320px screen gets one fitting column.
        assert "minmax(min(17rem,100%),1fr)" in section

    def test_category_names_are_headings_and_counts_are_labelled(self, public_team) -> None:
        _framework(public_team, source=ControlCatalog.Source.VANTA)

        section = " ".join(self._section(public_team).split())

        assert re.search(r"<h3[^>]*> Security </h3>", section)
        assert "1 passing" in strip_tags(section)

    def test_a_category_shows_three_controls_and_folds_the_rest(self, public_team) -> None:
        catalog = _framework(public_team, source=ControlCatalog.Source.BUILTIN)
        for index in range(2, 7):
            control = Control.objects.create(
                catalog=catalog, group="Security", control_id=f"CC2.{index}", title=f"Passing {index}", sort_order=index
            )
            ControlStatus.objects.create(control=control, product=None, status=ControlStatus.Status.COMPLIANT)

        section = self._section(public_team)

        preview, folded = section.split('class="group/more"', 1)
        assert "Control environment" in preview
        assert "Passing 3" in preview
        assert "Passing 4" not in preview
        assert "Show 3 more" in folded
        assert "Passing 6" in folded

    def test_a_monitored_framework_says_when_it_was_last_verified(self, public_team) -> None:
        catalog = _framework(public_team, source=ControlCatalog.Source.VANTA)
        Integration.objects.filter(team=public_team).update(
            status=Integration.Status.CONNECTED,
            last_sync_summary={"refreshed_catalog_ids": [catalog.id]},
            last_sync_at=timezone.now(),
        )

        section = self._section(public_team)

        assert "Monitored via Vanta" in section
        assert f"Verified {timezone.now():%-d %b %Y}" in section

    def test_it_counts_only_the_passing_controls(self, public_team) -> None:
        """The count is of completed controls, so it cannot say how many are left."""
        _framework(public_team, source=ControlCatalog.Source.VANTA)

        text = " ".join(strip_tags(self._section(public_team)).split())

        assert "1 control passing" in text
        assert "of 2" not in text
        assert "1 Control passing" in " ".join(strip_tags(_page(public_team).decode()).split())
