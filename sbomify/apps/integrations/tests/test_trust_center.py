"""What a synced framework looks like on the public trust center."""

from __future__ import annotations

from datetime import timedelta

import pytest
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from sbomify.apps.controls.models import Control, ControlCatalog, ControlStatus
from sbomify.apps.integrations.models import Integration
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
    Control.objects.create(
        catalog=catalog, group="Security", control_id="CC1.2", title="Board oversight", sort_order=1
    )
    ControlStatus.objects.create(control=met, product=None, status=ControlStatus.Status.COMPLIANT)
    if source == ControlCatalog.Source.VANTA and synced:
        _completed_sync(team)
    return catalog


def _completed_sync(team, at=None) -> Integration:
    """A Vanta connection whose last run finished after the catalogs above were written."""
    integration, _ = Integration.objects.get_or_create(team=team, provider=Integration.Provider.VANTA)
    integration.last_sync_status = Integration.SyncStatus.OK
    integration.last_sync_at = at or timezone.now()
    integration.save()
    return integration


def _page(team) -> bytes:
    response = Client().get(reverse("core:workspace_public", kwargs={"workspace_key": team.key}))
    assert response.status_code == 200
    return response.content


class TestFrameworksSection:
    def test_a_workspace_with_no_frameworks_shows_no_section(self, public_team) -> None:
        """An empty section at the top of a trust center announces an absence."""
        assert b"Compliance frameworks" not in _page(public_team)

    def test_a_published_framework_shows_its_score(self, public_team) -> None:
        _framework(public_team, source=ControlCatalog.Source.VANTA)

        content = _page(public_team)

        assert b"Compliance frameworks" in content
        assert b"SOC 2 Type II" in content
        # One of two controls met.
        assert b"50%" in content

    def test_a_synced_framework_says_where_it_comes_from(self, public_team) -> None:
        _framework(public_team, source=ControlCatalog.Source.VANTA)

        assert b"Synced from Vanta" in _page(public_team)

    def test_a_hand_maintained_framework_claims_no_source(self, public_team) -> None:
        _framework(public_team, source=ControlCatalog.Source.BUILTIN)

        content = _page(public_team)

        assert b"SOC 2 Type II" in content
        assert b"Synced from" not in content

    def test_an_unpublished_framework_stays_off_the_page(self, public_team) -> None:
        _framework(public_team, source=ControlCatalog.Source.VANTA, is_published=False)

        assert b"Compliance frameworks" not in _page(public_team)

    def test_the_domain_breakdown_is_listed(self, public_team) -> None:
        _framework(public_team, source=ControlCatalog.Source.VANTA)

        assert b"Security" in _page(public_team)

    def test_a_fully_addressed_domain_is_marked(self, public_team) -> None:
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

        assert b"Fully addressed" in _page(public_team)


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
