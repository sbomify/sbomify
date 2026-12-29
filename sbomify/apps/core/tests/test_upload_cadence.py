"""Uploads have stopped when a shipped component goes far longer than its own cadence."""

from __future__ import annotations

from datetime import timedelta
from itertools import accumulate

import pytest
from django.utils import timezone

from sbomify.apps.core.models import Component, Product, Release, ReleaseArtifact
from sbomify.apps.core.services.upload_cadence import stalled_uploads
from sbomify.apps.sboms.models import SBOM
from sbomify.apps.teams.models import Member

pytestmark = pytest.mark.django_db


def _uploads(component: Component, days_ago: list[int], **fields: str) -> list[SBOM]:
    sboms = []
    for age in days_ago:
        fields = {"format": "cyclonedx", **fields}
        sbom = SBOM.objects.create(name="s", component=component, version=f"1.{age}", **fields)
        SBOM.objects.filter(pk=sbom.pk).update(created_at=timezone.now() - timedelta(days=age))
        sboms.append(sbom)
    return sboms


def _shipped(component: Component, sbom: SBOM, **release: object) -> Release:
    product = Product.objects.create(name=f"Product {component.name}", team=component.team)
    shipped = Release.objects.create(product=product, name="1.0", **release)
    ReleaseArtifact.objects.create(release=shipped, sbom=sbom)
    return shipped


@pytest.fixture
def component(sample_team_with_owner_member: Member) -> Component:
    return Component.objects.create(name="api", team=sample_team_with_owner_member.team)


def test_a_weekly_pipeline_quiet_for_two_months_has_stopped(component: Component) -> None:
    sboms = _uploads(component, [60, 67, 74, 81, 88])
    _shipped(component, sboms[0])

    assert stalled_uploads(component.id) == {"quiet_days": 60, "usual_days": 7}


def test_quiet_within_four_times_the_usual_gap_is_not_stopped(component: Component) -> None:
    sboms = _uploads(component, [28, 35, 42, 49])
    _shipped(component, sboms[0])

    assert stalled_uploads(component.id) is None


@pytest.mark.parametrize(
    ("gaps", "quiet", "stopped"),
    [
        # Releases in bursts: mostly a day apart, with a ten-day pause that was no fault.
        pytest.param([1, 10, 1, 2, 3, 3, 4, 1, 1, 1, 1], 7, False, id="burst-within-its-longest-pause"),
        pytest.param([1, 10, 1, 2, 3, 3, 4, 1, 1, 1, 1], 15, False, id="burst-a-little-past-it"),
        pytest.param([1, 10, 1, 2, 3, 3, 4, 1, 1, 1, 1], 16, True, id="burst-well-past-it"),
        # Weekends are the longest gap here, and must not hide a weekday pipeline that broke.
        pytest.param([1, 1, 1, 1, 3, 1, 1, 1, 1, 3, 1], 4, False, id="weekdays-over-a-long-weekend"),
        pytest.param([1, 1, 1, 1, 3, 1, 1, 1, 1, 3, 1], 5, True, id="weekdays-quiet-for-five-days"),
    ],
)
def test_the_longest_recent_pause_is_not_a_stop(
    component: Component, gaps: list[int], quiet: int, stopped: bool
) -> None:
    """The usual gap alone calls every pause between bursts a stop."""
    sboms = _uploads(component, list(accumulate(gaps, initial=quiet)))
    _shipped(component, sboms[0])

    assert stalled_uploads(component.id) == ({"quiet_days": quiet, "usual_days": 1} if stopped else None)


def test_three_upload_days_are_too_few_to_have_a_cadence(component: Component) -> None:
    sboms = _uploads(component, [300, 301, 302])
    _shipped(component, sboms[0])

    assert stalled_uploads(component.id) is None


def test_two_formats_from_one_build_are_one_upload_day(component: Component) -> None:
    """Otherwise the usual gap is zero and any quiet at all reads as stopped."""
    for age in (1, 8, 15, 22):
        _uploads(component, [age])
        _uploads(component, [age], format="spdx")
    _shipped(component, SBOM.objects.filter(component=component).first())

    assert stalled_uploads(component.id) is None


def test_a_component_no_tracked_release_ships_is_not_flagged(component: Component) -> None:
    """A component nobody ships has no pipeline to break."""
    sboms = _uploads(component, [60, 67, 74, 81, 88])
    assert stalled_uploads(component.id) is None

    _shipped(component, sboms[0], archived_at=timezone.now())
    assert stalled_uploads(component.id) is None


def test_vex_and_cbom_uploads_do_not_count(component: Component) -> None:
    sboms = _uploads(component, [60, 67, 74, 81, 88])
    _uploads(component, [1], bom_type=SBOM.BomType.VEX)
    _shipped(component, sboms[0])

    assert stalled_uploads(component.id) == {"quiet_days": 60, "usual_days": 7}


def test_members_see_it_and_the_public_api_does_not(
    component: Component, sample_team_with_owner_member: Member, sample_user
) -> None:
    from django.test import Client
    from django.urls import reverse

    from sbomify.apps.sboms.tests.test_views import setup_test_session

    sboms = _uploads(component, [60, 67, 74, 81, 88])
    _shipped(component, sboms[0])
    component.visibility = Component.Visibility.PUBLIC
    component.save(update_fields=["visibility"])
    client = Client()
    client.force_login(sample_user)
    setup_test_session(client, sample_team_with_owner_member.team, sample_user)

    page = client.get(reverse("core:component_details", kwargs={"component_id": component.id})).content.decode()
    assert "Uploads stopped" in page
    assert "No SBOM upload in 60 days. Uploads usually come 7 days apart. Check its CI pipeline." in page

    # The frozen contract keeps the key, and the anonymous read path says nothing about the pipeline.
    api = Client().get(f"/api/v1/components/{component.id}").json()
    assert api["freshness"] is None
    assert "quiet_days" not in str(api)
