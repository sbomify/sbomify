"""The component card shows its newest artifacts without reading the component's history."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from django.db.models import Q
from django.db.models.signals import post_init
from django.test import Client
from django.urls import reverse

from sbomify.apps.core.models import Component
from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.sboms.models import SBOM
from sbomify.apps.sboms.services import sboms_table
from sbomify.apps.sboms.services.version_rows import VERSION_LIMIT

pytestmark = pytest.mark.django_db

START = datetime(2026, 1, 1, tzinfo=timezone.utc)
KINDS = (("cyclonedx", "sbom"), ("spdx", "sbom"), ("cyclonedx", "vex"))


@pytest.fixture
def component(team_with_business_plan) -> Component:
    component = Component.objects.create(
        name="Library", team=team_with_business_plan, visibility=Component.Visibility.PUBLIC
    )
    _add_versions(component, 0, VERSION_LIMIT + 1)
    return component


def _add(component: Component, version: str, day: float, fmt: str = "cyclonedx", bom_type: str = "sbom") -> SBOM:
    sbom = SBOM.objects.create(
        name=f"{fmt}-{bom_type}", version=version, format=fmt, format_version="1.6", bom_type=bom_type, component=component
    )  # fmt: skip
    SBOM.objects.filter(pk=sbom.pk).update(created_at=START + timedelta(days=day))
    return sbom


def _add_versions(component: Component, start: int, stop: int) -> None:
    for i in range(start, stop):
        for n, (fmt, bom_type) in enumerate(KINDS):
            _add(component, f"{i}.0", i + n / 10, fmt, bom_type)


def _card(component: Component, view: str, query: str = ""):
    client = Client()
    setup_authenticated_client_session(client, component.team, component.team.members.first())
    response = client.get(reverse(f"sboms:{view}", args=[component.id]) + query, HTTP_HX_REQUEST="true")
    assert response.status_code == 200
    return response


@pytest.mark.parametrize("view", ["sboms_table", "sboms_table_public"])
def test_a_longer_history_reads_no_more_rows_for_the_card(component, view):
    def rows_read() -> int:
        read = []

        def count(sender, **kwargs):
            read.append(sender)

        post_init.connect(count, sender=SBOM)
        try:
            _card(component, view)
        finally:
            post_init.disconnect(count, sender=SBOM)
        return len(read)

    before = rows_read()
    _add_versions(component, VERSION_LIMIT + 1, 30)

    assert rows_read() <= before


@pytest.mark.parametrize("is_public_view", [True, False])
def test_the_card_is_the_one_made_from_the_whole_history(component, is_public_view, rf, sample_user, monkeypatch):
    _add_versions(component, VERSION_LIMIT + 1, 12)
    # An old version uploaded to again is recent, and brings all its files with it.
    _add(component, "2.0", 40, "spdx", "cbom")
    # One version with far more files than the others.
    for i in range(20):
        _add(component, "9.0", 20 + i / 100, "cyclonedx", "vex")
    _add(component, "", 50)
    request = rf.get("/")
    request.user = sample_user
    request.session = {}

    card = sboms_table.build_sboms_table_context(request, component.id, is_public_view).value
    monkeypatch.setattr(sboms_table, "_card_rows", lambda *args: Q())
    from_everything = sboms_table.build_sboms_table_context(request, component.id, is_public_view).value

    shown = ("sboms", "versions", "total_artifact_count")
    assert {key: card.get(key) for key in shown} == {key: from_everything.get(key) for key in shown}
    assert card["total_artifact_count"] == SBOM.objects.filter(component=component).count()


def test_artifacts_of_one_moment_are_all_read(component):
    twins = {_add(component, "7.0", 60).pk, _add(component, "8.0", 60).pk}
    versions = {_add(component, f"tie-{i}", 70).pk for i in range(VERSION_LIMIT + 3)}

    def rows(is_public_view: bool) -> set[str]:
        return set(
            SBOM.objects.filter(component=component)
            .filter(sboms_table._card_rows(component.id, is_public_view))
            .values_list("pk", flat=True)
        )

    assert versions <= rows(is_public_view=True)
    assert versions <= rows(is_public_view=False)
    SBOM.objects.filter(pk__in=versions).delete()
    assert twins <= rows(is_public_view=True)


@pytest.mark.parametrize("view", ["sboms_table", "sboms_table_public"])
def test_view_all_still_lists_every_artifact(component, view):
    _add_versions(component, VERSION_LIMIT + 1, 12)

    listed = _card(component, view, "?full=1").context["sboms"]

    assert {row["sbom"]["id"] for row in listed} == set(SBOM.objects.values_list("id", flat=True))


@pytest.mark.parametrize("view", ["sboms_table", "sboms_table_public"])
def test_a_component_without_artifacts_has_an_empty_card(team_with_business_plan, view):
    empty = Component.objects.create(name="Empty", team=team_with_business_plan, visibility=Component.Visibility.PUBLIC)

    context = _card(empty, view).context

    assert (list(context["sboms"]), context["total_artifact_count"]) == ([], 0)
