"""What the public controls endpoints show, and when they answer as if nothing were there."""

from __future__ import annotations

import pytest
from django.test import Client

from sbomify.apps.controls.models import ControlStatus
from sbomify.apps.core.models import Product
from sbomify.apps.core.utils import number_to_random_token
from sbomify.apps.teams.models import Workspace

pytestmark = pytest.mark.django_db

Status = ControlStatus.Status


@pytest.fixture
def team(sample_team_with_owner_member, sample_catalog, sample_controls):
    """A public workspace with one published framework. Its first control passes."""
    team = sample_team_with_owner_member.team
    Workspace.objects.filter(pk=team.pk).update(is_public=True)
    sample_catalog.is_published = True
    sample_catalog.save(update_fields=["is_published"])
    ControlStatus.objects.create(control=sample_controls[0], status=Status.COMPLIANT, notes="Internal note")
    return team


@pytest.fixture
def product(team):
    return Product.objects.create(team=team, name="Gateway", is_public=True)


def _get(*parts):
    return Client().get("/api/v1/controls/public/" + "".join(f"{part}/" for part in parts))


def test_a_product_summary_shows_only_what_passes_for_that_product(team, product, sample_controls):
    """The product's own answer wins over the workspace's, in both directions."""
    first, second, third = sample_controls
    ControlStatus.objects.create(control=first, product=product, status=Status.PARTIAL, notes="Gap in the gateway")
    ControlStatus.objects.create(control=second, product=product, status=Status.COMPLIANT, notes="Internal note")
    ControlStatus.objects.create(control=third, status=Status.COMPLIANT)

    response = _get(team.key, product.id)

    assert response.status_code == 200
    assert response.json() == {
        "catalog_name": "SOC 2 Type II",
        "catalog_version": "2024",
        "source_label": "Built-in",
        "is_synced": False,
        "is_monitored": False,
        "passing_count": 2,
        "categories": [
            {"name": "Security", "controls": [{"control_id": second.control_id, "title": second.title}]},
            {"name": "Availability", "controls": [{"control_id": third.control_id, "title": third.title}]},
        ],
    }
    # A framework taken down may be served for this long at most.
    assert response["Cache-Control"] == "public, max-age=60"


def test_a_product_with_nothing_passing_has_no_summary(team, product, sample_controls):
    ControlStatus.objects.create(control=sample_controls[0], product=product, status=Status.NOT_IMPLEMENTED)

    assert _get(team.key).status_code == 200
    assert _get(team.key, product.id).status_code == 404


def test_a_private_workspace_has_no_public_summary(team, product):
    assert [_get(team.key).status_code, _get(team.key, product.id).status_code] == [200, 200]
    Workspace.objects.filter(pk=team.pk).update(is_public=False)

    for response in (_get(team.key), _get(team.key, product.id)):
        assert (response.status_code, response.json()["detail"]) == (404, "Workspace not found")


def test_a_private_product_answers_like_one_that_does_not_exist(team, product):
    other = Workspace.objects.create(name="Another workspace", is_public=True)
    foreign = Product.objects.create(team=other, name="Foreign", is_public=True)
    Product.objects.filter(pk=product.pk).update(is_public=False)

    answers = [(r.status_code, r.json()) for r in (_get(team.key, pk) for pk in (product.id, foreign.id, "missing"))]

    assert answers[0][0] == 404
    assert answers[0][1]["detail"] == "Product not found"
    assert answers[1:] == [answers[0], answers[0]]


def test_a_key_of_no_workspace_is_not_found():
    for key in ("short", "not-a-workspace-key", number_to_random_token(2_000_000_000)):
        for response in (_get(key), _get(key, "product")):
            assert (response.status_code, response.json()["detail"]) == (404, "Workspace not found"), key
