"""The public list of a product's releases comes in pages that together show every release."""

from __future__ import annotations

import re
from datetime import timedelta

import pytest
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from sbomify.apps.core.models import Product, Release

pytestmark = pytest.mark.django_db

PER_PAGE = 50
RELEASES = 2 * PER_PAGE + 5


@pytest.fixture
def product(team_with_business_plan) -> Product:
    product = Product.objects.create(name="Product", team=team_with_business_plan, is_public=True)
    Release.get_or_create_latest_release(product)
    now = timezone.now()
    Release.objects.bulk_create(
        Release(product=product, name=f"rel-{i:03d}", released_at=now - timedelta(days=i))
        for i in range(RELEASES)
    )
    return product


def _get(product: Product, query: str = ""):
    return Client().get(reverse("core:product_releases_public", args=[product.id]) + query)


def _names(response) -> list[str]:
    """The releases on a page, in the order it shows them."""
    return list(dict.fromkeys(re.findall(r"rel-\d{3}", response.content.decode())))


def test_a_page_holds_so_many_releases_and_the_pages_hold_them_all(product):
    pages = [_get(product, f"?page={page}") for page in (1, 2, 3)]

    assert [response.status_code for response in pages] == [200, 200, 200]
    assert [len(_names(response)) for response in pages] == [PER_PAGE, PER_PAGE, 5]
    assert sum((_names(response) for response in pages), []) == [f"rel-{i:03d}" for i in range(RELEASES)]


def test_the_first_page_counts_every_release_and_links_to_the_others(product):
    content = _get(product).content.decode()

    assert "<c-" not in content
    assert re.search(rf"\b{RELEASES}\b", content)
    assert "?page=2" in content and "?page=3" in content


@pytest.mark.parametrize(
    ("asked", "shown", "number"),
    [("?page=99", "rel-100", 3), ("?page=0", "rel-000", 1), ("?page=-1", "rel-000", 1), ("?page=x", "rel-000", 1)],
)
def test_a_page_that_is_not_there_shows_the_nearest(product, asked, shown, number):
    response = _get(product, asked)

    assert response.status_code == 200
    assert _names(response)[0] == shown
    assert response.context["page_obj"].number == number


def test_the_latest_download_release_is_not_among_them(product):
    released = [release["name"] for page in (1, 2, 3) for release in _get(product, f"?page={page}").context["releases"]]

    assert len(released) == RELEASES
    assert "latest" not in released


def test_a_short_list_has_no_pager(product):
    Release.objects.filter(product=product, name__gt="rel-004", is_latest=False).delete()

    content = _get(product).content.decode()

    assert "page=2" not in content
    assert "Releases pagination" not in content


def test_the_move_to_a_custom_domain_keeps_the_page(product):
    team = product.team
    team.custom_domain = "trust.example.com"
    team.custom_domain_validated = True
    team.is_public = True
    team.save()

    response = _get(product, "?page=2")

    assert response.status_code == 302
    assert response["Location"].startswith("https://trust.example.com/") or response["Location"].startswith(
        "http://trust.example.com/"
    )
    assert response["Location"].endswith("?page=2")
