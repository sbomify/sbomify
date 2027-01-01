"""The plan prices a sync stores. A price Stripe does not give never clears the one we have."""

from __future__ import annotations

from decimal import Decimal
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from sbomify.apps.billing import stripe_sync
from sbomify.apps.billing.models import BillingPlan
from sbomify.apps.billing.stripe_client import StripeError
from sbomify.apps.billing.stripe_sync import sync_plan_prices_from_stripe

pytestmark = pytest.mark.django_db


def _price(price_id, interval, amount, created=1):
    recurring = SimpleNamespace(interval=interval) if interval else None
    return SimpleNamespace(id=price_id, recurring=recurring, unit_amount=amount, created=created)


PRICES = [_price("price_m", "month", 2500), _price("price_y", "year", 25000)]


@pytest.fixture
def client(monkeypatch):
    """Stripe, mocked, with one product and its two prices."""
    client = MagicMock()
    client.list_products.return_value.data = [
        SimpleNamespace(id="prod_other", name="Other"),
        SimpleNamespace(id="prod_1", name="BUSINESS"),
    ]
    client.get_product.side_effect = lambda product_id: SimpleNamespace(id=product_id, name="Business")
    _sells(client, PRICES)
    monkeypatch.setattr(stripe_sync, "stripe_client", client)
    return client


def _sells(client, prices):
    client.list_prices.return_value.data = prices
    client.get_price.side_effect = {price.id: price for price in prices}.__getitem__


@pytest.fixture
def plan():
    """A plan with prices of its own and no ids of Stripe yet."""
    BillingPlan.objects.all().delete()
    return BillingPlan.objects.create(key="business", name="Business", monthly_price=10, annual_price=100)


def _linked(plan, **values):
    """``plan`` as a sync already linked it to Stripe."""
    ids = {"stripe_product_id": "prod_1", "stripe_price_monthly_id": "price_m", "stripe_price_annual_id": "price_y"}
    BillingPlan.objects.filter(pk=plan.pk).update(**ids | values)
    plan.refresh_from_db()


def _stored(plan):
    plan.refresh_from_db()
    return (
        plan.stripe_product_id,
        plan.stripe_price_monthly_id,
        plan.stripe_price_annual_id,
        plan.monthly_price,
        plan.annual_price,
    )


def test_a_plan_is_linked_to_the_product_of_its_name_and_takes_its_prices(client, plan):
    result = sync_plan_prices_from_stripe()

    assert result == {"synced": 1, "failed": 0, "skipped": 0, "errors": []}
    assert _stored(plan) == ("prod_1", "price_m", "price_y", Decimal("25.00"), Decimal("250.00"))
    assert plan.last_synced_at is not None


def test_the_oldest_price_of_each_interval_is_used(client, plan):
    """A later duplicate in Stripe does not change what a plan costs."""
    one_time = _price("price_once", None, 1, created=0)
    _sells(client, [_price("price_new", "month", 9900, created=5), one_time, *PRICES])

    sync_plan_prices_from_stripe()

    assert _stored(plan)[1:] == ("price_m", "price_y", Decimal("25.00"), Decimal("250.00"))


def test_a_stored_product_is_used_even_when_it_was_renamed(client, plan):
    BillingPlan.objects.filter(pk=plan.pk).update(stripe_product_id="prod_renamed")

    sync_plan_prices_from_stripe()

    assert _stored(plan)[0] == "prod_renamed"
    client.list_prices.assert_called_once_with(product="prod_renamed", active=True, limit=100)


def test_a_stored_product_stripe_no_longer_has_is_found_again_by_name(client, plan):
    BillingPlan.objects.filter(pk=plan.pk).update(stripe_product_id="prod_gone")
    client.get_product.side_effect = StripeError("No such product")

    sync_plan_prices_from_stripe()

    assert _stored(plan)[0] == "prod_1"


@pytest.mark.parametrize(
    ("sold", "expected"),
    [
        (PRICES[:1], ("prod_1", "price_m", None, Decimal("25.00"), Decimal("100.00"))),
        (PRICES[1:], ("prod_1", None, "price_y", Decimal("10.00"), Decimal("250.00"))),
    ],
    ids=["monthly only", "annual only"],
)
def test_a_plan_sold_for_one_interval_keeps_its_own_price_for_the_other(client, plan, sold, expected):
    _sells(client, sold)

    result = sync_plan_prices_from_stripe()

    assert (result["synced"], result["failed"]) == (1, 0)
    assert _stored(plan) == expected


def test_a_product_without_prices_leaves_the_plan_as_it_is_and_counts_as_skipped(client, plan):
    _sells(client, [])

    result = sync_plan_prices_from_stripe()

    assert (result["synced"], result["failed"], result["skipped"]) == (0, 0, 1)
    assert _stored(plan)[3:] == (Decimal("10.00"), Decimal("100.00"))


@pytest.mark.parametrize(
    "products",
    [
        [SimpleNamespace(data=[])],
        [SimpleNamespace(data=[SimpleNamespace(id="prod_2", name="Business Plus")])],
        StripeError("Could not connect"),
        RuntimeError("Broken answer"),
    ],
    ids=["no products", "another name", "stripe error", "other error"],
)
def test_a_plan_whose_product_cannot_be_found_is_a_failure_and_keeps_its_prices(client, plan, products):
    client.list_products.side_effect = products

    result = sync_plan_prices_from_stripe()

    assert (result["synced"], result["failed"]) == (0, 1)
    assert result["errors"] == ["Failed to find or create Stripe product/prices for plan business"]
    assert _stored(plan) == (None, None, None, Decimal("10.00"), Decimal("100.00"))


@pytest.mark.parametrize("linked", [True, False], ids=["linked plan", "new plan"])
def test_a_price_without_an_amount_keeps_the_stored_price(client, plan, linked):
    """Stripe has no single amount for a tiered price."""
    _sells(client, [_price("price_m", "month", None), _price("price_y", "year", None)])
    if linked:
        _linked(plan)

    result = sync_plan_prices_from_stripe()

    assert (result["synced"], result["errors"]) == (1, [])
    assert _stored(plan) == ("prod_1", "price_m", "price_y", Decimal("10.00"), Decimal("100.00"))


@pytest.mark.parametrize("linked", [True, False], ids=["linked plan", "new plan"])
def test_a_price_that_cannot_be_read_keeps_the_stored_price_and_is_reported(client, plan, linked):
    client.get_price.side_effect = StripeError("Could not connect")
    if linked:
        _linked(plan)

    result = sync_plan_prices_from_stripe()

    assert result["errors"] == [
        "Failed to fetch monthly price for plan business: Could not connect",
        "Failed to fetch annual price for plan business: Could not connect",
    ]
    assert _stored(plan) == ("prod_1", "price_m", "price_y", Decimal("10.00"), Decimal("100.00"))


def test_a_price_of_zero_is_a_price(client, plan):
    _linked(plan)
    _sells(client, [_price("price_m", "month", 0), _price("price_y", "year", 0)])

    sync_plan_prices_from_stripe()

    assert _stored(plan)[3:] == (Decimal("0.00"), Decimal("0.00"))


def test_only_the_plan_asked_for_is_synced(client, plan):
    other = BillingPlan.objects.create(key="starter", name="Starter", monthly_price=1, annual_price=10)
    _linked(plan)
    _linked(other)

    result = sync_plan_prices_from_stripe("starter")

    assert result["synced"] == 1
    assert _stored(other)[3:] == (Decimal("25.00"), Decimal("250.00"))
    assert _stored(plan)[3:] == (Decimal("10.00"), Decimal("100.00"))


def test_the_free_plan_is_left_out_and_one_broken_plan_does_not_stop_the_others(client, plan):
    free = BillingPlan.objects.create(key="community", name="Community")
    broken = BillingPlan.objects.create(key="aaa", name="Aaa", monthly_price=1, annual_price=10)
    _linked(plan)
    _linked(broken, stripe_price_monthly_id="price_broken")

    result = sync_plan_prices_from_stripe()

    assert (result["synced"], result["failed"]) == (1, 1)
    assert "plan aaa" in result["errors"][0]
    assert _stored(plan)[3:] == (Decimal("25.00"), Decimal("250.00"))
    assert _stored(broken)[3:] == (Decimal("1.00"), Decimal("10.00"))
    free.refresh_from_db()
    assert free.last_synced_at is None
