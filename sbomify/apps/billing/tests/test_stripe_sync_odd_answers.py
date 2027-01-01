"""What a subscription sync stores when Stripe, the cache or the stored row is not in the usual shape."""

from __future__ import annotations

import datetime
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from django.utils import timezone

from sbomify.apps.billing import stripe_sync
from sbomify.apps.billing.models import BillingPlan
from sbomify.apps.billing.stripe_cache import get_cached_subscription, set_cached_subscription
from sbomify.apps.billing.stripe_client import StripeError
from sbomify.apps.billing.stripe_sync import reconcile_missing_subscription, sync_subscription_from_stripe

pytestmark = pytest.mark.django_db

PERIOD_END = 1_900_000_000
PERIOD_END_ISO = "2030-03-17T17:46:40+00:00"


class StripeObject(dict):
    """A dict whose keys are attributes too, as in the Stripe library. ``items`` stays the dict method."""

    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError as error:
            raise AttributeError(name) from error


def _subscription(**values) -> StripeObject:
    defaults = {
        "id": "sub_1",
        "customer": "cus_1",
        "status": "active",
        "cancel_at_period_end": False,
        "cancel_at": None,
        "current_period_end": PERIOD_END,
    }
    return StripeObject(defaults | values)


def _items(interval):
    return {"data": [{"price": {"recurring": {"interval": interval}}}]}


@pytest.fixture
def client(monkeypatch):
    """Stripe, mocked. A test sets what it answers."""
    client = MagicMock()
    client.get_subscription.return_value = _subscription()
    client.list_invoices.return_value.data = []
    monkeypatch.setattr(stripe_sync, "stripe_client", client)
    # The cache module asks Stripe itself on a miss, through its own client.
    monkeypatch.setattr("sbomify.apps.billing.stripe_cache.stripe_client", client)
    return client


@pytest.fixture
def team(team_with_business_plan):
    team = team_with_business_plan
    _store(team)
    return team


def _store(team, **limits):
    team.billing_plan_limits = {
        "stripe_subscription_id": "sub_1",
        "stripe_customer_id": "cus_1",
        "subscription_status": "active",
        "cancel_at_period_end": False,
        "next_billing_date": PERIOD_END_ISO,
    } | limits
    team.save()


def _limits(team) -> dict:
    team.refresh_from_db()
    return team.billing_plan_limits


@pytest.mark.parametrize(
    ("items", "period"),
    [
        (_items("year"), "annual"),
        (_items("month"), "monthly"),
        ([{"price": {"recurring": {"interval": "year"}}}], "annual"),
        (_items("week"), "as stored"),
        ({"data": []}, "as stored"),
        ({"data": [{"price": None}]}, "as stored"),
        ({"data": [{"price": {"recurring": None}}]}, "as stored"),
        ({"data": 5}, "as stored"),
        ("nonsense", "as stored"),
    ],
    ids=[
        "year",
        "month",
        "a plain list",
        "another interval",
        "no items",
        "no price",
        "one-time price",
        "not a list",
        "not items",
    ],
)
def test_the_billing_period_follows_the_price_and_stays_when_stripe_does_not_say(team, client, items, period):
    _store(team, billing_period="as stored")
    client.get_subscription.return_value = _subscription(items=items)

    assert sync_subscription_from_stripe(team, force_refresh=True) is True

    assert _limits(team)["billing_period"] == period


def test_a_subscription_read_as_plain_attributes_gives_the_billing_period_too(team, client):
    price = SimpleNamespace(recurring=SimpleNamespace(interval="year"))
    items = SimpleNamespace(data=[SimpleNamespace(price=price, current_period_end=PERIOD_END)])
    client.get_subscription.return_value = SimpleNamespace(status="active", items=items)

    assert sync_subscription_from_stripe(team, force_refresh=True) is True

    assert _limits(team)["billing_period"] == "annual"


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        ({"cancel_at": 1_800_000_000, "cancel_at_period_end": True}, "2027-01-15T08:00:00+00:00"),
        ({"current_period_end": PERIOD_END + 1}, "2030-03-17T17:46:41+00:00"),
        (
            {
                "current_period_end": None,
                "items": {"data": [{"current_period_end": PERIOD_END + 60}, {"current_period_end": PERIOD_END + 2}]},
            },
            "2030-03-17T17:46:42+00:00",
        ),
    ],
    ids=["a scheduled cancel", "the period end", "the earliest item"],
)
def test_the_next_billing_date_is_the_next_day_something_happens(team, client, values, expected):
    client.get_subscription.return_value = _subscription(**values)

    sync_subscription_from_stripe(team, force_refresh=True)

    assert _limits(team)["next_billing_date"] == expected


def test_the_stored_billing_date_stays_when_stripe_gives_none(team, client):
    client.get_subscription.return_value = _subscription(current_period_end=None, status="past_due")

    assert sync_subscription_from_stripe(team, force_refresh=True) is True

    limits = _limits(team)
    assert (limits["subscription_status"], limits["next_billing_date"]) == ("past_due", PERIOD_END_ISO)


@pytest.mark.parametrize("status", ["active", "trialing"])
def test_a_payment_that_recovers_ends_the_grace_period(team, client, status):
    _store(team, subscription_status="past_due", payment_failed_at="2026-01-01T00:00:00+00:00")
    client.get_subscription.return_value = _subscription(status=status)

    assert sync_subscription_from_stripe(team, force_refresh=True) is True

    limits = _limits(team)
    assert limits["subscription_status"] == status
    assert "payment_failed_at" not in limits


def test_a_payment_that_fails_again_keeps_the_first_failure_date(team, client):
    _store(team, subscription_status="unpaid", payment_failed_at="2026-01-01T00:00:00+00:00")
    client.get_subscription.return_value = _subscription(status="past_due")

    sync_subscription_from_stripe(team, force_refresh=True)

    limits = _limits(team)
    assert (limits["subscription_status"], limits["payment_failed_at"]) == ("past_due", "2026-01-01T00:00:00+00:00")


def test_a_cancel_keeps_the_plan_the_customer_chose_to_move_to(team, client):
    _store(team, scheduled_downgrade_plan="starter")
    client.get_subscription.return_value = _subscription(cancel_at_period_end=True)

    sync_subscription_from_stripe(team, force_refresh=True)

    limits = _limits(team)
    assert (limits["cancel_at_period_end"], limits["scheduled_downgrade_plan"]) == (True, "starter")


@pytest.mark.parametrize("stored", [True, None])
def test_a_subscription_that_goes_on_has_no_cancel_flag_and_no_planned_downgrade(team, client, stored):
    _store(team, cancel_at_period_end=stored)

    sync_subscription_from_stripe(team, force_refresh=True)

    limits = _limits(team)
    assert limits["cancel_at_period_end"] is False
    assert "scheduled_downgrade_plan" not in limits


@pytest.mark.parametrize(
    ("age", "fetched"),
    [(datetime.timedelta(minutes=5), True), (datetime.timedelta(seconds=5), False)],
    ids=["old", "recent"],
)
def test_data_older_than_a_minute_is_fetched_again(team, client, age, fetched):
    """Otherwise a cancel made in the Stripe portal would show as active for as long as the cache lives."""
    _store(team, last_updated=(timezone.now() - age).isoformat())
    set_cached_subscription("sub_1", team.key, _subscription())
    client.get_subscription.return_value = _subscription(status="past_due")

    assert sync_subscription_from_stripe(team) is True

    assert _limits(team)["subscription_status"] == ("past_due" if fetched else "active")
    assert get_cached_subscription("sub_1", team.key)["status"] == ("past_due" if fetched else "active")
    # Counted last: reading an empty cache would have asked Stripe once more.
    assert client.get_subscription.call_count == (1 if fetched else 0)


def test_an_unreadable_last_sync_time_does_not_stop_the_sync(team, client):
    _store(team, last_updated="yesterday")
    client.get_subscription.return_value = _subscription(status="past_due")

    assert sync_subscription_from_stripe(team) is True

    assert _limits(team)["subscription_status"] == "past_due"


@pytest.mark.parametrize("force_refresh", [True, False])
def test_no_answer_from_stripe_is_a_failed_sync_and_changes_nothing(team, client, force_refresh):
    client.get_subscription.return_value = None
    before = _limits(team)

    assert sync_subscription_from_stripe(team, force_refresh=force_refresh) is False

    assert _limits(team) == before


def test_an_ended_subscription_moves_the_workspace_to_community_without_any_other_change(team, client):
    """The row already says canceled. Only the plan is still the paid one."""
    _store(team, subscription_status="canceled")
    client.get_subscription.return_value = _subscription(status="canceled")

    assert sync_subscription_from_stripe(team, force_refresh=True) is True

    team.refresh_from_db()
    assert team.billing_plan == BillingPlan.KEY_COMMUNITY


def test_a_missing_customer_is_filled_in_from_the_subscription(team, client):
    _store(team, stripe_customer_id=None)
    client.get_subscription.return_value = _subscription(status="past_due", customer="cus_found")

    assert sync_subscription_from_stripe(team, force_refresh=True) is True

    limits = _limits(team)
    assert (limits["stripe_customer_id"], limits["stripe_subscription_id"]) == ("cus_found", "sub_1")


def test_one_failed_read_is_tried_again_and_its_answer_cached(team, client):
    client.get_subscription.side_effect = [StripeError("Timeout"), _subscription(status="past_due")]

    assert sync_subscription_from_stripe(team) is True

    assert _limits(team)["subscription_status"] == "past_due"
    assert get_cached_subscription("sub_1", team.key)["status"] == "past_due"


def test_an_outage_is_not_cached(team, client):
    """The next sync after an outage asks Stripe again and stores its answer."""
    client.get_subscription.side_effect = StripeError("Could not connect to payment provider.")
    assert sync_subscription_from_stripe(team) is False

    client.get_subscription.side_effect = None
    client.get_subscription.return_value = _subscription(status="past_due")
    assert sync_subscription_from_stripe(team) is True
    assert _limits(team)["subscription_status"] == "past_due"


@pytest.mark.parametrize("stored", [None, {}, {"subscription_status": "active"}])
def test_nothing_is_settled_without_a_subscription_to_settle(team, stored):
    team.billing_plan_limits = stored
    team.save()

    assert reconcile_missing_subscription(team, None) is False
    assert reconcile_missing_subscription(team, "") is False

    assert _limits(team) == stored
