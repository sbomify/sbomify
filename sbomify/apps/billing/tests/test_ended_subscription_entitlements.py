"""A paid subscription that ends puts the workspace on Community.

Every path that learns a subscription has ended moves the workspace to Community
limits and publishes its components: the deleted webhook with or without a
scheduled cancel, an updated webhook carrying an ended status, the Stripe sync,
the missing-subscription reconcile and the stale-trial sweep. Only ``canceled``
and ``incomplete_expired`` count as ended. An ``unpaid`` or ``paused``
subscription can return to ``active``, and publishing cannot be taken back, so
those leave the plan and private resources alone. Enterprise workspaces are set
by hand and keep their plan.
"""

from __future__ import annotations

import contextlib
from datetime import timedelta
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
import stripe
from django.utils import timezone

from sbomify.apps.billing import billing_processing, stripe_sync
from sbomify.apps.billing.billing_helpers import downgrade_ended_subscription
from sbomify.apps.billing.billing_processing import BillingRetryableError
from sbomify.apps.billing.models import BillingPlan
from sbomify.apps.billing.stripe_client import StripeError
from sbomify.apps.sboms.models import Component, Product
from sbomify.apps.teams.models import Invitation, Workspace

ENDED_STATUSES = ["canceled", "incomplete_expired"]
RECOVERABLE_STATUSES = ["unpaid", "paused"]

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def _no_side_channels(mocker):
    mocker.patch("sbomify.apps.billing.billing_processing.notify_billing_managers")
    mocker.patch("sbomify.apps.billing.billing_processing.stripe_client")
    mocker.patch("sbomify.apps.core.posthog_service.capture")
    mocker.patch("sbomify.apps.core.posthog_service.group_identify")


@pytest.fixture
def paid_workspace(ensure_billing_plans, team_with_business_plan) -> Workspace:
    team = team_with_business_plan
    Component.objects.create(name="private-component", team=team, visibility=Component.Visibility.PRIVATE)
    return team


def _subscription(status: str, *, sub_id: str = "sub_test123", customer: str = "cus_test123") -> MagicMock:
    business = BillingPlan.objects.get(key="business")
    subscription = MagicMock()
    subscription.id = sub_id
    subscription.customer = customer
    subscription.status = status
    subscription.cancel_at_period_end = False
    subscription.cancel_at = None
    subscription.trial_end = None
    subscription.current_period_end = int(timezone.now().timestamp()) + 86400
    subscription.metadata = {"plan_key": "business"}
    subscription.items.data = [MagicMock(price=MagicMock(id=business.stripe_price_monthly_id))]
    return subscription


def _sync_from_stripe(team: Workspace, status: str) -> None:
    # A real StripeObject: the sync caches what it fetched, and a MagicMock does not pickle.
    subscription = stripe.Subscription.construct_from(
        {
            "id": "sub_test123",
            "customer": "cus_test123",
            "status": status,
            "cancel_at_period_end": False,
            "cancel_at": None,
            "current_period_end": int(timezone.now().timestamp()),
            "items": {"data": [{"price": {"id": "price_x", "recurring": {"interval": "month"}}}]},
        },
        "sk_test",
    )
    with patch.object(stripe_sync.stripe_client, "get_subscription", return_value=subscription):
        assert stripe_sync.sync_subscription_from_stripe(team, force_refresh=True)


def _event(event_id: str) -> MagicMock:
    event = MagicMock()
    event.id = event_id
    return event


def _assert_on_community(team: Workspace) -> None:
    team.refresh_from_db()
    community = BillingPlan.objects.get(key="community")
    assert team.billing_plan == "community"
    assert team.billing_plan_limits["max_products"] == community.max_products
    assert team.billing_plan_limits["max_components"] == community.max_components
    assert not team.can_be_private()
    assert not Component.objects.filter(team=team).exclude(visibility=Component.Visibility.PUBLIC).exists()


def _assert_still_on_the_paid_plan(team: Workspace, product: Product) -> None:
    team.refresh_from_db()
    product.refresh_from_db()
    assert team.billing_plan == "business"
    assert Component.objects.filter(team=team, visibility=Component.Visibility.PRIVATE).exists()
    assert not product.is_public


def test_deleted_subscription_without_a_scheduled_cancel_moves_to_community(paid_workspace):
    billing_processing.handle_subscription_deleted(_subscription("canceled"), event=_event("evt_deleted"))

    _assert_on_community(paid_workspace)
    assert paid_workspace.billing_plan_limits["subscription_status"] == "canceled"


def test_deleted_subscription_over_the_community_limits_still_moves_to_community(paid_workspace):
    community = BillingPlan.objects.get(key="community")
    for index in range(community.max_products + 1):
        Product.objects.create(name=f"product-{index}", team=paid_workspace)
    limits = paid_workspace.billing_plan_limits
    limits.update({"cancel_at_period_end": True, "scheduled_downgrade_plan": "community"})
    Workspace.objects.filter(pk=paid_workspace.pk).update(billing_plan_limits=limits)

    billing_processing.handle_subscription_deleted(_subscription("canceled"), event=_event("evt_deleted"))

    _assert_on_community(paid_workspace)
    assert paid_workspace.billing_plan_limits["downgrade_exceeded"] is True


def test_deleted_subscription_over_the_community_seats_flags_the_downgrade(paid_workspace):
    """Seats are a quota the plan page guards, so finishing the downgrade counts them too."""
    BillingPlan.objects.filter(key="community").update(max_users=1)
    Invitation.objects.create(team=paid_workspace, email="ada@example.com", role="member")
    limits = paid_workspace.billing_plan_limits
    limits.update({"cancel_at_period_end": True, "scheduled_downgrade_plan": "community"})
    Workspace.objects.filter(pk=paid_workspace.pk).update(billing_plan_limits=limits)

    billing_processing.handle_subscription_deleted(_subscription("canceled"), event=_event("evt_deleted"))

    _assert_on_community(paid_workspace)
    assert paid_workspace.billing_plan_limits["downgrade_exceeded"] is True


@pytest.mark.parametrize("status", ENDED_STATUSES)
def test_updated_event_with_an_ended_status_moves_to_community(paid_workspace, status):
    billing_processing.handle_subscription_updated(_subscription(status), event=_event(f"evt_{status}"))

    _assert_on_community(paid_workspace)
    assert paid_workspace.billing_plan_limits["subscription_status"] == status


def test_a_failed_downgrade_leaves_the_updated_event_to_be_retried(paid_workspace):
    with (
        patch.object(billing_processing, "downgrade_ended_subscription", side_effect=RuntimeError("boom")),
        pytest.raises(BillingRetryableError),
    ):
        billing_processing.handle_subscription_updated(_subscription("canceled"), event=_event("evt_canceled"))

    paid_workspace.refresh_from_db()
    assert paid_workspace.billing_plan_limits.get("last_processed_webhook_id") != "evt_canceled"

    billing_processing.handle_subscription_updated(_subscription("canceled"), event=_event("evt_canceled"))

    _assert_on_community(paid_workspace)


@pytest.mark.parametrize("status", RECOVERABLE_STATUSES)
def test_updated_event_with_a_recoverable_status_keeps_the_workspace_as_it_was(paid_workspace, status):
    product = Product.objects.create(name="private-product", team=paid_workspace)

    with contextlib.suppress(StripeError):
        billing_processing.handle_subscription_updated(_subscription(status), event=_event(f"evt_{status}"))

    _assert_still_on_the_paid_plan(paid_workspace, product)


@pytest.mark.parametrize("status", RECOVERABLE_STATUSES)
def test_stripe_sync_of_a_recoverable_status_keeps_the_workspace_as_it_was(paid_workspace, status):
    product = Product.objects.create(name="private-product", team=paid_workspace)
    _sync_from_stripe(paid_workspace, status)

    _assert_still_on_the_paid_plan(paid_workspace, product)
    assert paid_workspace.billing_plan_limits["subscription_status"] == status


def test_a_restricted_workspace_stays_restricted_when_stripe_stops_retrying(paid_workspace):
    failed_at = (timezone.now() - timedelta(days=30)).isoformat()
    paid_workspace.billing_plan_limits |= {"subscription_status": "past_due", "payment_failed_at": failed_at}
    paid_workspace.save()

    _sync_from_stripe(paid_workspace, "unpaid")
    paid_workspace.refresh_from_db()
    assert paid_workspace.billing_plan_limits["payment_failed_at"] == failed_at
    assert paid_workspace.is_payment_restricted

    _sync_from_stripe(paid_workspace, "active")
    paid_workspace.refresh_from_db()
    assert "payment_failed_at" not in paid_workspace.billing_plan_limits
    assert not paid_workspace.is_payment_restricted


@pytest.mark.parametrize("stored", ["active", "unpaid", "past_due"])
def test_a_failed_payment_without_a_date_gets_its_grace_period(paid_workspace, stored):
    """The row can hold the failed status already and still miss the date that ends the grace period."""
    paid_workspace.billing_plan_limits["subscription_status"] = stored
    paid_workspace.save()

    _sync_from_stripe(paid_workspace, "unpaid" if stored == "active" else stored)

    paid_workspace.refresh_from_db()
    assert paid_workspace.is_in_grace_period
    assert not paid_workspace.is_payment_restricted
    with patch("django.utils.timezone.now", return_value=timezone.now() + timedelta(days=30)):
        assert paid_workspace.is_payment_restricted


def test_an_old_failure_date_does_not_outlive_the_payment(paid_workspace):
    """Kept, it would take the grace period away from the next failure."""
    paid_workspace.billing_plan_limits |= {
        "subscription_status": "active",
        "payment_failed_at": (timezone.now() - timedelta(days=90)).isoformat(),
    }
    paid_workspace.save()

    _sync_from_stripe(paid_workspace, "active")

    paid_workspace.refresh_from_db()
    assert "payment_failed_at" not in paid_workspace.billing_plan_limits


def test_stripe_sync_of_an_ended_subscription_moves_to_community(paid_workspace):
    # A real StripeObject: the sync caches what it fetched, and a MagicMock does not pickle.
    canceled = stripe.Subscription.construct_from(
        {
            "id": "sub_test123",
            "customer": "cus_test123",
            "status": "canceled",
            "cancel_at_period_end": False,
            "cancel_at": None,
            "current_period_end": int(timezone.now().timestamp()),
            "items": {"data": [{"price": {"id": "price_x", "recurring": {"interval": "month"}}}]},
        },
        "sk_test",
    )
    with patch.object(stripe_sync.stripe_client, "get_subscription", return_value=canceled):
        assert stripe_sync.sync_subscription_from_stripe(paid_workspace, force_refresh=True)

    _assert_on_community(paid_workspace)


def test_stripe_sync_of_an_ended_scheduled_cancel_leaves_no_pending_downgrade(paid_workspace):
    canceled = stripe.Subscription.construct_from(
        {
            "id": "sub_test123",
            "customer": "cus_test123",
            "status": "canceled",
            "cancel_at_period_end": True,
            "cancel_at": None,
            "current_period_end": int(timezone.now().timestamp()),
            "items": {"data": [{"price": {"id": "price_x", "recurring": {"interval": "month"}}}]},
        },
        "sk_test",
    )
    with patch.object(stripe_sync.stripe_client, "get_subscription", return_value=canceled):
        assert stripe_sync.sync_subscription_from_stripe(paid_workspace, force_refresh=True)

    _assert_on_community(paid_workspace)
    assert paid_workspace.billing_plan_limits["cancel_at_period_end"] is False
    assert "scheduled_downgrade_plan" not in paid_workspace.billing_plan_limits


def test_stripe_sync_leaves_a_workspace_whose_subscription_was_replaced(paid_workspace):
    # The sync holds the row it read before asking Stripe; a checkout then stores a
    # new, live subscription before the sync learns the old one ended.
    limits = {
        **paid_workspace.billing_plan_limits,
        "stripe_subscription_id": "sub_new",
        "subscription_status": "active",
    }
    Workspace.objects.filter(pk=paid_workspace.pk).update(billing_plan_limits=limits)
    canceled = stripe.Subscription.construct_from(
        {
            "id": "sub_test123",
            "customer": "cus_test123",
            "status": "canceled",
            "cancel_at_period_end": False,
            "cancel_at": None,
            "current_period_end": int(timezone.now().timestamp()),
            "items": {"data": [{"price": {"id": "price_x", "recurring": {"interval": "month"}}}]},
        },
        "sk_test",
    )
    with patch.object(stripe_sync.stripe_client, "get_subscription", return_value=canceled):
        stripe_sync.sync_subscription_from_stripe(paid_workspace, force_refresh=True)

    paid_workspace.refresh_from_db()
    assert paid_workspace.billing_plan == "business"
    assert Component.objects.filter(team=paid_workspace, visibility=Component.Visibility.PRIVATE).exists()


def test_reconciling_a_missing_subscription_moves_to_community(paid_workspace):
    assert stripe_sync.reconcile_missing_subscription(paid_workspace, "sub_test123")

    _assert_on_community(paid_workspace)


def test_stale_trial_sweep_moves_an_ended_trial_to_community(paid_workspace):
    from sbomify.apps.billing.tasks import check_stale_trials_task

    limits = paid_workspace.billing_plan_limits
    limits.update(
        {"is_trial": True, "subscription_status": "trialing", "trial_end": int(timezone.now().timestamp()) - 86400}
    )
    Workspace.objects.filter(pk=paid_workspace.pk).update(billing_plan_limits=limits)
    client: Any = MagicMock()
    client.get_subscription.return_value = _subscription("canceled")

    with (
        patch("sbomify.apps.billing.tasks.is_billing_enabled", return_value=True),
        patch("sbomify.apps.billing.stripe_client.StripeClient", return_value=client),
    ):
        check_stale_trials_task()

    _assert_on_community(paid_workspace)


def test_moving_to_community_clears_a_scheduled_cancel(paid_workspace):
    limits = paid_workspace.billing_plan_limits
    limits.update({"cancel_at_period_end": True, "scheduled_downgrade_plan": "community"})
    Workspace.objects.filter(pk=paid_workspace.pk).update(billing_plan_limits=limits)

    assert downgrade_ended_subscription(paid_workspace.pk)

    _assert_on_community(paid_workspace)
    assert "scheduled_downgrade_plan" not in paid_workspace.billing_plan_limits
    assert paid_workspace.billing_plan_limits["cancel_at_period_end"] is False


def test_enterprise_workspace_keeps_its_plan_when_a_subscription_ends(paid_workspace):
    Workspace.objects.filter(pk=paid_workspace.pk).update(billing_plan="enterprise")

    billing_processing.handle_subscription_deleted(_subscription("canceled"), event=_event("evt_deleted"))

    paid_workspace.refresh_from_db()
    assert paid_workspace.billing_plan == "enterprise"
    assert paid_workspace.billing_plan_limits["subscription_status"] == "canceled"
