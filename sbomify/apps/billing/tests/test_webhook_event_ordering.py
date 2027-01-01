"""Stripe webhooks can arrive out of order; billing state follows the newest event.

Stripe does not deliver events in the order it created them, and it retries a
failed delivery for days. An event created before the newest one already applied
to a workspace describes a state that has since changed. The handlers ignore it,
except that they still record a payment it reports, and they always apply a
deletion, since Stripe never revives a deleted subscription. For the same reason,
a payment event leaves a canceled subscription canceled.

An event's copy of the subscription can show a trial whose end has passed. Whether
that trial was paid for, extended or canceled is read from Stripe, never from the date.
"""

from __future__ import annotations

import pytest
import stripe

from sbomify.apps.billing import billing_processing, email_notifications
from sbomify.apps.billing.stripe_client import BillingRetryableError
from sbomify.apps.sboms.models import Component
from sbomify.apps.teams.models import Workspace

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def _no_side_channels(mocker):
    mocker.patch("sbomify.apps.core.posthog_service.capture")
    mocker.patch("sbomify.apps.core.posthog_service.group_identify")


@pytest.fixture(autouse=True)
def stripe_client(mocker):
    client = mocker.patch("sbomify.apps.billing.billing_processing.stripe_client")
    client.get_subscription.return_value = _subscription("active")
    return client


@pytest.fixture(autouse=True)
def notify(mocker):
    return mocker.patch("sbomify.apps.billing.billing_processing.notify_billing_managers")


@pytest.fixture
def workspace(ensure_billing_plans, team_with_business_plan) -> Workspace:
    return team_with_business_plan


def _subscription(status: str, trial_end: int | None = None) -> stripe.Subscription:
    return stripe.Subscription.construct_from(
        {
            "id": "sub_test123",
            "object": "subscription",
            "customer": "cus_test123",
            "status": status,
            "cancel_at_period_end": False,
            "cancel_at": None,
            "trial_end": trial_end,
            "current_period_end": 1893456000,
            "metadata": {"plan_key": "business"},
            "items": {"object": "list", "data": [{"price": {"id": "price_test_business_monthly"}}]},
        },
        "sk_test_dummy",
    )


def _invoice() -> stripe.Invoice:
    return stripe.Invoice.construct_from(
        {
            "id": "in_test123",
            "object": "invoice",
            "subscription": "sub_test123",
            "amount_paid": 19900,
            "currency": "usd",
        },
        "sk_test_dummy",
    )


def _event(event_id: str, created: int) -> stripe.Event:
    return stripe.Event.construct_from({"id": event_id, "object": "event", "created": created}, "sk_test_dummy")


def test_an_update_older_than_the_cancellation_does_not_restore_the_paid_plan(workspace, notify):
    Workspace.objects.filter(pk=workspace.pk).update(billing_plan="community")
    billing_processing.handle_subscription_deleted(_subscription("canceled"), event=_event("evt_deleted", 200))
    notify.reset_mock()

    billing_processing.handle_subscription_updated(_subscription("active"), event=_event("evt_active", 100))

    workspace.refresh_from_db()
    assert workspace.billing_plan_limits["subscription_status"] == "canceled"
    assert workspace.billing_plan == "community"
    notify.assert_not_called()


def test_an_older_update_does_not_replace_a_newer_status(workspace):
    billing_processing.handle_subscription_updated(_subscription("past_due"), event=_event("evt_past_due", 200))
    billing_processing.handle_subscription_updated(_subscription("active"), event=_event("evt_active", 100))

    workspace.refresh_from_db()
    assert workspace.billing_plan_limits["subscription_status"] == "past_due"


def test_only_an_update_that_applies_clears_the_subscription_cache(workspace, mocker):
    invalidate = mocker.patch.object(billing_processing, "invalidate_subscription_cache")
    billing_processing.handle_subscription_updated(_subscription("past_due"), event=_event("evt_past_due", 200))
    invalidate.assert_called_once_with("sub_test123", workspace.key)
    invalidate.reset_mock()

    billing_processing.handle_subscription_updated(_subscription("active"), event=_event("evt_active", 100))

    invalidate.assert_not_called()


def test_an_update_clears_the_subscription_cache_before_its_trial_handling_can_fail(workspace, mocker):
    invalidate = mocker.patch.object(billing_processing, "invalidate_subscription_cache")
    mocker.patch.object(billing_processing, "handle_trial_period", side_effect=BillingRetryableError("db blip"))
    trialing = _subscription("trialing", trial_end=1893456000)

    with pytest.raises(BillingRetryableError):
        billing_processing.handle_subscription_updated(trialing, event=_event("evt_trial", 90))

    invalidate.assert_called_once_with("sub_test123", workspace.key)


def test_a_late_trial_notice_does_not_end_a_trial_that_became_paid(workspace, notify):
    billing_processing.handle_subscription_updated(_subscription("active"), event=_event("evt_paid", 300))
    notify.reset_mock()

    # trial_will_end is created three days before the trial ends and carries the trialing subscription.
    trialing = _subscription("trialing", trial_end=200)
    billing_processing.handle_subscription_updated(trialing, event=_event("evt_trial_will_end", 100))

    workspace.refresh_from_db()
    assert workspace.billing_plan_limits["subscription_status"] == "active"
    assert workspace.billing_plan == "business"
    notify.assert_not_called()


def test_an_older_payment_failure_does_not_undo_a_recovery(workspace, notify):
    billing_processing.handle_payment_succeeded(_invoice(), event=_event("evt_paid", 200))
    notify.reset_mock()

    billing_processing.handle_payment_failed(_invoice(), event=_event("evt_failed", 100))

    workspace.refresh_from_db()
    assert workspace.billing_plan_limits["subscription_status"] == "active"
    assert "payment_failed_at" not in workspace.billing_plan_limits
    notify.assert_not_called()


def test_an_older_payment_is_recorded_without_reactivating_a_canceled_subscription(workspace, notify):
    billing_processing.handle_subscription_deleted(_subscription("canceled"), event=_event("evt_deleted", 200))
    notify.reset_mock()

    billing_processing.handle_payment_succeeded(_invoice(), event=_event("evt_paid", 100))

    workspace.refresh_from_db()
    assert workspace.billing_plan_limits["subscription_status"] == "canceled"
    assert workspace.billing_plan_limits["last_payment_amount"] == 199.0
    notify.assert_called_once_with(workspace, email_notifications.notify_payment_succeeded)


def test_a_payment_failure_after_the_cancellation_keeps_it_canceled(workspace, notify):
    billing_processing.handle_subscription_deleted(_subscription("canceled"), event=_event("evt_deleted", 100))
    notify.reset_mock()

    billing_processing.handle_payment_failed(_invoice(), event=_event("evt_failed", 200))

    workspace.refresh_from_db()
    assert workspace.billing_plan_limits["subscription_status"] == "canceled"
    assert "payment_failed_at" not in workspace.billing_plan_limits
    notify.assert_not_called()


def test_a_payment_after_the_cancellation_is_recorded_without_reactivating_it(workspace, notify):
    billing_processing.handle_subscription_deleted(_subscription("canceled"), event=_event("evt_deleted", 100))
    notify.reset_mock()

    billing_processing.handle_payment_succeeded(_invoice(), event=_event("evt_final_invoice", 200))

    workspace.refresh_from_db()
    assert workspace.billing_plan_limits["subscription_status"] == "canceled"
    assert workspace.billing_plan_limits["last_payment_amount"] == 199.0
    notify.assert_called_once_with(workspace, email_notifications.notify_payment_succeeded)


def test_a_workspace_already_moved_off_its_plan_gets_it_back_when_stripe_converts_the_trial(workspace):
    limits = {**workspace.billing_plan_limits, "subscription_status": "canceled", "latest_event_created": 90}
    Workspace.objects.filter(pk=workspace.pk).update(billing_plan="community", billing_plan_limits=limits)
    # Stripe charges an hour after the trial ends, and that payment lands before the update.
    billing_processing.handle_payment_succeeded(_invoice(), event=_event("evt_paid", 3700))
    billing_processing.handle_subscription_updated(_subscription("active"), event=_event("evt_active", 100))

    workspace.refresh_from_db()
    assert workspace.billing_plan_limits["subscription_status"] == "active"
    assert workspace.billing_plan == "business"


@pytest.fixture
def trial(workspace) -> Workspace:
    """A workspace on trial, as it was stored before events recorded when they were created."""
    limits = {**workspace.billing_plan_limits, "subscription_status": "trialing", "is_trial": True, "trial_end": 100}
    Workspace.objects.filter(pk=workspace.pk).update(billing_plan_limits=limits)
    workspace.refresh_from_db()
    return workspace


@pytest.fixture
def private(trial) -> Component:
    return Component.objects.create(name="Private", team=trial, visibility=Component.Visibility.PRIVATE)


def _late_trial_event(event_id: str = "evt_trial", created: int = 90) -> None:
    billing_processing.handle_subscription_updated(
        _subscription("trialing", trial_end=100), event=_event(event_id, created)
    )


@pytest.mark.parametrize("status", ["active", "past_due"])
def test_a_late_trial_event_takes_the_status_stripe_has_now(trial, private, stripe_client, notify, status):
    stripe_client.get_subscription.return_value = _subscription(status, trial_end=100)

    _late_trial_event()
    _late_trial_event()

    trial.refresh_from_db()
    private.refresh_from_db()
    assert trial.billing_plan == "business"
    assert trial.billing_plan_limits["subscription_status"] == status
    assert trial.billing_plan_limits["is_trial"] is False
    assert private.visibility == Component.Visibility.PRIVATE
    assert email_notifications.notify_trial_expired not in [call.args[1] for call in notify.call_args_list]


@pytest.mark.parametrize("trial_end", [100, 1893456000], ids=["not_charged_yet", "extended"])
def test_a_late_trial_event_leaves_a_trial_stripe_still_runs(trial, private, stripe_client, notify, trial_end):
    stripe_client.get_subscription.return_value = _subscription("trialing", trial_end=trial_end)

    _late_trial_event()

    trial.refresh_from_db()
    private.refresh_from_db()
    assert trial.billing_plan == "business"
    assert trial.billing_plan_limits["subscription_status"] == "trialing"
    assert trial.billing_plan_limits["trial_end"] == trial_end
    assert private.visibility == Component.Visibility.PRIVATE
    assert email_notifications.notify_trial_expired not in [call.args[1] for call in notify.call_args_list]


def test_a_trial_stripe_canceled_moves_to_community_and_says_so_once(trial, private, stripe_client, notify):
    stripe_client.get_subscription.return_value = _subscription("canceled", trial_end=100)

    _late_trial_event("evt_trial", 90)
    _late_trial_event("evt_trial", 90)
    _late_trial_event("evt_trial_again", 91)

    trial.refresh_from_db()
    private.refresh_from_db()
    assert trial.billing_plan == "community"
    assert trial.billing_plan_limits["subscription_status"] == "canceled"
    assert trial.billing_plan_limits["is_trial"] is False
    assert private.visibility == Component.Visibility.PUBLIC
    assert [call.args[1] for call in notify.call_args_list] == [email_notifications.notify_trial_expired]


@pytest.mark.parametrize("deleted_first", [True, False])
def test_a_canceled_trial_ends_the_same_in_either_order(trial, private, stripe_client, deleted_first):
    canceled = _subscription("canceled", trial_end=100)
    stripe_client.get_subscription.return_value = canceled
    deliveries = [
        lambda: billing_processing.handle_subscription_deleted(canceled, event=_event("evt_deleted", 101)),
        _late_trial_event,
    ]

    for deliver in deliveries if deleted_first else reversed(deliveries):
        deliver()

    trial.refresh_from_db()
    assert trial.billing_plan == "community"
    assert trial.billing_plan_limits["subscription_status"] == "canceled"


def test_a_late_trial_event_waits_until_stripe_answers(trial, private, stripe_client):
    before = Workspace.objects.filter(pk=trial.pk).values().get()
    stripe_client.get_subscription.side_effect = BillingRetryableError("Stripe is unavailable")

    with pytest.raises(BillingRetryableError):
        _late_trial_event()

    assert Workspace.objects.filter(pk=trial.pk).values().get() == before
    private.refresh_from_db()
    assert private.visibility == Component.Visibility.PRIVATE


def test_a_late_payment_does_not_let_the_newest_event_apply_twice(workspace, notify):
    deleted = _event("evt_deleted", 200)
    billing_processing.handle_subscription_deleted(_subscription("canceled"), event=deleted)
    billing_processing.handle_payment_succeeded(_invoice(), event=_event("evt_paid", 100))
    notify.reset_mock()

    billing_processing.handle_subscription_deleted(_subscription("canceled"), event=deleted)

    notify.assert_not_called()


def test_a_resent_late_deletion_is_caught_after_a_newer_payment(workspace, notify):
    billing_processing.handle_payment_succeeded(_invoice(), event=_event("evt_paid_1", 201))
    deleted = _event("evt_deleted", 200)
    billing_processing.handle_subscription_deleted(_subscription("canceled"), event=deleted)
    billing_processing.handle_payment_succeeded(_invoice(), event=_event("evt_paid_2", 202))
    notify.reset_mock()

    billing_processing.handle_subscription_deleted(_subscription("canceled"), event=deleted)

    notify.assert_not_called()


def test_a_payment_does_not_let_an_unordered_event_apply_twice(workspace, notify):
    # Without a creation time only last_processed_webhook_id can catch the resend.
    failed = stripe.Event.construct_from({"id": "evt_failed", "object": "event"}, "sk_test_dummy")
    paid = stripe.Event.construct_from({"id": "evt_paid", "object": "event"}, "sk_test_dummy")
    billing_processing.handle_payment_failed(_invoice(), event=failed)
    billing_processing.handle_payment_succeeded(_invoice(), event=paid)
    notify.reset_mock()

    billing_processing.handle_payment_failed(_invoice(), event=failed)

    workspace.refresh_from_db()
    assert workspace.billing_plan_limits["subscription_status"] == "active"
    notify.assert_not_called()


def test_a_late_payment_delivered_twice_sends_one_receipt(workspace, notify):
    billing_processing.handle_subscription_deleted(_subscription("canceled"), event=_event("evt_deleted", 200))
    late_payment = _event("evt_paid", 100)
    billing_processing.handle_payment_succeeded(_invoice(), event=late_payment)
    notify.reset_mock()

    billing_processing.handle_payment_succeeded(_invoice(), event=late_payment)

    notify.assert_not_called()


def test_a_payment_recorded_before_payments_had_their_own_key_is_not_recorded_twice(workspace, notify):
    limits = dict(workspace.billing_plan_limits or {})
    limits["last_processed_webhook_id"] = "evt_paid"
    Workspace.objects.filter(pk=workspace.pk).update(billing_plan_limits=limits)

    billing_processing.handle_payment_succeeded(_invoice(), event=_event("evt_paid", 100))

    notify.assert_not_called()


def test_a_deletion_applies_after_an_event_created_later(workspace):
    billing_processing.handle_payment_succeeded(_invoice(), event=_event("evt_final_invoice", 201))
    billing_processing.handle_subscription_deleted(_subscription("canceled"), event=_event("evt_deleted", 200))

    workspace.refresh_from_db()
    assert workspace.billing_plan_limits["subscription_status"] == "canceled"


def test_a_late_deletion_does_not_make_older_events_look_new(workspace):
    billing_processing.handle_payment_succeeded(_invoice(), event=_event("evt_final_invoice", 201))
    billing_processing.handle_subscription_deleted(_subscription("canceled"), event=_event("evt_deleted", 199))
    billing_processing.handle_payment_failed(_invoice(), event=_event("evt_failed", 200))

    workspace.refresh_from_db()
    assert workspace.billing_plan_limits["subscription_status"] == "canceled"


def test_events_created_in_the_same_second_apply_in_arrival_order(workspace):
    billing_processing.handle_subscription_updated(_subscription("incomplete"), event=_event("evt_first", 100))
    billing_processing.handle_subscription_updated(_subscription("active"), event=_event("evt_second", 100))

    workspace.refresh_from_db()
    assert workspace.billing_plan_limits["subscription_status"] == "active"


def test_a_resent_update_is_caught_after_a_same_second_sibling_applied(workspace, notify):
    created = _event("evt_created", 100)
    billing_processing.handle_subscription_updated(_subscription("incomplete"), event=created)
    billing_processing.handle_subscription_updated(_subscription("active"), event=_event("evt_updated", 100))
    notify.reset_mock()

    billing_processing.handle_subscription_updated(_subscription("incomplete"), event=created)

    workspace.refresh_from_db()
    assert workspace.billing_plan_limits["subscription_status"] == "active"
    notify.assert_not_called()


def test_a_resent_payment_failure_is_caught_after_a_same_second_update(workspace, notify):
    failed = _event("evt_failed", 100)
    billing_processing.handle_payment_failed(_invoice(), event=failed)
    billing_processing.handle_subscription_updated(_subscription("past_due"), event=_event("evt_past_due", 100))
    notify.reset_mock()

    billing_processing.handle_payment_failed(_invoice(), event=failed)

    notify.assert_not_called()


def test_a_resent_deletion_is_caught_after_a_same_second_update(workspace, notify):
    deleted = _event("evt_deleted", 100)
    billing_processing.handle_subscription_deleted(_subscription("canceled"), event=deleted)
    billing_processing.handle_subscription_updated(_subscription("canceled"), event=_event("evt_updated", 100))
    notify.reset_mock()

    billing_processing.handle_subscription_deleted(_subscription("canceled"), event=deleted)

    notify.assert_not_called()


def test_a_resent_deletion_is_caught_after_a_newer_update(workspace, notify):
    deleted = _event("evt_deleted", 100)
    billing_processing.handle_subscription_deleted(_subscription("canceled"), event=deleted)
    billing_processing.handle_subscription_updated(_subscription("canceled"), event=_event("evt_updated", 101))
    notify.reset_mock()

    billing_processing.handle_subscription_deleted(_subscription("canceled"), event=deleted)

    notify.assert_not_called()


def test_a_payment_failure_event_without_an_id_is_still_applied(workspace, notify):
    invoice = _invoice()
    invoice["created"] = 90
    no_id = stripe.Event.construct_from({"object": "event", "created": 100}, "sk_test_dummy")

    billing_processing.handle_payment_failed(invoice, event=no_id)

    workspace.refresh_from_db()
    assert workspace.billing_plan_limits["subscription_status"] == "past_due"
    notify.assert_called_once()


def test_the_order_is_checked_against_the_locked_row(workspace, mocker):
    billing_processing.handle_subscription_updated(_subscription("past_due"), event=_event("evt_past_due", 200))
    # What the handler read before taking the lock, from before the newer event landed.
    mocker.patch.object(billing_processing, "_resolve_team_from_subscription", return_value=(workspace, {}))

    billing_processing.handle_subscription_updated(_subscription("active"), event=_event("evt_active", 100))

    workspace.refresh_from_db()
    assert workspace.billing_plan_limits["subscription_status"] == "past_due"


def test_a_recovery_update_ends_the_grace_period_when_its_payment_event_arrives_late(workspace):
    billing_processing.handle_payment_failed(_invoice(), event=_event("evt_failed", 50))
    billing_processing.handle_subscription_updated(_subscription("active"), event=_event("evt_active", 101))
    billing_processing.handle_payment_succeeded(_invoice(), event=_event("evt_paid", 100))

    workspace.refresh_from_db()
    assert workspace.billing_plan_limits["subscription_status"] == "active"
    assert "payment_failed_at" not in workspace.billing_plan_limits


def test_a_past_due_update_starts_the_grace_period_when_its_payment_event_arrives_late(workspace):
    billing_processing.handle_subscription_updated(_subscription("past_due"), event=_event("evt_past_due", 101))
    billing_processing.handle_payment_failed(_invoice(), event=_event("evt_failed", 100))

    workspace.refresh_from_db()
    assert workspace.billing_plan_limits["subscription_status"] == "past_due"
    assert workspace.billing_plan_limits["payment_failed_at"]


def test_a_redelivery_caught_under_the_lock_sends_nothing(workspace, notify, mocker):
    billing_processing.handle_subscription_updated(_subscription("past_due"), event=_event("evt_past_due", 200))
    notify.reset_mock()
    # A concurrent delivery of the same event read the row before the first one committed.
    mocker.patch.object(billing_processing, "_resolve_team_from_subscription", return_value=(workspace, {}))

    billing_processing.handle_subscription_updated(_subscription("past_due"), event=_event("evt_past_due", 200))

    notify.assert_not_called()


@pytest.mark.parametrize(
    "handler",
    [billing_processing.handle_payment_failed, billing_processing.handle_payment_succeeded],
    ids=["failed", "succeeded"],
)
def test_a_payment_redelivery_caught_under_the_lock_sends_nothing(workspace, notify, mocker, handler):
    # What a concurrent delivery of the same event read before the first one committed.
    before = Workspace.objects.get(pk=workspace.pk)
    handler(_invoice(), event=_event("evt_invoice", 100))
    notify.reset_mock()
    mocker.patch.object(Workspace.objects, "get", return_value=before)

    handler(_invoice(), event=_event("evt_invoice", 100))

    notify.assert_not_called()


@pytest.mark.parametrize(
    ("limits", "products"),
    [
        ({}, 0),
        ({"cancel_at_period_end": True, "scheduled_downgrade_plan": "community"}, 0),
        ({"cancel_at_period_end": True, "scheduled_downgrade_plan": "community"}, 2),
        ({"cancel_at_period_end": True, "scheduled_downgrade_plan": "retired"}, 0),
    ],
    ids=["canceled", "downgraded", "downgrade_blocked", "plan_missing"],
)
def test_a_deletion_redelivery_caught_under_the_lock_sends_nothing(workspace, notify, mocker, limits, products):
    Workspace.objects.filter(pk=workspace.pk).update(billing_plan_limits={**workspace.billing_plan_limits, **limits})
    exceeded = [f"{products} products (limit: 1)"] if products else []
    mocker.patch.object(billing_processing, "usage_over", return_value=exceeded)
    # What a concurrent delivery of the same event read before the first one committed.
    before = Workspace.objects.get(pk=workspace.pk)
    billing_processing.handle_subscription_deleted(_subscription("canceled"), event=_event("evt_deleted", 100))
    notify.reset_mock()
    mocker.patch.object(Workspace.objects, "get", return_value=before)

    billing_processing.handle_subscription_deleted(_subscription("canceled"), event=_event("evt_deleted", 100))

    notify.assert_not_called()


def test_notifications_follow_the_status_read_under_the_lock(workspace, notify, mocker):
    billing_processing.handle_subscription_updated(_subscription("active"), event=_event("evt_active", 100))
    notify.reset_mock()
    # What the handler read before taking the lock, from before the active event landed.
    stale = {"subscription_status": "past_due"}
    mocker.patch.object(billing_processing, "_resolve_team_from_subscription", return_value=(workspace, stale))

    billing_processing.handle_subscription_updated(_subscription("past_due"), event=_event("evt_past_due", 200))

    notify.assert_called_once_with(workspace, email_notifications.notify_payment_past_due)
