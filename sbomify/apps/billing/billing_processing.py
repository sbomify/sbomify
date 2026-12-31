"""
Module for handling Stripe billing webhook events and related processing
"""

from __future__ import annotations

import datetime
from enum import Enum
from types import SimpleNamespace
from typing import Any, NoReturn

from django.conf import settings
from django.db import models, transaction
from django.utils import timezone

from sbomify.apps.teams.models import Workspace
from sbomify.logging import getLogger

from . import email_notifications
from .billing_helpers import (
    apply_community_downgrade,
    downgrade_ended_subscription,
    generate_webhook_id,
    notify_billing_managers,
    parse_cancel_at,
)
from .config import get_unlimited_plan_limits, is_billing_enabled
from .models import BillingPlan
from .services.plan_selection import usage_over
from .stripe_cache import invalidate_subscription_cache
from .stripe_client import (
    LIVE_SUBSCRIPTION_STATUSES,
    TERMINAL_SUBSCRIPTION_STATUSES,
    BillingEventTooEarlyError,
    BillingRetryableError,
    StripeError,
    StripeResourceMissingError,
    WorkspaceGoneError,
    get_stripe_client,
    handle_stripe_errors,
)

logger = getLogger(__name__)

stripe_client = get_stripe_client()


def replace_stored_subscription(stored_subscription_id: str, subscription: Any) -> bool:
    """Cancel the stored subscription if a completed checkout's ``subscription`` replaces it.

    Returns False, and cancels nothing, when a newer live subscription is stored. A
    checkout stays complete for good, so its return URL can be opened again and its
    event sent again long after another subscription took over.

    Called by the checkout webhook and by the browser's return from checkout,
    whichever lands first, so the workspace never pays through two subscriptions.
    Call it with the workspace row locked, and store the new subscription before
    the lock is released: Stripe reports the cancel at once, and the handlers for
    that event read the locked row.
    """
    try:
        stored = stripe_client.get_subscription(stored_subscription_id)
    except StripeResourceMissingError:
        return True
    if stored.status in TERMINAL_SUBSCRIPTION_STATUSES:
        return True
    if subscription.created < stored.created:
        return False
    stripe_client.cancel_subscription(stored_subscription_id)
    logger.info("Canceled the subscription a checkout replaced")
    return True


def _best_effort(description: str, fn: Any, *args: Any, **kwargs: Any) -> None:
    """Run a non-billing-critical side effect (cache invalidation, notifications, analytics)
    without failing the webhook.

    These run alongside — usually after — the billing-state write, which is the only part
    that must be durable. A transient failure here must not raise: a 5xx would trigger a
    retry that the idempotency guard then skips, so the side effect is lost either way and
    the retry is futile. Log and move on; the cache is short-TTL self-healing and the
    billing state is reconciled by subsequent Stripe events / the trial-sync cron.
    """
    try:
        fn(*args, **kwargs)
    except Exception as e:
        logger.warning("Non-critical side effect failed (%s): %s", description, e)


def _raise_classified_webhook_error(exc: Exception) -> NoReturn:
    """Single source of truth for the webhook retryable/terminal contract.

    Every webhook handler funnels its failures through here so the 200-vs-5xx policy
    lives in one place instead of being hand-rolled (and drifting) across handlers:

    * ``BillingRetryableError`` (incl. transient Stripe failures surfaced by the
      ``handle_stripe_errors`` decorator) -> propagate so the view returns 5xx and
      Stripe retries.
    * ``Workspace.DoesNotExist`` -> ``WorkspaceGoneError``, terminal: the view
      acknowledges with 200 and reports it as an event with nowhere to land
      rather than as a fault.
    * An explicit terminal ``StripeError`` (e.g. an invalid subscription status,
      or a terminal Stripe failure such as a missing customer) -> terminal: the
      view acknowledges with 200.
    * Anything else (unexpected) -> retryable, so a transient bug/outage is not
      silently dropped.
    """
    if isinstance(exc, BillingRetryableError):
        raise exc
    if isinstance(exc, Workspace.DoesNotExist):
        # Terminal: a genuinely nonexistent workspace cannot be conjured by a retry.
        raise WorkspaceGoneError(str(exc) or "No workspace found for webhook event") from exc
    if isinstance(exc, StripeError):
        # Explicit terminal business error or a terminal Stripe failure — preserve it.
        raise exc
    # Don't log here: the webhook view logs this (with exc_info) when it returns 5xx,
    # so logging again would double the stack trace. Keep the message generic; the
    # original exception (with any Stripe identifiers) stays in the chained traceback.
    raise BillingRetryableError(f"Unexpected error processing webhook event ({type(exc).__name__})") from exc


def _event_created(event: Any) -> int | None:
    """When Stripe created ``event``, or None when that is unknown."""
    created = getattr(event, "created", None)
    return created if type(created) is int else None


def _is_older_than_applied(billing_limits: dict[str, Any], created: int | None) -> bool:
    """Whether an event created at ``created`` is older than the newest event already applied.

    Stripe delivers events out of order and retries a failed delivery for days, so an
    older event describes a state that has since changed. ``created`` has one-second
    resolution: events from the same second cannot be ordered and apply as they arrive.
    """
    latest = billing_limits.get("latest_event_created")
    return created is not None and latest is not None and created < latest


def _record_event_created(billing_limits: dict[str, Any], created: int | None, event_id: str | None) -> None:
    """Remember ``created`` as the newest event applied, unless a newer one already is.

    The ids of the events applied in that second are kept with it, for ``_was_applied``.
    """
    if created is None or _is_older_than_applied(billing_limits, created):
        return
    if created != billing_limits.get("latest_event_created"):
        billing_limits["latest_event_created"] = created
        billing_limits["latest_event_ids"] = []
    billing_limits["latest_event_ids"] = [*billing_limits.get("latest_event_ids", []), event_id]


def _was_applied(billing_limits: dict[str, Any], webhook_id: str | None, created: int | None) -> bool:
    """Whether the event was applied already.

    ``last_processed_webhook_id`` holds one id, and a sibling from the same second
    replaces it without being newer, so the ids from the newest second count too.
    """
    return billing_limits.get("last_processed_webhook_id") == webhook_id or (
        created is not None
        and created == billing_limits.get("latest_event_created")
        and webhook_id in billing_limits.get("latest_event_ids", [])
    )


def _payment_already_recorded(billing_limits: dict[str, Any], webhook_id: str | None) -> bool:
    """Whether the payment event ``webhook_id`` was recorded already.

    Rows written before payments had a key of their own hold the id in
    ``last_processed_webhook_id``.
    """
    return webhook_id is not None and webhook_id in (
        billing_limits.get("last_processed_webhook_id"),
        billing_limits.get("last_payment_webhook_id"),
    )


class BillingResourceType(str, Enum):
    """Resource types that are subject to billing limits."""

    PRODUCT = "product"
    COMPONENT = "component"
    USER = "user"


# Mapping from resource type to BillingPlan field name for limits
RESOURCE_TYPE_TO_LIMIT_FIELD = {
    BillingResourceType.PRODUCT.value: "max_products",
    BillingResourceType.COMPONENT.value: "max_components",
    BillingResourceType.USER.value: "max_users",
}


def get_resource_limit(plan: BillingPlan, resource_type: str) -> int | None:
    """Get the limit for a resource type from a billing plan."""
    field_name = RESOURCE_TYPE_TO_LIMIT_FIELD.get(resource_type)
    if field_name:
        return getattr(plan, field_name, None)
    return None


def _shows_an_ended_trial(subscription: Any) -> bool:
    """Whether this copy of the subscription is still trialing although the trial's end has passed."""
    if subscription.status != "trialing" or not subscription.trial_end:
        return False
    try:
        return int(subscription.trial_end) <= timezone.now().timestamp()
    except (TypeError, ValueError):
        return False


@handle_stripe_errors
def handle_trial_period(subscription: Any, team: Workspace) -> bool:
    """Record a running trial, and give notice when it is about to end.

    It never ends the trial. Stripe charges the card, or cancels when there is none,
    and that status is what moves the workspace off its plan.
    """
    if subscription.status == "trialing" and subscription.trial_end:
        trial_end_value = subscription.trial_end

        try:
            trial_end = datetime.datetime.fromtimestamp(int(trial_end_value), tz=datetime.timezone.utc)
            days_remaining = max((trial_end - timezone.now()).days, 0)
        except (TypeError, ValueError, OSError) as e:
            logger.warning(f"Could not convert trial_end to datetime: {e}")
            return False

        with transaction.atomic():
            team = Workspace.objects.select_for_update().get(pk=team.pk)
            billing_limits = (team.billing_plan_limits or {}).copy()
            billing_limits.update(
                {"is_trial": True, "trial_end": subscription.trial_end, "trial_days_remaining": days_remaining}
            )
            team.billing_plan_limits = billing_limits
            team.save()

        # Stripe can take an hour to settle a trial that has just ended.
        if not _shows_an_ended_trial(subscription) and days_remaining <= settings.TRIAL_ENDING_NOTIFICATION_DAYS:
            notify_billing_managers(team, email_notifications.notify_trial_ending, days_remaining)
            logger.info("Trial ending notification sent")

        return True
    return False


def _announce_expired_trial(team: Workspace) -> None:
    """Tell the workspace, once, that its trial ended without a payment."""
    # See ``TrialExpiryEmissionGuard`` for the two-marker state machine that makes
    # the side effects below crash-tolerant and idempotent across concurrent /
    # redelivered webhooks.
    from sbomify.apps.billing.trial_expiry import TrialExpiryEmissionGuard

    guard = TrialExpiryEmissionGuard()
    now = timezone.now()
    with transaction.atomic():
        team = Workspace.objects.select_for_update().get(pk=team.pk)
        billing_limits = (team.billing_plan_limits or {}).copy()
        if not guard.should_claim(billing_limits, now):
            return
        guard.stamp_claim(billing_limits, now)
        team.billing_plan_limits = billing_limits
        team.save()

    notify_billing_managers(team, email_notifications.notify_trial_expired)
    logger.info("Trial of team %s expired", team.key)

    # Signal/background context: no request, so consent is not gated here.
    # Distinct_id = team_key matches the Tier 1 signal pattern at
    # sbomify/apps/core/signals.py (sbom:uploaded, document:uploaded) for
    # consistent workspace-level attribution across tiers.
    workspace_key = team.key or ""
    distinct_id = workspace_key or "system"

    # Stamp the completion marker FIRST, defer the PostHog capture
    # via ``transaction.on_commit`` so the marker is durable before
    # the event fires. See ``TrialExpiryEmissionGuard`` for why
    # marker-then-event (vs. event-then-marker) is the correct
    # crash-tolerance ordering.
    with transaction.atomic():
        team = Workspace.objects.select_for_update().get(pk=team.pk)
        billing_limits = (team.billing_plan_limits or {}).copy()
        guard.stamp_emitted(billing_limits, timezone.now())
        team.billing_plan_limits = billing_limits
        team.save()

        from sbomify.apps.core.posthog_service import capture

        transaction.on_commit(
            lambda: capture(
                distinct_id,
                "billing:trial_expired",
                {"team_key": workspace_key},
                groups={"workspace": workspace_key} if workspace_key else None,
            )
        )


@handle_stripe_errors
def handle_subscription_updated(subscription: Any, event: Any = None) -> None:
    """Handle subscription updated events.

    Args:
        subscription: Stripe subscription object
        event: Optional Stripe event object for idempotency checking
    """
    try:
        team, billing_limits = _resolve_team_from_subscription(subscription)
        webhook_id = generate_webhook_id(event, subscription, prefix="sub")
        last_processed_id = billing_limits.get("last_processed_webhook_id")

        if last_processed_id == webhook_id:
            logger.info("Webhook already processed, skipping")
            return

        # Stripe retries an event for days, and its copy of the subscription goes on
        # showing the trial. How the trial ended is Stripe's to say, and only now.
        trial_ended = _shows_an_ended_trial(subscription)
        if trial_ended:
            subscription = stripe_client.get_subscription(subscription.id)

        valid_statuses = LIVE_SUBSCRIPTION_STATUSES | TERMINAL_SUBSCRIPTION_STATUSES
        if subscription.status not in valid_statuses:
            raise StripeError(f"Invalid subscription status: {subscription.status}")

        applied, previous_status = _update_billing_from_subscription(
            team, subscription, webhook_id, _event_created(event)
        )
        if not applied:
            return

        if trial_ended and subscription.status in TERMINAL_SUBSCRIPTION_STATUSES:
            _best_effort("trial expired notification", _announce_expired_trial, team)
        else:
            _best_effort(
                "subscription updated notifications",
                _send_subscription_notifications,
                team,
                subscription.status,
                previous_status,
            )

        from sbomify.apps.core.posthog_service import capture, group_identify

        workspace_key = team.key
        distinct_id = workspace_key or "system"
        capture(
            distinct_id,
            "billing:subscription_updated",
            {
                "status": subscription.status,
                "previous_status": previous_status or "",
                "plan": team.billing_plan or "",
            },
            groups={"workspace": workspace_key} if workspace_key else None,
        )
        if workspace_key:
            group_identify(
                "workspace",
                workspace_key,
                {"billing_plan": team.billing_plan, "subscription_status": subscription.status},
            )

        logger.info(f"Updated subscription status to {subscription.status}")

    except Exception as e:
        _raise_classified_webhook_error(e)


def _resolve_team_from_subscription(subscription: Any) -> tuple[Workspace, dict[str, Any]]:
    """Resolve Team from subscription using multiple lookup strategies.

    Returns:
        Tuple of (team, billing_limits)
    """
    try:
        team = Workspace.objects.get(billing_plan_limits__stripe_subscription_id=subscription.id)
        return team, team.billing_plan_limits or {}
    except Workspace.DoesNotExist:
        pass

    try:
        team = Workspace.objects.get(billing_plan_limits__stripe_customer_id=subscription.customer)
        logger.warning("Found team by customer ID instead of subscription ID")
        return team, team.billing_plan_limits or {}
    except Workspace.DoesNotExist:
        pass

    # Last resort: recover the team via the Stripe customer's metadata. A *transient*
    # Stripe outage here must be retried (BillingRetryableError); a *permanent* failure
    # (e.g. no such customer) cannot be resolved by retrying, so fall through to the
    # terminal "no team" path rather than amplifying futile retries.
    customer_unreadable = False
    try:
        customer = stripe_client.get_customer(subscription.customer)
    except BillingRetryableError:
        raise
    except StripeError:
        # Don't log the Stripe customer/subscription identifiers here (flagged as
        # sensitive by code scanning); the subscription id is still carried in the
        # terminal error raised below.
        logger.warning("Permanent failure fetching Stripe customer during team resolution; treating as no team")
        customer = None
        customer_unreadable = True

    # A deleted customer comes back as a stub without metadata.
    metadata = getattr(customer, "metadata", None)
    if metadata and "team_key" in metadata:
        try:
            team = Workspace.objects.get(key=metadata["team_key"])
        except Workspace.DoesNotExist:
            pass
        else:
            logger.warning("Found team by customer metadata")
            return team, team.billing_plan_limits or {}

    if customer_unreadable:
        # No workspace holds these ids, and the customer that could have named one
        # would not load. Terminal either way, but whether the workspace still
        # exists is unknown, so this is not the quiet kind.
        raise StripeError("No workspace holds this subscription and its Stripe customer could not be read")

    # Definitively unresolved after every strategy → the workspace is gone. Keep the
    # message free of the Stripe subscription id (re-logged by the webhook view).
    raise Workspace.DoesNotExist("No workspace holds the subscription in this webhook event")


def _update_billing_from_subscription(
    team: Workspace, subscription: Any, webhook_id: str, created: int | None
) -> tuple[bool, str | None]:
    """Update team billing limits from subscription data within a transaction.

    Returns:
        Whether the event was applied, and the status it replaced, read under the
        lock. The event is not applied when it was already processed, is about a
        subscription the workspace has replaced, or is older than the newest event
        already applied.
    """
    with transaction.atomic():
        team = Workspace.objects.select_for_update().get(pk=team.pk)
        billing_limits: dict[str, Any] = (team.billing_plan_limits or {}).copy()

        if _was_applied(billing_limits, webhook_id, created):
            logger.info("Webhook already processed (checked after lock)")
            return False, None

        # While the stored subscription is live, an event for another one is
        # about the subscription a checkout replaced, and writing it back would
        # point the workspace at it. Read from the locked row: a checkout holds
        # this lock from cancelling the old subscription to storing the new one.
        stored_subscription_id = billing_limits.get("stripe_subscription_id")
        if (
            stored_subscription_id
            and stored_subscription_id != subscription.id
            and billing_limits.get("subscription_status") in LIVE_SUBSCRIPTION_STATUSES
        ):
            logger.info("Ignoring an event for a subscription the workspace has replaced")
            return False, None

        if _is_older_than_applied(billing_limits, created):
            logger.info("Ignoring a subscription event older than the last one applied")
            return False, None

        _best_effort("subscription cache invalidation", invalidate_subscription_cache, subscription.id, team.key)

        previous_status = billing_limits.get("subscription_status")
        billing_limits["subscription_status"] = subscription.status
        billing_limits["stripe_subscription_id"] = subscription.id
        if subscription.status != "trialing" and billing_limits.get("is_trial"):
            billing_limits["is_trial"] = False
            billing_limits["trial_days_remaining"] = 0
        billing_limits["last_updated"] = timezone.now().isoformat()
        billing_limits["last_processed_webhook_id"] = webhook_id
        _record_event_created(billing_limits, created, webhook_id)

        # The invoice event that starts or ends a payment failure can arrive after
        # this update and be ignored as older, so the grace period follows the
        # status here too, as it does in the Stripe sync.
        if subscription.status == "past_due" and not billing_limits.get("payment_failed_at"):
            billing_limits["payment_failed_at"] = timezone.now().isoformat()
        elif subscription.status in ("active", "trialing"):
            billing_limits.pop("payment_failed_at", None)

        from .stripe_sync import get_period_end_from_subscription

        next_billing_date = get_period_end_from_subscription(subscription, subscription.id)
        if next_billing_date:
            billing_limits["next_billing_date"] = next_billing_date

        previous_cancel_at_period_end = billing_limits.get("cancel_at_period_end", False)
        new_cancel_at_period_end = getattr(subscription, "cancel_at_period_end", False)
        cancel_at = getattr(subscription, "cancel_at", None)

        if parse_cancel_at(cancel_at) is not None:
            new_cancel_at_period_end = True
            logger.debug("cancel_at is set, treating as scheduled cancellation")

        if hasattr(subscription, "cancel_at_period_end") or cancel_at:
            billing_limits["cancel_at_period_end"] = new_cancel_at_period_end

            if not previous_cancel_at_period_end and new_cancel_at_period_end:
                if not billing_limits.get("scheduled_downgrade_plan"):
                    billing_limits["scheduled_downgrade_plan"] = "community"
                    logger.info("set scheduled_downgrade_plan to community")

            elif previous_cancel_at_period_end and not new_cancel_at_period_end:
                billing_limits.pop("scheduled_downgrade_plan", None)
                logger.info("User reactivated subscription, cleared scheduled downgrade")

        if billing_limits.get("stripe_subscription_id") and not billing_limits.get("stripe_customer_id"):
            if hasattr(subscription, "customer"):
                billing_limits["stripe_customer_id"] = subscription.customer
                logger.info("Setting missing stripe_customer_id from subscription")
            else:
                logger.warning("Could not find customer ID in subscription")

        # Real StripeObjects subclass dict, so ``subscription.items`` resolves to the
        # dict METHOD rather than the line-item list. Read items via subscript access
        # for dict-like payloads; fall back to attribute access for plain objects.
        if isinstance(subscription, dict):
            items_obj = subscription.get("items")
        else:
            items_obj = getattr(subscription, "items", None)
        items_data = None
        if items_obj is not None:
            items_data = items_obj.get("data") if isinstance(items_obj, dict) else getattr(items_obj, "data", None)

        # An ended subscription still lists its prices; reading the plan off them
        # would put the workspace back on the plan it stopped paying for.
        if items_data and subscription.status not in TERMINAL_SUBSCRIPTION_STATUSES:
            try:
                found_plan = None

                for item in items_data:
                    price_id = item.price.id
                    try:
                        found_plan = BillingPlan.objects.filter(
                            models.Q(stripe_price_monthly_id=price_id) | models.Q(stripe_price_annual_id=price_id)
                        ).first()
                        if found_plan:
                            break
                    except Exception as e:
                        logger.warning(f"Error resolving plan by price ID {price_id}: {e}")
                        continue

                if found_plan:
                    plan = found_plan
                else:
                    plan_key = subscription.metadata.get("plan_key", "business")
                    logger.warning("Could not find plan by price ID, falling back to metadata key")
                    plan = BillingPlan.objects.get(key=plan_key)

                team.billing_plan = plan.key
                billing_limits.update(
                    {
                        "max_products": plan.max_products,
                        "max_components": plan.max_components,
                    }
                )
            except BillingPlan.DoesNotExist as e:
                # Persisting subscription_status=active with stale limits here would
                # silently corrupt entitlements. Raise inside the atomic block so the
                # whole update rolls back and Stripe retries (self-heals a deploy/sync
                # race; alerts ops via the 5xx if the plan is genuinely missing).
                logger.critical("Billing plan not found during subscription update — not persisting stale limits")
                raise BillingRetryableError("Billing plan not found during subscription update") from e

        team.billing_plan_limits = billing_limits
        team.save()

        # Inside the block that recorded the event: if the downgrade fails, the
        # event is not marked applied and Stripe's retry runs it again, and no
        # newer event can be applied in between.
        if subscription.status in TERMINAL_SUBSCRIPTION_STATUSES:
            downgrade_ended_subscription(team.pk, subscription.id)

    if subscription.status == "trialing" and subscription.trial_end:
        try:
            handle_trial_period(subscription, team)
        except BillingRetryableError:
            # Transient handle_trial_period failures (a DB blip, etc.) are already
            # surfaced as BillingRetryableError by its
            # @handle_stripe_errors decorator — propagate so the event retries (5xx).
            raise
        except StripeError as e:
            # Defensive: handle_trial_period makes no Stripe calls today, so it cannot
            # raise a plain terminal StripeError — but if that ever changes, reclassify it
            # as retryable here rather than letting a trial-processing failure be
            # acknowledged with 200.
            raise BillingRetryableError(f"Trial-period processing failed: {e!s}") from e

    return True, previous_status


def _send_subscription_notifications(team: Workspace, status: str, previous_status: Any) -> None:
    """Send appropriate notifications based on subscription status *transitions*.

    A move to active sends nothing: the payment behind it sends its own receipt
    from ``handle_payment_succeeded``, and Stripe delivers the two events in
    either order.
    """
    if status == previous_status:
        return

    if status == "past_due":
        notify_billing_managers(team, email_notifications.notify_payment_past_due)
        logger.warning("Payment past due notification sent")

    elif status == "canceled":
        notify_billing_managers(team, email_notifications.notify_subscription_cancelled)
        logger.info("Subscription canceled notification sent")

    elif status in ["incomplete", "incomplete_expired"]:
        notify_billing_managers(team, email_notifications.notify_payment_failed, None)
        logger.warning("Initial payment failed notification sent")


@handle_stripe_errors
def handle_subscription_deleted(subscription: Any, event: Any = None) -> None:
    """Handle subscription deletion events.

    Args:
        subscription: Stripe subscription object
        event: Optional Stripe event object for idempotency checking
    """
    try:
        team, _ = _resolve_team_from_subscription(subscription)

        webhook_id = generate_webhook_id(event, subscription, prefix="del")
        # Never ignored as older: Stripe does not revive a deleted subscription, so
        # the deletion holds whatever newer event was applied first.
        created = _event_created(event)

        with transaction.atomic():
            # Decided from the locked row. A checkout cancels the subscription it
            # replaces while holding this lock, and Stripe can send this event before
            # that checkout commits, so the row found above can predate the switch.
            team = Workspace.objects.select_for_update().get(pk=team.pk)
            billing_limits = team.billing_plan_limits or {}

            if billing_limits.get("stripe_subscription_id") != subscription.id:
                logger.info("Ignoring the end of a subscription the workspace has replaced")
                return

            # A newer update replaces last_processed_webhook_id, so a deletion keeps its
            # id under its own key as well, to catch a resend that arrives after it.
            if billing_limits.get("last_deletion_webhook_id") == webhook_id or _was_applied(
                billing_limits, webhook_id, created
            ):
                logger.info("Webhook already processed for deleted subscription, skipping")
                return

            cancel_at_period_end = billing_limits.get("cancel_at_period_end", False)
            scheduled_downgrade_plan = billing_limits.get("scheduled_downgrade_plan")

            if cancel_at_period_end and scheduled_downgrade_plan:
                logger.info("Processing scheduled downgrade")

                try:
                    target_plan = BillingPlan.objects.get(key=scheduled_downgrade_plan)
                except BillingPlan.DoesNotExist:
                    logger.error("Target plan not found for scheduled downgrade")
                    billing_limits = (team.billing_plan_limits or {}).copy()
                    billing_limits["subscription_status"] = "canceled"
                    billing_limits["last_updated"] = timezone.now().isoformat()
                    billing_limits.pop("scheduled_downgrade_plan", None)
                    billing_limits["cancel_at_period_end"] = False
                    billing_limits["last_processed_webhook_id"] = webhook_id
                    billing_limits["last_deletion_webhook_id"] = webhook_id
                    _record_event_created(billing_limits, created, webhook_id)
                    team.billing_plan_limits = billing_limits
                    team.save()
                    downgrade_ended_subscription(team.pk, subscription.id)
                else:
                    exceeded_resources = usage_over(team, target_plan)

                    if exceeded_resources:
                        existing_limits: dict[str, Any] = (team.billing_plan_limits or {}).copy()
                        existing_limits.update(
                            {
                                "downgrade_exceeded": True,
                                "subscription_status": "canceled",
                                "payment_failed_at": timezone.now().isoformat(),
                                "last_updated": timezone.now().isoformat(),
                                "last_processed_webhook_id": webhook_id,
                                "last_deletion_webhook_id": webhook_id,
                            }
                        )
                        _record_event_created(existing_limits, created, webhook_id)
                        if "stripe_customer_id" not in existing_limits:
                            if hasattr(subscription, "customer"):
                                existing_limits["stripe_customer_id"] = subscription.customer

                        existing_limits.pop("scheduled_downgrade_plan", None)
                        existing_limits["cancel_at_period_end"] = False

                        team.billing_plan_limits = existing_limits
                        team.save()

                        # Over the limits or not, nobody pays for the plan now. Existing
                        # resources stay; the Community limits stop new ones.
                        downgrade_ended_subscription(team.pk, subscription.id)
                        logger.warning(f"Downgraded over Community limits: {', '.join(exceeded_resources)}")
                    else:
                        existing_limits = (team.billing_plan_limits or {}).copy()
                        existing_limits.update(
                            {
                                "max_products": target_plan.max_products,
                                "max_components": target_plan.max_components,
                                "subscription_status": "canceled",
                                "cancel_at_period_end": False,
                                "last_updated": timezone.now().isoformat(),
                                "last_processed_webhook_id": webhook_id,
                                "last_deletion_webhook_id": webhook_id,
                            }
                        )
                        _record_event_created(existing_limits, created, webhook_id)
                        if "stripe_customer_id" not in existing_limits:
                            if hasattr(subscription, "customer"):
                                existing_limits["stripe_customer_id"] = subscription.customer

                        existing_limits.pop("scheduled_downgrade_plan", None)

                        team.billing_plan = target_plan.key
                        team.billing_plan_limits = existing_limits
                        team.save()

                        if target_plan.key == BillingPlan.KEY_COMMUNITY:
                            apply_community_downgrade(team)

                        logger.info(f"Completed downgrade to {target_plan.key}")
            else:
                billing_limits = (team.billing_plan_limits or {}).copy()
                billing_limits["subscription_status"] = "canceled"
                billing_limits["last_updated"] = timezone.now().isoformat()
                billing_limits["last_processed_webhook_id"] = webhook_id
                billing_limits["last_deletion_webhook_id"] = webhook_id
                _record_event_created(billing_limits, created, webhook_id)
                team.billing_plan_limits = billing_limits
                team.save()
                downgrade_ended_subscription(team.pk, subscription.id)

        _best_effort("subscription cache invalidation", invalidate_subscription_cache, subscription.id, team.key)

        _best_effort(
            "subscription ended notification",
            notify_billing_managers,
            team,
            email_notifications.notify_subscription_ended,
        )
        logger.info("Subscription ended notification sent")

        from sbomify.apps.core.posthog_service import capture, group_identify

        workspace_key = team.key
        distinct_id = workspace_key or "system"
        capture(
            distinct_id,
            "billing:subscription_canceled",
            {"plan": team.billing_plan or ""},
            groups={"workspace": workspace_key} if workspace_key else None,
        )
        if workspace_key:
            group_identify(
                "workspace",
                workspace_key,
                {"billing_plan": team.billing_plan, "subscription_status": "canceled"},
            )

        logger.info("Subscription canceled")

    except Exception as e:
        _raise_classified_webhook_error(e)


def _invoice_subscription_id(invoice: Any) -> str | None:
    """The subscription an invoice bills, from either payload shape.

    API version 2025-03-31 moved it from ``invoice.subscription`` to
    ``invoice.parent.subscription_details.subscription``. Webhook payloads follow
    the endpoint's version rather than the pinned one, so both shapes arrive.
    """
    details = getattr(getattr(invoice, "parent", None), "subscription_details", None)
    subscription_id: str | None = getattr(invoice, "subscription", None) or getattr(details, "subscription", None)
    return subscription_id


def _team_for_paid_invoice(invoice: Any, subscription_id: str) -> Workspace | None:
    """The workspace holding the subscription a paid invoice bills, or None if none ever will.

    A checkout's first invoice (``billing_reason`` ``subscription_create``) can arrive
    before ``checkout.session.completed`` has stored the new subscription. When the
    customer still leads to a workspace, raise ``BillingEventTooEarlyError`` so Stripe
    redelivers the invoice once the checkout has landed, instead of reporting the
    workspace as gone. A subscription that has ended is never stored: a newer checkout
    superseded it, or it ended before its own checkout landed.
    """
    try:
        return Workspace.objects.get(billing_plan_limits__stripe_subscription_id=subscription_id)
    except Workspace.DoesNotExist:
        if getattr(invoice, "billing_reason", None) != "subscription_create":
            raise

    team, _ = _resolve_team_from_subscription(SimpleNamespace(id=subscription_id, customer=invoice.customer))
    if stripe_client.get_subscription(subscription_id).status in TERMINAL_SUBSCRIPTION_STATUSES:
        return None
    raise BillingEventTooEarlyError(f"Workspace {team.key} has not stored the subscription for this invoice yet")


@handle_stripe_errors
def handle_payment_failed(invoice: Any, event: Any = None) -> None:
    """Handle payment failure events.

    Args:
        invoice: Stripe invoice object
        event: Optional Stripe event object for idempotency checking
    """
    subscription_id = _invoice_subscription_id(invoice)
    if not subscription_id:
        logger.error("No subscription found in invoice")
        return

    try:
        team = Workspace.objects.get(billing_plan_limits__stripe_subscription_id=subscription_id)
        billing_limits = team.billing_plan_limits or {}

        webhook_id = getattr(event, "id", None) or f"inv_fail_{invoice.id}_{invoice.created}"
        last_processed_id = billing_limits.get("last_processed_webhook_id")

        if last_processed_id == webhook_id:
            logger.info(f"Payment failed webhook already processed for invoice {invoice.id}, skipping")
            return

        with transaction.atomic():
            team = Workspace.objects.select_for_update().get(pk=team.pk)
            billing_limits = (team.billing_plan_limits or {}).copy()
            created = _event_created(event)
            if _was_applied(billing_limits, webhook_id, created):
                logger.info("Payment failed webhook already processed (checked after lock)")
                return
            if billing_limits.get("subscription_status") == "canceled":
                logger.info("Ignoring a payment failure for a canceled subscription")
                return
            if _is_older_than_applied(billing_limits, created):
                logger.info("Ignoring a payment failure older than the last event applied")
                return
            billing_limits["subscription_status"] = "past_due"
            billing_limits["last_updated"] = timezone.now().isoformat()
            # Keep the FIRST failure time so the grace period counts down. Stripe retries the
            # invoice, and resetting this to now() on every failed-payment event kept the grace
            # window from ever expiring. Guard on falsy (not just absent) so a None/"" doesn't
            # slip through, matching stripe_sync's handling.
            if not billing_limits.get("payment_failed_at"):
                billing_limits["payment_failed_at"] = timezone.now().isoformat()
            billing_limits["last_processed_webhook_id"] = webhook_id
            _record_event_created(billing_limits, created, webhook_id)
            team.billing_plan_limits = billing_limits
            team.save()

        _best_effort("invoice cache invalidation", invalidate_subscription_cache, subscription_id, team.key)

        _best_effort(
            "payment failed notification",
            notify_billing_managers,
            team,
            email_notifications.notify_payment_failed,
            invoice.id,
        )
        logger.warning(f"Payment failed notification sent (invoice {invoice.id})")

        from sbomify.apps.core.posthog_service import capture

        workspace_key = team.key
        distinct_id = workspace_key or "system"
        capture(
            distinct_id,
            "billing:payment_failed",
            {"invoice_id": invoice.id, "plan": team.billing_plan or ""},
            groups={"workspace": workspace_key} if workspace_key else None,
        )

        logger.warning("Payment failed")

    except Exception as e:
        _raise_classified_webhook_error(e)


@handle_stripe_errors
def handle_payment_succeeded(invoice: Any, event: Any = None) -> None:
    """Handle payment success events.

    Args:
        invoice: Stripe invoice object
        event: Optional Stripe event object for idempotency checking
    """
    subscription_id = _invoice_subscription_id(invoice)
    if not subscription_id:
        logger.error("No subscription found in invoice")
        return

    try:
        team = _team_for_paid_invoice(invoice, subscription_id)
        if team is None:
            logger.info("Ignoring the first payment of a subscription that has ended and is not stored")
            return
        billing_limits = team.billing_plan_limits or {}

        webhook_id = getattr(event, "id", None) or f"inv_succ_{invoice.id}_{invoice.created}"

        if _payment_already_recorded(billing_limits, webhook_id):
            logger.info(f"Payment succeeded webhook already processed for invoice {invoice.id}, skipping")
            return

        next_billing_date = None
        if subscription_id:
            from .stripe_sync import current_period_end

            try:
                subscription = stripe_client.get_subscription(subscription_id)
                if period_end := current_period_end(subscription):
                    next_billing_date = datetime.datetime.fromtimestamp(
                        period_end, tz=datetime.timezone.utc
                    ).isoformat()
            except Exception as e:
                logger.warning(f"Failed to fetch subscription for next billing date: {e}")

        with transaction.atomic():
            team = Workspace.objects.select_for_update().get(pk=team.pk)
            billing_limits = (team.billing_plan_limits or {}).copy()
            if _payment_already_recorded(billing_limits, webhook_id):
                logger.info("Payment succeeded webhook already processed (checked after lock)")
                return
            created = _event_created(event)
            # A payment that went through stays true however late its event arrives, so it
            # is recorded, acknowledged and counted either way. Only an event no newer one
            # has replaced moves the status, and never off canceled: Stripe does not revive
            # a deleted subscription.
            if billing_limits.get("subscription_status") == "canceled":
                logger.info("Recording a payment for a canceled subscription, status unchanged")
            elif _is_older_than_applied(billing_limits, created):
                logger.info("Recording a payment older than the last event applied, status unchanged")
            elif not invoice.amount_paid:
                # A trial opens with an invoice for zero that counts as paid. It proves
                # nothing about the status, which the subscription's own events carry.
                logger.info("Recording an invoice for zero, status unchanged")
            else:
                billing_limits["subscription_status"] = "active"
                # Payment recovered — clear the failure marker so the grace window resets for any
                # future failure episode. The "keep first failure time" guard on the failed-payment
                # webhook would otherwise reuse this stale timestamp and treat the next failure as
                # already past grace.
                billing_limits.pop("payment_failed_at", None)
                _record_event_created(billing_limits, created, webhook_id)
            billing_limits["last_updated"] = timezone.now().isoformat()
            billing_limits["last_payment_amount"] = invoice.amount_paid / 100.0 if invoice.amount_paid else 0.0
            billing_limits["last_payment_currency"] = invoice.currency
            # Its own key, so recording a payment never displaces the id the other handlers
            # use to catch a resend of the last event they applied.
            billing_limits["last_payment_webhook_id"] = webhook_id

            if next_billing_date:
                billing_limits["next_billing_date"] = next_billing_date

            team.billing_plan_limits = billing_limits
            team.save()

        _best_effort("invoice cache invalidation", invalidate_subscription_cache, subscription_id, team.key)

        if invoice.amount_paid:
            _best_effort(
                "payment succeeded notification",
                notify_billing_managers,
                team,
                email_notifications.notify_payment_succeeded,
            )
            logger.info("Payment successful notification sent")

        from sbomify.apps.core.posthog_service import capture

        amount = invoice.amount_paid / 100.0 if invoice.amount_paid else 0.0
        workspace_key = team.key
        distinct_id = workspace_key or "system"
        capture(
            distinct_id,
            "billing:payment_succeeded",
            {
                "amount": amount,
                "currency": invoice.currency or "usd",
                "invoice_id": invoice.id,
                "plan": team.billing_plan or "",
            },
            groups={"workspace": workspace_key} if workspace_key else None,
        )

    except Exception as e:
        _raise_classified_webhook_error(e)


def get_current_limits(team: Workspace) -> dict[str, Any]:
    """
    Get current billing limits for a team.

    Args:
        team: Team object

    Returns:
        Dictionary with current limits (max_products, max_components)
    """
    if not is_billing_enabled():
        return get_unlimited_plan_limits()

    if not team.billing_plan:
        return get_unlimited_plan_limits()

    try:
        plan = BillingPlan.objects.get(key=team.billing_plan)
        return {
            "max_products": plan.max_products,
            "max_components": plan.max_components,
            "max_users": plan.max_users,
            "subscription_status": team.billing_plan_limits.get("subscription_status", "active")
            if team.billing_plan_limits
            else "active",
        }
    except BillingPlan.DoesNotExist:
        return get_unlimited_plan_limits()


@handle_stripe_errors
def handle_checkout_completed(session: Any) -> None:
    """Handle checkout session completed events."""
    # Accept "paid" (normal checkout) and "no_payment_required" (trial with card collection)
    if session.payment_status not in {"paid", "no_payment_required"}:
        logger.error("Payment status was not valid: %s", session.payment_status)
        return

    workspace_key = session.metadata.get("team_key")
    if not workspace_key:
        logger.error("No team key found in session metadata")
        return

    try:
        team = Workspace.objects.get(key=workspace_key)

        # Idempotency: a redelivery of the same checkout session must short-circuit
        # BEFORE the outbound Stripe calls (get_subscription / cancel_subscription),
        # otherwise each retry re-issues them. Keyed on the session id since the view
        # dispatches this handler without an event object.
        if (team.billing_plan_limits or {}).get("last_processed_checkout_session") == session.id:
            logger.info("Checkout session %s already processed for team %s, skipping", session.id, workspace_key)
            return

        plan_key = session.metadata.get("plan_key", "business")
        plan = BillingPlan.objects.get(key=plan_key)

        subscription = stripe_client.get_subscription(session.subscription)
        if subscription.status in TERMINAL_SUBSCRIPTION_STATUSES:
            logger.info("Ignoring a checkout whose subscription has ended")
            return

        with transaction.atomic():
            team = Workspace.objects.select_for_update().get(pk=team.pk)

            # Re-check under the row lock: the unlocked guard above closes the common
            # sequential-redelivery case, but two concurrent deliveries could both pass
            # it before either committed. The lock serializes them here.
            if (team.billing_plan_limits or {}).get("last_processed_checkout_session") == session.id:
                logger.info("Checkout session %s already processed (checked after lock), skipping", session.id)
                return

            # Cancelled under the lock, as the checkout return does: Stripe reports the
            # cancel at once, and that event must find the new subscription stored.
            existing_subscription_id = (team.billing_plan_limits or {}).get("stripe_subscription_id")

            if existing_subscription_id and existing_subscription_id != session.subscription:
                logger.info("Canceling old subscription to prevent double billing")
                try:
                    if not replace_stored_subscription(existing_subscription_id, subscription):
                        # Two checkouts completed and the newer one is stored already.
                        stripe_client.cancel_subscription(session.subscription)
                        logger.info("Canceled the subscription of a checkout that a newer one superseded")
                        return
                except StripeError as e:
                    # A failed cancel (often a transient Stripe outage) must NOT be
                    # acknowledged: returning 200 strands both subscriptions active
                    # (double billing) with no retry. Raise retryable so Stripe
                    # re-delivers; a persistent failure exhausts retries and alerts.
                    logger.critical(
                        "CRITICAL: Failed to cancel old subscription: %s. "
                        "Both subscriptions would be active — deferring via retry.",
                        e,
                    )
                    raise BillingRetryableError(
                        "Cannot complete checkout yet: failed to cancel existing subscription; "
                        "retrying to avoid leaving both subscriptions active."
                    ) from e
                except Exception as e:
                    logger.critical(
                        "CRITICAL: Unexpected error canceling old subscription: %s. "
                        "Both subscriptions would be active — deferring via retry.",
                        e,
                    )
                    raise BillingRetryableError(
                        "Cannot complete checkout yet: unexpected error canceling existing subscription; "
                        "retrying to avoid leaving both subscriptions active."
                    ) from e

            team.billing_plan = plan.key
            team.has_selected_billing_plan = True
            billing_limits: dict[str, Any] = {
                "max_products": plan.max_products,
                "max_components": plan.max_components,
                "stripe_customer_id": session.customer,
                "stripe_subscription_id": session.subscription,
                "subscription_status": subscription.status,
                "last_updated": timezone.now().isoformat(),
                "last_payment_amount": session.amount_total / 100.0 if session.amount_total else 0.0,
                "last_payment_currency": session.currency,
                "last_processed_checkout_session": session.id,
            }

            from .stripe_sync import current_period_end

            if period_end := current_period_end(subscription):
                next_billing_date = datetime.datetime.fromtimestamp(period_end, tz=datetime.timezone.utc).isoformat()
                billing_limits["next_billing_date"] = next_billing_date

            if subscription.status == "trialing":
                billing_limits.update({"is_trial": True, "trial_end": subscription.trial_end})

            team.billing_plan_limits = billing_limits
            team.save()

        if subscription.status == "trialing":
            # Runs after the idempotency marker is committed: a transient failure here
            # returns 5xx, but the redelivery short-circuits on the marker rather than
            # re-running this step. That is a deliberate trade-off — re-running would
            # risk a duplicate trial-ending email, since handle_trial_period is not
            # idempotent — and the trial markers/expiry downgrade are reconciled by the
            # subsequent customer.subscription.updated event and the trial-sync cron.
            handle_trial_period(subscription, team)

        logger.info("Successfully processed checkout session for team %s", workspace_key)

        from sbomify.apps.core.posthog_service import capture, group_identify

        amount = session.amount_total / 100.0 if session.amount_total else 0.0
        if workspace_key:
            capture(
                workspace_key,
                "billing:checkout_completed",
                {
                    "plan": plan.key,
                    "amount": amount,
                    "currency": session.currency or "usd",
                    "subscription_status": subscription.status,
                },
                groups={"workspace": workspace_key},
            )
            group_identify(
                "workspace", workspace_key, {"billing_plan": plan.key, "subscription_status": subscription.status}
            )

    except Exception as e:
        # Workspace.DoesNotExist -> terminal; a missing BillingPlan / unexpected failure -> retryable
        # (don't drop a paid checkout). See _raise_classified_webhook_error.
        _raise_classified_webhook_error(e)


@handle_stripe_errors
def handle_price_updated(price: Any, event: Any = None) -> None:
    """Handle price update/created events from Stripe.

    When a price is updated or created in Stripe, sync it to the corresponding BillingPlan.
    Also handles cases where plans don't have Stripe IDs yet by finding matching plans.

    Args:
        price: Stripe price object
        event: Optional Stripe event object for idempotency checking
    """
    from .stripe_sync import sync_plan_prices_from_stripe

    try:
        price_id = price.id if hasattr(price, "id") else price.get("id")
        price_obj = price if hasattr(price, "product") else None

        plan = BillingPlan.objects.filter(
            models.Q(stripe_price_monthly_id=price_id) | models.Q(stripe_price_annual_id=price_id)
        ).first()

        if not plan and price_obj:
            try:
                product_id = (
                    price_obj.product
                    if isinstance(price_obj.product, str)
                    else price_obj.product.id
                    if hasattr(price_obj.product, "id")
                    else None
                )
                if product_id:
                    plan = BillingPlan.objects.filter(stripe_product_id=product_id).first()

                    if not plan:
                        try:
                            product = stripe_client.get_product(product_id)
                            if product and product.name:
                                plan = BillingPlan.objects.filter(name__iexact=product.name).first()
                                if plan:
                                    logger.info(f"Matched plan {plan.key} by product name '{product.name}'")
                        except Exception as e:
                            logger.debug(f"Error fetching product for name matching: {e}")

            except Exception as e:
                logger.debug(f"Error trying to find plan by product: {e}")

        if not plan:
            logger.debug(
                f"Price {price_id} updated but no matching plan found. "
                "This is normal for prices not yet associated with plans."
            )
            return

        logger.info(f"Price {price_id} updated, syncing plan {plan.key}")

        results = sync_plan_prices_from_stripe(plan_key=plan.key)

        if results["synced"] > 0:
            logger.info(f"Successfully synced prices for plan {plan.key} after price update")
        elif results["errors"]:
            logger.warning(f"Errors syncing prices for plan {plan.key} after price update: {results['errors']}")

    except Exception as e:
        logger.error("Error processing price update: %s", str(e), exc_info=True)
        raise StripeError(f"Error processing price update: {e!s}")
