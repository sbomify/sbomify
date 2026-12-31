"""
Shared utility functions for the billing module.

Consolidates helpers, utilities, and shared constants used across billing views, APIs, and processing.
"""

from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING, Any, Callable

from django.core.cache import cache
from django.utils import timezone

from sbomify.apps.core.authz import ADMINISTER
from sbomify.apps.teams.models import Member
from sbomify.logging import getLogger

from .stripe_client import PAYMENT_FAILED_STATUSES

if TYPE_CHECKING:
    from sbomify.apps.teams.models import Workspace


logger = getLogger(__name__)

# Shared rate-limit defaults (used by views.py and apis.py)
RATE_LIMIT = 5
RATE_LIMIT_PERIOD = 60


def require_billing_manager(team: Workspace, user: Any) -> tuple[bool, str]:
    """Check if user may manage the team's billing.

    Billing is the ``ADMINISTER`` tier (owners and admins), not owner-only:
    admins are near-owners, differing only in that they cannot remove an owner
    or delete the workspace.

    Returns:
        (True, "") if permitted, (False, error_message) otherwise.
    """
    permitted = team.members.filter(member__user=user, member__role__in=ADMINISTER).exists()
    if not permitted:
        return False, "Only workspace owners and admins can change billing plans"
    return True, ""


def generate_webhook_id(event: Any, obj: Any, prefix: str = "sub") -> str:
    """Generate a deterministic webhook ID for idempotency.

    Uses event.id when available, falls back to obj ID + updated timestamp.
    When 'updated' is missing, includes the current epoch second to avoid
    static keys that silently drop subsequent legitimate webhooks.
    """
    if event:
        event_id = getattr(event, "id", None)
        if event_id:
            return str(event_id)

    obj_id = getattr(obj, "id", None) or (obj.get("id") if isinstance(obj, dict) else None)
    obj_updated = getattr(obj, "updated", None) or (obj.get("updated") if isinstance(obj, dict) else None)

    if obj_id and obj_updated:
        return f"{prefix}_{obj_id}_{obj_updated}"
    elif obj_id:
        epoch_us = int(timezone.now().timestamp() * 1_000_000)
        logger.warning("No 'updated' field on %s %s; using epoch-based webhook_id", prefix, obj_id)
        return f"{prefix}_{obj_id}_{epoch_us}"

    obj_repr = repr(obj)[:100] if obj else "none"
    deterministic_hash = hashlib.sha256(f"{prefix}_{obj_repr}".encode()).hexdigest()[:12]
    logger.critical("Unable to determine object ID for webhook_id; using repr-based hash")
    return f"{prefix}_noid_{deterministic_hash}"


def notify_billing_managers(team: Workspace, notification_fn: Callable[..., Any], *args: Any, **kwargs: Any) -> None:
    """Send a notification to everyone who can act on it — owners and admins.

    Notifications follow the capability: admins control the subscription, so a
    past-due or plan-limit notice that only reached owners would go to people who
    may not be the ones able to fix it.

    Args:
        team: Team instance
        notification_fn: Callable(team, member, *args, **kwargs)
    """
    # select_related("user"): the notification functions read member.user (see
    # billing.email_notifications._get_base_context), so without it each recipient
    # costs an extra query — and this now fans out to admins as well as owners.
    for member in Member.objects.filter(team=team, role__in=ADMINISTER).select_related("user"):
        notification_fn(team, member, *args, **kwargs)


def check_rate_limit(key: str, limit: int = 5, period: int = 60) -> bool:
    """Check if rate limit is exceeded. Uses atomic cache operations.

    Returns True if rate limit exceeded, False otherwise.

    Fails closed: if the cache is unavailable after retries, returns True
    (rate-limited) to protect billing endpoints from abuse.

    Skips rate limiting when DummyCache is configured (dev/test environments).
    """
    from django.conf import settings

    backend = settings.CACHES.get("default", {}).get("BACKEND", "")
    if "DummyCache" in backend:
        return False

    cache_key = f"ratelimit:{key}"
    count: int | None = None
    for _attempt in range(2):
        try:
            cache.add(cache_key, 0, period)
            count = cache.incr(cache_key)
            break
        except ValueError:
            cache.set(cache_key, 0, period)
    if count is None:
        logger.warning("Rate limit cache unavailable for %s — failing closed", cache_key)
        return True
    return count > limit


def handle_community_downgrade_visibility(team: Workspace) -> None:
    """Set all components and products to PUBLIC when downgrading to community plan.

    Logs an audit trail of the visibility change for traceability.
    """
    from sbomify.apps.sboms.models import Component, Product
    from sbomify.apps.security_advisories.signals import track_component_changes

    components = Component.objects.filter(team=team).exclude(visibility=Component.Visibility.PUBLIC)
    with track_component_changes(components.values_list("pk", flat=True)):
        affected = components.update(visibility=Component.Visibility.PUBLIC)
    if affected > 0:
        logger.warning(
            "Community downgrade: set %d component(s) to PUBLIC for team %s",
            affected,
            team.key,
        )

    # One save each, not a bulk update: the CSAF feed marker listens on product saves.
    private_products = list(Product.objects.filter(team=team, is_public=False))
    for product in private_products:
        product.is_public = True
        product.save(update_fields=["is_public"])
    if private_products:
        logger.warning(
            "Community downgrade: set %d product(s) to PUBLIC for team %s",
            len(private_products),
            team.key,
        )


def apply_community_downgrade(team: Workspace) -> None:
    """Apply Community's rules to a workspace that has just left a paid plan.

    ``team`` must already carry the Community plan: the plugins it keeps are the
    ones that plan includes.
    """
    from sbomify.apps.plugins.utils import drop_plugins_outside_plan

    handle_community_downgrade_visibility(team)
    dropped = drop_plugins_outside_plan(team)
    if dropped:
        logger.info("Community downgrade: disabled %s for team %s", ", ".join(dropped), team.key)


def track_payment_failure(limits: dict[str, Any]) -> None:
    """Keep the date that starts the grace period in line with the stored status.

    A failed payment keeps its first date, and without one the grace period would never
    end. A paid subscription has none, or the next failure would get no grace period.
    """
    status = limits.get("subscription_status")
    if status in PAYMENT_FAILED_STATUSES:
        limits["payment_failed_at"] = limits.get("payment_failed_at") or timezone.now().isoformat()
    elif status in ("active", "trialing"):
        limits.pop("payment_failed_at", None)


def store_subscription_status(team: Workspace, status: str) -> bool:
    """Store the status Stripe gave for the subscription ``team`` was loaded with.

    ``team`` was loaded before Stripe was asked. A checkout or an event that changed
    the workspace meanwhile knows better, so then nothing is written. Returns
    whether the status was stored.
    """
    from django.db import transaction

    from sbomify.apps.teams.models import Workspace

    loaded = team.billing_plan_limits or {}
    with transaction.atomic():
        locked = Workspace.objects.select_for_update().get(pk=team.pk)
        limits = locked.billing_plan_limits or {}
        if any(limits.get(key) != loaded.get(key) for key in ("stripe_subscription_id", "subscription_status")):
            logger.info("Workspace %s changed while Stripe was queried; leaving it alone", locked.key)
            return False
        limits["subscription_status"] = status
        limits["is_trial"] = status == "trialing"
        if status != "trialing":
            limits["trial_days_remaining"] = 0
        track_payment_failure(limits)
        limits["last_updated"] = limits["last_synced_from_stripe"] = timezone.now().isoformat()
        locked.billing_plan_limits = limits
        locked.save()
    return True


def downgrade_ended_subscription(team_pk: int, subscription_id: str | None = None) -> bool:
    """Move a workspace whose subscription ended onto Community.

    Every path that learns a subscription ended calls this, so none of them can
    leave the workspace on the paid plan it no longer pays for. Enterprise plans
    are set by hand rather than by Stripe, so they stay put. Returns whether the
    plan changed.

    ``subscription_id`` is the subscription the caller saw end. When given, a
    workspace that stores a different one is left alone: a checkout replaced it
    while the caller was asking Stripe, and the new one may be live.
    """
    from django.db import transaction

    from sbomify.apps.teams.models import Workspace

    from .models import BillingPlan

    with transaction.atomic():
        team = Workspace.objects.select_for_update().get(pk=team_pk)
        if (
            subscription_id is not None
            and (team.billing_plan_limits or {}).get("stripe_subscription_id") != subscription_id
        ):
            return False
        if team.billing_plan in (BillingPlan.KEY_COMMUNITY, BillingPlan.KEY_ENTERPRISE):
            return False
        limits = (team.billing_plan_limits or {}).copy()
        limits.update(get_community_plan_limits())
        # The downgrade a scheduled cancel was waiting for has now happened.
        limits.pop("scheduled_downgrade_plan", None)
        limits["cancel_at_period_end"] = False
        team.billing_plan = BillingPlan.KEY_COMMUNITY
        team.billing_plan_limits = limits
        team.save()
        # Under the same row lock as the plan change: a new subscription landing in
        # between would restore the paid plan, and publishing afterwards would
        # then act on a workspace that pays again.
        apply_community_downgrade(team)

    logger.info("Subscription ended: moved workspace %s to Community", team.key)
    return True


def get_community_plan_limits() -> dict[str, int | None]:
    """Return the standard limits dict for community plan.

    Callers should merge this with their existing billing_plan_limits
    inside their own transaction context.
    """
    from .models import BillingPlan

    try:
        plan = BillingPlan.objects.get(key=BillingPlan.KEY_COMMUNITY)
        return {
            "max_products": plan.max_products,
            "max_components": plan.max_components,
        }
    except BillingPlan.DoesNotExist:
        logger.critical("Community BillingPlan missing — returning unlimited limits")
        return {
            "max_products": None,
            "max_components": None,
        }


CHECKOUT_LOCK_TTL = 300  # 5 minutes


def acquire_checkout_lock(workspace_key: str) -> bool:
    """Acquire a cache-based lock to prevent concurrent checkout sessions for a team.

    Returns True if lock acquired, False if another checkout is already in progress.
    """
    return cache.add(f"checkout_lock:{workspace_key}", 1, CHECKOUT_LOCK_TTL)


def release_checkout_lock(workspace_key: str) -> None:
    """Release the checkout session lock for a team."""
    cache.delete(f"checkout_lock:{workspace_key}")


# ---------------------------------------------------------------------------
# Parsing / formatting utilities (merged from billing_utils.py)
# ---------------------------------------------------------------------------


def parse_cancel_at(cancel_at: Any) -> int | None:
    """Parse cancel_at from a Stripe subscription into an int timestamp or None.

    Handles int, float, string, and non-convertible types gracefully.
    """
    if cancel_at is None:
        return None

    if isinstance(cancel_at, (int, float)):
        return int(cancel_at) if cancel_at > 0 else None

    try:
        value = int(cancel_at)
        return value if value > 0 else None
    except (TypeError, ValueError, AttributeError):
        return None


def mask_email(email: str) -> str:
    """Mask an email address for safe logging. e.g. 'john@example.com' -> 'j***@example.com'."""
    if not email:
        return "***"
    local, sep, domain = email.partition("@")
    if not local or not sep or not domain:
        return "***"
    if len(local) <= 1:
        return f"****@{domain}"
    return f"{local[0]}***@{domain}"
