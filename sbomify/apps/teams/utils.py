"""Utility code used throughout the app"""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any, cast
from urllib.parse import urlparse

from django.conf import settings
from django.contrib import messages
from django.db import transaction
from django.http import HttpRequest, HttpResponse, HttpResponseRedirect
from django.shortcuts import redirect
from django.template.defaultfilters import pluralize
from django.utils import timezone

from sbomify.apps.billing.billing_processing import get_resource_limit
from sbomify.apps.billing.config import get_unlimited_plan_limits, is_billing_enabled
from sbomify.apps.billing.models import BillingPlan
from sbomify.apps.billing.stripe_cache import get_subscription_cancel_at_period_end
from sbomify.apps.billing.stripe_client import get_stripe_client
from sbomify.apps.core.models import User
from sbomify.apps.core.posthog_service import capture_for_request
from sbomify.apps.core.queries import get_team_asset_count
from sbomify.apps.core.utils import number_to_random_token
from sbomify.logging import getLogger

from .models import Invitation, Member, Workspace, get_team_name_for_user
from .queries import invitation_email

# Valid tab names for team settings - used for input validation
# Names still linked to by fragment that have no settings page of their own.
# Kept as literals so a redirect to one cannot carry a request-derived string.
FRAGMENT_ONLY_TABS: tuple[str, ...] = ("integrations",)

ALLOWED_TABS = frozenset(
    {
        "general",
        "members",
        "tokens",
        "trust-center",
        "controls",
        "contact-profiles",
        "integrations",
        "billing",
        "branding",
    }
)


def find_invitation_by_token(token: Any, **filters: Any) -> Invitation | None:
    """Look up an invitation by token, treating an unusable token as no match.

    ``Invitation.token`` is a UUIDField, so a truncated or mangled invite link —
    mail clients wrap long URLs, and the legacy links carried a numeric id rather
    than a token — reaches the ORM as a string it cannot coerce and raises
    ValidationError straight out of the query. A bad link is a missing invitation,
    which every caller here already handles, not a 500.
    """
    try:
        uuid.UUID(str(token))
    except (AttributeError, TypeError, ValueError):
        return None

    return Invitation.objects.filter(token=token, **filters).first()


def redirect_to_team_settings(workspace_key: str, active_tab: str | None = None) -> HttpResponseRedirect:
    """
    Return a redirect response to team settings, optionally with a validated tab anchor.

    Args:
        workspace_key: The workspace key to redirect
        active_tab: Optional tab name to append as URL fragment (validated against ALLOWED_TABS)

    Returns:
        HttpResponseRedirect to the team settings page
    """
    from django.shortcuts import redirect
    from django.urls import reverse

    # Validate workspace_key exists to prevent open redirect vulnerabilities
    if not Workspace.objects.filter(key=workspace_key).exists():
        return redirect("workspaces:teams_dashboard")

    # Each section is its own page, so a known tab is a URL rather than a
    # fragment — the browser lands on the section directly instead of loading the
    # index and being bounced by script.
    from sbomify.apps.teams.settings_tabs import TABS_BY_KEY

    if active_tab and active_tab in TABS_BY_KEY:
        return redirect("workspaces:team_settings_tab", workspace_key=workspace_key, tab=active_tab)

    base_url = reverse("workspaces:team_settings", kwargs={"workspace_key": workspace_key})
    # The names still in ALLOWED_TABS with no page of their own keep the old
    # fragment, so links to them are not broken by the move.
    #
    # The fragment is taken from this tuple rather than interpolated from the
    # argument. Equality proves the two are the same string, but only the
    # literal is reachable in the URL — so no request-derived value can steer
    # the redirect, by construction rather than by a validation step a later
    # edit could drift away from.
    for known_fragment in FRAGMENT_ONLY_TABS:
        if active_tab == known_fragment:
            return redirect(f"{base_url}#{known_fragment}")
    return redirect(base_url)


def normalize_host(host: str) -> str:
    """
    Normalize a host header value to extract just the hostname.

    Strips port numbers and converts to lowercase for consistent matching.
    Used by DynamicHostValidationMiddleware and domain verification endpoints.

    This function properly handles IPv6 addresses in brackets (e.g., "[::1]:8000").

    Performance: Uses fast path for common case (non-IPv6), falls back to
    urlparse only for IPv6 addresses in brackets.

    Args:
        host: Host header value (may include port, e.g., "example.com:8000")

    Returns:
        Normalized hostname in lowercase without port

    Examples:
        >>> normalize_host("example.com")
        'example.com'
        >>> normalize_host("Example.Com:8000")
        'example.com'
        >>> normalize_host("APP.EXAMPLE.COM:443")
        'app.example.com'
        >>> normalize_host("[::1]:8000")
        '::1'
        >>> normalize_host("[2001:db8::1]:8000")
        '2001:db8::1'
    """
    # Fast path: Handle common case (non-IPv6) without urlparse overhead
    # IPv6 addresses in Host headers are always in brackets: [::1]:8000
    if not host.startswith("["):
        # Simple split for regular domains/IPv4
        return host.split(":")[0].lower()

    # Slow path: IPv6 address with brackets - use urlparse for correctness
    from urllib.parse import urlparse

    # urlparse requires a scheme, so add one temporarily
    if not host.startswith(("http://", "https://")):
        host = f"http://{host}"

    parsed = urlparse(host)
    hostname = parsed.hostname

    # Return lowercase hostname, or fall back to original
    return hostname.lower() if hostname else host.lower()


logger = getLogger(__name__)
stripe_client = get_stripe_client()


def get_app_hostname() -> str:
    """Extract hostname from APP_BASE_URL setting.

    Returns only the hostname portion, ignoring any port numbers or paths.
    If APP_BASE_URL is missing a protocol, HTTPS is assumed (secure default).
    """
    app_base_url = getattr(settings, "APP_BASE_URL", "").strip()
    if not app_base_url:
        return ""
    # Add protocol if missing for urlparse to work correctly
    if not app_base_url.startswith(("http://", "https://")):
        app_base_url = f"https://{app_base_url}"
    try:
        parsed = urlparse(app_base_url)
        hostname = parsed.hostname or ""
        # Handle localhost case
        if hostname == "localhost":
            return "localhost"
        return hostname
    except (ValueError, AttributeError):
        return ""


def plan_has_custom_domain_access(billing_plan: str | None) -> bool:
    """Check if the billing plan allows custom domain feature."""
    if not billing_plan:
        return False

    plan_key = str(billing_plan).strip().lower()
    if not plan_key:
        return False

    # Business and Enterprise plans have access
    if plan_key in ("business", "enterprise"):
        return True

    # Check if it's a BillingPlan in the database with custom domain access
    try:
        plan = BillingPlan.objects.get(key=plan_key)
        return getattr(plan, "has_custom_domain_access", False)
    except BillingPlan.DoesNotExist:
        return False


def compute_user_teams_checksum(user_teams: dict[str, Any] | None) -> str:
    """Deterministic checksum for a user's workspace snapshot."""
    serialized = json.dumps(user_teams or {}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def get_user_teams(user: User) -> dict[str, Any]:
    """Get all teams for a user.

    Returns:
        A dictionary mapping team keys to team data

    Excludes ``role="bot"`` memberships — those belong to synthetic
    OIDC binding bots, not the human ``user``. A bot's "user-teams"
    listing only makes sense from the token-exchange path which
    bypasses this helper entirely.
    """
    teams: dict[str, dict[str, Any]] = {}
    memberships = (
        Member.objects.filter(user=user)
        .exclude(role="bot")
        .select_related("team")
        .order_by("team__created_at", "team__id")
        .all()
    )

    for membership in memberships:
        workspace_key = membership.team.key
        if workspace_key is None:
            continue
        teams[workspace_key] = {
            "id": membership.team.id,
            "name": membership.team.name,
            "role": membership.role,
            "is_default_team": membership.is_default_team,
            "has_completed_wizard": membership.team.has_completed_wizard,
            "billing_plan": membership.team.billing_plan,
            "branding_info": membership.team.branding_info,
            "is_public": membership.team.is_public,
        }

    return teams


def update_user_teams_session(
    request: HttpRequest, user: User, user_teams: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Store user teams and a stable checksum on the session, avoiding redundant writes."""
    teams = user_teams if user_teams is not None else get_user_teams(user)
    checksum = compute_user_teams_checksum(teams)
    existing_checksum = request.session.get("user_teams_version")
    existing_teams = request.session.get("user_workspaces")

    if existing_checksum == checksum and existing_teams:
        request.session["user_teams_checked_at"] = timezone.now().isoformat()
        request.session.modified = True
        return existing_teams  # type: ignore[no-any-return]

    request.session["user_workspaces"] = teams
    request.session["user_teams_version"] = checksum
    request.session["user_teams_checked_at"] = timezone.now().isoformat()
    request.session.modified = True
    return teams


def refresh_current_team_session(request: HttpRequest, team: Workspace) -> None:
    """
    Update the current_team session entry to reflect the latest team state.

    Centralizes session mutation so callers don't manually patch keys.
    """
    current_team = request.session.get("current_workspace") or {}
    if current_team.get("key") != team.key:
        return

    request.session["current_workspace"] = {
        **current_team,
        "id": team.id,
        "key": team.key,
        "name": team.name,
        "role": current_team.get("role"),
        "is_default_team": current_team.get("is_default_team"),
        "has_completed_wizard": team.has_completed_wizard,
        "billing_plan": team.billing_plan,
        "branding_info": team.branding_info,
        "is_public": team.is_public,
    }
    request.session.modified = True


def switch_active_workspace(request: HttpRequest, team: Workspace, role: str | None = None) -> None:
    """
    Canonical helper to switch the user's active session context.

    Updates the user_teams cache and sets the current_team payload in a single place to avoid drift.
    """
    raw_user = getattr(request, "user", None)
    is_authenticated = raw_user is not None and getattr(raw_user, "is_authenticated", False)

    if is_authenticated:
        user: User = raw_user  # type: ignore[assignment]
        membership = Member.objects.filter(user=user, team=team).first()
        effective_role = role or (membership.role if membership else None)
        is_default_team = membership.is_default_team if membership else None

        user_teams = get_user_teams(user)
        t_key = team.key or ""
        existing_entry: dict[str, Any] = user_teams.get(t_key, {})

        team_entry: dict[str, Any] = {
            "id": team.id,
            "name": team.name,
            "role": effective_role or existing_entry.get("role"),
            "is_default_team": is_default_team or existing_entry.get("is_default_team"),
            "has_completed_wizard": team.has_completed_wizard,
            "billing_plan": team.billing_plan,
            "branding_info": team.branding_info,
            "is_public": team.is_public,
        }

        user_teams[t_key] = {**existing_entry, **team_entry}
        request.session["user_workspaces"] = user_teams
    else:
        team_entry = {
            "id": team.id,
            "name": team.name,
            "role": role,
            "is_default_team": None,
            "has_completed_wizard": team.has_completed_wizard,
            "billing_plan": team.billing_plan,
            "branding_info": team.branding_info,
            "is_public": team.is_public,
        }

    request.session["current_workspace"] = {"key": team.key, **team_entry}
    request.session.modified = True


def get_user_default_team(user: User) -> int | None:
    """Get the user's default team ID. Returns the first team they're a member of."""
    try:
        default_team = Member.objects.get(user=user, is_default_team=True)
        return default_team.team_id
    except Member.DoesNotExist:
        return None


@contextmanager
def user_seat(team: Workspace, *, is_joining_via_invite: bool = False) -> Iterator[tuple[bool, str]]:
    """Hold the workspace row while a seat is counted and then taken.

    ``can_add_user_to_team`` counts and returns a verdict, and a verdict cannot
    hold a lock past its own return. Every caller wrote afterwards in a separate
    statement, so two invitations accepted at the same moment both read the same
    count, both passed, and the workspace went over ``max_users``. This is the
    same defect the product and component checks had, in the one resource that
    check does not cover.

    So the count and the write happen under one lock. The caller's write goes
    inside the ``with`` block, which is what makes the verdict still true when it
    runs:

        with user_seat(team) as (can_add, error):
            if not can_add:
                return refuse(error)
            Member.objects.create(...)

    ``is_joining_via_invite`` needs this most rather than least. It deliberately
    allows ``total == max`` because the pending user already occupies a slot, and
    that reasoning only holds if nobody else can take the slot between the count
    and the acceptance.

    Nested inside an outer transaction the lock is simply held until that one
    commits, which is the behaviour wanted either way.

    Whether Stripe still holds a scheduled cancel is read before the lock, as
    ``core.apis._enforce_limit_under_lock`` does for products and components: it
    can be an HTTPS round trip, and every write that takes this lock would wait
    on it. That gives nothing back to the race the lock closes. The lock
    serialises the seat count against concurrent inserts, and the count stays
    inside it; the cancel is Stripe's state, which no row lock protects.
    """
    cancel_due = None if is_joining_via_invite or not is_billing_enabled() else _cancel_still_due(team)
    with transaction.atomic():
        locked = Workspace.objects.select_for_update().get(pk=team.pk)
        yield can_add_user_to_team(locked, is_joining_via_invite=is_joining_via_invite, cancel_due=cancel_due)


def _cancel_still_due(team: Workspace) -> bool:
    """Whether Stripe still holds the cancel ``team``'s stored limits record.

    With no cancel recorded there is nothing to ask, and True leaves the answer
    to the stored row, so a cancel written after this read counts as due: the
    same answer an unreachable Stripe gets.
    """
    limits = team.billing_plan_limits or {}
    if not (limits.get("cancel_at_period_end") and limits.get("scheduled_downgrade_plan")):
        return True
    subscription_id = str(limits.get("stripe_subscription_id") or "")
    return get_subscription_cancel_at_period_end(subscription_id, team.key or "", fallback_value=True)


def _scheduled_downgrade_plan(team: Workspace, cancel_due: bool | None = None) -> BillingPlan | None:
    """The plan a cancelled subscription drops to, while that cancel is still due.

    Products and components stop at this plan's limits for the rest of the
    billing period, so the downgrade cannot land over them. Seats follow the
    same rule. ``cancel_due`` is Stripe's answer read earlier; None asks now.
    """
    limits = team.billing_plan_limits or {}
    key = limits.get("scheduled_downgrade_plan")
    if not (limits.get("cancel_at_period_end") and key):
        return None
    if not (_cancel_still_due(team) if cancel_due is None else cancel_due):
        return None
    return BillingPlan.objects.filter(key=key).first()


def can_add_user_to_team(
    team: Workspace, is_joining_via_invite: bool = False, cancel_due: bool | None = None
) -> tuple[bool, str]:
    """
    Check if a team can add more users based on their billing plan limits.

    Args:
        team: The team to check
        is_joining_via_invite: If True, we are checking if an existing pending user can join.
                               In this case, we allow joining if total_users <= max_users
                               (because the pending user is already counted in total_users).
        cancel_due: Whether Stripe still holds the scheduled cancel, read before a
                    row lock was taken. None reads it here, which can reach Stripe.

    Returns:
        Tuple of (can_add, error_message). If can_add is False, error_message contains the reason.
    """
    # With billing disabled every workspace is unlimited, as products and
    # components already are in ``core.apis``.
    if not is_billing_enabled():
        return True, ""

    if not team.billing_plan:
        try:
            plan = BillingPlan.objects.get(key="community")
            max_users = get_resource_limit(plan, "user")
            if max_users is not None and _seats_full(team, max_users, is_joining_via_invite):
                return (
                    False,
                    f"Community plan allows only {max_users} users. Please upgrade your plan to add more members.",
                )
            return True, ""
        except BillingPlan.DoesNotExist:
            pass

        # Fallback limit is 1
        if _seats_full(team, 1, is_joining_via_invite):
            return (False, "Community plan allows only 1 user (owner). Please upgrade your plan to add more members.")
        return True, ""

    try:
        plan = BillingPlan.objects.get(key=team.billing_plan)
        max_users = get_resource_limit(plan, "user")

        # A pending invitee already holds the seat it joins with, so only a new
        # seat is weighed against the plan the workspace is moving to.
        scheduled = None if is_joining_via_invite else _scheduled_downgrade_plan(team, cancel_due)
        if scheduled is not None and scheduled.max_users is not None:
            if get_team_asset_count(str(team.id), "user") >= scheduled.max_users:
                return (
                    False,
                    f"You cannot add this member because your scheduled downgrade to {scheduled.name} would "
                    f"exceed the plan limit of {scheduled.max_users} member{pluralize(scheduled.max_users)}. "
                    "Please reduce your usage or continue with your current plan.",
                )

        if plan.key == "enterprise" or max_users is None:
            return True, ""

        if _seats_full(team, max_users, is_joining_via_invite):
            return (
                False,
                f"Your {plan.name} plan allows only {max_users} users. Please upgrade your plan to add more members.",
            )

        return True, ""

    except BillingPlan.DoesNotExist:
        # If plan doesn't exist, treat as community
        if _seats_full(team, 1, is_joining_via_invite):
            return (False, "Community plan allows only 1 user (owner). Please upgrade your plan to add more members.")
        return True, ""


def _seats_full(team: Workspace, max_users: int, is_joining_via_invite: bool) -> bool:
    """Whether ``team`` has no seat left for one more person.

    An invitee who is accepting already holds one of the counted seats, so they
    may join when every seat is taken. Only a count past the limit refuses them.
    """
    taken = get_team_asset_count(str(team.id), "user")
    return taken > max_users if is_joining_via_invite else taken >= max_users


def create_user_team_and_subscription(user: User) -> Workspace | None:
    """
    Create a team and set up billing subscription for a new user.

    This is the canonical function for setting up a new user's workspace.
    Used by both SSO and username/password signup flows to ensure consistency.
    If the user already has a pending invitation that can be accepted, we
    skip auto-creating a personal workspace so they land directly in the
    invited workspace.

    Args:
        user: The newly created user instance (must have email set)

    Returns:
        The created Team instance, or None if creation failed

    Raises:
        Does not raise exceptions - logs errors and falls back to community plan
    """
    # Check if user already has a team (idempotency check)
    # Only do this if user has been saved to DB (has a PK)
    if user.pk and Workspace.objects.filter(members=user).exists():
        logger.debug(f"User {user.username} already has a team, skipping creation")
        return Workspace.objects.filter(members=user).first()

    # Skip auto-creation if the user has an active invitation to another workspace
    if email := invitation_email(user):
        pending_invitations = list(
            Invitation.objects.filter(email__iexact=email, expires_at__gt=timezone.now()).select_related("team")
        )
        if pending_invitations:
            joinable_invites = []
            for invitation in pending_invitations:
                # Unlocked on purpose. Nothing is written on the strength of
                # this: it only decides whether to auto-create a personal
                # workspace, and the real check runs again under a lock when the
                # invitation is actually accepted. Holding a workspace row for an
                # advisory read would block the acceptances that matter.
                can_add, _ = can_add_user_to_team(invitation.team, is_joining_via_invite=True)
                if can_add:
                    joinable_invites.append(invitation)

            if joinable_invites:
                logger.info(
                    "User %s has %s joinable pending invitation(s); skipping auto workspace creation",
                    user.username,
                    len(joinable_invites),
                )
                return None

            logger.info(
                "User %s has pending invitations but none can be accepted due to limits; creating personal workspace",
                user.username,
            )

    # Validate user has email
    if not user.email:
        logger.error(f"User {user.username} has no email address, cannot create team with subscription")
        # Still create team, but set up community plan as fallback
        team_name = get_team_name_for_user(user)
        with transaction.atomic():
            team = Workspace.objects.create(name=team_name)
            team.key = number_to_random_token(team.pk)
            team.save()
            Member.objects.create(user=user, team=team, role="owner", is_default_team=True)
            # Set up community plan even without email
            _setup_community_plan(team)
        logger.warning(f"Created team {team.key} for user {user.username} with community plan (no email for billing)")
        return team

    # Create team
    team_name = get_team_name_for_user(user)
    with transaction.atomic():
        team = Workspace.objects.create(name=team_name)
        team.key = number_to_random_token(team.pk)
        team.save()
        Member.objects.create(user=user, team=team, role="owner", is_default_team=True)

    logger.info(f"Created team {team.key} ({team.name}) for user {user.username}")

    # Default all new users to community plan.
    # Plan upgrade happens via the onboarding plan selection page.
    _setup_community_plan(team)

    return team


def setup_trial_subscription(user: User, team: Workspace) -> bool:
    """
    Set up a trial subscription for a team.

    Args:
        user: The team owner
        team: The team to set up subscription for

    Returns:
        True if successful, False otherwise
    """
    from sbomify.apps.billing.config import is_billing_enabled

    if not is_billing_enabled():
        return False

    try:
        business_plan = BillingPlan.objects.get(key="business")
        if not business_plan.stripe_price_monthly_id:
            logger.error("Business plan has no stripe_price_monthly_id configured")
            _setup_community_plan(team)
            return False
        customer = stripe_client.create_customer(
            email=user.email, name=team.name, metadata={"team_key": team.key or ""}
        )
        subscription = stripe_client.create_subscription(
            customer_id=customer.id,
            price_id=business_plan.stripe_price_monthly_id,
            trial_days=settings.TRIAL_PERIOD_DAYS,
            metadata={"team_key": team.key or "", "plan_key": "business"},
        )
        try:
            with transaction.atomic():
                team = Workspace.objects.select_for_update().get(pk=team.pk)
                team.billing_plan = "business"
                team.billing_plan_limits = {
                    "max_products": business_plan.max_products,
                    "max_components": business_plan.max_components,
                    "stripe_customer_id": customer.id,
                    "stripe_subscription_id": subscription.id,
                    "subscription_status": "trialing",
                    "is_trial": True,
                    "trial_end": subscription.trial_end,
                    "last_updated": timezone.now().isoformat(),
                }
                team.save()
        except Exception:
            # DB transaction failed — clean up orphaned Stripe resources
            logger.warning(
                "DB update failed after Stripe resources created; cleaning up subscription %s",
                subscription.id,
            )
            try:
                stripe_client.cancel_subscription(subscription.id)
            except Exception:
                logger.error("Failed to clean up orphaned Stripe subscription %s", subscription.id)
            raise

        logger.info("Created trial subscription for team %s (%s)", team.key, team.name)
        return True

    except Exception as e:
        logger.error("Failed to create trial subscription for team %s: %s", team.key, e)
        _setup_community_plan(team)
        return False


def _setup_community_plan(team: Workspace) -> None:
    """
    Set up community plan for a team (fallback when billing is disabled or trial fails).

    Args:
        team: The team to set up community plan for
    """
    try:
        community_plan = BillingPlan.objects.get(key="community")
        team.billing_plan = "community"
        team.billing_plan_limits = {
            "max_products": community_plan.max_products,
            "max_components": community_plan.max_components,
            "subscription_status": "active",
            "last_updated": timezone.now().isoformat(),
        }
        team.save()
        logger.info(f"Set up community plan for team {team.key} ({team.name})")
    except BillingPlan.DoesNotExist:
        # Fallback to unlimited limits if community plan doesn't exist
        team.billing_plan = "community"
        team.billing_plan_limits = get_unlimited_plan_limits()
        team.billing_plan_limits["last_updated"] = timezone.now().isoformat()
        team.save()
        logger.info(
            f"Set up unlimited community plan for team {team.key} ({team.name}) - no community plan found in DB"
        )


def recover_workspace_session(request: HttpRequest) -> HttpResponse:
    """
    Handle case where user's session points to a workspace they're no longer a member of.

    This function:
    1. Refreshes user_teams from database
    2. Switches to another available workspace if exists
    3. Creates a personal workspace if needed
    4. Returns a redirect to the appropriate page
    """
    from django.http import HttpResponseForbidden

    from sbomify.apps.core.errors import error_response

    user = cast(User, request.user)

    # Get the name of the old workspace before we update the session
    current_team = request.session.get("current_workspace", {})
    old_team_name = current_team.get("name", "the workspace")

    # Refresh user teams from database
    user_teams = get_user_teams(user)
    request.session["user_workspaces"] = user_teams

    if user_teams:
        # User has other workspaces, switch to the first one
        next_team_key, next_team = next(iter(user_teams.items()))
        request.session["current_workspace"] = {"key": next_team_key, **next_team}
        request.session.modified = True
        messages.warning(
            request, f"You have been removed from {old_team_name}. You have been switched to your other workspace."
        )
        return redirect("core:dashboard")

    # User has no workspaces at all - create a personal workspace for them
    new_team = create_user_team_and_subscription(user)
    if new_team:
        user_teams = get_user_teams(user)
        request.session["user_workspaces"] = user_teams
        new_team_key = new_team.key or ""
        request.session["current_workspace"] = {"key": new_team_key, **user_teams.get(new_team_key, {})}
        request.session.modified = True
        messages.warning(
            request,
            f"You have been removed from {old_team_name}. You have been switched to your new personal workspace.",
        )
        return redirect("core:dashboard")

    # Fallback if workspace creation failed
    request.session.pop("current_workspace", None)
    request.session.modified = True
    return error_response(request, HttpResponseForbidden("You are not a member of any team"))


def on_demand_tls_cache_key(domain_normalized: str) -> str:
    """Cache key for an on-demand TLS decision.

    Lives here rather than beside the endpoint so the invalidation helpers below
    can reach it. Deriving it privately in the API module was what left the
    entry out of every invalidation path — the one domain-keyed cache nothing
    cleared.

    The hostname is hashed rather than interpolated: it is attacker-controlled,
    and memcached rejects keys containing spaces or control characters, so a
    probe crafted around that would otherwise raise instead of being denied.
    """
    import hashlib

    return f"ondemand_tls:{hashlib.sha256(domain_normalized.encode()).hexdigest()}"


def custom_domain_challenge(team_pk: int, domain: str) -> str:
    """The value this deployment serves on a claimed domain's domain-check path.

    Public on purpose: the verification probe fetches it from the domain through
    public DNS, and a match shows the domain's operator serves it, normally by
    pointing the domain here. Keyed on SECRET_KEY, so another deployment serving
    the same name cannot produce it.
    """
    from django.utils.crypto import salted_hmac

    return salted_hmac("sbomify.custom-domain-challenge", f"{team_pk}:{domain}", algorithm="sha256").hexdigest()


#: Where a custom domain answers the verification probe.
DOMAIN_CHECK_PATH = "/.well-known/com.sbomify.domain-check"

#: Below the custom domain itself, where a CNAME leaves no room for another record.
DOMAIN_PROOF_LABEL = "_sbomify-verification"
# Two callers wait for the answer: a certificate request and a page that saves a domain.
DOMAIN_PROOF_TIMEOUT_SECONDS = 3


def domain_proof_required() -> bool:
    """Whether a custom domain needs its owner's TXT record.

    Workspaces of strangers share a deployment that has billing. Without
    billing it is one organization's own, often on a network with no public DNS.
    """
    from sbomify.apps.billing.config import is_billing_enabled

    return is_billing_enabled()


def domain_proof_value(team_pk: int) -> str:
    """The TXT record that names one workspace. Public, as DNS is, and the same for each of its domains."""
    from django.utils.crypto import salted_hmac

    return f"sbomify-verification={salted_hmac('sbomify.custom-domain-proof', str(team_pk)).hexdigest()[:32]}"


def domain_names_workspace(team_pk: int, domain: str) -> bool:
    """Whether the owner of ``domain`` chose this workspace, by its TXT record.

    That the domain points here proves nothing about the workspace: every
    custom domain points at the same place. Only its owner can write its DNS.
    """
    if not domain_proof_required():
        return True

    import dns.exception
    import dns.resolver

    try:
        answer = dns.resolver.resolve(
            f"{DOMAIN_PROOF_LABEL}.{domain}.", "TXT", lifetime=DOMAIN_PROOF_TIMEOUT_SECONDS, search=False
        )
    except (dns.exception.DNSException, OSError):
        return False
    wanted = domain_proof_value(team_pk).encode()
    return any(b"".join(record.strings).strip() == wanted for record in answer)


def invalidate_custom_domain_cache(domain: str | None) -> None:
    """
    Invalidate the cache for a custom domain.

    This should be called whenever a domain is added, removed, or validated.
    Clears all caches used by DynamicHostValidationMiddleware and
    CustomDomainContextMiddleware.

    Args:
        domain: The domain to invalidate, or None to skip
    """
    if not domain:
        return

    try:
        from django.core.cache import cache

        # Cache keys used by various middleware components
        cache_keys = [
            f"allowed_host:{domain}",  # DynamicHostValidationMiddleware
            f"is_custom_domain:{domain}",  # CustomDomainContextMiddleware
            f"custom_domain_team:{domain}",  # CustomDomainContextMiddleware
            # Caddy's ask decision. Without this, a customer who pointed DNS at
            # us before adding the domain — the normal order, since propagation
            # is slow — keeps being refused a certificate for the whole deny
            # window after the UI says the domain is configured.
            on_demand_tls_cache_key(domain.lower()),
        ]

        for cache_key in cache_keys:
            cache.delete(cache_key)

        logger.debug(f"Invalidated all caches for custom domain: {domain}")
    except Exception as e:
        # Cache invalidation failure shouldn't break the flow
        logger.warning(f"Failed to invalidate cache for domain {domain}: {e}")


def invalidate_trust_center_slug_cache(slug: str | None) -> None:
    """Invalidate the team lookup cache for a trust center slug.

    Clears the trust_center_team:{slug} cache used by
    CustomDomainContextMiddleware._get_team_for_slug().
    """
    if not slug:
        return

    try:
        from django.conf import settings
        from django.core.cache import cache

        cache.delete(f"trust_center_team:{slug}")

        # And the ask decision for this slug's hostname, for the same reason as
        # the custom-domain path: a slug denied before the workspace was made
        # public would keep being denied a certificate afterwards.
        trust_center_domain = getattr(settings, "TRUST_CENTER_DOMAIN", "")
        if trust_center_domain:
            cache.delete(on_demand_tls_cache_key(f"{slug}.{trust_center_domain}".lower()))

        logger.debug(f"Invalidated trust center slug cache for: {slug}")
    except Exception as e:
        logger.warning(f"Failed to invalidate trust center slug cache for {slug}: {e}")


def remove_member_safely(request: HttpRequest, membership: Member, active_tab: str | None = None) -> HttpResponse:
    """
    Safely remove a member from a team, handling last-workspace edge cases.

    This function:
    1. Checks if it's a self-removal vs admin removal.
    2. Checks if this is the user's last workspace.
    3. Handles creation of a fallback personal workspace if needed.
    4. Updates session data accordingly.
    5. Returns a redirect to the appropriate next page.
    """
    from django.http import HttpResponseForbidden

    from sbomify.apps.core.errors import error_response
    from sbomify.apps.teams.permissions import check_member_removal

    with transaction.atomic():
        # Role changes take the same workspace lock. Re-read the membership
        # after acquiring it: the caller's copy may predate a role change.
        team = Workspace.objects.select_for_update().get(pk=membership.team_id)
        locked_membership = Member.objects.select_for_update().filter(pk=membership.pk, team=team).first()
        if locked_membership is None:
            messages.error(request, "Membership not found")
            return redirect_to_team_settings(team.key or "", active_tab or "members")
        membership = locked_membership

        denial = check_member_removal(request.user, membership)
        if denial:
            if denial.forbidden:
                return error_response(request, HttpResponseForbidden(denial.message))
            messages.add_message(request, denial.level, denial.message)
            return redirect_to_team_settings(team.key or "", active_tab or "members")

        removed_user: User = membership.user
        removed_team_name = team.display_name
        removed_team_key = team.key or ""
        removed_role = membership.role
        current_user = cast(User, request.user)
        is_self_removal = membership.user_id == current_user.id

        # Check if this is the user's last workspace BEFORE deleting
        is_last_workspace = not Member.objects.filter(user=removed_user).exclude(pk=membership.pk).exists()

        membership.delete()

    # Fires for both delete_member() and TeamSettingsView._delete_member()
    # entry points; tests cover both paths. Deferred via ``on_commit`` so a
    # rollback after the delete() doesn't leave us with a ghost event for a
    # membership that still exists.
    transaction.on_commit(
        lambda: capture_for_request(
            request,
            "team:member_removed",
            {"role": removed_role, "self_removal": is_self_removal},
            workspace_key=removed_team_key,
        )
    )

    # Invalidate the removed user's session cache so workspace disappears immediately
    from django.core.cache import cache

    cache_key = f"user_teams_invalidate:{removed_user.id}"
    cache.set(cache_key, True, timeout=600)  # 10 minutes should be enough

    # If this was the user's last workspace, try to create a personal workspace
    if is_last_workspace:
        new_team = create_user_team_and_subscription(removed_user)

        # If new team creation succeeded
        if new_team:
            if is_self_removal:
                messages.warning(
                    request,
                    f"You have been removed from {removed_team_name}.",
                )
                # Update session with the new workspace
                user_teams = get_user_teams(current_user)
                request.session["user_workspaces"] = user_teams
                new_key = new_team.key or ""
                request.session["current_workspace"] = {"key": new_key, **user_teams.get(new_key, {})}
                request.session.modified = True

                return redirect("core:dashboard")
            else:
                # Owner/admin removed someone else
                messages.info(
                    request,
                    (
                        f"Member {removed_user.username} removed from workspace. "
                        "A new personal workspace has been created for them."
                    ),
                )
                return redirect_to_team_settings(removed_team_key, active_tab)

        # If new team creation FAILED (e.g. pending invites exist), handle gracefully
        else:
            if is_self_removal:
                messages.warning(
                    request,
                    (
                        f"You have been removed from {removed_team_name}. "
                        "Please accept a pending invitation or contact support."
                    ),
                )
                # Clear current team as they have none
                request.session.pop("current_workspace", None)
                request.session["user_workspaces"] = {}
                request.session.modified = True
                # Consider redirecting to a dedicated "my invitations" page if/when implemented.
                return redirect("core:dashboard")
            else:
                messages.info(
                    request,
                    f"Member {removed_user.username} removed from workspace.",
                )
                return redirect_to_team_settings(removed_team_key, active_tab)

    # Normal removal (user has other workspaces)
    if is_self_removal:
        messages.info(request, f"You have left {removed_team_name}.")
        user_teams = get_user_teams(current_user)
        request.session["user_workspaces"] = user_teams

        # Reset current team to another workspace if available, otherwise clear it
        if user_teams:
            next_team_key, next_team = next(iter(user_teams.items()))
            request.session["current_workspace"] = {"key": next_team_key, **next_team}
        else:
            request.session.pop("current_workspace", None)

        request.session.modified = True
        return redirect("workspaces:teams_dashboard")
    else:
        messages.info(request, f"Member {removed_user.username} removed from workspace.")
        return redirect_to_team_settings(removed_team_key, active_tab)


def delete_workspace_with_billing_cleanup(team: Workspace) -> None:
    """Delete a workspace and cancel whatever it was paying for.

    Both delete paths route through here because the billing half is easy to
    leave out and expensive when it is: the settings page's Danger Zone deleted
    the row without it, so the subscription outlived the workspace and kept
    charging. Keeping it in one place is what stops the next caller repeating
    that.

    The ids are read before the row goes, since they live on it. Cancelling is
    queued rather than awaited: it is two calls to Stripe, and holding a web
    worker open for them after the row has already been deleted risks a proxy
    timing the request out with nothing left to retry.

    Queued ``on_commit`` rather than straight away, so a caller that wraps this
    in its own transaction cannot cancel a subscription whose workspace then
    fails to delete. Outside a transaction the hook runs immediately, so the
    two call sites here behave as before.
    """
    from sbomify.apps.billing.tasks import cleanup_stripe_for_deleted_workspace

    limits = team.billing_plan_limits or {}
    subscription_id = limits.get("stripe_subscription_id")
    customer_id = limits.get("stripe_customer_id")
    # key is nullable on the model, and this string only names the workspace in
    # an alert after the row has gone.
    workspace_key = team.key or f"pk={team.pk}"

    with transaction.atomic():
        team.delete()
        transaction.on_commit(
            lambda: cleanup_stripe_for_deleted_workspace.send(subscription_id, customer_id, workspace_key)
        )
