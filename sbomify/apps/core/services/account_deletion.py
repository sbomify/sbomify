"""Service for user account deletion."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from allauth.socialaccount.models import SocialAccount
from django.conf import settings
from django.contrib.sessions.models import Session
from django.db import transaction
from django.utils import timezone

from sbomify.apps.core.services.results import ServiceResult

if TYPE_CHECKING:
    from sbomify.apps.core.models import User
    from sbomify.apps.teams.models import Workspace

logger = logging.getLogger(__name__)

SOFT_DELETE_GRACE_DAYS = 14


def _has_other_members(team: Workspace, user: User) -> bool:
    """Whether anyone besides ``user`` belongs to the workspace.

    A deleted account keeps its membership until it is purged and does not
    count. A deactivated one does: it can be switched back on.
    """
    from sbomify.apps.teams.models import Member

    return Member.objects.filter(team=team, user__deleted_at__isnull=True).exclude(user=user).exists()


def validate_account_deletion(user: User) -> ServiceResult[None]:
    """
    Validate if user can delete their account.

    Blocks deletion if user is the sole owner of a workspace that has other members.
    Users must transfer ownership or remove members before deleting their account.
    """
    from sbomify.apps.teams.models import Member
    from sbomify.apps.teams.queries import has_another_owner

    owner_memberships = Member.objects.filter(user=user, role="owner").select_related("team")

    for membership in owner_memberships:
        team = membership.team

        if not has_another_owner(team.pk, user.pk) and _has_other_members(team, user):
            return ServiceResult.failure(
                f"You are the sole owner of workspace '{team.display_name}' which has other members. "
                "Please transfer ownership or remove all members before deleting your account.",
                status_code=403,
            )

    return ServiceResult.success()


def invalidate_user_sessions(user: User) -> int:
    """Invalidate all active sessions for a user."""
    deleted_count = 0
    active_sessions = list(Session.objects.filter(expire_date__gte=timezone.now()))

    for session in active_sessions:
        try:
            data = session.get_decoded()
            if str(data.get("_auth_user_id")) == str(user.id):
                session.delete()
                deleted_count += 1
        except Exception as e:
            logger.debug("Could not process session %s: %s", session.session_key, type(e).__name__)
            continue

    return deleted_count


def _get_orphaned_workspaces(user: User) -> Any:
    """Find workspaces where user is sole owner AND sole member."""
    from sbomify.apps.teams.models import Member

    owner_memberships = Member.objects.filter(user=user, role="owner").select_related("team")

    return [m.team for m in owner_memberships if not _has_other_members(m.team, user)]


def cleanup_stripe_for_workspace(
    subscription_id: str | None,
    customer_id: str | None,
    raise_retryable: bool = False,
) -> bool:
    """Cancel Stripe subscription and delete customer using pre-collected IDs.

    Called outside transaction.atomic() to avoid holding DB locks during HTTP calls,
    by both paths that remove a workspace: deleting an account and deleting a single
    workspace. Returns True if cleanup succeeded or was not needed, False on error.

    ``raise_retryable`` lets a caller that can try again say so. A rate limit, a
    connection failure or a Stripe 5xx arrives here as ``BillingRetryableError``,
    which is a ``StripeError`` and would otherwise be reported as permanent, so a
    background worker would give up on an outage that clears in a minute. The
    account-deletion path leaves it off and stays best-effort, because it runs
    inline with nothing to retry it.
    """
    from sbomify.apps.billing.config import is_billing_enabled
    from sbomify.apps.billing.stripe_client import BillingRetryableError, StripeClient, StripeError

    if not is_billing_enabled():
        return True

    if not subscription_id and not customer_id:
        return True

    cancelled = False
    try:
        client = StripeClient()
        if subscription_id:
            client.cancel_subscription(subscription_id, prorate=True)
            cancelled = True
            logger.info("Canceled Stripe subscription")
        if customer_id:
            client.delete_customer(customer_id)
            logger.info("Deleted Stripe customer")
        return True
    except BillingRetryableError:
        # Transient. Caught before its parent, as the webhook view does it.
        if raise_retryable:
            raise
        logger.warning("Stripe cleanup hit a transient failure and there is nothing to retry it")
        return False
    except StripeError as e:
        # Callers warn that the subscription may still bill, so say which half
        # failed: a customer that would not delete leaves a record to tidy, not
        # a subscription still charging someone. Three states, because "no
        # subscription to cancel" must not read as "canceled".
        if not subscription_id:
            logger.warning("Stripe customer cleanup failed, and there was no subscription: %s", e)
        elif cancelled:
            logger.warning("Stripe customer cleanup failed after the subscription was canceled: %s", e)
        else:
            logger.warning("Stripe subscription cleanup failed: %s", e)
        return False


def _disable_keycloak_user(user: User) -> bool:
    """Disable (not delete) user in Keycloak. Returns True if successful or not needed."""
    try:
        social_account = SocialAccount.objects.get(user=user, provider="keycloak")
    except SocialAccount.DoesNotExist:
        return True

    if not getattr(settings, "USE_KEYCLOAK", True):
        return True

    from sbomify.apps.core.keycloak_utils import KeycloakManager

    try:
        manager = KeycloakManager()
        return manager.disable_user(social_account.uid)
    except Exception as e:
        logger.error("Failed to disable Keycloak user: %s", type(e).__name__)
        return False


def _delete_keycloak_user(user: User) -> bool:
    """Delete user from Keycloak. Returns True if successful or not needed."""
    try:
        social_account = SocialAccount.objects.get(user=user, provider="keycloak")
    except SocialAccount.DoesNotExist:
        return True

    if not getattr(settings, "USE_KEYCLOAK", True):
        return True

    from sbomify.apps.core.keycloak_utils import KeycloakManager

    try:
        manager = KeycloakManager()
        return manager.delete_user(social_account.uid)
    except Exception as e:
        logger.error("Failed to delete Keycloak user: %s", type(e).__name__)
        return False


def soft_delete_user_account(user: User) -> ServiceResult[str]:
    """
    Soft-delete a user account.

    Steps (within atomic transaction):
    1. Lock the workspaces the user owns, then the user row, to prevent concurrent requests
    2. Validate deletion is allowed
    3. Collect orphaned workspace Stripe info
    4. Delete orphaned workspaces
    5. Clean up invitations
    6. Revoke API tokens
    7. Set is_active=False and deleted_at=now

    After commit:
    8. Cancel Stripe subscriptions for orphaned workspaces
    9. Disable in Keycloak (if linked)
    10. Invalidate sessions
    """
    from django.contrib.auth import get_user_model

    from sbomify.apps.teams.models import Workspace

    User = get_user_model()

    # Collect Stripe info inside transaction, clean up outside to avoid holding DB locks during HTTP calls
    orphaned_stripe_info = []

    # Atomic guard: lock the row to prevent concurrent deletion requests
    with transaction.atomic():
        # Two owners leaving at once must not each count the other as the one who
        # stays. Workspace rows first, the lock order member changes use.
        owned = Workspace.objects.filter(member__user=user, member__role="owner")
        list(owned.select_for_update(of=("self",)).order_by("pk"))

        locked_user = (
            User.objects.select_for_update().filter(pk=user.pk, is_active=True, deleted_at__isnull=True).first()
        )
        if locked_user is None:
            return ServiceResult.failure("Account deletion is already in progress.", status_code=409)

        result = validate_account_deletion(locked_user)
        if not result.ok:
            return ServiceResult.failure(result.error, status_code=result.status_code)  # type: ignore[arg-type]

        orphaned_workspaces = _get_orphaned_workspaces(locked_user)

        for team in orphaned_workspaces:
            limits = team.billing_plan_limits or {}
            orphaned_stripe_info.append(
                {
                    "team_key": team.key,
                    "subscription_id": limits.get("stripe_subscription_id"),
                    "customer_id": limits.get("stripe_customer_id"),
                }
            )

        for team in orphaned_workspaces:
            logger.info("Deleting orphaned workspace %s (team_key=%s)", team.name, team.key)
            team.delete()

        from sbomify.apps.teams.models import Invitation
        from sbomify.apps.teams.queries import invitation_email

        if email := invitation_email(locked_user):
            deleted_invites = Invitation.objects.filter(email__iexact=email).delete()[0]
            if deleted_invites:
                logger.info("Deleted %d incoming invitations during account deletion", deleted_invites)

        from sbomify.apps.access_tokens.models import AccessToken

        deleted_tokens = AccessToken.objects.filter(user=locked_user).delete()[0]
        if deleted_tokens:
            logger.info("Deleted %d access tokens during account deletion", deleted_tokens)

        locked_user.is_active = False
        locked_user.deleted_at = timezone.now()
        locked_user.save(update_fields=["is_active", "deleted_at"])

    # External service calls after local commit succeeds — no DB locks held.
    # If Stripe cleanup fails, we log CRITICAL and continue. The user's local data is already
    # deleted, so we must not roll back. Orphaned subscriptions surface via CRITICAL log alerts
    # and can be resolved manually in the Stripe dashboard using the team_key.
    for info in orphaned_stripe_info:
        if not cleanup_stripe_for_workspace(info["subscription_id"], info["customer_id"]):
            logger.critical(
                "Stripe cleanup failed for team %s during account deletion — subscription may be orphaned",
                info["team_key"],
            )

    if not _disable_keycloak_user(locked_user):
        logger.warning("Keycloak disable failed after soft-delete committed — will retry on hard-delete")

    sessions_invalidated = invalidate_user_sessions(locked_user)
    logger.info("Invalidated %d sessions during account deletion", sessions_invalidated)

    logger.info("Soft-deleted user account. Hard delete scheduled after %d days.", SOFT_DELETE_GRACE_DAYS)

    return ServiceResult.success(
        "Your account has been scheduled for deletion. "
        f"It will be permanently removed after {SOFT_DELETE_GRACE_DAYS} days. "
        "Contact support if you change your mind."
    )


def hard_delete_user(user: User) -> bool:
    """Permanently delete a soft-deleted user. Called by periodic purge task.

    A workspace with no other person in it goes with them, and its subscription
    is canceled: nobody would be left who could open it or stop the payments.
    """
    if user.is_active or user.deleted_at is None:
        logger.warning("Attempted hard delete on active user — skipping")
        return False

    if not _delete_keycloak_user(user):
        logger.warning("Keycloak deletion failed — proceeding with DB deletion")

    logger.info("Hard-deleting user account")

    from sbomify.apps.teams.models import Member, Workspace
    from sbomify.apps.teams.utils import delete_workspace_with_billing_cleanup

    with transaction.atomic():
        # Bots are CI identities, not people. Other deleted accounts still count
        # here: they can be restored until they are purged themselves.
        other_people = Member.objects.exclude(user=user).exclude(role="bot")
        for team in Workspace.objects.filter(member__user=user).exclude(member__in=other_people):
            logger.info("Deleting workspace %s, which has no members left", team.key)
            delete_workspace_with_billing_cleanup(team)
        user.delete()

    return True


def delete_user_account(user: User) -> ServiceResult[str]:
    """Delete a user account (now performs soft-delete)."""
    return soft_delete_user_account(user)
