from __future__ import annotations

from typing import TYPE_CHECKING, Any

from django.utils import timezone

from sbomify.apps.core.authz import ROLE_BOT, ROLE_GUEST
from sbomify.apps.core.domain.exceptions import PermissionDeniedError

from .models import Invitation, Member, Workspace

if TYPE_CHECKING:
    from sbomify.apps.core.models import User


def count_team_members(team_id: int | str) -> int:
    # Exclude synthetic ``bot`` Members provisioned by OIDC bindings —
    # they're not human seats and must not inflate the billing counter
    # or any UI that surfaces "members" to workspace admins.
    # Guests are Trust Center readers from outside and hold no seat either.
    return Member.objects.filter(team_id=int(team_id)).exclude(role__in=(ROLE_BOT, ROLE_GUEST)).count()


def has_another_owner(team_id: int | str, user_id: int) -> bool:
    """Whether someone besides ``user_id`` can act as the workspace's owner.

    A deleted account keeps its membership until it is purged, and a deactivated
    one keeps it for good. Neither can sign in, so neither counts.
    """
    return (
        Member.objects.filter(team_id=int(team_id), role="owner", user__is_active=True, user__deleted_at__isnull=True)
        .exclude(user_id=user_id)
        .exists()
    )


def count_team_pending_invites(team_id: int | str) -> int:
    """Unexpired invitations that hold a seat. One for a guest does not."""
    return (
        Invitation.objects.filter(team_id=int(team_id), expires_at__gt=timezone.now()).exclude(role=ROLE_GUEST).count()
    )


def get_team_user_counts(team_id: int | str) -> tuple[int, int, int]:
    members = count_team_members(team_id)
    pending = count_team_pending_invites(team_id)
    return members, pending, members + pending


def get_member_role(user_id: int, team_id: str) -> str | None:
    return Member.objects.filter(user_id=user_id, team_id=int(team_id)).values_list("role", flat=True).first()


def get_member_role_by_key(user: Any, workspace_key: str | None) -> str | None:
    """The user's live role in a workspace, by workspace key.

    Use this for anything that decides what to render. ``session["current_workspace"]["role"]``
    is a cache with a 300s TTL, so a demoted user keeps seeing controls they can
    no longer use (and a promoted one keeps missing controls they can) until it
    refreshes — while the handler behind the control enforces the real answer and
    returns 403. The role here comes from the ``Member`` row.
    """
    if not workspace_key or not getattr(user, "is_authenticated", False):
        return None
    return Member.objects.filter(user=user, team__key=workspace_key).values_list("role", flat=True).first()


def invitation_email(user: User) -> str:
    """The address ``user``'s invitations are matched on, or "" if there is none.

    Only an address the identity provider confirmed counts: an unconfirmed one
    does not show who reads that mailbox, so it claims no invitation sent there.
    """
    return user.email if user.email_verified else ""


def has_pending_invitation(email: str) -> bool:
    """Is there a live invitation for this address?

    "Pending" means unexpired. Kept beside get_pending_invitations_for_email so
    the two cannot disagree about what pending means — a caller that filters on
    neither expiry nor case ends up honouring an invitation that lapsed months
    ago.
    """
    if not email:
        return False
    return Invitation.objects.filter(email__iexact=email, expires_at__gt=timezone.now()).exists()


def get_pending_invitations_for_email(email: str) -> list[Invitation]:
    """Return non-expired pending invitations matching the given email."""
    return list(
        Invitation.objects.filter(email__iexact=email, expires_at__gt=timezone.now())
        .select_related("team", "invited_by")
        .order_by("-created_at")
    )


def get_pending_invitations_for_user(user: User) -> list[dict[str, object]]:
    """Return pending invitations as dicts suitable for template context."""
    email = invitation_email(user)
    if not email:
        return []
    return [
        {
            "id": inv.id,
            "team_name": inv.team.display_name,
            "role": inv.granted_role,
            "created_at": inv.created_at,
            "expires_at": inv.expires_at,
        }
        for inv in get_pending_invitations_for_email(email)
    ]


def require_team_member(user: User, team: Workspace, allowed_roles: list[str] | None = None) -> Member:
    member = Member.objects.filter(user=user, team=team).first()
    if not member:
        raise PermissionDeniedError("Access denied")
    if allowed_roles and member.role not in allowed_roles:
        raise PermissionDeniedError("You don't have sufficient permissions to access this page")
    return member
