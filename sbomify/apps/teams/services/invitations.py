"""Inviting someone to a workspace, and taking an invitation back.

The members page, the Trust Center tab and the API all come through here, so the
seat count, the duplicate rule and the email cannot drift between them.
"""

from __future__ import annotations

from typing import cast

from django.conf import settings
from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.core.mail import EmailMultiAlternatives
from django.core.validators import validate_email
from django.db import IntegrityError, transaction
from django.http import HttpRequest
from django.template.loader import render_to_string

from sbomify.apps.billing.billing_helpers import check_rate_limit
from sbomify.apps.core.authz import ROLE_GUEST
from sbomify.apps.core.models import User
from sbomify.apps.core.posthog_service import capture_for_request
from sbomify.apps.core.services.results import ServiceResult
from sbomify.apps.core.url_utils import get_base_url
from sbomify.apps.teams.models import Invitation, Member, Workspace
from sbomify.apps.teams.utils import user_seat
from sbomify.logging import getLogger

logger = getLogger(__name__)

# Guests are invited from the Trust Center tab, by invite_guest.
MEMBER_INVITE_ROLES = tuple(role for role, _label in settings.WORKSPACE_INVITABLE_ROLES if role != ROLE_GUEST)

# A canceled invitation gives its seat back but not its place here. The number
# for members leaves room to bring a whole company in on one day.
GUEST_INVITES_PER_DAY = 100
MEMBER_INVITES_PER_DAY = 500


def list_invitations(team: Workspace) -> ServiceResult[list[Invitation]]:
    """The workspace's invitations nobody has accepted yet, oldest first."""
    return ServiceResult.success(
        list(Invitation.objects.filter(team=team).select_related("team", "invited_by").order_by("created_at", "id"))
    )


def _reserve_seat(
    team: Workspace, email: str, role: str, inviter: User, existing: Invitation | None
) -> ServiceResult[Invitation]:
    """Write the invitation, which holds a seat until it expires. ``existing`` is one the address already has.

    One for a guest holds none.
    """
    duplicate = f"Invitation already sent to {email}"
    if existing is not None:
        if not existing.has_expired:
            return ServiceResult.failure(duplicate, status_code=409)
        existing.delete()

    # Counted and written under one lock, so another invitation cannot take the
    # last seat in between. The email is sent afterwards, on purpose: an SMTP
    # round trip has no business inside a row lock.
    try:
        with user_seat(team, role=role) as (seat_available, seat_error):
            if not seat_available:
                return ServiceResult.failure(seat_error, status_code=403)
            return ServiceResult.success(
                Invitation.objects.create(team=team, email=email, role=role, invited_by=inviter)
            )
    except IntegrityError:
        # The same address invited twice at once: the duplicate check above
        # passed for both, and the unique (team, email) row lets one through.
        return ServiceResult.failure(duplicate, status_code=409)


def _send(message: EmailMultiAlternatives, invitation: Invitation) -> ServiceResult[Invitation]:
    """Send the invitation, and take it back if that fails.

    Left there, it would hold a seat and answer the next try with "already sent".
    """
    try:
        message.send()
    except Exception:
        logger.exception("Could not send an invitation of workspace %s", invitation.team_id)
        invitation.delete()
        return ServiceResult.failure("The email could not be sent, so nobody was invited. Try again.", status_code=502)
    return ServiceResult.success(invitation)


def invite_guest(team: Workspace, email: str, inviter: User) -> ServiceResult[Invitation]:
    """Invite ``email`` to ``team``'s Trust Center and send the invitation.

    The same for an address with an account and for one without, so inviting
    one does not tell the workspace which it is.
    """
    email = email.strip()
    try:
        validate_email(email)
    except ValidationError:
        return ServiceResult.failure("Enter a valid email address", status_code=400)
    if Member.objects.filter(team=team, user__email__iexact=email).exists():
        return ServiceResult.failure(f"{email} is already a member of this workspace", status_code=409)
    # A guest holds no seat, so the plan does not limit the mail.
    if check_rate_limit(f"guest_invites:{team.pk}", limit=GUEST_INVITES_PER_DAY, period=24 * 60 * 60):
        return ServiceResult.failure("Too many invitations sent today. Try again tomorrow.", status_code=429)

    existing = Invitation.objects.filter(team=team, email__iexact=email).first()
    result = _reserve_seat(team, email, ROLE_GUEST, inviter, existing)
    if not result.ok or result.value is None:
        return result
    invitation = result.value

    # Tells the accept and NDA pages that this is a Trust Center invitation, and
    # who approved the access. As long as the invitation itself.
    cache.set(f"invitation_inviter:{invitation.token}", inviter.id, timeout=60 * 60 * 24 * 7)

    email_context = {
        "team": team,
        "invitation": invitation,
        "user": inviter,
        "base_url": get_base_url(),
    }
    message = EmailMultiAlternatives(
        subject=f"You're invited to the {team.name} Trust Center",
        body=render_to_string("teams/emails/trust_center_invite_email.txt", email_context),
        from_email=settings.DEFAULT_FROM_EMAIL,
        to=[email],
        reply_to=["hello@sbomify.com"],
    )
    message.attach_alternative(
        render_to_string("teams/emails/trust_center_invite_email.html.j2", email_context), "text/html"
    )
    return _send(message, invitation)


def invite_member(request: HttpRequest, team: Workspace, email: str, role: str) -> ServiceResult[Invitation]:
    """Invite ``email`` to ``team`` as ``role`` and send the invitation.

    Fails with 400 for an address or role the members page would not take, 409
    while a live invitation exists, 403 when the plan has no seat left, 429 past
    the day's number, and 502 when the email could not be sent.
    """
    email = email.strip()
    try:
        validate_email(email)
    except ValidationError:
        return ServiceResult.failure("Enter a valid email address", status_code=400)
    if role not in MEMBER_INVITE_ROLES:
        return ServiceResult.failure(f"Role must be one of: {', '.join(MEMBER_INVITE_ROLES)}", status_code=400)

    if check_rate_limit(f"member_invites:{team.pk}", limit=MEMBER_INVITES_PER_DAY, period=24 * 60 * 60):
        return ServiceResult.failure("Too many invitations sent today. Try again tomorrow.", status_code=429)

    inviter = cast(User, request.user)
    existing = Invitation.objects.filter(team=team, email=email).first()
    result = _reserve_seat(team, email, role, inviter, existing)
    if not result.ok or result.value is None:
        return result
    invitation = result.value

    email_context = {
        "team": team,
        "invitation": invitation,
        "user": inviter,
        "base_url": get_base_url(),
    }
    message = EmailMultiAlternatives(
        subject=f"You're invited to join {team.name} on sbomify",
        body=render_to_string("teams/emails/team_invite_email.txt", email_context),
        from_email=settings.DEFAULT_FROM_EMAIL,
        to=[email],
        reply_to=["hello@sbomify.com"],
    )
    message.attach_alternative(render_to_string("teams/emails/team_invite_email.html.j2", email_context), "text/html")
    sent = _send(message, invitation)
    if not sent.ok:
        return sent

    # Capture AFTER the email went out: if SMTP fails we want the
    # funnel to reflect "no invite shipped", not an inflated
    # "invite_sent" count. Ship the email DOMAIN only — never the
    # local-part. The local-part identifies a person; the domain
    # identifies a B2B prospect / cohort which is the analytics
    # value here. A drive-by edit to ship the full email would
    # leak PII to PostHog. Domain alone can still be sensitive for
    # some B2B (e.g. an internal subsidiary) — acceptable trade-off
    # for the funnel metric.
    email_domain = email.rsplit("@", 1)[-1].lower() if "@" in email else ""
    workspace_key = team.key
    transaction.on_commit(
        lambda: capture_for_request(
            request,
            "team:member_invited",
            {"role": role, "invited_email_domain": email_domain},
            workspace_key=workspace_key,
        )
    )
    return ServiceResult.success(invitation)


def revoke_invitation(team: Workspace, invitation_id: int) -> ServiceResult[Invitation]:
    """Delete one of the workspace's invitations, so its link stops working."""
    invitation = Invitation.objects.filter(team=team, pk=invitation_id).first()
    if invitation is None:
        return ServiceResult.failure("Invitation not found", status_code=404)
    invitation.delete()
    return ServiceResult.success(invitation)
