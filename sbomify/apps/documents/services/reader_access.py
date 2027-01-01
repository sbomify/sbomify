"""The Trust Centers a reader has asked for access to, from the reader's side."""

from __future__ import annotations

from typing import Any

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.db import transaction
from django.utils import timezone

from sbomify.apps.core.authz import ROLE_GUEST
from sbomify.apps.core.services.results import ServiceResult
from sbomify.apps.core.url_utils import build_custom_domain_url
from sbomify.apps.documents.access_models import AccessRequest
from sbomify.apps.teams.models import Invitation, Member

#: How each status reads to the person who asked, and the badge it wears.
STATUS_DISPLAY: dict[str, tuple[str, str]] = {
    AccessRequest.Status.PENDING: ("Waiting for review", "warning"),
    AccessRequest.Status.APPROVED: ("Access granted", "success"),
    AccessRequest.Status.REJECTED: ("Not approved", "danger"),
    AccessRequest.Status.REVOKED: ("Access withdrawn", "secondary"),
}


def list_reader_access_requests(user: Any, secure: bool = True) -> ServiceResult[list[dict[str, Any]]]:
    """Every Trust Center ``user`` has requested access to, newest first."""
    from django.urls import reverse

    rows = []
    for access_request in AccessRequest.objects.filter(user=user).select_related("team").order_by("-requested_at"):
        team = access_request.team
        label, variant = STATUS_DISPLAY.get(access_request.status, (access_request.get_status_display(), "secondary"))
        rows.append(
            {
                "id": access_request.id,
                "workspace_name": team.display_name,
                # A Trust Center on its own host is reached signed in, through the
                # handoff; one served from the app domain already shares the session.
                "trust_center_url": reverse(
                    "core:trust_center_sign_in"
                    if build_custom_domain_url(team, "/", secure)
                    else "core:workspace_public",
                    kwargs={"workspace_key": team.key},
                ),
                "status": access_request.status,
                "status_label": label,
                "status_variant": variant,
                "requested_at": access_request.requested_at,
                "decided_at": access_request.revoked_at or access_request.decided_at,
            }
        )
    return ServiceResult.success(rows)


def end_guest_access(access_request: AccessRequest) -> None:
    """Take away what lets a rejected or revoked reader in: a guest membership and an open guest invitation."""
    team, user = access_request.team, access_request.user
    Member.objects.filter(team=team, user=user, role=ROLE_GUEST).delete()
    Invitation.objects.filter(team=team, email__iexact=user.email, role=ROLE_GUEST).delete()


@transaction.atomic
def reopen_for_invitation(invitation: Invitation, user: Any) -> None:
    """Let the invitation ``user`` accepts replace a rejection or revocation from before it was sent.

    A guest invitation from before the decision is spent, along with the membership it just gave.
    With an NDA to sign, the request waits for the signature, which approves it.
    """
    team = invitation.team
    access_request = AccessRequest.objects.select_for_update().filter(team=team, user=user).first()
    if access_request is None or not access_request.is_closed:
        return
    if invitation.role == ROLE_GUEST:
        closed_at = access_request.revoked_at or access_request.decided_at or access_request.requested_at
        if closed_at >= invitation.created_at:
            end_guest_access(access_request)
            return
    elif Member.objects.filter(team=team, user=user).exists():
        # A member's access comes from the role, so the old decision can stay as it is.
        return
    access_request.reopen()
    if team.get_company_nda_document() is None:
        inviter_id = cache.get(f"invitation_inviter:{invitation.token}")
        access_request.status = AccessRequest.Status.APPROVED
        access_request.decided_by = invitation.invited_by or get_user_model().objects.filter(pk=inviter_id).first()
        access_request.decided_at = timezone.now()
        access_request.save()
