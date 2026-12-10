"""X-0d55682793: completing a leftover invitation through the NDA step must not undo a revocation."""

from __future__ import annotations

import hashlib
from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model
from django.test import Client
from django.urls import reverse

from sbomify.apps.documents.access_models import AccessRequest
from sbomify.apps.documents.models import Document
from sbomify.apps.teams.models import Invitation, Member, Workspace

pytestmark = pytest.mark.django_db

NDA_CONTENT = b"NDA"


@pytest.fixture
def team(team_with_business_plan: Workspace) -> Workspace:
    nda = Document.objects.create(
        name="NDA",
        component=team_with_business_plan.get_or_create_company_wide_component(),
        document_type=Document.DocumentType.NDA,
        document_filename="nda.pdf",
        content_type="application/pdf",
        file_size=len(NDA_CONTENT),
        content_hash=hashlib.sha256(NDA_CONTENT).hexdigest(),
        source="manual_upload",
    )
    team_with_business_plan.branding_info["company_nda_document_id"] = nda.id
    team_with_business_plan.save()
    return team_with_business_plan


def _sign_with_leftover_invitation(team: Workspace, status: str) -> AccessRequest:
    user = get_user_model().objects.create_user(username="reader", email="reader@example.com", email_verified=True)
    # Own workspace, so signing in does not auto-accept the invitation.
    Member.objects.create(user=user, team=Workspace.objects.create(name="Own Workspace"), role="owner")
    invitation = Invitation.objects.create(team=team, email=user.email, role="guest")
    access_request = AccessRequest.objects.create(team=team, user=user, status=status)

    client = Client()
    client.force_login(user)
    session = client.session
    session["pending_invitation_token"] = str(invitation.token)
    session.save()
    with patch("sbomify.apps.documents.views.access_requests.StorageClient") as storage:
        storage.return_value.get_document_data.return_value = NDA_CONTENT
        client.post(
            reverse("documents:sign_nda", kwargs={"workspace_key": team.key, "request_id": access_request.id}),
            {"signed_name": "Reader", "consent": "on"},
        )
    access_request.refresh_from_db()
    return access_request


@pytest.mark.parametrize("status", [AccessRequest.Status.REVOKED, AccessRequest.Status.REJECTED])
def test_nda_step_does_not_approve_a_decided_request(team: Workspace, status: str) -> None:
    assert _sign_with_leftover_invitation(team, status).status == status


def test_nda_step_still_approves_a_pending_request(team: Workspace) -> None:
    assert _sign_with_leftover_invitation(team, AccessRequest.Status.PENDING).status == AccessRequest.Status.APPROVED


def test_a_rejection_committed_after_the_read_is_not_overwritten(team: Workspace) -> None:
    """The view holds an AccessRequest read before joining; an admin's rejection since must win."""
    from sbomify.apps.documents.views import access_requests as views

    real_update = views.update_user_teams_session

    def reject_then_continue(request, user):  # type: ignore[no-untyped-def]
        # Runs inside the acceptance, after the view read the request as PENDING.
        AccessRequest.objects.filter(user=user, team=team).update(status=AccessRequest.Status.REJECTED)
        return real_update(request, user)

    with patch.object(views, "update_user_teams_session", side_effect=reject_then_continue):
        access_request = _sign_with_leftover_invitation(team, AccessRequest.Status.PENDING)
    assert access_request.status == AccessRequest.Status.REJECTED


def test_approve_if_still_pending_refuses_a_stale_instance(team: Workspace) -> None:
    from sbomify.apps.documents.views.access_requests import _approve_if_still_pending

    user = get_user_model().objects.create_user(username="stale", email="stale@example.com")
    stale = AccessRequest.objects.create(team=team, user=user, status=AccessRequest.Status.PENDING)
    AccessRequest.objects.filter(pk=stale.pk).update(status=AccessRequest.Status.REJECTED)

    assert _approve_if_still_pending(stale, None) is False
    stale.refresh_from_db()
    assert stale.status == AccessRequest.Status.REJECTED
