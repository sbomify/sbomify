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


@pytest.mark.parametrize("status", [AccessRequest.Status.REVOKED, AccessRequest.Status.REJECTED])
def test_nda_step_does_not_join_a_user_whose_request_was_decided(team: Workspace, status: str) -> None:
    from sbomify.apps.core.services.access_control import _check_gated_access

    access_request = _sign_with_leftover_invitation(team, status)

    assert not Member.objects.filter(team=team, user=access_request.user).exists()
    assert _check_gated_access(access_request.user, team) == (False, False)


def test_nda_step_still_approves_a_pending_request(team: Workspace) -> None:
    assert _sign_with_leftover_invitation(team, AccessRequest.Status.PENDING).status == AccessRequest.Status.APPROVED


def test_a_rejection_committed_after_the_read_is_not_overwritten(team: Workspace) -> None:
    """The view holds an AccessRequest read before joining; an admin's rejection since must win."""
    from sbomify.apps.documents.views import access_requests as views

    real_find = views.find_invitation_by_token

    def reject_then_continue(token, team):  # type: ignore[no-untyped-def]
        # Runs after the view read the request as PENDING, before it takes the lock to join.
        AccessRequest.objects.filter(team=team).update(status=AccessRequest.Status.REJECTED)
        return real_find(token, team=team)

    with patch.object(views, "find_invitation_by_token", side_effect=reject_then_continue):
        access_request = _sign_with_leftover_invitation(team, AccessRequest.Status.PENDING)
    assert access_request.status == AccessRequest.Status.REJECTED
    assert not Member.objects.filter(team=team, user=access_request.user).exists()


def test_approve_if_still_pending_refuses_a_stale_instance(team: Workspace) -> None:
    from sbomify.apps.documents.views.access_requests import _approve_if_still_pending

    user = get_user_model().objects.create_user(username="stale", email="stale@example.com")
    stale = AccessRequest.objects.create(team=team, user=user, status=AccessRequest.Status.PENDING)
    AccessRequest.objects.filter(pk=stale.pk).update(status=AccessRequest.Status.REJECTED)

    assert _approve_if_still_pending(stale, None) is False
    stale.refresh_from_db()
    assert stale.status == AccessRequest.Status.REJECTED


def _rejected_guest(team: Workspace) -> AccessRequest:
    """A guest whose request an admin rejected: rejection leaves the guest row in place."""
    user = get_user_model().objects.create_user(username="guest", email="guest@example.com", email_verified=True)
    Member.objects.create(user=user, team=team, role="guest")
    return AccessRequest.objects.create(team=team, user=user, status=AccessRequest.Status.REJECTED)


def test_an_existing_guest_cannot_sign_a_rejected_request_back_into_gated_access(team: Workspace) -> None:
    from sbomify.apps.core.services.access_control import _check_gated_access
    from sbomify.apps.documents.access_models import NDASignature

    access_request = _rejected_guest(team)
    client = Client()
    client.force_login(access_request.user)
    with patch("sbomify.apps.documents.views.access_requests.StorageClient") as storage:
        storage.return_value.get_document_data.return_value = NDA_CONTENT
        client.post(
            reverse("documents:sign_nda", kwargs={"workspace_key": team.key, "request_id": access_request.id}),
            {"signed_name": "Guest", "consent": "on"},
        )

    assert not NDASignature.objects.filter(access_request=access_request).exists()
    assert _check_gated_access(access_request.user, team)[0] is False


def test_an_existing_guest_cannot_sign_a_rejected_request_through_the_api(team: Workspace) -> None:
    from sbomify.apps.core.services.access_control import _check_gated_access
    from sbomify.apps.documents.access_models import NDASignature

    access_request = _rejected_guest(team)
    client = Client()
    client.force_login(access_request.user)
    with patch("sbomify.apps.documents.access_apis.StorageClient") as storage:
        storage.return_value.get_document_data.return_value = NDA_CONTENT
        response = client.post(
            reverse("api-1:sign_nda", kwargs={"team_key": team.key, "request_id": access_request.id}),
            {"signed_name": "Guest", "consent": True},
            content_type="application/json",
        )

    assert response.status_code == 400
    assert not NDASignature.objects.filter(access_request=access_request).exists()
    assert _check_gated_access(access_request.user, team)[0] is False
