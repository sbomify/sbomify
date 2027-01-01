"""An invitation sent after a rejection or revocation lets the reader back in, an older one does not."""

from __future__ import annotations

import hashlib
from datetime import timedelta
from typing import Any
from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from sbomify.apps.core.models import Component
from sbomify.apps.core.services.access_control import _check_gated_access
from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.documents.access_models import AccessRequest, NDASignature
from sbomify.apps.documents.models import Document
from sbomify.apps.teams.models import Invitation, Member, Workspace

pytestmark = pytest.mark.django_db

Status = AccessRequest.Status


@pytest.fixture
def reader() -> Any:
    return get_user_model().objects.create_user(username="reader", email="reader@example.com", email_verified=True)


@pytest.fixture
def closed_request(team_with_business_plan: Workspace, sample_user: Any, reader: Any) -> AccessRequest:
    """Approved a week ago, revoked an hour ago."""
    now = timezone.now()
    return AccessRequest.objects.create(
        team=team_with_business_plan,
        user=reader,
        status=Status.REVOKED,
        decided_at=now - timedelta(days=7),
        decided_by=sample_user,
        revoked_at=now - timedelta(hours=1),
        revoked_by=sample_user,
    )


@pytest.fixture
def nda(team_with_business_plan: Workspace) -> Any:
    team = team_with_business_plan
    document = Document.objects.create(
        name="NDA",
        document_type=Document.DocumentType.NDA,
        component=team.get_or_create_company_wide_component(),
        document_filename="nda.pdf",
        content_type="application/pdf",
        content_hash=hashlib.sha256(b"NDA").hexdigest(),
    )
    team.branding_info["company_nda_document_id"] = document.id
    team.save()
    with patch("sbomify.apps.documents.views.access_requests.StorageClient") as storage:
        storage.return_value.get_document_data.return_value = b"NDA"
        yield document


def _invite(team: Workspace, email: str, role: str = "guest", *, sent_ago: timedelta = timedelta()) -> Invitation:
    invitation = Invitation.objects.create(team=team, email=email, role=role)
    Invitation.objects.filter(pk=invitation.pk).update(created_at=timezone.now() - sent_ago)
    invitation.refresh_from_db()
    return invitation


def _accept(invitation: Invitation, user: Any, how: str) -> Any:
    client = Client()
    if how != "login":
        # With a workspace of their own, signing in leaves the invitation pending.
        home = Workspace.objects.create(name="Home")
        Member.objects.create(team=home, user=user, role="owner", is_default_team=True)
    client.force_login(user)
    if how == "link":
        client.post(reverse("workspaces:accept_invite", kwargs={"invite_token": str(invitation.token)}))
    elif how == "settings":
        client.post(reverse("core:accept_user_invitation", kwargs={"invitation_id": invitation.pk}))
    return client


@pytest.mark.parametrize("status", [Status.REVOKED, Status.REJECTED])
@pytest.mark.parametrize("how", ["link", "settings", "login"])
def test_a_new_invitation_lets_the_reader_back_in(
    closed_request: AccessRequest, sample_user: Any, reader: Any, how: str, status: str
) -> None:
    team = closed_request.team
    AccessRequest.objects.update(status=status)

    _accept(_invite(team, "Reader@example.com"), reader, how)

    assert _check_gated_access(reader, team) == (True, False)
    assert Member.objects.filter(team=team, user=reader, role="guest").exists()
    closed_request.refresh_from_db()
    assert closed_request.status == Status.APPROVED
    past = closed_request.past_decisions.get()
    assert (past.status, past.revoked_by) == (status, sample_user)


def _reject_instead(closed_request: AccessRequest) -> None:
    """Rejected an hour ago, never approved."""
    AccessRequest.objects.update(
        status=Status.REJECTED, decided_at=closed_request.revoked_at, revoked_at=None, revoked_by=None
    )


@pytest.mark.parametrize("status", [Status.REVOKED, Status.REJECTED])
@pytest.mark.parametrize("how", ["link", "settings", "login"])
def test_an_invitation_from_before_the_decision_does_not(
    closed_request: AccessRequest, reader: Any, how: str, status: str
) -> None:
    team = closed_request.team
    if status == Status.REJECTED:
        _reject_instead(closed_request)

    _accept(_invite(team, reader.email, sent_ago=timedelta(days=1)), reader, how)

    assert not Member.objects.filter(team=team, user=reader).exists()
    assert not Invitation.objects.exists()
    assert _check_gated_access(reader, team) == (False, False)
    closed_request.refresh_from_db()
    assert closed_request.status == status
    assert not closed_request.past_decisions.exists()


@pytest.mark.parametrize("status", [Status.REVOKED, Status.REJECTED])
@pytest.mark.parametrize("how", ["link", "settings", "login"])
def test_with_an_nda_an_older_invitation_leaves_the_decision_to_the_admins(
    closed_request: AccessRequest, nda: Document, reader: Any, how: str, status: str
) -> None:
    team = closed_request.team
    if status == Status.REJECTED:
        _reject_instead(closed_request)
    component = Component.objects.create(name="Gated", team=team, visibility=Component.Visibility.GATED)

    client = _accept(_invite(team, reader.email, sent_ago=timedelta(days=1)), reader, how)
    client.get(reverse("core:component_details_public", kwargs={"component_id": component.id}))

    closed_request.refresh_from_db()
    assert closed_request.status == status

    client.post(reverse("documents:request_access", kwargs={"workspace_key": team.key}))
    page = reverse("documents:sign_nda", kwargs={"workspace_key": team.key, "request_id": closed_request.id})
    client.post(page, {"signed_name": "Reader", "consent": "on"})

    assert NDASignature.objects.live().filter(access_request=closed_request).exists()
    closed_request.refresh_from_db()
    assert closed_request.status == Status.PENDING
    assert _check_gated_access(reader, team) == (False, False)


@pytest.mark.parametrize("role", ["guest", "member"])
def test_with_an_nda_the_reader_signs_again_and_joins(
    closed_request: AccessRequest, nda: Document, reader: Any, role: str
) -> None:
    team = closed_request.team
    old = NDASignature.objects.create(
        access_request=closed_request,
        nda_document=nda,
        nda_content_hash="0" * 64,
        signed_name="Reader",
        superseded_at=closed_request.revoked_at,
    )

    client = _accept(_invite(team, reader.email, role), reader, "link")

    closed_request.refresh_from_db()
    assert closed_request.status == Status.PENDING
    assert not Member.objects.filter(team=team, user=reader).exists()

    page = reverse("documents:sign_nda", kwargs={"workspace_key": team.key, "request_id": closed_request.id})
    client.post(page, {"signed_name": "Reader", "consent": "on"})

    assert Member.objects.get(team=team, user=reader).role == role
    assert _check_gated_access(reader, team) == (True, False)
    assert NDASignature.objects.filter(pk=old.pk).exists()


def test_a_member_who_joined_by_role_keeps_the_old_decision(closed_request: AccessRequest, reader: Any) -> None:
    _accept(_invite(closed_request.team, reader.email, "member"), reader, "settings")

    assert _check_gated_access(reader, closed_request.team) == (True, False)
    closed_request.refresh_from_db()
    assert closed_request.status == Status.REVOKED


@pytest.mark.parametrize("through", ["api", "queue"])
@pytest.mark.parametrize(
    ("action", "before", "after"),
    [("revoke", Status.APPROVED, Status.REVOKED), ("reject", Status.PENDING, Status.REJECTED)],
)
def test_a_decision_against_a_reader_ends_their_guest_access(
    closed_request: AccessRequest, sample_user: Any, reader: Any, action: str, before: str, after: str, through: str
) -> None:
    """A reader who was invited while their request was open can be a guest before it is decided."""
    team = closed_request.team
    AccessRequest.objects.update(status=before, decided_at=None, decided_by=None, revoked_at=None, revoked_by=None)
    Member.objects.create(team=team, user=reader, role="guest")
    _invite(team, "Reader@example.com")
    other = _invite(team, "somebody-else@example.com")
    client = Client()
    setup_authenticated_client_session(client, team, sample_user)

    if through == "api":
        client.post(reverse(f"api-1:{action}_access_request", kwargs={"request_id": closed_request.id}))
    else:
        client.post(
            reverse("documents:access_request_queue", kwargs={"workspace_key": team.key}),
            {"action": action, "request_id": closed_request.id},
        )

    closed_request.refresh_from_db()
    assert closed_request.status == after
    assert list(Invitation.objects.filter(team=team)) == [other]
    assert _check_gated_access(reader, team) == (False, False)


@pytest.mark.parametrize("through", ["api", "queue"])
def test_a_rejection_leaves_a_colleague_and_their_invitation_alone(
    closed_request: AccessRequest, sample_user: Any, reader: Any, through: str
) -> None:
    team = closed_request.team
    AccessRequest.objects.update(
        status=Status.PENDING, decided_at=None, decided_by=None, revoked_at=None, revoked_by=None
    )
    Member.objects.create(team=team, user=reader, role="member")
    invitation = _invite(team, reader.email, "admin")
    client = Client()
    setup_authenticated_client_session(client, team, sample_user)

    if through == "api":
        client.post(reverse("api-1:reject_access_request", kwargs={"request_id": closed_request.id}))
    else:
        client.post(
            reverse("documents:access_request_queue", kwargs={"workspace_key": team.key}),
            {"action": "reject", "request_id": closed_request.id},
        )

    closed_request.refresh_from_db()
    assert closed_request.status == Status.REJECTED
    assert Member.objects.get(team=team, user=reader).role == "member"
    assert list(Invitation.objects.filter(team=team)) == [invitation]


def test_an_invitation_that_ran_out_before_the_signature_leaves_the_decision_to_the_admins(
    team_with_business_plan: Workspace, nda: Document, reader: Any, django_capture_on_commit_callbacks: Any
) -> None:
    team = team_with_business_plan
    invitation = _invite(team, reader.email)
    client = _accept(invitation, reader, "link")
    Invitation.objects.update(expires_at=timezone.now() - timedelta(minutes=1))
    access_request = AccessRequest.objects.get(team=team, user=reader)
    page = reverse("documents:sign_nda", kwargs={"workspace_key": team.key, "request_id": access_request.id})

    with (
        patch("sbomify.apps.documents.views.access_requests.notify_admins_of_access_request") as notify,
        django_capture_on_commit_callbacks(execute=True),
    ):
        client.post(page, {"signed_name": "Reader", "consent": "on"})

    assert not Member.objects.filter(team=team, user=reader).exists()
    access_request.refresh_from_db()
    assert access_request.status == Status.PENDING
    assert NDASignature.objects.live().filter(access_request=access_request).exists()
    notify.assert_called_once()
