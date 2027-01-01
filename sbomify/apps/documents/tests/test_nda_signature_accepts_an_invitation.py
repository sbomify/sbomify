"""Signing the NDA accepts the invitation the reader came with.

An invited reader of a workspace with an NDA signs first and joins with that
signature. Only the person who was invited joins, only while there is a seat, and
the access request they signed for is approved in the name of whoever invited them.
"""

from __future__ import annotations

import hashlib
from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model
from django.contrib.messages import get_messages
from django.core.cache import cache
from django.test import Client
from django.urls import reverse

from sbomify.apps.billing.models import BillingPlan
from sbomify.apps.documents.access_models import AccessRequest, NDASignature
from sbomify.apps.documents.models import Document
from sbomify.apps.teams.models import Invitation, Member, Workspace

pytestmark = pytest.mark.django_db

NDA_CONTENT = b"The text both sides agree to"
VIEWS = "sbomify.apps.documents.views.access_requests"


@pytest.fixture
def invited(guest_user):
    guest_user.email_verified = True
    guest_user.save()
    return guest_user


@pytest.fixture
def access_request(team_with_business_plan: Workspace, invited) -> AccessRequest:
    workspace = team_with_business_plan
    nda = Document.objects.create(
        name="Company NDA",
        component=workspace.get_or_create_company_wide_component(),
        document_type=Document.DocumentType.NDA,
        document_filename="nda.pdf",
        content_hash=hashlib.sha256(NDA_CONTENT).hexdigest(),
    )
    workspace.branding_info["company_nda_document_id"] = nda.id
    workspace.save()
    return AccessRequest.objects.create(team=workspace, user=invited)


@pytest.fixture(autouse=True)
def storage():
    with patch(f"{VIEWS}.StorageClient") as client_class:
        client_class.return_value.get_document_data.return_value = NDA_CONTENT
        yield


@pytest.fixture
def captured(django_capture_on_commit_callbacks):
    """The names of the analytics events sent for the workspace."""
    with patch(f"{VIEWS}.capture_for_workspace") as capture:
        yield lambda: {call.args[1] for call in capture.call_args_list}


@pytest.fixture
def sign(access_request: AccessRequest):
    """Sign the NDA as the reader, who came with an invitation link.

    The reader signs in here, before the test invites them: signing in accepts
    the invitations an account already has.
    """
    client = Client()
    client.force_login(access_request.user)

    def send(token: object, return_url: str | None = None):
        session = client.session
        session["pending_invitation_token"] = str(token)
        if return_url:
            session["nda_signing_return_url"] = return_url
        session.save()
        url = reverse(
            "documents:sign_nda", kwargs={"workspace_key": access_request.team.key, "request_id": access_request.id}
        )
        response = client.post(url, {"signed_name": "Guest User", "consent": "on"})
        assert response.status_code == 302
        assert NDASignature.objects.filter(access_request=access_request).exists()
        access_request.refresh_from_db()
        return response

    return send


def _invite(access_request: AccessRequest, *, role: str = "guest", email: str | None = None) -> Invitation:
    return Invitation.objects.create(
        team=access_request.team, email=email or access_request.user.email.upper(), role=role
    )


def _sent_by(invitation: Invitation, inviter) -> None:
    cache.set(f"invitation_inviter:{invitation.token}", inviter.pk)


def _messages(response) -> str:
    return " | ".join(str(message) for message in get_messages(response.wsgi_request))


def _role(access_request: AccessRequest) -> str | None:
    return Member.objects.filter(team=access_request.team, user=access_request.user).values_list("role").first()


@pytest.mark.parametrize("role", ["guest", "member"])
@pytest.mark.parametrize("return_url", [None, "/public/component/abc/"])
def test_the_invited_reader_joins_in_the_invited_role(
    access_request: AccessRequest,
    sign,
    sample_user,
    captured,
    django_capture_on_commit_callbacks,
    role: str,
    return_url: str | None,
) -> None:
    invitation = _invite(access_request, role=role)
    _sent_by(invitation, sample_user)

    with django_capture_on_commit_callbacks(execute=True):
        response = sign(invitation.token, return_url)

    assert response.url == (return_url or reverse("core:dashboard"))
    assert _role(access_request) == (role,)
    assert not Invitation.objects.exists()
    assert (access_request.status, access_request.decided_by) == (AccessRequest.Status.APPROVED, sample_user)
    assert access_request.decided_at is not None
    assert response.wsgi_request.session["current_workspace"]["key"] == access_request.team.key
    assert captured() == {"team:member_invitation_accepted", "document:access_approved"}


@pytest.mark.parametrize("has_another", [True, False])
def test_the_workspace_joined_becomes_the_default_only_when_there_is_none(
    access_request: AccessRequest, sign, has_another: bool
) -> None:
    """A first sign-in creates a workspace of the reader's own, which is the default."""
    if not has_another:
        Member.objects.filter(user=access_request.user).delete()

    sign(_invite(access_request).token)

    assert Member.objects.get(team=access_request.team, user=access_request.user).is_default_team is not has_another


def test_an_invitation_with_no_known_sender_is_accepted_but_not_counted_as_an_approval(
    access_request: AccessRequest, sign, captured, django_capture_on_commit_callbacks
) -> None:
    with django_capture_on_commit_callbacks(execute=True):
        sign(_invite(access_request, role="member").token)

    assert _role(access_request) == ("member",)
    assert (access_request.status, access_request.decided_by) == (AccessRequest.Status.APPROVED, None)
    assert captured() == {"team:member_invitation_accepted"}


def test_an_invitation_whose_sender_is_gone_is_still_accepted(access_request: AccessRequest, sign) -> None:
    sender = get_user_model().objects.create_user(username="former-admin")
    invitation = _invite(access_request)
    _sent_by(invitation, sender)
    sender.delete()

    sign(invitation.token)

    assert _role(access_request) == ("guest",)
    assert (access_request.status, access_request.decided_by) == (AccessRequest.Status.APPROVED, None)


@pytest.mark.parametrize("reason", ["somebody else was invited", "address not confirmed", "no such invitation"])
def test_a_reader_who_was_not_invited_only_signs(
    access_request: AccessRequest, sign, captured, django_capture_on_commit_callbacks, reason: str
) -> None:
    email = "somebody.else@example.com" if reason == "somebody else was invited" else None
    invitation = _invite(access_request, email=email)
    if reason == "address not confirmed":
        type(access_request.user).objects.update(email_verified=False)
        access_request.user.refresh_from_db()
    token = "not-a-token" if reason == "no such invitation" else invitation.token

    with django_capture_on_commit_callbacks(execute=True):
        response = sign(token)

    assert response.url == reverse("core:workspace_public", kwargs={"workspace_key": access_request.team.key})
    assert _role(access_request) is None
    assert access_request.status == AccessRequest.Status.PENDING
    assert Invitation.objects.filter(pk=invitation.pk).exists()
    assert captured() == set()


def test_an_invitation_to_another_workspace_is_not_accepted(
    access_request: AccessRequest, sign, sample_team: Workspace
) -> None:
    elsewhere = Invitation.objects.create(team=sample_team, email=access_request.user.email, role="guest")

    sign(elsewhere.token)

    assert not Member.objects.filter(user=access_request.user, team__in=[access_request.team, sample_team]).exists()
    assert Invitation.objects.filter(pk=elsewhere.pk).exists()


def test_without_a_seat_the_signature_stands_and_the_invitation_waits(access_request: AccessRequest, sign) -> None:
    BillingPlan.objects.filter(key="business").update(max_users=1)
    invitation = _invite(access_request, role="member")

    response = sign(invitation.token)

    assert response.url == reverse("core:workspace_public", kwargs={"workspace_key": access_request.team.key})
    assert "allows only 1 user" in _messages(response)
    assert _role(access_request) is None
    assert access_request.status == AccessRequest.Status.PENDING
    assert Invitation.objects.filter(pk=invitation.pk).exists()


@pytest.mark.parametrize("return_url", [None, "/public/component/abc/"])
def test_a_reader_who_joined_before_signing_keeps_the_role_and_is_approved(
    access_request: AccessRequest, sign, return_url: str | None
) -> None:
    Member.objects.create(team=access_request.team, user=access_request.user, role="member")

    response = sign(_invite(access_request).token, return_url)

    assert response.url == (return_url or reverse("core:dashboard"))
    assert _role(access_request) == ("member",)
    assert access_request.status == AccessRequest.Status.APPROVED
    assert not Invitation.objects.exists()


def test_signing_a_new_version_leaves_an_earlier_approval_as_it_was(
    access_request: AccessRequest, sign, sample_user
) -> None:
    Member.objects.create(team=access_request.team, user=access_request.user, role="guest")
    AccessRequest.objects.filter(pk=access_request.pk).update(
        status=AccessRequest.Status.APPROVED, decided_by=sample_user, decided_at="2026-01-01T00:00:00Z"
    )
    access_request.refresh_from_db()
    decided_at = access_request.decided_at

    sign(_invite(access_request).token)

    assert (access_request.status, access_request.decided_by) == (AccessRequest.Status.APPROVED, sample_user)
    assert access_request.decided_at == decided_at
