"""Inviting a guest tells the workspace nothing about the address, and enrols nobody who has not accepted."""

from __future__ import annotations

import hashlib
from datetime import timedelta
from typing import Any
from unittest.mock import patch

import pytest
from django.contrib.messages import get_messages
from django.core import mail
from django.core.mail import EmailMultiAlternatives
from django.test import Client, RequestFactory
from django.urls import reverse
from django.utils import timezone

from sbomify.apps.billing.models import BillingPlan
from sbomify.apps.core.context_processors import pending_access_requests_context
from sbomify.apps.core.models import User
from sbomify.apps.core.services.account_deletion import hard_delete_user
from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.documents.access_models import AccessRequest, NDASignature
from sbomify.apps.documents.models import Document
from sbomify.apps.documents.notifications import get_notifications
from sbomify.apps.teams.models import Invitation, Member, Workspace
from sbomify.apps.teams.services import invitations as invitation_service

pytestmark = pytest.mark.django_db

NDA = b"The company NDA"


@pytest.fixture
def team(team_with_business_plan: Workspace) -> Workspace:
    return team_with_business_plan


@pytest.fixture
def admin(team: Workspace, sample_user: User) -> Client:
    client = Client()
    setup_authenticated_client_session(client, team, sample_user)
    return client


@pytest.fixture
def nda(team: Workspace) -> Any:
    document = Document.objects.create(
        name="Company NDA",
        component=team.get_or_create_company_wide_component(),
        document_type=Document.DocumentType.NDA,
        document_filename="nda.pdf",
        content_hash=hashlib.sha256(NDA).hexdigest(),
        version="1.0",
    )
    team.branding_info["company_nda_document_id"] = document.id
    team.save()
    with patch("sbomify.apps.documents.views.access_requests.StorageClient") as storage:
        storage.return_value.get_document_data.return_value = NDA
        yield document


def _account(verified: bool = True, *, own_workspace: bool = True) -> User:
    """Without a workspace of their own, somebody joins the inviting one as they sign in."""
    user = User.objects.create_user(
        username="invitee",
        email="invitee@example.com",
        first_name="Ada",
        last_name="Byron",
        email_verified=verified,
    )
    if own_workspace:
        Member.objects.create(user=user, team=Workspace.objects.create(name="Their own"), role="owner")
    return user


def _signed_in(user: User) -> Client:
    client = Client()
    client.force_login(user)
    return client


def _queue(team: Workspace) -> str:
    return reverse("documents:access_request_queue", kwargs={"workspace_key": team.key})


def _invite(admin: Client, team: Workspace, email: str = "invitee@example.com", **headers: str) -> Any:
    return admin.post(_queue(team), {"action": "invite", "email": email}, **headers)


def _filed_for(team: Workspace, invitee: User, inviter: User) -> AccessRequest:
    """What inviting an account used to leave behind."""
    return AccessRequest.objects.create(team=team, user=invitee, decided_by=inviter)


def _admins_see(admin: Client, team: Workspace, user: User) -> list[int]:
    """How many pending requests each place that shows them reports."""
    request = RequestFactory().get("/")
    request.user = user
    request.session = {"current_workspace": {"key": team.key}}
    return [
        len(admin.get(_queue(team), HTTP_HX_REQUEST="true").context["pending_requests"]),
        len(admin.get("/api/v1/access-requests/pending").json()),
        pending_access_requests_context(request)["pending_access_requests_count"],
        len(get_notifications(request)),
    ]


@pytest.mark.parametrize("account", ["none", "unconfirmed", "confirmed"])
def test_an_invitation_reads_the_same_whoever_has_the_address(
    admin: Client, team: Workspace, sample_user: User, account: str
) -> None:
    if account != "none":
        _account(account == "confirmed")

    response = _invite(admin, team, HTTP_HX_REQUEST="true")

    assert response.status_code == 200
    page = response.content.decode()
    assert "invitee@example.com" in page
    assert "Ada" not in page and "Byron" not in page
    assert not AccessRequest.objects.exists()
    assert _admins_see(admin, team, sample_user) == [0, 0, 0, 0]
    invitation = Invitation.objects.get(team=team)
    assert (invitation.role, invitation.invited_by) == ("guest", sample_user)
    assert [message.to for message in mail.outbox] == [["invitee@example.com"]]


def test_the_queue_names_who_sent_an_invitation(admin: Client, team: Workspace, sample_user: User) -> None:
    _invite(admin, team)

    [item] = admin.get(_queue(team), HTTP_HX_REQUEST="true").context["pending_invitations"]

    assert item["inviter_email"] == sample_user.email


def test_accepting_gives_access_at_once(admin: Client, team: Workspace, sample_user: User) -> None:
    invitee = _account()
    _invite(admin, team)

    _signed_in(invitee).post(reverse("workspaces:accept_invite", args=[Invitation.objects.get(team=team).token]))

    assert Member.objects.get(team=team, user=invitee).role == "guest"
    access = AccessRequest.objects.get(team=team, user=invitee)
    assert (access.status, access.decided_by) == (AccessRequest.Status.APPROVED, sample_user)
    assert not Invitation.objects.exists()


def test_an_account_without_a_workspace_joins_as_it_signs_in(admin: Client, team: Workspace) -> None:
    invitee = _account(own_workspace=False)
    _invite(admin, team)

    _signed_in(invitee)

    assert Member.objects.get(team=team, user=invitee).role == "guest"


@pytest.mark.parametrize("left_behind", [False, True])
def test_accepting_with_an_nda_gives_access_once_it_is_signed(
    admin: Client, team: Workspace, sample_user: User, nda: Document, left_behind: bool
) -> None:
    invitee = _account()
    _invite(admin, team)
    if left_behind:
        _filed_for(team, invitee, sample_user)
    client = _signed_in(invitee)

    response = client.post(reverse("workspaces:accept_invite", args=[Invitation.objects.get(team=team).token]))

    assert not Member.objects.filter(team=team, user=invitee).exists()
    assert _admins_see(admin, team, sample_user) == [0, 0, 0, 0]
    access = AccessRequest.objects.get(team=team, user=invitee)
    assert (access.status, access.decided_by) == (AccessRequest.Status.PENDING, None)

    client.post(response.url, {"signed_name": "Ada Byron", "consent": "on"})

    assert Member.objects.get(team=team, user=invitee).role == "guest"
    access.refresh_from_db()
    assert (access.status, access.decided_by) == (AccessRequest.Status.APPROVED, sample_user)


def test_signing_the_nda_admits_a_guest_to_a_workspace_over_its_limit(
    admin: Client, team: Workspace, nda: Document, settings: Any
) -> None:
    invitee = _account()
    _invite(admin, team)
    settings.BILLING = True
    BillingPlan.objects.filter(key=team.billing_plan).update(max_users=0)
    client = _signed_in(invitee)

    response = client.post(reverse("workspaces:accept_invite", args=[Invitation.objects.get(team=team).token]))
    client.post(response.url, {"signed_name": "Ada Byron", "consent": "on"})

    assert Member.objects.get(team=team, user=invitee).role == "guest"


class TestARequestNobodyMade:
    """Left by an invitation sent before inviting stopped filing them."""

    def test_the_workspace_does_not_see_it(self, admin: Client, team: Workspace, sample_user: User) -> None:
        _filed_for(team, _account(), sample_user)

        assert _admins_see(admin, team, sample_user) == [0, 0, 0, 0]

    @pytest.mark.parametrize("action", ["approve", "reject"])
    def test_the_workspace_cannot_decide_it(
        self, admin: Client, team: Workspace, sample_user: User, action: str
    ) -> None:
        invitee = _account()
        filed = _filed_for(team, invitee, sample_user)

        admin.post(_queue(team), {"action": action, "request_id": filed.id})
        response = admin.post(f"/api/v1/access-requests/{filed.id}/{action}")

        assert response.status_code == 404
        filed.refresh_from_db()
        assert filed.status == AccessRequest.Status.PENDING
        assert not Member.objects.filter(team=team, user=invitee).exists()

    @pytest.mark.parametrize("through", ["page", "api"])
    def test_it_does_not_stop_the_person_from_asking(
        self, admin: Client, team: Workspace, sample_user: User, through: str
    ) -> None:
        invitee = _account()
        filed = _filed_for(team, invitee, sample_user)
        client = _signed_in(invitee)
        page = reverse("documents:request_access", kwargs={"workspace_key": team.key})
        assert client.get(page).status_code == 200

        if through == "page":
            client.post(page)
        else:
            assert client.post(f"/api/v1/teams/{team.key}/access-request").status_code == 201

        assert _admins_see(admin, team, sample_user) == [1, 1, 1, 1]
        admin.post(_queue(team), {"action": "approve", "request_id": filed.id})
        assert Member.objects.get(team=team, user=invitee).role == "guest"

    def test_signing_the_nda_makes_it_theirs(
        self, admin: Client, team: Workspace, sample_user: User, nda: Document
    ) -> None:
        filed = _filed_for(team, _account(), sample_user)
        NDASignature.objects.create(
            access_request=filed, nda_document=nda, nda_content_hash=nda.content_hash, signed_name="Ada Byron"
        )

        assert _admins_see(admin, team, sample_user) == [1, 1, 1, 1]

    def test_asking_again_after_a_rejection_makes_it_theirs(
        self, admin: Client, team: Workspace, sample_user: User
    ) -> None:
        asked = AccessRequest.objects.create(
            team=team, user=_account(), status=AccessRequest.Status.REJECTED, decided_by=sample_user
        )
        asked.reopen()
        AccessRequest.objects.filter(pk=asked.pk).update(decided_by=sample_user)

        assert _admins_see(admin, team, sample_user) == [1, 1, 1, 1]

    def test_it_goes_with_the_account_that_filed_it(self, admin: Client, team: Workspace, sample_user: User) -> None:
        """Without the inviter it would look like a request the person made."""
        inviter = User.objects.create_user(username="inviter", email="inviter@example.com", is_active=False)
        inviter.deleted_at = timezone.now()
        inviter.save()
        _filed_for(team, _account(), inviter)

        assert hard_delete_user(inviter)

        assert _admins_see(admin, team, sample_user) == [0, 0, 0, 0]
        assert not AccessRequest.objects.exists()

    def test_what_a_person_did_themselves_outlives_the_account_that_invited_them(
        self, admin: Client, team: Workspace, sample_user: User, nda: Document
    ) -> None:
        inviter = User.objects.create_user(username="inviter", email="inviter@example.com")
        signed = _filed_for(team, _account(), inviter)
        NDASignature.objects.create(
            access_request=signed, nda_document=nda, nda_content_hash=nda.content_hash, signed_name="Ada Byron"
        )
        approved = AccessRequest.objects.create(
            team=team, user=sample_user, decided_by=inviter, status=AccessRequest.Status.APPROVED
        )

        inviter.delete()

        assert set(AccessRequest.objects.values_list("pk", "status")) == {
            (signed.pk, "pending"),
            (approved.pk, "approved"),
        }
        assert NDASignature.objects.count() == 1

    def test_the_person_is_not_told_they_are_waiting(self, team: Workspace, sample_user: User) -> None:
        invitee = _account()
        _filed_for(team, invitee, sample_user)

        page = _signed_in(invitee).get(reverse("core:trust_center_access"))

        assert page.status_code == 200
        assert b"Waiting for review" not in page.content


class TestWhatAnInvitationNeeds:
    def _refused(self, admin: Client, team: Workspace, email: str, reason: str) -> None:
        sent, invitations = len(mail.outbox), Invitation.objects.count()

        response = _invite(admin, team, email)

        assert reason in [str(message) for message in get_messages(response.wsgi_request)]
        assert (len(mail.outbox), Invitation.objects.count()) == (sent, invitations)

    @pytest.mark.parametrize("email", ["not-an-address", "two@example.com, three@example.com", "a@b@example.com"])
    def test_a_valid_address(self, admin: Client, team: Workspace, email: str) -> None:
        self._refused(admin, team, email, "Enter a valid email address")

    def test_no_free_seat(self, admin: Client, team: Workspace, settings: Any) -> None:
        settings.BILLING = True
        for number in range(9):
            Invitation.objects.create(team=team, email=f"{number}@example.com", role="member")

        _invite(admin, team)

        assert Invitation.objects.filter(team=team, email="invitee@example.com", role="guest").exists()
        assert len(mail.outbox) == 1

    def test_nobody_with_that_address_in_the_workspace(self, admin: Client, team: Workspace) -> None:
        Member.objects.create(team=team, user=_account(), role="member")

        self._refused(admin, team, "Invitee@example.com", "Invitee@example.com is already a member of this workspace")

    def test_no_live_invitation(self, admin: Client, team: Workspace) -> None:
        _invite(admin, team)

        self._refused(admin, team, "Invitee@example.com", "Invitation already sent to Invitee@example.com")

        Invitation.objects.update(expires_at=timezone.now() - timedelta(days=1))
        _invite(admin, team)
        assert len(mail.outbox) == 2

    def test_a_mail_server_that_answers(self, admin: Client, team: Workspace) -> None:
        with patch.object(EmailMultiAlternatives, "send", side_effect=ConnectionRefusedError):
            self._refused(
                admin,
                team,
                "invitee@example.com",
                "The email could not be sent, so nobody was invited. Try again.",
            )

        _invite(admin, team)
        assert len(mail.outbox) == 1

    def test_no_more_than_the_daily_number_however_many_are_cancelled(
        self, admin: Client, team: Workspace, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(invitation_service, "GUEST_INVITES_PER_DAY", 2)
        for number in range(2):
            _invite(admin, team, f"{number}@example.com")
            admin.post(
                _queue(team),
                {"action": "cancel_invitation", "invitation_id": Invitation.objects.get(team=team).id},
            )
        assert len(mail.outbox) == 2

        self._refused(admin, team, "invitee@example.com", "Too many invitations sent today. Try again tomorrow.")
