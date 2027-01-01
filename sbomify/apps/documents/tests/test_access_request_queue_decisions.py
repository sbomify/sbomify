"""What the access request queue does with each decision and each invitation.

Every refusal leaves the request as it was and says why, from the queue page, from
the Trust Center tab, and over HTMX alike. HTMX gets the updated queue section back.
"""

from __future__ import annotations

import re

import pytest
from django.contrib.auth import get_user_model
from django.contrib.messages import get_messages
from django.core import mail
from django.core.cache import cache
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.documents.access_models import AccessRequest, NDASignature
from sbomify.apps.documents.models import Document
from sbomify.apps.teams.models import Invitation, Member, Workspace

pytestmark = pytest.mark.django_db

Status = AccessRequest.Status
HTMX = {"HX-Request": "true"}


@pytest.fixture
def workspace(team_with_business_plan: Workspace) -> Workspace:
    return team_with_business_plan


@pytest.fixture
def owner(workspace: Workspace, sample_user) -> Client:
    client = Client()
    setup_authenticated_client_session(client, workspace, sample_user)
    return client


@pytest.fixture
def nda(workspace: Workspace) -> Document:
    document = Document.objects.create(
        name="Company NDA",
        component=workspace.get_or_create_company_wide_component(),
        document_type=Document.DocumentType.NDA,
    )
    workspace.branding_info["company_nda_document_id"] = document.id
    workspace.save()
    return document


def _person(name: str, **fields):
    return get_user_model().objects.create_user(username=name, email=f"{name}@example.com", **fields)


def _ask(workspace: Workspace, user, status: str = Status.PENDING) -> AccessRequest:
    return AccessRequest.objects.create(team=workspace, user=user, status=status)


def _queue_url(workspace: Workspace) -> str:
    return reverse("documents:access_request_queue", kwargs={"workspace_key": workspace.key})


def _messages(response) -> str:
    return " | ".join(str(message) for message in get_messages(response.wsgi_request))


def _listed(response) -> dict[str, list[str]]:
    """The addresses the queue section lists, by part."""
    context = response.context
    return {
        part: sorted(request.user.email for request in context[f"{part}_requests"])
        for part in ("pending", "approved", "rejected")
    } | {"invited": [item["invitation"].email for item in context["pending_invitations"]]}


def _invited_by(response) -> dict[str, str | None]:
    return {item["invitation"].email: item["inviter_email"] for item in response.context["pending_invitations"]}


@pytest.fixture(params=["queue", "trust-center"])
def post(request, owner: Client, workspace: Workspace):
    """Post a form from one of the two pages that hold the queue, and check it goes back to that page."""

    def send(**form):
        tab = {"active_tab": "trust-center"} if request.param == "trust-center" else {}
        response = owner.post(_queue_url(workspace), form | tab)
        assert response.status_code == 302
        if tab:
            settings_url = reverse("workspaces:team_settings", kwargs={"workspace_key": workspace.key})
            assert response.url == f"{settings_url}#trust-center"
            assert response.headers["HX-Trigger"] == "refreshAccessRequests"
        else:
            assert response.url == _queue_url(workspace)
        return _messages(response)

    return send


# --- Who may use it ---------------------------------------------------------


@pytest.mark.parametrize("role", ["member", "operator", "guest", None])
@pytest.mark.parametrize("method", ["get", "post"])
def test_only_owners_and_admins_see_or_decide(workspace: Workspace, guest_user, role: str | None, method: str) -> None:
    if role:
        Member.objects.create(team=workspace, user=guest_user, role=role)
    access_request = _ask(workspace, _person("reader"))
    client = Client()
    client.force_login(guest_user)

    response = getattr(client, method)(
        _queue_url(workspace), {"action": "approve", "request_id": access_request.id}, headers=HTMX
    )

    assert response.status_code == 403
    access_request.refresh_from_db()
    assert access_request.status == Status.PENDING


def test_an_admin_decides(workspace: Workspace, guest_user) -> None:
    Member.objects.create(team=workspace, user=guest_user, role="admin")
    access_request = _ask(workspace, _person("reader"))
    client = Client()
    client.force_login(guest_user)

    client.post(_queue_url(workspace), {"action": "approve", "request_id": access_request.id})

    access_request.refresh_from_db()
    assert (access_request.status, access_request.decided_by) == (Status.APPROVED, guest_user)


# --- Decisions --------------------------------------------------------------


@pytest.mark.parametrize(
    ("action", "allowed_from"),
    [
        ("approve", Status.PENDING),
        ("reject", Status.PENDING),
        ("revoke", Status.APPROVED),
        ("clear_rejection", Status.REJECTED),
    ],
)
@pytest.mark.parametrize("status", Status.values)
def test_a_decision_fits_only_the_status_it_is_for(
    workspace: Workspace, guest_user, post, action: str, allowed_from: str, status: str
) -> None:
    access_request = _ask(workspace, guest_user, status)

    said = post(action=action, request_id=access_request.id)

    after = AccessRequest.objects.filter(pk=access_request.pk).values_list("status", flat=True).first()
    if status == allowed_from:
        assert after == {"approve": "approved", "reject": "rejected", "revoke": "revoked"}.get(action)
    else:
        assert said == f"Access request is not {allowed_from.value}"
        assert after == status
        assert not Member.objects.filter(team=workspace, user=guest_user).exists()
        assert mail.outbox == []


@pytest.mark.parametrize(
    ("form", "said"),
    [
        ({}, "Invalid request"),
        ({"action": "approve"}, "Invalid request"),
        ({"request_id": "REQUEST"}, "Invalid request"),
        ({"action": "promote", "request_id": "REQUEST"}, "Invalid action"),
        ({"action": "approve", "request_id": "nosuchrequest"}, "Access request not found"),
    ],
)
def test_an_incomplete_or_unknown_decision_changes_nothing(
    workspace: Workspace, guest_user, post, form: dict[str, str], said: str
) -> None:
    access_request = _ask(workspace, guest_user)
    form = {key: access_request.id if value == "REQUEST" else value for key, value in form.items()}

    assert post(**form) == said

    access_request.refresh_from_db()
    assert access_request.status == Status.PENDING


def test_a_request_of_another_workspace_cannot_be_decided(
    workspace: Workspace, sample_team: Workspace, guest_user, post
) -> None:
    elsewhere = _ask(sample_team, guest_user)

    assert post(action="approve", request_id=elsewhere.id) == "Access request not found"

    elsewhere.refresh_from_db()
    assert elsewhere.status == Status.PENDING


def test_revoking_keeps_the_role_of_somebody_who_became_a_member(workspace: Workspace, guest_user, post) -> None:
    """Revoking takes away the guest membership that approval gave, not a role given since."""
    access_request = _ask(workspace, guest_user, Status.APPROVED)
    Member.objects.create(team=workspace, user=guest_user, role="member")

    post(action="revoke", request_id=access_request.id)

    access_request.refresh_from_db()
    assert access_request.status == Status.REVOKED
    assert Member.objects.get(team=workspace, user=guest_user).role == "member"


def test_a_decision_over_htmx_answers_with_the_updated_queue(
    owner: Client, workspace: Workspace, sample_user, guest_user
) -> None:
    waiting, approved, rejected = _person("waiting"), _person("approved"), _person("rejected")
    _ask(workspace, waiting)
    _ask(workspace, approved, Status.APPROVED)
    _ask(workspace, rejected, Status.REJECTED)
    access_request = _ask(workspace, guest_user)
    owner.post(_queue_url(workspace), {"action": "invite", "email": "invited@example.com"})

    response = owner.post(_queue_url(workspace), {"action": "reject", "request_id": access_request.id}, headers=HTMX)

    assert response.status_code == 200
    assert response.headers["HX-Trigger"] == "refreshAccessRequests"
    assert _listed(response) == {
        "pending": [waiting.email],
        "approved": [approved.email],
        "rejected": [guest_user.email, rejected.email],
        "invited": ["invited@example.com"],
    }
    assert _invited_by(response) == {"invited@example.com": sample_user.email}


def test_the_notification_is_dismissed_with_the_last_waiting_request(
    owner: Client, workspace: Workspace, guest_user
) -> None:
    first, second = _ask(workspace, guest_user), _ask(workspace, _person("reader"))

    owner.post(_queue_url(workspace), {"action": "approve", "request_id": first.id})
    assert "dismissed_notifications" not in owner.session

    owner.post(_queue_url(workspace), {"action": "approve", "request_id": second.id})
    assert owner.session["dismissed_notifications"] == [f"access_request_pending_{workspace.key}"]


# --- Invitations ------------------------------------------------------------


def test_an_invitation_is_sent_to_the_address(workspace: Workspace, sample_user, post) -> None:
    said = post(action="invite", email=" new.reader@example.com ")

    assert said == "Invitation sent to new.reader@example.com"
    invitation = Invitation.objects.get(team=workspace)
    assert (invitation.email, invitation.role) == ("new.reader@example.com", "guest")
    [message] = mail.outbox
    assert message.to == ["new.reader@example.com"]
    assert workspace.name in message.subject
    html, content_type = message.alternatives[0]
    assert content_type == "text/html"
    for body in (message.body, html):
        assert str(invitation.token) in body


@pytest.mark.parametrize("email", ["", "   "])
def test_an_invitation_needs_an_address(workspace: Workspace, post, email: str) -> None:
    assert post(action="invite", email=email) == "Email is required"
    assert not Invitation.objects.exists()
    assert mail.outbox == []


def test_a_member_is_not_invited_again(workspace: Workspace, guest_user, post) -> None:
    Member.objects.create(team=workspace, user=guest_user, role="guest")

    said = post(action="invite", email=guest_user.email.upper())

    assert said == f"{guest_user.email.upper()} is already a member of this workspace"
    assert not Invitation.objects.exists()
    assert mail.outbox == []


def test_an_open_invitation_is_not_sent_twice(workspace: Workspace, post) -> None:
    invitation = Invitation.objects.create(team=workspace, email="reader@example.com", role="guest")

    said = post(action="invite", email="Reader@example.com")

    assert said == "Invitation already sent to Reader@example.com"
    assert Invitation.objects.get() == invitation
    assert mail.outbox == []


def test_a_membership_or_an_invitation_elsewhere_does_not_stop_one_here(
    workspace: Workspace, sample_team: Workspace, guest_user, post
) -> None:
    Member.objects.create(team=sample_team, user=guest_user, role="guest")
    elsewhere = Invitation.objects.create(team=sample_team, email=guest_user.email, role="guest")

    assert post(action="invite", email=guest_user.email) == f"Invitation sent to {guest_user.email}"

    assert Invitation.objects.get(team=workspace).email == guest_user.email
    assert Invitation.objects.filter(pk=elsewhere.pk).exists()
    assert [message.to for message in mail.outbox] == [[guest_user.email]]


def test_an_expired_invitation_is_replaced(workspace: Workspace, post) -> None:
    expired = Invitation.objects.create(
        team=workspace,
        email="reader@example.com",
        role="guest",
        expires_at=timezone.now() - timezone.timedelta(days=1),
    )

    post(action="invite", email="reader@example.com")

    invitation = Invitation.objects.get()
    assert invitation.token != expired.token
    assert not invitation.has_expired
    assert len(mail.outbox) == 1


@pytest.mark.parametrize("requires_nda", [False, True])
def test_inviting_over_htmx_answers_with_the_updated_queue(
    owner: Client, workspace: Workspace, sample_user, guest_user, requires_nda: bool, request
) -> None:
    """With an NDA, a request shows in the queue only once it is signed."""
    signed, unsigned = _person("signed"), guest_user
    for user in (unsigned, signed):
        access_request = _ask(workspace, user)
    if requires_nda:
        NDASignature.objects.create(
            access_request=access_request,
            nda_document=request.getfixturevalue("nda"),
            nda_content_hash="",
            signed_name="Signed",
        )
    _ask(workspace, _person("approved"), Status.APPROVED)
    _ask(workspace, _person("rejected"), Status.REJECTED)

    response = owner.post(_queue_url(workspace), {"action": "invite", "email": "reader@example.com"}, headers=HTMX)

    assert response.status_code == 200
    assert set(re.split(r",\s*", response.headers["HX-Trigger"])) == {"refreshAccessRequests", "closeInviteModal"}
    assert _listed(response) == {
        "pending": [signed.email] if requires_nda else [unsigned.email, signed.email],
        "approved": ["approved@example.com"],
        "rejected": ["rejected@example.com"],
        "invited": ["reader@example.com"],
    }
    assert _invited_by(response) == {"reader@example.com": sample_user.email}


def test_a_canceled_invitation_is_gone(workspace: Workspace, post) -> None:
    invitation = Invitation.objects.create(team=workspace, email="reader@example.com", role="guest")
    cache.set(f"invitation_inviter:{invitation.token}", 1)

    said = post(action="cancel_invitation", invitation_id=invitation.id)

    assert said == "Invitation to reader@example.com has been canceled"
    assert not Invitation.objects.exists()
    assert cache.get(f"invitation_inviter:{invitation.token}") is None


@pytest.mark.parametrize(("invitation_id", "said"), [("", "Invalid invitation ID"), ("0", "Invitation not found")])
def test_canceling_needs_an_invitation(workspace: Workspace, post, invitation_id: str, said: str) -> None:
    assert post(action="cancel_invitation", invitation_id=invitation_id) == said


def test_an_invitation_of_another_workspace_cannot_be_canceled(
    workspace: Workspace, sample_team: Workspace, post
) -> None:
    elsewhere = Invitation.objects.create(team=sample_team, email="reader@example.com", role="guest")

    assert post(action="cancel_invitation", invitation_id=elsewhere.id) == "Invitation not found"
    assert Invitation.objects.filter(pk=elsewhere.pk).exists()


def test_canceling_over_htmx_answers_with_the_updated_queue(
    owner: Client, workspace: Workspace, sample_user, guest_user
) -> None:
    for email in ("first@example.com", "second@example.com"):
        owner.post(_queue_url(workspace), {"action": "invite", "email": email})
    _ask(workspace, guest_user)

    response = owner.post(
        _queue_url(workspace),
        {"action": "cancel_invitation", "invitation_id": Invitation.objects.get(email="first@example.com").id},
        headers=HTMX,
    )

    assert response.status_code == 200
    assert response.headers["HX-Trigger"] == "refreshAccessRequests"
    assert _listed(response) == {
        "pending": [guest_user.email],
        "approved": [],
        "rejected": [],
        "invited": ["second@example.com"],
    }
    assert _invited_by(response) == {"second@example.com": sample_user.email}


# --- What the queue section shows -------------------------------------------


def _refresh(owner: Client, workspace: Workspace, how: str):
    """Each of the answers that hold the queue section."""
    if how == "opening the queue":
        return owner.get(_queue_url(workspace), headers=HTMX)
    if how == "deciding":
        form = {"action": "reject", "request_id": _ask(workspace, _person("someone")).id}
    elif how == "inviting":
        form = {"action": "invite", "email": "another@example.com"}
    else:
        spare = Invitation.objects.create(team=workspace, email="spare@example.com", role="guest")
        form = {"action": "cancel_invitation", "invitation_id": spare.id}
    return owner.post(_queue_url(workspace), form, headers=HTMX)


WAYS = ["opening the queue", "deciding", "inviting", "canceling"]


@pytest.mark.parametrize("requires_nda", [False, True])
@pytest.mark.parametrize("how", WAYS)
def test_the_queue_shows_nothing_of_another_workspace(
    owner: Client, workspace: Workspace, sample_team: Workspace, how: str, requires_nda: bool, request
) -> None:
    if requires_nda:
        request.getfixturevalue("nda")
    their_nda = Document.objects.create(
        name="Their NDA",
        component=sample_team.get_or_create_company_wide_component(),
        document_type=Document.DocumentType.NDA,
    )
    for status in (Status.PENDING, Status.APPROVED, Status.REJECTED):
        NDASignature.objects.create(
            access_request=_ask(sample_team, _person(f"{status}-elsewhere"), status),
            nda_document=their_nda,
            nda_content_hash="",
            signed_name="Signed",
        )
    Invitation.objects.create(team=sample_team, email="invited-elsewhere@example.com", role="guest")
    # Invited here, and let in there by somebody of that workspace.
    Invitation.objects.create(team=workspace, email="reader@example.com", role="guest")
    AccessRequest.objects.create(
        team=sample_team, user=_person("reader"), status=Status.APPROVED, decided_by=_person("admin-elsewhere")
    )

    response = _refresh(owner, workspace, how)

    assert response.status_code == 200
    assert _invited_by(response)["reader@example.com"] is None
    assert "elsewhere" not in str(_listed(response))
    assert "elsewhere" not in response.content.decode()


@pytest.mark.parametrize("how", WAYS)
def test_an_invitation_stays_listed_when_its_sender_is_gone(owner: Client, workspace: Workspace, how: str) -> None:
    admin = _person("former-admin")
    Member.objects.create(team=workspace, user=admin, role="admin")
    client = Client()
    client.force_login(admin)
    client.post(_queue_url(workspace), {"action": "invite", "email": "reader@example.com"})
    admin.delete()

    response = _refresh(owner, workspace, how)

    assert response.status_code == 200
    assert _invited_by(response)["reader@example.com"] is None


@pytest.mark.parametrize("how", ["opening the queue", "deciding", "canceling"])
def test_the_sender_of_an_invitation_to_an_account_outlives_the_cache(
    owner: Client, workspace: Workspace, sample_user, how: str
) -> None:
    _person("reader", email_verified=True)
    owner.post(_queue_url(workspace), {"action": "invite", "email": "reader@example.com"})
    cache.clear()

    response = _refresh(owner, workspace, how)

    assert _invited_by(response)["reader@example.com"] == sample_user.email
