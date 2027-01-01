"""What the request page and the NDA page answer, by who asks and what they already have.

Asking twice, asking with access already given, signing for somebody else, signing
twice and signing while the document cannot be read each have one right answer, and
none of them may file a second request or record a signature that did not happen.
"""

from __future__ import annotations

import hashlib
from unittest.mock import patch

import pytest
from django.contrib.messages import get_messages
from django.core import mail
from django.db import IntegrityError
from django.test import Client
from django.urls import reverse

from sbomify.apps.core.authz import READ_INTERNAL, ROLE_GUEST
from sbomify.apps.documents.access_models import AccessRequest, NDASignature
from sbomify.apps.documents.models import Document
from sbomify.apps.teams.models import Member, Workspace

pytestmark = pytest.mark.django_db

NDA_CONTENT = b"The text both sides agree to"
Status = AccessRequest.Status


@pytest.fixture
def workspace(team_with_business_plan: Workspace) -> Workspace:
    return team_with_business_plan


@pytest.fixture
def requester(guest_user) -> Client:
    """The reader who asks for access, signed in, with no role in the workspace."""
    client = Client()
    client.force_login(guest_user)
    return client


@pytest.fixture
def nda(workspace: Workspace) -> Document:
    document = Document.objects.create(
        name="Company NDA",
        component=workspace.get_or_create_company_wide_component(),
        document_type=Document.DocumentType.NDA,
        document_filename="nda.pdf",
        content_hash=hashlib.sha256(NDA_CONTENT).hexdigest(),
    )
    workspace.branding_info["company_nda_document_id"] = document.id
    workspace.save()
    return document


@pytest.fixture
def storage():
    with patch("sbomify.apps.documents.views.access_requests.StorageClient") as client_class:
        client_class.return_value.get_document_data.return_value = NDA_CONTENT
        yield client_class.return_value


def _ask(workspace: Workspace, user, status: str) -> AccessRequest:
    return AccessRequest.objects.create(team=workspace, user=user, status=status)


def _sign(access_request: AccessRequest, nda: Document) -> NDASignature:
    return NDASignature.objects.create(
        access_request=access_request, nda_document=nda, nda_content_hash=nda.content_hash, signed_name="Guest User"
    )


def _request_url(workspace: Workspace) -> str:
    return reverse("documents:request_access", kwargs={"workspace_key": workspace.key})


def _sign_url(workspace: Workspace, access_request: AccessRequest) -> str:
    return reverse("documents:sign_nda", kwargs={"workspace_key": workspace.key, "request_id": access_request.id})


def _public_url(workspace: Workspace) -> str:
    return reverse("core:workspace_public", kwargs={"workspace_key": workspace.key})


def _messages(response) -> str:
    return " | ".join(str(message) for message in get_messages(response.wsgi_request))


# --- The request page -------------------------------------------------------


@pytest.mark.parametrize("method", ["get", "post"])
def test_asking_an_unknown_workspace_is_not_found(requester: Client, method: str) -> None:
    url = reverse("documents:request_access", kwargs={"workspace_key": "nosuchworkspace"})

    assert getattr(requester, method)(url).status_code == 404
    assert not AccessRequest.objects.exists()


@pytest.mark.parametrize("method", ["get", "post"])
@pytest.mark.parametrize("role", [*READ_INTERNAL, ROLE_GUEST])
def test_a_member_of_any_role_is_not_asked_to_request(
    requester: Client, workspace: Workspace, guest_user, method: str, role: str
) -> None:
    Member.objects.create(team=workspace, user=guest_user, role=role)

    response = getattr(requester, method)(_request_url(workspace))

    assert (response.status_code, response.url) == (302, _public_url(workspace))
    assert "already have access" in _messages(response)
    assert not AccessRequest.objects.exists()


@pytest.mark.parametrize("method", ["get", "post"])
def test_an_approved_request_is_not_filed_again(
    requester: Client, workspace: Workspace, guest_user, method: str
) -> None:
    access_request = _ask(workspace, guest_user, Status.APPROVED)

    response = getattr(requester, method)(_request_url(workspace))

    assert (response.status_code, response.url) == (302, _public_url(workspace))
    assert "already have access" in _messages(response)
    access_request.refresh_from_db()
    assert access_request.status == Status.APPROVED


@pytest.mark.parametrize("method", ["get", "post"])
def test_a_waiting_request_is_not_filed_or_announced_again(
    requester: Client, workspace: Workspace, guest_user, method: str
) -> None:
    _ask(workspace, guest_user, Status.PENDING)

    response = getattr(requester, method)(_request_url(workspace))

    assert (response.status_code, response.url) == (302, _public_url(workspace))
    assert "pending approval" in _messages(response)
    assert AccessRequest.objects.count() == 1
    assert mail.outbox == []


def test_a_waiting_request_without_a_signature_goes_to_the_nda(
    requester: Client, workspace: Workspace, guest_user, nda: Document
) -> None:
    access_request = _ask(workspace, guest_user, Status.PENDING)

    response = requester.post(_request_url(workspace))

    assert (response.status_code, response.url) == (302, _sign_url(workspace, access_request))


def test_a_waiting_request_with_a_signature_does_not_go_to_the_nda_again(
    requester: Client, workspace: Workspace, guest_user, nda: Document
) -> None:
    _sign(_ask(workspace, guest_user, Status.PENDING), nda)

    response = requester.post(_request_url(workspace))

    assert (response.status_code, response.url) == (302, _public_url(workspace))
    assert "pending approval" in _messages(response)


@pytest.mark.parametrize("earlier", [None, Status.REJECTED])
def test_the_form_says_so_when_the_last_request_was_rejected(
    requester: Client, workspace: Workspace, guest_user, earlier: str | None
) -> None:
    if earlier:
        _ask(workspace, guest_user, earlier)

    response = requester.get(_request_url(workspace))

    assert response.status_code == 200
    assert f"Requesting as {guest_user.email}" in response.content.decode()
    assert response.context["was_rejected"] is bool(earlier)


def test_a_rejection_in_another_workspace_is_not_shown(
    requester: Client, workspace: Workspace, sample_team, guest_user
) -> None:
    _ask(sample_team, guest_user, Status.REJECTED)

    assert requester.get(_request_url(workspace)).context["was_rejected"] is False


def test_the_form_announces_the_nda_when_there_is_one(requester: Client, workspace: Workspace, nda: Document) -> None:
    response = requester.get(_request_url(workspace))

    assert response.status_code == 200
    assert response.context["requires_nda"] is True
    assert response.context["company_nda"] == nda


def test_a_new_request_without_an_nda_reaches_the_admins(
    requester: Client, workspace: Workspace, sample_user, guest_user, django_capture_on_commit_callbacks
) -> None:
    with django_capture_on_commit_callbacks(execute=True):
        response = requester.post(_request_url(workspace))

    assert response.url == _public_url(workspace)
    assert AccessRequest.objects.get(team=workspace, user=guest_user).status == Status.PENDING
    assert [message.to for message in mail.outbox] == [[sample_user.email]]


def test_a_new_request_with_an_nda_waits_for_the_signature_before_it_reaches_the_admins(
    requester: Client, workspace: Workspace, guest_user, nda: Document, django_capture_on_commit_callbacks
) -> None:
    with django_capture_on_commit_callbacks(execute=True):
        response = requester.post(_request_url(workspace))

    access_request = AccessRequest.objects.get(team=workspace, user=guest_user)
    assert response.url == _sign_url(workspace, access_request)
    assert mail.outbox == []


def test_two_requests_at_once_become_one(requester: Client, workspace: Workspace, guest_user) -> None:
    """The one that loses the insert answers with the request the other one filed."""

    def lose_the_race(**kwargs):
        _ask(workspace, guest_user, Status.PENDING)
        raise IntegrityError("duplicate key value violates unique constraint")

    with patch.object(AccessRequest.objects, "get_or_create", side_effect=lose_the_race):
        response = requester.post(_request_url(workspace))

    assert (response.status_code, response.url) == (302, _public_url(workspace))
    assert AccessRequest.objects.get(team=workspace, user=guest_user).status == Status.PENDING


# --- The NDA page -----------------------------------------------------------


@pytest.mark.parametrize("method", ["get", "post"])
def test_signing_in_an_unknown_workspace_is_not_found(
    requester: Client, workspace: Workspace, guest_user, nda: Document, method: str
) -> None:
    access_request = _ask(workspace, guest_user, Status.PENDING)
    url = reverse("documents:sign_nda", kwargs={"workspace_key": "nosuchworkspace", "request_id": access_request.id})

    assert getattr(requester, method)(url).status_code == 404


@pytest.mark.parametrize("method", ["get", "post"])
def test_a_request_of_another_workspace_is_not_found(
    requester: Client, workspace: Workspace, sample_team, guest_user, nda: Document, storage, method: str
) -> None:
    elsewhere = _ask(sample_team, guest_user, Status.PENDING)

    response = getattr(requester, method)(
        _sign_url(workspace, elsewhere), {"signed_name": "Guest User", "consent": "on"}
    )

    assert response.status_code == 404
    assert not NDASignature.objects.exists()


@pytest.mark.parametrize("method", ["get", "post"])
def test_nobody_reads_or_signs_the_nda_of_another_request(
    workspace: Workspace, sample_user, guest_user, nda: Document, storage, method: str
) -> None:
    access_request = _ask(workspace, guest_user, Status.PENDING)
    owner = Client()
    owner.force_login(sample_user)

    response = getattr(owner, method)(
        _sign_url(workspace, access_request), {"signed_name": "Guest User", "consent": "on"}
    )

    assert response.status_code == 403
    assert not NDASignature.objects.exists()


@pytest.mark.parametrize("method", ["get", "post"])
def test_without_an_nda_there_is_nothing_to_sign(
    requester: Client, workspace: Workspace, guest_user, storage, method: str
) -> None:
    access_request = _ask(workspace, guest_user, Status.PENDING)

    response = getattr(requester, method)(
        _sign_url(workspace, access_request), {"signed_name": "Guest User", "consent": "on"}
    )

    assert response.status_code == 404
    assert not NDASignature.objects.exists()


def test_the_requester_is_shown_the_current_nda(
    requester: Client, workspace: Workspace, guest_user, nda: Document
) -> None:
    access_request = _ask(workspace, guest_user, Status.PENDING)

    response = requester.get(_sign_url(workspace, access_request))

    assert response.status_code == 200
    assert reverse("documents:document_download", args=[nda.id]) in response.content.decode()


@pytest.mark.parametrize("method", ["get", "post"])
@pytest.mark.parametrize("return_url", [None, "/public/component/abc/"])
def test_an_nda_is_signed_once(
    requester: Client, workspace: Workspace, guest_user, nda: Document, storage, method: str, return_url: str | None
) -> None:
    access_request = _ask(workspace, guest_user, Status.PENDING)
    _sign(access_request, nda)
    if return_url:
        session = requester.session
        session["nda_signing_return_url"] = return_url
        session.save()

    response = getattr(requester, method)(
        _sign_url(workspace, access_request), {"signed_name": "Somebody Else", "consent": "on"}
    )

    assert (response.status_code, response.url) == (302, return_url or _public_url(workspace))
    assert "already been signed" in _messages(response)
    assert NDASignature.objects.get().signed_name == "Guest User"


@pytest.mark.parametrize(
    ("form", "said"),
    [
        ({"consent": "on"}, "name"),
        ({"signed_name": "   ", "consent": "on"}, "name"),
        ({"signed_name": "Guest User"}, "consent"),
        ({"signed_name": "Guest User", "consent": "off"}, "consent"),
    ],
)
def test_a_signature_needs_a_name_and_consent(
    requester: Client, workspace: Workspace, guest_user, nda: Document, storage, form: dict[str, str], said: str
) -> None:
    access_request = _ask(workspace, guest_user, Status.PENDING)

    response = requester.post(_sign_url(workspace, access_request), form)

    assert (response.status_code, response.url) == (302, _sign_url(workspace, access_request))
    assert said in _messages(response).lower()
    assert not NDASignature.objects.exists()


@pytest.mark.parametrize(
    ("stored", "said"),
    [
        ({"return_value": b""}, "not found in storage"),
        ({"return_value": None}, "not found in storage"),
        ({"side_effect": ConnectionError("storage is down")}, "Failed to sign NDA"),
    ],
    ids=["empty", "missing", "storage down"],
)
def test_nothing_is_signed_when_the_stored_nda_cannot_be_confirmed(
    requester: Client, workspace: Workspace, guest_user, nda: Document, storage, stored: dict, said: str
) -> None:
    access_request = _ask(workspace, guest_user, Status.PENDING)
    storage.get_document_data.configure_mock(**stored)

    response = requester.post(_sign_url(workspace, access_request), {"signed_name": "Guest User", "consent": "on"})

    assert (response.status_code, response.url) == (302, _sign_url(workspace, access_request))
    assert said in _messages(response)
    assert not NDASignature.objects.exists()


@pytest.mark.parametrize("return_url", [None, "/public/component/abc/"])
def test_a_signature_completes_the_request_and_tells_the_admins(
    requester: Client,
    workspace: Workspace,
    sample_user,
    guest_user,
    nda: Document,
    storage,
    return_url: str | None,
    django_capture_on_commit_callbacks,
) -> None:
    access_request = _ask(workspace, guest_user, Status.PENDING)
    session = requester.session
    if return_url:
        session["nda_signing_return_url"] = return_url
    session.save()

    with django_capture_on_commit_callbacks(execute=True):
        response = requester.post(
            _sign_url(workspace, access_request),
            {"signed_name": "  Guest User ", "consent": "on"},
            headers={"User-Agent": "b" * 600},
        )

    assert (response.status_code, response.url) == (302, return_url or _public_url(workspace))
    signature = NDASignature.objects.get(access_request=access_request, nda_document=nda)
    assert signature.signed_name == "Guest User"
    assert signature.nda_content_hash == hashlib.sha256(NDA_CONTENT).hexdigest()
    assert signature.user_agent == "b" * 500
    assert [message.to for message in mail.outbox] == [[sample_user.email]]
    assert "nda_signing_return_url" not in requester.session
    # Signing asks; only an owner or admin gives access.
    access_request.refresh_from_db()
    assert access_request.status == Status.PENDING
    assert not Member.objects.filter(team=workspace, user=guest_user).exists()
