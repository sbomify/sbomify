"""Workspace events that someone outside the workspace triggers.

An invitee or a trust center visitor has rarely accepted analytics cookies, so
capturing these through the consent gate dropped nearly all of them. They are
the workspace's own events and carry nothing about the person, so they go out
the way onboarding:wizard_completed does: workspace-scoped, without the request.

These tests keep the real ``capture`` and replace only the PostHog client,
because mocking ``capture`` itself also skips the consent gate that dropped them.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from django.conf import settings
from django.contrib.auth import get_user_model
from django.test import Client
from django.urls import reverse
from pytest_mock import MockerFixture

from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.documents.access_models import AccessRequest
from sbomify.apps.teams.models import Invitation, Member, Workspace

EVENTS = (
    "team:member_invitation_accepted",
    "document:access_requested",
    "document:access_approved",
    "document:access_denied",
)


@pytest.fixture
def posthog_client(mocker: MockerFixture) -> Any:
    mocker.patch("sbomify.apps.core.posthog_service.is_enabled", return_value=True)
    client = mocker.MagicMock()
    mocker.patch("sbomify.apps.core.posthog_service._get_client", return_value=client)
    mocker.patch("sbomify.apps.documents.services.access_emails.render_to_string", return_value="<html />")
    mocker.patch("sbomify.apps.documents.services.access_emails.EmailMultiAlternatives")
    return client


def _sent(posthog_client: Any, event: str, workspace_key: str, allowed: set[str] = frozenset()) -> None:
    """The event went out under the workspace alone, with no property about the person."""
    calls = [call for call in posthog_client.capture.call_args_list if call.args[1] == event]
    assert calls, f"{event} was not sent"
    call = calls[0]
    assert call.args[0] == workspace_key
    assert call.kwargs.get("groups") == {"workspace": workspace_key}
    assert set(call.kwargs["properties"]) <= allowed | {"installation_id"}


def _user(username: str) -> Any:
    return get_user_model().objects.create_user(
        username=username, email=f"{username}@example.com", password="pw", email_verified=True
    )


@pytest.mark.django_db(transaction=True)
def test_an_invitee_without_consent_still_counts_as_joining(posthog_client, team_with_business_plan) -> None:
    invitee = _user("invitee")
    other = Workspace.objects.create(name="Other Workspace", billing_plan="business")
    Member.objects.create(team=other, user=invitee, role="owner", is_default_team=True)
    invitation = Invitation.objects.create(team=team_with_business_plan, email=invitee.email, role="admin")
    client = Client()
    client.force_login(invitee)

    client.post(reverse("workspaces:accept_invite", kwargs={"invite_token": str(invitation.token)}))

    _sent(posthog_client, "team:member_invitation_accepted", team_with_business_plan.key, {"role"})


@pytest.mark.django_db(transaction=True)
def test_an_invitee_accepted_at_sign_in_without_consent_still_counts(posthog_client, team_with_business_plan) -> None:
    newcomer = _user("newcomer")
    Invitation.objects.create(team=team_with_business_plan, email=newcomer.email, role="guest")

    Client().force_login(newcomer)

    _sent(posthog_client, "team:member_invitation_accepted", team_with_business_plan.key, {"role"})


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("via", ["page", "api"])
def test_a_visitor_without_consent_still_counts_as_asking(posthog_client, team_with_business_plan, via) -> None:
    client = Client()
    client.force_login(_user("visitor"))

    if via == "page":
        client.post(reverse("documents:request_access", kwargs={"workspace_key": team_with_business_plan.key}), {})
    else:
        url = reverse("api-1:create_access_request", kwargs={"team_key": team_with_business_plan.key})
        client.post(url, json.dumps({}), content_type="application/json")

    _sent(posthog_client, "document:access_requested", team_with_business_plan.key, {"requires_nda"})


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize(("action", "event"), [("approve", "document:access_approved"), ("reject", "document:access_denied")])
def test_a_decision_counts_whatever_the_admin_chose_about_cookies(
    posthog_client, team_with_business_plan, sample_user, action, event
) -> None:
    access_request = AccessRequest.objects.create(
        team=team_with_business_plan, user=_user("asker"), status=AccessRequest.Status.PENDING
    )
    client = Client()
    setup_authenticated_client_session(client, team_with_business_plan, sample_user)

    client.post(
        reverse("documents:access_request_queue", kwargs={"workspace_key": team_with_business_plan.key}),
        data={"action": action, "request_id": str(access_request.id)},
    )

    _sent(posthog_client, event, team_with_business_plan.key)


def test_no_call_site_sends_these_through_the_consent_gate() -> None:
    """The invitation and access paths are many, and some, such as the NDA step and
    a trust center invitation's auto-approval, are long to drive in a test."""
    pattern = re.compile(r"capture_for_request\(\s*request,\s*\"(" + "|".join(map(re.escape, EVENTS)) + r")\"")
    offenders = [
        f"{path.relative_to(settings.BASE_DIR)}: {match.group(1)}"
        for path in (Path(settings.BASE_DIR) / "sbomify").rglob("*.py")
        if "tests" not in path.parts
        for match in pattern.finditer(path.read_text())
    ]
    assert not offenders, offenders
