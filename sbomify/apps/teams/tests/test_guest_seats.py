"""A guest reads restricted documents in the Trust Center and holds no seat of the plan."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from django.test import Client
from django.urls import reverse

from sbomify.apps.billing.models import BillingPlan
from sbomify.apps.billing.services.plan_selection import _usage
from sbomify.apps.core.models import User
from sbomify.apps.core.queries import get_team_asset_count
from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.documents.access_models import AccessRequest
from sbomify.apps.teams.models import Invitation, Member, Workspace
from sbomify.apps.teams.utils import can_add_user_to_team

pytestmark = pytest.mark.django_db


@pytest.fixture
def team(settings: Any, sample_user: User) -> Workspace:
    """The owner and one more person fit."""
    settings.BILLING = True
    BillingPlan.objects.create(key="business", name="Business", max_users=2, max_products=5, max_components=5)
    BillingPlan.objects.create(key="community", name="Community", max_users=1, max_products=1, max_components=5)
    team = Workspace.objects.create(name="Workspace", billing_plan="business")
    Member.objects.create(team=team, user=sample_user, role="owner")
    return team


def _user(name: str, *, home: bool = True) -> User:
    user = User.objects.create_user(username=name, email=f"{name}@example.com", email_verified=True)
    if home:
        Member.objects.create(team=Workspace.objects.create(name=f"{name} home"), user=user, role="owner")
    return user


def _over_the_limit(team: Workspace) -> None:
    for name in ("one", "two"):
        Member.objects.create(team=team, user=_user(name), role="member")


def _by_link(client: Client, user: User, invitation: Invitation) -> None:
    client.force_login(user)
    client.post(reverse("workspaces:accept_invite", args=[invitation.token]))


def _from_settings(client: Client, user: User, invitation: Invitation) -> None:
    client.force_login(user)
    client.post(reverse("core:accept_user_invitation", args=[invitation.pk]))


def _at_sign_in(client: Client, user: User, invitation: Invitation) -> None:
    # Only someone without a workspace joins as they sign in.
    Member.objects.filter(user=user).delete()
    client.force_login(user)


ACCEPT = pytest.mark.parametrize("accept", [_by_link, _from_settings, _at_sign_in])


def test_guests_leave_the_seats_to_members(client: Client, team: Workspace, sample_user: User) -> None:
    for number in range(3):
        Member.objects.create(team=team, user=_user(f"guest{number}"), role="guest")
        Invitation.objects.create(team=team, email=f"reader{number}@example.com", role="guest")

    assert get_team_asset_count(str(team.id), "user") == 1
    assert (_usage(team)["users"], _usage(team)["seats"]) == (1, 1)

    setup_authenticated_client_session(client, team, sample_user)
    client.post(
        reverse("workspaces:invite_user", args=[team.key]), {"email": "colleague@example.com", "role": "member"}
    )

    assert Invitation.objects.filter(team=team, email="colleague@example.com").exists()
    assert get_team_asset_count(str(team.id), "user") == 2
    assert can_add_user_to_team(team)[0] is False


@ACCEPT
@pytest.mark.parametrize(("role", "joins"), [("guest", True), ("member", False)])
def test_only_a_guest_joins_a_workspace_over_its_limit(
    client: Client, team: Workspace, accept: Callable[..., None], role: str, joins: bool
) -> None:
    _over_the_limit(team)
    invitee = _user("invitee")
    invitation = Invitation.objects.create(team=team, email=invitee.email, role=role)

    accept(client, invitee, invitation)

    assert Member.objects.filter(team=team, user=invitee, role=role).exists() is joins


def test_a_guest_can_be_approved_in_a_full_workspace(client: Client, team: Workspace, sample_user: User) -> None:
    _over_the_limit(team)
    access = AccessRequest.objects.create(team=team, user=_user("reader"))
    setup_authenticated_client_session(client, team, sample_user)

    response = client.post(f"/api/v1/access-requests/{access.pk}/approve")

    assert response.status_code == 200
    assert Member.objects.get(team=team, user=access.user).role == "guest"


@pytest.mark.parametrize("full", [False, True])
def test_a_guest_takes_a_seat_when_they_become_a_member(client: Client, team: Workspace, full: bool) -> None:
    guest = _user("reader")
    Member.objects.create(team=team, user=guest, role="guest")
    invitation = Invitation.objects.create(team=team, email=guest.email, role="member")
    if full:
        # The plan was lowered after the invitation went out.
        Workspace.objects.filter(pk=team.pk).update(billing_plan="community")

    client.force_login(guest)
    response = client.post(reverse("workspaces:accept_invite", args=[invitation.token]))

    assert response.status_code == (403 if full else 302)
    assert Member.objects.get(team=team, user=guest).role == ("guest" if full else "member")
    assert Invitation.objects.filter(pk=invitation.pk).exists() is full
    assert get_team_asset_count(str(team.id), "user") == 2


def test_someone_invited_as_a_guest_gets_no_workspace_of_their_own(team: Workspace) -> None:
    from sbomify.apps.teams.utils import create_user_team_and_subscription

    _over_the_limit(team)
    reader = _user("reader", home=False)
    Invitation.objects.create(team=team, email=reader.email, role="guest")

    assert create_user_team_and_subscription(reader) is None
