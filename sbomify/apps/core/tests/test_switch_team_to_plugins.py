"""Switching to a workspace by key and landing on its plugins page.

The Plugins page is scoped to the session's current workspace, so a link that
means a specific workspace's plugins has to switch to it first.
"""

from __future__ import annotations

import pytest
from django.test import Client
from django.urls import reverse

from sbomify.apps.core.tests.shared_fixtures import (  # noqa: F401
    setup_authenticated_client_session,
)
from sbomify.apps.teams.models import Member, Workspace


@pytest.fixture
def two_workspaces(sample_team_with_owner_member: Member) -> tuple[Workspace, Workspace, Client]:  # noqa: F811
    """A user owning two workspaces, with the *other* one selected."""
    user = sample_team_with_owner_member.user
    viewed = sample_team_with_owner_member.team
    viewed.is_public = True
    # Otherwise the onboarding middleware intercepts the redirect and the test
    # measures plan selection rather than which workspace was switched to.
    viewed.has_selected_billing_plan = True
    viewed.has_completed_wizard = True
    viewed.save(update_fields=["is_public", "has_selected_billing_plan", "has_completed_wizard"])

    selected = Workspace.objects.create(name="The Other Workspace")
    Member.objects.create(user=user, team=selected, role="owner")

    client = Client()
    client.force_login(user)
    setup_authenticated_client_session(client, selected, user)
    return viewed, selected, client


@pytest.mark.django_db
def test_switching_selects_the_requested_workspace(
    two_workspaces: tuple[Workspace, Workspace, Client],
) -> None:
    """Only the one redirect is asserted. Where the Plugins page sends an
    unonboarded workspace next is a separate gate."""
    viewed, selected, client = two_workspaces
    assert client.session["current_workspace"]["key"] == selected.key

    plugins = reverse("plugins:plugins_page")
    response = client.get(f"{reverse('workspaces:switch_team', kwargs={'workspace_key': viewed.key})}?next={plugins}")

    assert response.status_code == 302
    assert response.headers["Location"] == plugins
    assert client.session["current_workspace"]["key"] == viewed.key


@pytest.mark.django_db
def test_switching_to_a_workspace_missing_from_a_stale_session(
    two_workspaces: tuple[Workspace, Workspace, Client],
) -> None:
    """The switch reads a session map written at login, so a membership
    granted since then is absent from it and must not ``KeyError``."""
    viewed, _selected, client = two_workspaces
    session = client.session
    session["user_workspaces"] = {k: v for k, v in session["user_workspaces"].items() if k != viewed.key}
    session.save()
    assert viewed.key not in client.session["user_workspaces"]

    response = client.get(reverse("workspaces:switch_team", kwargs={"workspace_key": viewed.key}))

    assert response.status_code == 302
    assert client.session["current_workspace"]["key"] == viewed.key


@pytest.mark.django_db
def test_switching_to_a_workspace_the_user_does_not_belong_to(
    two_workspaces: tuple[Workspace, Workspace, Client],
) -> None:
    """Refreshing from the database must not become a way in.

    A key absent after the refresh means the membership is not there to find,
    which is a redirect rather than a switch.
    """
    _viewed, _selected, client = two_workspaces
    stranger = Workspace.objects.create(name="Someone Else's Workspace")

    response = client.get(reverse("workspaces:switch_team", kwargs={"workspace_key": stranger.key}))

    assert response.status_code == 302
    assert client.session["current_workspace"]["key"] != stranger.key
