"""The guest check reads the workspace a page belongs to, not only the selected one.

Component and advisory pages resolve their workspace from what the URL names. A
guest of the selected workspace who is a member of that one reaches the page.
Someone who is only a guest there, or no member at all, is still kept out, and
pages of the selected workspace still send its guests to its public page.
"""

from __future__ import annotations

import pytest
from django.test import Client
from django.urls import reverse

from sbomify.apps.core.models import Component
from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.core.utils import number_to_random_token
from sbomify.apps.security_advisories.models import SecurityAdvisory
from sbomify.apps.teams.models import Member, Workspace

pytestmark = pytest.mark.django_db


@pytest.fixture
def team(sample_team_with_owner_member):
    return sample_team_with_owner_member.team


@pytest.fixture
def owner(sample_team_with_owner_member):
    return sample_team_with_owner_member.user


@pytest.fixture
def other_team():
    team = Workspace.objects.create(name="Another workspace")
    team.key = number_to_random_token(team.pk)
    team.save()
    return team


@pytest.fixture
def component(team):
    return Component.objects.create(name="Acme Gateway firmware", team=team)


@pytest.fixture
def advisory(team):
    return SecurityAdvisory.objects.create(team=team, title="Log4Shell in Acme Gateway")


def _selecting(team: Workspace, user, role: str) -> Client:
    """``user`` signed in with ``team`` selected, holding ``role`` there."""
    Member.objects.create(user=user, team=team, role=role)
    client = Client()
    setup_authenticated_client_session(client, team, user)
    return client


def _component_page(client: Client, component: Component):
    return client.get(reverse("core:component_details", args=[component.id]))


def _vulnerability_panel(client: Client, component: Component):
    return client.get(
        reverse("core:component_vulnerabilities_panel", args=[component.id]), headers={"hx-request": "true"}
    )


def _advisory_page(client: Client, advisory: SecurityAdvisory):
    return client.get(reverse("core:security_advisory_detail", args=[advisory.id]))


def _sent_to_public_page(response, team: Workspace) -> bool:
    return response.status_code == 302 and response.url == reverse("core:workspace_public", args=[team.key])


class TestAMemberWithAWorkspaceSelectedWhereTheyAreAGuest:
    @pytest.fixture
    def guest_elsewhere(self, other_team, owner) -> Client:
        return _selecting(other_team, owner, "guest")

    def test_reaches_the_component_page(self, guest_elsewhere, component):
        response = _component_page(guest_elsewhere, component)

        assert response.status_code == 200
        assert component.name in response.content.decode()

    def test_reaches_the_component_pages_vulnerability_panel(self, guest_elsewhere, component):
        assert _vulnerability_panel(guest_elsewhere, component).status_code == 200

    def test_reaches_the_advisory_page(self, guest_elsewhere, advisory):
        response = _advisory_page(guest_elsewhere, advisory)

        assert response.status_code == 200
        assert advisory.title in response.content.decode()

    def test_is_still_sent_to_the_public_page_from_the_selected_workspaces_pages(self, guest_elsewhere, other_team):
        assert _sent_to_public_page(guest_elsewhere.get(reverse("core:dashboard")), other_team)


class TestSomeoneWhoIsOnlyAGuestThere:
    def test_is_sent_to_its_public_page_with_it_selected(self, team, guest_user, component, advisory):
        client = _selecting(team, guest_user, "guest")

        assert _sent_to_public_page(_component_page(client, component), team)
        assert _sent_to_public_page(_vulnerability_panel(client, component), team)
        assert _sent_to_public_page(_advisory_page(client, advisory), team)

    def test_is_kept_out_with_another_workspace_selected(self, team, other_team, guest_user, component, advisory):
        Member.objects.create(user=guest_user, team=team, role="guest")
        client = _selecting(other_team, guest_user, "owner")

        assert component.name not in _component_page(client, component).content.decode()
        assert _vulnerability_panel(client, component).status_code in (403, 404)
        assert _advisory_page(client, advisory).status_code == 404


class TestANonMember:
    @pytest.mark.parametrize("role", ["owner", "guest"])
    def test_is_kept_out(self, other_team, guest_user, component, advisory, role):
        client = _selecting(other_team, guest_user, role)

        assert component.name not in _component_page(client, component).content.decode()
        assert _vulnerability_panel(client, component).status_code in (302, 403, 404)
        assert _advisory_page(client, advisory).status_code in (302, 404)
