"""Regression tests for the accounts group of security fixes in the teams app."""

from __future__ import annotations

import json

import pytest
from django.test import Client
from django.urls import reverse

from sbomify.apps.core.tests.shared_fixtures import get_api_headers, setup_authenticated_client_session
from sbomify.apps.teams.fixtures import sample_team_with_owner_member  # noqa: F401
from sbomify.apps.teams.models import ContactEntity, Invitation, Member, Workspace
from sbomify.apps.teams.services.members import change_member_role


@pytest.fixture
def team(ensure_billing_plans):
    return Workspace.objects.create(name="Issuer Authority Workspace", billing_plan="business")


@pytest.fixture
def make_member(django_user_model, team):
    def make(username, role):
        user = django_user_model.objects.create_user(
            username=username, email=f"{username}@example.com", email_verified=True
        )
        return Member.objects.create(team=team, user=user, role=role)

    return make


def _client_for(team, user):
    client = Client()
    setup_authenticated_client_session(client, team, user)
    return client


@pytest.mark.django_db
class TestInvitationsFollowTheirIssuer:
    """X-5f52d12811 / X-ff3c7df31a."""

    def test_removing_an_admin_withdraws_their_invitations(self, team, make_member):
        admin = make_member("admin1", "admin")
        invitation = Invitation.objects.create(team=team, email="alt@example.com", role="admin", invited_by=admin.user)

        admin.delete()

        assert not Invitation.objects.filter(pk=invitation.pk).exists()

    def test_deleting_the_issuing_user_withdraws_their_invitations(self, team, make_member):
        admin = make_member("admin1", "admin")
        admin_invite = Invitation.objects.create(team=team, email="a@example.com", role="admin", invited_by=admin.user)
        owner_invite = Invitation.objects.create(team=team, email="o@example.com", role="owner", invited_by=admin.user)

        admin.user.delete()

        assert not Invitation.objects.filter(pk__in=[admin_invite.pk, owner_invite.pk]).exists()

    def test_demoting_an_admin_withdraws_their_invitations(self, team, make_member):
        owner = make_member("owner1", "owner")
        admin = make_member("admin1", "admin")
        invitation = Invitation.objects.create(team=team, email="alt@example.com", role="admin", invited_by=admin.user)

        result = change_member_role(owner.user, team, admin.pk, "member")

        assert result.ok
        assert not Invitation.objects.filter(pk=invitation.pk).exists()

    def test_demoted_admin_cannot_restore_their_role_with_own_invitation(self, team, make_member):
        owner = make_member("owner1", "owner")
        admin = make_member("admin1", "admin")
        invitation = Invitation.objects.create(team=team, email=admin.user.email, role="admin", invited_by=admin.user)
        token = invitation.token
        change_member_role(owner.user, team, admin.pk, "member")

        response = _client_for(team, admin.user).post(
            reverse("workspaces:accept_invite", kwargs={"invite_token": str(token)})
        )

        assert response.status_code in (302, 404)
        admin.refresh_from_db()
        assert admin.role == "member"

    def test_other_issuers_invitations_survive(self, team, make_member):
        owner = make_member("owner1", "owner")
        admin = make_member("admin1", "admin")
        kept = Invitation.objects.create(team=team, email="kept@example.com", role="admin", invited_by=owner.user)

        admin.delete()

        assert Invitation.objects.filter(pk=kept.pk).exists()

    def test_admin_keeps_invitations_while_still_admin(self, team, make_member):
        owner = make_member("owner1", "owner")
        member = make_member("member1", "member")
        invitation = Invitation.objects.create(team=team, email="alt@example.com", role="admin", invited_by=owner.user)
        promoted = make_member("admin1", "admin")
        own = Invitation.objects.create(team=team, email="own@example.com", role="member", invited_by=promoted.user)

        change_member_role(owner.user, team, member.pk, "admin")
        promoted.is_default_team = True
        promoted.save(update_fields=["is_default_team"])

        assert Invitation.objects.filter(pk=invitation.pk).exists()
        assert Invitation.objects.filter(pk=own.pk).exists()

    def test_invitation_from_issuer_without_member_manage_grants_member_at_most(self, team, make_member):
        # A row that escaped revocation (written after the issuer lost the role).
        former = make_member("former", "member")
        admin_invite = Invitation.objects.create(team=team, email="a@example.com", role="admin", invited_by=former.user)
        owner_invite = Invitation.objects.create(team=team, email="o@example.com", role="owner", invited_by=former.user)
        operator_invite = Invitation.objects.create(
            team=team, email="op@example.com", role="operator", invited_by=former.user
        )

        assert admin_invite.granted_role == "member"
        assert owner_invite.granted_role == "member"
        assert operator_invite.granted_role == "operator"

    def test_removed_admin_invitation_does_not_grant_admin_on_accept(self, team, make_member, django_user_model):
        admin = make_member("admin1", "admin")
        alt = django_user_model.objects.create_user(username="alt", email="alt@example.com", email_verified=True)
        admin.delete()
        # Written after removal, as a row that escaped revocation would be.
        invitation = Invitation.objects.create(team=team, email=alt.email, role="admin", invited_by=admin.user)

        client = Client()
        client.force_login(alt)
        client.post(reverse("workspaces:accept_invite", kwargs={"invite_token": str(invitation.token)}))

        assert Member.objects.get(team=team, user=alt).role == "member"

    def test_live_admin_invitation_still_grants_admin(self, team, make_member):
        admin = make_member("admin1", "admin")
        invitation = Invitation.objects.create(team=team, email="x@example.com", role="admin", invited_by=admin.user)

        assert invitation.granted_role == "admin"

    def test_guest_invitation_without_issuer_is_unchanged(self, team):
        invitation = Invitation.objects.create(team=team, email="g@example.com", role="guest")

        assert invitation.granted_role == "guest"


@pytest.mark.django_db
class TestContactProfileWebsiteUrls:
    """X-cf48b65f3d."""

    def _payload(self, urls):
        return {
            "name": "Profile",
            "entities": [
                {
                    "name": "Example Corp",
                    "email": "support@example.com",
                    "website_urls": urls,
                    "is_manufacturer": True,
                    "contacts": [{"name": "Alice", "email": "alice@example.com"}],
                }
            ],
        }

    @pytest.mark.parametrize(
        "url", ["javascript:alert(document.domain)", " JavaScript:alert(1)", "data:text/html,x", "example.com"]
    )
    def test_non_web_url_is_refused(
        self,
        sample_team_with_owner_member,  # noqa: F811
        authenticated_api_client,
        url,
    ):
        team = sample_team_with_owner_member.team
        client, token = authenticated_api_client

        response = client.post(
            f"/api/v1/workspaces/{team.key}/contact-profiles",
            json.dumps(self._payload([url])),
            content_type="application/json",
            **get_api_headers(token),
        )

        assert response.status_code in (400, 422)
        assert not ContactEntity.objects.filter(profile__team=team).exists()

    def test_legacy_flat_field_url_is_refused(
        self,
        sample_team_with_owner_member,  # noqa: F811
        authenticated_api_client,
    ):
        team = sample_team_with_owner_member.team
        client, token = authenticated_api_client

        response = client.post(
            f"/api/v1/workspaces/{team.key}/contact-profiles",
            json.dumps({"name": "Legacy", "company": "Example", "website_urls": ["javascript:alert(1)"]}),
            content_type="application/json",
            **get_api_headers(token),
        )

        assert response.status_code in (400, 422)

    def test_web_urls_are_accepted(
        self,
        sample_team_with_owner_member,  # noqa: F811
        authenticated_api_client,
    ):
        team = sample_team_with_owner_member.team
        client, token = authenticated_api_client

        response = client.post(
            f"/api/v1/workspaces/{team.key}/contact-profiles",
            json.dumps(self._payload(["https://example.com", "http://example.org/x"])),
            content_type="application/json",
            **get_api_headers(token),
        )

        assert response.status_code == 201
        assert response.json()["entities"][0]["website_urls"] == ["https://example.com", "http://example.org/x"]
