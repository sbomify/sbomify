"""Accepting an invitation is serialised with demoting or removing its issuer.

The role an invitation grants follows its issuer's current role, and demoting or
removing the issuer deletes it. Both take the workspace lock, so acceptance
takes it too and reads the invitation again inside it. Without that, a copy read
before the issuer was demoted could still apply the admin grant afterwards.
"""

from concurrent.futures import ThreadPoolExecutor
from threading import Event

import pytest
from django.db import OperationalError, connection, connections, transaction
from django.test import Client
from django.urls import reverse

from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.teams.models import Invitation, Member, Workspace


@pytest.fixture
def team(ensure_billing_plans):
    return Workspace.objects.create(name="Invitation Lock Workspace", billing_plan="business")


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


def _accept(client, invitation):
    return client.post(reverse("workspaces:accept_invite", kwargs={"invite_token": str(invitation.token)}))


@pytest.mark.django_db(transaction=True)
def test_existing_member_acceptance_waits_for_the_issuers_demotion(team, make_member, monkeypatch):
    if connection.vendor != "postgresql":
        pytest.skip("Requires PostgreSQL row locks")

    from sbomify.apps.teams.services import members

    owner = make_member("owner", "owner")
    issuer = make_member("issuer", "admin")
    invitee = make_member("invitee", "member")
    invitation = Invitation.objects.create(team=team, email=invitee.user.email, role="admin", invited_by=issuer.user)
    client = _client_for(team, invitee.user)

    checked, release = Event(), Event()
    original_check = members.check_role_change

    def pause_after_check(*args, **kwargs):
        denial = original_check(*args, **kwargs)
        checked.set()
        assert release.wait(10), "Timed out waiting to finish the demotion"
        return denial

    monkeypatch.setattr(members, "check_role_change", pause_after_check)

    def demote():
        try:
            return members.change_member_role(owner.user, team, issuer.id, "member")
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=1) as executor:
        pending = executor.submit(demote)
        try:
            assert checked.wait(10), "The demotion did not reach its permission check"
            # The issuer is still an admin as far as this connection can see. The
            # acceptance must wait for the demotion rather than apply that grant.
            with pytest.raises(OperationalError, match="lock timeout"):
                with transaction.atomic():
                    with connection.cursor() as cursor:
                        cursor.execute("SET LOCAL lock_timeout = '200ms'")
                    _accept(client, invitation)
        finally:
            release.set()
        assert pending.result(timeout=10).ok

    # The demotion withdrew the invitation, so it no longer grants anything.
    assert _accept(client, invitation).status_code == 404
    invitee.refresh_from_db()
    assert invitee.role == "member"


@pytest.mark.django_db
def test_existing_member_acceptance_of_a_withdrawn_invitation_changes_nothing(team, make_member, monkeypatch):
    """A copy read before the issuer's demotion withdrew it is not applied."""
    from sbomify.apps.teams import views

    issuer = make_member("issuer", "admin")
    invitee = make_member("invitee", "guest")
    invitation = Invitation.objects.create(team=team, email=invitee.user.email, role="admin", invited_by=issuer.user)
    stale = Invitation.objects.get(pk=invitation.pk)
    monkeypatch.setattr(views, "find_invitation_by_token", lambda token: stale)
    issuer.role = "member"
    issuer.save(update_fields=["role"])
    assert not Invitation.objects.filter(pk=invitation.pk).exists()

    response = _accept(_client_for(team, invitee.user), invitation)

    assert response.status_code == 404
    invitee.refresh_from_db()
    assert invitee.role == "guest"


@pytest.mark.django_db
def test_new_member_acceptance_of_a_withdrawn_invitation_does_not_join(
    team, make_member, monkeypatch, django_user_model
):
    from sbomify.apps.teams import views

    issuer = make_member("issuer", "admin")
    newcomer = django_user_model.objects.create_user(
        username="newcomer", email="newcomer@example.com", email_verified=True
    )
    invitation = Invitation.objects.create(team=team, email=newcomer.email, role="admin", invited_by=issuer.user)
    stale = Invitation.objects.get(pk=invitation.pk)
    monkeypatch.setattr(views, "find_invitation_by_token", lambda token: stale)
    issuer.delete()
    assert not Invitation.objects.filter(pk=invitation.pk).exists()
    client = Client()
    client.force_login(newcomer)

    response = _accept(client, invitation)

    assert response.status_code == 404
    assert not Member.objects.filter(team=team, user=newcomer).exists()


@pytest.mark.django_db
def test_settings_acceptance_reads_the_grant_under_the_lock(team, make_member, monkeypatch, django_user_model):
    """The settings page reads the role inside the seat lock, after any demotion."""
    from sbomify.apps.teams import utils

    issuer = make_member("issuer", "admin")
    newcomer = django_user_model.objects.create_user(
        username="newcomer", email="newcomer@example.com", email_verified=True
    )
    client = Client()
    # Signing in accepts pending invitations itself, so this one is issued after.
    client.force_login(newcomer)
    invitation = Invitation.objects.create(team=team, email=newcomer.email, role="admin", invited_by=issuer.user)
    original_locked_invitation = utils.locked_invitation

    def demote_issuer_first(invitation):
        # Stands in for a demotion that committed while this request waited for
        # the lock: it withdraws the invitation before the grant is read.
        Member.objects.filter(pk=issuer.pk).update(role="member")
        Invitation.objects.filter(pk=invitation.pk).delete()
        return original_locked_invitation(invitation)

    monkeypatch.setattr(utils, "locked_invitation", demote_issuer_first)

    client.post(reverse("core:accept_user_invitation", kwargs={"invitation_id": invitation.id}))

    assert not Member.objects.filter(team=team, user=newcomer).exists()
