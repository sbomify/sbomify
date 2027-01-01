"""The delete intent on the advisory detail view.

The invariant worth guarding: deletion is gated to the same write roles as
every other advisory intent, and a forbidden POST leaves the advisory
standing rather than erroring after the fact.
"""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from threading import Event

import pytest
from django.db import connection
from django.urls import reverse

from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.security_advisories.models import DeletedTrackingId, SecurityAdvisory
from sbomify.apps.security_advisories.services import advisories as advisory_service
from sbomify.apps.security_advisories.services import proposals as proposal_service
from sbomify.apps.teams.models import Member, Workspace

pytestmark = pytest.mark.django_db


class TestDeletePost:
    def test_owner_deletes_and_lands_on_the_dashboard(self, sample_team_with_owner_member, advisory, client):
        member = sample_team_with_owner_member
        setup_authenticated_client_session(client, member.team, member.user)

        response = client.post(
            reverse("core:security_advisory_detail", args=[advisory.id]),
            {"intent": "delete"},
        )

        assert response.status_code == 302
        assert response.url == reverse("core:security_advisories_dashboard")
        assert not SecurityAdvisory.objects.filter(id=advisory.id).exists()

    def test_member_may_not_delete(self, sample_team_with_owner_member, advisory, guest_user, client):
        team = sample_team_with_owner_member.team
        Member.objects.create(team=team, user=guest_user, role="member")
        setup_authenticated_client_session(client, team, guest_user)

        response = client.post(
            reverse("core:security_advisory_detail", args=[advisory.id]),
            {"intent": "delete"},
        )

        assert response.status_code == 404
        assert SecurityAdvisory.objects.filter(id=advisory.id).exists()


def _at_once(first, midway: Event, second) -> list:
    """Both results, with ``second`` started once ``first`` has set ``midway``, each on its own connection."""

    def run(write):
        try:
            return write()
        finally:
            connection.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        started = pool.submit(run, first)
        assert midway.wait(timeout=10)
        return [each.result(timeout=10) for each in (started, pool.submit(run, second))]


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("bulk", [False, True])
def test_an_id_given_out_during_the_delete_is_kept_too(
    team, sample_team_with_owner_member, make_publishable, monkeypatch, bulk
):
    """The delete waits for a publish in flight, so it sees the id that publish assigned."""
    given_out = Event()

    def announce(_team, _advisory_id, action):
        if action == "published":
            given_out.set()
            time.sleep(0.5)

    monkeypatch.setattr(advisory_service, "_announce", announce)

    def publish():
        user = sample_team_with_owner_member.user
        return advisory_service.publish_advisory(team, user, make_publishable.id, visibility="public")

    def delete():
        if bulk:
            return advisory_service.delete_advisories(team, [make_publishable.id])
        return advisory_service.delete_advisory(team, make_publishable.id)

    assert all(result.ok for result in _at_once(publish, given_out, delete))

    assert not SecurityAdvisory.objects.exists()
    assert DeletedTrackingId.objects.get().tracking_id.endswith("-0001")


@pytest.mark.django_db(transaction=True)
def test_a_delete_waits_for_a_decision_on_a_proposed_change(
    team, sample_team_with_owner_member, make_publishable, monkeypatch
):
    """Each locks the advisory before the change. The other way round in one of them, they deadlock."""
    user = sample_team_with_owner_member.user
    proposal = proposal_service.submit_proposal(
        team, user, make_publishable.id, kind="post_update", payload={"kind": "update", "note": "Hi."}
    ).value
    advisory_locked = Event()
    lock = proposal_service.locked

    def lock_the_change(queryset, pk):
        advisory_locked.set()
        time.sleep(0.5)
        return lock(queryset, pk)

    monkeypatch.setattr(proposal_service, "locked", lock_the_change)

    def reject():
        return proposal_service.reject_proposal(
            team, user, make_publishable.id, proposal.id, reason="premature", decision_note="No."
        )

    results = _at_once(reject, advisory_locked, lambda: advisory_service.delete_advisory(team, make_publishable.id))

    assert [result.error for result in results] == [None, None]
    assert not SecurityAdvisory.objects.exists()


def test_a_kept_id_does_not_stop_an_older_release_from_deleting_the_workspace():
    """That release does not know the table, so its delete takes the workspace and leaves the row."""
    workspace = Workspace.objects.create(name="Closing down")
    DeletedTrackingId.objects.create(team=workspace, tracking_id="CLOSING-SA-2026-0001")

    with connection.cursor() as cursor:
        cursor.execute("SET CONSTRAINTS ALL IMMEDIATE")
        cursor.execute("DELETE FROM workspaces_workspaces WHERE id = %s", [workspace.pk])

    assert not Workspace.objects.filter(pk=workspace.pk).exists()
