"""An advisory's page opens for a member of its workspace, whichever workspace is selected.

The page, its writes and the release picker it fetches resolve the workspace from
the advisory and authorize against that, as component pages do. Anyone who may
not read the advisory's workspace gets the same 404 as for an advisory that does
not exist.
"""

from __future__ import annotations

import pytest
from django.urls import reverse

from sbomify.apps.core.models import Release
from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.security_advisories.models import SecurityAdvisory
from sbomify.apps.teams.models import Member

from .conftest import publish

pytestmark = pytest.mark.django_db


def detail(advisory: SecurityAdvisory) -> str:
    return reverse("core:security_advisory_detail", args=[advisory.id])


def twin(advisory: SecurityAdvisory, team) -> SecurityAdvisory:
    """A published advisory in ``team`` under ``advisory``'s tracking id, which is unique only per workspace."""
    publish(advisory)
    return SecurityAdvisory.objects.create(
        team=team,
        title="Advisory in the selected workspace",
        status=SecurityAdvisory.Status.PUBLISHED,
        published_at=advisory.published_at,
        tracking_id=advisory.tracking_id,
    )


@pytest.fixture
def owner(sample_team_with_owner_member):
    return sample_team_with_owner_member.user


@pytest.fixture
def elsewhere(client, owner, other_team):
    """The advisory workspace's owner, signed in with another of their workspaces selected."""
    Member.objects.create(user=owner, team=other_team, role="owner")
    setup_authenticated_client_session(client, other_team, owner)
    return client


@pytest.fixture
def outsider(client, guest_user, other_team):
    """Someone with a workspace of their own and no membership in the advisory's."""
    Member.objects.create(user=guest_user, team=other_team, role="owner")
    setup_authenticated_client_session(client, other_team, guest_user)
    return client


class TestAMemberOfTheAdvisorysWorkspace:
    def test_opens_it_with_another_workspace_selected(self, elsewhere, advisory):
        response = elsewhere.get(detail(advisory))

        assert response.status_code == 200
        assert advisory.title in response.content.decode()

    def test_opens_it_by_tracking_id(self, elsewhere, advisory):
        publish(advisory)

        response = elsewhere.get(reverse("core:security_advisory_detail", args=[advisory.tracking_id]))

        assert response.status_code == 200
        assert advisory.title in response.content.decode()

    def test_the_selected_workspace_wins_a_shared_tracking_id(self, elsewhere, advisory, other_team):
        own = twin(advisory, other_team)

        content = elsewhere.get(reverse("core:security_advisory_detail", args=[advisory.tracking_id])).content.decode()

        assert own.title in content
        assert advisory.title not in content

    def test_the_trust_center_link_names_the_advisorys_workspace(self, elsewhere, advisory, team, other_team):
        publish(advisory)

        content = elsewhere.get(detail(advisory)).content.decode()

        public = "core:advisory_details_public"
        assert reverse(public, kwargs={"workspace_key": team.key, "advisory_id": advisory.tracking_id}) in content
        assert reverse(public, kwargs={"workspace_key": other_team.key, "advisory_id": advisory.tracking_id}) not in (
            content
        )

    def test_gets_the_controls_its_role_there_allows(self, elsewhere, advisory):
        content = elsewhere.get(detail(advisory)).content.decode()

        assert 'id="composerNoteHint"' in content

    def test_can_post_an_update(self, elsewhere, advisory):
        response = elsewhere.post(detail(advisory), {"kind": "update", "note": "Reproduced on 5.1.x."})

        assert response.status_code == 302
        assert advisory.events.get().event_type == "update"

    def test_gets_the_release_picker(self, elsewhere, advisory, product):
        Release.objects.create(product=product, name="v1.4.2", version="v1.4.2")

        response = elsewhere.get(
            reverse("core:security_advisory_product_releases", args=[advisory.id]),
            {"product": product.id},
            HTTP_HX_REQUEST="true",
        )

        assert response.status_code == 200
        assert "v1.4.2" in response.content.decode()


class TestARoleThatMayNotWrite:
    """The advisory workspace's role decides, not the selected workspace's owner role."""

    @pytest.fixture
    def reader(self, elsewhere, sample_team_with_owner_member):
        sample_team_with_owner_member.role = "member"
        sample_team_with_owner_member.save()
        return elsewhere

    def test_reads_it_without_the_controls(self, reader, advisory):
        response = reader.get(detail(advisory))

        assert response.status_code == 200
        assert 'id="composerNoteHint"' not in response.content.decode()

    def test_cannot_post_an_update(self, reader, advisory):
        response = reader.post(detail(advisory), {"kind": "update", "note": "Reproduced on 5.1.x."})

        assert response.status_code == 404
        assert not advisory.events.exists()

    def test_a_write_goes_to_the_advisory_a_read_shows_or_nowhere(self, client, owner, advisory, other_team):
        """Reading the selected workspace's advisory, the write must not fall through to the other one."""
        shown = twin(advisory, other_team)
        Member.objects.create(user=owner, team=other_team, role="member")
        setup_authenticated_client_session(client, other_team, owner)
        url = reverse("core:security_advisory_detail", args=[advisory.tracking_id])

        assert shown.title in client.get(url).content.decode()
        response = client.post(url, {"kind": "update", "note": "Meant for the one on screen."})

        assert response.status_code == 404
        assert not advisory.events.exists()
        assert not shown.events.exists()

    def test_gets_no_release_picker(self, reader, advisory, product):
        response = reader.get(
            reverse("core:security_advisory_product_releases", args=[advisory.id]),
            {"product": product.id},
            HTTP_HX_REQUEST="true",
        )

        assert response.status_code == 404


class TestSomeoneWhoMayNotReadIt:
    def test_a_non_member_gets_404(self, outsider, advisory):
        assert outsider.get(detail(advisory)).status_code == 404

    def test_a_non_member_gets_404_by_tracking_id(self, outsider, advisory):
        publish(advisory)

        response = outsider.get(reverse("core:security_advisory_detail", args=[advisory.tracking_id]))

        assert response.status_code == 404

    def test_a_non_member_cannot_post(self, outsider, advisory):
        response = outsider.post(detail(advisory), {"kind": "update", "note": "Not mine."})

        assert response.status_code == 404
        assert not advisory.events.exists()

    def test_a_non_member_gets_no_release_picker(self, outsider, advisory, product):
        response = outsider.get(
            reverse("core:security_advisory_product_releases", args=[advisory.id]),
            {"product": product.id},
            HTTP_HX_REQUEST="true",
        )

        assert response.status_code == 404

    def test_a_guest_of_its_workspace_gets_404(self, outsider, guest_user, advisory, team):
        Member.objects.create(user=guest_user, team=team, role="guest")

        assert outsider.get(detail(advisory)).status_code == 404

    def test_a_guest_of_its_workspace_cannot_post(self, outsider, guest_user, advisory, team):
        Member.objects.create(user=guest_user, team=team, role="guest")

        response = outsider.post(detail(advisory), {"kind": "update", "note": "Not mine."})

        assert response.status_code == 404
        assert not advisory.events.exists()
