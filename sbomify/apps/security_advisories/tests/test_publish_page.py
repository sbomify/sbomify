"""The publish form on the advisory page: what goes out is what the person read."""

from __future__ import annotations

import re

import pytest
from django.contrib.messages import get_messages
from django.urls import reverse

from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.security_advisories.models import SecurityAdvisory
from sbomify.apps.security_advisories.services.advisories import post_update, update_advisory

pytestmark = pytest.mark.django_db


@pytest.fixture
def owner(sample_team_with_owner_member):
    return sample_team_with_owner_member.user


@pytest.fixture
def page(client, team, owner, make_publishable):
    setup_authenticated_client_session(client, team, owner)
    return reverse("core:security_advisory_detail", args=[make_publishable.id])


def _form(client, page: str) -> dict[str, str]:
    """What the page's publish form posts."""
    form = client.get(page).content.decode().split('<form id="publishAdvisoryForm"', 1)[1].split("</form>", 1)[0]
    return {**dict(re.findall(r'type="hidden"\s+name="(\w+)"\s+value="([^"]*)"', form)), "visibility": "public"}


@pytest.mark.parametrize("edit", ["description", "note"])
def test_a_draft_that_changed_since_it_was_read_is_not_published(
    client, page, team, owner, make_publishable, edit
) -> None:
    form = _form(client, page)
    if edit == "description":
        assert update_advisory(team, owner, make_publishable.id, title=make_publishable.title, description="New.").ok
    else:
        assert post_update(team, owner, make_publishable.id, kind="update", note="Not read by anyone.").ok

    response = client.post(page, form)

    make_publishable.refresh_from_db()
    assert make_publishable.status == SecurityAdvisory.Status.DRAFT
    assert ["changed after you opened it" in str(m) for m in get_messages(response.wsgi_request)] == [True]

    # The page they are sent back to shows the change, and its form publishes it.
    client.post(page, _form(client, page))

    make_publishable.refresh_from_db()
    assert make_publishable.status == SecurityAdvisory.Status.PUBLISHED


def test_a_form_that_does_not_say_what_was_read_publishes_nothing(client, page, make_publishable) -> None:
    client.post(page, {"intent": "publish", "visibility": "public"})

    make_publishable.refresh_from_db()
    assert make_publishable.status == SecurityAdvisory.Status.DRAFT
