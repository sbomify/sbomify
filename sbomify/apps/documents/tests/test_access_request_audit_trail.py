"""The audit trail shows a signature's details as they were recorded."""

from __future__ import annotations

from html.parser import HTMLParser

import pytest
from django.test import Client
from django.urls import reverse

from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.documents.access_models import AccessRequest, NDASignature
from sbomify.apps.documents.models import Document
from sbomify.apps.teams.models import Member


class _DetailsButton(HTMLParser):
    """The attributes of the menu item that opens the audit trail, decoded as a browser decodes them."""

    def __init__(self) -> None:
        super().__init__()
        self.data: dict[str, str | None] = {}
        self.scripts = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.scripts += tag == "script"
        if any(name == "data-info-request-id" for name, _ in attrs):
            self.data = dict(attrs)


@pytest.mark.django_db
@pytest.mark.parametrize("status", ["pending", "approved", "rejected"])
@pytest.mark.parametrize("name", ["Anne-Marie O'Neil; Jr", '"><script>alert(1)</script>{{ team.key }}'])
def test_the_audit_trail_carries_the_recorded_text(
    sample_team_with_owner_member: Member, guest_user, status: str, name: str
) -> None:
    team = sample_team_with_owner_member.team
    guest_user.first_name = name
    guest_user.save()
    access_request = AccessRequest.objects.create(team=team, user=guest_user, status=status, notes=name)
    nda = Document.objects.create(name="NDA", component=team.get_or_create_company_wide_component())
    NDASignature.objects.create(
        access_request=access_request,
        nda_document=nda,
        nda_content_hash="0" * 64,
        signed_name=name,
        user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
    )
    client = Client()
    setup_authenticated_client_session(client, team, sample_team_with_owner_member.user)
    url = reverse("documents:access_request_queue", kwargs={"workspace_key": team.key})

    page = _DetailsButton()
    page.feed(client.get(url, headers={"hx-request": "true"}).content.decode())

    assert page.data["data-info-user-name"] == f"{name} {guest_user.last_name}"
    assert page.data["data-info-nda-signed-name"] == name
    assert page.data["data-info-notes"] == name
    assert page.data["data-info-nda-user-agent"] == "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"
    assert page.scripts == 1, "text from a requester became markup"
