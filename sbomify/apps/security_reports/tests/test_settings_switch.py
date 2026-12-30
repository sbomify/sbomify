"""The program switch on the Trust Center settings tab."""

from __future__ import annotations

import pytest
from django.contrib.messages import get_messages
from django.test import Client
from django.urls import reverse

from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.security_reports import intake
from sbomify.apps.security_reports.models import BugBountyProgram

pytestmark = pytest.mark.django_db


def client_for(team, user) -> Client:
    client = Client()
    setup_authenticated_client_session(client, team, user)
    return client


def post(client: Client, team, **data):
    payload = {
        "bug_bounty_action": "update",
        "active_tab": "trust-center",
        "bug_bounty_enabled": "false",
        "bug_bounty_daily_cap": "50",
        "bug_bounty_retention_years": "10",
    }
    payload.update(data)
    return client.post(reverse("workspaces:team_settings", kwargs={"workspace_key": team.key}), payload)


def tab(client: Client, team) -> str:
    url = reverse("workspaces:team_settings_tab", kwargs={"workspace_key": team.key, "tab": "trust-center"})
    return client.get(url).content.decode()


def test_an_owner_turns_the_program_on(ready, sample_user):
    response = post(client_for(ready, sample_user), ready, bug_bounty_enabled="true", bug_bounty_daily_cap="30")
    assert response.status_code == 302
    program = BugBountyProgram.objects.get(team=ready)
    assert (program.enabled, program.daily_cap) == (True, 30)


def toast(response) -> str:
    """The message this response queued, the last one, as earlier posts' messages were never shown."""
    return [str(message) for message in get_messages(response.wsgi_request)][-1]


@pytest.mark.parametrize("enabled", ["false", "true"])
def test_changing_only_the_limits_says_they_were_saved(enabled, ready, sample_user):
    client = client_for(ready, sample_user)
    post(client, ready, bug_bounty_enabled=enabled)

    response = post(client, ready, bug_bounty_enabled=enabled, bug_bounty_retention_years="12")

    assert toast(response) == "Bug bounty settings saved."
    assert BugBountyProgram.objects.get(team=ready).retention_years == 12


def test_turning_it_off_says_so(ready, sample_user):
    client = client_for(ready, sample_user)
    post(client, ready, bug_bounty_enabled="true")

    response = post(client, ready, bug_bounty_enabled="false")

    assert toast(response) == "The bug bounty program is off. Researchers can still follow reports they sent."


def test_a_member_cannot_turn_it_on(ready, member_of):
    member = member_of("member").user
    post(client_for(ready, member), ready, bug_bounty_enabled="true")
    assert not BugBountyProgram.objects.filter(team=ready, enabled=True).exists()


def test_a_cap_that_is_not_a_number_changes_nothing(ready, sample_user):
    post(client_for(ready, sample_user), ready, bug_bounty_enabled="true", bug_bounty_daily_cap="lots")
    assert not BugBountyProgram.objects.exists()


def test_the_tab_shows_the_live_form_address(live, sample_user):
    page = tab(client_for(live, sample_user), live)
    assert "Bug bounty program" in page
    assert intake.form_url(live) in page


def test_the_tab_says_why_the_program_cannot_go_on(ready, sample_user, settings):
    settings.CAPTCHA_PROVIDER = settings.CAPTCHA_SITE_KEY = settings.CAPTCHA_SECRET_KEY = ""
    settings.TURNSTILE_SITE_KEY = settings.TURNSTILE_SECRET_KEY = ""
    assert "Set up a CAPTCHA for this install first" in tab(client_for(ready, sample_user), ready)
