"""The cap alert: owners and admins hear once a day that the form is turning reports away."""

from __future__ import annotations

from datetime import timedelta

import pytest
from django.core import mail
from django.utils import timezone
from freezegun import freeze_time

from sbomify.apps.security_reports import intake, notify, services
from sbomify.apps.security_reports.models import BugBountyProgram
from sbomify.apps.teams.models import Member

pytestmark = pytest.mark.django_db

SUBJECT = "Your bug bounty form reached its daily limit"


@pytest.fixture
def submit(django_capture_on_commit_callbacks):
    def send(workspace, n: int):
        with django_capture_on_commit_callbacks(execute=True):
            return intake.start_submission(
                workspace,
                title="T",
                details="D",
                email=f"r{n}@example.com",
                captcha_token="good",
                remote_ip=f"198.51.100.{n}",
            )

    return send


@pytest.fixture
def full(live):
    """A program whose day is full."""
    BugBountyProgram.objects.filter(team=live).update(daily_cap=1)
    services.submit_report(live, email="early@example.com", title="One", details="Steps")
    mail.outbox.clear()
    return live


def alerts() -> list:
    return [m for m in mail.outbox if m.subject == SUBJECT]


def test_owners_and_admins_hear_once_however_many_are_turned_away(full, submit, django_user_model, sample_user):
    for role in ("admin", "member", "operator"):
        user = django_user_model.objects.create_user(username=role, email=f"{role}@example.com")
        Member.objects.create(team=full, user=user, role=role)

    for n in range(1, 5):
        assert submit(full, n).status_code == 429

    assert sorted(m.to[0] for m in alerts()) == sorted([sample_user.email, "admin@example.com"])


def test_it_fires_again_the_next_day(full, submit):
    assert submit(full, 1).status_code == 429
    with freeze_time(timezone.now() + timedelta(days=1)):
        services.submit_report(full, email="next@example.com", title="One", details="Steps")
        assert submit(full, 2).status_code == 429

    assert len(alerts()) == 2


def test_the_ceiling_on_unconfirmed_submissions_alerts_too(live, submit, monkeypatch):
    monkeypatch.setattr(intake, "MAX_PENDING_PER_DAY", 1)
    assert submit(live, 1).ok

    assert submit(live, 2).status_code == 429

    [message] = alerts()
    # Raising the cap does nothing for this ceiling, so the email does not say to.
    assert "daily cap" not in message.body
    assert "confirm" in message.body


def test_a_full_day_says_to_raise_the_cap(full, submit):
    assert submit(full, 1).status_code == 429

    [message] = alerts()
    assert "raise the daily cap" in message.body


def test_an_alert_that_fails_still_turns_the_report_away(full, submit, monkeypatch):
    def broken(*args, **kwargs):
        raise ConnectionError("the cache is down")

    monkeypatch.setattr(notify, "alert_cap_reached", broken)

    assert submit(full, 1).status_code == 429


def test_a_confirmation_turned_away_alerts_too(live, submit, django_capture_on_commit_callbacks):
    assert submit(live, 1).ok
    token = mail.outbox[-1].body.split("/report/confirm/")[1].split("/")[0]
    BugBountyProgram.objects.filter(team=live).update(daily_cap=1)
    services.submit_report(live, email="early@example.com", title="One", details="Steps")
    mail.outbox.clear()

    with django_capture_on_commit_callbacks(execute=True):
        assert intake.confirm_submission(live, token).status_code == 429

    assert len(alerts()) == 1


def test_each_workspace_is_alerted_on_its_own(full, submit, team_with_enterprise_plan):
    notify.alert_cap_reached(team_with_enterprise_plan)

    assert submit(full, 1).status_code == 429

    assert len(alerts()) == 2


def test_the_alert_links_to_the_settings_and_carries_no_report(full, submit):
    assert submit(full, 1).status_code == 429

    [message] = alerts()
    assert f"/workspaces/{full.key}/settings/trust-center" in message.body
    assert "r1@example.com" not in message.body
