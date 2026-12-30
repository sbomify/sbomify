"""The daily digest: counts of what waits, to each person who can triage, and silence when nothing does."""

from __future__ import annotations

from datetime import timedelta

import pytest
from django.core import mail
from django.utils import timezone
from freezegun import freeze_time

from sbomify.apps.security_reports import notify, services
from sbomify.apps.security_reports.cron import send_report_digests
from sbomify.apps.security_reports.models import Status
from sbomify.apps.teams.models import Member

from .conftest import submit

pytestmark = pytest.mark.django_db

PAYLOAD = "<script>alert(1)</script>"


@pytest.fixture
def teammate(django_user_model, workspace):
    user = django_user_model.objects.create_user(username="teammate", email="teammate@example.com")
    Member.objects.create(team=workspace, user=user, role="member")
    return user


def digest_for(address: str) -> str:
    [message] = [m for m in mail.outbox if m.to == [address]]
    assert message.subject == "Bug bounty reports waiting for your team"
    return message.body


def test_each_person_gets_the_counts(
    workspace, person, agent, sample_user, teammate, django_capture_on_commit_callbacks
):
    submit(workspace)
    proposed = submit(workspace, email="b@example.com")
    assert services.propose_closure(agent, proposed.pk, Status.INFORMATIVE).ok
    mine = submit(workspace, email="c@example.com")
    assert services.change_status(person, mine.pk, Status.TRIAGED).ok
    assert services.assign(person, mine.pk, teammate.pk).ok
    with freeze_time(timezone.now() - timedelta(days=8)), django_capture_on_commit_callbacks(execute=True):
        quiet = submit(workspace, email="d@example.com")
        assert services.ask_researcher(person, quiet.pk, "Which version?").ok
    asked = submit(workspace, email="e@example.com")
    with django_capture_on_commit_callbacks(execute=True):
        assert services.ask_researcher(person, asked.pk, "Which page?").ok
    mail.outbox.clear()

    send_report_digests()

    for address, assigned in ((sample_user.email, 0), (teammate.email, 1)):
        body = digest_for(address)
        # The proposed closure is counted once, on its own line, as the bell counts it.
        assert "1 waiting for review" in body
        assert "1 proposed closure to confirm" in body
        assert "1 waiting on the researcher for over 7 days" in body
        assert f"{assigned} assigned to you" in body
        assert f"/workspaces/{workspace.key}/bug-bounty/" in body


def test_operators_guests_and_former_members_get_nothing(workspace, django_user_model, sample_user):
    for role in ("operator", "guest"):
        user = django_user_model.objects.create_user(username=role, email=f"{role}@example.com")
        Member.objects.create(team=workspace, user=user, role=role)
    gone = django_user_model.objects.create_user(username="gone", email="gone@example.com", is_active=False)
    Member.objects.create(team=workspace, user=gone, role="member")
    submit(workspace)
    mail.outbox.clear()

    send_report_digests()

    assert {address for m in mail.outbox for address in m.to} == {sample_user.email}


def test_a_question_waiting_to_be_sent_waits_for_review(workspace, person, agent):
    report = submit(workspace)
    assert services.ask_researcher(person, report.pk, "Which version?").ok
    assert services.ask_researcher(agent, report.pk, "And which browser?").ok
    mail.outbox.clear()

    send_report_digests()

    assert "1 waiting for review" in digest_for(person.user.email)


def test_nothing_waiting_sends_nothing(workspace, person):
    report = submit(workspace)
    assert services.change_status(person, report.pk, Status.TRIAGED).ok
    mail.outbox.clear()

    send_report_digests()

    assert mail.outbox == []


def test_a_workspace_with_no_open_reports_sends_nothing(workspace, person):
    report = submit(workspace)
    assert services.change_status(person, report.pk, Status.SPAM).ok
    mail.outbox.clear()

    send_report_digests()

    assert mail.outbox == []


def test_only_your_assignments_count_for_you(workspace, person, teammate, sample_user):
    report = submit(workspace)
    assert services.change_status(person, report.pk, Status.TRIAGED).ok
    assert services.assign(person, report.pk, teammate.pk).ok
    submit(workspace, email="b@example.com")
    mail.outbox.clear()

    send_report_digests()

    assert "1 assigned to you" in digest_for(teammate.email)
    assert "0 assigned to you" in digest_for(sample_user.email)


def test_work_in_progress_alone_sends_nothing(workspace, person, teammate):
    report = submit(workspace)
    assert services.change_status(person, report.pk, Status.TRIAGED).ok
    assert services.assign(person, report.pk, teammate.pk).ok
    mail.outbox.clear()

    send_report_digests()

    assert mail.outbox == []


def test_one_workspace_failing_does_not_stop_the_rest(workspace, team_with_enterprise_plan, monkeypatch):
    submit(workspace)
    submit(team_with_enterprise_plan)
    mail.outbox.clear()
    real = notify._send
    names = []

    def flaky(to, name, subject, context):
        names.append(context["workspace_name"])
        if len(names) == 1:
            raise RuntimeError("the database went away")
        return real(to, name, subject, context)

    monkeypatch.setattr(notify, "_send", flaky)

    send_report_digests()

    assert len(names) == 2
    assert len(mail.outbox) == 1


def test_another_workspaces_reports_stay_out(workspace, team_with_enterprise_plan, sample_user):
    submit(team_with_enterprise_plan)
    submit(team_with_enterprise_plan, email="b@example.com")
    submit(workspace)
    mail.outbox.clear()

    send_report_digests()

    bodies = [m.body for m in mail.outbox if m.to == [sample_user.email]]
    assert sorted(b.count("waiting for review") for b in bodies) == [1, 1]
    assert any("1 waiting for review" in b for b in bodies)
    assert any("2 waiting for review" in b for b in bodies)


def test_no_report_text_reaches_it(workspace):
    submit(workspace, title=PAYLOAD, details=PAYLOAD)
    mail.outbox.clear()

    send_report_digests()

    [message] = mail.outbox
    html = message.alternatives[0][0]
    for part in (message.subject, message.body, html):
        assert "<script" not in part


def test_a_report_moved_to_needs_more_info_without_a_question_waits_for_review(workspace, person):
    with freeze_time(timezone.now() - timedelta(days=8)):
        unasked = submit(workspace)
        assert services.change_status(person, unasked.pk, Status.NEEDS_MORE_INFO).ok
        submit(workspace, email="b@example.com")
    mail.outbox.clear()

    send_report_digests()

    body = digest_for(person.user.email)
    assert "2 waiting for review" in body
    assert "0 waiting on the researcher for over 7 days" in body


def test_waiting_on_the_researcher_counts_from_the_latest_question(
    workspace, person, django_capture_on_commit_callbacks
):
    with freeze_time(timezone.now() - timedelta(days=8)), django_capture_on_commit_callbacks(execute=True):
        report = submit(workspace)
        assert services.ask_researcher(person, report.pk, "Which version?").ok
    with django_capture_on_commit_callbacks(execute=True):
        assert services.add_reply(person, report.pk, "And which browser?").ok
    mail.outbox.clear()

    send_report_digests()

    assert mail.outbox == []
