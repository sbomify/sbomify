"""Auto-close: a report whose researcher leaves the team's question unanswered for 30 days closes.

The clock runs from the team's latest question. A report moved to needs more
info with no question since is waiting on the team, so it never closes.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from django.core import mail
from django.utils import timezone
from freezegun import freeze_time

from sbomify.apps.audit.context import AuditContext, audit_context
from sbomify.apps.audit.models import AuditEvent
from sbomify.apps.security_reports import cron, queue, services
from sbomify.apps.security_reports.models import MOVES, Actor, SecurityReport, SecurityReportEvent, Status

from .conftest import request_for

pytestmark = pytest.mark.django_db

STATUS_CHANGED = SecurityReportEvent.Kind.STATUS_CHANGED
T0 = timezone.now() - timedelta(days=100)


@pytest.fixture
def asked(django_capture_on_commit_callbacks):
    """Ask the researcher at ``at``, and send the email that asking sends."""

    def ask(request, report, at=T0, question="Which version?"):
        with freeze_time(at), django_capture_on_commit_callbacks(execute=True):
            assert services.ask_researcher(request, report.pk, question).ok

    return ask


def status_of(report: SecurityReport) -> str:
    return SecurityReport.objects.values_list("status", flat=True).get(pk=report.pk)


def test_31_days_without_an_answer_closes_it(report, person, asked):
    asked(person, report)

    assert services.close_silent_reports(now=T0 + timedelta(days=31)) == 1

    assert status_of(report) == Status.NOT_APPLICABLE
    event = report.events.filter(kind=STATUS_CHANGED).latest("created_at")
    assert (event.actor_kind, event.actor) == (Actor.SYSTEM, None)
    assert event.payload == {"from": Status.NEEDS_MORE_INFO, "to": Status.NOT_APPLICABLE, "reason": "no_reply"}


def test_29_days_stays_open(report, person, asked):
    asked(person, report)

    assert services.close_silent_reports(now=T0 + timedelta(days=29)) == 0

    assert status_of(report) == Status.NEEDS_MORE_INFO


def test_an_answer_on_day_20_keeps_it_open(report_and_token, person, asked):
    report, token = report_and_token
    asked(person, report)
    # Asking emailed a fresh link; the researcher answers through it.
    with freeze_time(T0 + timedelta(days=20)):
        assert services.researcher_reply(_latest_link(token), "Version 2.1").ok

    assert services.close_silent_reports(now=T0 + timedelta(days=31)) == 0

    assert status_of(report) == Status.PENDING_REVIEW


def test_a_follow_up_question_restarts_the_clock(report, person, asked):
    asked(person, report)
    with freeze_time(T0 + timedelta(days=20)):
        assert services.add_reply(person, report.pk, "And which browser?").ok

    assert services.close_silent_reports(now=T0 + timedelta(days=31)) == 0
    assert services.close_silent_reports(now=T0 + timedelta(days=51)) == 1


def test_needs_more_info_with_no_question_waits_on_the_team(report, person):
    with freeze_time(T0):
        assert services.change_status(person, report.pk, Status.NEEDS_MORE_INFO).ok

    assert services.close_silent_reports(now=T0 + timedelta(days=99)) == 0

    assert status_of(report) == Status.NEEDS_MORE_INFO


def test_a_question_from_before_the_latest_move_does_not_count(report_and_token, person, asked):
    report, token = report_and_token
    asked(person, report)
    with freeze_time(T0 + timedelta(days=1)):
        assert services.researcher_reply(_latest_link(token), "Version 2.1").ok
    # Moved back without a new question: the team owes the researcher one.
    with freeze_time(T0 + timedelta(days=2)):
        assert services.change_status(person, report.pk, Status.NEEDS_MORE_INFO).ok

    assert services.close_silent_reports(now=T0 + timedelta(days=99)) == 0

    assert status_of(report) == Status.NEEDS_MORE_INFO


@pytest.mark.parametrize("status", [Status.NEW, Status.PENDING_REVIEW, Status.TRIAGED, Status.RETESTING])
def test_other_states_are_left_alone(status, report, person):
    with freeze_time(T0):
        assert services.add_reply(person, report.pk, "Thanks, looking into it").ok
    SecurityReport.objects.filter(pk=report.pk).update(status=status)

    assert services.close_silent_reports(now=T0 + timedelta(days=99)) == 0

    assert status_of(report) == status


def test_a_question_the_agent_asked_counts_too(report, agent, asked):
    asked(agent, report)

    assert services.close_silent_reports(now=T0 + timedelta(days=31)) == 1


def test_it_happens_once_and_the_researcher_hears_once(report, person, django_capture_on_commit_callbacks, asked):
    asked(person, report)
    mail.outbox.clear()
    links = report.events.filter(kind=SecurityReportEvent.Kind.LINK_SENT).count()

    for _ in range(2):
        with django_capture_on_commit_callbacks(execute=True):
            services.close_silent_reports(now=T0 + timedelta(days=31))

    assert report.events.filter(kind=STATUS_CHANGED, actor_kind=Actor.SYSTEM).count() == 1
    [message] = [m for m in mail.outbox if m.to == ["finder@example.com"]]
    assert message.subject == "Your report changed status"
    assert "Not applicable" in message.body
    assert "30 days with no answer" in message.body
    assert services.researcher_view(_link(message)).ok
    assert report.events.filter(kind=SecurityReportEvent.Kind.LINK_SENT).count() == links + 1


def test_a_closure_by_hand_does_not_say_why(report, person, django_capture_on_commit_callbacks, asked):
    asked(person, report)
    mail.outbox.clear()

    with django_capture_on_commit_callbacks(execute=True):
        assert services.change_status(person, report.pk, Status.NOT_APPLICABLE).ok

    [message] = [m for m in mail.outbox if m.to == ["finder@example.com"]]
    assert "no answer" not in message.body


def test_the_queue_hears_of_it(report, person, mocker, django_capture_on_commit_callbacks, asked):
    asked(person, report)
    broadcast = mocker.patch("sbomify.apps.core.utils.broadcast_to_workspace")

    with django_capture_on_commit_callbacks(execute=True):
        services.close_silent_reports(now=T0 + timedelta(days=31))

    assert (report.team.key, "security_report_updated", {"waiting": 0}) in [c.args for c in broadcast.call_args_list]


def test_the_history_says_sbomify_closed_it_and_why(report, person, asked):
    asked(person, report)
    services.close_silent_reports(now=T0 + timedelta(days=31))

    entry = queue.history(report)[-1]

    assert entry.by == "sbomify"
    assert entry.title == "Closed as Not applicable after 30 days with no answer"


def test_it_is_audited_as_sbomify(team_with_enterprise_plan, sample_user, django_capture_on_commit_callbacks, asked):
    workspace, person = team_with_enterprise_plan, request_for(sample_user)
    report = services.submit_report(workspace, email="finder@example.com", title="T", details="D").value[0]
    with audit_context(AuditContext(user=sample_user)):
        asked(person, report)

    with django_capture_on_commit_callbacks(execute=True):
        services.close_silent_reports(now=T0 + timedelta(days=31))

    event = AuditEvent.objects.filter(workspace_id=workspace.pk, action="security_report.updated").latest("id")
    assert event.actor_type == "system"
    assert event.metadata["changes"]["status"] == {"from": Status.NEEDS_MORE_INFO, "to": Status.NOT_APPLICABLE}
    assert event.metadata["reason"] == "no_reply"


def test_only_this_move_is_sbomifys_own():
    assert {pair for pair, actors in MOVES.items() if Actor.SYSTEM in actors} == {
        (Status.NEEDS_MORE_INFO, Status.NOT_APPLICABLE)
    }


def test_the_daily_job_runs_it(report, person, asked):
    asked(person, report, at=timezone.now() - timedelta(days=31))

    cron.auto_close_silent_reports()

    assert status_of(report) == Status.NOT_APPLICABLE


def _latest_link(first: str) -> str:
    """The researcher's link from the latest email to them, or the first one if none was sent."""
    links = [_link(m) for m in mail.outbox if m.to == ["finder@example.com"]]
    return links[-1] if links else first


def _link(message) -> str:
    return message.body.split("/report/r/")[1].split("/")[0]
