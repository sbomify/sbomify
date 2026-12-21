"""Retention: a closed report is deleted once its workspace's retention period has passed.

Ten years by default, in line with the CRA, and each workspace may choose 1
to 30. Deleted, not hidden: the report goes with its history, both threads,
and its researcher once they have no other report. Open reports are never
deleted, whatever their age.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from django.core import mail
from django.utils import timezone
from freezegun import freeze_time

from sbomify.apps.audit.context import AuditContext, audit_context
from sbomify.apps.audit.models import AuditEvent
from sbomify.apps.security_advisories.models import SecurityAdvisory
from sbomify.apps.security_reports import cron, intake, services
from sbomify.apps.security_reports.models import (
    OPEN,
    BugBountyProgram,
    InternalNote,
    PendingReport,
    Researcher,
    ResearcherReply,
    SecurityReport,
    SecurityReportEvent,
    Status,
)

from .conftest import request_for, submit
from .test_settings_switch import client_for, post, tab

pytestmark = pytest.mark.django_db

NOW = timezone.now()


def years_ago(years: float):
    return NOW - timedelta(days=round(365.25 * years))


def closed(person, workspace, at, status=Status.RESOLVED, **fields) -> SecurityReport:
    """A report submitted and closed at ``at``, with a note and a reply on it."""
    with freeze_time(at):
        report = submit(workspace, **fields)
        assert services.add_note(person, report.pk, "internal-note").ok
        assert services.add_reply(person, report.pk, "Thanks").ok
        if status == Status.RESOLVED:
            assert services.change_status(person, report.pk, Status.TRIAGED).ok
        assert services.change_status(person, report.pk, status).ok
    return report


def exists(report: SecurityReport) -> bool:
    return SecurityReport.objects.filter(pk=report.pk).exists()


def test_an_expired_closed_report_goes_with_everything_about_it(workspace, person):
    report = closed(person, workspace, years_ago(11))
    researcher_id = report.researcher_id

    assert services.delete_expired(now=NOW) == 1

    assert not exists(report)
    for model in (SecurityReportEvent, InternalNote, ResearcherReply):
        assert not model._base_manager.filter(report_id=report.pk).exists(), model
    assert not Researcher.objects.filter(pk=researcher_id).exists()


@pytest.mark.parametrize("status", [Status.DUPLICATE, Status.INFORMATIVE, Status.NOT_APPLICABLE, Status.SPAM])
def test_every_closed_state_expires(status, workspace, person):
    original = submit(workspace, email="first@example.com")
    with freeze_time(years_ago(11)):
        report = submit(workspace)
        assert services.change_status(person, report.pk, status, duplicate_of=original.pk).ok

    assert services.delete_expired(now=NOW) == 1
    assert not exists(report)


@pytest.mark.parametrize("status", sorted(OPEN))
def test_an_open_report_of_any_age_stays(status, workspace, person):
    # Everything else about it would delete it: only the state differs.
    report = closed(person, workspace, years_ago(40))
    SecurityReport.objects.filter(pk=report.pk).update(status=status)

    assert services.delete_expired(now=NOW) == 0

    assert exists(report)
    assert report.researcher_replies.exists()


def test_a_closed_report_inside_the_window_stays(workspace, person):
    report = closed(person, workspace, years_ago(9))

    assert services.delete_expired(now=NOW) == 0

    assert exists(report)


def test_the_window_runs_from_the_latest_closure(workspace, person):
    report = closed(person, workspace, years_ago(12), status=Status.INFORMATIVE)
    with freeze_time(years_ago(2)):
        assert services.change_status(person, report.pk, Status.PENDING_REVIEW).ok
        assert services.change_status(person, report.pk, Status.INFORMATIVE).ok

    assert services.delete_expired(now=NOW) == 0

    assert exists(report)


@pytest.mark.parametrize("activity", ["note", "reply", "severity"])
def test_work_on_a_closed_report_restarts_the_period(activity, workspace, person):
    report = closed(person, workspace, years_ago(11))
    with freeze_time(years_ago(1)):
        match activity:
            case "note":
                assert services.add_note(person, report.pk, "Still drafting the advisory").ok
            case "reply":
                assert services.add_reply(person, report.pk, "The fix ships next week").ok
            case "severity":
                assert services.set_severity(person, report.pk, "high").ok

    assert services.delete_expired(now=NOW) == 0

    assert exists(report)


def test_an_original_an_open_report_may_repeat_stays(workspace, person, agent):
    original = closed(person, workspace, years_ago(11))
    repeat = submit(workspace, email="second@example.com")
    assert services.propose_closure(agent, repeat.pk, Status.DUPLICATE, duplicate_of=original.pk).ok

    assert services.delete_expired(now=NOW) == 0

    assert exists(original)
    repeat.refresh_from_db()
    assert (repeat.proposed_status, repeat.duplicate_of_id) == (Status.DUPLICATE, original.pk)


def test_one_workspace_failing_does_not_stop_the_rest(
    workspace, person, team_with_enterprise_plan, sample_user, mocker
):
    ours = closed(person, workspace, years_ago(11))
    theirs = closed(request_for(sample_user), team_with_enterprise_plan, years_ago(11))
    stale = PendingReport.objects.create(
        team=workspace, email="a@example.com", title="T", details="D", token_hash="c" * 64, expires_at=NOW
    )
    real = services.record
    calls = []

    def flaky(*args, **kwargs):
        calls.append(kwargs["workspace"])
        if len(calls) == 1:
            raise RuntimeError("the database went away")
        return real(*args, **kwargs)

    mocker.patch.object(services, "record", flaky)

    assert services.delete_expired(now=NOW) == 1

    # The failed workspace's deletion rolled back whole; the other one went.
    assert sorted([exists(ours), exists(theirs)]) == [False, True]
    assert SecurityReportEvent.objects.filter(report_id__in=[ours.pk, theirs.pk]).exists()
    assert not PendingReport.objects.filter(pk=stale.pk).exists()


def test_the_queue_hears_of_it(workspace, person, mocker, django_capture_on_commit_callbacks):
    closed(person, workspace, years_ago(11))
    submit(workspace, email="new@example.com")
    broadcast = mocker.patch("sbomify.apps.core.utils.broadcast_to_workspace")

    with django_capture_on_commit_callbacks(execute=True):
        services.delete_expired(now=NOW)

    assert [c.args for c in broadcast.call_args_list] == [(workspace.key, "security_report_updated", {"waiting": 1})]


def test_a_leap_day_counts_back_to_the_28th():
    leap = datetime(2028, 2, 29, 12, tzinfo=UTC)

    assert services._years_before(leap, 10) == datetime(2018, 2, 28, 12, tzinfo=UTC)
    assert services._years_before(leap, 4) == datetime(2024, 2, 29, 12, tzinfo=UTC)


def test_each_workspace_keeps_its_own_period(workspace, person, team_with_enterprise_plan, sample_user):
    other = team_with_enterprise_plan
    BugBountyProgram.objects.create(team=other, retention_years=20)
    ours = closed(person, workspace, years_ago(11))
    theirs = closed(request_for(sample_user), other, years_ago(11))

    assert services.delete_expired(now=NOW) == 1

    assert not exists(ours)
    assert exists(theirs)
    assert Researcher.objects.filter(pk=theirs.researcher_id).exists()


def test_a_shorter_period_deletes_sooner(workspace, person):
    BugBountyProgram.objects.create(team=workspace, retention_years=1)
    report = closed(person, workspace, years_ago(2))

    assert services.delete_expired(now=NOW) == 1
    assert not exists(report)


def test_a_researcher_with_another_report_stays(workspace, person):
    expired = closed(person, workspace, years_ago(11))
    kept = submit(workspace)
    assert kept.researcher_id == expired.researcher_id

    services.delete_expired(now=NOW)

    assert Researcher.objects.filter(pk=kept.researcher_id).exists()
    assert exists(kept)


class TestASubmissionWaitingForConfirmation:
    """Confirming it files a report for its researcher, so deleting them meanwhile would fail it."""

    @pytest.fixture
    def waiting(self, live, django_capture_on_commit_callbacks):
        def send(team) -> str:
            with django_capture_on_commit_callbacks(execute=True):
                assert intake.start_submission(
                    team,
                    title="Another one",
                    details="Steps",
                    email="finder@example.com",
                    captcha_token="good",
                    remote_ip="203.0.113.9",
                ).ok
            return mail.outbox[-1].body.split("/report/confirm/")[1].split("/")[0]

        return send

    def test_keeps_its_researcher(self, live, person, waiting):
        expired = closed(person, live, years_ago(11))
        token = waiting(live)

        assert services.delete_expired(now=NOW) == 1

        assert Researcher.objects.filter(pk=expired.researcher_id).exists()
        assert intake.confirm_submission(live, token).ok
        assert SecurityReport.objects.get(team=live).researcher_id == expired.researcher_id

    def test_that_is_never_confirmed_lets_them_go_on_a_later_run(self, live, person, waiting):
        expired = closed(person, live, years_ago(11))
        waiting(live)
        services.delete_expired(now=NOW)
        assert Researcher.objects.filter(pk=expired.researcher_id).exists()

        services.delete_expired(now=timezone.now() + intake.CONFIRM_FOR + timedelta(minutes=1))

        assert not Researcher.objects.filter(pk=expired.researcher_id).exists()

    def test_in_another_workspace_keeps_nobody_here(self, live, person, waiting, team_with_enterprise_plan):
        elsewhere = team_with_enterprise_plan
        elsewhere.is_public = True
        elsewhere.save(update_fields=["is_public"])
        BugBountyProgram.objects.create(team=elsewhere, enabled=True)
        expired = closed(person, live, years_ago(11))
        waiting(elsewhere)

        services.delete_expired(now=NOW)

        assert not Researcher.objects.filter(pk=expired.researcher_id).exists()

    def test_past_its_link_keeps_nobody(self, live, person, waiting):
        expired = closed(person, live, years_ago(11))
        waiting(live)

        services.delete_expired(now=timezone.now() + intake.CONFIRM_FOR + timedelta(minutes=1))

        assert not Researcher.objects.filter(pk=expired.researcher_id).exists()


def test_a_report_that_repeats_an_expired_one_stays(workspace, person):
    original = closed(person, workspace, years_ago(11))
    with freeze_time(years_ago(1)):
        repeat = submit(workspace, email="second@example.com")
        assert services.change_status(person, repeat.pk, Status.DUPLICATE, duplicate_of=original.pk).ok

    services.delete_expired(now=NOW)

    repeat.refresh_from_db()
    assert (repeat.status, repeat.duplicate_of_id) == (Status.DUPLICATE, None)


def test_its_advisory_stays(workspace, person):
    with freeze_time(years_ago(11)):
        report = submit(workspace)
        assert services.change_status(person, report.pk, Status.TRIAGED).ok
        advisory_id = services.create_advisory_from_report(person, report.pk).value
        assert services.change_status(person, report.pk, Status.RESOLVED).ok

    assert services.delete_expired(now=NOW) == 1

    assert SecurityAdvisory.objects.filter(pk=advisory_id).exists()


def test_unconfirmed_submissions_past_their_link_go(workspace):
    stale = PendingReport.objects.create(
        team=workspace, email="a@example.com", title="T", details="D", token_hash="a" * 64, expires_at=NOW
    )
    waiting = PendingReport.objects.create(
        team=workspace,
        email="b@example.com",
        title="T",
        details="D",
        token_hash="b" * 64,
        expires_at=NOW + timedelta(hours=1),
    )

    services.delete_expired(now=NOW + timedelta(minutes=1))

    assert not PendingReport.objects.filter(pk=stale.pk).exists()
    assert PendingReport.objects.filter(pk=waiting.pk).exists()


def test_the_deletion_is_audited_and_no_audit_row_goes(
    team_with_enterprise_plan, sample_user, django_capture_on_commit_callbacks
):
    workspace, person = team_with_enterprise_plan, request_for(sample_user)
    # Each email goes out with its change, eleven years ago.
    with (
        freeze_time(years_ago(11)),
        audit_context(AuditContext(user=sample_user)),
        django_capture_on_commit_callbacks(execute=True),
    ):
        for email in ("a@example.com", "b@example.com"):
            closed(person, workspace, years_ago(11), email=email)
    before = set(AuditEvent.objects.filter(workspace_id=workspace.pk).values_list("pk", flat=True))
    assert before

    with django_capture_on_commit_callbacks(execute=True):
        assert services.delete_expired(now=NOW) == 2

    after = AuditEvent.objects.filter(workspace_id=workspace.pk)
    assert before <= set(after.values_list("pk", flat=True))
    [event] = after.exclude(pk__in=before)
    assert (event.action, event.actor_type, event.metadata) == (
        "security_report.retention_deleted",
        "system",
        {"count": 2},
    )


def test_nothing_expired_records_nothing(team_with_enterprise_plan, sample_user, django_capture_on_commit_callbacks):
    closed(request_for(sample_user), team_with_enterprise_plan, years_ago(1))

    with django_capture_on_commit_callbacks(execute=True):
        assert services.delete_expired(now=NOW) == 0

    assert not AuditEvent.objects.filter(action="security_report.retention_deleted").exists()


def test_the_daily_job_runs_it(workspace, person):
    report = closed(person, workspace, timezone.now() - timedelta(days=365 * 11))

    cron.delete_expired_reports()

    assert not exists(report)


class TestTheSetting:
    def test_ten_years_by_default(self, ready):
        assert intake.program_settings(ready)["retention_years"] == 10

    def test_an_owner_sets_it(self, ready, sample_user):
        post(client_for(ready, sample_user), ready, bug_bounty_retention_years="15")

        assert BugBountyProgram.objects.get(team=ready).retention_years == 15
        assert 'name="bug_bounty_retention_years"' in tab(client_for(ready, sample_user), ready)
        assert 'value="15"' in tab(client_for(ready, sample_user), ready)

    def test_leaving_it_out_keeps_it(self, ready, person):
        BugBountyProgram.objects.create(team=ready, retention_years=30)

        assert intake.set_program(person, ready, enabled=False, daily_cap=40).ok

        assert BugBountyProgram.objects.get(team=ready).retention_years == 30

    def test_the_card_warns_that_lowering_it_deletes(self, ready, sample_user):
        assert "Lowering it deletes older closed reports within a day." in tab(client_for(ready, sample_user), ready)

    @pytest.mark.parametrize("years", [0, 31, -1])
    def test_outside_1_to_30_is_refused(self, years, ready, person):
        result = intake.set_program(person, ready, enabled=False, daily_cap=50, retention_years=years)

        assert result.status_code == 400
        assert result.error == "Keep closed reports for 1 to 30 years."
        assert not BugBountyProgram.objects.exists()

    @pytest.mark.parametrize("years", ["31", "ten", ""])
    def test_the_card_refuses_it_too(self, years, ready, sample_user):
        post(client_for(ready, sample_user), ready, bug_bounty_retention_years=years)

        assert not BugBountyProgram.objects.exists()

    def test_a_member_cannot_change_it(self, ready, member_of):
        post(client_for(ready, member_of("member").user), ready, bug_bounty_retention_years="1")

        assert not BugBountyProgram.objects.exists()

    def test_a_change_is_audited(self, team_with_enterprise_plan, sample_user, django_capture_on_commit_callbacks):
        workspace = team_with_enterprise_plan
        BugBountyProgram.objects.create(team=workspace)

        with django_capture_on_commit_callbacks(execute=True):
            post(client_for(workspace, sample_user), workspace, bug_bounty_retention_years="3")

        event = AuditEvent.objects.filter(workspace_id=workspace.pk, action="bug_bounty_program.updated").latest("id")
        assert event.metadata["changes"]["retention_years"] == {"from": 10, "to": 3}
