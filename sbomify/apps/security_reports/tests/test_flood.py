"""A scripted flood: the form's limits, the daily cap and the API's write limit hold, and the jobs keep up.

Every limit is read from the code, so a limit that moves moves the test with it.
"""

from __future__ import annotations

import random
import time
from collections import Counter
from datetime import timedelta

import pytest
from django.core import mail
from django.test import Client
from django.urls import reverse
from django.utils import timezone
from freezegun import freeze_time

from sbomify.apps.security_reports import cron, intake, services
from sbomify.apps.security_reports.apis import WRITES_PER_HOUR
from sbomify.apps.security_reports.models import (
    Actor,
    BugBountyProgram,
    InternalNote,
    PendingReport,
    Researcher,
    ResearcherReply,
    SecurityReport,
    SecurityReportEvent,
    Status,
)

from .conftest import api, api_token

pytestmark = [pytest.mark.django_db, pytest.mark.slow]

SUBMISSIONS, ADDRESSES, MAILBOXES = 1000, 200, 300
ACCEPTED = "Check your email"
CAP_ALERT = "Your bug bounty form reached its daily limit"
_Kind = SecurityReportEvent.Kind


def skewed(rng: random.Random, n: int) -> int:
    """A few senders who send a lot and a long tail who send a little, as a real flood looks."""
    return int(n * rng.random() ** 3)


def send(team, ip: str, email: str) -> bool:
    url = reverse("security_reports:report_form", kwargs={"workspace_key": team.key})
    data = {"title": "Stored XSS", "details": "Steps", "email": email, "h-captcha-response": "good"}
    return ACCEPTED in Client().post(url, data, REMOTE_ADDR=ip).content.decode()


def confirm_tokens() -> list[str]:
    return [m.body.split("/report/confirm/")[1].split("/")[0] for m in mail.outbox if "/report/confirm/" in m.body]


def within_the_job_limit(job, run) -> None:
    started = time.monotonic()
    run()
    assert (time.monotonic() - started) * 1000 < job.options["time_limit"]


def test_the_form_holds_its_limits_under_a_flood(live, team_with_enterprise_plan, django_capture_on_commit_callbacks):
    rng = random.Random(2178)
    attempts = [
        (f"2001:db8:{skewed(rng, ADDRESSES):x}::1", f"finder{skewed(rng, MAILBOXES)}@example.com")
        for _ in range(SUBMISSIONS)
    ]

    with django_capture_on_commit_callbacks(execute=True):
        accepted = [(ip, email) for ip, email in attempts if send(live, ip, email)]

    # Each limit was reached, so each was tested.
    assert max(Counter(ip for ip, _ in attempts).values()) > intake.SUBMITS_PER_IP
    assert max(Counter(email for _, email in attempts).values()) > intake.SUBMITS_PER_EMAIL
    assert len(accepted) == intake.MAX_PENDING_PER_DAY
    assert max(Counter(ip for ip, _ in accepted).values()) <= intake.SUBMITS_PER_IP
    assert max(Counter(email for _, email in accepted).values()) <= min(
        intake.SUBMITS_PER_EMAIL, intake.SUBMITS_PER_EMAIL_ANYWHERE
    )
    # Nothing expired during the flood, so the last count is the highest.
    assert PendingReport.objects.filter(team=live).count() == intake.MAX_PENDING_PER_DAY

    tokens = confirm_tokens()
    assert len(tokens) == intake.MAX_PENDING_PER_DAY
    with django_capture_on_commit_callbacks(execute=True):
        filed = [intake.confirm_submission(live, token).ok for token in tokens]

    daily_cap = BugBountyProgram.objects.get(team=live).daily_cap
    assert filed.count(True) == daily_cap
    assert SecurityReport.objects.filter(team=live).count() == daily_cap
    # However many it turned away, the owner heard once.
    assert [m.subject for m in mail.outbox].count(CAP_ALERT) == 1

    other = team_with_enterprise_plan
    other.is_public = True
    other.save(update_fields=["is_public"])
    BugBountyProgram.objects.create(team=other, enabled=True)
    assert send(other, "2001:db8:ffff::1", "someone-new@example.com")


def test_the_api_takes_its_hourly_writes_and_no_more(workspace, sample_user, django_capture_on_commit_callbacks):
    report = services.submit_report(workspace, email="finder@example.com", title="T", details="D").value[0]
    token = api_token(sample_user, workspace)
    # Notes and questions, alternately. The first question waits for a person, and each different one after it
    # is refused while it waits, so none reaches the researcher.
    writes = [("/notes", f"Note {n}") if n % 2 == 0 else ("/questions", f"Question {n}?") for n in range(400)]

    with django_capture_on_commit_callbacks(execute=True):
        answers = [api("post", f"/{report.pk}{tail}", token, body={"body": body}).status_code for tail, body in writes]

    expected = [
        200 if tail == "/notes" else 202 if n == 1 else 409 for n, (tail, _) in enumerate(writes[:WRITES_PER_HOUR])
    ]
    assert answers == expected + [429] * (len(writes) - WRITES_PER_HOUR)
    assert InternalNote.objects.filter(report=report).count() == expected.count(200)
    assert SecurityReport.objects.get(pk=report.pk).proposed_question == "Question 1?"
    assert not ResearcherReply.objects.filter(report=report).exists()
    assert [m for m in mail.outbox if m.to == ["finder@example.com"]] == []


class TestTheJobsKeepUp:
    """Each job finishes over a few thousand rows well inside its actor's time limit."""

    def researchers(self, team, count: int, prefix: str) -> list[Researcher]:
        return Researcher.objects.bulk_create(
            Researcher(team=team, email=f"{prefix}{n}@example.com") for n in range(count)
        )

    def reports(self, team, researchers, status: str, prefix: str) -> list[SecurityReport]:
        return SecurityReport.objects.bulk_create(
            SecurityReport(
                team=team,
                researcher=researcher,
                title="T",
                details="D",
                status=status,
                token_hash=f"{prefix}{n:060x}",
            )
            for n, researcher in enumerate(researchers)
        )

    def test_auto_close(self, workspace, sample_user, django_capture_on_commit_callbacks):
        count = 2000
        asked_at = timezone.now() - timedelta(days=40)
        reports = self.reports(workspace, self.researchers(workspace, count, "q"), Status.NEEDS_MORE_INFO, "ac")
        with freeze_time(asked_at):
            SecurityReportEvent.objects.bulk_create(
                SecurityReportEvent(
                    report=report,
                    kind=_Kind.STATUS_CHANGED,
                    actor_kind=Actor.PERSON,
                    actor=sample_user,
                    payload={"from": Status.PENDING_REVIEW, "to": Status.NEEDS_MORE_INFO},
                )
                for report in reports
            )
        with freeze_time(asked_at + timedelta(seconds=1)):
            ResearcherReply.objects.bulk_create(
                ResearcherReply(report=report, actor_kind=Actor.PERSON, author=sample_user, body="Which version?")
                for report in reports
            )
        with freeze_time(asked_at + timedelta(seconds=2)):
            SecurityReportEvent.objects.bulk_create(
                SecurityReportEvent(
                    report=report, kind=_Kind.LINK_SENT, actor_kind=Actor.PERSON, payload={"moves": 1, "replies": 1}
                )
                for report in reports
            )

        def run() -> None:
            with django_capture_on_commit_callbacks(execute=True):
                assert services.close_silent_reports() == count

        within_the_job_limit(cron.auto_close_silent_reports, run)

        assert not SecurityReport.objects.filter(status=Status.NEEDS_MORE_INFO).exists()
        assert len([m for m in mail.outbox if m.subject == "Your report changed status"]) == count

    def test_retention(self, workspace, team_with_enterprise_plan):
        long_ago = timezone.now() - timedelta(days=365 * 11)
        expired = []
        for team, prefix in ((workspace, "a"), (team_with_enterprise_plan, "b")):
            expired += self.reports(team, self.researchers(team, 1500, prefix), Status.RESOLVED, f"r{prefix}")
        still_open = self.reports(workspace, self.researchers(workspace, 500, "o"), Status.TRIAGED, "ro")
        with freeze_time(long_ago):
            SecurityReportEvent.objects.bulk_create(
                SecurityReportEvent(
                    report=report,
                    kind=_Kind.STATUS_CHANGED,
                    actor_kind=Actor.PERSON,
                    payload={"from": Status.TRIAGED, "to": report.status},
                )
                for report in expired + still_open
            )

        def run() -> None:
            assert services.delete_expired() == len(expired)

        within_the_job_limit(cron.delete_expired_reports, run)

        assert SecurityReport.objects.count() == len(still_open)
        assert Researcher.objects.count() == len(still_open)
