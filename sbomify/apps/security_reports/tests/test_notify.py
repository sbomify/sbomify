"""Emails about reports: who gets one, the researcher's link in it, and nothing anyone wrote.

An email carries the workspace's name, the report's id and state, and one
link. Never a title, details, a reply or a note.
"""

from __future__ import annotations

import json
from datetime import timedelta
from typing import Any

import pytest
from django.core import mail
from django.db import connection
from django.test import Client
from django.test.utils import CaptureQueriesContext
from django.utils import timezone
from freezegun import freeze_time

from sbomify.apps.core.authz import SCOPE_PRESETS
from sbomify.apps.security_reports import bulk, notify, services
from sbomify.apps.security_reports.models import SecurityReportEvent, Status
from sbomify.apps.teams.models import Member

from .conftest import api, api_token, request_for, submit

pytestmark = pytest.mark.django_db

LINK_SENT = SecurityReportEvent.Kind.LINK_SENT
PAYLOAD = '<script>alert(1)</script><img src="http://evil.example/x.png">'
NOTE = "internal-note-7f3a9c"


@pytest.fixture
def committed(django_capture_on_commit_callbacks):
    """Run ``action`` and send what its commit would send. Returns the action's result."""

    def run(action: Any, *args: Any, **kwargs: Any) -> Any:
        with django_capture_on_commit_callbacks(execute=True):
            return action(*args, **kwargs)

    return run


@pytest.fixture
def user_in(django_user_model, workspace):
    def make(role: str, name: str = "assignee", *, active: bool = True):
        user = django_user_model.objects.create_user(
            username=f"{name}-{role}", email=f"{name}-{role}@example.com", is_active=active
        )
        Member.objects.create(team=workspace, user=user, role=role)
        return user

    return make


@pytest.fixture
def assignee(user_in, report, person):
    user = user_in("member")
    assert services.assign(person, report.pk, user.pk).ok
    mail.outbox.clear()
    return user


def to(address: str) -> list[Any]:
    return [message for message in mail.outbox if message.to == [address]]


def everything(message: Any) -> str:
    """Every part of a message a reader could see, headers included."""
    html = "".join(content for content, _ in getattr(message, "alternatives", []))
    return json.dumps(message.extra_headers) + message.subject + message.body + html


def link_in(message: Any) -> str:
    return message.body.split("/report/r/")[1].split("/")[0]


class TestNewReport:
    def test_everyone_who_can_triage_hears_of_it(self, workspace, user_in, sample_user, committed):
        triagers = [user_in(role, role) for role in ("admin", "member")]
        user_in("operator", "operator")
        user_in("guest", "guest")
        user_in("member", "gone", active=False)

        report = committed(submit, workspace)

        recipients = sorted(address for message in mail.outbox for address in message.to)
        assert recipients == sorted([sample_user.email, *(user.email for user in triagers)])
        for message in mail.outbox:
            assert message.subject == "New bug bounty report"
            assert report.pk in message.body
            assert workspace.display_name in message.body

    def test_another_workspace_hears_nothing(self, workspace, team_with_enterprise_plan, django_user_model, committed):
        outsider = django_user_model.objects.create_user(username="outsider", email="outsider@example.com")
        Member.objects.create(team=team_with_enterprise_plan, user=outsider, role="owner")

        committed(submit, workspace)

        assert to(outsider.email) == []


class TestAssignment:
    def test_the_assignee_hears_of_it(self, report, person, user_in, committed):
        user = user_in("member")
        mail.outbox.clear()

        committed(services.assign, person, report.pk, user.pk)

        [message] = mail.outbox
        assert message.to == [user.email]
        assert message.subject == "A report was assigned to you"
        assert report.pk in message.body

    def test_assigning_yourself_sends_nothing(self, report, person, sample_user, committed):
        mail.outbox.clear()

        committed(services.assign, person, report.pk, sample_user.pk)

        assert mail.outbox == []

    def test_every_report_in_a_bulk_assignment_is_announced(self, workspace, person, user_in, committed):
        user = user_in("member")
        reports = [submit(workspace, email=f"r{n}@example.com") for n in range(2)]
        mail.outbox.clear()

        committed(bulk.bulk_act, person, workspace, [r.pk for r in reports], "assign", user_id=user.pk)

        assert len(to(user.email)) == 2


class TestTheAssignee:
    def test_hears_of_a_status_change(self, report, person, assignee, committed):
        committed(services.change_status, person, report.pk, Status.TRIAGED)

        [message] = to(assignee.email)
        assert message.subject == "A report changed status"
        assert "Triaged" in message.body

    def test_does_not_hear_of_their_own_change(self, report, assignee, committed):
        committed(services.change_status, request_for(assignee), report.pk, Status.TRIAGED)

        assert to(assignee.email) == []

    def test_hears_of_their_agent_making_a_change(self, report, assignee, committed):
        agent = request_for(assignee, SCOPE_PRESETS["agent"], token=True)

        committed(services.change_status, agent, report.pk, Status.PENDING_REVIEW)

        [message] = to(assignee.email)
        assert "Pending review" in message.body

    def test_hears_of_a_confirmed_closure(self, report, person, agent, assignee, committed):
        assert services.propose_closure(agent, report.pk, Status.INFORMATIVE).ok

        committed(services.confirm_proposal, person, report.pk)

        [message] = to(assignee.email)
        assert "Informative" in message.body

    def test_hears_of_a_change_made_through_the_api(self, report, workspace, sample_user, assignee, committed):
        token = api_token(sample_user, workspace)

        response = committed(api, "post", f"/{report.pk}/status", token, body={"status": "pending_review"})

        assert response.status_code == 200, response.content
        [message] = to(assignee.email)
        assert "Pending review" in message.body

    def test_hears_the_researcher_reply(self, report_and_token, assignee, committed):
        report, token = report_and_token

        committed(services.researcher_reply, token, "More steps")

        [message] = to(assignee.email)
        assert message.subject == "The researcher replied to a report"

    def test_hears_the_researcher_answer_a_question_once(self, report_and_token, person, assignee, committed):
        report, token = report_and_token
        assert services.ask_researcher(person, report.pk, "Which version?").ok
        mail.outbox.clear()

        committed(services.researcher_reply, token, "1.2.3")

        [message] = to(assignee.email)
        assert message.subject == "The researcher replied to a report"
        assert "Pending review" in message.body

    def test_hears_of_a_withdrawal(self, report_and_token, assignee, committed):
        report, token = report_and_token

        committed(services.withdraw, token)

        [message] = to(assignee.email)
        assert "Not applicable" in message.body

    @pytest.mark.parametrize("change", ["removed", "demoted", "deactivated"])
    def test_who_can_no_longer_triage_hears_nothing(
        self, change, report, person, assignee, workspace, team_with_enterprise_plan, committed
    ):
        # Still able to triage somewhere else, which must not count here.
        Member.objects.create(team=team_with_enterprise_plan, user=assignee, role="member")
        membership = Member.objects.get(team=workspace, user=assignee)
        if change == "removed":
            membership.delete()
        elif change == "demoted":
            membership.role = "operator"
            membership.save()
        else:
            assignee.is_active = False
            assignee.save()

        committed(services.change_status, person, report.pk, Status.TRIAGED)

        assert to(assignee.email) == []

    def test_nobody_hears_of_an_unassigned_report_moving(self, report, person, committed):
        mail.outbox.clear()

        committed(services.change_status, person, report.pk, Status.TRIAGED)

        assert [m for m in mail.outbox if m.to != ["finder@example.com"]] == []


class TestTheResearcher:
    def test_hears_of_a_status_change_with_a_new_link(self, report_and_token, person, committed):
        report, old = report_and_token

        committed(services.change_status, person, report.pk, Status.TRIAGED)

        [message] = to("finder@example.com")
        assert message.subject == "Your report changed status"
        assert "Triaged" in message.body
        assert "replaces" in message.body
        new = link_in(message)
        assert services.researcher_view(new).ok
        assert services.researcher_view(old).status_code == 404

    def test_the_new_link_opens_the_page_and_the_old_one_does_not(self, live, person, committed):
        report, old = services.submit_report(live, email="finder@example.com", title="T", details="D").value
        committed(services.change_status, person, report.pk, Status.TRIAGED)
        new = link_in(to("finder@example.com")[0])
        client = Client()

        assert client.get(f"/public/workspace/{live.key}/report/r/{new}/").status_code == 200
        assert client.get(f"/public/workspace/{live.key}/report/r/{old}/").status_code == 404

    def test_the_rotation_is_on_the_record(self, report, person, committed):
        committed(services.change_status, person, report.pk, Status.TRIAGED)

        [event] = report.events.filter(kind=LINK_SENT)
        assert (event.actor_kind, event.actor) == ("person", person.user)

    def test_hears_of_a_team_reply(self, report, person, committed):
        committed(services.add_reply, person, report.pk, "Thanks, looking into it")

        [message] = to("finder@example.com")
        assert message.subject == "You have a reply on your report"

    def test_a_question_sends_one_email(self, report, person, committed):
        committed(services.ask_researcher, person, report.pk, "Which version?")

        [message] = to("finder@example.com")
        assert message.subject == "You have a reply on your report"
        assert "Needs more info" in message.body
        assert services.researcher_view(link_in(message)).ok
        assert report.events.filter(kind=LINK_SENT).count() == 1

    def test_the_agents_question_emails_nobody_until_a_person_sends_it(
        self, report, workspace, sample_user, person, committed
    ):
        token = api_token(sample_user, workspace)

        response = committed(api, "post", f"/{report.pk}/questions", token, body={"body": "Which version?"})

        assert response.status_code == 202, response.content
        assert mail.outbox == []
        assert not report.events.filter(kind=SecurityReportEvent.Kind.LINK_SENT).exists()

        assert committed(services.send_question, person, report.pk, seen="Which version?").ok

        [message] = to("finder@example.com")
        assert message.subject == "You have a reply on your report"
        assert services.researcher_view(link_in(message)).ok
        assert report.researcher_replies.count() == 1

    def test_a_move_to_needs_more_info_waits_for_the_question(self, report, person, committed):
        committed(services.change_status, person, report.pk, Status.NEEDS_MORE_INFO)
        assert to("finder@example.com") == []

        committed(services.add_reply, person, report.pk, "Which version?")

        [message] = to("finder@example.com")
        assert message.subject == "You have a reply on your report"
        assert "Needs more info" in message.body
        assert services.researcher_view(link_in(message)).ok

    def test_the_rotation_locks_only_the_report(self, report, person, committed):
        with CaptureQueriesContext(connection) as queries:
            committed(services.change_status, person, report.pk, Status.TRIAGED)

        locks = [q["sql"] for q in queries.captured_queries if "FOR UPDATE" in q["sql"]]
        assert locks and all('FOR UPDATE OF "security_reports"' in sql for sql in locks), locks

    def test_an_older_link_written_later_does_not_resend(self, report, person, committed):
        committed(services.change_status, person, report.pk, Status.TRIAGED)
        # Another host's clock runs ahead and wrote a link event with older counts.
        with freeze_time(timezone.now() + timedelta(hours=1)):
            SecurityReportEvent.objects.create(
                report=report, kind=LINK_SENT, actor_kind="person", payload={"moves": 0, "replies": 0}
            )
        mail.outbox.clear()

        committed(notify.notify_researcher, report, "person", person.user)

        assert mail.outbox == []

    def test_a_notice_that_fails_does_not_fail_the_change(
        self, report_and_token, person, assignee, committed, monkeypatch
    ):
        report, old = report_and_token

        def broken(*args: Any, **kwargs: Any) -> bool:
            raise RuntimeError("template missing")

        monkeypatch.setattr(notify, "_send", broken)

        result = committed(services.change_status, person, report.pk, Status.TRIAGED)

        assert result.ok
        assert services.researcher_view(old).ok

    def test_hears_nothing_of_an_internal_note(self, report, person, committed):
        committed(services.add_note, person, report.pk, NOTE)

        assert to("finder@example.com") == []

    def test_hears_nothing_of_their_own_withdrawal(self, report_and_token, committed):
        report, token = report_and_token

        committed(services.withdraw, token)

        assert to("finder@example.com") == []
        assert services.researcher_view(token).ok

    def test_hears_nothing_of_their_own_answer(self, report_and_token, person, committed):
        report, token = report_and_token
        assert services.ask_researcher(person, report.pk, "Which version?").ok

        committed(services.researcher_reply, token, "1.2.3")

        assert to("finder@example.com") == []
        assert services.researcher_view(token).ok

    def test_a_failed_email_keeps_the_old_link(self, report_and_token, person, committed, monkeypatch):
        report, old = report_and_token

        def refuse(*args: Any, **kwargs: Any) -> int:
            raise ConnectionRefusedError

        monkeypatch.setattr("django.core.mail.EmailMultiAlternatives.send", refuse)

        result = committed(services.change_status, person, report.pk, Status.TRIAGED)

        assert result.ok
        assert services.researcher_view(old).ok
        assert not report.events.filter(kind=LINK_SENT).exists()


class TestNoReportText:
    """Plant markup in everything a researcher writes and a marker in a note: no email carries either."""

    @pytest.fixture
    def planted(self, workspace, person, user_in):
        report_, token = services.submit_report(
            workspace, email="finder@example.com", title=PAYLOAD, details=PAYLOAD
        ).value
        assert services.add_note(person, report_.pk, NOTE).ok
        assert services.researcher_reply(token, PAYLOAD).ok
        user = user_in("member")
        mail.outbox.clear()
        return report_, token, user

    def _clean(self) -> None:
        assert mail.outbox, "nothing was sent"
        for message in mail.outbox:
            seen = everything(message)
            for leak in (PAYLOAD, "<script", "evil.example", NOTE):
                assert leak not in seen, f"{leak!r} reached {message.subject!r}"

    def test_new_report(self, workspace, committed):
        committed(services.submit_report, workspace, email="finder@example.com", title=PAYLOAD, details=PAYLOAD)
        self._clean()

    def test_assigned(self, planted, person, committed):
        report_, _, user = planted
        committed(services.assign, person, report_.pk, user.pk)
        self._clean()

    def test_status_changed_for_the_assignee_and_the_researcher(self, planted, person, committed):
        report_, _, user = planted
        assert services.assign(person, report_.pk, user.pk).ok
        committed(services.change_status, person, report_.pk, Status.TRIAGED)
        assert to(user.email) and to("finder@example.com")
        self._clean()

    def test_researcher_replied(self, planted, person, committed):
        report_, token, user = planted
        assert services.assign(person, report_.pk, user.pk).ok
        committed(services.researcher_reply, token, PAYLOAD)
        self._clean()

    def test_team_replied(self, planted, person, committed):
        report_, _, _ = planted
        committed(services.add_reply, person, report_.pk, PAYLOAD + NOTE)
        self._clean()
