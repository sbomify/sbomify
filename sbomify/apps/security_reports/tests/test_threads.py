"""Internal notes and researcher replies: two threads, two permissions, and no leak between them."""

from __future__ import annotations

import dataclasses
import json

import pytest
from django.core.exceptions import ValidationError

from sbomify.apps.security_reports import services
from sbomify.apps.security_reports.models import Actor, InternalNote, ResearcherReply, SecurityReport, Status

from .conftest import request_for

pytestmark = pytest.mark.django_db

NOTE = "INTERNAL ONLY: exploitable from the public search page"
REPLY = "Could you share the exact request you sent?"


class TestSeparation:
    def test_a_note_is_never_a_reply(self, report, person):
        assert services.add_note(person, report.pk, NOTE).ok
        assert InternalNote.objects.filter(report=report, body=NOTE).exists()
        assert not ResearcherReply.objects.exists()

    def test_a_reply_is_never_a_note(self, report, person):
        assert services.add_reply(person, report.pk, REPLY).ok
        assert ResearcherReply.objects.filter(report=report, body=REPLY).exists()
        assert not InternalNote.objects.exists()

    def test_the_researcher_sees_the_replies_and_never_a_note(self, report_and_token, person):
        report, token = report_and_token
        services.add_note(person, report.pk, NOTE)
        services.add_reply(person, report.pk, REPLY)
        view = services.researcher_view(token).value
        assert [message.body for message in view.replies] == [REPLY]
        assert NOTE not in json.dumps(dataclasses.asdict(view), default=str)

    def test_what_the_researcher_sees_is_plain_data_with_no_way_back_to_the_report(self, report_and_token):
        view = services.researcher_view(report_and_token[1]).value
        assert {field.name for field in dataclasses.fields(view)} == {
            "title",
            "details",
            "status",
            "submitted_at",
            "replies",
            "open",
            "withdrawable",
        }
        assert {field.name for field in dataclasses.fields(services.ResearcherMessage)} == {
            "from_researcher",
            "body",
            "sent_at",
        }

    def test_a_researchers_reply_is_never_a_note(self, report_and_token):
        assert services.researcher_reply(report_and_token[1], REPLY).ok
        assert not InternalNote.objects.exists()

    def test_no_thread_reaches_the_timeline(self, report, person, agent):
        services.add_note(person, report.pk, NOTE)
        services.change_status(agent, report.pk, Status.NEEDS_MORE_INFO)
        services.add_reply(agent, report.pk, REPLY)
        timeline = json.dumps(list(report.events.values()), default=str)
        assert NOTE not in timeline
        assert REPLY not in timeline


class TestWhoWritesWhere:
    def test_the_agent_writes_both_threads_as_the_agent(self, report, agent):
        services.change_status(agent, report.pk, Status.NEEDS_MORE_INFO)
        assert services.add_note(agent, report.pk, NOTE).ok
        assert services.add_reply(agent, report.pk, REPLY).ok
        assert InternalNote.objects.get().actor_kind == Actor.AGENT
        assert ResearcherReply.objects.get().actor_kind == Actor.AGENT

    @pytest.mark.parametrize("status", [s for s in Status.values if s != Status.NEEDS_MORE_INFO])
    def test_the_agent_writes_to_the_researcher_only_to_ask_for_more_information(self, status, report, agent):
        """Report text can steer the agent, and the researcher is outside the workspace."""
        SecurityReport.objects.filter(pk=report.pk).update(status=status)
        assert services.add_reply(agent, report.pk, REPLY).status_code == 409
        assert not ResearcherReply.objects.exists()

    def test_a_person_writes_to_the_researcher_in_any_state(self, report, person):
        SecurityReport.objects.filter(pk=report.pk).update(status=Status.RESOLVED)
        assert services.add_reply(person, report.pk, REPLY).ok

    def test_an_operator_writes_neither(self, report, member_of):
        operator = member_of("operator")
        assert services.add_note(operator, report.pk, NOTE).status_code == 403
        assert services.add_reply(operator, report.pk, REPLY).status_code == 403

    def test_writing_notes_does_not_grant_writing_to_the_researcher(self, report, sample_user):
        notes_only = request_for(sample_user, ["security_report:read", "security_report:note"], token=True)
        assert services.add_note(notes_only, report.pk, NOTE).ok
        assert services.add_reply(notes_only, report.pk, REPLY).status_code == 403

    def test_writing_to_the_researcher_does_not_grant_writing_notes(self, report, sample_user):
        replies_only = request_for(sample_user, ["security_report:read", "security_report:reply"], token=True)
        assert services.add_reply(replies_only, report.pk, REPLY).ok
        assert services.add_note(replies_only, report.pk, NOTE).status_code == 403

    def test_nobody_outside_the_team_can_tell_the_report_exists(self, report, member_of):
        guest = member_of("guest")
        assert services.add_note(guest, report.pk, NOTE).status_code == 404
        assert services.add_reply(guest, report.pk, REPLY).status_code == 404

    @pytest.mark.parametrize("body", ["", "   "])
    def test_an_empty_message_is_refused(self, body, report, person):
        assert services.add_note(person, report.pk, body).status_code == 400
        assert services.add_reply(person, report.pk, body).status_code == 400

    @pytest.mark.parametrize("bad", ["a\x00b", "a\ud800b"])
    def test_text_the_database_cannot_keep_is_refused_not_a_server_error(self, bad, report, person):
        assert services.add_note(person, report.pk, bad).status_code == 400
        assert services.add_reply(person, report.pk, bad).status_code == 400

    def test_a_message_past_the_limit_is_refused(self, report, person):
        too_long = "x" * (services.MAX_TEXT + 1)
        assert services.add_note(person, report.pk, too_long).status_code == 400
        assert services.add_reply(person, report.pk, too_long).status_code == 400
        assert services.add_note(person, report.pk, "x" * services.MAX_TEXT).ok


class TestResearcherReplies:
    def test_an_answer_sends_the_report_back_for_review(self, report_and_token, agent):
        report, token = report_and_token
        services.change_status(agent, report.pk, Status.NEEDS_MORE_INFO)
        assert services.researcher_reply(token, "Here is the request").ok
        report.refresh_from_db()
        assert report.status == Status.PENDING_REVIEW
        reply = ResearcherReply.objects.get(report=report)
        assert (reply.actor_kind, reply.author) == (Actor.RESEARCHER, None)
        assert report.events.filter(actor_kind=Actor.RESEARCHER, payload__to=Status.PENDING_REVIEW).exists()

    def test_a_reply_otherwise_leaves_the_state_alone(self, report_and_token):
        report, token = report_and_token
        assert services.researcher_reply(token, "One more detail").ok
        report.refresh_from_db()
        assert report.status == Status.NEW

    def test_a_closed_report_takes_no_more_replies(self, report_and_token, agent):
        report, token = report_and_token
        services.change_status(agent, report.pk, Status.SPAM)
        assert services.researcher_reply(token, "Please reconsider").status_code == 409
        assert not ResearcherReply.objects.exists()

    def test_the_researcher_sees_both_sides_in_order(self, report_and_token, person):
        report, token = report_and_token
        services.add_reply(person, report.pk, REPLY)
        services.researcher_reply(token, "Here it is")
        view = services.researcher_view(token).value
        assert [(m.from_researcher, m.body) for m in view.replies] == [(False, REPLY), (True, "Here it is")]

    def test_a_wrong_link_replies_to_nothing(self, report):
        assert services.researcher_reply("not-the-token", "hello").status_code == 404
        assert not ResearcherReply.objects.exists()

    def test_an_empty_reply_is_refused(self, report_and_token):
        assert services.researcher_reply(report_and_token[1], "  ").status_code == 400

    def test_a_report_takes_a_bounded_number_of_replies_from_its_researcher(self, report_and_token, person):
        report, token = report_and_token
        ResearcherReply.objects.bulk_create(
            ResearcherReply(report=report, actor_kind=Actor.RESEARCHER, body="more")
            for _ in range(services.MAX_RESEARCHER_REPLIES)
        )

        assert services.researcher_reply(token, "one more").status_code == 429
        assert report.researcher_replies.count() == services.MAX_RESEARCHER_REPLIES
        # The team can still write.
        assert services.add_reply(person, report.pk, REPLY).ok

    @pytest.mark.parametrize("bad", ["a\x00b", "a\ud800b"])
    def test_a_reply_the_database_cannot_keep_is_refused_not_a_server_error(self, bad, report_and_token):
        assert services.researcher_reply(report_and_token[1], bad).status_code == 400
        assert not ResearcherReply.objects.exists()


def test_deleting_a_person_keeps_what_they_wrote(report: SecurityReport, member_of):
    writer = member_of("admin")
    assert services.add_note(writer, report.pk, NOTE).ok
    assert services.propose_closure(writer, report.pk, Status.INFORMATIVE).ok
    writer.user.delete()
    assert InternalNote.objects.get(report=report).author_id is None
    assert report.events.filter(kind="closure_proposed", actor__isnull=True).exists()


@pytest.mark.parametrize("model", [InternalNote, ResearcherReply])
def test_a_message_cannot_be_edited_or_deleted(model, report: SecurityReport):
    message = model.objects.create(report=report, actor_kind=Actor.PERSON, body="first")
    message.body = "second"
    with pytest.raises(ValidationError):
        message.save()
    with pytest.raises(ValidationError):
        message.delete()
    with pytest.raises(ValidationError):
        model.objects.filter(pk=message.pk).update(body="second")
    with pytest.raises(ValidationError):
        model.objects.filter(pk=message.pk).delete()
