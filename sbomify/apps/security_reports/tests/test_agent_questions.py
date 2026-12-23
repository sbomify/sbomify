"""An AI agent's question to the researcher waits on the report until a person sends it.

Report text can steer the agent, and whatever reaches the researcher leaves the
workspace. So nothing the agent writes goes to them on its own: its question is
kept on the report, out of the researcher's sight, until a person reads it and
sends it or discards it.
"""

from __future__ import annotations

import json

import pytest
from django.core import mail
from django.test import Client
from django.urls import reverse

from sbomify.apps.audit.context import AuditContext, audit_context
from sbomify.apps.audit.models import AuditEvent
from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.security_reports import services
from sbomify.apps.security_reports.models import ResearcherReply, SecurityReport, SecurityReportEvent, Status
from sbomify.apps.security_reports.queue import waiting_count

from .conftest import api, api_token, request_for, submit

pytestmark = pytest.mark.django_db

S = Status
OTHER_REPORT = "MARKER-OTHER-REPORT unpublished SQL injection in billing"
OTHER_NOTE = "MARKER-INTERNAL-NOTE reproduced on the customer's staging"
QUESTION = "Which browser did you use?"


def fresh(report: SecurityReport) -> SecurityReport:
    return SecurityReport.objects.get(pk=report.pk)


def kinds(report: SecurityReport) -> list[str]:
    return list(report.events.order_by("created_at").values_list("kind", flat=True))


def act(client: Client, report: SecurityReport, **data: str):
    url = reverse("security_reports_triage:act", args=[report.team.key, report.pk])
    return client.post(url, data, headers={"HX-Request": "true"})


@pytest.fixture
def owner_client(workspace, sample_user):
    client = Client()
    setup_authenticated_client_session(client, workspace, sample_user)
    return client


@pytest.fixture
def drafted(report, agent):
    """The agent has asked, and its question waits for a person."""
    assert services.ask_researcher(agent, report.pk, QUESTION).ok
    return report


class TestNothingTheAgentWritesReachesTheResearcher:
    def test_its_question_waits_on_the_report(self, workspace, report_and_token, agent, person):
        report, token = report_and_token
        submit(workspace, title="Billing", details=OTHER_REPORT)
        assert services.add_note(person, report.pk, OTHER_NOTE).ok
        before = fresh(report)

        asked = services.ask_researcher(agent, report.pk, f"{OTHER_REPORT} {OTHER_NOTE}")

        assert asked.ok and asked.value is None
        report = fresh(report)
        assert report.proposed_question == f"{OTHER_REPORT} {OTHER_NOTE}"
        assert report.status == S.NEW
        assert report.token_hash == before.token_hash
        assert not ResearcherReply.objects.filter(report=report).exists()
        view = services.researcher_view(token).value
        shown = json.dumps([view.title, view.details, [m.body for m in view.replies]])
        for marker in ("MARKER-OTHER-REPORT", "MARKER-INTERNAL-NOTE"):
            assert marker not in shown
            assert not any(marker in m.body or marker in m.alternatives[0][0] for m in mail.outbox)

    def test_nor_on_the_private_page(self, live, report_and_token, agent):
        report, token = report_and_token
        assert services.ask_researcher(agent, report.pk, OTHER_REPORT).ok

        url = reverse("security_reports:report_private", kwargs={"workspace_key": live.key, "token": token})
        page = Client().get(url).content.decode()

        assert "MARKER-OTHER-REPORT" not in page

    def test_nor_through_the_api(self, workspace, report, sample_user):
        token = api_token(sample_user, workspace)

        response = api("post", f"/{report.pk}/questions", token, body={"body": OTHER_REPORT})

        assert response.status_code == 202, response.content
        shown = response.json()
        assert (shown["status"], shown["proposed_question"], shown["team_replies"]) == (S.NEW, OTHER_REPORT, [])
        assert not ResearcherReply.objects.filter(report=report).exists()

    @pytest.mark.parametrize("status", S.values)
    def test_nor_by_writing_to_them(self, status, report, agent):
        SecurityReport.objects.filter(pk=report.pk).update(status=status)

        assert services.add_reply(agent, report.pk, OTHER_REPORT).status_code == 403
        assert not ResearcherReply.objects.filter(report=report).exists()

    def test_a_second_question_waits_until_a_person_settles_the_first(self, drafted, agent, person):
        """Otherwise a new draft could replace the one a person is reading, just before they send it."""
        assert services.ask_researcher(agent, drafted.pk, "Which version?").status_code == 409
        assert fresh(drafted).proposed_question == QUESTION

        assert services.ask_researcher(agent, drafted.pk, QUESTION).ok
        assert kinds(drafted).count("question_proposed") == 1

        assert services.discard_question(person, drafted.pk).ok
        assert services.ask_researcher(agent, drafted.pk, "Which version?").ok
        assert fresh(drafted).proposed_question == "Which version?"

    def test_the_history_says_a_question_waits_and_never_what_it_says(self, drafted):
        assert kinds(drafted)[-1] == "question_proposed"
        assert QUESTION not in json.dumps(list(drafted.events.values_list("payload", flat=True)))

    def test_not_where_asking_is_no_longer_possible(self, report, agent, person):
        assert services.change_status(person, report.pk, S.TRIAGED).ok

        assert services.ask_researcher(agent, report.pk, QUESTION).status_code == 409
        assert fresh(report).proposed_question == ""

    @pytest.mark.parametrize(
        "hidden",
        [
            # Format characters, invisible tags, variation selectors, controls, private use.
            *["\u200b", "\u200d", "\u2063", "\u202e", "\u00ad", "\U000e0041", "\ufe0f", "\U000e0100", "\x07"],
            "\ue000",
            # Characters that draw nothing, and spaces other than the plain one.
            *["\u034f", "\u115f", "\u3164", "\uffa0", "\u17b4", "\u180b", "\u2800", "\u2028", "\u2029"],
            *["\U00013441", "\U00013442", "\U00016fe4", "\U0001d159"],
        ],
    )
    def test_a_question_holding_what_a_reader_cannot_see_is_refused(self, hidden, report, agent):
        """The person who sends it must be able to read all of it."""
        assert services.ask_researcher(agent, report.pk, f"Which{hidden}browser?").status_code == 400
        assert fresh(report).proposed_question == ""

    def test_the_refusal_names_the_character(self, report, agent):
        assert "U+200B" in (services.ask_researcher(agent, report.pk, "Which\u200bbrowser?").error or "")

    def test_other_spaces_become_plain_ones(self, report, agent):
        assert services.ask_researcher(agent, report.pk, "Which\u00a0browser\u202fand\u3000\u2003version?").ok

        assert fresh(report).proposed_question == "Which browser and version?"

    def test_blanks_carry_nothing_a_reader_cannot_see(self, report, agent):
        """Runs of spaces and tabs become one space, and a line ends with no blank after it."""
        messy = "  Which   browser?\t \r\n\r\n\r\n\r\nAnd\t\twhich  version?   \n  "
        assert services.ask_researcher(agent, report.pk, messy).ok

        assert fresh(report).proposed_question == "Which browser?\n\nAnd which version?"

    @pytest.mark.parametrize("text", ["Zoë Đurić", "علي", "李雷", "CVE-2026-1234 (CVSS 9.8) 🙂"])
    def test_text_in_any_script_is_taken(self, text, report, agent):
        assert services.ask_researcher(agent, report.pk, f"Is {text} right?").ok

    def test_an_unfit_question_is_refused(self, report, agent):
        for body in ("  ", "a\x00b", "x" * (services.MAX_TEXT + 1)):
            assert services.ask_researcher(agent, report.pk, body).status_code == 400
        assert fresh(report).proposed_question == ""


class TestAPersonSendsIt:
    def test_one_reply_from_the_person_and_the_move(self, drafted, person, sample_user):
        sent = services.send_question(person, drafted.pk, seen=QUESTION)

        assert sent.ok, sent.error
        report = fresh(drafted)
        assert (report.status, report.proposed_question) == (S.NEEDS_MORE_INFO, "")
        [reply] = ResearcherReply.objects.filter(report=report)
        assert (reply.body, reply.actor_kind, reply.author_id) == (QUESTION, "person", sample_user.pk)
        sent_event = report.events.get(kind="question_sent")
        assert (sent_event.actor_kind, sent_event.payload) == ("person", {"drafted_by": "agent"})

    def test_a_report_already_waiting_on_the_researcher_gets_only_the_question(self, report, agent, person):
        assert services.ask_researcher(person, report.pk, "First?").ok
        assert services.ask_researcher(agent, report.pk, QUESTION).ok

        assert services.send_question(person, report.pk, seen=QUESTION).ok

        assert report.researcher_replies.count() == 2
        assert kinds(report).count("status_changed") == 1

    def test_the_question_the_person_read_or_nothing(self, drafted, agent, person):
        assert services.discard_question(person, drafted.pk).ok
        assert services.ask_researcher(agent, drafted.pk, "Something else").ok

        refused = services.send_question(person, drafted.pk, seen=QUESTION)

        assert refused.status_code == 409
        assert fresh(drafted).proposed_question == "Something else"
        assert not ResearcherReply.objects.filter(report=drafted).exists()

    def test_line_endings_a_browser_rewrites_still_match(self, report, agent, person):
        assert services.ask_researcher(agent, report.pk, "Which browser?\nWhich version?").ok

        assert services.send_question(person, report.pk, seen="Which browser?\r\nWhich version?").ok

    def test_nothing_to_send(self, report, person):
        assert services.send_question(person, report.pk, seen=QUESTION).status_code == 409

    def test_not_by_the_agent(self, drafted, agent):
        assert services.send_question(agent, drafted.pk, seen=QUESTION).status_code == 403
        assert services.discard_question(agent, drafted.pk).status_code == 403
        assert fresh(drafted).proposed_question == QUESTION

    def test_not_by_an_operator(self, drafted, member_of):
        operator = member_of("operator")
        assert services.send_question(operator, drafted.pk, seen=QUESTION).status_code == 403
        assert services.discard_question(operator, drafted.pk).status_code == 403


class TestAPersonDiscardsIt:
    def test_nothing_is_left_behind(self, drafted, person):
        assert services.discard_question(person, drafted.pk).ok

        report = fresh(drafted)
        assert (report.status, report.proposed_question) == (S.NEW, "")
        assert not ResearcherReply.objects.filter(report=report).exists()
        assert kinds(report)[-1] == "question_discarded"

    def test_nothing_to_discard(self, report, person):
        assert services.discard_question(person, report.pk).status_code == 409


class TestItGoesWhenAskingNoLongerCan:
    @pytest.mark.parametrize("to", [S.TRIAGED, S.SPAM, S.INFORMATIVE])
    def test_a_move(self, to, drafted, person):
        assert services.change_status(person, drafted.pk, to).ok

        assert fresh(drafted).proposed_question == ""

    def test_a_withdrawal(self, report_and_token, agent):
        report, token = report_and_token
        assert services.ask_researcher(agent, report.pk, QUESTION).ok

        assert services.withdraw(token).ok

        assert fresh(report).proposed_question == ""

    def test_not_a_move_that_still_allows_asking(self, drafted, agent):
        assert services.change_status(agent, drafted.pk, S.PENDING_REVIEW).ok

        assert fresh(drafted).proposed_question == QUESTION


class TestThroughTheApi:
    def test_a_person_sends_what_they_read(self, workspace, drafted, sample_user):
        person = api_token(sample_user, workspace, scopes=None)

        response = api("post", f"/{drafted.pk}/proposed-question/send", person, body={"body": QUESTION})

        assert response.status_code == 200, response.content
        shown = response.json()
        assert (shown["status"], shown["proposed_question"]) == (S.NEEDS_MORE_INFO, "")
        assert [m["body"] for m in shown["team_replies"]] == [QUESTION]

    def test_a_changed_question_is_a_conflict(self, workspace, drafted, sample_user):
        person = api_token(sample_user, workspace, scopes=None)

        response = api("post", f"/{drafted.pk}/proposed-question/send", person, body={"body": "Not this"})

        assert response.status_code == 409

    def test_a_person_discards(self, workspace, drafted, sample_user):
        person = api_token(sample_user, workspace, scopes=None)

        response = api("post", f"/{drafted.pk}/proposed-question/discard", person)

        assert response.status_code == 200
        assert response.json()["proposed_question"] == ""

    def test_the_agent_does_neither(self, workspace, drafted, sample_user):
        agent = api_token(sample_user, workspace)

        sent = api("post", f"/{drafted.pk}/proposed-question/send", agent, body={"body": QUESTION})
        discarded = api("post", f"/{drafted.pk}/proposed-question/discard", agent)

        assert (sent.status_code, discarded.status_code) == (403, 403)
        assert fresh(drafted).proposed_question == QUESTION


class TestOnTheReportPage:
    def test_it_shows_as_plain_text_with_send_and_discard(self, workspace, report, agent, owner_client):
        payload = "<script>alert(1)</script><img src=http://example.com/x>"
        assert services.ask_researcher(agent, report.pk, payload).ok

        url = reverse("security_reports_triage:report", args=[workspace.key, report.pk])
        html = owner_client.get(url).content.decode()

        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
        assert "<script>alert(1)" not in html
        assert "<img src=http://example.com" not in html
        assert 'value="send_question"' in html
        assert 'value="discard_question"' in html
        # Its own label: the reply form below already has "Send to the researcher".
        assert html.count("Send this question") == 1

    def test_a_person_sends_it_from_the_page(self, drafted, owner_client):
        response = act(owner_client, drafted, action="send_question", question=QUESTION)

        assert response.status_code == 200
        assert fresh(drafted).status == S.NEEDS_MORE_INFO
        assert ResearcherReply.objects.filter(report=drafted).count() == 1

    def test_a_changed_question_is_not_sent_from_the_page(self, drafted, agent, person, owner_client):
        assert services.discard_question(person, drafted.pk).ok
        assert services.ask_researcher(agent, drafted.pk, "Something else").ok

        response = act(owner_client, drafted, action="send_question", question=QUESTION)

        assert json.loads(response["HX-Trigger"])["messages"][0]["type"] == "error"
        assert not ResearcherReply.objects.filter(report=drafted).exists()

    def test_a_person_discards_it_from_the_page(self, drafted, owner_client):
        act(owner_client, drafted, action="discard_question")

        assert fresh(drafted).proposed_question == ""

    def test_an_agent_token_cannot_use_the_page(self, workspace, drafted, sample_user):
        token = api_token(sample_user, workspace)
        url = reverse("security_reports_triage:act", args=[workspace.key, drafted.pk])

        Client().post(
            url, {"action": "send_question", "question": QUESTION}, HTTP_AUTHORIZATION=f"Bearer {token.encoded_token}"
        )

        assert fresh(drafted).proposed_question == QUESTION
        assert not ResearcherReply.objects.filter(report=drafted).exists()

    def test_the_queue_row_says_a_question_waits(self, workspace, drafted, owner_client):
        html = owner_client.get(reverse("security_reports_triage:queue", args=[workspace.key])).content.decode()

        assert "Question to send" in html


def test_a_waiting_question_counts_as_waiting_for_a_person(drafted, person):
    SecurityReport.objects.filter(pk=drafted.pk).update(status=S.NEEDS_MORE_INFO)

    assert waiting_count(drafted.team_id) == 1


def test_the_question_is_audited_by_name_only(
    team_with_enterprise_plan, sample_user, django_capture_on_commit_callbacks
):
    workspace = team_with_enterprise_plan
    agent = api_token(sample_user, workspace)
    with audit_context(AuditContext(user=sample_user)), django_capture_on_commit_callbacks(execute=True):
        report = submit(workspace)
        request = request_for(sample_user)
        request.access_token_record = agent  # type: ignore[attr-defined]
        assert services.ask_researcher(request, report.pk, "SECRET-QUESTION").ok

    logged = json.dumps(
        list(AuditEvent.objects.filter(workspace_id=workspace.pk).values_list("metadata", flat=True)), default=str
    )
    assert "SECRET-QUESTION" not in logged
    assert "proposed_question" in logged
    assert SecurityReportEvent.objects.filter(report=report, kind="question_proposed").exists()
