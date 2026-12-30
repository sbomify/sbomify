"""The agent API's writes: what the agent may do alone, and what it never may."""

from __future__ import annotations

import pytest
from django.test import Client

from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.security_reports import apis, services
from sbomify.apps.security_reports.models import (
    InternalNote,
    ResearcherReply,
    SecurityReport,
    SecurityReportEvent,
    Status,
)

from .conftest import api, api_token, submit

pytestmark = pytest.mark.django_db

S = Status


@pytest.fixture
def agent_token(sample_user, workspace):
    return api_token(sample_user, workspace)


@pytest.fixture
def person_token(sample_user, workspace):
    """The owner's own token, made without the agent preset."""
    return api_token(sample_user, workspace, scopes=None)


@pytest.fixture(params=["person", "agent"])
def caller(request, person_token, agent_token):
    return request.param, {"person": person_token, "agent": agent_token}[request.param]


def fresh(report: SecurityReport) -> SecurityReport:
    return SecurityReport.objects.get(pk=report.pk)


def last_event(report: SecurityReport) -> SecurityReportEvent:
    return SecurityReportEvent.objects.filter(report=report).order_by("-created_at").first()


class TestEitherMay:
    def test_a_note(self, report, caller):
        kind, credential = caller

        response = api("post", f"/{report.pk}/notes", credential, body={"body": "Reproduced on staging."})

        assert response.status_code == 200, response.content
        assert response.json()["internal_notes"] == [
            {"at": response.json()["internal_notes"][0]["at"], "body": "Reproduced on staging.", "actor_kind": kind}
        ]

    def test_a_severity_suggestion(self, report, caller):
        kind, credential = caller

        body = {"severity": "high", "confidence": 80}

        response = api("post", f"/{report.pk}/severity-suggestion", credential, body=body)

        assert response.status_code == 200, response.content
        shown = response.json()
        assert (shown["suggested_severity"], shown["suggested_severity_confidence"]) == ("high", 80)
        assert shown["severity"] == ""
        assert last_event(report).actor_kind == kind

    def test_a_closure_proposal(self, workspace, report, caller):
        _, credential = caller
        original = submit(workspace)

        response = api(
            "post",
            f"/{report.pk}/closure-proposal",
            credential,
            body={"status": "duplicate", "duplicate_of": original.pk},
        )

        assert response.status_code == 200, response.content
        assert (response.json()["proposed_status"], response.json()["duplicate_of"]) == ("duplicate", original.pk)
        assert fresh(report).status == S.NEW

    def test_closing_as_spam(self, report, caller):
        _, credential = caller

        response = api("post", f"/{report.pk}/status", credential, body={"status": "spam"})

        assert response.status_code == 200, response.content
        assert fresh(report).status == S.SPAM


class TestQuestions:
    def test_a_persons_question_moves_the_report_to_needs_more_info(self, report, person_token):
        response = api("post", f"/{report.pk}/questions", person_token, body={"body": "Which browser?"})

        assert response.status_code == 200, response.content
        body = response.json()
        assert body["status"] == S.NEEDS_MORE_INFO
        assert [(m["body"], m["actor_kind"]) for m in body["team_replies"]] == [("Which browser?", "person")]

    def test_a_second_question_while_waiting_adds_only_the_question(self, report, person_token):
        api("post", f"/{report.pk}/questions", person_token, body={"body": "Which browser?"})

        response = api("post", f"/{report.pk}/questions", person_token, body={"body": "And which version?"})

        assert response.status_code == 200, response.content
        assert len(response.json()["team_replies"]) == 2
        assert SecurityReportEvent.objects.filter(report=report, kind="status_changed").count() == 1

    def test_an_agents_question_waits_for_a_person_to_send_it(self, report, agent_token):
        response = api("post", f"/{report.pk}/questions", agent_token, body={"body": "Which browser?"})

        assert response.status_code == 202, response.content
        body = response.json()
        assert (body["status"], body["proposed_question"], body["team_replies"]) == (S.NEW, "Which browser?", [])
        assert not ResearcherReply.objects.filter(report=report).exists()


class TestQuestionsAreAllOrNothing:
    def test_a_question_that_cannot_be_sent_does_not_move_the_report(self, sample_user, workspace, report):
        # Allowed to move the report, but not to write to the researcher.
        credential = api_token(sample_user, workspace, scopes=["security_report:read", "security_report:triage"])

        response = api("post", f"/{report.pk}/questions", credential, body={"body": "Which browser?"})

        assert response.status_code == 403
        assert fresh(report).status == S.NEW
        assert not ResearcherReply.objects.filter(report=report).exists()
        assert not SecurityReportEvent.objects.filter(report=report, kind="status_changed").exists()

    def test_a_question_from_a_state_with_no_way_to_ask_sends_nothing(self, report, person_token, person):
        assert services.change_status(person, report.pk, S.TRIAGED).ok

        response = api("post", f"/{report.pk}/questions", person_token, body={"body": "Which browser?"})

        assert response.status_code == 409
        assert not ResearcherReply.objects.filter(report=report).exists()

    def test_an_empty_question_moves_nothing(self, report, agent_token):
        response = api("post", f"/{report.pk}/questions", agent_token, body={"body": "  "})

        assert response.status_code == 400
        assert fresh(report).status == S.NEW


class TestOnlyAPersonMay:
    @pytest.mark.parametrize(
        ("start", "to"),
        [
            (S.NEW, S.TRIAGED),
            (S.TRIAGED, S.RESOLVED),
            (S.NEW, S.DUPLICATE),
            (S.NEW, S.INFORMATIVE),
            (S.NEW, S.NOT_APPLICABLE),
        ],
    )
    def test_the_agent_cannot_make_a_persons_move(self, workspace, report, agent_token, person_token, start, to):
        SecurityReport.objects.filter(pk=report.pk).update(status=start)
        body = {"status": to}
        if to == S.DUPLICATE:
            body["duplicate_of"] = submit(workspace).pk

        refused = api("post", f"/{report.pk}/status", agent_token, body=body)

        assert refused.status_code == 403
        assert refused.json()["error_code"] == "FORBIDDEN"
        assert fresh(report).status == start
        assert api("post", f"/{report.pk}/status", person_token, body=body).status_code == 200
        assert fresh(report).status == to

    def test_the_final_severity(self, report, agent_token, person_token):
        assert api("put", f"/{report.pk}/severity", agent_token, body={"severity": "critical"}).status_code == 403
        assert fresh(report).severity == ""

        response = api("put", f"/{report.pk}/severity", person_token, body={"severity": "critical"})

        assert response.status_code == 200
        assert response.json()["severity"] == "critical"

    def test_the_assignee(self, sample_user, report, agent_token, person_token):
        refused = api("put", f"/{report.pk}/assignee", agent_token, body={"user_id": sample_user.pk})
        assert refused.status_code == 403
        assert fresh(report).assignee_id is None

        assigned = api("put", f"/{report.pk}/assignee", person_token, body={"user_id": sample_user.pk})
        assert assigned.json()["assignee_id"] == sample_user.pk
        unassigned = api("put", f"/{report.pk}/assignee", person_token, body={"user_id": None})
        assert unassigned.json()["assignee_id"] is None

    def test_confirming_a_proposed_closure(self, report, agent_token, person_token):
        api("post", f"/{report.pk}/closure-proposal", agent_token, body={"status": "informative"})
        seen = {"status": "informative"}

        assert api("post", f"/{report.pk}/closure-proposal/confirm", agent_token, body=seen).status_code == 403
        assert fresh(report).status == S.NEW

        confirmed = api("post", f"/{report.pk}/closure-proposal/confirm", person_token, body=seen)
        assert confirmed.status_code == 200
        assert (confirmed.json()["status"], confirmed.json()["proposed_status"]) == ("informative", "")

    def test_a_confirmation_closes_only_the_proposal_it_names(self, workspace, report, agent_token, person_token):
        api("post", f"/{report.pk}/closure-proposal", agent_token, body={"status": "informative"})
        original = submit(workspace)
        # The proposal changes after the person read it.
        body = {"status": "duplicate", "duplicate_of": original.pk}
        api("post", f"/{report.pk}/closure-proposal", agent_token, body=body)

        stale = api("post", f"/{report.pk}/closure-proposal/confirm", person_token, body={"status": "informative"})

        assert stale.status_code == 409
        assert (fresh(report).status, fresh(report).proposed_status) == (S.NEW, S.DUPLICATE)

    def test_a_confirmation_names_the_report_a_duplicate_repeats(self, workspace, report, agent_token, person_token):
        first, second = submit(workspace), submit(workspace)
        body = {"status": "duplicate", "duplicate_of": first.pk}
        api("post", f"/{report.pk}/closure-proposal", agent_token, body=body)

        wrong = {"status": "duplicate", "duplicate_of": second.pk}
        assert api("post", f"/{report.pk}/closure-proposal/confirm", person_token, body=wrong).status_code == 409
        assert fresh(report).status == S.NEW

        assert api("post", f"/{report.pk}/closure-proposal/confirm", person_token, body=body).status_code == 200
        assert (fresh(report).status, fresh(report).duplicate_of_id) == (S.DUPLICATE, first.pk)

    def test_rejecting_a_proposed_closure(self, report, agent_token, person_token):
        api("post", f"/{report.pk}/closure-proposal", agent_token, body={"status": "informative"})

        assert api("post", f"/{report.pk}/closure-proposal/reject", agent_token).status_code == 403
        assert fresh(report).proposed_status == "informative"

        rejected = api("post", f"/{report.pk}/closure-proposal/reject", person_token)
        assert rejected.status_code == 200
        assert (rejected.json()["status"], rejected.json()["proposed_status"]) == ("new", "")

    def test_the_agent_moves_to_needs_more_info_only_by_asking(self, report, agent_token, person_token):
        refused = api("post", f"/{report.pk}/status", agent_token, body={"status": "needs_more_info"})

        assert refused.status_code == 403
        assert "/questions" in refused.json()["detail"]
        assert fresh(report).status == S.NEW
        assert api("post", f"/{report.pk}/status", person_token, body={"status": "needs_more_info"}).status_code == 200

    def test_a_move_the_table_does_not_list_is_a_conflict(self, report, person_token):
        response = api("post", f"/{report.pk}/status", person_token, body={"status": "resolved"})

        assert response.status_code == 409
        assert response.json()["error_code"] == "CONFLICT"


class TestWhoMayWrite:
    WRITES = [
        ("post", "/notes", {"body": "A note"}),
        ("post", "/severity-suggestion", {"severity": "low", "confidence": 10}),
        ("post", "/questions", {"body": "A question"}),
        ("post", "/closure-proposal", {"status": "informative"}),
        ("post", "/status", {"status": "spam"}),
    ]

    @pytest.mark.parametrize(("method", "tail", "body"), WRITES)
    def test_a_read_only_token_writes_nothing(self, sample_user, workspace, report, method, tail, body):
        credential = api_token(sample_user, workspace, scopes=["security_report:read"])

        assert api(method, f"/{report.pk}{tail}", credential, body=body).status_code == 403
        assert fresh(report).status == S.NEW
        assert not InternalNote.objects.filter(report=report).exists()

    @pytest.mark.parametrize(("method", "tail", "body"), WRITES)
    def test_an_operator_writes_nothing(self, workspace, report, member_of, method, tail, body):
        operator = api_token(member_of("operator").user, workspace, scopes=None)

        assert api(method, f"/{report.pk}{tail}", operator, body=body).status_code == 403
        assert fresh(report).status == S.NEW

    def test_another_workspaces_report_is_not_found(self, report, team_with_enterprise_plan, agent_token):
        elsewhere = submit(team_with_enterprise_plan)

        response = api("post", f"/{elsewhere.pk}/status", agent_token, body={"status": "spam"})

        assert response.status_code == 404
        assert fresh(elsewhere).status == S.NEW
        assert api("post", f"/{report.pk}/status", agent_token, body={"status": "spam"}).status_code == 200

    def test_a_session_in_both_workspaces_writes_only_to_its_current_one(
        self, workspace, sample_user, team_with_enterprise_plan
    ):
        elsewhere = submit(team_with_enterprise_plan)
        client = Client()
        setup_authenticated_client_session(client, workspace, sample_user)

        here = submit(workspace)

        response = api("post", f"/{elsewhere.pk}/status", client=client, body={"status": "spam"})

        assert response.status_code == 404
        assert fresh(elsewhere).status == S.NEW
        assert api("post", f"/{here.pk}/status", client=client, body={"status": "spam"}).status_code == 200

    def test_a_duplicate_of_another_workspaces_report_is_refused(
        self, workspace, report, person_token, team_with_enterprise_plan
    ):
        elsewhere = submit(team_with_enterprise_plan)

        response = api(
            "post", f"/{report.pk}/status", person_token, body={"status": "duplicate", "duplicate_of": elsewhere.pk}
        )

        assert response.status_code == 400
        assert fresh(report).status == S.NEW


class TestBodies:
    @pytest.mark.parametrize("tail", ["/notes", "/questions"])
    def test_a_body_past_the_limit_is_refused(self, report, agent_token, tail):
        body = {"body": "x" * (services.MAX_TEXT + 1)}

        response = api("post", f"/{report.pk}{tail}", agent_token, body=body)

        assert response.status_code == 400
        assert fresh(report).status == S.NEW
        assert not InternalNote.objects.filter(report=report).exists()

    def test_a_body_at_the_limit_is_kept(self, report, agent_token):
        body = {"body": "x" * services.MAX_TEXT}

        assert api("post", f"/{report.pk}/notes", agent_token, body=body).status_code == 200

    @pytest.mark.parametrize("tail", ["/notes", "/questions"])
    def test_a_null_character_is_refused_not_a_server_error(self, report, agent_token, tail):
        response = api("post", f"/{report.pk}{tail}", agent_token, body={"body": "a\x00b"})

        assert response.status_code == 400

    @pytest.mark.parametrize("tail", ["/notes", "/questions"])
    def test_text_that_is_not_unicode_is_refused_not_a_server_error(self, report, agent_token, tail):
        response = api("post", f"/{report.pk}{tail}", agent_token, body={"body": "a\ud800b"})

        assert response.status_code == 400
        assert fresh(report).status == S.NEW

    @pytest.mark.parametrize("duplicate_of", ["\x00", "a'b", "x" * 21])
    def test_a_duplicate_of_that_is_not_an_id_is_refused(self, report, person_token, duplicate_of):
        body = {"status": "duplicate", "duplicate_of": duplicate_of}

        assert api("post", f"/{report.pk}/status", person_token, body=body).status_code == 422

    def test_an_unknown_state_is_refused(self, report, person_token):
        assert api("post", f"/{report.pk}/status", person_token, body={"status": "accepted"}).status_code == 400


class TestRateLimit:
    def test_the_301st_write_in_an_hour_is_refused(self, report, agent_token, person_token):
        for _ in range(apis.WRITES_PER_HOUR):
            assert api("post", f"/{report.pk}/notes", agent_token, body={"body": "n"}).status_code == 200

        refused = api("post", f"/{report.pk}/notes", agent_token, body={"body": "n"})

        assert refused.status_code == 429
        assert refused.json()["error_code"] == "TOO_MANY_REQUESTS"
        assert InternalNote.objects.filter(report=report).count() == apis.WRITES_PER_HOUR
        # Per token, and reads are not counted.
        assert api("get", f"/{report.pk}", agent_token).status_code == 200
        assert api("post", f"/{report.pk}/notes", person_token, body={"body": "n"}).status_code == 200

    def test_a_refused_write_counts(self, report, agent_token, monkeypatch):
        monkeypatch.setattr(apis, "WRITES_PER_HOUR", 2)
        api("put", f"/{report.pk}/severity", agent_token, body={"severity": "critical"})
        api("put", f"/{report.pk}/severity", agent_token, body={"severity": "critical"})

        assert api("post", f"/{report.pk}/notes", agent_token, body={"body": "n"}).status_code == 429

    def test_a_session_is_limited_per_person(self, workspace, sample_user, report, monkeypatch):
        monkeypatch.setattr(apis, "WRITES_PER_HOUR", 1)
        client = Client()
        setup_authenticated_client_session(client, workspace, sample_user)

        assert api("post", f"/{report.pk}/notes", client=client, body={"body": "n"}).status_code == 200
        assert api("post", f"/{report.pk}/notes", client=client, body={"body": "n"}).status_code == 429
