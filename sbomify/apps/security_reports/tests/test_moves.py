"""Which moves a report can make, and who may make each one.

The allowed moves are written out here rather than read back from the code
under test, so the table below is the specification.
"""

from __future__ import annotations

import itertools

import pytest

from sbomify.apps.security_reports import services
from sbomify.apps.security_reports.models import OPEN, Actor, SecurityReport, SecurityReportEvent, Status
from sbomify.apps.teams.models import Member

from .conftest import request_for, submit

pytestmark = pytest.mark.django_db

S = Status
CLOSURES_A_PERSON_CONFIRMS = (S.DUPLICATE, S.INFORMATIVE, S.NOT_APPLICABLE)
BEFORE_TRIAGED = (S.NEW, S.PENDING_REVIEW, S.NEEDS_MORE_INFO)

AGENT_MOVES = {
    (S.NEW, S.PENDING_REVIEW),
    *((start, S.NEEDS_MORE_INFO) for start in (S.NEW, S.PENDING_REVIEW)),
    *((start, S.SPAM) for start in BEFORE_TRIAGED),
}
PERSON_MOVES = AGENT_MOVES | {
    # The researcher's answer sends it back; a person can too, the agent cannot.
    (S.NEEDS_MORE_INFO, S.PENDING_REVIEW),
    *((start, S.TRIAGED) for start in BEFORE_TRIAGED),
    *((start, closure) for start in (*BEFORE_TRIAGED, S.TRIAGED) for closure in CLOSURES_A_PERSON_CONFIRMS),
    (S.TRIAGED, S.RETESTING),
    (S.TRIAGED, S.RESOLVED),
    (S.RETESTING, S.TRIAGED),
    (S.RETESTING, S.RESOLVED),
    # Reopening a closure, the agent's included, is one move.
    *((closed, S.PENDING_REVIEW) for closed in (*CLOSURES_A_PERSON_CONFIRMS, S.SPAM)),
}
EVERY_PAIR = list(itertools.product(S.values, repeat=2))


def at(report: SecurityReport, status: str) -> SecurityReport:
    SecurityReport.objects.filter(pk=report.pk).update(status=status)
    return report


def move(request, report, to, original):
    return services.change_status(request, report.pk, to, duplicate_of=original.pk if to == S.DUPLICATE else None)


def status_of(report: SecurityReport) -> str:
    return SecurityReport.objects.values_list("status", flat=True).get(pk=report.pk)


def test_ten_states_five_of_them_open():
    assert len(S.values) == 10
    assert OPEN == {S.NEW, S.PENDING_REVIEW, S.NEEDS_MORE_INFO, S.TRIAGED, S.RETESTING}


@pytest.mark.parametrize(("start", "to"), EVERY_PAIR)
def test_a_person_makes_exactly_the_allowed_moves(start, to, workspace, person):
    report, original = at(submit(workspace), start), submit(workspace)
    result = move(person, report, to, original)
    if (start, to) in PERSON_MOVES:
        assert result.ok, result.error
        assert status_of(report) == to
    else:
        assert result.status_code == 409
        assert status_of(report) == start


@pytest.mark.parametrize(("start", "to"), EVERY_PAIR)
def test_the_agent_alone_makes_only_its_own_moves(start, to, workspace, agent):
    report, original = at(submit(workspace), start), submit(workspace)
    result = move(agent, report, to, original)
    if (start, to) in AGENT_MOVES:
        assert result.ok, result.error
        assert status_of(report) == to
    else:
        assert result.status_code == (403 if (start, to) in PERSON_MOVES else 409)
        assert status_of(report) == start


@pytest.mark.parametrize("to", ["closed", "", "NEW"])
def test_an_unknown_state_is_refused(to, workspace, person):
    report = submit(workspace)
    assert services.change_status(person, report.pk, to).status_code == 400
    assert status_of(report) == S.NEW


def test_a_persons_own_token_decides(workspace, sample_user):
    full_token = request_for(sample_user, None, token=True)
    assert services.change_status(full_token, submit(workspace).pk, S.TRIAGED).ok


def test_an_operator_reads_the_queue_and_moves_nothing(workspace, member_of):
    operator = member_of("operator")
    report = submit(workspace)
    for to in (S.PENDING_REVIEW, S.SPAM, S.TRIAGED):
        assert services.change_status(operator, report.pk, to).status_code == 403
    assert status_of(report) == S.NEW


@pytest.mark.parametrize("role", ["guest", None])
def test_nobody_outside_the_team_can_tell_a_report_exists(role, workspace, member_of, django_user_model):
    if role:
        outsider = member_of(role)
    else:
        outsider = request_for(django_user_model.objects.create_user(username="stranger"))
    assert services.change_status(outsider, submit(workspace).pk, S.TRIAGED).status_code == 404
    assert services.change_status(outsider, "nosuchreport", S.TRIAGED).status_code == 404


def test_another_workspaces_owner_cannot_tell_a_report_exists(workspace, team_with_enterprise_plan, django_user_model):
    other_owner = django_user_model.objects.create_user(username="other-owner")
    Member.objects.create(team=team_with_enterprise_plan, user=other_owner, role="owner")
    assert services.change_status(request_for(other_owner), submit(workspace).pk, S.TRIAGED).status_code == 404


def test_a_token_bound_to_another_workspace_cannot_tell_a_report_exists(workspace, team_with_enterprise_plan, agent):
    agent.token_team = team_with_enterprise_plan
    assert services.change_status(agent, submit(workspace).pk, S.SPAM).status_code == 404


def test_every_move_is_on_the_timeline_with_who_made_it(workspace, person, agent, sample_user):
    report = submit(workspace)
    assert services.change_status(agent, report.pk, S.PENDING_REVIEW).ok
    assert services.change_status(person, report.pk, S.TRIAGED).ok
    moves = report.events.filter(kind=SecurityReportEvent.Kind.STATUS_CHANGED).order_by("created_at")
    assert [(event.actor_kind, event.actor_id, event.payload) for event in moves] == [
        (Actor.AGENT, sample_user.pk, {"from": "new", "to": "pending_review"}),
        (Actor.PERSON, sample_user.pk, {"from": "pending_review", "to": "triaged"}),
    ]


class TestSpamAfterAReopen:
    """Report text can steer the agent, so it cannot overrule a person who said a report is not spam."""

    def test_the_agent_cannot_close_as_spam_a_report_a_person_reopened(self, workspace, agent, person):
        report = submit(workspace)
        assert services.change_status(agent, report.pk, S.SPAM).ok
        assert services.change_status(person, report.pk, S.PENDING_REVIEW).ok

        assert services.change_status(agent, report.pk, S.SPAM).status_code == 403
        assert status_of(report) == S.PENDING_REVIEW

    def test_nor_after_the_researcher_answers_a_question_since(self, workspace, agent, person):
        report = submit(workspace)
        assert services.change_status(agent, report.pk, S.SPAM).ok
        assert services.change_status(person, report.pk, S.PENDING_REVIEW).ok
        assert services.change_status(agent, report.pk, S.NEEDS_MORE_INFO).ok

        assert services.change_status(agent, report.pk, S.SPAM).status_code == 403
        assert status_of(report) == S.NEEDS_MORE_INFO

    def test_a_person_still_can(self, workspace, agent, person):
        report = submit(workspace)
        assert services.change_status(agent, report.pk, S.SPAM).ok
        assert services.change_status(person, report.pk, S.PENDING_REVIEW).ok

        assert services.change_status(person, report.pk, S.SPAM).ok
        assert status_of(report) == S.SPAM

    @pytest.mark.parametrize("closed", CLOSURES_A_PERSON_CONFIRMS)
    def test_whatever_closure_the_person_reopened(self, closed, workspace, agent, person):
        report = at(submit(workspace), closed)
        assert services.change_status(person, report.pk, S.PENDING_REVIEW).ok

        assert services.change_status(agent, report.pk, S.SPAM).status_code == 403


class TestDuplicates:
    def test_a_duplicate_names_the_report_it_repeats(self, workspace, person):
        original, report = submit(workspace), submit(workspace)
        assert services.change_status(person, report.pk, S.DUPLICATE, duplicate_of=original.pk).ok
        report.refresh_from_db()
        assert report.duplicate_of_id == original.pk

    def test_a_duplicate_needs_the_report_it_repeats(self, workspace, person):
        assert services.change_status(person, submit(workspace).pk, S.DUPLICATE).status_code == 400

    def test_a_report_does_not_repeat_itself(self, workspace, person):
        report = submit(workspace)
        assert services.change_status(person, report.pk, S.DUPLICATE, duplicate_of=report.pk).status_code == 400

    def test_a_report_never_repeats_another_workspaces_report(self, workspace, team_with_enterprise_plan, person):
        theirs = submit(team_with_enterprise_plan)
        result = services.change_status(person, submit(workspace).pk, S.DUPLICATE, duplicate_of=theirs.pk)
        assert result.status_code == 400

    def test_a_duplicate_names_the_original_not_another_duplicate(self, workspace, person):
        original, first, second = submit(workspace), submit(workspace), submit(workspace)
        services.change_status(person, first.pk, S.DUPLICATE, duplicate_of=original.pk)
        result = services.change_status(person, second.pk, S.DUPLICATE, duplicate_of=first.pk)
        assert result.status_code == 400
        assert services.change_status(person, original.pk, S.DUPLICATE, duplicate_of=first.pk).status_code == 400

    @pytest.mark.parametrize("original_id", ["a\x00b", "a\ud800", "x" * 21, "a'b"])
    def test_an_id_that_is_not_an_id_is_refused_not_a_server_error(self, original_id, workspace, person, agent):
        report = submit(workspace)
        assert services.change_status(person, report.pk, S.DUPLICATE, duplicate_of=original_id).status_code == 400
        assert services.propose_closure(agent, report.pk, S.DUPLICATE, duplicate_of=original_id).status_code == 400
        assert status_of(report) == S.NEW

    def test_reopening_a_duplicate_drops_the_link(self, workspace, person):
        original, report = submit(workspace), submit(workspace)
        services.change_status(person, report.pk, S.DUPLICATE, duplicate_of=original.pk)
        assert services.change_status(person, report.pk, S.PENDING_REVIEW).ok
        report.refresh_from_db()
        assert report.duplicate_of_id is None


class TestProposals:
    @pytest.mark.parametrize("closure", CLOSURES_A_PERSON_CONFIRMS)
    def test_the_agent_proposes_a_closure_and_the_report_stays_open(self, closure, workspace, agent):
        report, original = at(submit(workspace), S.PENDING_REVIEW), submit(workspace)
        duplicate_of = original.pk if closure == S.DUPLICATE else None
        assert services.propose_closure(agent, report.pk, closure, duplicate_of=duplicate_of).ok
        report.refresh_from_db()
        assert report.status == S.PENDING_REVIEW
        assert report.proposed_status == closure
        assert report.events.filter(kind=SecurityReportEvent.Kind.CLOSURE_PROPOSED, actor_kind=Actor.AGENT).exists()

    def test_a_person_confirms_the_agents_duplicate(self, workspace, agent, person):
        report, original = at(submit(workspace), S.PENDING_REVIEW), submit(workspace)
        services.propose_closure(agent, report.pk, S.DUPLICATE, duplicate_of=original.pk)
        assert services.change_status(person, report.pk, S.DUPLICATE).ok
        report.refresh_from_db()
        assert (report.status, report.duplicate_of_id, report.proposed_status) == (S.DUPLICATE, original.pk, "")

    def test_the_agent_cannot_confirm_its_own_proposal(self, workspace, agent):
        report = at(submit(workspace), S.PENDING_REVIEW)
        services.propose_closure(agent, report.pk, S.INFORMATIVE)
        assert services.change_status(agent, report.pk, S.INFORMATIVE).status_code == 403

    def test_a_person_moving_on_drops_the_proposal(self, workspace, agent, person):
        report = at(submit(workspace), S.PENDING_REVIEW)
        services.propose_closure(agent, report.pk, S.INFORMATIVE)
        services.change_status(person, report.pk, S.TRIAGED)
        report.refresh_from_db()
        assert report.proposed_status == ""

    @pytest.mark.parametrize("to", [S.SPAM, S.TRIAGED, S.RESOLVED])
    def test_only_the_closures_a_person_confirms_are_proposals(self, to, workspace, agent):
        assert services.propose_closure(agent, submit(workspace).pk, to).status_code == 400

    def test_nothing_is_proposed_once_a_person_has_accepted_the_report(self, workspace, agent):
        report = at(submit(workspace), S.TRIAGED)
        assert services.propose_closure(agent, report.pk, S.INFORMATIVE).status_code == 409
        report.refresh_from_db()
        assert report.proposed_status == ""

    def test_a_proposal_must_be_a_move_a_person_could_make(self, workspace, agent):
        report = at(submit(workspace), S.RESOLVED)
        assert services.propose_closure(agent, report.pk, S.INFORMATIVE).status_code == 409

    def test_an_operator_proposes_nothing(self, workspace, member_of):
        assert services.propose_closure(member_of("operator"), submit(workspace).pk, S.INFORMATIVE).status_code == 403


class TestConfirmingAndRejecting:
    """A person answers a proposal in one step: confirm makes the proposed move, reject drops it."""

    def test_confirming_makes_the_proposed_closure(self, workspace, agent, person):
        report, original = at(submit(workspace), S.PENDING_REVIEW), submit(workspace)
        services.propose_closure(agent, report.pk, S.DUPLICATE, duplicate_of=original.pk)

        assert services.confirm_proposal(person, report.pk).ok

        report.refresh_from_db()
        assert (report.status, report.duplicate_of_id, report.proposed_status) == (S.DUPLICATE, original.pk, "")

    def test_the_agent_cannot_confirm(self, workspace, agent):
        report = submit(workspace)
        services.propose_closure(agent, report.pk, S.NOT_APPLICABLE)

        assert services.confirm_proposal(agent, report.pk).status_code == 403
        report.refresh_from_db()
        assert (report.status, report.proposed_status) == (S.NEW, S.NOT_APPLICABLE)

    def test_there_is_nothing_to_confirm_without_a_proposal(self, workspace, person):
        report = submit(workspace)

        assert services.confirm_proposal(person, report.pk).status_code == 409
        report.refresh_from_db()
        assert report.status == S.NEW

    def test_rejecting_drops_the_proposal_and_its_link_and_says_so(self, workspace, agent, person, sample_user):
        report, original = at(submit(workspace), S.PENDING_REVIEW), submit(workspace)
        services.propose_closure(agent, report.pk, S.DUPLICATE, duplicate_of=original.pk)

        assert services.reject_proposal(person, report.pk).ok

        report.refresh_from_db()
        assert (report.status, report.proposed_status, report.duplicate_of_id) == (S.PENDING_REVIEW, "", None)
        rejected = report.events.get(kind=SecurityReportEvent.Kind.CLOSURE_REJECTED)
        assert (rejected.actor_kind, rejected.actor, rejected.payload) == (
            Actor.PERSON,
            sample_user,
            {"to": "duplicate"},
        )

    def test_the_agent_cannot_reject(self, workspace, agent):
        report = submit(workspace)
        services.propose_closure(agent, report.pk, S.INFORMATIVE)

        assert services.reject_proposal(agent, report.pk).status_code == 403
        report.refresh_from_db()
        assert report.proposed_status == S.INFORMATIVE

    def test_an_operator_does_neither(self, workspace, agent, member_of):
        report = submit(workspace)
        services.propose_closure(agent, report.pk, S.INFORMATIVE)
        operator = member_of("operator")

        assert services.confirm_proposal(operator, report.pk).status_code == 403
        assert services.reject_proposal(operator, report.pk).status_code == 403

    def test_there_is_nothing_to_reject_without_a_proposal(self, workspace, person):
        assert services.reject_proposal(person, submit(workspace).pk).status_code == 409

    def test_another_workspaces_report_is_not_found(self, team_with_enterprise_plan, member_of):
        elsewhere = submit(team_with_enterprise_plan)

        assert services.confirm_proposal(member_of("member"), elsewhere.pk).status_code == 404
        assert services.reject_proposal(member_of("admin"), elsewhere.pk).status_code == 404


class TestSeverity:
    def test_the_agent_suggests_a_severity_with_its_confidence(self, workspace, agent):
        report = submit(workspace)
        assert services.suggest_severity(agent, report.pk, "high", confidence=80).ok
        report.refresh_from_db()
        assert (report.suggested_severity, report.suggested_severity_confidence, report.severity) == ("high", 80, "")
        [event] = report.events.filter(kind=SecurityReportEvent.Kind.SEVERITY_SUGGESTED)
        assert event.payload == {"severity": "high", "confidence": 80}

    def test_only_a_person_sets_the_final_severity(self, workspace, agent, person):
        report = submit(workspace)
        assert services.set_severity(agent, report.pk, "critical").status_code == 403
        assert services.set_severity(person, report.pk, "critical").ok
        report.refresh_from_db()
        assert report.severity == "critical"
        assert report.events.filter(kind=SecurityReportEvent.Kind.SEVERITY_SET, actor_kind=Actor.PERSON).exists()

    @pytest.mark.parametrize(("severity", "confidence"), [("extreme", 50), ("high", 101), ("high", -1)])
    def test_a_suggestion_is_a_known_severity_and_a_percentage(self, severity, confidence, workspace, agent):
        result = services.suggest_severity(agent, submit(workspace).pk, severity, confidence=confidence)
        assert result.status_code == 400

    def test_the_final_severity_is_a_known_one(self, workspace, person):
        assert services.set_severity(person, submit(workspace).pk, "extreme").status_code == 400

    def test_an_operator_suggests_nothing(self, workspace, member_of):
        result = services.suggest_severity(member_of("operator"), submit(workspace).pk, "low", confidence=10)
        assert result.status_code == 403


class TestWithdraw:
    @pytest.mark.parametrize("start", BEFORE_TRIAGED)
    def test_the_researcher_withdraws_before_triage(self, start, report_and_token):
        report, token = report_and_token
        at(report, start)
        assert services.withdraw(token).ok
        assert status_of(report) == S.NOT_APPLICABLE
        last = report.events.order_by("-created_at").first()
        assert (last.actor_kind, last.actor_id) == (Actor.RESEARCHER, None)

    @pytest.mark.parametrize("start", [S.TRIAGED, S.RETESTING, S.RESOLVED, S.SPAM, S.NOT_APPLICABLE])
    def test_not_once_it_is_triaged_or_closed(self, start, report_and_token):
        report, token = report_and_token
        at(report, start)
        assert services.withdraw(token).status_code == 409
        assert status_of(report) == start

    def test_a_wrong_link_withdraws_nothing(self, report):
        assert services.withdraw("not-the-token").status_code == 404
        assert status_of(report) == S.NEW
