"""Bulk actions: each report goes through its own service, and every refusal is reported, not hidden."""

from __future__ import annotations

import pytest

from sbomify.apps.security_reports import services
from sbomify.apps.security_reports.bulk import MAX_REPORTS, BulkOutcome, bulk_act
from sbomify.apps.security_reports.models import SecurityReport, Status
from sbomify.apps.teams.models import Member

from .conftest import submit

pytestmark = pytest.mark.django_db

S = Status


def statuses(*reports: SecurityReport) -> list[str]:
    return [SecurityReport.objects.get(pk=report.pk).status for report in reports]


class TestMove:
    def test_each_report_moves_or_is_skipped_with_the_reason(self, workspace, person):
        first, second, resolved = submit(workspace), submit(workspace), submit(workspace)
        SecurityReport.objects.filter(pk=resolved.pk).update(status=S.RESOLVED)

        result = bulk_act(person, workspace, [first.pk, second.pk, resolved.pk], "move", to=S.TRIAGED)

        assert result.ok
        assert result.value.done == 2
        [(skipped_id, reason)] = result.value.skipped
        assert skipped_id == resolved.pk
        assert "cannot move from Resolved to Triaged" in reason
        assert statuses(first, second, resolved) == [S.TRIAGED, S.TRIAGED, S.RESOLVED]

    def test_an_agent_token_moves_nothing_a_person_must_decide(self, workspace, agent):
        reports = [submit(workspace) for _ in range(3)]

        result = bulk_act(agent, workspace, [report.pk for report in reports], "move", to=S.TRIAGED)

        assert result.value.done == 0
        assert result.value.skipped == [(r.pk, "You cannot make this change to the report.") for r in reports]
        assert statuses(*reports) == [S.NEW] * 3

    def test_another_workspaces_report_is_skipped_as_not_found(self, workspace, person, team_with_enterprise_plan):
        here, elsewhere = submit(workspace), submit(team_with_enterprise_plan)

        result = bulk_act(person, workspace, [here.pk, elsewhere.pk], "move", to=S.SPAM)

        assert result.value == BulkOutcome(done=1, skipped=[(elsewhere.pk, "Report not found.")])
        assert statuses(here, elsewhere) == [S.SPAM, S.NEW]

    def test_an_unknown_id_is_skipped_as_not_found(self, workspace, person):
        assert bulk_act(person, workspace, ["nosuchreport"], "move", to=S.SPAM).value == BulkOutcome(
            done=0, skipped=[("nosuchreport", "Report not found.")]
        )

    @pytest.mark.parametrize("bad_id", ["\x00", "a'b", "x" * 21, ""])
    def test_an_id_that_is_not_an_id_is_skipped_as_not_found(self, workspace, person, bad_id):
        report = submit(workspace)

        result = bulk_act(person, workspace, [report.pk, bad_id], "move", to=S.SPAM)

        assert result.value == BulkOutcome(done=1, skipped=[(bad_id, "Report not found.")])

    def test_a_repeated_id_is_acted_on_once(self, workspace, person):
        report = submit(workspace)

        assert bulk_act(person, workspace, [report.pk, report.pk], "move", to=S.SPAM).value == BulkOutcome(1, [])


class TestConfirmAndAssign:
    def test_confirm_closes_what_was_proposed_and_skips_the_rest(self, workspace, person, agent):
        proposed, plain = submit(workspace), submit(workspace)
        services.propose_closure(agent, proposed.pk, S.INFORMATIVE)

        result = bulk_act(person, workspace, [proposed.pk, plain.pk], "confirm")

        assert result.value.done == 1
        assert [skipped_id for skipped_id, _ in result.value.skipped] == [plain.pk]
        assert statuses(proposed, plain) == [S.INFORMATIVE, S.NEW]

    def test_assign(self, workspace, person, django_user_model):
        teammate = django_user_model.objects.create_user(username="bulk-mate", email="bulk-mate@example.com")
        Member.objects.create(team=workspace, user=teammate, role="member")
        reports = [submit(workspace), submit(workspace)]

        assert bulk_act(person, workspace, [r.pk for r in reports], "assign", user_id=teammate.pk).value.done == 2
        assert {SecurityReport.objects.get(pk=r.pk).assignee_id for r in reports} == {teammate.pk}

    def test_an_agent_token_assigns_nothing(self, workspace, agent, sample_user):
        report = submit(workspace)

        assert bulk_act(agent, workspace, [report.pk], "assign", user_id=sample_user.pk).value.done == 0


class TestLimits:
    def test_more_than_a_hundred_is_refused(self, workspace, person):
        report = submit(workspace)

        result = bulk_act(person, workspace, [report.pk] * (MAX_REPORTS + 1), "move", to=S.SPAM)

        assert MAX_REPORTS == 100
        assert result.status_code == 400
        assert statuses(report) == [S.NEW]

    def test_an_unknown_action_is_refused(self, workspace, person):
        assert bulk_act(person, workspace, [submit(workspace).pk], "delete").status_code == 400

    def test_nothing_selected_is_refused(self, workspace, person):
        assert bulk_act(person, workspace, [], "move", to=S.SPAM).status_code == 400
