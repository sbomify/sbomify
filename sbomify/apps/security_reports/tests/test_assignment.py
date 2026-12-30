"""Assigning a report: only to someone who can triage it, only by a person, and always on the record."""

from __future__ import annotations

import json

import pytest

from sbomify.apps.audit.context import AuditContext, audit_context
from sbomify.apps.audit.models import AuditEvent
from sbomify.apps.security_reports import services
from sbomify.apps.security_reports.models import SecurityReportEvent
from sbomify.apps.teams.models import Member

from .conftest import request_for, submit

pytestmark = pytest.mark.django_db

ASSIGNED = SecurityReportEvent.Kind.ASSIGNED


@pytest.fixture
def user_in(django_user_model):
    def make(team, role: str, name: str = "assignee", *, active: bool = True):
        user = django_user_model.objects.create_user(
            username=f"{name}-{role}", email=f"{name}-{role}@example.com", is_active=active
        )
        Member.objects.create(team=team, user=user, role=role)
        return user

    return make


class TestWhoCanBeAssigned:
    @pytest.mark.parametrize("role", ["owner", "admin", "member"])
    def test_someone_who_can_triage_is_assigned(self, report, person, workspace, user_in, role):
        user = user_in(workspace, role)

        result = services.assign(person, report.pk, user.pk)

        assert result.ok, result.error
        report.refresh_from_db()
        assert report.assignee == user

    @pytest.mark.parametrize("role", ["operator", "guest"])
    def test_someone_who_cannot_triage_is_refused(self, report, person, workspace, user_in, role):
        user = user_in(workspace, role)

        result = services.assign(person, report.pk, user.pk)

        assert result.status_code == 400
        report.refresh_from_db()
        assert report.assignee is None

    def test_someone_outside_the_workspace_is_refused(self, report, person, django_user_model):
        stranger = django_user_model.objects.create_user(username="stranger", email="stranger@example.com")

        assert services.assign(person, report.pk, stranger.pk).status_code == 400

    def test_a_member_of_another_workspace_is_refused(self, report, person, team_with_enterprise_plan, user_in):
        elsewhere = user_in(team_with_enterprise_plan, "member", "elsewhere")

        assert services.assign(person, report.pk, elsewhere.pk).status_code == 400

    def test_a_deactivated_member_is_refused(self, report, person, workspace, user_in):
        gone = user_in(workspace, "member", "gone", active=False)

        assert services.assign(person, report.pk, gone.pk).status_code == 400

    def test_an_unknown_user_is_refused(self, report, person):
        assert services.assign(person, report.pk, 2_000_000_000).status_code == 400


class TestWhoCanAssign:
    def test_an_agent_token_cannot_assign(self, report, agent, workspace, user_in):
        user = user_in(workspace, "member")

        result = services.assign(agent, report.pk, user.pk)

        assert result.status_code == 403
        report.refresh_from_db()
        assert report.assignee is None
        assert not report.events.filter(kind=ASSIGNED).exists()

    def test_an_operator_cannot_assign(self, report, member_of, workspace, user_in):
        user = user_in(workspace, "member")

        assert services.assign(member_of("operator"), report.pk, user.pk).status_code == 403

    def test_a_report_in_another_workspace_is_not_found(self, team_with_enterprise_plan, member_of, workspace, user_in):
        elsewhere = submit(team_with_enterprise_plan)
        outsider = member_of("member")

        assert services.assign(outsider, elsewhere.pk, None).status_code == 404


class TestTheRecord:
    def test_none_unassigns(self, report, person, workspace, user_in):
        services.assign(person, report.pk, user_in(workspace, "member").pk)

        assert services.assign(person, report.pk, None).ok
        report.refresh_from_db()
        assert report.assignee is None

    def test_each_change_is_an_event_with_the_id_and_no_name(self, report, person, workspace, user_in, sample_user):
        user = user_in(workspace, "member", "visible-name")

        services.assign(person, report.pk, user.pk)
        services.assign(person, report.pk, None)

        events = list(report.events.filter(kind=ASSIGNED).order_by("created_at"))
        assert [event.payload for event in events] == [{"assignee_id": user.pk}, {"assignee_id": None}]
        assert all(event.actor == sample_user for event in events)
        assert "visible-name" not in json.dumps([event.payload for event in events])

    def test_assigning_the_same_person_again_records_nothing(self, report, person, workspace, user_in):
        user = user_in(workspace, "member")
        services.assign(person, report.pk, user.pk)

        assert services.assign(person, report.pk, user.pk).ok
        assert report.events.filter(kind=ASSIGNED).count() == 1

    def test_the_audit_log_records_the_assignee_by_id(
        self, team_with_enterprise_plan, sample_user, user_in, django_capture_on_commit_callbacks
    ):
        workspace = team_with_enterprise_plan
        user = user_in(workspace, "member")
        report = submit(workspace)
        with audit_context(AuditContext(user=sample_user)), django_capture_on_commit_callbacks(execute=True):
            assert services.assign(request_for(sample_user), report.pk, user.pk).ok

        [updated] = AuditEvent.objects.filter(workspace_id=workspace.pk, action="security_report.updated")
        assert updated.metadata["changes"]["assignee_id"] == {"from": None, "to": user.pk}
