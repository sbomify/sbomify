"""A draft advisory from an accepted report: what it copies, who may make it, and the links both ways."""

from __future__ import annotations

import json

import pytest
from django.test import Client
from django.urls import reverse

from sbomify.apps.audit.context import AuditContext, audit_context
from sbomify.apps.audit.models import AuditEvent
from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.security_advisories.models import SecurityAdvisory
from sbomify.apps.security_reports import services
from sbomify.apps.security_reports.models import SecurityReport, SecurityReportEvent, Status
from sbomify.apps.teams.models import Member

from .conftest import request_for

pytestmark = pytest.mark.django_db

S = Status
SECRET = "SECRET-DETAILS reproduce with curl"


def filed(workspace, *, credit_name: str = "", title: str = "Stored XSS in the search box") -> SecurityReport:
    result = services.submit_report(
        workspace, email="finder@example.com", title=title, details=SECRET, credit_name=credit_name
    )
    assert result.ok and result.value is not None, result.error
    return result.value[0]


def accepted(workspace, person, *, severity: str = "high", **fields: str) -> SecurityReport:
    report = filed(workspace, **fields)
    assert services.set_severity(person, report.pk, severity).ok
    assert services.change_status(person, report.pk, S.TRIAGED).ok
    report.refresh_from_db()
    return report


class TestTheDraft:
    def test_it_is_a_draft_linked_both_ways(self, workspace, person):
        report = accepted(workspace, person)

        result = services.create_advisory_from_report(person, report.pk)

        assert result.ok, result.error
        advisory = SecurityAdvisory.objects.get(pk=result.value)
        report.refresh_from_db()
        assert report.advisory_id == advisory.pk
        assert list(advisory.security_reports.all()) == [report]
        assert advisory.team_id == workspace.pk
        assert (advisory.status, advisory.visibility) == ("draft", "private")
        assert advisory.published_at is None

    def test_it_copies_the_title_and_severity_and_nothing_else(self, workspace, person):
        report = accepted(workspace, person, severity="critical")

        advisory = SecurityAdvisory.objects.get(pk=services.create_advisory_from_report(person, report.pk).value)

        assert (advisory.title, advisory.severity) == (report.title, "critical")
        assert (advisory.description, advisory.summary) == ("", "")
        everything = json.dumps(
            [
                list(SecurityAdvisory.objects.filter(pk=advisory.pk).values())[0],
                list(advisory.events.values()),
                list(advisory.vulnerabilities.values()),
            ],
            default=str,
        )
        assert SECRET not in everything
        assert "finder@example.com" not in everything

    def test_the_history_says_so(self, workspace, person):
        report = accepted(workspace, person)

        advisory_id = services.create_advisory_from_report(person, report.pk).value

        event = report.events.get(kind=SecurityReportEvent.Kind.ADVISORY_CREATED)
        assert (event.actor_kind, event.payload) == ("person", {"advisory_id": advisory_id})

    def test_renaming_the_draft_leaves_no_trace_of_the_researchers_title(self, workspace, person, sample_user):
        """The draft's vulnerability starts out named after the report, and is what the Trust Center and CSAF show."""
        from sbomify.apps.security_advisories.services.advisories import update_advisory

        report = accepted(workspace, person, title="RCE via /upload?path=../../etc, PoC inside")
        advisory_id = services.create_advisory_from_report(person, report.pk).value

        assert update_advisory(workspace, sample_user, advisory_id, title="Path traversal in uploads").ok

        advisory = SecurityAdvisory.objects.get(pk=advisory_id)
        assert [v.title for v in advisory.vulnerabilities.all()] == ["Path traversal in uploads"]

    def test_a_failed_create_changes_nothing(self, workspace, person, mocker, django_capture_on_commit_callbacks):
        from sbomify.apps.core.services.results import ServiceResult

        report = accepted(workspace, person)
        mocker.patch.object(services, "create_advisory", return_value=ServiceResult.failure("Nope.", 400))
        broadcast = mocker.patch("sbomify.apps.core.utils.broadcast_to_workspace", return_value=True)

        with django_capture_on_commit_callbacks(execute=True):
            result = services.create_advisory_from_report(person, report.pk)

        assert (result.status_code, result.error) == (400, "Nope.")
        report.refresh_from_db()
        assert report.advisory_id is None
        assert not report.events.filter(kind=SecurityReportEvent.Kind.ADVISORY_CREATED).exists()
        broadcast.assert_not_called()

    @pytest.mark.parametrize("status", [S.RETESTING, S.RESOLVED])
    def test_it_works_after_triage_too(self, status, workspace, person):
        report = accepted(workspace, person)
        assert services.change_status(person, report.pk, status).ok

        assert services.create_advisory_from_report(person, report.pk).ok

    def test_it_is_announced_after_commit(self, workspace, person, mocker, django_capture_on_commit_callbacks):
        report = accepted(workspace, person)
        broadcast = mocker.patch("sbomify.apps.core.utils.broadcast_to_workspace", return_value=True)

        with django_capture_on_commit_callbacks(execute=True):
            assert services.create_advisory_from_report(person, report.pk).ok

        assert (workspace.key, "security_report_updated", {"waiting": 0}) in [c.args for c in broadcast.call_args_list]

    def test_the_link_is_audited(self, team_with_enterprise_plan, sample_user, django_capture_on_commit_callbacks):
        # The audit log is an Enterprise feature.
        workspace, person = team_with_enterprise_plan, request_for(sample_user)
        report = accepted(workspace, person)

        with audit_context(AuditContext(user=sample_user)), django_capture_on_commit_callbacks(execute=True):
            advisory_id = services.create_advisory_from_report(person, report.pk).value

        changes = [
            e.metadata["changes"]
            for e in AuditEvent.objects.filter(workspace_id=workspace.pk, action="security_report.updated")
        ]
        assert {"advisory_id": {"from": None, "to": advisory_id}} in changes

    def test_deleting_the_advisory_frees_the_report_for_another(self, workspace, person):
        report = accepted(workspace, person)
        SecurityAdvisory.objects.filter(pk=services.create_advisory_from_report(person, report.pk).value).delete()

        report.refresh_from_db()
        assert report.advisory_id is None
        assert services.create_advisory_from_report(person, report.pk).ok


class TestCredit:
    def test_a_researcher_who_opted_in_is_credited(self, workspace, person):
        report = accepted(workspace, person, credit_name="Ada Lovelace")

        advisory = SecurityAdvisory.objects.get(pk=services.create_advisory_from_report(person, report.pk).value)

        assert advisory.acknowledgments == [
            {"name": "Ada Lovelace", "organization": "", "summary": "Reported this vulnerability", "urls": []}
        ]

    def test_nobody_is_credited_without_the_opt_in(self, workspace, person):
        report = accepted(workspace, person)

        advisory = SecurityAdvisory.objects.get(pk=services.create_advisory_from_report(person, report.pk).value)

        assert advisory.acknowledgments == []


class TestWhoMayMakeIt:
    @pytest.mark.parametrize("status", [S.NEW, S.PENDING_REVIEW, S.NEEDS_MORE_INFO, S.INFORMATIVE, S.SPAM])
    def test_not_before_a_person_accepts_the_report(self, status, workspace, person):
        report = filed(workspace)
        SecurityReport.objects.filter(pk=report.pk).update(status=status)

        result = services.create_advisory_from_report(person, report.pk)

        assert result.status_code == 409
        assert not SecurityAdvisory.objects.exists()

    def test_not_twice(self, workspace, person):
        report = accepted(workspace, person)
        assert services.create_advisory_from_report(person, report.pk).ok

        assert services.create_advisory_from_report(person, report.pk).status_code == 409
        assert SecurityAdvisory.objects.count() == 1

    def test_not_by_an_agent_token(self, workspace, person, agent):
        report = accepted(workspace, person)

        assert services.create_advisory_from_report(agent, report.pk).status_code == 403
        assert not SecurityAdvisory.objects.exists()

    @pytest.mark.parametrize("role", ["member", "operator"])
    def test_not_by_someone_who_cannot_manage_advisories(self, role, workspace, person, member_of):
        report = accepted(workspace, person)

        assert services.create_advisory_from_report(member_of(role), report.pk).status_code == 403
        assert not SecurityAdvisory.objects.exists()

    def test_an_admin_may(self, workspace, person, member_of):
        report = accepted(workspace, person)

        assert services.create_advisory_from_report(member_of("admin"), report.pk).ok

    def test_another_workspaces_report_is_not_found(self, workspace, person, team_with_enterprise_plan, sample_user):
        report = accepted(workspace, person)
        outsider = request_for(sample_user)
        Member.objects.filter(team=workspace, user=sample_user).delete()
        Member.objects.update_or_create(team=team_with_enterprise_plan, user=sample_user, defaults={"role": "owner"})

        assert services.create_advisory_from_report(outsider, report.pk).status_code == 404
        assert not SecurityAdvisory.objects.exists()


class TestTheAdvisoryPage:
    @pytest.fixture
    def client_for(self, django_user_model, workspace):
        def make(role: str) -> Client:
            user = django_user_model.objects.create_user(username=f"{role}-adv", email=f"{role}-adv@example.com")
            Member.objects.create(team=workspace, user=user, role=role)
            client = Client()
            setup_authenticated_client_session(client, workspace, user)
            return client

        return make

    def page(self, client: Client, advisory_id: str) -> str:
        response = client.get(reverse("core:security_advisory_detail", kwargs={"advisory_id": advisory_id}))
        assert response.status_code == 200
        return response.content.decode()

    @pytest.mark.parametrize("role", ["owner", "operator"])
    def test_it_links_back_to_the_report(self, role, workspace, person, client_for):
        report = accepted(workspace, person)
        advisory_id = services.create_advisory_from_report(person, report.pk).value

        html = self.page(client_for(role), advisory_id)

        assert "From a bug bounty report" in html
        assert reverse("security_reports_triage:report", args=[workspace.key, report.pk]) in html

    def test_an_advisory_made_by_hand_has_no_link(self, workspace, person, client_for):
        from sbomify.apps.security_advisories.services.advisories import create_advisory

        advisory_id = create_advisory(workspace, None, title="By hand").value

        assert "From a bug bounty report" not in self.page(client_for("owner"), advisory_id)

    def test_no_link_for_someone_who_may_not_read_reports(self, workspace, person, client_for, monkeypatch):
        from sbomify.apps.security_reports import queue

        report = accepted(workspace, person)
        advisory_id = services.create_advisory_from_report(person, report.pk).value
        real = queue.can
        monkeypatch.setattr(
            queue,
            "can",
            lambda actor, action, resource: action != "security_report:read" and real(actor, action, resource),
        )

        html = self.page(client_for("owner"), advisory_id)

        assert "From a bug bounty report" not in html
        assert report.pk not in html
