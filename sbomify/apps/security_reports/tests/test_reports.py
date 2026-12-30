"""A report, the researcher behind it, the link they follow it by, its history and its audit trail."""

from __future__ import annotations

import hashlib
import json

import pytest
from django.core.exceptions import ValidationError

from sbomify.apps.audit.context import AuditContext, audit_context
from sbomify.apps.audit.models import AuditEvent
from sbomify.apps.security_reports import services
from sbomify.apps.security_reports.models import (
    Actor,
    InternalNote,
    Researcher,
    ResearcherReply,
    SecurityReport,
    SecurityReportEvent,
    Status,
)

from .conftest import request_for, submit

pytestmark = pytest.mark.django_db

FINGERPRINT = "0123 4567 89ab cdef 0123  4567 89AB CDEF 0123 4567"


class TestResearcherIdentity:
    def test_the_same_address_is_the_same_researcher(self, workspace):
        first = submit(workspace, email="Finder@Example.com")
        second = submit(workspace, email=" finder@example.com ")
        assert first.researcher_id == second.researcher_id

    def test_a_researcher_is_never_linked_across_workspaces(self, workspace, team_with_enterprise_plan):
        here = submit(workspace, email="finder@example.com")
        there = submit(team_with_enterprise_plan, email="finder@example.com")
        assert here.researcher_id != there.researcher_id

    def test_a_key_is_one_researcher_whatever_address_they_write_from(self, workspace):
        first = services.researcher_for(workspace, "one@example.com", pgp_fingerprint=FINGERPRINT)
        second = services.researcher_for(workspace, "two@example.com", pgp_fingerprint=FINGERPRINT.replace(" ", ""))
        assert first.pk == second.pk
        assert first.pgp_fingerprint == "0123456789ABCDEF0123456789ABCDEF01234567"

    def test_an_address_and_a_key_are_different_researchers(self, workspace):
        by_address = services.researcher_for(workspace, "one@example.com")
        by_key = services.researcher_for(workspace, "one@example.com", pgp_fingerprint=FINGERPRINT)
        assert by_address.pk != by_key.pk

    def test_a_malformed_fingerprint_is_refused(self, workspace):
        with pytest.raises(ValidationError):
            services.researcher_for(workspace, "one@example.com", pgp_fingerprint="not a key")


class TestPrivateLink:
    def test_the_link_token_is_stored_only_as_its_hash(self, report_and_token):
        report, token = report_and_token
        assert len(token) >= 43  # 32 random bytes, base64url
        row = SecurityReport.objects.filter(pk=report.pk).values().get()
        assert row["token_hash"] == hashlib.sha256(token.encode()).hexdigest()
        assert token not in json.dumps(row, default=str)

    def test_only_the_token_opens_the_report(self, report_and_token):
        report, token = report_and_token
        assert services.researcher_view(token).ok
        for wrong in (report.token_hash, report.pk, "", token[:-1]):
            assert services.researcher_view(wrong).status_code == 404

    def test_every_report_has_its_own_link(self, workspace):
        assert submit(workspace).token_hash != submit(workspace).token_hash


class TestPlanGate:
    def test_a_workspace_below_business_takes_no_reports(self, team_with_community_plan, settings):
        settings.BILLING = True
        result = services.submit_report(team_with_community_plan, email="a@example.com", title="t", details="d")
        assert result.status_code == 403
        assert not SecurityReport.objects.exists()
        assert not Researcher.objects.exists()

    def test_business_and_enterprise_take_reports(self, workspace, team_with_enterprise_plan, settings):
        settings.BILLING = True
        assert submit(workspace)
        assert submit(team_with_enterprise_plan)

    def test_with_billing_off_every_workspace_takes_reports(self, team_with_community_plan, settings):
        settings.BILLING = False
        assert submit(team_with_community_plan)


class TestSubmission:
    @pytest.mark.parametrize("field", ["title", "details", "email"])
    def test_a_report_missing_a_field_is_refused(self, workspace, field):
        fields = {"email": "a@example.com", "title": "t", "details": "d", field: "  "}
        assert services.submit_report(workspace, **fields).status_code == 400
        assert not SecurityReport.objects.exists()

    # PostgreSQL text holds no null character, and UTF-8 has no lone surrogate, which JSON can carry.
    @pytest.mark.parametrize("bad", ["a\x00b", "a\ud800b"])
    @pytest.mark.parametrize("field", ["title", "details", "email"])
    def test_text_the_database_cannot_keep_is_refused_not_a_server_error(self, workspace, field, bad):
        fields = {"email": "a@example.com", "title": "t", "details": "d"}
        fields[field] = fields[field] + bad
        assert services.submit_report(workspace, **fields).status_code == 400
        assert not SecurityReport.objects.exists()

    def test_a_new_report_waits_for_the_agent(self, report):
        assert report.status == Status.NEW


class TestTimeline:
    def test_submitting_starts_the_timeline(self, report):
        [event] = report.events.all()
        assert event.kind == SecurityReportEvent.Kind.SUBMITTED
        assert event.actor_kind == Actor.RESEARCHER
        assert event.actor is None

    def test_an_event_cannot_be_edited_or_deleted(self, report):
        event = report.events.get()
        event.payload = {"changed": True}
        with pytest.raises(ValidationError):
            event.save()
        with pytest.raises(ValidationError):
            event.delete()
        with pytest.raises(ValidationError):
            SecurityReportEvent.objects.filter(pk=event.pk).update(payload={})
        with pytest.raises(ValidationError):
            SecurityReportEvent.objects.filter(pk=event.pk).delete()

    def test_deleting_a_report_deletes_its_history_and_both_threads(self, report):
        InternalNote.objects.create(report=report, actor_kind=Actor.PERSON, body="note")
        ResearcherReply.objects.create(report=report, actor_kind=Actor.RESEARCHER, body="reply")
        report.delete()
        assert not SecurityReportEvent.objects.exists()
        assert not InternalNote.objects.exists()
        assert not ResearcherReply.objects.exists()


class TestAudit:
    def test_changes_are_audited_without_any_researcher_or_team_text(
        self, team_with_enterprise_plan, sample_user, django_capture_on_commit_callbacks
    ):
        workspace = team_with_enterprise_plan
        person = request_for(sample_user)
        with audit_context(AuditContext(user=sample_user)), django_capture_on_commit_callbacks(execute=True):
            report = submit(workspace, email="secret-finder@example.com", title="SECRET-TITLE", details="SECRET-BODY")
            assert services.add_note(person, report.pk, "SECRET-NOTE").ok
            assert services.add_reply(person, report.pk, "SECRET-REPLY").ok
            assert services.change_status(person, report.pk, Status.TRIAGED).ok

        logged = list(AuditEvent.objects.filter(workspace_id=workspace.pk))
        assert {
            "security_researcher.created",
            "security_report.created",
            "security_report.updated",
            "security_report_note.created",
            "security_report_reply.created",
        } <= {event.action for event in logged}
        [updated] = [event for event in logged if event.action == "security_report.updated"]
        assert updated.target_label == report.pk
        assert updated.metadata["changes"]["status"] == {"from": "new", "to": "triaged"}

        text = json.dumps([[event.target_label, event.metadata] for event in logged], default=str)
        for secret in ("SECRET-TITLE", "SECRET-BODY", "SECRET-NOTE", "SECRET-REPLY", "secret-finder@example.com"):
            assert secret not in text

    def test_the_name_to_credit_is_audited_by_name_only(
        self, team_with_enterprise_plan, sample_user, django_capture_on_commit_callbacks
    ):
        workspace = team_with_enterprise_plan
        with audit_context(AuditContext(user=sample_user)), django_capture_on_commit_callbacks(execute=True):
            assert services.submit_report(
                workspace, email="finder@example.com", title="T", details="D", credit_name="SECRET-CREDIT"
            ).ok

        [created] = AuditEvent.objects.filter(workspace_id=workspace.pk, action="security_report.created")
        assert "SECRET-CREDIT" not in json.dumps([created.target_label, created.metadata], default=str)
