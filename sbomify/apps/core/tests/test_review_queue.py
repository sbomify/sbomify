"""The lock and the decision record every review queue shares."""

from __future__ import annotations

import pytest

from sbomify.apps.core.models import Component
from sbomify.apps.core.services.review_queue import locked, record_decision
from sbomify.apps.vulnerability_scanning.models import VexSubmission

pytestmark = pytest.mark.django_db


@pytest.fixture
def submission(sample_team) -> VexSubmission:
    component = Component.objects.create(name="queue-component", team=sample_team)
    return VexSubmission.objects.create(
        team=sample_team,
        component=component,
        kind=VexSubmission.Kind.DECISIONS,
        channel=VexSubmission.Channel.API,
        context="as sent",
        document=b"{}",
        document_format="decisions",
    )


def test_locked_returns_the_row(submission) -> None:
    assert locked(VexSubmission.objects.all(), submission.id) == submission


def test_locked_returns_none_outside_the_queryset(submission) -> None:
    assert locked(VexSubmission.objects.filter(status=VexSubmission.Status.APPROVED), submission.id) is None


def test_locked_takes_a_nullable_select_related(submission) -> None:
    # Postgres refuses FOR UPDATE on the nullable side of an outer join, so the
    # lock has to name the row itself rather than everything joined to it.
    assert locked(VexSubmission.objects.select_related("submitted_token"), submission.id) == submission


def test_record_decision_saves_the_decision(submission, sample_user) -> None:
    record_decision(submission, VexSubmission.Status.APPROVED, user=sample_user, note="Checked")

    submission.refresh_from_db()
    assert submission.status == VexSubmission.Status.APPROVED
    assert submission.decided_by == sample_user
    assert submission.decided_at is not None
    assert submission.decision_note == "Checked"


def test_record_decision_without_user_or_note_saves_only_status_and_time(submission) -> None:
    submission.context = "changed in memory only"

    record_decision(submission, VexSubmission.Status.WITHDRAWN)

    submission.refresh_from_db()
    assert submission.status == VexSubmission.Status.WITHDRAWN
    assert submission.decided_at is not None
    assert submission.decided_by is None
    assert submission.context == "as sent"


def test_record_decision_saves_the_extra_fields_named(submission, sample_user) -> None:
    submission.ignored = [{"vuln_id": "CVE-2026-1", "reason": "no purl"}]

    record_decision(submission, VexSubmission.Status.REJECTED, user=sample_user, note="", also=["ignored"])

    submission.refresh_from_db()
    assert submission.status == VexSubmission.Status.REJECTED
    assert submission.decision_note == ""
    assert submission.ignored == [{"vuln_id": "CVE-2026-1", "reason": "no purl"}]
