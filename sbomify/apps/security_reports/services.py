"""Bug bounty reports: filing one, moving it, and the two threads around it.

People and the workspace's AI agent act through a request, checked with
``can``, and with ``person_can`` for what only a person does. The researcher
has no account and acts through the private link's token.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from django.core.exceptions import ValidationError
from django.core.validators import validate_email
from django.db import models, transaction
from django.db.models import Exists, OuterRef, Q, Subquery
from django.db.models.functions import Greatest
from django.utils import timezone

from sbomify.apps.audit.recorder import record
from sbomify.apps.audit.signals import record_update
from sbomify.apps.billing.config import is_billing_enabled
from sbomify.apps.billing.models import BillingPlan
from sbomify.apps.core.authz import MANAGE, can, credential_channel, person_can
from sbomify.apps.core.services.results import ServiceResult
from sbomify.apps.core.services.review_queue import locked
from sbomify.apps.security_advisories.models import Severity
from sbomify.apps.security_advisories.services.advisories import create_advisory
from sbomify.apps.teams.models import Member
from sbomify.logging import getLogger

from . import notify
from .models import (
    MOVES,
    OPEN,
    PROPOSABLE,
    PROPOSE_FROM,
    Actor,
    BugBountyProgram,
    InternalNote,
    PendingReport,
    Researcher,
    ResearcherReply,
    SecurityReport,
    SecurityReportEvent,
    Status,
)
from .queue import AUTO_CLOSE_AFTER, NO_REPLY, unanswered, waiting_count

logger = getLogger(__name__)

_Kind = SecurityReportEvent.Kind
_FINGERPRINT = re.compile(r"[0-9A-F]{40}|[0-9A-F]{64}")
# Control characters, the direction marks, overrides and isolates that turn text around, and the
# invisible spaces and separators. Joiners stay: some scripts and names need them.
_HIDDEN = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200b\u200e\u200f\u2028-\u202e\u2060-\u2069\ufeff]")
_TITLE_MAX = SecurityReport._meta.get_field("title").max_length or 200
_CREDIT_MAX = SecurityReport._meta.get_field("credit_name").max_length or 100
# A person accepted the report, so it may become an advisory.
ADVISORY_FROM = frozenset({Status.TRIAGED, Status.RETESTING, Status.RESOLVED})
# PostgreSQL text holds no null character, and UTF-8 encodes no lone surrogate, which JSON can carry.
_UNSTORABLE = re.compile(r"[\x00\ud800-\udfff]")
# The longest report or message anyone may send, in characters.
MAX_TEXT = 20_000
# The most messages a researcher may write on one report, so one link cannot fill the database or the assignee's inbox.
MAX_RESEARCHER_REPLIES = 200
_ID = re.compile(r"[A-Za-z0-9]{1,20}")
RETENTION_YEARS = BugBountyProgram._meta.get_field("retention_years").default
# How long auto-close keeps retrying the email that tells a researcher why their report closed.
RESEND_FOR = timedelta(days=3)
# Unicode's default ignorable code points, and other characters that draw nothing: the blank
# Braille pattern, the Egyptian blanks, the Khitan filler and the null notehead.
_DRAWS_NOTHING = (
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x2800, 0x2800),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x13441, 0x13442),
    (0x16FE4, 0x16FE4),
    (0x1BCA0, 0x1BCA3),
    (0x1D159, 0x1D159),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
)


@dataclass(frozen=True)
class ResearcherMessage:
    from_researcher: bool
    body: str
    sent_at: datetime


@dataclass(frozen=True)
class ResearcherView:
    """What the researcher's private page may show.

    Plain values, not the report row, so a template given this has no path to
    the internal notes.
    """

    title: str
    details: str
    status: str
    submitted_at: datetime
    replies: tuple[ResearcherMessage, ...]
    # Whether the researcher may still write, and still withdraw.
    open: bool
    withdrawable: bool


def bug_bounty_available(workspace: Any) -> bool:
    """Business and above, or any workspace when billing is off, as on self-hosted installs."""
    if not is_billing_enabled():
        return True
    return (workspace.billing_plan or "").strip().lower() in BillingPlan.BUG_BOUNTY_PLAN_KEYS


def researcher_for(workspace: Any, email: str, *, pgp_fingerprint: str = "") -> Researcher:
    """The workspace's researcher behind ``email``, or behind a PGP key.

    Pass a fingerprint only from a verified signature. Anyone can type someone
    else's, and taking over their identity would take over their history.
    """
    email = email.strip().lower()
    fingerprint = "".join(pgp_fingerprint.split()).upper()
    if not fingerprint:
        return Researcher.objects.get_or_create(team=workspace, email=email, pgp_fingerprint="")[0]
    if not _FINGERPRINT.fullmatch(fingerprint):
        raise ValidationError("A PGP fingerprint is 40 or 64 hexadecimal characters.")
    return Researcher.objects.get_or_create(team=workspace, pgp_fingerprint=fingerprint, defaults={"email": email})[0]


def check_report_fields(*, title: str, details: str, email: str, credit_name: str = "") -> str | None:
    """What is wrong with a report's fields, or ``None``."""
    if not (title.strip() and details.strip() and email.strip()):
        return "A report needs a title, details and an email address."
    if _unstorable(title, details, email, credit_name):
        return "Remove the null or invalid characters from the report."
    if len(title.strip()) > _TITLE_MAX:
        return f"Keep the title under {_TITLE_MAX} characters."
    if len(credit_name.strip()) > _CREDIT_MAX:
        return f"Keep the name to credit under {_CREDIT_MAX} characters."
    # The title and the name are published as typed if the report becomes an
    # advisory, on the Trust Center and in CSAF.
    if _HIDDEN.search(title.strip()):
        return "Use only letters, numbers, spaces and punctuation in the title."
    if _HIDDEN.search(credit_name):
        return "Use only letters, numbers, spaces and punctuation in the name to credit."
    try:
        validate_email(email.strip())
    except ValidationError:
        return "Enter a valid email address."
    return None


def submit_report(
    workspace: Any, *, email: str, title: str, details: str, credit_name: str = ""
) -> ServiceResult[tuple[SecurityReport, str]]:
    """File a report. Returns it with its link token, the one time the token exists in clear.

    ``credit_name`` is who to credit if the report becomes an advisory; blank means no credit.
    """
    if not bug_bounty_available(workspace):
        return ServiceResult.failure("This workspace's plan does not include a bug bounty program.", 403)
    if (problem := check_report_fields(title=title, details=details, email=email, credit_name=credit_name)) is not None:
        return ServiceResult.failure(problem, 400)
    title = title.strip()

    token = secrets.token_urlsafe(32)
    with transaction.atomic():
        report = SecurityReport.objects.create(
            team=workspace,
            researcher=researcher_for(workspace, email),
            title=title,
            details=details,
            credit_name=credit_name.strip(),
            token_hash=_hash(token),
        )
        _event(report, _Kind.SUBMITTED, Actor.RESEARCHER)
        _announce(report)
        notify.notify_new_report(report)
    return ServiceResult.success((report, token))


def change_status(
    request: Any, report_id: str, to: str, *, duplicate_of: str | None = None
) -> ServiceResult[SecurityReport]:
    """Move a report as a person or as the workspace's agent.

    A move the agent may make alone needs ``security_report:triage``; any other
    needs a person with ``security_report:decide``. Confirming the agent's
    duplicate proposal reuses the report it named.
    """
    if to not in Status.values:
        return ServiceResult.failure("Choose a known state.", 400)
    with transaction.atomic():
        report = _locked(request, report_id)
        if report is None:
            return _not_found()
        allowed = MOVES.get((report.status, to), frozenset())
        # Report text can steer the agent, so it never overrules a person who reopened the report.
        if to == Status.SPAM and _reopened(report):
            allowed -= {Actor.AGENT}
        if Actor.AGENT in allowed:
            permitted = bool(can(request, "security_report:triage", report))
        elif Actor.PERSON in allowed:
            permitted = person_can(request, "security_report:decide", report)
        else:
            return _cannot_move(report.status, to)
        if not permitted:
            return ServiceResult.failure("You cannot make this change to the report.", 403)

        original = None
        if to == Status.DUPLICATE:
            original = _original(report, duplicate_of or report.duplicate_of_id)
            if original is None:
                return _needs_original()
        _move(report, to, _actor_kind(request), request.user, duplicate_of=original)
    return ServiceResult.success(report)


def propose_closure(
    request: Any, report_id: str, to: str, *, duplicate_of: str | None = None
) -> ServiceResult[SecurityReport]:
    """Propose closing as duplicate, informative or not applicable, for a person to confirm."""
    if to not in PROPOSABLE:
        return ServiceResult.failure("Only a duplicate, informative or not applicable closure can be proposed.", 400)
    with transaction.atomic():
        report = _locked(request, report_id)
        if report is None:
            return _not_found()
        if not can(request, "security_report:triage", report):
            return ServiceResult.failure("You cannot triage this report.", 403)
        if report.status not in PROPOSE_FROM or Actor.PERSON not in MOVES.get((report.status, to), frozenset()):
            return _cannot_move(report.status, to)
        original = None
        if to == Status.DUPLICATE:
            original = _original(report, duplicate_of)
            if original is None:
                return _needs_original()

        report.proposed_status = to
        report.duplicate_of = original
        report.save(update_fields=["proposed_status", "duplicate_of", "updated_at"])
        payload: dict[str, Any] = {"to": to}
        if original is not None:
            payload["duplicate_of"] = original.pk
        _event(report, _Kind.CLOSURE_PROPOSED, _actor_kind(request), request.user, payload)
        _announce(report)
    return ServiceResult.success(report)


def confirm_proposal(
    request: Any, report_id: str, *, seen: tuple[str, str | None] | None = None
) -> ServiceResult[SecurityReport]:
    """Make the closure that was proposed. The move is checked exactly as if it were made by hand.

    ``seen`` is the proposal the person read, as its status and the report a
    duplicate repeats. If the proposal changed since, nothing is closed.
    """
    with transaction.atomic():
        report = _locked(request, report_id)
        if report is None:
            return _not_found()
        if not report.proposed_status:
            return _no_proposal()
        if seen is not None and seen != (report.proposed_status, report.duplicate_of_id):
            return ServiceResult.failure("The proposed closure changed. Read the report again.", 409)
        return change_status(request, report_id, report.proposed_status)


def reject_proposal(request: Any, report_id: str) -> ServiceResult[SecurityReport]:
    """Drop a proposed closure. The report stays where it is. Only a person does this."""
    with transaction.atomic():
        report = _locked(request, report_id)
        if report is None:
            return _not_found()
        if not person_can(request, "security_report:decide", report):
            return ServiceResult.failure("Only a person can reject a proposed closure.", 403)
        if not report.proposed_status:
            return _no_proposal()
        rejected = report.proposed_status
        report.proposed_status = ""
        report.duplicate_of = None
        report.save(update_fields=["proposed_status", "duplicate_of", "updated_at"])
        _event(report, _Kind.CLOSURE_REJECTED, Actor.PERSON, request.user, {"to": rejected})
        _announce(report)
    return ServiceResult.success(report)


def suggest_severity(request: Any, report_id: str, severity: str, *, confidence: int) -> ServiceResult[SecurityReport]:
    """Suggest a severity, with how sure of it the suggester is, from 0 to 100."""
    if severity not in Severity.values or not 0 <= confidence <= 100:
        return ServiceResult.failure("Choose a known severity and a confidence from 0 to 100.", 400)
    with transaction.atomic():
        report = _locked(request, report_id)
        if report is None:
            return _not_found()
        if not can(request, "security_report:triage", report):
            return ServiceResult.failure("You cannot triage this report.", 403)
        report.suggested_severity = severity
        report.suggested_severity_confidence = confidence
        report.save(update_fields=["suggested_severity", "suggested_severity_confidence", "updated_at"])
        _event(
            report,
            _Kind.SEVERITY_SUGGESTED,
            _actor_kind(request),
            request.user,
            {"severity": severity, "confidence": confidence},
        )
        _announce(report)
    return ServiceResult.success(report)


def set_severity(request: Any, report_id: str, severity: str) -> ServiceResult[SecurityReport]:
    """Set the final severity. Only a person does this."""
    if severity not in Severity.values:
        return ServiceResult.failure("Choose a known severity.", 400)
    with transaction.atomic():
        report = _locked(request, report_id)
        if report is None:
            return _not_found()
        if not person_can(request, "security_report:decide", report):
            return ServiceResult.failure("Only a person can set the final severity.", 403)
        report.severity = severity
        report.save(update_fields=["severity", "updated_at"])
        _event(report, _Kind.SEVERITY_SET, Actor.PERSON, request.user, {"severity": severity})
        _announce(report)
    return ServiceResult.success(report)


def create_advisory_from_report(request: Any, report_id: str) -> ServiceResult[str]:
    """Make a draft advisory from an accepted report and link the two. Returns the advisory's id.

    Only a person who manages the workspace's advisories does this. The draft
    takes the report's title and final severity. Its description stays empty
    for the team to write, so nothing else the researcher wrote is published by
    one click. The researcher is credited only if they asked to be.
    """
    with transaction.atomic():
        report = _locked(request, report_id)
        if report is None:
            return _not_found()
        if not (
            person_can(request, "security_report:decide", report) and person_can(request, "advisory:manage", report)
        ):
            return ServiceResult.failure("Only an owner or admin can create an advisory from a report.", 403)
        if report.advisory_id:
            return ServiceResult.failure("This report already has an advisory.", 409)
        if report.status not in ADVISORY_FROM:
            return ServiceResult.failure("Triage the report before creating an advisory from it.", 409)
        credit = report.credit_name
        created = create_advisory(
            report.team,
            request.user,
            title=report.title,
            severity=report.severity,
            acknowledgments=(
                [{"name": credit, "organization": "", "summary": "Reported this vulnerability", "urls": []}]
                if credit
                else []
            ),
        )
        if not created.ok or created.value is None:
            transaction.set_rollback(True)
            return ServiceResult.failure(created.error or "The advisory was not created.", created.status_code)
        report.advisory_id = created.value
        report.save(update_fields=["advisory", "updated_at"])
        _event(report, _Kind.ADVISORY_CREATED, Actor.PERSON, request.user, {"advisory_id": created.value})
        _announce(report)
    return ServiceResult.success(created.value)


def assignees(team_id: int) -> models.QuerySet[Member]:
    """The workspace's people a report can be assigned to: those who may triage it."""
    return Member.objects.filter(team_id=team_id, role__in=MANAGE, user__is_active=True).select_related("user")


def assign(request: Any, report_id: str, user_id: int | None) -> ServiceResult[SecurityReport]:
    """Give the report to someone who may triage it, or to nobody. Only a person does this."""
    with transaction.atomic():
        report = _locked(request, report_id)
        if report is None:
            return _not_found()
        if not person_can(request, "security_report:triage", report):
            return ServiceResult.failure("Only a person who can triage reports can assign them.", 403)
        if user_id is not None and not assignees(report.team_id).filter(user_id=user_id).exists():
            return ServiceResult.failure("Assign the report to someone in this workspace who can triage it.", 400)
        if report.assignee_id == user_id:
            return ServiceResult.success(report)
        report.assignee_id = user_id
        report.save(update_fields=["assignee", "updated_at"])
        _event(report, _Kind.ASSIGNED, Actor.PERSON, request.user, {"assignee_id": user_id})
        _announce(report)
        notify.notify_assigned(report, request.user)
    return ServiceResult.success(report)


def add_note(request: Any, report_id: str, body: str) -> ServiceResult[InternalNote]:
    """Write in the team's internal thread."""
    return _post(request, report_id, body, InternalNote, "security_report:note")


def add_reply(request: Any, report_id: str, body: str) -> ServiceResult[ResearcherReply]:
    """Write to the researcher."""
    return _post(request, report_id, body, ResearcherReply, "security_report:reply")


def ask_researcher(request: Any, report_id: str, body: str) -> ServiceResult[ResearcherReply | None]:
    """Ask the researcher for more information: the question and the move to needs more info.

    Both happen or neither does. A report already waiting on the researcher gets only the question.

    The workspace's AI agent only drafts its question. Report text can steer
    the agent, and what reaches the researcher leaves the workspace, so the
    draft waits on the report for a person to send or discard. The value is
    then None.
    """
    if _actor_kind(request) == Actor.AGENT:
        return _propose_question(request, report_id, body)
    with transaction.atomic():
        report = _locked(request, report_id)
        if report is None:
            return _not_found()
        if report.status != Status.NEEDS_MORE_INFO:
            moved = change_status(request, report_id, Status.NEEDS_MORE_INFO)
            if not moved.ok:
                return ServiceResult.failure(moved.error or "The report was not moved.", moved.status_code)
        asked = _post(request, report_id, body, ResearcherReply, "security_report:reply")
        if not asked.ok:
            transaction.set_rollback(True)
    return asked


def send_question(request: Any, report_id: str, *, seen: str) -> ServiceResult[ResearcherReply | None]:
    """Send the agent's drafted question to the researcher, as the person who read it. Only a person does this.

    ``seen`` is the question as the person read it. If the draft changed since, nothing is sent.
    """
    with transaction.atomic():
        report = _locked(request, report_id)
        if report is None:
            return _not_found()
        if not person_can(request, "security_report:decide", report):
            return ServiceResult.failure("Only a person can send the agent's question.", 403)
        if not report.proposed_question:
            return _no_question()
        if _lines(seen) != _lines(report.proposed_question):
            return ServiceResult.failure("The question changed. Read it again.", 409)
        question = report.proposed_question
        report.proposed_question = ""
        report.save(update_fields=["proposed_question", "updated_at"])
        asked = ask_researcher(request, report_id, question)
        if not asked.ok:
            transaction.set_rollback(True)
            return asked
        _event(report, _Kind.QUESTION_SENT, Actor.PERSON, request.user, {"drafted_by": Actor.AGENT})
    return asked


def discard_question(request: Any, report_id: str) -> ServiceResult[SecurityReport]:
    """Drop the agent's drafted question. Nothing reaches the researcher. Only a person does this."""
    with transaction.atomic():
        report = _locked(request, report_id)
        if report is None:
            return _not_found()
        if not person_can(request, "security_report:decide", report):
            return ServiceResult.failure("Only a person can discard the agent's question.", 403)
        if not report.proposed_question:
            return _no_question()
        report.proposed_question = ""
        report.save(update_fields=["proposed_question", "updated_at"])
        _event(report, _Kind.QUESTION_DISCARDED, Actor.PERSON, request.user)
        _announce(report)
    return ServiceResult.success(report)


def withdraw(token: str) -> ServiceResult[SecurityReport]:
    """The researcher takes their report back. Possible until it is triaged."""
    with transaction.atomic():
        report = _locked_by_token(token)
        if report is None:
            return _no_such_link()
        if Actor.RESEARCHER not in MOVES.get((report.status, Status.NOT_APPLICABLE), frozenset()):
            return ServiceResult.failure("This report can no longer be withdrawn.", 409)
        _move(report, Status.NOT_APPLICABLE, Actor.RESEARCHER, None)
    return ServiceResult.success(report)


def researcher_reply(token: str, body: str) -> ServiceResult[ResearcherReply]:
    """The researcher writes back. An answer to a question sends the report back for review."""
    if problem := _unfit(body):
        return ServiceResult.failure(problem, 400)
    with transaction.atomic():
        report = _locked_by_token(token)
        if report is None:
            return _no_such_link()
        if report.status not in OPEN:
            return ServiceResult.failure("This report is closed.", 409)
        if report.researcher_replies.filter(actor_kind=Actor.RESEARCHER).count() >= MAX_RESEARCHER_REPLIES:
            return ServiceResult.failure("This report cannot take more messages.", 429)
        reply = ResearcherReply.objects.create(report=report, actor_kind=Actor.RESEARCHER, body=body)
        if Actor.RESEARCHER in MOVES.get((report.status, Status.PENDING_REVIEW), frozenset()):
            _move(report, Status.PENDING_REVIEW, Actor.RESEARCHER, None)
        else:
            _announce(report)
            notify.notify_researcher_replied(report)
    return ServiceResult.success(reply)


def close_silent_reports(now: datetime | None = None) -> int:
    """Close each report whose researcher left the team's latest question unanswered for 30 days.

    sbomify closes it as not applicable, and the researcher hears of it as of
    any move. A report with a closure waiting for a person is left for them.
    One report failing does not stop the rest. Returns how many closed.

    First it retries the email for what earlier runs closed in the last few
    days. The email covers only what the researcher has not heard of, so one
    that went out is never sent twice.
    """
    now = now or timezone.now()
    retry = SecurityReportEvent.objects.filter(
        kind=_Kind.STATUS_CHANGED, actor_kind=Actor.SYSTEM, created_at__gte=now - RESEND_FOR, created_at__lt=now
    ).values("report_id")
    for closed_report in SecurityReport.objects.filter(pk__in=retry):
        notify.notify_researcher(closed_report, Actor.SYSTEM, None)

    # A closure or a question waiting for a person leaves the report for them.
    silent = unanswered(SecurityReport.objects.all(), now - AUTO_CLOSE_AFTER).filter(
        proposed_status="", proposed_question=""
    )
    closed = 0
    for report_id in list(silent.values_list("pk", flat=True)):
        try:
            with transaction.atomic():
                report = locked(SecurityReport.objects.all(), report_id)
                # Every reply and move locks the report, so asking again under the lock sees the last word.
                if (
                    report is None
                    or Actor.SYSTEM not in MOVES.get((report.status, Status.NOT_APPLICABLE), frozenset())
                    or not silent.filter(pk=report_id).exists()
                ):
                    continue
                before = {
                    "status": report.status,
                    "proposed_status": report.proposed_status,
                    "duplicate_of_id": report.duplicate_of_id,
                }
                why = {"reason": NO_REPLY, "after_days": AUTO_CLOSE_AFTER.days}
                _move(report, Status.NOT_APPLICABLE, Actor.SYSTEM, None, why=why)
                # No request runs this, so the audit signals skip it: record it as sbomify's own change.
                record_update(report, before, system={"reason": NO_REPLY})
            closed += 1
        except Exception:
            logger.exception("Could not close bug bounty report %s", report_id)
    return closed


def delete_expired(now: datetime | None = None) -> int:
    """Delete each closed report kept past its workspace's retention period, with everything about it.

    The period runs from the last change to the report: the move that closed
    it, or any note, reply or edit since. Its history and both threads go with
    it, and so does its researcher once they have no report left. An advisory
    made from it stays: that is its own record. Unconfirmed submissions whose
    link has expired go too. One workspace failing does not stop the rest.
    Returns how many reports were deleted.
    """
    now = now or timezone.now()
    years = dict(BugBountyProgram.objects.values_list("team_id", "retention_years"))
    closed = SecurityReport.objects.exclude(status__in=OPEN)
    deleted = 0
    for team_id, workspace_key in closed.order_by("team_id").values_list("team_id", "team__key").distinct():
        cutoff = _years_before(now, years.get(team_id, RETENTION_YEARS))
        try:
            deleted += _delete_expired_in(team_id, workspace_key, cutoff)
        except Exception:
            logger.exception("Could not delete expired bug bounty reports in workspace %s", team_id)
    try:
        _delete_researchers_left_without_reports(now)
    except Exception:
        logger.exception("Could not delete bug bounty researchers left without reports")
    PendingReport.objects.filter(expires_at__lte=now).delete()
    return deleted


def _delete_expired_in(team_id: int, workspace_key: str | None, cutoff: datetime) -> int:
    def latest(model: Any) -> Subquery:
        return Subquery(model.objects.filter(report=OuterRef("pk")).order_by("-created_at").values("created_at")[:1])

    with transaction.atomic():
        # Locked, so a report reopened meanwhile drops out rather than going.
        expired = list(
            SecurityReport.objects.filter(team_id=team_id)
            .exclude(status__in=OPEN)
            .annotate(changed_at=Greatest(latest(SecurityReportEvent), latest(InternalNote), latest(ResearcherReply)))
            .filter(changed_at__lt=cutoff)
            # An open report may still be closed as a duplicate of it.
            .exclude(duplicates__status__in=OPEN)
            .select_for_update(of=("self",))
            .values_list("pk", flat=True)
        )
        if not expired:
            return 0
        SecurityReport.objects.filter(pk__in=expired).delete()
        record("security_report.retention_deleted", workspace=team_id, metadata={"count": len(expired)}, system=True)
        _announce_workspace(workspace_key, team_id)
    return len(expired)


def _delete_researchers_left_without_reports(now: datetime) -> None:
    """Delete each researcher with no report left and no submission that could still file one.

    Only retention leaves a researcher without a report, since a report and
    its researcher are created together. One kept for a submission is
    deleted by a later run, once it is filed or its link expires.
    """
    confirmable = PendingReport.objects.filter(team_id=OuterRef("team_id"), email=OuterRef("email"), expires_at__gt=now)
    left = Researcher.objects.filter(reports__isnull=True).exclude(Q(pgp_fingerprint="") & Exists(confirmable))
    with transaction.atomic():
        # Locked first, then asked again: a report filed for one of them
        # meanwhile commits before the second look, so it keeps them.
        locked_ids = list(left.select_for_update(of=("self",)).values_list("pk", flat=True))
        left.filter(pk__in=locked_ids).delete()


def researcher_view(token: str) -> ServiceResult[ResearcherView]:
    """The report as its researcher sees it, through their private link."""
    report = SecurityReport.objects.filter(token_hash=_hash(token)).first()
    if report is None:
        return _no_such_link()
    replies = tuple(
        ResearcherMessage(message.actor_kind == Actor.RESEARCHER, message.body, message.created_at)
        for message in report.researcher_replies.order_by("created_at")
    )
    return ServiceResult.success(
        ResearcherView(
            report.title,
            report.details,
            report.get_status_display(),
            report.created_at,
            replies,
            open=report.status in OPEN,
            withdrawable=Actor.RESEARCHER in MOVES.get((report.status, Status.NOT_APPLICABLE), frozenset()),
        )
    )


def rotate_link(report: SecurityReport, actor_kind: str, actor: Any, payload: dict[str, Any]) -> str:
    """Give the report a new private link, for an email to carry. The one before it stops working.

    Only the token's hash is stored, so an email can only carry a link by
    minting it. Call it with the report locked.
    """
    token = secrets.token_urlsafe(32)
    report.token_hash = _hash(token)
    report.save(update_fields=["token_hash"])
    _event(report, _Kind.LINK_SENT, actor_kind, actor, payload)
    return token


def _years_before(moment: datetime, years: int) -> datetime:
    try:
        return moment.replace(year=moment.year - years)
    except ValueError:  # 29 February, and that year has none
        return moment.replace(year=moment.year - years, day=28)


def _unstorable(*texts: str) -> bool:
    return any(_UNSTORABLE.search(text) for text in texts)


def _unfit(body: str) -> str | None:
    """Why a message cannot be kept, or None."""
    if not body.strip():
        return "A message needs some text."
    if len(body) > MAX_TEXT:
        return f"Keep a message under {MAX_TEXT:,} characters."
    if _unstorable(body):
        return "Remove the null or invalid characters from the message."
    return None


def _reopened(report: SecurityReport) -> bool:
    """Has a person reopened this report from a closure?"""
    return report.events.filter(
        kind=_Kind.STATUS_CHANGED,
        actor_kind=Actor.PERSON,
        payload__to=Status.PENDING_REVIEW,
        payload__from__in=[status for status in Status.values if status not in OPEN],
    ).exists()


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _actor_kind(request: Any) -> str:
    return Actor.AGENT if credential_channel(request) == "agent" else Actor.PERSON


def _locked(request: Any, report_id: str) -> SecurityReport | None:
    """The report, locked, if ``request`` may read it. Otherwise None, so its existence never shows."""
    report = locked(SecurityReport.objects.all(), report_id)
    if report is None or not can(request, "security_report:read", report):
        return None
    return report


def _locked_by_token(token: str) -> SecurityReport | None:
    return SecurityReport.objects.select_for_update().filter(token_hash=_hash(token)).first()


def _original(report: SecurityReport, original_id: str | None) -> SecurityReport | None:
    """The report a duplicate repeats: same workspace, and not a duplicate itself, so links never loop."""
    if not original_id or original_id == report.pk or not _ID.fullmatch(original_id):
        return None
    return (
        SecurityReport.objects.filter(pk=original_id, team_id=report.team_id).exclude(status=Status.DUPLICATE).first()
    )


def _move(
    report: SecurityReport,
    to: str,
    actor_kind: str,
    actor: Any,
    *,
    duplicate_of: Any = None,
    why: dict[str, Any] | None = None,
) -> None:
    previous = report.status
    report.status = to
    report.proposed_status = ""
    report.duplicate_of = duplicate_of
    if not _askable(to):
        report.proposed_question = ""
    report.save(update_fields=["status", "proposed_status", "duplicate_of", "proposed_question", "updated_at"])
    payload: dict[str, Any] = {"from": previous, "to": to}
    if duplicate_of is not None:
        payload["duplicate_of"] = duplicate_of.pk
    payload.update(why or {})
    _event(report, _Kind.STATUS_CHANGED, actor_kind, actor, payload)
    _announce(report)
    notify.notify_status_changed(report, actor_kind, actor)
    # A move to needs more info means nothing to the researcher until the
    # question arrives, and that email carries the new state too.
    if actor_kind != Actor.RESEARCHER and to != Status.NEEDS_MORE_INFO:
        notify.notify_researcher(report, actor_kind, actor)


def _announce(report: SecurityReport) -> None:
    _announce_workspace(report.team.key, report.team_id)


def _announce_workspace(workspace_key: str | None, team_id: int) -> None:
    """Tell the workspace's open queue and report pages that its reports changed, once that is committed.

    Every member connected to the workspace receives it, so it carries only the
    waiting count; each page re-reads what its viewer may see.
    """
    if not workspace_key:
        return

    def send() -> None:
        from sbomify.apps.core.utils import broadcast_to_workspace

        broadcast_to_workspace(workspace_key, "security_report_updated", {"waiting": waiting_count(team_id)})

    transaction.on_commit(send)


def _event(
    report: SecurityReport, kind: str, actor_kind: str, actor: Any = None, payload: dict[str, Any] | None = None
) -> None:
    SecurityReportEvent.objects.create(
        report=report, kind=kind, actor_kind=actor_kind, actor=actor, payload=payload or {}
    )


def _post(request: Any, report_id: str, body: str, model: Any, action: str) -> ServiceResult[Any]:
    if problem := _unfit(body):
        return ServiceResult.failure(problem, 400)
    actor_kind = _actor_kind(request)
    with transaction.atomic():
        report = _locked(request, report_id)
        if report is None:
            return _not_found()
        if not can(request, action, report):
            return ServiceResult.failure("You cannot write in this thread.", 403)
        # Report text can steer an agent, and the researcher is outside the
        # workspace, so the agent never writes to them: a person sends its questions.
        if model is ResearcherReply and actor_kind == Actor.AGENT:
            return ServiceResult.failure("An agent's question waits for a person to send it. Use ask_researcher.", 403)
        message = model.objects.create(report=report, actor_kind=actor_kind, author=request.user, body=body)
        _announce(report)
        if model is ResearcherReply:
            notify.notify_researcher(report, actor_kind, request.user)
    return ServiceResult.success(message)


def _propose_question(request: Any, report_id: str, body: str) -> ServiceResult[ResearcherReply | None]:
    """Keep the agent's question on the report for a person, one at a time."""
    body = _tidy(body)
    if problem := _unfit(body):
        return ServiceResult.failure(problem, 400)
    # The person who sends it must be able to read every character of it.
    if (hidden := _unseen(body)) is not None:
        return ServiceResult.failure(
            f"Use only characters a reader can see in the question. U+{ord(hidden):04X} is not one.", 400
        )
    with transaction.atomic():
        report = _locked(request, report_id)
        if report is None:
            return _not_found()
        if not can(request, "security_report:reply", report):
            return ServiceResult.failure("You cannot write in this thread.", 403)
        if not _askable(report.status):
            return _cannot_move(report.status, Status.NEEDS_MORE_INFO)
        if report.proposed_question == body:
            return ServiceResult.success(None)
        # A new draft would change the one a person may be reading, just before they send it.
        if report.proposed_question:
            return ServiceResult.failure("A question already waits for a person to send or discard.", 409)
        report.proposed_question = body
        report.save(update_fields=["proposed_question", "updated_at"])
        # The text stays off the history: the history is shown to everyone who reads the report.
        _event(report, _Kind.QUESTION_PROPOSED, Actor.AGENT, request.user)
        _announce(report)
    return ServiceResult.success(None)


def _unseen(text: str) -> str | None:
    """The first character in ``text`` other than plain spaces, line breaks and characters that draw something.

    Letters, marks, numbers, punctuation and symbols pass, except the default
    ignorable code points (zero-width and direction characters, fillers,
    variation selectors, invisible tags) and the blank Braille pattern.
    """
    for char in text:
        if char in " \n":
            continue
        code = ord(char)
        if unicodedata.category(char)[0] not in "LMNPS" or any(low <= code <= high for low, high in _DRAWS_NOTHING):
            return char
    return None


def _tidy(text: str) -> str:
    """One plain space for each run of spaces and tabs, no blank at a line's ends, at most one empty line in a row."""
    plain = "".join(" " if unicodedata.category(char) == "Zs" else char for char in _lines(text))
    lines = (re.sub(r"[ \t]+", " ", line).strip(" ") for line in plain.split("\n"))
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip("\n")


def _askable(status: str) -> bool:
    """Can a person ask the researcher from ``status``, so the report waits on them?"""
    return status == Status.NEEDS_MORE_INFO or Actor.PERSON in MOVES.get((status, Status.NEEDS_MORE_INFO), frozenset())


def _lines(text: str) -> str:
    """``text`` with its line endings made one kind, as a browser sends any kind back as CRLF."""
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _no_question() -> ServiceResult[Any]:
    return ServiceResult.failure("No question is waiting to be sent.", 409)


def _not_found() -> ServiceResult[Any]:
    return ServiceResult.failure("Report not found.", 404)


def _no_proposal() -> ServiceResult[Any]:
    return ServiceResult.failure("No closure is waiting for a decision.", 409)


def _no_such_link() -> ServiceResult[Any]:
    return ServiceResult.failure("This link does not open a report.", 404)


def _cannot_move(start: str, to: str) -> ServiceResult[Any]:
    return ServiceResult.failure(f"A report cannot move from {Status(start).label} to {Status(to).label}.", 409)


def _needs_original() -> ServiceResult[Any]:
    return ServiceResult.failure("Name the earlier report in this workspace that this one repeats.", 400)
