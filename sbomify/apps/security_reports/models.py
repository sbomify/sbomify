"""Bug bounty reports: what a researcher sent a workspace, and what became of it.

A report has ten states. ``MOVES`` lists every move between them and who may
make it: the workspace's AI agent alone, only a person, the researcher, or
sbomify itself on a schedule.
Anything not listed is refused. The history is append-only, and the two
threads, internal notes and replies to the researcher, are separate tables so
that no query for one can return the other.
"""

from __future__ import annotations

from typing import Any

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import models
from django.db.models import Q
from django.utils.text import capfirst

from sbomify.apps.core.append_only import AppendOnlyQuerySet
from sbomify.apps.core.utils import generate_id
from sbomify.apps.security_advisories.models import Severity


class Status(models.TextChoices):
    NEW = "new", "New"
    PENDING_REVIEW = "pending_review", "Pending review"
    NEEDS_MORE_INFO = "needs_more_info", "Needs more info"
    TRIAGED = "triaged", "Triaged"
    RETESTING = "retesting", "Retesting"
    RESOLVED = "resolved", "Resolved"
    DUPLICATE = "duplicate", "Duplicate"
    INFORMATIVE = "informative", "Informative"
    NOT_APPLICABLE = "not_applicable", "Not applicable"
    SPAM = "spam", "Spam"


class Actor(models.TextChoices):
    PERSON = "person", "Person"
    # An AI agent token acting for a person. ``actor`` is that person.
    AGENT = "agent", "Agent"
    RESEARCHER = "researcher", "Researcher"
    # sbomify itself, on a schedule: closing a report whose question went unanswered.
    SYSTEM = "system", "sbomify"


# The longest a workspace may keep its closed reports, in years.
MAX_RETENTION_YEARS = 30

OPEN = frozenset({Status.NEW, Status.PENDING_REVIEW, Status.NEEDS_MORE_INFO, Status.TRIAGED, Status.RETESTING})

# Closures the agent may only propose; a person confirms them.
PROPOSABLE = frozenset({Status.DUPLICATE, Status.INFORMATIVE, Status.NOT_APPLICABLE})
# A proposal only comes before a person accepts the report. After that, a person decides alone.
PROPOSE_FROM = frozenset({Status.NEW, Status.PENDING_REVIEW, Status.NEEDS_MORE_INFO})

_S = Status
# The agent may make these alone, and so may any person who may decide.
_AGENT_ALONE = frozenset({Actor.AGENT, Actor.PERSON})
_PERSON = frozenset({Actor.PERSON})
# A researcher withdrawing closes the report as not applicable, and answering
# a question sends it back for review.
_PERSON_OR_RESEARCHER = frozenset({Actor.PERSON, Actor.RESEARCHER})
# sbomify closes a report whose researcher leaves the team's question unanswered.
_PERSON_RESEARCHER_OR_SYSTEM = _PERSON_OR_RESEARCHER | {Actor.SYSTEM}

MOVES: dict[tuple[str, str], frozenset[str]] = {
    (_S.NEW, _S.PENDING_REVIEW): _AGENT_ALONE,
    (_S.NEW, _S.NEEDS_MORE_INFO): _AGENT_ALONE,
    (_S.NEW, _S.SPAM): _AGENT_ALONE,
    (_S.NEW, _S.TRIAGED): _PERSON,
    (_S.NEW, _S.DUPLICATE): _PERSON,
    (_S.NEW, _S.INFORMATIVE): _PERSON,
    (_S.NEW, _S.NOT_APPLICABLE): _PERSON_OR_RESEARCHER,
    (_S.PENDING_REVIEW, _S.NEEDS_MORE_INFO): _AGENT_ALONE,
    (_S.PENDING_REVIEW, _S.SPAM): _AGENT_ALONE,
    (_S.PENDING_REVIEW, _S.TRIAGED): _PERSON,
    (_S.PENDING_REVIEW, _S.DUPLICATE): _PERSON,
    (_S.PENDING_REVIEW, _S.INFORMATIVE): _PERSON,
    (_S.PENDING_REVIEW, _S.NOT_APPLICABLE): _PERSON_OR_RESEARCHER,
    # The researcher answering sends it back for review.
    (_S.NEEDS_MORE_INFO, _S.PENDING_REVIEW): _PERSON_OR_RESEARCHER,
    (_S.NEEDS_MORE_INFO, _S.SPAM): _AGENT_ALONE,
    (_S.NEEDS_MORE_INFO, _S.TRIAGED): _PERSON,
    (_S.NEEDS_MORE_INFO, _S.DUPLICATE): _PERSON,
    (_S.NEEDS_MORE_INFO, _S.INFORMATIVE): _PERSON,
    (_S.NEEDS_MORE_INFO, _S.NOT_APPLICABLE): _PERSON_RESEARCHER_OR_SYSTEM,
    (_S.TRIAGED, _S.RETESTING): _PERSON,
    (_S.TRIAGED, _S.RESOLVED): _PERSON,
    (_S.TRIAGED, _S.DUPLICATE): _PERSON,
    (_S.TRIAGED, _S.INFORMATIVE): _PERSON,
    (_S.TRIAGED, _S.NOT_APPLICABLE): _PERSON,
    (_S.RETESTING, _S.TRIAGED): _PERSON,
    (_S.RETESTING, _S.RESOLVED): _PERSON,
    # Reopening a closure, the agent's spam included, is one move.
    (_S.DUPLICATE, _S.PENDING_REVIEW): _PERSON,
    (_S.INFORMATIVE, _S.PENDING_REVIEW): _PERSON,
    (_S.NOT_APPLICABLE, _S.PENDING_REVIEW): _PERSON,
    (_S.SPAM, _S.PENDING_REVIEW): _PERSON,
}


class Researcher(models.Model):
    """A researcher as one workspace knows them, by this row's id rather than a name.

    Identity is per workspace and never linked across workspaces. It is the
    email address, or the PGP key once the bounty phase checks signatures: a
    fingerprint is only ever set from a verified signature, so it cannot be
    claimed by someone else. The address is where the researcher is reached.
    """

    class Meta:
        db_table = "security_researchers"
        constraints = [
            models.UniqueConstraint(
                fields=["team", "email"], condition=Q(pgp_fingerprint=""), name="security_researcher_email_identity"
            ),
            models.UniqueConstraint(
                fields=["team", "pgp_fingerprint"],
                condition=~Q(pgp_fingerprint=""),
                name="security_researcher_key_identity",
            ),
        ]

    id = models.CharField(max_length=20, primary_key=True, default=generate_id, editable=False)
    team = models.ForeignKey(
        "teams.Workspace", on_delete=models.CASCADE, related_name="security_researchers", db_column="workspace_id"
    )
    email = models.EmailField()
    pgp_fingerprint = models.CharField(max_length=64, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)


class SecurityReport(models.Model):
    """One vulnerability report. Its text is the researcher's and is shown only as plain text.

    The researcher follows it through a private link. Only the SHA-256 of that
    link's token is stored, so the database alone cannot open it.
    """

    class Meta:
        db_table = "security_reports"
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["team", "status"], name="security_report_queue_idx")]
        constraints = [
            models.CheckConstraint(condition=Q(status__in=Status.values), name="security_report_status_is_known"),
            models.CheckConstraint(
                condition=Q(suggested_severity_confidence__lte=100), name="security_report_confidence_is_percent"
            ),
        ]

    id = models.CharField(max_length=20, primary_key=True, default=generate_id, editable=False)
    team = models.ForeignKey(
        "teams.Workspace", on_delete=models.CASCADE, related_name="security_reports", db_column="workspace_id"
    )
    researcher = models.ForeignKey(Researcher, on_delete=models.CASCADE, related_name="reports")
    title = models.CharField(max_length=200)
    details = models.TextField()
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.NEW)
    suggested_severity = models.CharField(max_length=10, choices=Severity.choices, blank=True, default="")
    suggested_severity_confidence = models.PositiveSmallIntegerField(null=True, blank=True)
    severity = models.CharField(max_length=10, choices=Severity.choices, blank=True, default="")
    # A closure the agent proposed, waiting for a person to confirm it.
    proposed_status = models.CharField(
        max_length=20, choices=[(s.value, s.label) for s in Status if s in PROPOSABLE], blank=True, default=""
    )
    # Set while the report is a duplicate, or while a duplicate is proposed.
    duplicate_of = models.ForeignKey(
        "self", on_delete=models.SET_NULL, null=True, blank=True, related_name="duplicates"
    )
    # A question an AI agent drafted for the researcher. It reaches them only once a person sends it.
    proposed_question = models.TextField(blank=True, default="")
    # Who on the team is working on it: someone who could triage it when it was assigned.
    assignee = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )
    token_hash = models.CharField(max_length=64, unique=True, editable=False)
    # The name the researcher asked to be credited by, if the report becomes an advisory. Blank: no credit.
    credit_name = models.CharField(max_length=100, blank=True, default="")
    # The draft advisory the team made from this report.
    advisory = models.ForeignKey(
        "security_advisories.SecurityAdvisory",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="security_reports",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)


class _AppendOnly(models.Model):
    objects = AppendOnlyQuerySet.as_manager()

    class Meta:
        abstract = True

    def save(self, *args: Any, **kwargs: Any) -> None:
        if not self._state.adding:
            raise ValidationError(f"{capfirst(self._meta.verbose_name_plural)} are append-only.")
        super().save(*args, **kwargs)

    def delete(self, *args: Any, **kwargs: Any) -> Any:
        raise ValidationError(f"{capfirst(self._meta.verbose_name_plural)} are append-only.")


class SecurityReportEvent(_AppendOnly):
    """The report's history: who moved it, and what they set. Never any message text."""

    class Kind(models.TextChoices):
        SUBMITTED = "submitted", "Submitted"
        STATUS_CHANGED = "status_changed", "Status changed"
        CLOSURE_PROPOSED = "closure_proposed", "Closure proposed"
        CLOSURE_REJECTED = "closure_rejected", "Closure rejected"
        SEVERITY_SUGGESTED = "severity_suggested", "Severity suggested"
        SEVERITY_SET = "severity_set", "Severity set"
        ASSIGNED = "assigned", "Assigned"
        QUESTION_PROPOSED = "question_proposed", "Question drafted"
        QUESTION_SENT = "question_sent", "Question sent"
        QUESTION_DISCARDED = "question_discarded", "Question discarded"
        # The researcher was emailed a new private link, and the one before it stopped working.
        LINK_SENT = "link_sent", "Sent the researcher a new link"
        ADVISORY_CREATED = "advisory_created", "Created a draft advisory"

    class Meta:
        db_table = "security_report_events"
        ordering = ["created_at"]

    id = models.CharField(max_length=20, primary_key=True, default=generate_id, editable=False)
    report = models.ForeignKey(SecurityReport, on_delete=models.CASCADE, related_name="events")
    kind = models.CharField(max_length=30, choices=Kind.choices)
    actor_kind = models.CharField(max_length=20, choices=Actor.choices)
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )
    payload = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)


class _Message(_AppendOnly):
    id = models.CharField(max_length=20, primary_key=True, default=generate_id, editable=False)
    actor_kind = models.CharField(max_length=20, choices=Actor.choices)
    # None for the researcher, who has no account.
    author = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )
    body = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        abstract = True
        ordering = ["created_at"]


class InternalNote(_Message):
    """The team's thread about a report. Never shown to the researcher."""

    report = models.ForeignKey(SecurityReport, on_delete=models.CASCADE, related_name="internal_notes")

    class Meta(_Message.Meta):
        db_table = "security_report_notes"


class ResearcherReply(_Message):
    """The thread with the researcher: what the team wrote to them, and what they wrote back."""

    report = models.ForeignKey(SecurityReport, on_delete=models.CASCADE, related_name="researcher_replies")

    class Meta(_Message.Meta):
        db_table = "security_report_replies"
        verbose_name_plural = "researcher replies"


class BugBountyProgram(models.Model):
    """A workspace's program switch. No row is the same as switched off."""

    class Meta:
        db_table = "security_report_programs"
        constraints = [
            models.CheckConstraint(
                condition=Q(retention_years__gte=1, retention_years__lte=MAX_RETENTION_YEARS),
                name="bug_bounty_retention_in_bounds",
            )
        ]

    team = models.OneToOneField(
        "teams.Workspace",
        on_delete=models.CASCADE,
        primary_key=True,
        related_name="bug_bounty_program",
        db_column="workspace_id",
    )
    enabled = models.BooleanField(default=False)
    # Confirmed reports in any 24 hours. Unconfirmed submissions have their own ceiling.
    daily_cap = models.PositiveSmallIntegerField(default=50)
    # Years a closed report is kept before it is deleted. Ten matches the CRA.
    retention_years = models.PositiveSmallIntegerField(default=10)
    updated_at = models.DateTimeField(auto_now=True)


class PendingReport(models.Model):
    """A submission whose email address is not confirmed yet.

    It becomes a report only when the researcher confirms, so an unconfirmed
    submission never reaches the team, the queue or the audit log. Like the
    report's link, the confirmation link is stored only as a SHA-256.
    """

    class Meta:
        db_table = "security_report_pending"
        indexes = [models.Index(fields=["team", "created_at"], name="security_report_pending_idx")]

    id = models.CharField(max_length=20, primary_key=True, default=generate_id, editable=False)
    team = models.ForeignKey(
        "teams.Workspace", on_delete=models.CASCADE, related_name="pending_security_reports", db_column="workspace_id"
    )
    email = models.EmailField()
    title = models.CharField(max_length=200)
    details = models.TextField()
    credit_name = models.CharField(max_length=100, blank=True, default="")
    token_hash = models.CharField(max_length=64, unique=True, editable=False)
    expires_at = models.DateTimeField()
    created_at = models.DateTimeField(auto_now_add=True)


class SavedReportFilter(models.Model):
    """A queue filter one person saved under a name, for themselves in one workspace."""

    class Meta:
        db_table = "security_report_filters"
        ordering = ["name"]
        constraints = [
            models.UniqueConstraint(fields=["team", "user", "name"], name="security_report_filter_name_is_unique")
        ]

    id = models.CharField(max_length=20, primary_key=True, default=generate_id, editable=False)
    team = models.ForeignKey(
        "teams.Workspace", on_delete=models.CASCADE, related_name="security_report_filters", db_column="workspace_id"
    )
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="+")
    name = models.CharField(max_length=60)
    # The filter as a query string, the same one the queue's URL carries.
    query = models.CharField(max_length=500, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
