"""The triage queue: the workspace's reports as the team works through them.

Filters come from a URL's query string and go back into one, so a filter can
be linked and saved. Anything in the query that is not a known value is
dropped rather than refused: a stale link still opens the queue.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import Any

from django.contrib.auth import get_user_model
from django.core.paginator import Page, Paginator
from django.db.models import BooleanField, Count, Exists, ExpressionWrapper, OuterRef, Q, QuerySet, Subquery
from django.http import QueryDict

from sbomify.apps.core.authz import can
from sbomify.apps.core.services.results import ServiceResult
from sbomify.apps.security_advisories.models import Severity

from .models import OPEN, Actor, ResearcherReply, SavedReportFilter, SecurityReport, SecurityReportEvent, Status

PAGE_SIZE = 50
CLOSED = frozenset(Status) - OPEN
_ID = re.compile(r"[1-9][0-9]{0,9}")
_PAGE = re.compile(r"[1-9][0-9]{0,5}")
_Q_MAX = 200
# Saved filters one person may keep in one workspace.
MAX_SAVED_FILTERS = 20
_NAME_MAX = SavedReportFilter._meta.get_field("name").max_length or 60
_QUERY_MAX = SavedReportFilter._meta.get_field("query").max_length or 500
_Kind = SecurityReportEvent.Kind
# How long the team's question waits for the researcher before the report closes on its own.
AUTO_CLOSE_AFTER = timedelta(days=30)
# The reason an automatic closure records.
NO_REPLY = "no_reply"
_NOT_A_MEMBER: dict[str, str] = {Actor.RESEARCHER: "Researcher", Actor.SYSTEM: "sbomify"}


@dataclass(frozen=True)
class QueueFilters:
    statuses: tuple[str, ...] = ()
    severity: str = ""
    # "me", "none" or a user id.
    assignee: str = ""
    proposed: bool = False
    q: str = ""
    page: int = 1
    # The Closed tab. Without statuses, it lists every closed report, and the Open tab every open one.
    closed: bool = False

    @classmethod
    def from_query(cls, params: QueryDict) -> QueueFilters:
        closed = params.get("view") == "closed"
        tab = CLOSED if closed else OPEN
        wanted = set(params.getlist("status"))
        assignee = params.get("assignee", "")
        if assignee not in ("me", "none") and not (_ID.fullmatch(assignee) and int(assignee) < 2**31):
            assignee = ""
        severity = params.get("severity", "")
        page = params.get("page", "")
        return cls(
            statuses=tuple(status for status in Status.values if status in wanted and status in tab),
            severity=severity if severity in Severity.values else "",
            assignee=assignee,
            proposed=params.get("proposed") == "1",
            # PostgreSQL refuses a NUL in a parameter, so one left in would be a 500.
            q=params.get("q", "").replace("\x00", "").strip()[:_Q_MAX],
            page=int(page) if _PAGE.fullmatch(page) else 1,
            closed=closed,
        )

    def to_query(self) -> str:
        """The query string for these filters, leaving out every default."""
        query = QueryDict(mutable=True)
        if self.closed:
            query["view"] = "closed"
        query.setlist("status", list(self.statuses))
        for name, value in (("severity", self.severity), ("assignee", self.assignee), ("q", self.q)):
            if value:
                query[name] = value
        if self.proposed:
            query["proposed"] = "1"
        if self.page > 1:
            query["page"] = str(self.page)
        return query.urlencode()


def queue(team: Any, filters: QueueFilters, user: Any) -> Page[Any]:
    """One page of the workspace's reports, proposed closures first, then the newest."""
    statuses = filters.statuses or (CLOSED if filters.closed else OPEN)
    reports = SecurityReport.objects.filter(team=team, status__in=statuses)
    if filters.severity:
        reports = reports.filter(Q(severity=filters.severity) | Q(severity="", suggested_severity=filters.severity))
    if filters.assignee == "me":
        reports = reports.filter(assignee=user)
    elif filters.assignee == "none":
        reports = reports.filter(assignee__isnull=True)
    elif filters.assignee:
        reports = reports.filter(assignee_id=int(filters.assignee))
    if filters.proposed:
        reports = reports.exclude(proposed_status="")
    if filters.q:
        reports = reports.filter(title__icontains=filters.q)
    reports = (
        reports.select_related("assignee")
        .annotate(
            duplicate_count=Count("duplicates", filter=Q(duplicates__status=Status.DUPLICATE)),
            has_proposal=ExpressionWrapper(~Q(proposed_status=""), output_field=BooleanField()),
        )
        .order_by("-has_proposal", "-created_at", "pk")
    )
    return Paginator(reports, PAGE_SIZE).get_page(filters.page)


def changed(
    team: Any, *, statuses: Iterable[str] = (), since: datetime | None = None, limit: int = PAGE_SIZE, offset: int = 0
) -> list[SecurityReport]:
    """The workspace's reports, the most recently received or changed first."""
    reports = SecurityReport.objects.filter(team=team)
    if statuses := tuple(statuses):
        reports = reports.filter(status__in=statuses)
    if since is not None:
        reports = reports.filter(updated_at__gte=since)
    return list(reports.order_by("-updated_at", "-pk")[offset : offset + limit])


def waiting(team_id: int) -> QuerySet[SecurityReport]:
    """Reports waiting for a person: new, pending review, or with a closure to confirm or a question to send.

    So is a report in needs more info until a question since the move there
    reaches its researcher, because until then nobody else can act on it.
    """
    reports = SecurityReport.objects.filter(team_id=team_id)
    return reports.filter(
        Q(status__in=(Status.NEW, Status.PENDING_REVIEW))
        | ~Q(proposed_status="")
        | ~Q(proposed_question="")
        | (Q(status=Status.NEEDS_MORE_INFO) & ~Q(pk__in=unanswered(reports).values("pk")))
    )


def waiting_count(team_id: int) -> int:
    return waiting(team_id).count()


def save_filter(team: Any, user: Any, name: str, filters: QueueFilters) -> ServiceResult[SavedReportFilter]:
    """Keep ``filters`` under ``name`` for this person in this workspace. A name already used is replaced."""
    name = name.replace("\x00", "").strip()
    if not 0 < len(name) <= _NAME_MAX:
        return ServiceResult.failure(f"Name the filter in 1 to {_NAME_MAX} characters.", 400)
    query = replace(filters, page=1).to_query()
    if len(query) > _QUERY_MAX:
        return ServiceResult.failure("This filter is too long to save. Shorten the search.", 400)
    mine = SavedReportFilter.objects.filter(team=team, user=user)
    if not mine.filter(name=name).exists() and mine.count() >= MAX_SAVED_FILTERS:
        return ServiceResult.failure(f"You can keep {MAX_SAVED_FILTERS} saved filters. Delete one first.", 400)
    saved, _ = SavedReportFilter.objects.update_or_create(team=team, user=user, name=name, defaults={"query": query})
    return ServiceResult.success(saved)


def delete_filter(team: Any, user: Any, filter_id: str) -> ServiceResult[None]:
    """Delete one of this person's own saved filters in this workspace."""
    saved = SavedReportFilter.objects.filter(pk=filter_id, team=team, user=user).first()
    if saved is None:
        return ServiceResult.failure("Saved filter not found.", 404)
    saved.delete()
    return ServiceResult.success(None)


def filters_for(team: Any, user: Any) -> list[SavedReportFilter]:
    """This person's saved filters in this workspace, by name."""
    return list(SavedReportFilter.objects.filter(team=team, user=user).order_by("name"))


@dataclass(frozen=True)
class Entry:
    """One line of a report's history, or one message in a thread, ready to show."""

    by: str
    at: datetime
    agent: bool = False
    title: str = ""
    body: str = ""


def find_report(team: Any, report_id: str) -> SecurityReport | None:
    """The report, if it belongs to this workspace."""
    return SecurityReport.objects.filter(team=team, pk=report_id).select_related("assignee", "duplicate_of").first()


def report_for_advisory(request: Any, team: Any, advisory_id: str) -> SecurityReport | None:
    """The report an advisory was made from, if there is one and ``request`` may read it."""
    report = SecurityReport.objects.filter(team=team, advisory_id=advisory_id).first()
    return report if report is not None and can(request, "security_report:read", report) else None


def history(report: SecurityReport) -> list[Entry]:
    """What happened to the report, oldest first. Events carry ids, so names are read now."""
    events = list(report.events.select_related("actor"))
    assigned = {event.payload.get("assignee_id") for event in events if event.kind == _Kind.ASSIGNED}
    names = {user.pk: person(user) for user in get_user_model().objects.filter(pk__in=assigned - {None})}
    return [
        Entry(
            _by(event.actor_kind, event.actor),
            event.created_at,
            event.actor_kind == Actor.AGENT,
            title=_describe(event, names),
        )
        for event in events
    ]


def threads(report: SecurityReport) -> tuple[list[Entry], list[Entry]]:
    """The thread with the researcher, then the team's internal notes, each oldest first."""
    return (
        _entries(report.researcher_replies.select_related("author")),
        _entries(report.internal_notes.select_related("author")),
    )


def unanswered(reports: QuerySet[SecurityReport], asked_before: datetime | None = None) -> QuerySet[SecurityReport]:
    """The reports whose researcher has not answered the team's latest question, asked before ``asked_before``.

    A report waits on its researcher once the team writes to them after moving
    it to needs more info, and the email carrying the question went out. One
    moved there with no question since waits on the team. Every move records an
    event, so a report's latest is the move into the state it is in.
    """
    moved = (
        SecurityReportEvent.objects.filter(report=OuterRef("pk"), kind=_Kind.STATUS_CHANGED)
        .order_by("-created_at")
        .values("created_at")[:1]
    )
    asked = (
        ResearcherReply.objects.filter(report=OuterRef("pk"))
        .exclude(actor_kind=Actor.RESEARCHER)
        .order_by("-created_at")
        .values("created_at")[:1]
    )
    told = SecurityReportEvent.objects.filter(
        report=OuterRef("pk"), kind=_Kind.LINK_SENT, created_at__gte=OuterRef("asked_at")
    )
    waiting_on_them = (
        reports.filter(status=Status.NEEDS_MORE_INFO)
        .annotate(asked_at=Subquery(asked))
        .filter(Exists(told), asked_at__gte=Subquery(moved))
    )
    return waiting_on_them if asked_before is None else waiting_on_them.filter(asked_at__lt=asked_before)


def closed_by_agent(report: SecurityReport) -> bool:
    """Whether the report is closed, and the AI agent closed it."""
    last = report.events.filter(kind=_Kind.STATUS_CHANGED).order_by("-created_at").first()
    return report.status not in OPEN and last is not None and last.actor_kind == Actor.AGENT


def person(user: Any) -> str:
    if user is None:
        return "A former member"
    return str(user.get_full_name() or user.email or user.username)


def _entries(messages: Iterable[Any]) -> list[Entry]:
    return [
        Entry(
            _by(message.actor_kind, message.author),
            message.created_at,
            message.actor_kind == Actor.AGENT,
            body=message.body,
        )
        for message in messages
    ]


def _by(actor_kind: str, user: Any) -> str:
    return _NOT_A_MEMBER.get(actor_kind) or person(user)


def _describe(event: SecurityReportEvent, names: dict[int, str]) -> str:
    payload = event.payload
    match event.kind:
        case _Kind.SUBMITTED:
            return "Submitted"
        case _Kind.STATUS_CHANGED if payload.get("reason") == NO_REPLY:
            return f"Closed as {Status(payload['to']).label} after {payload['after_days']} days with no answer"
        case _Kind.STATUS_CHANGED:
            return f"Moved from {Status(payload['from']).label} to {Status(payload['to']).label}"
        case _Kind.CLOSURE_PROPOSED:
            return f"Proposed closing as {Status(payload['to']).label}"
        case _Kind.CLOSURE_REJECTED:
            return f"Rejected closing as {Status(payload['to']).label}"
        case _Kind.SEVERITY_SUGGESTED:
            return f"Suggested {Severity(payload['severity']).label} severity, {payload['confidence']}% sure"
        case _Kind.SEVERITY_SET:
            return f"Set the severity to {Severity(payload['severity']).label}"
        case _Kind.ASSIGNED if payload.get("assignee_id") is None:
            return "Unassigned"
        case _Kind.ASSIGNED:
            return f"Assigned to {names.get(payload['assignee_id'], 'a former member')}"
        case _Kind.QUESTION_PROPOSED:
            return "Drafted a question for the researcher"
        case _Kind.QUESTION_SENT:
            return "Sent the agent's question to the researcher"
        case _Kind.QUESTION_DISCARDED:
            return "Discarded the agent's question"
    return str(event.get_kind_display())
