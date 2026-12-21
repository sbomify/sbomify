"""The triage queue: the workspace's reports as the team works through them.

Filters come from a URL's query string and go back into one, so a filter can
be linked and saved. Anything in the query that is not a known value is
dropped rather than refused: a stale link still opens the queue.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from django.core.paginator import Page, Paginator
from django.db.models import BooleanField, Count, ExpressionWrapper, Q
from django.http import QueryDict

from sbomify.apps.security_advisories.models import Severity

from .models import OPEN, SecurityReport, Status

PAGE_SIZE = 50
CLOSED = frozenset(Status) - OPEN
_ID = re.compile(r"[1-9][0-9]{0,9}")
_PAGE = re.compile(r"[1-9][0-9]{0,5}")
_Q_MAX = 200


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
            q=params.get("q", "").strip()[:_Q_MAX],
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


def queue(team: Any, filters: QueueFilters, user: Any) -> Page:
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


def waiting_count(team_id: int) -> int:
    """Reports waiting for a person: new, pending review, or with a closure to confirm."""
    return (
        SecurityReport.objects.filter(team_id=team_id)
        .filter(Q(status__in=(Status.NEW, Status.PENDING_REVIEW)) | ~Q(proposed_status=""))
        .count()
    )
