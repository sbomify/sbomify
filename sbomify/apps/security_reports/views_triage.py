"""The team's side of the bug bounty: the triage queue and each report's page.

Each page finds its workspace from the URL, and a report outside that
workspace is a 404 here even for someone who belongs to both. Every action
goes to a service, which decides who may do it. These views only route the
request and draw the result.
"""

from __future__ import annotations

import re
from dataclasses import replace
from typing import Any, cast

from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin
from django.http import HttpRequest, HttpResponse, HttpResponseNotFound, HttpResponseRedirect
from django.shortcuts import render
from django.template.loader import render_to_string
from django.urls import reverse
from django.views import View

from sbomify.apps.core.authz import person_can
from sbomify.apps.core.errors import error_response
from sbomify.apps.core.htmx import htmx_error_response, htmx_success_response
from sbomify.apps.core.models import User
from sbomify.apps.core.services.results import ServiceResult
from sbomify.apps.core.utils import token_to_number
from sbomify.apps.security_advisories.models import Severity
from sbomify.apps.teams.models import Member, Workspace
from sbomify.apps.teams.permissions import GuestAccessBlockedMixin

from . import services
from .duplicates import similar_reports
from .models import MOVES, OPEN, Actor, SecurityReport, Status
from .queue import QueueFilters, closed_by_agent, find_report, history, person, queue, threads, waiting_count

QUEUE_TEMPLATE = "security_reports/triage/queue.html.j2"
REPORT_TEMPLATE = "security_reports/triage/report.html.j2"
PANEL_TEMPLATE = "security_reports/triage/_report_panel.html.j2"

STATUS_VARIANTS = {
    Status.NEW: "info",
    Status.PENDING_REVIEW: "warning",
    Status.NEEDS_MORE_INFO: "secondary",
    Status.TRIAGED: "primary",
    Status.RETESTING: "primary",
    Status.RESOLVED: "success",
    Status.DUPLICATE: "secondary",
    Status.INFORMATIVE: "secondary",
    Status.NOT_APPLICABLE: "secondary",
    Status.SPAM: "danger",
}
_DONE = {
    "move": "Status changed.",
    "confirm": "Closure confirmed.",
    "reject_proposal": "Proposal rejected. The report stays open.",
    "severity": "Severity set.",
    "assign": "Assignee changed.",
    "note": "Note added.",
    "reply": "Sent to the researcher.",
}
_USER_ID = re.compile(r"[1-9][0-9]{0,9}")


def _workspace_for(request: HttpRequest, workspace_key: str) -> Workspace | None:
    """The URL's workspace, when the person signed in belongs to it as more than a guest."""
    try:
        team = Workspace.objects.get(pk=token_to_number(workspace_key))
    except (ValueError, Workspace.DoesNotExist):
        return None
    if not Member.objects.filter(user=cast(User, request.user), team=team).exclude(role="guest").exists():
        return None
    return team


def _not_found(request: HttpRequest) -> HttpResponse:
    return error_response(request, HttpResponseNotFound("Not found"))


def _report_url(team: Workspace, report_id: str) -> str:
    return reverse("security_reports_triage:report", args=[team.key, report_id])


def _status(report: SecurityReport) -> dict[str, str]:
    return {"label": report.get_status_display(), "variant": STATUS_VARIANTS[Status(report.status)]}


def _severity(report: SecurityReport) -> dict[str, Any]:
    """The final severity, else the suggestion and how sure it was."""
    if report.severity:
        return {"level": report.severity, "label": Severity(report.severity).label}
    if report.suggested_severity:
        return {
            "level": report.suggested_severity,
            "label": Severity(report.suggested_severity).label,
            "confidence": report.suggested_severity_confidence,
        }
    return {}


def _assignee_options(team: Workspace) -> list[dict[str, Any]]:
    return [{"value": str(member.user_id), "label": person(member.user)} for member in services.assignees(team.id)]


class QueueView(GuestAccessBlockedMixin, LoginRequiredMixin, View):
    """The workspace's reports, open or closed, filtered from the URL."""

    def get(self, request: HttpRequest, workspace_key: str) -> HttpResponse:
        team = _workspace_for(request, workspace_key)
        if team is None:
            return _not_found(request)
        filters = QueueFilters.from_query(request.GET)
        page = queue(team, filters, request.user)
        base = reverse("security_reports_triage:queue", args=[team.key])
        waiting = waiting_count(team.id)
        tabs = [
            {
                "id": "open",
                "label": "Open",
                "icon": "fas fa-inbox",
                "href": base,
                "badge": str(waiting or ""),
                # Every change to a report announces the waiting count, so the badge follows without a reload.
                "badge_event": "security_report_updated",
                "badge_field": "waiting",
            },
            {"id": "closed", "label": "Closed", "icon": "fas fa-box-archive", "href": f"{base}?view=closed"},
        ]
        tab_statuses = [status for status in Status if (status not in OPEN) == filters.closed]
        rows = [
            {
                "title": report.title,
                "url": _report_url(team, report.pk),
                "status": _status(report),
                "proposed": report.get_proposed_status_display() if report.proposed_status else "",
                "severity": _severity(report),
                "assignee": person(report.assignee) if report.assignee_id else "",
                "duplicates": getattr(report, "duplicate_count", 0),
                "received": report.created_at,
            }
            for report in page.object_list
        ]
        context = {
            "team": team,
            "tabs": tabs,
            "view": "closed" if filters.closed else "open",
            "filters": filters,
            "page_obj": page,
            "rows": rows,
            "page_range": list(page.paginator.get_elided_page_range(page.number, on_each_side=1, on_ends=1)),
            "page_query": replace(filters, page=1).to_query(),
            "status_options": [{"value": status.value, "label": status.label} for status in tab_statuses],
            "severity_options": [{"value": value, "label": label} for value, label in Severity.choices],
            "assignee_options": _assignee_options(team),
            "queue_url": base,
        }
        return render(request, QUEUE_TEMPLATE, context)


def _report_context(request: HttpRequest, team: Workspace, report: SecurityReport) -> dict[str, Any]:
    person_moves = [to for (start, to), actors in MOVES.items() if start == report.status and Actor.PERSON in actors]
    reopen = report.status not in OPEN and Status.PENDING_REVIEW in person_moves
    replies, notes = threads(report)
    return {
        "team": team,
        "report": report,
        "status": _status(report),
        "severity": _severity(report),
        "proposed": report.get_proposed_status_display() if report.proposed_status else "",
        # The report a duplicate repeats, or the one a proposed duplicate names.
        "original": (
            {"title": report.duplicate_of.title, "url": _report_url(team, report.duplicate_of.pk)}
            if report.duplicate_of is not None
            else None
        ),
        "move_options": [
            {"value": to, "label": Status(to).label} for to in person_moves if to != Status.DUPLICATE and not reopen
        ],
        "reopen": reopen,
        "closed_by_agent": reopen and closed_by_agent(report),
        "can_mark_duplicate": Status.DUPLICATE in person_moves,
        "severity_options": [{"value": value, "label": label} for value, label in Severity.choices],
        "assignee_options": _assignee_options(team),
        "assignee": person(report.assignee) if report.assignee_id else "",
        "similar": [
            {
                "id": other.pk,
                "title": other.title,
                "url": _report_url(team, other.pk),
                "status": _status(other),
                # A duplicate cannot be the report another one repeats.
                "is_duplicate": other.status == Status.DUPLICATE,
            }
            for other in similar_reports(report)
        ],
        "history": history(report),
        "replies": replies,
        "notes": notes,
        # Display only: every action is decided again by its service.
        "can_act": person_can(request, "security_report:decide", report),
        "act_url": reverse("security_reports_triage:act", args=[team.key, report.pk]),
        "report_url": _report_url(team, report.pk),
        "breadcrumbs": [
            {"label": "Bug bounty", "url": reverse("security_reports_triage:queue", args=[team.key])},
            {"label": "Report"},
        ],
    }


class ReportView(GuestAccessBlockedMixin, LoginRequiredMixin, View):
    """One report: its text, its history, both threads, and what the team can do next."""

    def get(self, request: HttpRequest, workspace_key: str, report_id: str) -> HttpResponse:
        team = _workspace_for(request, workspace_key)
        report = find_report(team, report_id) if team is not None else None
        if team is None or report is None:
            return _not_found(request)
        return render(request, REPORT_TEMPLATE, _report_context(request, team, report))


class ReportActionView(GuestAccessBlockedMixin, LoginRequiredMixin, View):
    """One action on one report, from its page. The service decides whether it is allowed."""

    def post(self, request: HttpRequest, workspace_key: str, report_id: str) -> HttpResponse:
        team = _workspace_for(request, workspace_key)
        report = find_report(team, report_id) if team is not None else None
        if team is None or report is None:
            return _not_found(request)
        action = request.POST.get("action", "")
        result = _act(request, report.pk, action)
        message = _DONE.get(action, "") if result.ok else (result.error or "That did not work. Try again.")

        if request.headers.get("HX-Request") != "true":
            (messages.success if result.ok else messages.error)(request, message)
            return HttpResponseRedirect(_report_url(team, report.pk), status=303)
        if not result.ok:
            return htmx_error_response(message)
        report = find_report(team, report.pk) or report
        content = render_to_string(PANEL_TEMPLATE, _report_context(request, team, report), request=request)
        return htmx_success_response(message, content=content)


def _act(request: HttpRequest, report_id: str, action: str) -> ServiceResult[Any]:
    data = request.POST
    match action:
        case "move":
            return services.change_status(
                request, report_id, data.get("to", ""), duplicate_of=data.get("duplicate_of") or None
            )
        case "confirm":
            return services.confirm_proposal(request, report_id)
        case "reject_proposal":
            return services.reject_proposal(request, report_id)
        case "severity":
            return services.set_severity(request, report_id, data.get("severity", ""))
        case "assign":
            raw = data.get("assignee", "")
            if raw and not (_USER_ID.fullmatch(raw) and int(raw) < 2**31):
                return ServiceResult.failure("Choose someone on the team.", 400)
            return services.assign(request, report_id, int(raw) if raw else None)
        case "note":
            return services.add_note(request, report_id, data.get("body", ""))
        case "reply":
            return services.add_reply(request, report_id, data.get("body", ""))
    return ServiceResult.failure("Choose what to do.", 400)
