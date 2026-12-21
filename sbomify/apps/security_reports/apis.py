"""The bug bounty API, for the workspace's AI agent and for people.

It calls the services the queue pages call, so the moves table and the
person-only rules hold here exactly as they do there. The workspace is the
token's, or the session's current one, and a report anywhere else is a 404,
even for someone who belongs to both.

Everything a researcher wrote comes back under ``researcher_content``, with a
notice, and nowhere else. The team's replies and internal notes are separate
lists beside it.
"""

from __future__ import annotations

import re
from typing import Any

from django.http import HttpRequest
from ninja import Query, Router
from ninja.security import django_auth

from sbomify.apps.access_tokens.auth import PersonalAccessTokenAuth
from sbomify.apps.core.authz import can
from sbomify.apps.core.schemas import ErrorCode, ErrorResponse
from sbomify.apps.mcp.limits import untrusted
from sbomify.apps.teams.models import Workspace

from .duplicates import search_reports, similar_reports
from .models import Actor, SecurityReport
from .queue import changed, find_report
from .schemas import UNTRUSTED_NOTICE, ReportDetailSchema, ReportFilters, ReportSchema

router = Router(tags=["Bug Bounty"])

AUTH = (PersonalAccessTokenAuth(), django_auth)

# The most of one researcher-written text an agent is handed, in characters.
UNTRUSTED_LIMIT = 20_000
# What a report id can look like. Anything else is not looked up at all.
_ID = re.compile(r"[A-Za-z0-9]{1,20}")
_FORBIDDEN = 403, ErrorResponse(detail="Forbidden", error_code=ErrorCode.FORBIDDEN)
_NOT_FOUND = 404, ErrorResponse(detail="Report not found.", error_code=ErrorCode.NOT_FOUND)
_READ = {200: list[ReportSchema], 403: ErrorResponse, 404: ErrorResponse}


def _workspace(request: HttpRequest) -> Workspace | tuple[int, ErrorResponse]:
    """The caller's current workspace, if they may read its reports, or the error to answer."""
    from sbomify.apps.core.apis import _get_user_team_id

    team_id = _get_user_team_id(request)
    if not team_id:
        return 403, ErrorResponse(detail="No current workspace selected", error_code=ErrorCode.NO_CURRENT_TEAM)
    team = Workspace.objects.filter(pk=team_id).first()
    if team is None:
        return 404, ErrorResponse(detail="Workspace not found", error_code=ErrorCode.TEAM_NOT_FOUND)
    if not can(request, "security_report:read", team):
        return _FORBIDDEN
    return team


def _report(team: Workspace, report_id: str) -> SecurityReport | None:
    return find_report(team, report_id) if _ID.fullmatch(report_id) else None


def _untrusted(text: str) -> str:
    return untrusted(text, limit=UNTRUSTED_LIMIT) or ""


def _summary(report: SecurityReport) -> dict[str, Any]:
    return {
        "id": report.pk,
        "status": report.status,
        "severity": report.severity,
        "suggested_severity": report.suggested_severity,
        "suggested_severity_confidence": report.suggested_severity_confidence,
        "proposed_status": report.proposed_status,
        "duplicate_of": report.duplicate_of_id,
        "assignee_id": report.assignee_id,
        "created_at": report.created_at,
        "updated_at": report.updated_at,
        "researcher_content": {
            "notice": UNTRUSTED_NOTICE,
            "title": _untrusted(report.title),
            "details": _untrusted(report.details),
        },
    }


def _detail(report: SecurityReport) -> dict[str, Any]:
    replies = list(report.researcher_replies.all())
    shape = _summary(report)
    shape["researcher_content"]["replies"] = [
        {"at": reply.created_at, "body": _untrusted(reply.body)}
        for reply in replies
        if reply.actor_kind == Actor.RESEARCHER
    ]
    shape["team_replies"] = [_message(reply) for reply in replies if reply.actor_kind != Actor.RESEARCHER]
    shape["internal_notes"] = [_message(note) for note in report.internal_notes.all()]
    return shape


def _message(message: Any) -> dict[str, Any]:
    return {"at": message.created_at, "body": message.body, "actor_kind": message.actor_kind}


@router.get("/", response=_READ, auth=AUTH, summary="List reports in the current workspace")
def list_reports(request: HttpRequest, filters: Query[ReportFilters]) -> tuple[int, Any]:
    team = _workspace(request)
    if isinstance(team, tuple):
        return team
    reports = changed(team, statuses=filters.status, since=filters.since, limit=filters.limit, offset=filters.offset)
    return 200, [_summary(report) for report in reports]


@router.get(
    "/search",
    response=_READ,
    auth=AUTH,
    summary="Search the current workspace's reports",
    description="Reports whose title or details share words with q, best match first. For finding duplicates.",
)
def search(request: HttpRequest, q: str = "") -> tuple[int, Any]:
    team = _workspace(request)
    if isinstance(team, tuple):
        return team
    return 200, [_summary(report) for report in search_reports(team, q)]


@router.get(
    "/{report_id}",
    response={200: ReportDetailSchema, 403: ErrorResponse, 404: ErrorResponse},
    auth=AUTH,
    summary="Get one report, with both threads",
)
def get_report(request: HttpRequest, report_id: str) -> tuple[int, Any]:
    team = _workspace(request)
    if isinstance(team, tuple):
        return team
    report = _report(team, report_id)
    if report is None:
        return _NOT_FOUND
    return 200, _detail(report)


@router.get("/{report_id}/similar", response=_READ, auth=AUTH, summary="Reports that read like this one")
def similar(request: HttpRequest, report_id: str) -> tuple[int, Any]:
    team = _workspace(request)
    if isinstance(team, tuple):
        return team
    report = _report(team, report_id)
    if report is None:
        return _NOT_FOUND
    return 200, [_summary(other) for other in similar_reports(report)]
