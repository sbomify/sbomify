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

from django.db.models import QuerySet
from django.http import HttpRequest
from ninja import Query, Router
from ninja.security import django_auth

from sbomify.apps.access_tokens.auth import PersonalAccessTokenAuth
from sbomify.apps.billing.billing_helpers import check_rate_limit
from sbomify.apps.core.authz import can, credential_channel
from sbomify.apps.core.schemas import ErrorCode, ErrorResponse
from sbomify.apps.core.services.results import ServiceResult
from sbomify.apps.mcp.limits import untrusted
from sbomify.apps.teams.models import Workspace

from . import services
from .duplicates import search_reports, similar_reports
from .models import Actor, SecurityReport, Status
from .queue import changed, find_report
from .schemas import (
    UNTRUSTED_NOTICE,
    AssigneeSchema,
    MessageSchema,
    ReportDetailSchema,
    ReportFilters,
    ReportSchema,
    SeveritySchema,
    SeveritySuggestionSchema,
    StatusChangeSchema,
)

router = Router(tags=["Bug Bounty"])

AUTH = (PersonalAccessTokenAuth(), django_auth)

# The most of one researcher-written text an agent is handed, in characters.
UNTRUSTED_LIMIT = 20_000
# The most messages one report's response carries from each thread: the latest ones.
THREAD_LIMIT = 50
# What a report id can look like. Anything else is not looked up at all.
_ID = re.compile(r"[A-Za-z0-9]{1,20}")
_FORBIDDEN = 403, ErrorResponse(detail="Forbidden", error_code=ErrorCode.FORBIDDEN)
_NOT_FOUND = 404, ErrorResponse(detail="Report not found.", error_code=ErrorCode.NOT_FOUND)
_ASK_INSTEAD = (
    403,
    ErrorResponse(
        detail="Ask the researcher through /questions. Once a person sends the question, the report moves to "
        "Needs more info.",
        error_code=ErrorCode.FORBIDDEN,
    ),
)
_READ = {200: list[ReportSchema], 403: ErrorResponse, 404: ErrorResponse}
# Writes one token, or one signed-in person, may send in an hour, refused ones included. Reads are not counted.
WRITES_PER_HOUR = 300
_WRITE = {
    200: ReportDetailSchema,
    400: ErrorResponse,
    403: ErrorResponse,
    404: ErrorResponse,
    409: ErrorResponse,
    429: ErrorResponse,
}
_FAILURE_CODES = {403: ErrorCode.FORBIDDEN, 404: ErrorCode.NOT_FOUND, 409: ErrorCode.CONFLICT}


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
    replies = report.researcher_replies.all()
    shape = _summary(report)
    shape["researcher_content"]["replies"] = [
        {"at": reply.created_at, "body": _untrusted(reply.body)}
        for reply in _latest(replies.filter(actor_kind=Actor.RESEARCHER))
    ]
    shape["team_replies"] = [_message(reply) for reply in _latest(replies.exclude(actor_kind=Actor.RESEARCHER))]
    shape["internal_notes"] = [_message(note) for note in _latest(report.internal_notes.all())]
    shape["proposed_question"] = report.proposed_question
    return shape


def _latest(messages: QuerySet[Any]) -> list[Any]:
    """A thread's latest messages, oldest first."""
    return list(messages.order_by("-created_at")[:THREAD_LIMIT])[::-1]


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
    description=f"Each thread holds its latest {THREAD_LIMIT} messages, oldest first.",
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


def _writable(request: HttpRequest, report_id: str) -> SecurityReport | tuple[int, ErrorResponse]:
    """The report a write names, once the caller's hourly budget allows one more write."""
    token = getattr(request, "access_token_record", None)
    caller = f"token:{token.pk}" if token is not None else f"user:{request.user.pk}"
    if check_rate_limit(f"security_report_api:{caller}", limit=WRITES_PER_HOUR, period=3600):
        return 429, ErrorResponse(
            detail=f"At most {WRITES_PER_HOUR} changes an hour. Try again later.",
            error_code=ErrorCode.TOO_MANY_REQUESTS,
        )
    team = _workspace(request)
    if isinstance(team, tuple):
        return team
    return _report(team, report_id) or _NOT_FOUND


def _done(report: SecurityReport, result: ServiceResult[Any]) -> tuple[int, Any]:
    """The report as it now stands, or the service's refusal at the status it chose."""
    if not result.ok:
        status = result.status_code or 400
        code = _FAILURE_CODES.get(status, ErrorCode.BAD_REQUEST)
        return status, ErrorResponse(detail=result.error or "Request failed", error_code=code)
    report.refresh_from_db()
    return 200, _detail(report)


@router.post("/{report_id}/notes", response=_WRITE, auth=AUTH, summary="Add an internal note")
def add_note(request: HttpRequest, report_id: str, payload: MessageSchema) -> tuple[int, Any]:
    report = _writable(request, report_id)
    if isinstance(report, tuple):
        return report
    return _done(report, services.add_note(request, report.pk, payload.body))


@router.post(
    "/{report_id}/severity-suggestion",
    response=_WRITE,
    auth=AUTH,
    summary="Suggest a severity",
    description="A suggestion with how sure it is. Only a person sets the final severity.",
)
def suggest_severity(request: HttpRequest, report_id: str, payload: SeveritySuggestionSchema) -> tuple[int, Any]:
    report = _writable(request, report_id)
    if isinstance(report, tuple):
        return report
    return _done(report, services.suggest_severity(request, report.pk, payload.severity, confidence=payload.confidence))


@router.post(
    "/{report_id}/questions",
    response={**_WRITE, 202: ReportDetailSchema},
    auth=AUTH,
    summary="Ask the researcher for more information",
    description=(
        "From a person: sends the question and moves the report to needs more info. Both happen, or neither does. "
        "From an AI agent token: nothing reaches the researcher. The question waits on the report, as "
        "proposed_question, for a person to send or discard, and the answer is 202. While it waits, a different "
        "one is refused with 409."
    ),
)
def ask_researcher(request: HttpRequest, report_id: str, payload: MessageSchema) -> tuple[int, Any]:
    report = _writable(request, report_id)
    if isinstance(report, tuple):
        return report
    result = services.ask_researcher(request, report.pk, payload.body)
    if result.ok and result.value is None:
        report.refresh_from_db()
        return 202, _detail(report)
    return _done(report, result)


@router.post(
    "/{report_id}/proposed-question/send",
    response=_WRITE,
    auth=AUTH,
    summary="Send the agent's question to the researcher",
    description=(
        "A person only. Send body as the question you read. If it changed since, nothing is sent and the answer "
        "is 409. The report moves to needs more info."
    ),
)
def send_question(request: HttpRequest, report_id: str, payload: MessageSchema) -> tuple[int, Any]:
    report = _writable(request, report_id)
    if isinstance(report, tuple):
        return report
    return _done(report, services.send_question(request, report.pk, seen=payload.body))


@router.post(
    "/{report_id}/proposed-question/discard",
    response=_WRITE,
    auth=AUTH,
    summary="Discard the agent's question",
    description="A person only. Nothing reaches the researcher.",
)
def discard_question(request: HttpRequest, report_id: str) -> tuple[int, Any]:
    report = _writable(request, report_id)
    if isinstance(report, tuple):
        return report
    return _done(report, services.discard_question(request, report.pk))


@router.post(
    "/{report_id}/closure-proposal",
    response=_WRITE,
    auth=AUTH,
    summary="Propose closing a report",
    description="As duplicate, informative or not applicable. The report stays open until a person confirms.",
)
def propose_closure(request: HttpRequest, report_id: str, payload: StatusChangeSchema) -> tuple[int, Any]:
    report = _writable(request, report_id)
    if isinstance(report, tuple):
        return report
    return _done(
        report, services.propose_closure(request, report.pk, payload.status, duplicate_of=payload.duplicate_of)
    )


@router.post(
    "/{report_id}/closure-proposal/confirm",
    response=_WRITE,
    auth=AUTH,
    summary="Confirm a proposed closure",
    description=(
        "A person only. Name the closure you read, with duplicate_of for a duplicate. "
        "If the proposal changed since, nothing is closed and the answer is 409."
    ),
)
def confirm_proposal(request: HttpRequest, report_id: str, payload: StatusChangeSchema) -> tuple[int, Any]:
    report = _writable(request, report_id)
    if isinstance(report, tuple):
        return report
    seen = (payload.status, payload.duplicate_of)
    return _done(report, services.confirm_proposal(request, report.pk, seen=seen))


@router.post(
    "/{report_id}/closure-proposal/reject",
    response=_WRITE,
    auth=AUTH,
    summary="Reject a proposed closure",
    description="A person only. The report stays where it is.",
)
def reject_proposal(request: HttpRequest, report_id: str) -> tuple[int, Any]:
    report = _writable(request, report_id)
    if isinstance(report, tuple):
        return report
    return _done(report, services.reject_proposal(request, report.pk))


@router.post(
    "/{report_id}/status",
    response=_WRITE,
    auth=AUTH,
    summary="Move a report to another state",
    description=(
        "An AI agent token may move a new report to pending review and close spam. It moves a report to "
        "needs more info only by asking a question, through /questions. Every other move needs a person."
    ),
)
def change_status(request: HttpRequest, report_id: str, payload: StatusChangeSchema) -> tuple[int, Any]:
    report = _writable(request, report_id)
    if isinstance(report, tuple):
        return report
    # Needs more info tells the researcher a question is waiting, so the agent never sets it without one.
    if payload.status == Status.NEEDS_MORE_INFO and credential_channel(request) == "agent":
        return _ASK_INSTEAD
    return _done(report, services.change_status(request, report.pk, payload.status, duplicate_of=payload.duplicate_of))


@router.put("/{report_id}/severity", response=_WRITE, auth=AUTH, summary="Set the final severity (a person only)")
def set_severity(request: HttpRequest, report_id: str, payload: SeveritySchema) -> tuple[int, Any]:
    report = _writable(request, report_id)
    if isinstance(report, tuple):
        return report
    return _done(report, services.set_severity(request, report.pk, payload.severity))


@router.put("/{report_id}/assignee", response=_WRITE, auth=AUTH, summary="Assign a report (a person only)")
def assign(request: HttpRequest, report_id: str, payload: AssigneeSchema) -> tuple[int, Any]:
    report = _writable(request, report_id)
    if isinstance(report, tuple):
        return report
    return _done(report, services.assign(request, report.pk, payload.user_id))
