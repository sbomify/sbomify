"""Emails about reports, sent once the change they announce is committed.

An email names the workspace, the report's id and its state, and carries one
link. Nothing anyone wrote reaches one: not the title, the details, a reply or
a note, and the subjects are fixed. A mail failure is logged, never raised,
because the change it announces has already happened.

The researcher's private link is stored only as a hash, so every email to them
carries a new link, and the one before it stops working.
"""

from __future__ import annotations

from typing import Any

from django.conf import settings
from django.core.mail import EmailMultiAlternatives
from django.db import transaction
from django.template.loader import render_to_string
from django.urls import reverse

from sbomify.apps.core.authz import MANAGE
from sbomify.apps.core.url_utils import get_base_url
from sbomify.apps.teams.models import Member
from sbomify.logging import getLogger

from .models import Actor, SecurityReport, SecurityReportEvent

logger = getLogger(__name__)

_Kind = SecurityReportEvent.Kind


def notify_new_report(report: SecurityReport) -> None:
    """Everyone who can triage the report hears of it."""
    _to_team(report, None, "new_report", "New bug bounty report")


def notify_assigned(report: SecurityReport, actor: Any) -> None:
    """The assignee hears of it, unless they assigned it to themselves."""
    if report.assignee_id is not None and report.assignee_id != getattr(actor, "pk", None):
        _to_team(report, report.assignee_id, "assigned", "A report was assigned to you")


def notify_status_changed(report: SecurityReport, actor_kind: str, actor: Any) -> None:
    """The assignee hears of it, unless they made the change themselves.

    A change their AI agent made is the agent's, not theirs, so they hear of it.
    """
    if report.assignee_id is None or _assignee_acted(report, actor_kind, actor):
        return
    _to_team(report, report.assignee_id, "status_changed", "A report changed status", replied=False)


def notify_researcher_replied(report: SecurityReport) -> None:
    """The assignee hears that the researcher wrote back."""
    if report.assignee_id is not None:
        _to_team(report, report.assignee_id, "status_changed", "The researcher replied to a report", replied=True)


def notify_researcher(report: SecurityReport, actor_kind: str, actor: Any) -> None:
    """Email the researcher a new link after the team moved their report or wrote to them.

    One commit can do both, as asking a question does, and still sends one
    email: it covers whatever the researcher has not heard of yet.
    """
    report_id = report.pk
    transaction.on_commit(lambda: _tell_researcher(report_id, actor_kind, actor))


def _assignee_acted(report: SecurityReport, actor_kind: str, actor: Any) -> bool:
    return actor_kind == Actor.PERSON and report.assignee_id == getattr(actor, "pk", None)


def _to_team(report: SecurityReport, user_id: int | None, name: str, subject: str, **extra: Any) -> None:
    """Email ``user_id``, or everyone who can triage when it is None, if they still can when this commits.

    An assignment outlives its assignee's membership, so it is checked here, not when assigning.
    """
    team = report.team
    context = {
        "workspace_name": team.display_name,
        "report_id": report.pk,
        "status": report.get_status_display(),
        "link": get_base_url()
        + reverse("security_reports_triage:report", kwargs={"workspace_key": team.key, "report_id": report.pk}),
        **extra,
    }
    team_id = report.team_id

    def send() -> None:
        members = Member.objects.filter(team_id=team_id, role__in=MANAGE, user__is_active=True)
        if user_id is not None:
            members = members.filter(user_id=user_id)
        _send([email for email in members.values_list("user__email", flat=True) if email], name, subject, context)

    transaction.on_commit(send)


def _tell_researcher(report_id: str, actor_kind: str, actor: Any) -> None:
    from .intake import public_url
    from .services import rotate_link

    with transaction.atomic():
        report = (
            SecurityReport.objects.select_for_update().select_related("team", "researcher").filter(pk=report_id).first()
        )
        if report is None:
            return
        # The team's moves and replies so far. Both tables are append-only, so
        # these only grow, and the last link's counts say what is news.
        heard = {
            "moves": report.events.filter(kind=_Kind.STATUS_CHANGED).exclude(actor_kind=Actor.RESEARCHER).count(),
            "replies": report.researcher_replies.exclude(actor_kind=Actor.RESEARCHER).count(),
        }
        last = report.events.filter(kind=_Kind.LINK_SENT).order_by("-created_at").first()
        before = last.payload if last else {}
        if all(heard[key] <= before.get(key, 0) for key in heard):
            return
        replied = heard["replies"] > before.get("replies", 0)
        token = rotate_link(report, actor_kind, actor, heard)
        sent = _send(
            [report.researcher.email],
            "researcher_update",
            "You have a reply on your report" if replied else "Your report changed status",
            {
                "workspace_name": report.team.display_name,
                "report_id": report.pk,
                "status": report.get_status_display(),
                "replied": replied,
                "link": public_url(report.team, f"/report/r/{token}/"),
            },
        )
        if not sent:
            # Keep the link they have rather than one they never received.
            transaction.set_rollback(True)


def _send(to: list[str], name: str, subject: str, context: dict[str, Any]) -> bool:
    """One message per address, so no recipient sees another's. False if any failed."""
    context = {"base_url": get_base_url(), **context}
    text = render_to_string(f"security_reports/emails/{name}.txt", context)
    html = render_to_string(f"security_reports/emails/{name}.html.j2", context)
    sent = True
    for address in to:
        message = EmailMultiAlternatives(
            subject=subject, body=text, from_email=settings.DEFAULT_FROM_EMAIL, to=[address]
        )
        message.attach_alternative(html, "text/html")
        try:
            message.send()
        except Exception:
            logger.warning("Could not send the %s email for security report %s", name, context["report_id"])
            sent = False
    return sent
