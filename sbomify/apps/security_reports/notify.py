"""Emails about reports, sent once the change they announce is committed.

An email names the workspace, the report's id and its state, and carries one
link. Nothing anyone wrote reaches one: not the title, the details, a reply or
a note, and the subjects are fixed. A mail failure is logged, never raised,
because the change it announces has already happened.

The researcher's private link is stored only as a hash, so every email to them
carries a new link, and the one before it stops working.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from django.conf import settings
from django.core.cache import cache
from django.core.mail import EmailMultiAlternatives, get_connection
from django.db import transaction
from django.db.models import Count, Q
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils import timezone

from sbomify.apps.core.authz import ADMINISTER, MANAGE
from sbomify.apps.core.services.review_queue import locked
from sbomify.apps.core.url_utils import get_base_url
from sbomify.apps.teams.models import Member, Workspace
from sbomify.logging import getLogger

from .models import OPEN, Actor, SecurityReport, SecurityReportEvent, Status
from .queue import unanswered

logger = getLogger(__name__)

_Kind = SecurityReportEvent.Kind
# How long a report waits on its researcher before the digest calls it out.
QUIET_FOR = timedelta(days=7)
# Seconds to wait on the mail server. The researcher's email goes out with their report locked.
SEND_TIMEOUT = 10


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
    A researcher moves a report to pending review only by answering a question,
    so that reads as their reply.
    """
    if report.assignee_id is None or _assignee_acted(report, actor_kind, actor):
        return
    if actor_kind == Actor.RESEARCHER and report.status == Status.PENDING_REVIEW:
        notify_researcher_replied(report)
    else:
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
    transaction.on_commit(lambda: _tell_researcher(report_id, actor_kind, actor), robust=True)


def send_digests() -> None:
    """Email each person who can triage a workspace's open reports the counts of what waits.

    Counts only. Nothing waiting, no email. One workspace failing does not stop the rest.
    """
    team_ids = SecurityReport.objects.filter(status__in=OPEN).values("team_id")
    for team in Workspace.objects.filter(pk__in=team_ids):
        try:
            _digest(team)
        except Exception:
            logger.exception("Could not send the bug bounty digest for workspace %s", team.pk)


def _digest(team: Workspace) -> None:
    reports = SecurityReport.objects.filter(team=team, status__in=OPEN)
    # Waiting and proposed never overlap, so together they are the bell's count.
    counts = reports.aggregate(
        waiting=Count("pk", filter=Q(status__in=(Status.NEW, Status.PENDING_REVIEW), proposed_status="")),
        proposed=Count("pk", filter=~Q(proposed_status="")),
    )
    # The clock auto-close runs on: from the team's latest question.
    counts["quiet"] = unanswered(reports, timezone.now() - QUIET_FOR).count()
    if not any(counts.values()):
        return
    assigned = dict(
        reports.exclude(assignee=None).values("assignee_id").annotate(n=Count("pk")).values_list("assignee_id", "n")
    )
    link = get_base_url() + reverse("security_reports_triage:queue", args=[team.key])
    people = Member.objects.filter(team=team, role__in=MANAGE, user__is_active=True)
    for user_id, email in people.values_list("user_id", "user__email"):
        if email:
            _send(
                [email],
                "digest",
                "Bug bounty reports waiting for your team",
                {"workspace_name": team.display_name, **counts, "assigned": assigned.get(user_id, 0), "link": link},
            )


def alert_cap_reached(team: Any, *, flood: bool = False) -> None:
    """Tell the workspace's owners and admins that the form is turning reports away, once a UTC day.

    ``flood`` is the ceiling on unconfirmed submissions rather than the daily
    cap. Raising the cap does nothing for it, so the email does not say to.
    """
    if not cache.add(f"bug_bounty_cap_alert:{team.pk}:{timezone.now().date()}", 1, 86400):
        return
    admins = Member.objects.filter(team=team, role__in=ADMINISTER, user__is_active=True)
    _send(
        [email for email in admins.values_list("user__email", flat=True) if email],
        "cap_reached",
        "Your bug bounty form reached its daily limit",
        {
            "workspace_name": team.display_name,
            "flood": flood,
            "link": get_base_url()
            + reverse("workspaces:team_settings_tab", kwargs={"workspace_key": team.key, "tab": "trust-center"}),
        },
    )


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

    transaction.on_commit(send, robust=True)


def _tell_researcher(report_id: str, actor_kind: str, actor: Any) -> None:
    from .intake import public_url
    from .services import rotate_link

    with transaction.atomic():
        report = locked(SecurityReport.objects.select_related("team", "researcher"), report_id)
        if report is None:
            return
        # The team's moves and replies so far. Both tables are append-only, so
        # these only grow, and the highest counts a link was sent for say what
        # is news, whatever any host's clock said when it was sent.
        heard = {
            "moves": report.events.filter(kind=_Kind.STATUS_CHANGED).exclude(actor_kind=Actor.RESEARCHER).count(),
            "replies": report.researcher_replies.exclude(actor_kind=Actor.RESEARCHER).count(),
        }
        sent_for = list(report.events.filter(kind=_Kind.LINK_SENT).values_list("payload", flat=True))
        before = {key: max((payload.get(key, 0) for payload in sent_for), default=0) for key in heard}
        if all(heard[key] <= before[key] for key in heard):
            return
        replied = heard["replies"] > before["replies"]
        last_move = report.events.filter(kind=_Kind.STATUS_CHANGED).order_by("-created_at").first()
        # Set only on a report sbomify closed because the question went unanswered.
        closed_after_days = 0 if replied or last_move is None else last_move.payload.get("after_days", 0)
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
                "closed_after_days": closed_after_days,
                "link": public_url(report.team, f"/report/r/{token}/"),
            },
        )
        if not sent:
            # Keep the link they have rather than one they never received.
            transaction.set_rollback(True)


def _send(to: list[str], name: str, subject: str, context: dict[str, Any]) -> bool:
    """One message per address over one connection, so no recipient sees another's. False if any failed."""
    if not to:
        return True
    context = {"base_url": get_base_url(), **context}
    text = render_to_string(f"security_reports/emails/{name}.txt", context)
    html = render_to_string(f"security_reports/emails/{name}.html.j2", context)
    sent = True
    try:
        with get_connection(timeout=SEND_TIMEOUT) as connection:
            for address in to:
                message = EmailMultiAlternatives(
                    subject=subject,
                    body=text,
                    from_email=settings.DEFAULT_FROM_EMAIL,
                    to=[address],
                    connection=connection,
                )
                message.attach_alternative(html, "text/html")
                try:
                    message.send()
                except Exception:
                    logger.warning("Could not send the %s email about bug bounty reports", name)
                    sent = False
    except Exception:
        logger.warning("Could not reach the mail server for the %s email about bug bounty reports", name)
        return False
    return sent
