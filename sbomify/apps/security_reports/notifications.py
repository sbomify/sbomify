"""The bell's bug bounty row: how many reports wait for a person, for everyone who can decide them."""

from django.http import HttpRequest
from django.urls import reverse
from django.utils import timezone

from sbomify.apps.core.authz import can
from sbomify.apps.notifications.schemas import NotificationSchema
from sbomify.apps.teams.models import Workspace

from .queue import waiting


def get_security_report_notifications(request: HttpRequest) -> list[NotificationSchema]:
    """One row while reports wait, the same contract as pending VEX rulings.

    It is an inbox, not news: "Clear all" cannot hide it while anything still
    waits, and it goes the moment nothing does. It carries a count, never a
    report's text.
    """
    if not request.user.is_authenticated:
        return []
    try:
        team = Workspace.objects.get(key=request.session["current_workspace"]["key"])
    except (Workspace.DoesNotExist, KeyError, TypeError):
        return []
    if not can(request, "security_report:decide", team):
        return []

    reports = waiting(team.pk)
    count = reports.count()
    if not count:
        return []
    oldest = reports.order_by("created_at").values_list("created_at", flat=True).first() or timezone.now()

    notification_id = f"security_reports_waiting_{team.key}"
    dismissed = list(request.session.get("dismissed_notifications", []))
    if notification_id in dismissed:
        dismissed.remove(notification_id)
        request.session["dismissed_notifications"] = dismissed
        request.session.modified = True

    plural = "s" if count != 1 else ""
    return [
        NotificationSchema(
            id=notification_id,
            type="security_report_pending",
            message=f"{count} bug bounty report{plural} waiting for review.",
            action_url=reverse("security_reports_triage:queue", args=[team.key]),
            severity="info",
            created_at=oldest.isoformat(),
        )
    ]
