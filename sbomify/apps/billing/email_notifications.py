"""
Module for billing-related email notifications
"""

from __future__ import annotations

from typing import Any

from django.core.mail import EmailMultiAlternatives
from django.template.loader import render_to_string
from django.urls import reverse

from sbomify.apps.core.url_utils import get_base_url
from sbomify.apps.teams.models import Member, Workspace
from sbomify.logging import getLogger

from .billing_helpers import mask_email, notify_billing_managers

logger = getLogger(__name__)


def _get_billing_portal_url(team: Workspace) -> str:
    """Get the Stripe billing portal URL for a team (for managing payment methods)."""
    base_url = get_base_url()
    path = reverse("billing:create_portal_session", kwargs={"workspace_key": team.key})
    return f"{base_url}{path}"


def _get_select_plan_url(team: Workspace) -> str:
    """Get the plan selection URL for a team (for upgrading)."""
    base_url = get_base_url()
    path = reverse("billing:select_plan", kwargs={"workspace_key": team.key})
    return f"{base_url}{path}"


def _get_base_context(team: Workspace, member: Member) -> dict[str, Any]:
    """Get base context for all billing emails."""
    from django.conf import settings

    from sbomify.apps.core.url_utils import normalize_base_url

    user = member.user
    user_name = user.get_full_name() or user.email
    base_url = get_base_url()
    return {
        "user_name": user_name,
        "team_name": team.name,
        "team": team,
        "base_url": base_url,
        "website_base_url": normalize_base_url(getattr(settings, "WEBSITE_BASE_URL", "")),
        "action_url": _get_billing_portal_url(team),
        "upgrade_url": _get_select_plan_url(team),
    }


def send_billing_email(
    team: Workspace, member: Member, subject: str, template_name: str, extra_context: dict[str, Any]
) -> None:
    """Queue a billing email. The rendering and the SMTP round trip happen in a
    worker, so a webhook is not held open for them."""
    from sbomify.apps.billing.tasks import deliver_billing_email

    if not team:
        logger.error("Cannot send billing email: team is None")
        return
    if not member:
        logger.error("Cannot send billing email: member is None")
        return

    deliver_billing_email.send(team.pk, member.pk, subject, template_name, extra_context)


def render_and_send_billing_email(
    team: Workspace, member: Member, subject: str, template_name: str, extra_context: dict[str, Any]
) -> None:
    """Render a billing email from its template and send it. Called by the worker."""
    if not team:
        logger.error("Cannot send billing email: team is None")
        return

    if not member:
        logger.error("Cannot send billing email: member is None")
        return

    try:
        # Build context with base + extra
        context = _get_base_context(team, member)
        context.update(extra_context)

        # Render email content from template
        try:
            html_message = render_to_string(f"billing/emails/{template_name}.html.j2", context)
            plain_message = render_to_string(f"billing/emails/{template_name}.txt", context)
        except Exception as e:
            logger.error("Failed to render email template %s: %s", template_name, e)
            return

        # Send email
        try:
            email = EmailMultiAlternatives(
                subject=subject,
                body=plain_message,
                to=[member.user.email],
                reply_to=["hello@sbomify.com"],
            )
            email.attach_alternative(html_message, "text/html")
            sent = email.send(fail_silently=False)
            if sent:
                logger.info("Sent %s email to %s", template_name, mask_email(member.user.email))
            else:
                logger.error("Failed to deliver %s email to %s", template_name, mask_email(member.user.email))
        except Exception as e:
            logger.error("Failed to send %s email: %s", template_name, e)
            return
    except Exception as e:
        logger.error("Failed to send %s email: %s", template_name, e)
        return


def notify_payment_past_due(team: Workspace, member: Member) -> None:
    """Notify team owner about past due payment."""
    subject = f"Payment past due for {team.name}"
    send_billing_email(team, member, subject, "payment_past_due", {})


def notify_payment_failed(team: Workspace, member: Member, invoice_id: str | None) -> None:
    """Notify team owner about failed payment."""
    subject = f"Payment failed for {team.name}"
    send_billing_email(team, member, subject, "payment_failed", {"invoice_id": invoice_id})


def notify_subscription_cancelled(team: Workspace, member: Member) -> None:
    """Notify team owner about subscription cancellation."""
    subject = "Your sbomify subscription has been canceled"
    send_billing_email(team, member, subject, "subscription_cancelled", {})


def notify_payment_succeeded(team: Workspace, member: Member) -> None:
    """Notify team owner about successful payment."""
    subject = f"Payment received for {team.name}"
    send_billing_email(team, member, subject, "payment_succeeded", {})


def notify_trial_ending(team: Workspace, member: Member, days_remaining: int) -> None:
    """Notify team owner that trial period is ending soon."""
    if days_remaining <= 0:
        # Under a day left, which may still be tomorrow by the clock.
        subject = "Your sbomify trial ends soon"
    elif days_remaining == 1:
        subject = "Your sbomify trial ends tomorrow"
    else:
        subject = f"Your sbomify trial ends in {days_remaining} days"
    send_billing_email(team, member, subject, "trial_ending", {"days_remaining": days_remaining})


def notify_trial_expired(team: Workspace, member: Member) -> None:
    """Notify team owner that trial period has expired."""
    subject = "Your sbomify trial has expired"
    send_billing_email(team, member, subject, "trial_expired", {})


def notify_releases_archived(team_id: int, archived: list[dict[str, str]], limit: int) -> None:
    """Tell owners and admins which releases sbomify archived to keep the workspace within its plan.

    ``archived`` holds each release's ``name`` and the ``path`` of its page.
    """
    team = Workspace.objects.filter(pk=team_id).first()
    if team is None or not archived:
        return
    if len(archived) == 1:
        subject = f"sbomify archived {archived[0]['name']} in {team.name}"
    else:
        subject = f"sbomify archived {len(archived)} releases in {team.name}"
    context = {"releases": archived, "limit": limit}
    notify_billing_managers(team, send_billing_email, subject, "releases_archived", context)


def notify_subscription_ended(team: Workspace, member: Member) -> None:
    """Notify team owner about subscription ending."""
    subject = "Your sbomify subscription has ended"
    send_billing_email(team, member, subject, "subscription_ended", {})
