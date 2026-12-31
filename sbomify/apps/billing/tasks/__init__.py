from __future__ import annotations

import hashlib
from smtplib import SMTPException
from typing import Any

import dramatiq
from django.conf import settings
from django.core.mail import EmailMessage
from django.utils import timezone
from dramatiq.errors import Retry
from dramatiq.middleware import Interrupt

from sbomify.logging import getLogger
from sbomify.task_utils import record_task_breadcrumb

from ..config import is_billing_enabled

logger = getLogger(__name__)


# Twelve retries, each about twice as long after the last, span an outage of half a day.
@dramatiq.actor(queue_name="default", max_retries=12, on_retry_exhausted="report_abandoned_cleanup")
def cleanup_stripe_for_deleted_workspace(
    subscription_id: str | None,
    customer_id: str | None,
    workspace_key: str,
) -> None:
    """Cancel a deleted workspace's subscription and remove its Stripe customer.

    Runs here rather than in the request that deleted the workspace: the row is
    already gone by then, so a slow or failing Stripe call could only hold a web
    worker open, and a proxy timing the request out would leave the subscription
    live with nothing left to retry it.

    A permanent failure logs CRITICAL and stops, because retrying cannot help
    and the subscription needs a person. Anything else is left to raise so
    dramatiq retries it, and ``report_abandoned_cleanup`` speaks up when the
    retries run out.
    """
    from sbomify.apps.core.services.account_deletion import cleanup_stripe_for_workspace

    if cleanup_stripe_for_workspace(subscription_id, customer_id):
        return
    logger.critical(
        "Stripe cleanup failed for deleted workspace %s; its subscription may still bill",
        workspace_key,
    )


@dramatiq.actor(queue_name="default", max_retries=3)
def deliver_billing_email(
    team_id: int,
    member_id: int,
    subject: str,
    template_name: str,
    extra_context: dict[str, Any],
) -> None:
    """Render and send one billing email off the request that triggered it.

    Stripe asks for a webhook to be answered before slow work, and an SMTP
    round trip per recipient is the slowest thing these handlers do. Only
    delivery moves here: the database work that decides the webhook's 200 or
    5xx still runs inline, so that contract is unchanged.
    """
    from sbomify.apps.billing.email_notifications import render_and_send_billing_email
    from sbomify.apps.teams.models import Member, Workspace

    team = Workspace.objects.filter(pk=team_id).first()
    # Scoped to the workspace, so mismatched ids cannot address the right person
    # with another workspace's name and billing links in the body.
    member = Member.objects.filter(pk=member_id, team_id=team_id).select_related("user").first()
    if team is None or member is None:
        # The workspace or the membership went away between queueing and now.
        logger.info("Skipping billing email %s: the workspace or member no longer exists", template_name)
        return

    render_and_send_billing_email(team, member, subject, template_name, extra_context)


@dramatiq.actor(queue_name="default", max_retries=3, on_retry_exhausted="report_unsent_enterprise_inquiry")
def send_enterprise_inquiry_email(
    form_data: dict[str, Any],
    user_email: str | None = None,
    user_name: str | None = None,
    source_ip: str | None = None,
    user_agent: str | None = None,
    is_public: bool = False,
) -> None:
    """
    Send enterprise inquiry emails asynchronously.

    The message holds what somebody typed into the form, so no log line and no
    error raised here may carry it: see ``sentry_config.PERSONAL_DATA_ACTORS``.
    """
    from ..billing_helpers import check_rate_limit, mask_email

    try:
        record_task_breadcrumb("send_enterprise_inquiry_email", "start", data={"is_public": is_public})
        company_name = form_data.get("company_name")

        # Construct subject
        if is_public:
            subject = f"Enterprise Inquiry from {company_name} (Public Form)"
        else:
            subject = f"Enterprise Inquiry from {company_name}"

        # Construct message content
        # We reconstruct the logic from the view here
        company_size = form_data.get("company_size_display", "N/A")
        industry = form_data.get("industry") or "Not specified"

        first_name = form_data.get("first_name")
        last_name = form_data.get("last_name")
        email = form_data.get("email")
        phone = form_data.get("phone") or "Not provided"
        job_title = form_data.get("job_title") or "Not specified"

        primary_use_case = form_data.get("primary_use_case_display", "N/A")
        timeline = form_data.get("timeline") or "Not specified"
        message = form_data.get("message")
        newsletter_signup = "Yes" if form_data.get("newsletter_signup") else "No"

        submitted_at = timezone.now().strftime("%Y-%m-%d %H:%M:%S UTC")

        message_content = f"""
New Enterprise Plan Inquiry{" (Public Form)" if is_public else ""}

Company Information:
- Company Name: {company_name}
- Company Size: {company_size}
- Industry: {industry}

Contact Information:
- Name: {first_name} {last_name}
- Email: {email}
- Phone: {phone}
- Job Title: {job_title}

Implementation Details:
- Primary Use Case: {primary_use_case}
- Timeline: {timeline}

Message:
{message}

Newsletter Signup: {newsletter_signup}

"""
        if is_public:
            message_content += f"""
Submitted from: Public Enterprise Contact Form
Submitted at: {submitted_at}
Source IP: {source_ip or "Unknown"}
User Agent: {user_agent or "Unknown"}
"""
        else:
            message_content += f"""
Submitted by user: {user_email} ({user_name})
Submitted at: {submitted_at}
"""

        # Send email to sales team. Reply-to is the prospect so a reply reaches
        # them rather than bouncing back to the sales inbox.
        sales_email = EmailMessage(
            subject=subject,
            body=message_content,
            from_email=settings.DEFAULT_FROM_EMAIL,
            to=[settings.ENTERPRISE_SALES_EMAIL],
            reply_to=[str(email)] if email else [settings.ENTERPRISE_SALES_EMAIL],
        )
        sales_email.send(fail_silently=False)

        # Send confirmation email to the user. Anybody can enter any address, so it holds
        # nothing that was typed into the form and goes to an address once a day.
        confirmation_subject = "Thank you for your Enterprise inquiry"

        if is_public:
            intro = (
                "Thank you for your interest in sbomify Enterprise! "
                "We've received your inquiry and our sales team will reach out to you within 1-2 business days."
            )
            body = (
                "Our team will review your requirements and discuss how sbomify "
                "Enterprise can meet your specific needs."
            )
        else:
            intro = (
                "Thank you for your interest in sbomify Enterprise. "
                "We have received your inquiry and will get back to you within 1-2 business days."
            )
            body = (
                "Our sales team will review your requirements and reach out to discuss how sbomify "
                "Enterprise can meet your specific needs."
            )

        confirmation_message = f"""Hello,

{intro}

{body}

Best regards,
The sbomify Team

---
You can reply to this email and we'll receive your message at {settings.ENTERPRISE_SALES_EMAIL}
"""

        confirmation_email = EmailMessage(
            subject=confirmation_subject,
            body=confirmation_message,
            from_email=settings.DEFAULT_FROM_EMAIL,
            to=[str(email)],
            reply_to=[settings.ENTERPRISE_SALES_EMAIL],
        )
        address = hashlib.sha256(str(email).lower().encode()).hexdigest()
        if not check_rate_limit(f"enterprise_confirmation:{address}", limit=1, period=24 * 60 * 60):
            confirmation_email.send(fail_silently=True)

        logger.info("Successfully processed enterprise inquiry from %s", mask_email(str(email)))
        record_task_breadcrumb("send_enterprise_inquiry_email", "sent", data={"email": mask_email(str(email))})

    except (SMTPException, ConnectionError, TimeoutError, OSError, Interrupt) as e:
        # Transient network/SMTP errors - let Dramatiq retry. For anything but a Retry
        # its worker logs the whole message, and Sentry gets the variables above.
        logger.warning("Transient error sending enterprise inquiry email: %s", type(e).__name__)
        record_task_breadcrumb("send_enterprise_inquiry_email", "retryable_error", level="warning")
        raise Retry("The enterprise inquiry could not be sent") from e
    except Exception as e:
        # Permanent errors (e.g., invalid email format, configuration issues)
        # Log and don't retry to avoid infinite loops
        logger.error("Permanent error processing enterprise inquiry email: %s", type(e).__name__)
        record_task_breadcrumb("send_enterprise_inquiry_email", "error", level="error")


@dramatiq.actor(queue_name="default", max_retries=3)
def report_unsent_enterprise_inquiry(message: dict[str, Any], retry_info: dict[str, Any]) -> None:
    """Say that an inquiry never reached the sales team, for ``on_retry_exhausted``."""
    logger.critical(
        "Enterprise inquiry %s was not sent after %s retries. Its message is in the dead letter queue.",
        message["message_id"],
        retry_info["max_retries"],
    )


@dramatiq.actor(queue_name="billing", max_retries=1, time_limit=600000)  # 10 minutes
def sync_active_subscriptions_task() -> None:
    """Queue a safety-net sync for every workspace that has a Stripe subscription.

    Subscription data is normally kept current by Stripe webhooks
    (customer.subscription.updated / invoice.*). This task — scheduled daily by
    ``billing.cron.daily_subscription_sync`` — is the fallback for missed/failed
    webhooks, and replaces the per-request Stripe sync that used to run inside
    the ``team_context`` context processor on every authenticated page load.

    Each workspace gets a task of its own, so no number of them reaches the time
    limit and leaves the rest without a sync.
    """
    from sbomify.apps.billing.models import BillingPlan
    from sbomify.apps.billing.stripe_client import TERMINAL_SUBSCRIPTION_STATUSES
    from sbomify.apps.teams.models import Workspace

    record_task_breadcrumb("sync_active_subscriptions_task", "start")
    if not is_billing_enabled():
        logger.info("Billing is not enabled, skipping subscription sync")
        return

    # JSON path lookup (portable across SQLite/Postgres, unlike has_key) — also
    # naturally excludes a null subscription id.
    workspaces = Workspace.objects.filter(billing_plan_limits__stripe_subscription_id__isnull=False)

    queued = 0
    for pk, plan, limits in workspaces.values_list("pk", "billing_plan", "billing_plan_limits").iterator():
        status = (limits or {}).get("subscription_status")
        # Ended and already on Community: Stripe has nothing left to say about it.
        if plan == BillingPlan.KEY_COMMUNITY and status in TERMINAL_SUBSCRIPTION_STATUSES:
            continue
        sync_workspace_subscription_task.send(pk)
        queued += 1

    logger.info("Subscription sync queued for %d workspaces", queued)


@dramatiq.actor(queue_name="billing", max_retries=1, time_limit=60000)  # 1 minute
def sync_workspace_subscription_task(workspace_pk: int) -> None:
    """Bring one workspace's stored subscription in line with Stripe."""
    from sbomify.apps.billing.stripe_sync import sync_subscription_from_stripe
    from sbomify.apps.teams.models import Workspace

    # The workspace or its subscription can be gone since the task was queued.
    team = Workspace.objects.filter(pk=workspace_pk).first()
    if team is None or not (team.billing_plan_limits or {}).get("stripe_subscription_id"):
        return
    # The sync returns False for a failed request, and the Stripe library sends each only once.
    if not sync_subscription_from_stripe(team, force_refresh=True):
        raise Retry("The subscription could not be synced")


@dramatiq.actor(queue_name="billing", max_retries=1, time_limit=600000)  # 10 minutes
def check_stale_trials_task() -> None:
    """
    Check for stale trial subscriptions and sync them with Stripe.

    This task acts as a safety net for missed webhooks by:
    1. Finding teams with trials that appear expired (trial_end in past)
    2. Fetching actual subscription status from Stripe
    3. Updating local database to match Stripe's state

    This is a defensive measure - normally trial expiration is handled by
    Stripe webhooks, but this catches cases where webhooks were missed.
    """
    from sbomify.apps.billing.billing_helpers import downgrade_ended_subscription, store_subscription_status
    from sbomify.apps.billing.stripe_client import (
        TERMINAL_SUBSCRIPTION_STATUSES,
        StripeClient,
        StripeError,
        StripeResourceMissingError,
    )
    from sbomify.apps.billing.stripe_sync import reconcile_missing_subscription
    from sbomify.apps.teams.models import Workspace

    record_task_breadcrumb("check_stale_trials_task", "start")
    if not is_billing_enabled():
        logger.info("Billing is not enabled, skipping stale trials check")
        return

    stripe_client = StripeClient()
    now_timestamp = int(timezone.now().timestamp())

    # Find teams with stale trials
    teams_with_subscriptions = Workspace.objects.exclude(billing_plan_limits__isnull=True).filter(
        billing_plan_limits__has_key="stripe_subscription_id"
    )

    stale_teams: list[Workspace] = []
    for team in teams_with_subscriptions:
        limits: dict[str, Any] = team.billing_plan_limits or {}
        # Check if it looks like a trial that should have ended
        if limits.get("is_trial") or limits.get("subscription_status") == "trialing":
            trial_end = limits.get("trial_end")
            if trial_end and trial_end < now_timestamp:
                stale_teams.append(team)

    if not stale_teams:
        logger.info("No stale trials found")
        return

    logger.info("Found %d teams with potentially stale trials", len(stale_teams))

    synced_count = 0
    error_count = 0
    missing_count = 0

    for team in stale_teams:
        limits = team.billing_plan_limits or {}
        subscription_id = limits.get("stripe_subscription_id")
        if not subscription_id:
            continue

        try:
            # Fetch actual subscription from Stripe
            subscription = stripe_client.get_subscription(subscription_id)

            # Get Stripe's actual state
            stripe_status = subscription.status
            stripe_is_trial = stripe_status == "trialing"

            # Get current local state
            local_status = limits.get("subscription_status")
            local_is_trial = limits.get("is_trial", False)

            # Check if update needed
            if (local_status != stripe_status or local_is_trial != stripe_is_trial) and store_subscription_status(
                team, stripe_status
            ):
                logger.info(
                    "Synced stale trial for team %s: status changed, is_trial=%s",
                    team.key,
                    stripe_is_trial,
                )
                synced_count += 1

            if stripe_status in TERMINAL_SUBSCRIPTION_STATUSES:
                downgrade_ended_subscription(team.pk, subscription_id)

        except StripeResourceMissingError:
            # The stored id refers to nothing at Stripe, and re-asking gets the
            # same answer on every sweep — which is what made one broken
            # reference a permanent daily error line per workspace.
            #
            # Settled through the same reconciliation the subscription sync
            # already uses, rather than a marker that only silences this sweep.
            # It re-reads the row under select_for_update, so a checkout landing
            # during the Stripe round trip is not reverted by a stale copy, and
            # it clears stripe_subscription_id — which both sweeps select on, so
            # the workspace drops out of them without anything having to
            # remember why, and re-enters on its own once a new subscription is
            # stored.
            #
            # The id is deliberately not in the message: the workspace key
            # locates the row, and a billing identifier in log aggregation buys
            # nothing. CodeQL flags it too.
            # Reported from what actually happened. Reconciliation no-ops when
            # the workspace's subscription changed during the Stripe round
            # trip, and announcing "marked canceled and cleared" for that would
            # describe a write that did not occur — and count it, so the sweep
            # summary would overstate how many workspaces it settled.
            if reconcile_missing_subscription(team, subscription_id):
                logger.warning(
                    "Workspace %s referenced a subscription that no longer exists at Stripe; "
                    "marked canceled and cleared the dangling reference",
                    team.key,
                )
                missing_count += 1
        except StripeError as e:
            logger.error("Failed to sync team %s: %s", team.key, e)
            error_count += 1
        except Exception as e:
            logger.exception("Unexpected error syncing team %s: %s", team.key, e)
            error_count += 1

    logger.info(
        "Stale trials check complete: synced=%d, errors=%d, missing_subscriptions=%d",
        synced_count,
        error_count,
        missing_count,
    )
