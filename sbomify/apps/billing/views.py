"""
Views for handling billing-related functionality.
"""

from __future__ import annotations

from typing import Any

import stripe
from django.conf import settings
from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin
from django.db import transaction
from django.http import (
    HttpRequest,
    HttpResponse,
    HttpResponseBadRequest,
    HttpResponseForbidden,
    HttpResponseServerError,
)
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.decorators import method_decorator
from django.views import View
from django.views.decorators.csrf import csrf_exempt
from django.views.generic import TemplateView

from sbomify.apps.core.utils import get_client_ip
from sbomify.apps.teams.models import Workspace
from sbomify.logging import getLogger

from . import billing_processing
from .billing_helpers import (
    RATE_LIMIT,
    RATE_LIMIT_PERIOD,
    acquire_checkout_lock,
    apply_community_downgrade,
    check_rate_limit,
    release_checkout_lock,
    require_billing_manager,
)
from .forms import PublicEnterpriseContactForm
from .models import BillingPlan
from .stripe_client import (
    TERMINAL_SUBSCRIPTION_STATUSES,
    BillingEventTooEarlyError,
    BillingRetryableError,
    StripeError,
    WorkspaceGoneError,
    get_stripe_client,
)
from .stripe_pricing_service import StripePricingService
from .stripe_sync import sync_subscription_from_stripe
from .tasks import send_enterprise_inquiry_email

logger = getLogger(__name__)

# Initialize shared instances
stripe_client = get_stripe_client()
pricing_service = StripePricingService()

VALID_FLOW_TYPES = {"subscription_update", "subscription_cancel"}

CHECKOUT_OUT_OF_DATE = "This checkout is out of date. Your plan has not changed."


class _BaseEnterpriseContactView(View):
    """Base class for enterprise contact forms with shared form processing."""

    template_name: str = ""
    redirect_target: str = ""

    def _get_initial_data(self, request: HttpRequest) -> dict[str, Any]:
        """Override in subclasses for pre-filled data."""
        return {}

    def _get_send_kwargs(self, request: HttpRequest, form_data: dict[str, Any]) -> dict[str, Any]:
        """Override in subclasses for email metadata."""
        return {}

    def get(self, request: HttpRequest) -> HttpResponse:
        form = PublicEnterpriseContactForm(initial=self._get_initial_data(request))
        return self._render(request, form)

    def _get_rate_limit_key(self, request: HttpRequest) -> str:
        """Return a rate-limit key. Subclasses can override."""
        if request.user.is_authenticated:
            return f"enterprise_contact:{request.user.pk}"
        return f"enterprise_contact_ip:{get_client_ip(request) or 'unknown'}"

    def post(self, request: HttpRequest) -> HttpResponse:
        if check_rate_limit(self._get_rate_limit_key(request), limit=RATE_LIMIT, period=RATE_LIMIT_PERIOD):
            messages.error(request, "Too many requests. Please try again later.")
            return redirect(self.redirect_target)

        form = PublicEnterpriseContactForm(request.POST, remoteip=get_client_ip(request))
        if form.is_valid():
            try:
                form_data = form.cleaned_data.copy()
                company_size_field = form.fields["company_size"]
                primary_use_case_field = form.fields["primary_use_case"]
                form_data["company_size_display"] = dict(getattr(company_size_field, "choices", [])).get(
                    form.cleaned_data["company_size"], "N/A"
                )
                form_data["primary_use_case_display"] = dict(getattr(primary_use_case_field, "choices", [])).get(
                    form.cleaned_data["primary_use_case"], "N/A"
                )

                send_kwargs = self._get_send_kwargs(request, form_data)
                send_enterprise_inquiry_email.send(form_data=form_data, **send_kwargs)

                from sbomify.apps.core.posthog_service import capture, get_distinct_id

                distinct_id = get_distinct_id(request)
                if distinct_id != "anonymous":
                    capture(
                        distinct_id,
                        "billing:enterprise_contact_submitted",
                        {"company_size": form.cleaned_data.get("company_size", "")},
                        request=request,
                    )

                messages.success(
                    request,
                    f"Thank you for your inquiry! We'll be in touch with "
                    f"{form.cleaned_data['company_name']} within 1-2 business days.",
                )
                return redirect(self.redirect_target)

            except Exception as e:
                logger.error("Failed to queue enterprise contact email: %s", e)
                messages.error(
                    request,
                    "There was an issue sending your inquiry. Please try again or contact us directly "
                    "at hello@sbomify.com",
                )
        return self._render(request, form)

    def _render(self, request: HttpRequest, form: PublicEnterpriseContactForm) -> HttpResponse:
        return render(
            request,
            self.template_name,
            {
                "form": form,
                "turnstile_site_key": settings.TURNSTILE_SITE_KEY,
                "debug": settings.DEBUG,
            },
        )


class EnterpriseContactView(LoginRequiredMixin, _BaseEnterpriseContactView):
    """Display enterprise contact form and handle submissions."""

    template_name = "billing/enterprise_contact.html.j2"
    redirect_target = "billing:enterprise_contact"

    def _get_initial_data(self, request: HttpRequest) -> dict[str, Any]:
        user = request.user
        initial_data: dict[str, Any] = {}
        if getattr(user, "first_name", None):
            initial_data["first_name"] = user.first_name  # type: ignore[union-attr]
        if getattr(user, "last_name", None):
            initial_data["last_name"] = user.last_name  # type: ignore[union-attr]
        if getattr(user, "email", None):
            initial_data["email"] = user.email  # type: ignore[union-attr]
        return initial_data

    def _get_send_kwargs(self, request: HttpRequest, form_data: dict[str, Any]) -> dict[str, Any]:
        user = request.user
        return {
            "user_email": user.email,  # type: ignore[union-attr]
            "user_name": user.get_full_name() or user.username,  # type: ignore[union-attr]
            "is_public": False,
        }


class PublicEnterpriseContactView(_BaseEnterpriseContactView):
    """Public enterprise contact form accessible without login."""

    template_name = "billing/public_enterprise_contact.html.j2"

    @property
    def redirect_target(self) -> str:  # type: ignore[override]
        # Falls back to "/" for self-hosted instances without WEBSITE_BASE_URL
        return settings.WEBSITE_BASE_URL or "/"

    def _get_send_kwargs(self, request: HttpRequest, form_data: dict[str, Any]) -> dict[str, Any]:
        return {
            "source_ip": get_client_ip(request),
            "user_agent": request.META.get("HTTP_USER_AGENT"),
            "is_public": True,
        }


def _community_refusal(team: Workspace) -> str | None:
    """Why ``team`` cannot move to Community now, or None when it can.

    Called once before the portal opens and again under the workspace lock
    before each write that records Community as the scheduled plan, since
    product, component and seat creation take that lock too.
    """
    from .services.plan_selection import check_downgrade

    community = BillingPlan.objects.filter(key=BillingPlan.KEY_COMMUNITY).first()
    if community and not (downgrade := check_downgrade(team, community)).ok:
        return downgrade.error or "Reduce usage to choose this plan."
    return None


def _scheduled_community_refusal(team: Workspace, subscription_id: Any, cancel_at_period_end: bool) -> str | None:
    """Why Community cannot be recorded as ``team``'s scheduled plan now, or None.

    Asked under the workspace lock, with the subscription and cancellation state
    the caller branched on before taking it. A checkout or webhook that replaced
    or ended that subscription in between must not receive the schedule, so a
    row that no longer matches is refused before usage is counted.
    """
    limits = team.billing_plan_limits or {}
    if (
        not subscription_id
        or limits.get("stripe_subscription_id") != subscription_id
        or bool(limits.get("cancel_at_period_end", False)) != cancel_at_period_end
        or limits.get("subscription_status") in TERMINAL_SUBSCRIPTION_STATUSES
    ):
        return "Your subscription changed while the downgrade was being scheduled. Please review it and try again."
    return _community_refusal(team)


class CreatePortalSessionView(LoginRequiredMixin, View):
    """Create a Stripe Billing Portal session and redirect to it."""

    def get(self, request: HttpRequest, workspace_key: str) -> HttpResponse:
        team = get_object_or_404(Workspace, key=workspace_key)

        can_bill, error_msg = require_billing_manager(team, request.user)
        if not can_bill:
            messages.error(request, error_msg)
            return redirect("core:dashboard")

        stripe_customer_id = (team.billing_plan_limits or {}).get("stripe_customer_id")
        if not stripe_customer_id:
            messages.error(request, "No billing account found. Please subscribe to a plan first.")
            return redirect("billing:select_plan", workspace_key=team.key)

        sync_subscription_from_stripe(team, force_refresh=True)
        team.refresh_from_db()

        billing_limits = team.billing_plan_limits or {}
        sub_id = billing_limits.get("stripe_subscription_id")
        sub_status = billing_limits.get("subscription_status")
        cancel_at_period_end = billing_limits.get("cancel_at_period_end", False)

        if sub_status in TERMINAL_SUBSCRIPTION_STATUSES or not sub_id:
            messages.info(request, "Your subscription has ended. Please select a new plan to continue.")
            return redirect("billing:select_plan", workspace_key=team.key)

        try:
            return_url = request.build_absolute_uri(reverse("core:dashboard"))

            flow_type = request.GET.get("flow_type")
            if flow_type and flow_type not in VALID_FLOW_TYPES:
                flow_type = None
            flow_data: dict[str, Any] | None = None

            # The plan page links an active subscription straight here, so the one
            # move whose target is known, cancelling to Community, is checked here.
            if flow_type == "subscription_cancel" and (refusal := _community_refusal(team)):
                messages.error(request, refusal)
                return redirect("billing:select_plan", workspace_key=team.key)

            if sub_id and sub_status in ["active", "trialing"]:
                if flow_type == "subscription_update" and not cancel_at_period_end:
                    flow_data = {
                        "type": "subscription_update",
                        "subscription_update": {"subscription": sub_id},
                    }
                elif flow_type == "subscription_cancel" and not cancel_at_period_end:
                    flow_data = {
                        "type": "subscription_cancel",
                        "subscription_cancel": {"subscription": sub_id},
                        "after_completion": {
                            "type": "redirect",
                            "redirect": {"return_url": return_url},
                        },
                    }
                elif flow_type == "subscription_cancel" and cancel_at_period_end:
                    if not billing_limits.get("scheduled_downgrade_plan"):
                        with transaction.atomic():
                            team = Workspace.objects.select_for_update().get(pk=team.pk)
                            if refusal := _scheduled_community_refusal(team, sub_id, True):
                                messages.error(request, refusal)
                                return redirect("billing:select_plan", workspace_key=team.key)
                            billing_limits = team.billing_plan_limits or {}
                            billing_limits["scheduled_downgrade_plan"] = "community"
                            team.billing_plan_limits = billing_limits
                            team.save()
                    messages.info(
                        request,
                        "Your subscription is already scheduled for cancellation at the end of the billing period.",
                    )
                    return redirect("billing:select_plan", workspace_key=team.key)
            elif flow_type == "subscription_cancel":
                messages.info(request, "Your subscription has ended. Please select a new plan to continue.")
                return redirect("billing:select_plan", workspace_key=team.key)

            logger.debug("Creating portal session for team %s", workspace_key)
            try:
                session = stripe_client.create_billing_portal_session(
                    stripe_customer_id, return_url, flow_data=flow_data
                )
                return redirect(session.url)
            except StripeError as e:
                error_str = str(e).lower()
                if "already set to be canceled" in error_str or "already scheduled for cancellation" in error_str:
                    logger.info("Subscription already canceled in Stripe for team %s, syncing...", workspace_key)
                    sync_subscription_from_stripe(team, force_refresh=True)
                    team.refresh_from_db()
                    billing_limits = team.billing_plan_limits or {}
                    synced_sub_id = billing_limits.get("stripe_subscription_id")
                    synced_cancel = bool(billing_limits.get("cancel_at_period_end", False))

                    if not billing_limits.get("scheduled_downgrade_plan"):
                        with transaction.atomic():
                            team = Workspace.objects.select_for_update().get(pk=team.pk)
                            if refusal := _scheduled_community_refusal(team, synced_sub_id, synced_cancel):
                                messages.error(request, refusal)
                                return redirect("billing:select_plan", workspace_key=team.key)
                            billing_limits = team.billing_plan_limits or {}
                            billing_limits["scheduled_downgrade_plan"] = "community"
                            billing_limits["cancel_at_period_end"] = True
                            team.billing_plan_limits = billing_limits
                            team.save()

                    messages.info(
                        request,
                        "Your subscription is already scheduled for cancellation at the end of the billing period. "
                        "Your current plan will remain active until then.",
                    )
                    return redirect("billing:select_plan", workspace_key=team.key)
                raise
        except StripeError as e:
            logger.error("Failed to create portal session for team %s: %s", workspace_key, e)
            messages.error(request, "Unable to access billing portal. Please contact support.")
            return redirect("billing:select_plan", workspace_key=team.key)


class SelectPlanView(LoginRequiredMixin, View):
    """Display plan selection page and handle plan selection."""

    def get(self, request: HttpRequest, workspace_key: str) -> HttpResponse:
        team = get_object_or_404(Workspace, key=workspace_key)

        can_bill, error_msg = require_billing_manager(team, request.user)
        if not can_bill:
            messages.error(request, error_msg)
            return redirect("core:dashboard")

        # Where Stripe sends somebody who leaves the checkout without paying.
        if request.GET.get("checkout_cancelled") == "1":
            release_checkout_lock(workspace_key)

        stripe_pricing_data = pricing_service.get_all_plans_pricing(force_refresh=False)

        sync_subscription_from_stripe(team, force_refresh=False)
        team.refresh_from_db()

        return self._render_plan_page(request, team, stripe_pricing_data)

    def post(self, request: HttpRequest, workspace_key: str) -> HttpResponse:
        from .billing_helpers import check_rate_limit
        from .services.plan_selection import check_downgrade

        if check_rate_limit(f"select_plan:{request.user.pk}", limit=RATE_LIMIT, period=RATE_LIMIT_PERIOD):
            messages.error(request, "Too many requests. Please try again later.")
            return redirect("billing:select_plan", workspace_key=workspace_key)

        team = get_object_or_404(Workspace, key=workspace_key)

        can_bill, error_msg = require_billing_manager(team, request.user)
        if not can_bill:
            messages.error(request, error_msg)
            return redirect("core:dashboard")

        stripe_pricing_data = pricing_service.get_all_plans_pricing(force_refresh=False)

        plan_key = request.POST.get("plan")
        billing_period = request.POST.get("billing_period")

        if not plan_key:
            messages.error(request, "Please select a plan")
            return redirect("billing:select_plan", workspace_key=workspace_key)

        if billing_period and billing_period not in ["monthly", "annual"]:
            messages.error(request, "Invalid billing period selected")
            return redirect("billing:select_plan", workspace_key=workspace_key)

        try:
            plan = BillingPlan.objects.get(key=plan_key)
        except BillingPlan.DoesNotExist:
            messages.error(request, "Invalid plan selected")
            return redirect("billing:select_plan", workspace_key=workspace_key)

        if plan.key == BillingPlan.KEY_ENTERPRISE:
            return redirect("billing:enterprise_contact")

        # A sync that fails leaves the stored status standing, so it refuses the
        # change rather than let a stale "canceled" skip the check below and move
        # a workspace Stripe still bills to Community.
        has_subscription = bool((team.billing_plan_limits or {}).get("stripe_subscription_id"))
        if has_subscription and not sync_subscription_from_stripe(team, force_refresh=True):
            messages.error(request, "Could not read the subscription before changing the plan. Please try again.")
            return redirect("billing:select_plan", workspace_key=workspace_key)
        team.refresh_from_db()

        downgrade = check_downgrade(team, plan)
        if not downgrade.ok:
            messages.error(request, downgrade.error or "Reduce usage to choose this plan.")
            return redirect("billing:select_plan", workspace_key=workspace_key)

        billing_limits = team.billing_plan_limits or {}
        stripe_sub_id = billing_limits.get("stripe_subscription_id")
        current_sub_status = billing_limits.get("subscription_status")
        cancel_at_period_end = billing_limits.get("cancel_at_period_end", False)
        scheduled_downgrade_plan = billing_limits.get("scheduled_downgrade_plan")

        if plan.key == BillingPlan.KEY_COMMUNITY and cancel_at_period_end:
            return self._handle_scheduled_downgrade(team, workspace_key, plan, scheduled_downgrade_plan, request)

        if not stripe_sub_id or current_sub_status in TERMINAL_SUBSCRIPTION_STATUSES:
            result = self._handle_subscription_cancel(team, workspace_key, plan, request)
            if result is not None:
                return result

        if stripe_sub_id and current_sub_status in ["active", "trialing"] and not cancel_at_period_end:
            return self._handle_active_subscription_portal(workspace_key, plan, request)

        if plan.key == BillingPlan.KEY_COMMUNITY:
            messages.warning(
                request,
                "Unable to process downgrade. Your subscription status may have changed. "
                "Please refresh the page and try again, or contact support if the issue persists.",
            )
            return redirect("billing:select_plan", workspace_key=workspace_key)

        if plan.key == BillingPlan.KEY_BUSINESS:
            return self._handle_checkout_creation(
                team, workspace_key, plan, billing_period, stripe_pricing_data, request
            )

        messages.error(request, "Unsupported plan selected")
        return redirect("billing:select_plan", workspace_key=workspace_key)

    def _handle_scheduled_downgrade(
        self,
        team: Workspace,
        workspace_key: str,
        plan: BillingPlan,
        scheduled_downgrade_plan: Any,
        request: HttpRequest,
    ) -> HttpResponse:
        """Handle case where subscription already has cancel_at_period_end set."""
        if scheduled_downgrade_plan:
            messages.info(
                request,
                "Your downgrade to Community is already scheduled. "
                "Your current plan will remain active until the end of your billing period.",
            )
        else:
            sub_id = (team.billing_plan_limits or {}).get("stripe_subscription_id")
            with transaction.atomic():
                team = Workspace.objects.select_for_update().get(pk=team.pk)
                # Checked again under the workspace lock, as the immediate move does,
                # against the cancelling subscription this branch was chosen for.
                if refusal := _scheduled_community_refusal(team, sub_id, True):
                    messages.error(request, refusal)
                    return redirect("billing:select_plan", workspace_key=workspace_key)
                billing_limits = team.billing_plan_limits or {}
                billing_limits["scheduled_downgrade_plan"] = "community"
                team.billing_plan_limits = billing_limits
                team.save()
            messages.info(
                request,
                "Your subscription is already scheduled for cancellation at the end of the billing period. "
                "Your current plan will remain active until then.",
            )
        return redirect("billing:select_plan", workspace_key=workspace_key)

    def _handle_subscription_cancel(
        self, team: Workspace, workspace_key: str, plan: BillingPlan, request: HttpRequest
    ) -> HttpResponse | None:
        """Handle plan selection when no active subscription exists."""
        from .services.plan_selection import check_downgrade

        if plan.key == BillingPlan.KEY_COMMUNITY:
            with transaction.atomic():
                team = Workspace.objects.select_for_update().get(pk=team.pk)
                # Checked again under the workspace lock that product, component
                # and seat creation also take. Like the first check, it only applies
                # to a live status, which here means one with no subscription id. A
                # cancelled or absent subscription is never blocked, so it moves to
                # Community whatever its usage.
                downgrade = check_downgrade(team, plan)
                if not downgrade.ok:
                    messages.error(request, downgrade.error or "Reduce usage to choose this plan.")
                    return redirect("billing:select_plan", workspace_key=workspace_key)
                team.billing_plan = plan.key
                existing_limits: dict[str, Any] = (team.billing_plan_limits or {}).copy()
                existing_limits.update(
                    {
                        "max_products": plan.max_products,
                        "max_components": plan.max_components,
                    }
                )
                team.billing_plan_limits = existing_limits
                team.save()
                apply_community_downgrade(team)
            messages.success(request, f"Successfully switched to {plan.name} plan")
            return redirect("core:dashboard")
        return None

    def _handle_active_subscription_portal(
        self, workspace_key: str, plan: BillingPlan, request: HttpRequest
    ) -> HttpResponse:
        """Redirect to Stripe portal for active subscription changes."""
        flow_type = "subscription_update"
        if plan.key == BillingPlan.KEY_COMMUNITY:
            flow_type = "subscription_cancel"

        return redirect(
            reverse("billing:create_portal_session", kwargs={"workspace_key": workspace_key})
            + f"?flow_type={flow_type}"
        )

    def _handle_checkout_creation(
        self,
        team: Workspace,
        workspace_key: str,
        plan: BillingPlan,
        billing_period: str | None,
        stripe_pricing_data: dict[str, dict[str, Any]],
        request: HttpRequest,
    ) -> HttpResponse:
        """Create a Stripe checkout session for a new subscription."""
        if not billing_period:
            messages.error(request, "Please select a billing period")
            return redirect("billing:select_plan", workspace_key=workspace_key)

        if not acquire_checkout_lock(workspace_key):
            messages.info(request, "A checkout is already in progress. Please wait a moment and try again.")
            return redirect("billing:select_plan", workspace_key=workspace_key)

        plan_pricing = stripe_pricing_data.get(plan.key or "", {})

        coupon_id: str | None = None
        if billing_period == "monthly":
            coupon_id = plan_pricing.get("monthly_coupon_id")
        else:
            coupon_id = plan_pricing.get("annual_coupon_id")

        try:
            success_url = (
                request.build_absolute_uri(reverse("billing:billing_return")) + "?session_id={CHECKOUT_SESSION_ID}"
            )
            plan_url = reverse("billing:select_plan", kwargs={"workspace_key": workspace_key})
            cancel_url = request.build_absolute_uri(plan_url + "?checkout_cancelled=1")
            user_email: str = getattr(request.user, "email", "") or ""
            session = pricing_service.create_checkout_session(
                team=team,
                user_email=user_email,
                plan=plan,
                billing_period=billing_period,
                success_url=success_url,
                cancel_url=cancel_url,
                coupon_id=coupon_id,
            )
            return redirect(session.url)
        except StripeError as e:
            release_checkout_lock(workspace_key)
            logger.error("Failed to create checkout session for team %s: %s", workspace_key, e)
            messages.error(request, "Failed to initiate payment. Please try again.")
            return redirect("billing:select_plan", workspace_key=workspace_key)

    def _render_plan_page(
        self,
        request: HttpRequest,
        team: Workspace,
        stripe_pricing_data: dict[str, dict[str, Any]],
    ) -> HttpResponse:
        from .services.plan_selection import build_plan_selection_context

        result = build_plan_selection_context(request, team, stripe_pricing_data)
        return render(request, "billing/select_plan.html.j2", result.value)


class BillingReturnView(LoginRequiredMixin, View):
    """Handle return from Stripe checkout with proper error handling and idempotency."""

    def get(self, request: HttpRequest) -> HttpResponse:
        session_id = request.GET.get("session_id")
        if not session_id:
            messages.error(request, "Invalid checkout session")
            return redirect("core:dashboard")

        logger.info("Processing billing return with session_id: %s...%s", session_id[:8], session_id[-4:])

        workspace_key: str | None = None
        try:
            session = stripe_client.get_checkout_session(session_id)

            # Verify ownership BEFORE processing payment status
            workspace_key = session.metadata.get("team_key")
            if not workspace_key:
                logger.error("No team key found in session metadata")
                messages.error(request, "Invalid checkout session. Please contact support.")
                return redirect("core:dashboard")

            try:
                team_check = Workspace.objects.get(key=workspace_key)
                can_bill, _ = require_billing_manager(team_check, request.user)
                if not can_bill:
                    logger.warning(
                        "User %s attempted billing_return for team %s without billing access",
                        request.user.pk,
                        workspace_key,
                    )
                    messages.error(request, "You do not have permission to manage billing for this workspace.")
                    return redirect("core:dashboard")
            except Workspace.DoesNotExist:
                logger.error("Team %s not found for checkout session %s", workspace_key, session_id)
                messages.error(request, "Workspace not found. Please contact support.")
                return redirect("core:dashboard")

            # Accept "paid" (normal checkout) and "no_payment_required" (trial with card collection)
            if session.payment_status not in {"paid", "no_payment_required"}:
                logger.error("Payment status was not valid: %s", session.payment_status)
                messages.error(request, "Payment was not completed. Please try again.")
                return redirect("billing:select_plan", workspace_key=workspace_key)

            subscription = stripe_client.get_subscription(session.subscription)
            if subscription.status in TERMINAL_SUBSCRIPTION_STATUSES:
                logger.info("Checkout return for a subscription that has ended, team %s", workspace_key)
                messages.info(request, CHECKOUT_OUT_OF_DATE)
                return redirect("core:dashboard")
            customer = stripe_client.get_customer(session.customer)

            plan_key = session.metadata.get("plan_key", BillingPlan.KEY_BUSINESS)

            try:
                with transaction.atomic():
                    team = Workspace.objects.select_for_update().get(key=workspace_key)

                    # Re-verify ownership under lock to prevent TOCTOU race
                    can_bill, _ = require_billing_manager(team, request.user)
                    if not can_bill:
                        messages.error(request, "You do not have permission to manage billing for this workspace.")
                        return redirect("core:dashboard")

                    existing_subscription_id = (team.billing_plan_limits or {}).get("stripe_subscription_id")
                    if existing_subscription_id == subscription.id:
                        logger.info("Subscription %s already processed for team %s", subscription.id, workspace_key)
                        if not team.has_selected_billing_plan:
                            team.has_selected_billing_plan = True
                            team.save(update_fields=["has_selected_billing_plan"])
                        messages.success(request, "Your subscription is already active.")
                        return redirect("core:dashboard")

                    plan: BillingPlan | None = None
                    try:
                        plan = BillingPlan.objects.get(key=plan_key)
                    except BillingPlan.DoesNotExist:
                        logger.error("Plan %s not found for team %s", plan_key, workspace_key)
                        messages.error(
                            request,
                            "Billing plan configuration error. Please contact support.",
                        )
                        return redirect("core:dashboard")

                    # The checkout webhook cancels the subscription this one
                    # replaces, but only if it lands before this return. Whichever
                    # comes first has to, or both subscriptions keep billing.
                    if existing_subscription_id and not billing_processing.replace_stored_subscription(
                        existing_subscription_id, subscription
                    ):
                        logger.info("Checkout return for a superseded subscription, team %s", workspace_key)
                        messages.info(request, CHECKOUT_OUT_OF_DATE)
                        return redirect("core:dashboard")

                    billing_period = "monthly"
                    items_data = getattr(subscription, "items", None)
                    if items_data and hasattr(items_data, "data") and items_data.data:
                        first_item = items_data.data[0]
                        if (
                            first_item.plan
                            and hasattr(first_item.plan, "interval")
                            and first_item.plan.interval == "year"
                        ):
                            billing_period = "annual"

                    billing_limits: dict[str, Any] = {
                        "max_products": plan.max_products,
                        "max_components": plan.max_components,
                        "stripe_customer_id": customer.id,
                        "stripe_subscription_id": subscription.id,
                        "billing_period": billing_period,
                        "subscription_status": subscription.status,
                        "last_updated": timezone.now().isoformat(),
                    }

                    from .stripe_sync import get_period_end_from_subscription

                    next_billing_date = get_period_end_from_subscription(subscription)
                    if next_billing_date:
                        billing_limits["next_billing_date"] = next_billing_date

                    cancel_at = getattr(subscription, "cancel_at", None)
                    if hasattr(subscription, "cancel_at_period_end"):
                        billing_limits["cancel_at_period_end"] = subscription.cancel_at_period_end
                    elif cancel_at and cancel_at > 0:
                        billing_limits["cancel_at_period_end"] = True

                    # Persist trial metadata so UI/emails can display trial state
                    if subscription.status == "trialing":
                        billing_limits["is_trial"] = True
                        trial_end = getattr(subscription, "trial_end", None)
                        if trial_end:
                            billing_limits["trial_end"] = trial_end

                    team.billing_plan = plan.key
                    team.billing_plan_limits = billing_limits
                    team.has_selected_billing_plan = True
                    team.save()

                    sync_subscription_from_stripe(team, force_refresh=True)

                    logger.info(
                        "Successfully updated billing information for team %s",
                        workspace_key,
                    )
                    messages.success(request, f"Successfully activated {plan.name} plan")
                    return redirect("core:dashboard")

            except Workspace.DoesNotExist:
                logger.error("Team %s not found for checkout session %s", workspace_key, session_id)
                messages.error(request, "Workspace not found. Please contact support.")
                return redirect("core:dashboard")

        except StripeError as e:
            logger.exception("Stripe error processing checkout return: %s", e)
            messages.error(
                request,
                "Payment processing error. Please contact support if the issue persists.",
            )
            return redirect("core:dashboard")
        except Exception as e:
            logger.exception("Unexpected error processing checkout return: %s", e)
            messages.error(request, "An unexpected error occurred. Please contact support.")
            return redirect("core:dashboard")
        finally:
            if workspace_key:
                release_checkout_lock(workspace_key)


class CheckoutSuccessView(TemplateView):
    """Handle successful checkout completion."""

    template_name = "billing/checkout_success.html.j2"


class CheckoutCancelView(TemplateView):
    """Handle cancelled checkout."""

    template_name = "billing/checkout_cancel.html.j2"


@method_decorator(csrf_exempt, name="dispatch")
class StripeWebhookView(View):
    """Handle Stripe webhook events."""

    def post(self, request: HttpRequest) -> HttpResponse:
        content_type = request.content_type or ""
        if not content_type.startswith("application/json"):
            return HttpResponseBadRequest("Invalid content type")

        webhook_secret = settings.STRIPE_WEBHOOK_SECRET
        if not webhook_secret:
            logger.error("STRIPE_WEBHOOK_SECRET is not configured — rejecting webhook")
            return HttpResponseServerError("Webhook endpoint not configured")

        signature = request.headers.get("Stripe-Signature")
        if not signature:
            logger.error("No Stripe signature found in request headers")
            return HttpResponseForbidden("No Stripe signature found")

        # Phase 1: Verify signature — 403 on failure (Stripe won't retry 4xx)
        try:
            event = stripe_client.construct_webhook_event(request.body, signature, webhook_secret)
        except (StripeError, stripe.error.SignatureVerificationError):
            logger.error("Webhook signature verification failed")
            return HttpResponseForbidden("Invalid signature")

        # Phase 2: Process event. Acknowledge (200) only genuinely terminal business
        # errors; return 5xx for retryable/unexpected failures so Stripe re-delivers.
        try:
            if event.type == "checkout.session.completed":
                session = event.data.object
                billing_processing.handle_checkout_completed(session)
            elif event.type in ("customer.subscription.updated", "customer.subscription.trial_will_end"):
                # trial_will_end is the only notice Stripe sends as a trial runs
                # down, three days out. Nothing else generates an update in that
                # window, so without it the trial-ending email only went out if
                # some unrelated change happened to land first. The event carries
                # the subscription, so the same handler reads it.
                subscription = event.data.object
                billing_processing.handle_subscription_updated(subscription, event=event)
            elif event.type == "customer.subscription.deleted":
                subscription = event.data.object
                billing_processing.handle_subscription_deleted(subscription, event=event)
            elif event.type == "invoice.payment_succeeded":
                invoice = event.data.object
                billing_processing.handle_payment_succeeded(invoice, event=event)
            elif event.type == "invoice.payment_failed":
                invoice = event.data.object
                billing_processing.handle_payment_failed(invoice, event=event)
            elif event.type in ("price.updated", "price.created"):
                price = event.data.object
                billing_processing.handle_price_updated(price, event=event)
            else:
                logger.info("Unhandled event type: %s", event.type)

            return HttpResponse(status=200)

        except BillingEventTooEarlyError as e:
            logger.warning("Webhook arrived before the event it depends on (Stripe will retry): %s", e)
            return HttpResponse(status=503)
        except BillingRetryableError as e:
            # Transient/recoverable failure — do NOT acknowledge, let Stripe retry.
            # 503 (vs the 500 below) is deliberate: it flags an *anticipated* transient
            # condition for ops, distinct from an unexpected crash. Both are non-2xx, so
            # Stripe re-delivers either way.
            # exc_info captures the chained root cause (these are raised `from e`).
            logger.error("Retryable webhook error (Stripe will retry): %s", e, exc_info=True)
            return HttpResponse(status=503)
        except WorkspaceGoneError as e:
            # Caught before StripeError, as BillingRetryableError is: terminal and
            # acknowledged the same way, but nothing here is broken. The workspace
            # was deleted, which cancels its subscription, and this is Stripe saying
            # so after the row has gone.
            logger.warning("Webhook for a workspace that no longer exists (acknowledged): %s", e)
            return HttpResponse(status=200)
        except StripeError as e:
            logger.error("Stripe business logic error (acknowledged): %s", e)
            return HttpResponse(status=200)
        except Exception as e:
            # Unexpected/unclassified error — 500 so Stripe retries and ops gets paged.
            logger.exception("Unexpected webhook error: %s", e)
            return HttpResponse(status=500)
