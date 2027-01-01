from __future__ import annotations

from typing import TYPE_CHECKING, Any

from django import forms
from django.contrib import admin
from django.db.models import QuerySet
from django.http import HttpRequest
from django.utils.html import format_html, format_html_join
from django.utils.safestring import SafeString

from sbomify.apps.billing.models import BillingPlan

from .models import Invitation, Member, Workspace

if TYPE_CHECKING:
    _TeamFormBase = forms.ModelForm[Workspace]
    _TeamAdminBase = admin.ModelAdmin[Workspace]
    _MemberAdminBase = admin.ModelAdmin[Member]
    _InvitationAdminBase = admin.ModelAdmin[Invitation]
else:
    _TeamFormBase = forms.ModelForm
    _TeamAdminBase = admin.ModelAdmin
    _MemberAdminBase = admin.ModelAdmin
    _InvitationAdminBase = admin.ModelAdmin


class TeamAdminForm(_TeamFormBase):
    """Custom form for Team admin with billing plan dropdown."""

    class Meta:
        model = Workspace
        fields = "__all__"

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)

        # Create choices for billing_plan field
        billing_plan_choices: list[tuple[str, str]] = [("", "---------")]

        # Get all available billing plans
        for plan in BillingPlan.objects.all():
            label = f"{plan.name}"
            if plan.description:
                label += f" - {plan.description}"
            billing_plan_choices.append((plan.key or "", label))

        # Override the billing_plan field with a Select widget
        self.fields["billing_plan"] = forms.ChoiceField(
            choices=billing_plan_choices, required=False, help_text="Select the billing plan for this workspace"
        )

        # Make branding_info not required since it's user-managed
        if "branding_info" in self.fields:
            self.fields["branding_info"].required = False
            self.fields["branding_info"].help_text = "User-managed branding information"

        # Make billing_plan_limits not required - it will be auto-populated
        if "billing_plan_limits" in self.fields:
            self.fields["billing_plan_limits"].required = False
            self.fields["billing_plan_limits"].help_text = "Auto-populated based on selected billing plan"

    def clean(self) -> dict[str, Any]:
        """Auto-populate billing plan limits based on selected plan."""
        cleaned_data = super().clean() or {}
        billing_plan = cleaned_data.get("billing_plan")

        if billing_plan:
            try:
                plan = BillingPlan.objects.get(key=billing_plan)

                # Auto-populate billing plan limits based on the selected plan
                billing_plan_limits: dict[str, Any] = {}

                # Set plan limits
                if plan.max_products is not None:
                    billing_plan_limits["max_products"] = plan.max_products
                if plan.max_components is not None:
                    billing_plan_limits["max_components"] = plan.max_components

                # For enterprise plans, preserve existing Stripe IDs if they exist
                if billing_plan == "enterprise":
                    existing_limits = self.instance.billing_plan_limits or {}
                    if existing_limits:
                        billing_plan_limits["stripe_customer_id"] = existing_limits.get("stripe_customer_id")
                        billing_plan_limits["stripe_subscription_id"] = existing_limits.get("stripe_subscription_id")

                cleaned_data["billing_plan_limits"] = billing_plan_limits

            except BillingPlan.DoesNotExist:
                pass
        else:
            # If no billing plan selected, clear the limits
            cleaned_data["billing_plan_limits"] = None

        return cleaned_data


@admin.register(Workspace)
class TeamAdmin(_TeamAdminBase):
    """Admin configuration for Team model."""

    form = TeamAdminForm

    list_display = (
        "name",
        "key",
        "billing_plan_display",
        "member_count",
        "custom_domain_display",
        "is_public",
        "has_completed_wizard",
        "created_at",
        "billing_status_display",
    )

    list_filter = (
        "billing_plan",
        "custom_domain_validated",
        "has_completed_wizard",
        "is_public",
        "created_at",
    )

    search_fields = (
        "name",
        "key",
        "billing_plan",
        "custom_domain",
        "onboarding_goal",
    )

    readonly_fields = (
        "created_at",
        "member_count",
        "billing_status_display",
        "billing_plan_display",
        "custom_domain_status_display",
        "branding_info",
        "billing_plan_limits",
        "onboarding_goal",
    )

    fieldsets = (
        (
            "Basic Information",
            {
                "fields": (
                    "name",
                    "key",
                    "has_completed_wizard",
                    "is_public",
                    "created_at",
                )
            },
        ),
        (
            "Onboarding",
            {
                "fields": ("onboarding_goal",),
                "description": (
                    'Free-text answer to the wizard\'s "What are you trying to accomplish?" prompt. Read-only.'
                ),
            },
        ),
        (
            "Billing",
            {
                "fields": (
                    "billing_plan",
                    "billing_plan_display",
                    "billing_plan_limits",
                    "billing_status_display",
                ),
                "description": (
                    "Billing and subscription information for this workspace. "
                    "Plan limits are auto-populated based on selected plan."
                ),
            },
        ),
        (
            "Custom Domain",
            {
                "fields": (
                    "custom_domain",
                    "custom_domain_validated",
                    "custom_domain_status_display",
                    "custom_domain_verification_failures",
                    "custom_domain_last_checked_at",
                ),
                "description": (
                    "Custom domain configuration for this workspace. Available on Business and Enterprise plans."
                ),
            },
        ),
        (
            "Branding",
            {
                "fields": ("branding_info",),
                "classes": ("collapse",),
                "description": "User-managed branding settings. This is read-only in admin.",
            },
        ),
    )

    @admin.display(description="Members")
    def member_count(self, obj: Workspace) -> str:
        """Display the number of members in the team."""
        count = obj.members.count()
        return format_html('<span style="color: #417690;">{} member{}</span>', count, "s" if count != 1 else "")

    @admin.display(description="Billing Plan")
    def billing_plan_display(self, obj: Workspace) -> str:
        """Display billing plan with enhanced formatting."""
        if not obj.billing_plan:
            return format_html('<span style="color: #666;">{}</span>', "No plan")

        try:
            plan = BillingPlan.objects.get(key=obj.billing_plan)
            return format_html(
                '<span style="color: #28a745; font-weight: bold;">{}</span><br><small style="color: #666;">{}</small>',
                plan.name,
                plan.description or "No description",
            )
        except BillingPlan.DoesNotExist:
            return format_html('<span style="color: #dc3545;">Invalid plan: {}</span>', obj.billing_plan)

    @admin.display(description="Billing Status")
    def billing_status_display(self, obj: Workspace) -> str:
        """Display billing status information."""
        if not obj.billing_plan_limits:
            return format_html('<span style="color: #666;">{}</span>', "No billing data")

        limits = obj.billing_plan_limits
        stripe_customer = limits.get("stripe_customer_id")
        stripe_subscription = limits.get("stripe_subscription_id")

        if stripe_customer and stripe_subscription:
            return format_html(
                '<span style="color: #28a745;">✓ Active</span><br>'
                "<small>Customer: {}</small><br>"
                "<small>Subscription: {}</small>",
                stripe_customer[:12] + "..." if len(stripe_customer) > 12 else stripe_customer,
                stripe_subscription[:12] + "..." if len(stripe_subscription) > 12 else stripe_subscription,
            )
        else:
            return format_html('<span style="color: #ffc107;">{}</span>', "⚠ Setup incomplete")

    @admin.display(description="Custom Domain")
    def custom_domain_display(self, obj: Workspace) -> str:
        """Display custom domain with validation status."""
        if not obj.custom_domain:
            return format_html('<span style="color: #666;">{}</span>', "—")

        if obj.custom_domain_validated:
            return format_html(
                '<span style="color: #28a745;">✓</span> <span style="color: #417690;">{}</span>',
                obj.custom_domain,
            )
        else:
            return format_html(
                '<span style="color: #ffc107;">⚠</span> <span style="color: #666;">{}</span>',
                obj.custom_domain,
            )

    @admin.display(description="Domain Status")
    def custom_domain_status_display(self, obj: Workspace) -> str:
        """Display detailed custom domain status."""
        if not obj.custom_domain:
            return format_html('<span style="color: #666;">{}</span>', "No custom domain configured")

        status_parts = []

        if obj.custom_domain_validated:
            status_parts.append(
                format_html('<span style="color: #28a745; font-weight: bold;">{}</span>', "✓ Validated")
            )
        else:
            status_parts.append(
                format_html('<span style="color: #ffc107; font-weight: bold;">{}</span>', "⚠ Pending Validation")
            )

        if obj.custom_domain_verification_failures > 0:
            status_parts.append(
                format_html(
                    '<small style="color: #dc3545;">Verification failures: {}</small>',
                    obj.custom_domain_verification_failures,
                )
            )

        if obj.custom_domain_last_checked_at:
            from django.utils.timesince import timesince

            status_parts.append(
                format_html(
                    '<small style="color: #666;">Last checked: {} ago</small>',
                    timesince(obj.custom_domain_last_checked_at),
                )
            )

        return format_html_join(SafeString("<br>"), "{}", ((part,) for part in status_parts))

    def get_queryset(self, request: HttpRequest) -> QuerySet[Workspace]:
        """Optimize queryset with prefetch_related for members."""
        return super().get_queryset(request).prefetch_related("members")


@admin.register(Member)
class MemberAdmin(_MemberAdminBase):
    """Admin configuration for Member model."""

    list_display = (
        "user",
        "team",
        "role",
        "is_default_team",
        "joined_at",
    )

    list_filter = (
        "role",
        "is_default_team",
        "joined_at",
    )

    search_fields = (
        "user__username",
        "user__email",
        "user__first_name",
        "user__last_name",
        "team__name",
    )

    readonly_fields = ("joined_at",)

    def get_queryset(self, request: HttpRequest) -> QuerySet[Member]:
        """Optimize queryset with select_related."""
        return super().get_queryset(request).select_related("user", "team")


@admin.register(Invitation)
class InvitationAdmin(_InvitationAdminBase):
    """Admin configuration for Invitation model."""

    list_display = (
        "email",
        "team",
        "role",
        "created_at",
        "expires_at",
        "expiry_status",
    )

    list_filter = (
        "role",
        "created_at",
        "expires_at",
    )

    search_fields = (
        "email",
        "team__name",
    )

    readonly_fields = ("created_at", "expiry_status")

    @admin.display(description="Status")
    def expiry_status(self, obj: Invitation) -> str:
        """Display expiration status."""
        if obj.has_expired:
            return format_html('<span style="color: #dc3545;">{}</span>', "✗ Expired")
        else:
            return format_html('<span style="color: #28a745;">{}</span>', "✓ Valid")

    def get_queryset(self, request: HttpRequest) -> QuerySet[Invitation]:
        """Optimize queryset with select_related."""
        return super().get_queryset(request).select_related("team")
