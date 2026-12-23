from __future__ import annotations

from typing import Any, cast

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin
from django.db import IntegrityError, transaction
from django.http import HttpRequest, HttpResponse, HttpResponseForbidden
from django.shortcuts import redirect, render
from django.utils.decorators import method_decorator
from django.views import View
from django.views.decorators.cache import never_cache

from sbomify.apps.billing.models import BillingPlan
from sbomify.apps.billing.plan_features import PLAN_FEATURES
from sbomify.apps.billing.stripe_sync import sync_subscription_from_stripe
from sbomify.apps.billing.team_pricing_service import QuotaDisplay, TeamPricingService
from sbomify.apps.core.authz import ADMINISTER, READ_INTERNAL, ROLE_ADMIN, ROLE_DESCRIPTIONS, ROLE_OWNER
from sbomify.apps.core.domain.exceptions import PermissionDeniedError
from sbomify.apps.core.errors import error_response
from sbomify.apps.core.models import User
from sbomify.apps.core.url_utils import build_custom_domain_url
from sbomify.apps.security_reports.intake import program_settings, set_program
from sbomify.apps.teams.apis import get_team, list_contact_profiles
from sbomify.apps.teams.forms import ChangeMemberRoleForm, DeleteInvitationForm, DeleteMemberForm
from sbomify.apps.teams.models import ContactProfileContact, Invitation, Member, Workspace
from sbomify.apps.teams.permissions import TeamRoleRequiredMixin, assignable_roles_for
from sbomify.apps.teams.queries import get_member_role_by_key, get_pending_invitations_for_user
from sbomify.apps.teams.services.settings_page import build_panel_context, profiles_context
from sbomify.apps.teams.utils import refresh_current_team_session
from sbomify.logging import getLogger

# Enough to clear a burst of concurrent NDA uploads; each attempt re-reads the
# versions in use, so a losing insert only ever has to step past what committed.
NDA_VERSION_ALLOCATION_ATTEMPTS = 5

logger = getLogger(__name__)


@method_decorator(never_cache, name="dispatch")
class TeamSettingsView(TeamRoleRequiredMixin, LoginRequiredMixin, View):
    # READ_INTERNAL, not MANAGE: this route only has to let a role reach the
    # page, and which sections it then sees is decided per-tab by
    # visible_tabs(). Gating the route at MANAGE meant an operator got a 403
    # before the tab filter ran, including for the API tokens tab the registry
    # offers it -- and a token is how the triage API is reached at all. The
    # individual workspace-setting actions stay where they were.
    # Which sections they actually see is decided per-tab by visible_tabs(), and
    # every POST sub-action re-checks ADMINISTER for itself.
    allowed_roles = list(READ_INTERNAL)

    def dispatch(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Take ``tab`` off the URL and hold it, rather than pass it to a handler.

        Two URLs reach this view: the settings index, which has no tab, and one
        section per tab, which does. Only ``get`` declared the parameter, so
        every form on a section page — all of which post back to their own URL —
        died on ``post() got an unexpected keyword argument 'tab'`` before it
        reached a line of this class. Removing a member and cancelling an
        invitation both 500ed.

        Absorbing it here keeps the handlers free of it, so adding one cannot
        reintroduce the mismatch, and gives POST the section it was submitted
        from as somewhere to send the browser back to.
        """
        self.tab: str | None = kwargs.pop("tab", None)
        return super().dispatch(request, *args, **kwargs)

    def _redirect_with_tab(self, request: HttpRequest, workspace_key: str) -> HttpResponse:
        """Redirect back to the section the form was submitted from.

        Forms carry an ``active_tab``, but the URL already knows which section
        rendered them; falling back to it means a form that forgets the hidden
        field returns to its own page instead of bouncing to the first one.
        """
        from sbomify.apps.teams.utils import redirect_to_team_settings

        active_tab = request.POST.get("active_tab", "") or self.tab
        return redirect_to_team_settings(workspace_key, active_tab if active_tab else None)

    def get(self, request: HttpRequest, workspace_key: str) -> HttpResponse:
        tab = self.tab
        status_code, team = get_team(request, workspace_key)
        if status_code != 200:
            return error_response(
                request, HttpResponse(status=status_code, content=team.get("detail", "Unknown error"))
            )

        from sbomify.apps.billing.config import is_billing_enabled
        from sbomify.apps.teams.settings_tabs import resolve_tab

        # Resolved before any billing work, because it decides whether that work
        # is wanted at all. Live Member row rather than the session cache: this
        # picks which sections are rendered, so a demoted user reading a stale
        # role would be shown sections they can no longer act on.
        role = get_member_role_by_key(request.user, workspace_key)
        billing_enabled_flag = is_billing_enabled()
        active_tab = resolve_tab(tab, role, billing_enabled=billing_enabled_flag)
        if active_tab is None:
            # Defence in depth: get_team() above already refuses non-members and
            # guests, so nobody who reaches here should have an empty tab list.
            # Kept because the two gates answer different questions — that one is
            # about the workspace, this one about what the role opens — and a
            # future tier that opens no section should be denied, not shown a
            # blank page. The typed domain error rather than a hand-built
            # HttpResponse: error_response understands it, it carries its own 403,
            # and it keeps this on the same path as every other permission failure.
            return error_response(request, PermissionDeniedError("No settings available for this role"))
        # A stale or renamed slug resolves to the first section instead of 404ing;
        # send the browser to the URL that actually rendered so the address bar,
        # the highlighted tab and the content all agree. Returning here also
        # means a redirect costs no billing work.
        if tab is not None and tab != active_tab.key:
            return redirect("workspaces:team_settings_tab", workspace_key=workspace_key, tab=active_tab.key)

        # Stripe is reached only where its answer is on screen. Eight sections
        # render from this view and one of them shows billing, so syncing on
        # every tab made a page load depend on a third party with nothing to say
        # to it, and the subscription sync bypasses its cache whenever the
        # stored copy is over a minute old. The other tabs read the stored
        # billing_plan_limits, which is what they showed between syncs anyway.
        wants_fresh_billing = billing_enabled_flag and active_tab.key == "billing"

        try:
            team_obj = Workspace.objects.get(key=workspace_key)
            if wants_fresh_billing:
                sync_subscription_from_stripe(team_obj)
                # Refresh team data after sync
                team_obj.refresh_from_db()
        except Workspace.DoesNotExist:
            team_obj = None

        # Built only for the tab that renders it. billing.html.j2 is the sole
        # consumer of these three: the site-wide payment banner reads
        # team.billing_plan_limits off the model, and select_plan belongs to
        # another view. Building them everywhere is not merely wasted work,
        # because get_plan_pricing reaches Stripe by two paths that no sync flag
        # covers: list_subscriptions when a customer has no stored subscription
        # id, and _fetch_invoice_amount when the cached invoice fields are
        # missing. Skipping the call is the only way to be sure a tab with no
        # billing on it does not depend on Stripe.
        billing_plan = team.billing_plan or Workspace.Plan.COMMUNITY
        plan_features: list[Any] = []
        plan_pricing: dict[str, Any] = {}
        plan_limits: list[QuotaDisplay] = []

        if wants_fresh_billing:
            plan_features = list(PLAN_FEATURES.get(billing_plan, ()))
            pricing_service = TeamPricingService()
            try:
                billing_plan_obj = BillingPlan.objects.get(key=billing_plan)
            except BillingPlan.DoesNotExist:
                billing_plan_obj = None
            # Priced from the refreshed model, not the schema. `team` was built
            # by get_team() before the sync above, so its billing_plan_limits
            # still hold the pre-sync status, next billing date and amounts.
            # The service used to hide this by syncing and refreshing again
            # itself; now that it is told not to, the stale copy would show.
            priced_from = team_obj or team
            # The sync decision was made above, once, so this must not quietly
            # make it again.
            plan_pricing = pricing_service.get_plan_pricing(priced_from, billing_plan_obj, sync_from_stripe=False)
            plan_limits = pricing_service.get_plan_limits(priced_from, billing_plan_obj)

        # Get actual Team model instance to access helper properties and enrich context
        # (The 'team' from get_team is a Pydantic schema which lacks these properties)
        # team_obj was already fetched above for sync, reuse it
        if not team_obj:
            try:
                team_obj = Workspace.objects.get(key=workspace_key)
            except Workspace.DoesNotExist:
                team_obj = None

        # Convert Pydantic model to dict so we can inject properties
        # .dict() is generic for Pydantic v1/v2, .model_dump() is v2
        # leveraging getattr to support both or verify version. assuming .dict() or simply vars() won't work on Pydantic
        # Using model_dump() if available (Pydantic V2) or dict() (V1)
        if team_obj:
            try:
                team_data = team.dict() if hasattr(team, "dict") else team.model_dump()
            except AttributeError:
                # Fallback if team doesn't have dict or model_dump
                team_data = team.model_dump() if hasattr(team, "model_dump") else vars(team)

            # Inject properties used by global banners
            team_data["is_in_grace_period"] = team_obj.is_in_grace_period
            team_data["is_payment_restricted"] = team_obj.is_payment_restricted
            # The billing fields come from the row, which the sync above may
            # just have rewritten. get_team() built this schema before that ran,
            # and the billing template reads subscription_status and
            # cancel_at_period_end straight off it, so leaving the schema's copy
            # would put a stale status beside freshly priced figures on one
            # page. The pricing service used to overwrite the schema as a side
            # effect of syncing; it no longer syncs here, so the copy is done
            # where it can be seen.
            team_data["billing_plan"] = team_obj.billing_plan
            team_data["billing_plan_limits"] = team_obj.billing_plan_limits
        else:
            # Fallback if team_obj not found
            team_data = team  # Use schema as-is

        can_set_private = team_data.get("can_set_private") if isinstance(team_data, dict) else team.can_set_private

        # Get branding info for trust center settings
        branding_info = team_obj.branding_info if team_obj else {}

        # Get company-wide NDA document if exists
        company_nda_document = None
        if team_obj and active_tab.key == "trust-center":
            company_nda_document = team_obj.get_company_nda_document()

        # Fetch contact profiles for the settings tab
        profiles: list[Any] = []
        if active_tab.key == "contact-profiles":
            profiles_status, profiles = list_contact_profiles(request, workspace_key)
            if profiles_status != 200:
                return error_response(request, HttpResponse("Unable to load party profiles", status=profiles_status))

        # Count access tokens for account deletion tab
        from sbomify.apps.access_tokens.models import AccessToken

        user = cast(User, request.user)
        access_token_count = AccessToken.objects.filter(user=user).count() if active_tab.key == "account" else 0

        # Fetch incoming invitations for the current user (accept/reject UI on members tab)
        pending_invitations = get_pending_invitations_for_user(user) if active_tab.key == "members" else []

        # Which section is on screen, and which the nav offers. Resolved from
        # the registry so the two cannot disagree — a tab the member may not
        # open is neither linked nor rendered. Resolved at the top of this
        # method, because it also decides whether Stripe is called.
        from sbomify.apps.teams.settings_tabs import visible_tabs

        context = {
            "APP_BASE_URL": settings.APP_BASE_URL,
            "settings_tabs": visible_tabs(role, billing_enabled=billing_enabled_flag),
            "active_tab": active_tab,
            "team": team_data,
            "team_obj": team_obj,  # Pass actual model in case specific valid/function call is lower down
            # Members tab
            "delete_member_form": DeleteMemberForm(),
            "delete_invitation_form": DeleteInvitationForm(),
            # Billing tab
            "plan_features": plan_features,
            "all_plan_features": PLAN_FEATURES,
            "plan_pricing": plan_pricing,
            "plan_limits": plan_limits,
            "can_set_private": can_set_private,
            # Trust center settings
            "branding_info": branding_info,
            "company_nda_document": company_nda_document,
            "max_upload_size_mb": settings.ARTIFACT_MAX_UPLOAD_SIZE // (1024 * 1024),
            "trust_center_domain": getattr(settings, "TRUST_CENTER_DOMAIN", ""),
            "trust_center_url": (build_custom_domain_url(team_obj, "/", secure=True).rstrip("/") if team_obj else ""),
            "security_txt_config": team_obj.security_txt_config if team_obj else {},
            "bug_bounty": (program_settings(team_obj) if team_obj and active_tab.key == "trust-center" else None),
            "security_txt_contacts": (
                ContactProfileContact.objects.filter(
                    entity__profile__team=team_obj,
                    entity__profile__is_component_private=False,
                )
                .order_by("entity__profile__name", "name")
                .values("id", "name", "email", "entity__profile__name")
                if team_obj and team_obj.is_public and active_tab.key == "trust-center"
                else []
            ),
            # Contact Profiles tab
            "profiles": profiles,
            # Account tab
            "access_token_count": access_token_count,
            # Members tab — incoming invitations for the current user
            "pending_invitations": pending_invitations,
            # Members tab — role legend, sourced from the capability table
            "role_descriptions": ROLE_DESCRIPTIONS,
            # ``role`` above is the same live lookup against the same row;
            # re-querying only asked the database a question it had already
            # answered.
            "is_admin_or_owner": role in ADMINISTER,
            # Members tab — what this user may do to each row.
            "member_actions": self._member_actions(team_data, role, user.id) if active_tab.key == "members" else {},
        }
        panel = build_panel_context(request, workspace_key, active_tab.key)
        if not panel.ok:
            return error_response(request, HttpResponse(panel.error, status=panel.status_code or 400))
        context.update(panel.value or {})
        if active_tab.key == "contact-profiles":
            context.update(profiles_context(profiles))
        # A live region inside a tab (``<tab>-panel``) refreshes itself from the
        # tab alone; it selects its own element out of the response.
        hx_target = request.headers.get("HX-Target")
        if hx_target == "settings-content":
            template = "teams/team_settings_content.html.j2"
        elif hx_target == f"{active_tab.key}-panel":
            template = active_tab.template_path
        else:
            template = "teams/team_settings.html.j2"
        return render(request, template, context)

    def post(self, request: HttpRequest, workspace_key: str) -> HttpResponse:
        if request.POST.get("visibility_action") == "update":
            return self._update_visibility(request, workspace_key)

        if request.POST.get("trust_center_description_action") == "update":
            return self._update_trust_center_description(request, workspace_key)

        company_nda_action = request.POST.get("company_nda_action")
        if company_nda_action in ("upload", "replace", "delete"):
            return self._handle_company_nda(request, workspace_key, company_nda_action)

        if request.POST.get("tea_action") == "update":
            return self._update_tea_enabled(request, workspace_key)

        if request.POST.get("vulnerability_posture_action") == "update":
            return self._update_vulnerability_posture(request, workspace_key)

        if request.POST.get("security_txt_action") == "update":
            return self._update_security_txt(request, workspace_key)

        if request.POST.get("bug_bounty_action") == "update":
            return self._update_bug_bounty(request, workspace_key)

        if request.POST.get("slug_action") == "update":
            return self._update_slug(request, workspace_key)

        if request.POST.get("member_role_action") == "update":
            return self._change_member_role(request, workspace_key)

        if request.POST.get("_method") == "DELETE":
            if "member_id" in request.POST:
                return self._delete_member(request, workspace_key)
            elif "invitation_id" in request.POST:
                return self._delete_invitation(request, workspace_key)

        messages.error(request, "Invalid request method")
        return self._redirect_with_tab(request, workspace_key)

    def _delete_member(self, request: HttpRequest, workspace_key: str) -> HttpResponse:
        from sbomify.apps.teams.utils import remove_member_safely

        form = DeleteMemberForm(request.POST)
        if not form.is_valid():
            messages.error(request, form.errors.as_text())
            return self._redirect_with_tab(request, workspace_key)

        member_id = form.cleaned_data["member_id"]
        try:
            membership = Member.objects.get(pk=member_id, team__key=workspace_key)
        except Member.DoesNotExist:
            messages.error(request, "Member not found")
            return self._redirect_with_tab(request, workspace_key)

        active_tab = request.POST.get("active_tab", "")
        return remove_member_safely(request, membership, active_tab=active_tab if active_tab else None)

    @staticmethod
    def _member_actions(team_data: Any, role: str | None, user_id: Any) -> dict[int, dict[str, Any]]:
        """The role changes and removal each members-tab row offers this user.

        Display only: the POST handlers re-check through ``check_role_change``
        and ``check_member_removal``. Owner rows offer no removal, as before;
        admin rows offer it only to owners and to the admin themselves. The
        only owner is offered no role change, since every one would be refused.
        """
        labels = dict(settings.WORKSPACE_SUPPORTED_ROLES)
        members = team_data.get("members", []) if isinstance(team_data, dict) else team_data.members
        members = [member if isinstance(member, dict) else member.model_dump() for member in members]
        only_owner = sum(member["role"] == ROLE_OWNER for member in members) <= 1
        actions = {}
        for member in members:
            target_role, target_user_id = member["role"], member["user"]["id"]
            if target_role == ROLE_OWNER and only_owner:
                offered = []
            else:
                offered = assignable_roles_for(role, user_id, target_role, target_user_id)
            removable = (
                role in ADMINISTER
                and target_role != ROLE_OWNER
                and (role == ROLE_OWNER or target_role != ROLE_ADMIN or target_user_id == user_id)
            )
            actions[member["id"]] = {"roles": [(key, labels[key]) for key in offered], "removable": removable}
        return actions

    def _change_member_role(self, request: HttpRequest, workspace_key: str) -> HttpResponse:
        from sbomify.apps.teams.services.members import change_member_role

        form = ChangeMemberRoleForm(request.POST)
        if not form.is_valid():
            messages.error(request, form.errors.as_text())
            return self._redirect_with_tab(request, workspace_key)

        team = Workspace.objects.filter(key=workspace_key).first()
        if team is None:
            messages.error(request, "Workspace not found")
            return self._redirect_with_tab(request, workspace_key)

        role = form.cleaned_data["role"]
        result = change_member_role(request.user, team, form.cleaned_data["member_id"], role)
        if not result.ok or result.value is None:
            # Same split as _delete_member: an authorization refusal is a 403,
            # a refusal the user can act on goes back to the tab as a message.
            if result.status_code == 403:
                return error_response(request, HttpResponseForbidden(result.error or "Forbidden"))
            messages.error(request, result.error or "The role was not changed")
            return self._redirect_with_tab(request, workspace_key)

        member_user = result.value.user
        name = f"{member_user.first_name} {member_user.last_name}".strip() or member_user.email
        messages.success(request, f"Changed {name}'s role to {dict(settings.WORKSPACE_SUPPORTED_ROLES)[role]}.")
        return self._redirect_with_tab(request, workspace_key)

    def _delete_invitation(self, request: HttpRequest, workspace_key: str) -> HttpResponse:
        # Managing invitations is ADMINISTER, but the class gate is READ_INTERNAL so
        # members can reach their own tabs — so this has to re-check for itself,
        # as its siblings do. Without it a member could cancel any invitation in
        # the workspace, including an owner-level one. A 403 rather than a
        # message: this is an authorization failure, matching _delete_member.
        membership = Member.objects.filter(user=cast(User, request.user), team__key=workspace_key).first()
        if not membership or membership.role not in ADMINISTER:
            return error_response(
                request, HttpResponseForbidden("You don't have permission to manage this workspace's invitations")
            )

        form = DeleteInvitationForm(request.POST)
        if not form.is_valid():
            messages.error(request, form.errors.as_text())
            return self._redirect_with_tab(request, workspace_key)

        try:
            invitation = Invitation.objects.get(pk=form.cleaned_data["invitation_id"], team__key=workspace_key)
        except Invitation.DoesNotExist:
            messages.error(request, "Invitation not found")
            return self._redirect_with_tab(request, workspace_key)

        invitation_email = invitation.email
        invitation.delete()
        messages.info(request, f"Invitation for {invitation_email} deleted")

        return self._redirect_with_tab(request, workspace_key)

    def _update_visibility(self, request: HttpRequest, workspace_key: str) -> HttpResponse:
        user = cast(User, request.user)
        try:
            team = Workspace.objects.get(key=workspace_key)
        except Workspace.DoesNotExist:
            messages.error(request, "Workspace not found")
            return self._redirect_with_tab(request, workspace_key)

        membership = Member.objects.filter(user=user, team=team).first()
        if not membership or membership.role not in ADMINISTER:
            messages.error(request, "Only workspace owners and admins can change visibility")
            return self._redirect_with_tab(request, workspace_key)

        visibility_values = request.POST.getlist("is_public")
        desired_visibility = self._parse_checkbox_value(visibility_values, default=team.is_public)

        can_set_private = team.can_be_private()
        if desired_visibility is False and not can_set_private:
            messages.error(request, "Disabling the Trust Center is available on Business or Enterprise plans.")
            return self._redirect_with_tab(request, workspace_key)

        team.is_public = desired_visibility
        team.save()

        refresh_current_team_session(request, team)

        messages.success(request, f"Trust center is now {'public' if team.is_public else 'private'}.")
        return self._redirect_with_tab(request, workspace_key)

    def _update_trust_center_description(self, request: HttpRequest, workspace_key: str) -> HttpResponse:
        user = cast(User, request.user)
        try:
            team = Workspace.objects.get(key=workspace_key)
        except Workspace.DoesNotExist:
            messages.error(request, "Workspace not found")
            return self._redirect_with_tab(request, workspace_key)

        membership = Member.objects.filter(user=user, team=team).first()
        if not membership or membership.role not in ADMINISTER:
            messages.error(request, "Only workspace owners and admins can change the trust center description")
            return self._redirect_with_tab(request, workspace_key)

        description = request.POST.get("trust_center_description", "").strip()

        # Validate length
        if len(description) > 500:
            messages.error(request, "Description must be 500 characters or less")
            return self._redirect_with_tab(request, workspace_key)

        # Update branding_info with new description
        # Create a copy of the dict to ensure Django detects the change
        branding_info = dict(team.branding_info or {})
        branding_info["trust_center_description"] = description
        team.branding_info = branding_info
        team.save(update_fields=["branding_info"])

        if description:
            messages.success(request, "Trust center description updated.")
        else:
            messages.success(request, "Trust center description cleared. Using default description.")
        return self._redirect_with_tab(request, workspace_key)

    def _handle_company_nda(self, request: HttpRequest, workspace_key: str, action: str) -> HttpResponse:
        """Handle company-wide NDA upload, replace, or delete."""
        user = cast(User, request.user)
        try:
            team = Workspace.objects.get(key=workspace_key)
        except Workspace.DoesNotExist:
            messages.error(request, "Workspace not found")
            return self._redirect_with_tab(request, workspace_key)

        membership = Member.objects.filter(user=user, team=team).first()
        if not membership or membership.role not in ADMINISTER:
            messages.error(request, "Only workspace owners and admins can manage company NDA")
            return self._redirect_with_tab(request, workspace_key)

        if action == "delete":
            return self._delete_company_nda(request, workspace_key, team)
        else:
            return self._upload_company_nda(request, workspace_key, team)

    def _upload_company_nda(self, request: HttpRequest, workspace_key: str, team: Workspace) -> HttpResponse:
        """Upload a new version of company-wide NDA (versioning enabled)."""
        if "company_nda_file" not in request.FILES:
            messages.error(request, "No file provided")
            return self._redirect_with_tab(request, workspace_key)

        uploaded_file_raw = request.FILES["company_nda_file"]
        # request.FILES values can be UploadedFile or list; we always get a single file here
        from django.core.files.uploadedfile import UploadedFile

        if not isinstance(uploaded_file_raw, UploadedFile):
            messages.error(request, "Invalid file upload")
            return self._redirect_with_tab(request, workspace_key)
        uploaded_file: UploadedFile = uploaded_file_raw

        # Validate file
        if uploaded_file.content_type != "application/pdf":
            messages.error(request, "Only PDF files are allowed")
            return self._redirect_with_tab(request, workspace_key)

        # The one artifact upload that used to carry its own literal, so raising
        # DATA_UPLOAD_MAX_MEMORY_SIZE_MB (which is what sets
        # ARTIFACT_MAX_UPLOAD_SIZE) moved every ceiling except this one.
        max_size = settings.ARTIFACT_MAX_UPLOAD_SIZE
        max_size_mb = max_size // (1024 * 1024)
        if (uploaded_file.size or 0) > max_size:
            messages.error(request, f"File size must be {max_size_mb}MB or smaller")
            return self._redirect_with_tab(request, workspace_key)

        try:
            import hashlib

            from sbomify.apps.core.object_store import StorageClient, log_orphaned_object
            from sbomify.apps.documents.models import Document
            from sbomify.apps.documents.utils import (
                bump_decimal_version,
                is_duplicate_document_error,
                next_free_document_version,
            )

            # Read file content
            file_content = uploaded_file.read()
            uploaded_file.seek(0)  # Reset for S3 upload

            # Calculate SHA-256 hash
            content_hash = hashlib.sha256(file_content).hexdigest()

            # Upload to S3
            s3 = StorageClient("DOCUMENTS")
            filename = s3.upload_document(file_content)

            # Get or create company-wide component
            company_component = team.get_or_create_company_wide_component()

            # Find all previous NDA documents for this component to determine next version
            previous_ndas = Document.objects.filter(
                component=company_component,
                document_type=Document.DocumentType.NDA,
            ).order_by("-created_at")

            # Calculate next version number: count on from the newest NDA where the
            # version is a number we can count on from ("1.0" -> "1.1"), otherwise
            # from the first number inside it, otherwise from how many there are.
            next_version = "1.0"
            if previous_ndas.exists():
                latest_nda = previous_ndas.first()
                latest_version_str = latest_nda.version if latest_nda else "1.0"

                bumped = bump_decimal_version(latest_version_str)
                if bumped is None:
                    import re

                    match = re.search(r"(\d+(?:\.\d+)?)", latest_version_str)
                    bumped = bump_decimal_version(match.group(1)) if match else None
                if bumped is None:
                    bumped = f"{previous_ndas.count() + 1}.0"

                next_version = bumped

            # The version above is a guess: it counts on from the newest NDA, so it
            # can name a version this component already holds (an out-of-order
            # upload, or a version the duplicate migration suffixed). Documents are
            # unique on component + name + version, so settle on a free one rather
            # than fail the upload.
            #
            # The allocator reads the versions in use, so two uploads racing each
            # other can be handed the same free one and one of them will lose the
            # constraint. That is a conflict to re-resolve, not an error to show:
            # re-read and retry, each attempt in its own savepoint so the failed
            # insert does not poison the surrounding transaction.
            document_name = uploaded_file.name or "NDA"
            document = None
            try:
                for attempt in range(NDA_VERSION_ALLOCATION_ATTEMPTS):
                    next_version = next_free_document_version(company_component.id, document_name, next_version)
                    try:
                        with transaction.atomic():
                            # Always create a new Document record (versioning)
                            document = Document.objects.create(
                                name=document_name,
                                version=next_version,
                                document_filename=filename,
                                component=company_component,
                                source="manual_upload",
                                document_type=Document.DocumentType.NDA,
                                content_hash=content_hash,
                                content_type=uploaded_file.content_type,
                                file_size=uploaded_file.size,
                            )
                        break
                    except IntegrityError as exc:
                        if not is_duplicate_document_error(exc) or attempt == NDA_VERSION_ALLOCATION_ATTEMPTS - 1:
                            raise
            except IntegrityError:
                # The object is already stored and no row will reference it, same
                # as the artifact upload path.
                log_orphaned_object(filename)
                raise

            if document is None:  # pragma: no cover - the loop either breaks or raises
                raise RuntimeError("NDA version allocation did not settle")

            # Store Document ID in team's branding_info (point to latest version)
            # Create a copy of the dict to ensure Django detects the change
            branding_info = dict(team.branding_info or {})
            old_nda_id = branding_info.get("company_nda_document_id")
            branding_info["company_nda_document_id"] = document.id
            team.branding_info = branding_info
            team.save(update_fields=["branding_info"])

            # Note: We don't delete old NDA signatures when a new version is uploaded.
            # The signatures remain linked to the old NDA document, and the display logic
            # will automatically show them as "Invalid" because has_current_nda_signature
            # will be False (signature is for old NDA, not current one).
            # Users will need to sign the new NDA version when requesting access again.

            if old_nda_id:
                messages.success(
                    request,
                    f"Company NDA version {next_version} uploaded successfully. "
                    "Existing NDA signatures are now invalid. Users will need to sign the new NDA version.",
                )
            else:
                # First NDA uploaded - no signatures to invalidate
                messages.success(request, f"Company NDA version {next_version} uploaded successfully.")

            return self._redirect_with_tab(request, workspace_key)

        except Exception as e:
            logger.error(f"Error uploading company NDA: {e}")
            messages.error(request, "Failed to upload company NDA. Please try again.")
            return self._redirect_with_tab(request, workspace_key)

    def _delete_company_nda(self, request: HttpRequest, workspace_key: str, team: Workspace) -> HttpResponse:
        """Delete company-wide NDA."""
        try:
            company_nda_id = team.branding_info.get("company_nda_document_id")
            if not company_nda_id:
                messages.error(request, "No company NDA found to delete")
                return self._redirect_with_tab(request, workspace_key)

            # Remove from branding_info
            # Create a copy of the dict to ensure Django detects the change
            branding_info = dict(team.branding_info or {})
            branding_info.pop("company_nda_document_id", None)
            team.branding_info = branding_info
            team.save(update_fields=["branding_info"])

            # Optionally delete the document (or keep for audit trail)
            # For now, we'll keep it for audit trail
            # try:
            #     document = Document.objects.get(id=company_nda_id)
            #     document.delete()
            # except Document.DoesNotExist:
            #     pass

            messages.success(request, "Company NDA deleted successfully.")
            return self._redirect_with_tab(request, workspace_key)

        except Exception as e:
            logger.error(f"Error deleting company NDA: {e}")
            messages.error(request, "Failed to delete company NDA. Please try again.")
            return self._redirect_with_tab(request, workspace_key)

    def _update_tea_enabled(self, request: HttpRequest, workspace_key: str) -> HttpResponse:
        user = cast(User, request.user)
        try:
            team = Workspace.objects.get(key=workspace_key)
        except Workspace.DoesNotExist:
            messages.error(request, "Workspace not found")
            return self._redirect_with_tab(request, workspace_key)

        membership = Member.objects.filter(user=user, team=team).first()
        if not membership or membership.role not in ADMINISTER:
            messages.error(request, "Only workspace owners and admins can change TEA settings")
            return self._redirect_with_tab(request, workspace_key)

        tea_values = request.POST.getlist("tea_enabled")
        desired_tea_enabled = self._parse_checkbox_value(tea_values, default=team.tea_enabled)

        team.tea_enabled = desired_tea_enabled
        team.save()

        refresh_current_team_session(request, team)

        messages.success(request, f"Transparency Exchange API is now {'enabled' if team.tea_enabled else 'disabled'}.")
        return self._redirect_with_tab(request, workspace_key)

    def _update_vulnerability_posture(self, request: HttpRequest, workspace_key: str) -> HttpResponse:
        user = cast(User, request.user)
        try:
            team = Workspace.objects.get(key=workspace_key)
        except Workspace.DoesNotExist:
            messages.error(request, "Workspace not found")
            return self._redirect_with_tab(request, workspace_key)

        membership = Member.objects.filter(user=user, team=team).first()
        if not membership or membership.role not in ADMINISTER:
            messages.error(request, "Only workspace owners and admins can change Trust Center settings")
            return self._redirect_with_tab(request, workspace_key)

        values = request.POST.getlist("publish_vulnerability_posture")
        team.publish_vulnerability_posture = self._parse_checkbox_value(
            values, default=team.publish_vulnerability_posture
        )
        team.save()

        refresh_current_team_session(request, team)

        messages.success(
            request,
            "Vulnerability posture is now published on your Trust Center."
            if team.publish_vulnerability_posture
            else "Vulnerability posture is no longer published on your Trust Center.",
        )
        return self._redirect_with_tab(request, workspace_key)

    def _update_bug_bounty(self, request: HttpRequest, workspace_key: str) -> HttpResponse:
        team = Workspace.objects.filter(key=workspace_key).first()
        if team is None:
            messages.error(request, "Workspace not found")
            return self._redirect_with_tab(request, workspace_key)
        try:
            daily_cap = int(request.POST.get("bug_bounty_daily_cap", ""))
            retention_years = int(request.POST.get("bug_bounty_retention_years", ""))
        except ValueError:
            messages.error(request, "Set the daily cap and the years to keep closed reports as whole numbers.")
            return self._redirect_with_tab(request, workspace_key)
        enabled = self._parse_checkbox_value(request.POST.getlist("bug_bounty_enabled"), default=False)
        was_enabled = program_settings(team)["enabled"]
        result = set_program(request, team, enabled=enabled, daily_cap=daily_cap, retention_years=retention_years)
        if not result.ok:
            messages.error(request, result.error or "The bug bounty program could not be changed.")
        elif enabled == was_enabled:
            messages.success(request, "Bug bounty settings saved.")
        elif enabled:
            messages.success(request, "The bug bounty program is on. security.txt now points researchers to its form.")
        else:
            messages.success(request, "The bug bounty program is off. Researchers can still follow reports they sent.")
        return self._redirect_with_tab(request, workspace_key)

    def _update_security_txt(self, request: HttpRequest, workspace_key: str) -> HttpResponse:
        user = cast(User, request.user)
        try:
            team = Workspace.objects.get(key=workspace_key)
        except Workspace.DoesNotExist:
            messages.error(request, "Workspace not found")
            return self._redirect_with_tab(request, workspace_key)

        membership = Member.objects.filter(user=user, team=team).first()
        if not membership or membership.role not in ADMINISTER:
            messages.error(request, "Only workspace owners and admins can change security.txt settings")
            return self._redirect_with_tab(request, workspace_key)

        from sbomify.apps.teams.services.security_txt import validate_security_txt_url

        config = dict(team.security_txt_config or {})
        was_enabled = config.get("enabled", False)
        security_txt_values = request.POST.getlist("security_txt_enabled")
        config["enabled"] = self._parse_checkbox_value(security_txt_values, default=was_enabled)

        # Short-circuit when disabling — skip field validation so users can always toggle off
        if not config["enabled"]:
            team.security_txt_config = config
            team.save(update_fields=["security_txt_config"])
            refresh_current_team_session(request, team)
            messages.success(request, "security.txt is now disabled.")
            return self._redirect_with_tab(request, workspace_key)

        # Validate and store selected contact ID (CharField PK, not int)
        contact_id = request.POST.get("security_txt_contact_id", "").strip()
        if contact_id:
            if not ContactProfileContact.objects.filter(
                id=contact_id, entity__profile__team=team, entity__profile__is_component_private=False
            ).exists():
                messages.error(request, "Selected contact does not belong to this workspace")
                return self._redirect_with_tab(request, workspace_key)
        config["contact_id"] = contact_id

        # CSIRT mailbox — the second contact line TR-03183-3 4.2.3 expects
        from sbomify.apps.teams.services.security_txt import validate_security_email

        csirt_email = request.POST.get("security_txt_csirt_email", "").strip()
        if csirt_email:
            email_error = validate_security_email(csirt_email)
            if email_error:
                messages.error(request, f"Invalid CSIRT email: {email_error}")
                return self._redirect_with_tab(request, workspace_key)
        config["csirt_email"] = csirt_email

        # Validate and store URL fields
        # Note: validation is intentionally duplicated here and in the service layer
        # (generate_security_txt) for defense-in-depth — the view rejects bad input early,
        # and the service re-validates at render time to guard against data that bypasses the view.
        url_fields = {
            "policy_url": "security_txt_policy_url",
            "acknowledgments_url": "security_txt_acknowledgments_url",
            "hiring_url": "security_txt_hiring_url",
            "canonical_url": "security_txt_canonical_url",
            "report_url": "security_txt_report_url",
            "csaf_url": "security_txt_csaf_url",
        }
        for config_key, post_key in url_fields.items():
            value = request.POST.get(post_key, "").strip()
            if value:
                error = validate_security_txt_url(value)
                if error:
                    messages.error(request, f"Invalid {config_key.replace('_', ' ')}: {error}")
                    return self._redirect_with_tab(request, workspace_key)
            config[config_key] = value

        # Encryption URLs — multiple allowed (stored as JSON list)
        import json as _json

        encryption_urls_raw = request.POST.get("security_txt_encryption_urls", "[]")
        try:
            encryption_urls = _json.loads(encryption_urls_raw)
            if not isinstance(encryption_urls, list):
                encryption_urls = []
        except (ValueError, TypeError):
            encryption_urls = []
        for enc_url in encryption_urls:
            enc_url = str(enc_url).strip()
            if enc_url:
                error = validate_security_txt_url(enc_url)
                if error:
                    messages.error(request, f"Invalid encryption URL: {error}")
                    return self._redirect_with_tab(request, workspace_key)
        config["encryption_urls"] = [str(u).strip() for u in encryption_urls if str(u).strip()]

        # Preferred languages — use centralized validator
        from datetime import datetime, timedelta, timezone

        from sbomify.apps.teams.services.security_txt import validate_preferred_languages

        preferred_languages = request.POST.get("security_txt_preferred_languages", "").strip()
        lang_error = validate_preferred_languages(preferred_languages)
        if lang_error:
            messages.error(request, lang_error)
            return self._redirect_with_tab(request, workspace_key)
        config["preferred_languages"] = preferred_languages

        # Refresh Expires on every save per RFC 9116 semantics; clean_expires
        # keeps it at most a year out and drops sub-second precision.
        from sbomify.apps.teams.services.security_txt import clean_expires

        config["expires"] = clean_expires((datetime.now(timezone.utc) + timedelta(days=365)).isoformat())

        team.security_txt_config = config
        team.save(update_fields=["security_txt_config"])

        refresh_current_team_session(request, team)
        if config["enabled"] != was_enabled:
            messages.success(request, f"security.txt is now {'enabled' if config['enabled'] else 'disabled'}.")
        else:
            messages.success(request, "security.txt settings saved.")
        return self._redirect_with_tab(request, workspace_key)

    def _update_slug(self, request: HttpRequest, workspace_key: str) -> HttpResponse:
        from django.core.exceptions import ValidationError
        from django.db import IntegrityError

        user = cast(User, request.user)
        try:
            team = Workspace.objects.get(key=workspace_key)
        except Workspace.DoesNotExist:
            messages.error(request, "Workspace not found")
            return self._redirect_with_tab(request, workspace_key)

        membership = Member.objects.filter(user=user, team=team).first()
        if not membership or membership.role not in ADMINISTER:
            messages.error(request, "Only workspace owners and admins can change the slug")
            return self._redirect_with_tab(request, workspace_key)

        new_slug = request.POST.get("slug", "").strip().lower()
        if not new_slug:
            messages.error(request, "Slug cannot be empty")
            return self._redirect_with_tab(request, workspace_key)

        if new_slug == team.slug:
            return self._redirect_with_tab(request, workspace_key)

        team.slug = new_slug
        # Validate the slug only. A bare full_clean() also flags unrelated fields that are
        # legitimately empty on most workspaces (branding_info defaults to {}, and
        # billing_plan/billing_plan_limits are null on community plans), which made every
        # rename fail with a bare "This field cannot be blank."
        slug_only_exclude = [field.name for field in Workspace._meta.fields if field.name != "slug"]
        try:
            team.full_clean(exclude=slug_only_exclude)
        except ValidationError as e:
            slug_errors = e.message_dict.get("slug", [])
            if slug_errors:
                messages.error(request, slug_errors[0])
            else:
                messages.error(request, "; ".join(e.messages))
            # Restore original slug on the in-memory instance
            team.refresh_from_db(fields=["slug"])
            return self._redirect_with_tab(request, workspace_key)

        try:
            team.save(update_fields=["slug"])
        except IntegrityError:
            messages.error(request, f'The slug "{new_slug}" is already taken.')
            team.refresh_from_db(fields=["slug"])
            return self._redirect_with_tab(request, workspace_key)

        messages.success(request, "Trust Center slug updated successfully.")
        return self._redirect_with_tab(request, workspace_key)

    @staticmethod
    def _parse_checkbox_value(values: list[str], default: bool) -> bool:
        # Hidden field + checkbox submit two values; reverse to prefer the user's checked value
        if not values:
            return default

        for raw in reversed(values):
            val = (raw or "").strip().lower()
            if val in {"true", "1", "on", "yes"}:
                return True
            if val in {"false", "0", "off", "no"}:
                return False

        return default
