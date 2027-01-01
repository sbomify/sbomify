from __future__ import annotations

import logging
import tempfile
import typing
from pathlib import Path
from typing import Any, cast
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

if typing.TYPE_CHECKING:
    from django.http import HttpRequest

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import logout as django_logout
from django.contrib.auth.decorators import login_required
from django.db import transaction
from django.http import (
    HttpRequest,
    HttpResponse,
    HttpResponseBadRequest,
    HttpResponseForbidden,
    HttpResponseNotFound,
    HttpResponseServerError,
    JsonResponse,
)
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods

from sbomify.apps.access_tokens.models import AccessToken
from sbomify.apps.core.adapters import OIDC_ID_TOKEN_SESSION_KEY
from sbomify.apps.core.apis import _check_billing_limits, _enforce_limit_under_lock
from sbomify.apps.core.authz import ADMINISTER, can
from sbomify.apps.core.posthog_service import capture_for_request, capture_for_workspace
from sbomify.apps.core.services.trust_center_session import SESSION_HOST_KEY as TRUST_CENTER_SESSION_HOST_KEY
from sbomify.apps.core.stale_cache import forget_outage_copies_of
from sbomify.apps.core.utils import token_to_number
from sbomify.apps.core.views.artifact_upload import ArtifactUploadView as ArtifactUploadView
from sbomify.apps.core.views.component_details_private import ComponentDetailsPrivateView as ComponentDetailsPrivateView
from sbomify.apps.core.views.component_details_public import ComponentDetailsPublicView as ComponentDetailsPublicView
from sbomify.apps.core.views.component_item import ComponentItemPublicView as ComponentItemPublicView
from sbomify.apps.core.views.component_item import ComponentItemView as ComponentItemView
from sbomify.apps.core.views.component_scope import ComponentScopeView as ComponentScopeView
from sbomify.apps.core.views.component_vulnerabilities import (
    ComponentVulnerabilitiesPanelView as ComponentVulnerabilitiesPanelView,
)
from sbomify.apps.core.views.components_dashboard import ComponentCreateView as ComponentCreateView
from sbomify.apps.core.views.components_dashboard import ComponentsDashboardView as ComponentsDashboardView
from sbomify.apps.core.views.dashboard import DashboardView as DashboardView
from sbomify.apps.core.views.design_system import DesignSystemView as DesignSystemView
from sbomify.apps.core.views.product_custom_metadata import (
    ProductCustomMetadataView as ProductCustomMetadataView,
)
from sbomify.apps.core.views.product_details_private import ProductDetailsPrivateView as ProductDetailsPrivateView
from sbomify.apps.core.views.product_details_public import ProductDetailsPublicView as ProductDetailsPublicView
from sbomify.apps.core.views.product_identifiers import ProductIdentifiersView as ProductIdentifiersView
from sbomify.apps.core.views.product_lifecycle import ProductLifecycleView as ProductLifecycleView
from sbomify.apps.core.views.product_links import ProductLinkRedirectView as ProductLinkRedirectView
from sbomify.apps.core.views.product_links import ProductLinksView as ProductLinksView
from sbomify.apps.core.views.product_releases_private import ProductReleasesPrivateView as ProductReleasesPrivateView
from sbomify.apps.core.views.product_releases_public import ProductReleasesPublicView as ProductReleasesPublicView
from sbomify.apps.core.views.products_dashboard import ProductCreateView as ProductCreateView
from sbomify.apps.core.views.products_dashboard import ProductsDashboardView as ProductsDashboardView
from sbomify.apps.core.views.release_create import ReleaseCreateView as ReleaseCreateView
from sbomify.apps.core.views.release_details_private import ReleaseDetailsPrivateView as ReleaseDetailsPrivateView
from sbomify.apps.core.views.release_details_private import ReleaseDiffView as ReleaseDiffView
from sbomify.apps.core.views.release_details_private import ReleaseLifecycleView as ReleaseLifecycleView
from sbomify.apps.core.views.release_details_public import ReleaseDetailsPublicView as ReleaseDetailsPublicView
from sbomify.apps.core.views.release_links import ReleaseLinksView as ReleaseLinksView
from sbomify.apps.core.views.releases_dashboard import ReleasesDashboardView as ReleasesDashboardView
from sbomify.apps.core.views.search import SearchView as SearchView
from sbomify.apps.core.views.security_advisories import (
    SecurityAdvisoriesBulkDeleteView as SecurityAdvisoriesBulkDeleteView,
)
from sbomify.apps.core.views.security_advisories import (
    SecurityAdvisoriesDashboardView as SecurityAdvisoriesDashboardView,
)
from sbomify.apps.core.views.security_advisories import SecurityAdvisoriesTableView as SecurityAdvisoriesTableView
from sbomify.apps.core.views.security_advisories import SecurityAdvisoryCreateView as SecurityAdvisoryCreateView
from sbomify.apps.core.views.security_advisories import SecurityAdvisoryDetailView as SecurityAdvisoryDetailView
from sbomify.apps.core.views.security_advisories import (
    SecurityAdvisoryProductReleasesView as SecurityAdvisoryProductReleasesView,
)
from sbomify.apps.core.views.signed_out import SignedOutView as SignedOutView
from sbomify.apps.core.views.toggle_public_status import TogglePublicStatusView as TogglePublicStatusView
from sbomify.apps.core.views.trust_center_advisories import (
    TrustCenterAdvisoriesView as TrustCenterAdvisoriesView,
)
from sbomify.apps.core.views.trust_center_advisories import (
    TrustCenterAdvisoryDetailView as TrustCenterAdvisoryDetailView,
)
from sbomify.apps.core.views.trust_center_session import trust_center_sign_in_url
from sbomify.apps.core.views.workspace_public import WorkspacePublicView as WorkspacePublicView
from sbomify.apps.sboms.utils import get_product_sbom_package

from ..errors import error_response
from ..forms import SupportContactForm
from ..models import Component, Product, User

logger = logging.getLogger(__name__)


def home(request: HttpRequest) -> HttpResponse:
    # On custom domains, show the workspace Trust Center
    if getattr(request, "is_custom_domain", False):
        return WorkspacePublicView.as_view()(request, workspace_key=None)  # type: ignore[return-value]

    # Standard home page behavior
    if request.user.is_authenticated:
        current_team = request.session.get("current_workspace", {})

        # Wizard not finished yet → send to Welcome step (not plan)
        if not current_team.get("has_completed_wizard", True):
            return redirect("workspaces:onboarding_wizard")

        from sbomify.apps.billing.config import needs_plan_selection
        from sbomify.apps.teams.models import Workspace

        team = None
        workspace_key = current_team.get("key")
        if workspace_key:
            team = Workspace.objects.filter(key=workspace_key).first()

        if needs_plan_selection(team, request.user):
            return redirect(f"{reverse('workspaces:onboarding_wizard')}?step=plan")
        return redirect("core:dashboard")
    return redirect("core:keycloak_login")


def keycloak_login(request: HttpRequest) -> HttpResponse:
    """Send the user directly to the Keycloak login flow handled by Allauth.

    We bypass the bespoke login template so that users always land on the
    native Keycloak login screen. The Allauth provider view builds the correct
    OIDC authorize URL (including callback and state) for us.
    """

    # A Trust Center host cannot hold the app's session, so its readers sign in
    # on the app domain and are handed back (see core/services/trust_center_session.py).
    trust_center_url = trust_center_sign_in_url(request, request.GET.get("next"))
    if trust_center_url:
        return redirect(trust_center_url)

    login_path = reverse("openid_connect_login", args=["keycloak"])
    # Validate next parameter to prevent open redirect attacks
    # Only allow relative paths (must start with / and not contain ://)
    next_param = request.GET.get("next")
    if next_param:
        # Must start with / and not contain :// (no absolute URLs)
        if not next_param.startswith("/") or "://" in next_param:
            # Reject invalid redirects by not adding `next` to the login path
            next_param = None
        elif url_has_allowed_host_and_scheme(
            next_param,
            allowed_hosts={request.get_host()},
            require_https=request.is_secure(),
        ):
            login_path = f"{login_path}?{urlencode({'next': next_param})}"
        # If host validation fails, next_param is ignored (no redirect added)

    # Use APP_BASE_URL when provided so redirects work behind proxies/custom domains.
    absolute_login_url = (
        urljoin(settings.APP_BASE_URL.rstrip("/") + "/", login_path.lstrip("/"))
        if getattr(settings, "APP_BASE_URL", None)
        else login_path
    )

    return redirect(absolute_login_url)


def _get_access_tokens(user: Any) -> list[dict[str, Any]]:
    """Helper function to get access tokens for a user."""
    access_tokens_qs = AccessToken.objects.filter(user=user).order_by("-created_at")
    return [
        {
            "id": str(token.id),
            "description": token.description,
            "scope_label": token.scope_label,
            "created_at": token.created_at.isoformat(),
        }
        for token in access_tokens_qs
    ]


def _build_settings_context(user: Any) -> dict[str, Any]:
    """Helper function to build context for settings page."""
    from sbomify.apps.teams.queries import get_pending_invitations_for_user

    return {
        "pending_invitations": get_pending_invitations_for_user(user),
        "access_tokens": _get_access_tokens(user),
    }


@never_cache
@login_required
def user_settings(request: HttpRequest) -> HttpResponse:
    """Redirect to workspace tokens settings or show pending invitations if no workspace."""

    # Token creation requires a workspace context (scoped tokens only)
    if request.method == "POST":
        current_team = request.session.get("current_workspace")
        if current_team and current_team.get("key"):
            return redirect("workspaces:team_settings_tab", workspace_key=current_team["key"], tab="tokens")

        messages.add_message(
            request,
            messages.ERROR,
            "Tokens can only be created from a workspace. Please select a workspace first.",
        )
        context = _build_settings_context(request.user)
        return render(request, "core/settings.html.j2", context)

    # Check if user has a current workspace - if so, redirect to tokens tab
    current_team = request.session.get("current_workspace")
    if current_team and current_team.get("key"):
        return redirect("workspaces:team_settings", workspace_key=current_team["key"])

    # If no current workspace, show pending invitations only (backward compatibility)
    context = _build_settings_context(request.user)

    # If no pending invitations and no workspace, redirect to teams dashboard
    if not context.get("pending_invitations"):
        messages.add_message(
            request,
            messages.INFO,
            "Please select a workspace to access token settings.",
        )
        return redirect("workspaces:teams_dashboard")

    return render(request, "core/settings.html.j2", context)


@login_required
def accept_user_invitation(request: HttpRequest, invitation_id: int) -> HttpResponse:
    """Accept a pending invitation from user settings."""
    from django.db import transaction
    from django.utils import timezone

    from sbomify.apps.teams.models import Invitation, Member
    from sbomify.apps.teams.queries import invitation_email
    from sbomify.apps.teams.utils import get_user_teams, switch_active_workspace, user_seat

    user = cast(User, request.user)

    if request.method != "POST":
        return error_response(request, HttpResponseBadRequest("Invalid request method"))

    try:
        invitation = Invitation.objects.select_related("team").get(pk=invitation_id)
    except Invitation.DoesNotExist:
        messages.add_message(request, messages.ERROR, "Invitation not found or has already been processed.")
        return redirect("core:settings")

    # Verify invitation belongs to this user
    if invitation_email(user).lower() != invitation.email.lower():
        messages.add_message(request, messages.ERROR, "This invitation is not for your account.")
        return redirect("core:settings")

    # Check if expired
    if invitation.expires_at <= timezone.now():
        messages.add_message(request, messages.WARNING, "This invitation has expired.")
        invitation.delete()
        return redirect("core:settings")

    # Check if already a member
    if Member.objects.filter(user=user, team=invitation.team).exists():
        messages.add_message(request, messages.INFO, f"You are already a member of {invitation.team.display_name}.")
        invitation.delete()
        return redirect("core:settings")

    # Capture team and role before deleting invitation, because the invitation object
    # will be invalidated after deletion and its attributes will no longer be accessible.
    team = invitation.team
    role = invitation.granted_role

    # The seat is counted and taken under one lock: checking capacity and then
    # creating the membership in separate statements let two acceptances both
    # pass the same count.
    #
    # Joining via an invite, because this user is already one of the pending
    # invitations the count includes, and the row is deleted a few lines below.
    # Without it a workspace whose members plus invitations reach the plan limit
    # refuses the very invitations making up that total, and the same person is
    # let in by the token link and the sign-up auto-accept, which both pass it.
    with user_seat(team, is_joining_via_invite=True) as (can_add, error_message):
        if not can_add:
            messages.add_message(
                request, messages.ERROR, f"Cannot join {invitation.team.display_name}: {error_message}"
            )
            return redirect("core:settings")

        has_default_team = Member.objects.filter(user=user, is_default_team=True).exists()
        Member.objects.create(
            user=user,
            team=team,
            role=role,
            is_default_team=not has_default_team,
        )
        invitation.delete()

    # Refresh user_teams in session and switch to new workspace
    request.session["user_workspaces"] = get_user_teams(user)
    switch_active_workspace(request, team, role)

    messages.add_message(request, messages.SUCCESS, f"You have joined {team.display_name} as {role}.")

    captured_team_key = team.key
    transaction.on_commit(
        lambda: capture_for_workspace(captured_team_key, "team:member_invitation_accepted", {"role": role})
    )

    return redirect("core:dashboard")


@login_required
def reject_user_invitation(request: HttpRequest, invitation_id: int) -> HttpResponse:
    """Reject a pending invitation from user settings."""
    from django.db import transaction

    from sbomify.apps.teams.models import Invitation
    from sbomify.apps.teams.queries import invitation_email

    user = cast(User, request.user)

    if request.method != "POST":
        return error_response(request, HttpResponseBadRequest("Invalid request method"))

    try:
        invitation = Invitation.objects.select_related("team").get(pk=invitation_id)
    except Invitation.DoesNotExist:
        messages.add_message(request, messages.ERROR, "Invitation not found or has already been processed.")
        return redirect("core:settings")

    # Verify invitation belongs to this user
    if invitation_email(user).lower() != invitation.email.lower():
        messages.add_message(request, messages.ERROR, "This invitation is not for your account.")
        return redirect("core:settings")

    team_name = invitation.team.display_name

    with transaction.atomic():
        invitation.delete()

    messages.add_message(request, messages.SUCCESS, f"You have declined the invitation to join {team_name}.")
    return redirect("core:settings")


@login_required
@require_http_methods(["DELETE", "POST"])
def delete_access_token(request: HttpRequest, token_id: int) -> Any:
    # DELETE method and HTMX requests are API requests (return 200, not redirect)
    is_api_request = request.method == "DELETE" or request.headers.get("HX-Request")
    # Check Accept header to determine if client wants JSON response
    wants_json = "application/json" in request.headers.get("Accept", "")

    try:
        token = AccessToken.objects.get(pk=token_id)

        if token.user_id != request.user.id:
            if wants_json:
                return JsonResponse({"detail": "Not allowed"}, status=403)
            if is_api_request:
                return HttpResponse(status=403)
            return error_response(request, HttpResponseForbidden("Not allowed"))

        token_team_key = token.team.key if token.team else ""

        try:
            token.delete()
        except Exception as e:
            logger.error(f"Error deleting access token {token_id}: {e}")
            if wants_json:
                return JsonResponse({"detail": "Internal server error"}, status=500)
            if is_api_request:
                return HttpResponse(status=500)
            messages.error(request, "An error occurred while deleting the token")
            return redirect(reverse("core:settings"))

        # Deferred via ``on_commit`` so the event only ships if the
        # delete actually committed (matters under ATOMIC_REQUESTS or any
        # wrapping atomic block).
        #
        # Unscoped legacy tokens (``token.team is None`` → empty
        # ``token_team_key``) are intentionally NOT captured. The Tier 2
        # convention is workspace-keyed ``distinct_id`` (see
        # analytics/events.py and PR #822); emitting with a user PK
        # fallback would mix scopes for the same event name and skew
        # workspace-level aggregations in PostHog. Unscoped tokens are
        # legacy and rare; the count of their deletions is not load-
        # bearing for any current funnel.
        if token_team_key:
            transaction.on_commit(
                lambda: capture_for_request(request, "api_token:deleted", workspace_key=token_team_key)
            )

        if is_api_request:
            return HttpResponse(status=200)

        messages.add_message(
            request,
            messages.INFO,
            "Access token removed",
        )
        return redirect(reverse("core:settings"))

    except AccessToken.DoesNotExist:
        if wants_json:
            return JsonResponse({"detail": "Access token not found"}, status=404)
        if is_api_request:
            return HttpResponse(status=404)
        return error_response(request, HttpResponseNotFound("Access token not found"))


def logout(request: HttpRequest) -> HttpResponse:
    """Log the user out of both Django and the identity provider.

    If the user is not authenticated, simply redirect to the login page.
    """
    if not request.user.is_authenticated:
        # User is already logged out, redirect to login
        return redirect(reverse("core:keycloak_login"))

    # Only our own pages, a typed address or a bookmark ("none") sign the reader out, not a link on another
    # site. A browser that leaves the header out, as every one does on plain HTTP, is let through.
    if request.headers.get("Sec-Fetch-Site", "none") not in ("same-origin", "none"):
        return redirect("/")

    # Signing out of a Trust Center leaves the reader signed in to sbomify itself.
    if request.session.get(TRUST_CENTER_SESSION_HOST_KEY):
        django_logout(request)
        return redirect("/")

    # Read before django_logout flushes the session.
    id_token = request.session.get(OIDC_ID_TOKEN_SESSION_KEY)
    end_session_url = _end_session_url(request)
    django_logout(request)

    # Where the provider should send the user after logout: our login entrypoint,
    # which immediately redirects back into the OIDC auth flow. Using
    # post_logout_redirect_uri avoids pausing on a "You are logged out" splash.
    login_path = reverse("openid_connect_login", args=["keycloak"])
    login_redirect = (
        urljoin(settings.APP_BASE_URL.rstrip("/") + "/", login_path.lstrip("/"))
        if getattr(settings, "APP_BASE_URL", None)
        else request.build_absolute_uri(login_path)
    )
    if not end_session_url:
        # The provider offers no RP-initiated logout: sign out of sbomify only.
        return redirect("core:signed_out")

    # Keep any query the operator put on OIDC_LOGOUT_URL; ours wins on a clash.
    logout_url = urlsplit(end_session_url)
    logout_query = dict(parse_qsl(logout_url.query, keep_blank_values=True))
    logout_query.update({"client_id": settings.KEYCLOAK_CLIENT_ID, "post_logout_redirect_uri": login_redirect})
    if id_token:
        logout_query["id_token_hint"] = id_token
    redirect_url = urlunsplit(logout_url._replace(query=urlencode(logout_query)))
    return redirect(redirect_url)


def _end_session_url(request: HttpRequest) -> str:
    """The browser-facing logout endpoint, or "" when the provider has none.

    OIDC_LOGOUT_URL wins. A provider set through OIDC_DISCOVERY_URL is asked
    for its end_session_endpoint. Otherwise this is the Keycloak realm's
    endpoint under KEYCLOAK_PUBLIC_URL, which may differ from the address the
    app reaches Keycloak at.
    """
    if logout_url := getattr(settings, "OIDC_LOGOUT_URL", ""):
        return str(logout_url)
    if getattr(settings, "OIDC_DISCOVERY_URL", ""):
        from allauth.socialaccount.providers.openid_connect.views import OpenIDConnectOAuth2Adapter

        try:
            config = OpenIDConnectOAuth2Adapter(request, "keycloak").openid_config
        except Exception:
            logger.warning("Could not read the OIDC discovery document for logout", exc_info=True)
            return ""
        return str(config.get("end_session_endpoint") or "")
    return f"{settings.KEYCLOAK_PUBLIC_URL.rstrip('/')}/realms/{settings.KEYCLOAK_REALM}/protocol/openid-connect/logout"


# The page says what these codes mean in our words. The address can hold any text, so none of it is shown.
_LOGIN_ERRORS = {
    "access_denied": "Access was refused, or the sign-in was cancelled",
    "invalid_grant": "The authorization code has expired",
    "login_required": "You need to sign in again",
    "server_error": "The identity provider ran into a problem",
    "temporarily_unavailable": "The identity provider is not available right now",
}


def login_error(request: HttpRequest) -> HttpResponse:
    """Handle login errors and display more information."""
    # If user is already authenticated, redirect to home instead of showing an error
    # (common when clicking "Login" while already logged in — OIDC state expires)
    if request.user.is_authenticated:
        return redirect("/")

    error = request.GET.get("error", "")
    known = error in _LOGIN_ERRORS
    context = {
        "error_message": error if known else "Unknown error occurred during authentication",
        "error_description": _LOGIN_ERRORS[error] if known else "No additional information available",
    }
    return render(request, "socialaccount/authentication_error.html.j2", context)


# ============================================================================
# Product/Component Views - Moved from sboms app
# ============================================================================

# ============================================================================
# Release Views
# ============================================================================


@login_required
def transfer_component_to_team(request: HttpRequest, component_id: str) -> HttpResponse:
    """
    Transfer component to a different team.

    User must have owner role in component's current team and owner or admin role in target team.
    """
    if request.method != "POST":
        return error_response(request, HttpResponseBadRequest("Invalid request"))

    workspace_key = request.POST.get("team_key")
    team_id = token_to_number(workspace_key)  # type: ignore[arg-type]

    try:
        component = Component.objects.get(pk=component_id)
    except Component.DoesNotExist:
        return error_response(request, HttpResponseNotFound("Component not found"))

    if not can(request, "component:administer", component):
        return error_response(request, HttpResponseForbidden("Only allowed for owners of the component"))

    # Read the target workspace's role from the live Member row, not the session
    # cache: that copy has a 300s TTL, so a demotion in the target workspace left
    # a window in which a component could still be transferred into it.
    from sbomify.apps.teams.models import Member, Workspace

    if not Member.objects.filter(user=cast(User, request.user), team__key=workspace_key, role__in=ADMINISTER).exists():
        return error_response(request, HttpResponseForbidden("Only allowed for admins or owners of the target team"))
    # Existence is checked after the role, so a missing workspace is refused like
    # one the caller does not administer. None here means it was deleted since.
    target_team = Workspace.objects.filter(key=workspace_key).first()
    if target_team is None:
        return error_response(request, HttpResponseNotFound("Workspace not found"))

    # The same pre-check as creating a component: suspension, a scheduled
    # downgrade, the plan. Outside the transaction, as it can call Stripe.
    allowed, limit_message, _code = _check_billing_limits(str(target_team.id), "component")
    if not allowed:
        return error_response(request, HttpResponseForbidden(limit_message))

    with transaction.atomic():
        # Counted under the target's row lock, as creating a component there is.
        allowed, limit_message, _code = _enforce_limit_under_lock(str(target_team.id), "component")
        if not allowed:
            return error_response(request, HttpResponseForbidden(limit_message))
        # Re-read under the lock: the plan may have changed since the read above.
        target_team.refresh_from_db()

        # SEMANTICALLY REQUIRED clear (NOT the belt-and-suspenders pattern).
        # We're about to change ``component.team_id`` to a different team.
        # If we left the M2M attached, those rows would become cross-tenant
        # the instant the team flip commits, and the
        # ``reject_cross_tenant_product_component_links`` signal would
        # reject any subsequent ``add()`` to this component. The clear MUST
        # happen before the team change.
        component.products.clear()
        old_team_id = component.team_id
        # Its save looks at the new workspace only.
        forget_outage_copies_of(component.team)
        component.team_id = team_id
        if not target_team.can_be_private():
            component.visibility = Component.Visibility.PUBLIC
        component.save()

        # Its projects leave the old workspace's Dependency-Track tree; its save queued the new one's.
        from sbomify.apps.vulnerability_scanning.services.dt_release_tree import queue_sync

        queue_sync(old_team_id)

    messages.add_message(
        request,
        messages.INFO,
        f"Component {component.name} transferred to team {target_team.name}",
    )

    return redirect("core:components_dashboard")


def sbom_download_product(request: HttpRequest, product_id: str) -> HttpResponse:
    """Download the aggregated SBOM file for a product.

    Aggregates over the product's components (``Product → Component`` direct
    M2M; the legacy ``Project`` layer was removed in PR #946).

    Query parameters:
        format: Output format - "cyclonedx" (default) or "spdx"
        version: Format version - e.g., "1.6", "1.7" for CDX, "2.3" for SPDX
    """
    try:
        product = Product.objects.get(pk=product_id)
    except Product.DoesNotExist:
        return error_response(request, HttpResponseNotFound("Product not found"))

    if not product.is_public:
        if not can(request, "product:read", product):
            return error_response(request, HttpResponseForbidden("Only allowed for members of the team"))

    # Get format parameters from query string and normalize early
    output_format = request.GET.get("format", "cyclonedx").lower()
    version = request.GET.get("version")

    try:
        with tempfile.TemporaryDirectory() as temp_dir:
            sbom_path = get_product_sbom_package(
                product, Path(temp_dir), user=request.user, output_format=output_format, version=version
            )

            # Determine file extension based on format
            extension = ".spdx.json" if output_format == "spdx" else ".cdx.json"
            filename = f"{product.name}{extension}"

            # Read file content into memory before creating response
            with open(sbom_path, "rb") as f:
                sbom_content = f.read()

            response = HttpResponse(sbom_content, content_type="application/json")
            response["Content-Disposition"] = f"attachment; filename={filename}"

            return response
    except ValueError:
        # ValueError is raised for unsupported format/version combinations
        return error_response(request, HttpResponseBadRequest("Invalid format or version specified"))
    except Exception:
        # Catch any other exceptions without exposing internal details
        logger.exception("Error generating product SBOM")
        return error_response(request, HttpResponseServerError("Error generating product SBOM"))


@login_required
def get_component_metadata(request: HttpRequest, component_id: str) -> HttpResponse:
    try:
        component: Component = Component.objects.get(pk=component_id)
    except Component.DoesNotExist:
        return error_response(request, HttpResponseNotFound("Component not found"))

    if not can(request, "component:read_internal", component):
        return error_response(request, HttpResponseForbidden("Only allowed for members of the team"))

    metadata = component.metadata or {}
    metadata.setdefault("supplier", None)
    return JsonResponse(metadata)


@login_required
def support_contact(request: HttpRequest) -> HttpResponse:
    """Display support contact form and handle submissions."""
    from django.core.mail import EmailMessage
    from django.utils import timezone

    if request.method == "POST":
        form = SupportContactForm(request.POST)
        if form.is_valid():
            # Form is valid, proceed with email sending

            try:
                # Get support type display name
                field_choices = form.fields["support_type"].choices  # type: ignore[attr-defined]
                support_type_display = dict(field_choices).get(form.cleaned_data["support_type"], "Unknown")

                # Create email subject
                subject = f"[{support_type_display}] {form.cleaned_data['subject']}"

                # Create email content
                user_email = getattr(request.user, "email", "")
                user_full_name = getattr(request.user, "get_full_name", lambda: "")() or request.user.username
                message_content = f"""
New Support Request

Support Type: {support_type_display}
Subject: {form.cleaned_data["subject"]}

Contact Information:
- Name: {form.cleaned_data["first_name"]} {form.cleaned_data["last_name"]}
- Email: {form.cleaned_data["email"]}

Browser/System Info: {form.cleaned_data.get("browser_info") or "Not provided"}

Message:
{form.cleaned_data["message"]}

Submitted by: {user_email} ({user_full_name})
Submitted at: {timezone.now().strftime("%Y-%m-%d %H:%M:%S UTC")}
Source IP: {request.META.get("REMOTE_ADDR", "Unknown")}
User Agent: {request.META.get("HTTP_USER_AGENT", "Unknown")}
"""

                # Send email to support team
                support_email = EmailMessage(
                    subject=subject,
                    body=message_content,
                    from_email=settings.DEFAULT_FROM_EMAIL,
                    to=["hello@sbomify.com"],
                    reply_to=[form.cleaned_data["email"]],
                )
                support_email.send(fail_silently=False)

                # Send confirmation email to the user, to the account's own address: the typed one is unchecked and
                # could be anybody's. So could an address that was never confirmed, and that mail quotes nothing.
                confirmed = getattr(request.user, "email_verified", False)
                greeting = f"Hi {form.cleaned_data['first_name']}," if confirmed else "Hi,"
                subject_line = f"Subject: {form.cleaned_data['subject']}\n" if confirmed else ""
                original = f"\n---\nOriginal message:\n{form.cleaned_data['message']}\n" if confirmed else ""
                confirmation_subject = "Thank you for contacting sbomify support"
                confirmation_message = f"""
{greeting}

Thank you for reaching out to sbomify support. We have received your message about:

{subject_line}Support Type: {support_type_display}

We will review your request and get back to you as soon as possible.
Our typical response time is within 1-2 business days.

If you have any urgent issues, you can reply to this email directly.

Best regards,
The sbomify Support Team
{original}"""

                confirmation_email = EmailMessage(
                    subject=confirmation_subject,
                    body=confirmation_message,
                    from_email=settings.DEFAULT_FROM_EMAIL,
                    to=[user_email],
                    reply_to=["hello@sbomify.com"],
                )
                confirmation_email.send(fail_silently=False)

                return redirect("core:support_contact_success")

            except Exception as e:
                logger.error(f"Failed to send support contact email: {e}")
                messages.error(
                    request,
                    "Sorry, there was an error sending your message. Please try again later or contact us directly "
                    "at hello@sbomify.com",
                )

    else:
        # Pre-populate form with user information
        initial_data: dict[str, Any] = {
            "first_name": getattr(request.user, "first_name", ""),
            "last_name": getattr(request.user, "last_name", ""),
            "email": getattr(request.user, "email", ""),
        }
        form = SupportContactForm(initial=initial_data)

    return render(
        request,
        "core/support_contact.html.j2",
        {
            "form": form,
            "turnstile_site_key": settings.TURNSTILE_SITE_KEY,
        },
    )


@login_required
def support_contact_success(request: HttpRequest) -> HttpResponse:
    """Display support contact success page."""
    return render(request, "core/support_contact_success.html.j2")
