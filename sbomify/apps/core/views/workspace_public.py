from __future__ import annotations

from typing import Any

from django.db.models import Count, Exists, OuterRef, Q, Subquery
from django.http import HttpRequest, HttpResponse, HttpResponseNotFound
from django.shortcuts import render
from django.views import View

from sbomify.apps.core.authz import ADMINISTER
from sbomify.apps.core.errors import error_response
from sbomify.apps.core.models import Product
from sbomify.apps.core.url_utils import (
    custom_domain_redirect,
    get_component_public_slug,
    should_redirect_to_clean_url,
    should_redirect_to_custom_domain,
)
from sbomify.apps.core.utils import token_to_number
from sbomify.apps.documents.models import Document
from sbomify.apps.documents.services.trust_center_badges import public_certification_badges
from sbomify.apps.plugins.models import TeamPluginSettings
from sbomify.apps.plugins.services.access import plugins_within_plan
from sbomify.apps.sboms.models import Component
from sbomify.apps.security_advisories.services.trust_center import public_advisory_summary
from sbomify.apps.teams.branding import build_branding_context
from sbomify.apps.teams.models import Member, Workspace


def fetch_public_team(request: HttpRequest, workspace_key: str | None) -> tuple[int, Workspace | dict[str, Any]]:
    """
    Resolve a public workspace by explicit key, custom domain, or session fallback.

    On custom domains, the workspace is determined from the domain itself.
    On main app domain, workspace_key parameter or session is used.
    """
    # If on a custom domain, use the team from the custom domain
    if hasattr(request, "is_custom_domain") and request.is_custom_domain:
        if hasattr(request, "custom_domain_team") and request.custom_domain_team:
            team = request.custom_domain_team
            # Still verify it's public
            if not team.is_public:
                return 404, {"detail": "Workspace not found"}
            return 200, team
        # Custom domain but no team found (shouldn't happen due to middleware)
        return 404, {"detail": "Workspace not found"}

    # Standard logic for main app domain
    if workspace_key:
        if workspace_key.isdigit():
            return 404, {"detail": "Workspace not found"}

        try:
            team_id = token_to_number(workspace_key)
        except ValueError:
            return 404, {"detail": "Workspace not found"}

        try:
            team = Workspace.objects.get(pk=team_id)
        except Workspace.DoesNotExist:
            return 404, {"detail": "Workspace not found"}

        if team.key != workspace_key or not team.is_public:
            return 404, {"detail": "Workspace not found"}

        return 200, team

    current_team = request.session.get("current_workspace") or {}
    team_id = current_team.get("id") or current_team.get("team_id")  # type: ignore[assignment]
    if not team_id and current_team.get("key"):
        try:
            team_id = token_to_number(current_team["key"])
        except (ValueError, TypeError):
            team_id = None  # type: ignore[assignment]

    if not team_id:
        return 404, {"detail": "Workspace not found"}

    try:
        team = Workspace.objects.get(pk=team_id)
    except Workspace.DoesNotExist:
        return 404, {"detail": "Workspace not found"}

    if not team.is_public:
        return 404, {"detail": "Workspace not found"}

    return 200, team


def _list_public_products(team: Workspace) -> list[dict[str, Any]]:
    """List public products that have at least one publicly-visible component.

    Includes passing assessments based on the latest SBOM of each component.
    Uses batch query to avoid N+1 database queries.
    """
    from sbomify.apps.plugins.public_assessment_utils import (
        get_products_latest_sbom_assessments_batch,
        passing_assessments_to_dict,
    )

    public_visibilities = (Component.Visibility.PUBLIC, Component.Visibility.GATED)

    products = list(
        Product.objects.filter(team=team, is_public=True)
        .annotate(
            public_component_count=Count(
                "components",
                filter=Q(components__visibility__in=public_visibilities),
                distinct=True,
            )
        )
        .filter(public_component_count__gt=0)  # Only show products with public components
        .order_by("name")
    )

    # Batch-fetch assessment status for all products at once
    assessments_by_product = get_products_latest_sbom_assessments_batch(products)  # type: ignore[arg-type]

    result = []
    for product in products:
        passing_assessments = passing_assessments_to_dict(assessments_by_product.get(str(product.id), []))

        result.append(
            {
                "id": product.id,
                "name": product.name,
                "slug": product.slug,
                "description": product.description,
                "component_count": product.public_component_count,
                "passing_assessments": passing_assessments,
            }
        )

    return result


def _list_public_global_components(team: Workspace, request: HttpRequest) -> list[dict[str, Any]]:
    # Include both public and gated components (visible to public)
    #
    # A component holding nothing but NDAs is where the access request flow
    # keeps the workspace NDA (see ``get_or_create_company_wide_component``).
    # Readers are shown the NDA when they request access; listed here it would
    # read as a compliance artifact the workspace publishes.
    workspace_documents = Document.objects.filter(component=OuterRef("pk"))
    nda_only = Exists(workspace_documents.filter(document_type=Document.DocumentType.NDA)) & ~Exists(
        workspace_documents.exclude(document_type=Document.DocumentType.NDA)
    )
    components = (
        Component.objects.filter(
            team=team, visibility__in=(Component.Visibility.PUBLIC, Component.Visibility.GATED), is_global=True
        )
        .exclude(nda_only)
        # What the newest document on the component says about itself, so a
        # card can describe the artifact instead of repeating one stock line.
        .annotate(
            latest_description=Subquery(
                workspace_documents.exclude(document_type=Document.DocumentType.NDA)
                .order_by("-created_at")
                .values("description")[:1]
            )
        )
        .order_by("name")
    )
    return [
        {
            "id": component.id,
            "name": component.name,
            "slug": get_component_public_slug(component, request),
            "description": component.latest_description or "",
            "component_type": component.component_type,
            "component_type_display": component.get_component_type_display(),
            "visibility": component.visibility,
        }
        for component in components
    ]


class WorkspacePublicView(View):
    """Public workspace landing page showing products and global artifacts."""

    def get(self, request: HttpRequest, workspace_key: str | None = None) -> HttpResponse:
        status_code, team_or_error = fetch_public_team(request, workspace_key)
        if status_code != 200 or not isinstance(team_or_error, Workspace):
            return error_response(request, HttpResponseNotFound(team_or_error.get("detail", "Workspace not found")))  # type: ignore[union-attr]

        team = team_or_error

        # Redirect to custom domain if team has a verified one and we're not already on it
        # OR redirect from /public/ URL to clean URL on custom domain
        if should_redirect_to_custom_domain(request, team) or should_redirect_to_clean_url(request):
            redirect = custom_domain_redirect(team, "/", request.is_secure())
            if redirect is not None:
                return redirect

        brand = build_branding_context(team)

        products_data = _list_public_products(team)
        global_artifacts_data = _list_public_global_components(team, request)

        # Add custom domain context for URL generation in templates
        is_custom_domain = getattr(request, "is_custom_domain", False)

        # Check if authenticated user is a workspace admin/owner
        is_workspace_admin = (
            request.user.is_authenticated
            and Member.objects.filter(user=request.user, team=team, role__in=ADMINISTER).exists()
        )

        # Check if any vulnerability scanning plugin is enabled
        has_vulnerability_plugin = False
        if is_workspace_admin:
            try:
                plugin_settings = TeamPluginSettings.objects.get(team=team)
                # What the plan actually runs, not what the workspace has on file: a
                # plugin it no longer includes stays stored so it resumes on upgrade.
                running = set(plugins_within_plan(team, plugin_settings.enabled_plugins or []))
                has_vulnerability_plugin = bool(running & {"osv", "dependency-track"})
            except TeamPluginSettings.DoesNotExist:
                pass

        # Fetch public compliance controls for all active catalogs
        controls_summary = None
        controls_summary_list: list[dict[str, Any]] = []
        try:
            from sbomify.apps.controls.services.public_service import get_public_controls_list

            list_result = get_public_controls_list(team)
            if list_result.ok and list_result.value:
                controls_summary_list = list_result.value
                controls_summary = controls_summary_list[0]
        except ModuleNotFoundError:
            import logging

            logging.getLogger(__name__).warning("Controls app not available", exc_info=True)

        # Advisories the visitor is entitled to. The service resolves who they
        # are, so the landing page and /advisories/ cannot disagree about it.
        advisories = public_advisory_summary(request, team)

        # Certifications, earned from published company-wide compliance
        # documents. Same for every visitor: a badge says the workspace holds
        # the certification, and the artifact behind it keeps its own gate.
        certifications = public_certification_badges(team, request)
        certified_component_ids = {certification["component_id"] for certification in certifications}
        compliance_artifacts = [
            component for component in global_artifacts_data if component["id"] not in certified_component_ids
        ]

        return render(
            request,
            "core/workspace_public.html.j2",
            {
                "brand": brand,
                "workspace": {
                    "name": team.display_name,
                    "key": team.key,
                },
                "products": products_data,
                "global_components": global_artifacts_data,
                "advisories": advisories,
                "certifications": certifications,
                "compliance_artifacts": compliance_artifacts,
                "controls_passing": sum(framework["passing_count"] for framework in controls_summary_list),
                # Security scans never render a badge, so they must not decide whether the column shows either.
                "show_assurance": any(
                    assessment.get("category") != "security"
                    for product in products_data
                    for assessment in product["passing_assessments"]
                ),
                "is_custom_domain": is_custom_domain,
                "custom_domain": team.custom_domain if is_custom_domain else None,
                "is_workspace_admin": is_workspace_admin,
                "has_vulnerability_plugin": has_vulnerability_plugin,
                "controls_summary": controls_summary,
                "controls_summary_list": controls_summary_list,
            },
        )
