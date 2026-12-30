"""
Template tags for generating public URLs with custom domain support.

These tags check if the current request is on a custom domain and generate
appropriate URLs accordingly. On custom domains, slug-based URLs are used.
"""

from __future__ import annotations

import logging
from typing import Any

from django import template
from django.urls import NoReverseMatch, reverse

from sbomify.apps.core.url_utils import get_component_public_slug, get_public_path

logger = logging.getLogger(__name__)

register = template.Library()


@register.simple_tag(takes_context=True)
def public_url(context: Any, url_name: Any, *args: Any, **kwargs: Any) -> Any:
    """
    Generate a public URL with custom domain support.

    Usage in templates:
        {% public_url 'product_details_public' product_id=product.id slug=product.slug %}
        {% public_url 'workspace_public' workspace_key=workspace.key %}

    On custom domains, returns slug-based URLs without /public/ prefix.
    On main app domain, returns standard /public/* URLs with IDs.

    Note: Pass both id and slug when available. On custom domains, slug is used.
    On main app domain, id is used.
    """
    request = context.get("request")
    is_custom_domain = getattr(request, "is_custom_domain", False) if request else False

    # Map URL names to resource types for custom domain URL generation
    url_name_to_resource = {
        "core:workspace_public": "workspace",
        "core_custom_domain:workspace_public": "workspace",
        "core:product_details_public": "product",
        "core_custom_domain:product_details_public": "product",
        "core:component_details_public": "component",
        "core_custom_domain:component_details_public": "component",
        "core:product_releases_public": "product_releases",
        "core_custom_domain:product_releases_public": "product_releases",
        "core:release_details_public": "release",
        "core_custom_domain:release_details_public": "release",
        "core:workspace_advisories_public": "advisories",
        "core:workspace_advisories_public_current": "advisories",
        "core:advisory_details_public": "advisory",
        "core:advisory_details_public_current": "advisory",
    }

    # If on custom domain, use custom URL generation with slugs
    if is_custom_domain:
        resource_type = url_name_to_resource.get(url_name)
        # Get slug from kwargs, fall back to id if not provided
        slug = kwargs.get("slug")

        if resource_type == "workspace":
            return "/"
        elif resource_type == "product":
            product_id = kwargs.get("product_id")
            product_slug = kwargs.get("product_slug") or slug
            if product_id or product_slug:
                return get_public_path(
                    "product", product_id or "", is_custom_domain=True, slug=product_slug or product_id
                )
        elif resource_type == "component":
            component_id = kwargs.get("component_id")
            component_slug = kwargs.get("component_slug") or slug
            if component_id or component_slug:
                return get_public_path(
                    "component", component_id or "", is_custom_domain=True, slug=component_slug or component_id
                )
        elif resource_type == "product_releases":
            product_id = kwargs.get("product_id")
            product_slug = kwargs.get("product_slug") or slug
            if product_id or product_slug:
                return get_public_path(
                    "product_releases", product_id or "", is_custom_domain=True, slug=product_slug or product_id
                )
        elif resource_type == "release":
            release_id = kwargs.get("release_id")
            release_slug = kwargs.get("release_slug")
            product_id = kwargs.get("product_id")
            product_slug = kwargs.get("product_slug")
            if (release_id or release_slug) and (product_id or product_slug):
                return get_public_path(
                    "release",
                    release_id or "",
                    is_custom_domain=True,
                    product_id=product_id or "",
                    product_slug=product_slug or product_id,
                    release_slug=release_slug or release_id,
                )
        elif resource_type == "document":
            document_id = kwargs.get("document_id")
            document_slug = kwargs.get("document_slug") or slug
            if document_id or document_slug:
                return get_public_path(
                    "document", document_id or "", is_custom_domain=True, slug=document_slug or document_id
                )
        elif resource_type == "advisories":
            return get_public_path("advisories", "", is_custom_domain=True)
        elif resource_type == "advisory":
            advisory_id = kwargs.get("advisory_id")
            if advisory_id:
                return get_public_path("advisory", advisory_id, is_custom_domain=True)

    # Fall back to standard Django URL resolution (uses IDs)
    # Remove slug-related kwargs before passing to reverse
    reverse_kwargs = {k: v for k, v in kwargs.items() if not k.endswith("_slug") and k != "slug"}
    try:
        return reverse(url_name, args=args, kwargs=reverse_kwargs)
    except NoReverseMatch:
        logger.warning("Failed to reverse URL '%s' with args=%s kwargs=%s", url_name, args, reverse_kwargs)
        return ""


@register.simple_tag(takes_context=True)
def is_on_custom_domain(context: Any) -> Any:
    """
    Check if the current request is on a custom domain.

    Usage in templates:
        {% is_on_custom_domain as on_custom_domain %}
        {% if on_custom_domain %}
            ... custom domain specific content ...
        {% endif %}
    """
    request = context.get("request")
    return getattr(request, "is_custom_domain", False) if request else False


@register.simple_tag(takes_context=True)
def get_custom_domain(context: Any) -> Any:
    """
    Get the custom domain for the current request.

    Returns the custom domain hostname or None if not on a custom domain.

    Usage in templates:
        {% get_custom_domain as domain %}
        {% if domain %}
            Current domain: {{ domain }}
        {% endif %}
    """
    request = context.get("request")
    if request and getattr(request, "is_custom_domain", False):
        if hasattr(request, "custom_domain_team"):
            team = request.custom_domain_team
            if team:
                return getattr(team, "custom_domain", None)
    return None


@register.simple_tag(takes_context=True)
def workspace_public_url(context: Any) -> Any:
    """
    Generate the workspace (trust center) root URL.

    On custom domains, returns "/" (the root).
    On main app domain, returns "/public/workspace/{key}/".

    Returns empty string if no valid workspace can be determined.

    Usage in templates:
        {% workspace_public_url as trust_center_url %}
        <a href="{{ trust_center_url }}">Trust Center</a>
    """
    request = context.get("request")
    if not request:
        return ""

    is_custom_domain = getattr(request, "is_custom_domain", False)

    # On custom domains, the root is always the workspace
    if is_custom_domain:
        return "/"

    # On main app domain, we need to find the workspace key
    # First check the brand context (set by build_branding_context)
    brand = context.get("brand")
    if brand and isinstance(brand, dict) and brand.get("workspace_key"):
        try:
            return reverse("core:workspace_public", kwargs={"workspace_key": brand["workspace_key"]})
        except NoReverseMatch:
            pass

    # Check for workspace context variable (used by workspace_public view)
    workspace = context.get("workspace")
    if workspace and isinstance(workspace, dict) and workspace.get("key"):
        try:
            return reverse("core:workspace_public", kwargs={"workspace_key": workspace["key"]})
        except NoReverseMatch:
            pass

    # Fallback: return empty string (logo won't be clickable)
    return ""


@register.simple_tag(takes_context=True)
def workspace_advisories_url(context: Any) -> Any:
    """The trust center's advisory index URL, resolved like the workspace root.

    Mirrors :func:`workspace_public_url` exactly — custom domain first, then the
    workspace key from ``brand`` or ``workspace`` — so the two nav links can
    never resolve against different workspaces. Returns "" when no workspace can
    be determined, which is the signal for the nav not to render at all.
    """
    request = context.get("request")
    if not request:
        return ""

    if getattr(request, "is_custom_domain", False):
        return get_public_path("advisories", "", is_custom_domain=True)

    for source in (context.get("brand"), context.get("workspace")):
        key = source.get("workspace_key") or source.get("key") if isinstance(source, dict) else None
        if key:
            try:
                return reverse("core:workspace_advisories_public", kwargs={"workspace_key": key})
            except NoReverseMatch:
                continue

    return ""


@register.simple_tag(takes_context=True)
def bug_bounty_form_url(context: Any) -> str:
    """The bug bounty form's URL while the workspace's program is live, else "".

    Resolves the workspace like :func:`workspace_advisories_url`, so the nav's
    links all point at one workspace.
    """
    from sbomify.apps.core.utils import token_to_number
    from sbomify.apps.security_reports.intake import program_live
    from sbomify.apps.teams.models import Workspace

    request = context.get("request")
    if not request:
        return ""
    if getattr(request, "is_custom_domain", False):
        team = getattr(request, "custom_domain_team", None)
        return "/report/" if team is not None and program_live(team) else ""
    for source in (context.get("brand"), context.get("workspace")):
        key = source.get("workspace_key") or source.get("key") if isinstance(source, dict) else None
        if not key:
            continue
        try:
            team = Workspace.objects.get(pk=token_to_number(key))
        except (ValueError, Workspace.DoesNotExist):
            return ""
        if team.key != key or not program_live(team):
            return ""
        return reverse("security_reports:report_form", kwargs={"workspace_key": key})
    return ""


@register.simple_tag(takes_context=True)
def trust_center_absolute_url(context: Any, team: Any = None) -> Any:
    """
    Generate the full absolute URL for a workspace's Trust Center.

    This is used for "Copy Public URL" functionality where we need the complete
    URL including protocol and domain.

    If the team has a validated custom domain, returns https://{custom_domain}/
    Otherwise, returns {APP_BASE_URL}/public/workspace/{key}

    Usage in templates:
        {% trust_center_absolute_url team as public_url %}
        <button data-public-url="{{ public_url }}">Copy URL</button>

    Args:
        team: Team object or dict with custom_domain, custom_domain_validated, and key
    """
    from django.conf import settings

    if not team:
        # Try to get team from context
        team = context.get("team")

    if not team:
        return ""

    # Handle both dict and object access
    if isinstance(team, dict):
        custom_domain = team.get("custom_domain")
        custom_domain_validated = team.get("custom_domain_validated", False)
        workspace_key = team.get("key")
        team_slug = team.get("slug")
    else:
        custom_domain = getattr(team, "custom_domain", None)
        custom_domain_validated = getattr(team, "custom_domain_validated", False)
        workspace_key = getattr(team, "key", None)
        team_slug = getattr(team, "slug", None)

    # Priority 1: Custom domain (BYOD)
    if custom_domain and custom_domain_validated:
        return f"https://{custom_domain}"

    # Priority 2: Trust center subdomain
    trust_center_domain = getattr(settings, "TRUST_CENTER_DOMAIN", "")
    if trust_center_domain and team_slug:
        return f"https://{team_slug}.{trust_center_domain}"

    # Priority 3: Standard URL
    if workspace_key:
        base_url = getattr(settings, "APP_BASE_URL", "")
        return f"{base_url}/public/workspace/{workspace_key}"

    return ""


@register.simple_tag(takes_context=True)
def resource_public_absolute_url(context: Any, resource_type: Any, resource: Any, team: Any = None) -> Any:
    """
    Generate the full absolute URL for a public resource (product, component).

    This is used for "Copy Public URL" functionality on resource detail pages.
    Considers custom domains when available.

    If the team has a validated custom domain, returns https://{custom_domain}/{type}/{slug}/
    Otherwise, returns {APP_BASE_URL}/public/workspace/{key}/{type}/{id}

    Usage in templates:
        {% resource_public_absolute_url 'product' product team as public_url %}
        {% resource_public_absolute_url 'component' component as public_url %}

    Args:
        resource_type: One of 'product', 'component'
        resource: The resource object with id, slug, and team attributes
        team: Optional team object (will be fetched from resource if not provided)
    """
    from django.conf import settings

    if not resource:
        return ""

    # Get team from resource if not provided
    if not team:
        team = getattr(resource, "team", None)

    if not team:
        return ""

    # Get resource identifiers
    resource_id = getattr(resource, "id", None)
    resource_slug = getattr(resource, "slug", None)
    if resource_type == "component" and context.get("request") is not None:
        resource_slug = get_component_public_slug(resource, context["request"])

    if not resource_id:
        return ""

    # Get team properties
    custom_domain = getattr(team, "custom_domain", None)
    custom_domain_validated = getattr(team, "custom_domain_validated", False)
    workspace_key = getattr(team, "key", None)
    team_slug = getattr(team, "slug", None)

    # Priority 1: Custom domain (BYOD) with slug-based URL
    if custom_domain and custom_domain_validated and resource_slug:
        return f"https://{custom_domain}/{resource_type}/{resource_slug}/"

    # Priority 2: Trust center subdomain with slug-based URL
    trust_center_domain = getattr(settings, "TRUST_CENTER_DOMAIN", "")
    if trust_center_domain and team_slug and resource_slug:
        return f"https://{team_slug}.{trust_center_domain}/{resource_type}/{resource_slug}/"

    # Priority 3: Standard URL with ID
    if workspace_key:
        base_url = getattr(settings, "APP_BASE_URL", "")
        return f"{base_url}/public/workspace/{workspace_key}/{resource_type}/{resource_id}"

    return ""
