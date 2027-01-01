"""
URL generation utilities for custom domain support.

These utilities help generate appropriate URLs based on whether the request
is on a custom domain or the main app domain, and resolve resources by slug
on custom domains.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse, urlsplit

from django.conf import settings
from django.db.models import Model
from django.http import HttpRequest, HttpResponse, HttpResponseNotFound, HttpResponseRedirect
from django.urls import reverse
from django.utils.http import url_has_allowed_host_and_scheme
from django.utils.text import slugify

from sbomify.apps.teams.validators import validate_custom_domain

if TYPE_CHECKING:
    from sbomify.apps.core.models import Component, Product, Release
    from sbomify.apps.sboms.models import Component as BaseComponent
    from sbomify.apps.teams.models import Workspace


def normalize_base_url(url: str) -> str:
    """Ensure a base URL has a scheme, defaulting to https:// if missing."""
    url = url.strip().rstrip("/")
    if not url:
        return ""
    if not url.lower().startswith(("http://", "https://")):
        url = f"https://{url}"
    return url


# What a website, download, repository or chat link starts with. Nothing that runs in the page.
_LINKABLE_HOST_SCHEMES = frozenset(
    ("http", "https", "ftp", "ftps", "sftp", "ssh", "git", "git+https", "git+ssh", "irc", "ircs")
)


def is_linkable_url(url: str) -> bool:
    """Whether a page may link to ``url``: a full address of a known kind, or a mail or phone address.

    Anything else is refused, a scheme that runs in the page (``javascript:``) and an
    address the browser would read as a path of ours (``example.com``) among them. So is
    a user or host that starts with a sign: the program that opens the link could take a
    hyphen there for an option.
    """
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    if parsed.scheme == "mailto":
        return "@" in parsed.path
    if parsed.scheme == "tel":
        return any(char.isdigit() for char in parsed.path)
    user_and_host = parsed.netloc.split("@")
    return parsed.scheme in _LINKABLE_HOST_SCHEMES and all(
        part[:1].isalnum() or part[:1] in ("_", "[") for part in user_and_host
    )


def get_base_url() -> str:
    """Return a normalized APP_BASE_URL with a guaranteed scheme."""
    return normalize_base_url(getattr(settings, "APP_BASE_URL", ""))


def get_public_url_base(request: HttpRequest, team: Workspace | None = None) -> str:
    """
    Get the base URL for public pages.

    Priority:
    1. Custom domain (BYOD) - highest
    2. Trust center subdomain - middle
    3. APP_BASE_URL fallback - lowest

    Args:
        request: The current HTTP request
        team: The team/workspace (optional, will try to detect from request)

    Returns:
        Base URL (e.g., "https://trust.example.com" or "https://acme.trustcenters.io")
    """
    # Try to get team from request if not provided
    if team is None and hasattr(request, "custom_domain_team"):
        team = request.custom_domain_team

    # Priority 1: Custom domain (BYOD)
    if team and team.custom_domain and team.custom_domain_validated:
        protocol = "https" if request.is_secure() else "http"
        return f"{protocol}://{team.custom_domain}"

    # Priority 2: Trust center subdomain
    trust_center_url = _build_trust_center_base_url(team, secure=request.is_secure())
    if trust_center_url:
        return trust_center_url

    # Priority 3: Main app URL
    return get_base_url()


def _build_trust_center_base_url(team: Workspace | None, secure: bool = True) -> str:
    """Build the trust center subdomain base URL for a team, or empty string."""
    if not team:
        return ""
    slug = getattr(team, "slug", None)
    if not slug:
        return ""
    trust_center_domain = getattr(settings, "TRUST_CENTER_DOMAIN", "")
    if not trust_center_domain:
        return ""
    protocol = "https" if secure else "http"
    return f"{protocol}://{slug}.{trust_center_domain}"


def build_trust_center_url(team: Workspace, path: str = "/", secure: bool = True) -> str:
    """Build a full URL using the team's trust center subdomain.

    Returns empty string if TRUST_CENTER_DOMAIN is not configured or team has no slug.
    """
    base = _build_trust_center_base_url(team, secure=secure)
    if not base:
        return ""
    if not path.startswith("/"):
        path = f"/{path}"
    return f"{base}{path}"


def should_redirect_to_custom_domain(request: HttpRequest, team: Workspace) -> bool:
    """
    Check if the request should be redirected to the team's preferred public domain.

    Redirect targets (in priority order):
    1. Custom domain (BYOD) if validated
    2. Trust center subdomain if configured

    Returns True if the request is not already on the preferred domain.

    Args:
        request: The current HTTP request
        team: The team/workspace

    Returns:
        Boolean indicating if redirect is needed
    """
    if not team:
        return False

    # No redirect if already on the preferred domain.
    # Exception: trust center subdomains should still redirect to a validated
    # custom domain (BYOD) since custom domains have higher priority.
    if hasattr(request, "is_custom_domain") and request.is_custom_domain:
        is_trust_center = getattr(request, "is_trust_center_subdomain", False)
        if is_trust_center:
            # On a trust center subdomain — only skip redirect if the team
            # does NOT have a higher-priority validated custom domain.
            if not (team.custom_domain and team.custom_domain_validated):
                if hasattr(request, "custom_domain_team") and request.custom_domain_team == team:
                    return False
        else:
            if hasattr(request, "custom_domain_team") and request.custom_domain_team == team:
                return False

    from sbomify.apps.teams.utils import normalize_host

    current_host = normalize_host(request.get_host())

    # Priority 1: Custom domain (BYOD)
    if team.custom_domain and team.custom_domain_validated:
        if current_host == team.custom_domain:
            return False
        return True

    # Priority 2: Trust center subdomain
    trust_center_domain = getattr(settings, "TRUST_CENTER_DOMAIN", "")
    slug = getattr(team, "slug", None)
    if trust_center_domain and slug:
        expected_host = f"{slug}.{trust_center_domain}"
        if current_host == expected_host:
            return False
        return True

    return False


def should_redirect_to_clean_url(request: HttpRequest) -> bool:
    """
    Check if the request should be redirected from /public/ URL to clean URL.

    On custom domains, URLs should use the clean format (e.g., /product/slug/)
    instead of the /public/ prefix format (e.g., /public/product/id/).

    Returns True if:
    - Request is on a custom domain
    - Request path starts with /public/

    Args:
        request: The current HTTP request

    Returns:
        Boolean indicating if redirect to clean URL is needed
    """
    is_custom_domain = getattr(request, "is_custom_domain", False)
    if not is_custom_domain:
        return False

    # Check if the path uses the /public/ prefix
    path = request.path
    return path.startswith("/public/")


def build_custom_domain_url(team: Workspace, path: str, secure: bool = True) -> str:
    """
    Build a full URL using the team's preferred public domain.

    Priority:
    1. Custom domain (BYOD) if set and validated
    2. Trust center subdomain if configured

    Note:
        Unvalidated custom domains are not used; the function falls back to the
        trust center subdomain when the custom domain is not validated.

    Args:
        team: The team/workspace
        path: The URL path (should start with /)
        secure: Use HTTPS (default True)

    Returns:
        Full URL (e.g., "https://trust.example.com/product/123/")
        or empty string if no preferred domain is available.
    """
    if not team:
        return ""

    # Ensure path starts with /
    if not path.startswith("/"):
        path = f"/{path}"

    # Priority 1: Custom domain (BYOD) — only when validated
    if team.custom_domain and team.custom_domain_validated:
        protocol = "https" if secure else "http"
        return f"{protocol}://{team.custom_domain}{path}"

    # Priority 2: Trust center subdomain
    slug = getattr(team, "slug", None)
    trust_center_domain = getattr(settings, "TRUST_CENTER_DOMAIN", "")
    if slug and trust_center_domain:
        protocol = "https" if secure else "http"
        return f"{protocol}://{slug}.{trust_center_domain}{path}"

    return ""


def custom_domain_redirect(team: Workspace, path: str, secure: bool = True) -> HttpResponseRedirect | None:
    """Redirect only to a valid, verified public host belonging to this workspace."""
    allowed_hosts = set()
    if team.custom_domain and team.custom_domain_validated:
        if validate_custom_domain(team.custom_domain)[0]:
            allowed_hosts.add(team.custom_domain)

    trust_center_domain = getattr(settings, "TRUST_CENTER_DOMAIN", "")
    if team.slug and trust_center_domain:
        host = f"{team.slug}.{trust_center_domain}"
        if validate_custom_domain(host)[0]:
            allowed_hosts.add(host)

    target = build_custom_domain_url(team, path, secure)
    if not url_has_allowed_host_and_scheme(target, allowed_hosts=allowed_hosts, require_https=secure):
        return None
    return HttpResponseRedirect(target)


def get_component_public_slug(component: BaseComponent, request: HttpRequest) -> str:
    """Choose a collision-safe gated identifier with one scan per workspace/request."""
    from sbomify.apps.core.models import Component

    if not component.slug:
        return component.id
    if component.visibility != Component.Visibility.GATED:
        return component.slug
    cache = getattr(request, "_component_slug_owners", None)
    if cache is None:
        cache = {}
        setattr(request, "_component_slug_owners", cache)
    if component.team_id not in cache:
        owners: dict[str, str] = {}
        public_slugs: set[str] = set()
        for component_id, name, visibility in Component.objects.filter(
            team_id=component.team_id,
            visibility__in=(Component.Visibility.PUBLIC, Component.Visibility.GATED),
        ).values_list("id", "name", "visibility"):
            slug = slugify(name, allow_unicode=True)
            if visibility == Component.Visibility.PUBLIC and slug not in public_slugs:
                owners[slug] = component_id
                public_slugs.add(slug)
            elif slug not in owners:
                owners[slug] = component_id
        cache[component.team_id] = owners
    return component.slug if cache[component.team_id].get(component.slug) == component.id else component.id


def get_public_path(resource_type: str, resource_id: str, is_custom_domain: bool = False, **kwargs: Any) -> str:
    """
    Generate the URL path for a public resource.

    On custom domains, paths use slugs and don't include /public/ prefix.
    On main app domain, paths use IDs and include /public/ prefix.

    Args:
        resource_type: Type of resource (product, component, document, workspace, release)
        resource_id: ID of the resource (used for main app domain)
        is_custom_domain: Whether the URL is for a custom domain
        **kwargs: Additional parameters:
            - slug: The slug to use for custom domain URLs
            - product_id: Required for release URLs (ID on main app)
            - product_slug: Product slug for release URLs on custom domains
            - workspace_key: Workspace key for workspace URLs
            - item_type: Type of artifact (sboms or documents)
            - item_id: ID of the artifact

    Returns:
        URL path string
    """
    # Get slug from kwargs, fall back to resource_id if not provided
    slug = kwargs.get("slug", resource_id)

    if resource_type == "workspace":
        if is_custom_domain:
            return "/"
        else:
            # Include workspace key if provided
            workspace_key = kwargs.get("workspace_key")
            if workspace_key:
                return f"/public/workspace/{workspace_key}/"
            return "/public/workspace/"

    elif resource_type == "product":
        if is_custom_domain:
            return f"/product/{slug}/"
        return f"/public/product/{resource_id}/"

    elif resource_type == "component":
        item_type = kwargs.get("item_type")
        item_id = kwargs.get("item_id")

        if is_custom_domain:
            if item_type and item_id:
                path = f"/components/{slug}/{item_type}/{item_id}/"
            else:
                path = f"/component/{slug}/"
        else:
            if item_type and item_id:
                path = f"/public/components/{resource_id}/{item_type}/{item_id}/"
            else:
                path = f"/public/component/{resource_id}/"
        return path

    elif resource_type == "document":
        if is_custom_domain:
            return f"/document/{slug}/"
        return f"/public/document/{resource_id}/"

    elif resource_type == "release":
        product_id = kwargs.get("product_id")
        product_slug = kwargs.get("product_slug", product_id)
        release_slug = kwargs.get("release_slug", slug)

        if not product_id and not product_slug:
            raise ValueError("product_id or product_slug is required for release URLs")

        if is_custom_domain:
            return f"/product/{product_slug}/release/{release_slug}/"
        return f"/public/product/{product_id}/release/{resource_id}/"

    elif resource_type == "product_releases":
        if is_custom_domain:
            return f"/product/{slug}/releases/"
        return f"/public/product/{resource_id}/releases/"

    elif resource_type == "advisories":
        # The feed, not one advisory. ``workspace_key`` is optional for the same
        # reason it is on the workspace path: without it the view falls back to
        # the session's current workspace.
        if is_custom_domain:
            return "/advisories/"
        workspace_key = kwargs.get("workspace_key")
        if workspace_key:
            return f"/public/workspace/{workspace_key}/advisories/"
        return "/advisories/"

    elif resource_type == "advisory":
        # Advisories are addressed by tracking id or primary key, never a slug —
        # the tracking id (ACME-SA-2026-0001) *is* the human-readable form, so
        # there is nothing for a slug to add.
        if is_custom_domain:
            return f"/advisories/{resource_id}/"
        workspace_key = kwargs.get("workspace_key")
        if workspace_key:
            return f"/public/workspace/{workspace_key}/advisories/{resource_id}/"
        return f"/advisories/{resource_id}/"

    else:
        raise ValueError(f"Unknown resource type: {resource_type}")


def get_back_url_from_referrer(
    request: HttpRequest, team: "Workspace | None", fallback_url: str | None = None
) -> str | None:
    """
    Get the back URL from HTTP_REFERER header if it's a valid page from the same workspace.

    Args:
        request: The current HTTP request
        team: The team/workspace for validation
        fallback_url: Optional fallback URL to return if referrer is invalid

    Returns:
        The referrer URL if valid, otherwise the fallback_url (or None if no fallback)
    """
    referrer = request.META.get("HTTP_REFERER", "")
    if not referrer:
        return fallback_url

    # Parse the referrer URL

    try:
        referrer_parsed = urlparse(referrer)
        current_parsed = urlparse(request.build_absolute_uri())

        # Check if referrer is from the same domain (custom domain or main app)
        if team and team.custom_domain and team.custom_domain_validated:
            # On custom domain: referrer must be from the same custom domain
            if referrer_parsed.netloc != current_parsed.netloc:
                return fallback_url
        else:
            # On main app: referrer must be from the same domain or subdomain
            # Allow same domain and subdomains (e.g., app.sbomify.com, trust.sbomify.com)
            current_domain = current_parsed.netloc
            referrer_domain = referrer_parsed.netloc

            # If domains match exactly, allow it
            if referrer_domain != current_domain:
                # Check if it's a subdomain of the main domain (for dev/staging)
                current_base = ".".join(current_domain.split(".")[-2:])
                referrer_base = ".".join(referrer_domain.split(".")[-2:])
                if referrer_base != current_base:
                    return fallback_url

        # Validate that referrer is a public page (not a private/internal page)
        referrer_path = referrer_parsed.path

        # Don't allow back to the same page
        if referrer_path == current_parsed.path:
            return fallback_url

        # Check if it's a public page path
        # On custom domains: /product/*, /component/*, /
        # On main app: /public/product/*, /public/component/*, /public/workspace/*
        is_public_path = (
            referrer_path.startswith("/public/")
            or referrer_path.startswith("/product/")
            or referrer_path.startswith("/component/")
            or referrer_path == "/"
            or referrer_path == ""
        )

        # Block internal app paths
        is_internal_path = (
            referrer_path.startswith("/app/")
            or referrer_path.startswith("/dashboard/")
            or referrer_path.startswith("/components/")
            or referrer_path.startswith("/products/")
            or "/settings/" in referrer_path
        )

        if is_internal_path:
            return fallback_url

        if is_public_path:
            # Return the full referrer URL
            return referrer  # type: ignore[no-any-return]

        return fallback_url
    except Exception:
        # If parsing fails, use fallback
        return fallback_url


def get_workspace_public_url(request: HttpRequest, team: "Workspace | None") -> str:
    """
    Generate the workspace public URL based on the request context.

    On custom domains, returns "/" (the root).
    On the main app domain, returns the appropriate workspace public URL.

    Args:
        request: The HTTP request
        team: The team to generate the URL for (optional)

    Returns:
        The workspace public URL string
    """
    if not team:
        return ""

    is_custom_domain = getattr(request, "is_custom_domain", False)

    if is_custom_domain:
        return "/"
    elif team.key:
        return reverse("core:workspace_public", kwargs={"workspace_key": team.key})
    else:
        return reverse("core:workspace_public_current")


def is_public_url_path(path: str) -> bool:
    """
    Check if a URL path is for a public resource.

    Args:
        path: The URL path

    Returns:
        Boolean indicating if this is a public URL
    """
    public_prefixes = [
        "/public/workspace/",
        "/public/product/",
        "/public/component/",
        "/public/document/",
    ]

    return any(path.startswith(prefix) for prefix in public_prefixes)


def get_custom_domain_context(request: HttpRequest) -> tuple[bool, "Workspace | None"]:
    """
    Extract custom domain context from a request.

    Returns:
        Tuple of (is_custom_domain, team)
    """
    is_custom_domain = getattr(request, "is_custom_domain", False)
    team = getattr(request, "custom_domain_team", None) if is_custom_domain else None
    return is_custom_domain, team


def get_public_custom_domain_workspace(request: HttpRequest) -> "Workspace | None":
    """
    The workspace a public custom-domain request may read from, if any.

    The middleware attaches ``custom_domain_team`` to whichever workspace owns
    the BYOD domain, public or not, and the landing page then 404s a non-public
    one. Nothing below the landing page repeated that check, so the workspace's
    own front door said "not found" while ``/component/<slug>/`` answered with a
    branded page — the artifact announced a workspace that had chosen not to
    publish. Every public resolver asks here first, and a non-public workspace
    resolves to nothing. Trust center subdomains already resolve public
    workspaces only; this closes the same hole on BYOD domains.
    """
    if not getattr(request, "is_custom_domain", False):
        return None

    team: "Workspace | None" = getattr(request, "custom_domain_team", None)
    if team is None or not team.is_public:
        return None

    return team


def verify_custom_domain_ownership(
    request: HttpRequest,
    model_class: type[Model],
    resource_id: str,
    team_field: str = "team",
) -> HttpResponse | None:
    """
    Verify that a resource belongs to the custom domain's workspace.

    This function checks if we're on a custom domain and, if so, verifies
    that the requested resource belongs to that domain's workspace.

    Args:
        request: The HTTP request
        model_class: The Django model class to query
        resource_id: The ID of the resource to verify
        team_field: The field name that references the Team (default: "team")

    Returns:
        None if verification passes (or not on custom domain)
        HttpResponseNotFound if verification fails

    Example:
        error = verify_custom_domain_ownership(request, Product, product_id)
        if error:
            return error_response(request, error)
    """
    is_custom_domain = getattr(request, "is_custom_domain", False)
    if not is_custom_domain:
        return None

    custom_domain_team = getattr(request, "custom_domain_team", None)
    if not custom_domain_team:
        return None

    try:
        resource = model_class.objects.only("id", team_field).get(pk=resource_id)  # type: ignore[attr-defined]
        resource_team = getattr(resource, team_field, None)
        if resource_team != custom_domain_team:
            return HttpResponseNotFound("Not found")
    except model_class.DoesNotExist:  # type: ignore[attr-defined]
        return HttpResponseNotFound("Not found")

    return None


def add_custom_domain_to_context(
    request: HttpRequest,
    context: dict[str, Any],
    team: "Workspace | None" = None,
) -> dict[str, Any]:
    """
    Add custom domain context variables to a template context dict.

    Args:
        request: The HTTP request
        context: The existing template context dict
        team: Optional team instance (if already fetched)

    Returns:
        Updated context dict with is_custom_domain and custom_domain keys
    """
    is_custom_domain = getattr(request, "is_custom_domain", False)

    context["is_custom_domain"] = is_custom_domain

    if is_custom_domain and team:
        context["custom_domain"] = getattr(team, "custom_domain", None)
    else:
        context["custom_domain"] = None

    return context


def resolve_product_identifier(
    request: HttpRequest,
    identifier: str,
    require_public: bool = False,
) -> "Product | None":
    """
    Resolve a product by identifier (slug on custom domains, ID otherwise).

    On custom domains, the identifier is treated as a slug and looked up
    within the custom domain's team. On the main app domain, the identifier
    is treated as a product ID.

    Args:
        request: The HTTP request
        identifier: The product identifier (slug or ID)
        require_public: If True, only return public products (for public views)

    Returns:
        Product instance or None if not found
    """
    from sbomify.apps.core.models import Product

    is_custom_domain = getattr(request, "is_custom_domain", False)
    custom_domain_team = get_public_custom_domain_workspace(request)

    if is_custom_domain:
        # A custom domain answers for one published workspace or for none at
        # all. Falling through to the main-app branch here would look up the
        # identifier across every workspace, which is the opposite of what
        # being on this domain means.
        if custom_domain_team is None:
            return None

        # On custom domain: find by slug within the team
        # Slugify the identifier to normalize it
        slug = slugify(identifier, allow_unicode=True)

        # NOTE: This is O(n) where n = number of public products per team.
        # For teams with many products, consider adding a database slug field with an index.
        # Current approach is acceptable for typical team sizes (< 100 products).
        for product in Product.objects.filter(team=custom_domain_team, is_public=True):
            if slugify(product.name, allow_unicode=True) == slug:
                return product

        # Fallback: try by ID within the team (for backward compatibility)
        try:
            return Product.objects.get(pk=identifier, team=custom_domain_team, is_public=True)
        except Product.DoesNotExist:
            pass

        return None
    else:
        # On main app: find by ID, optionally filtering for public
        try:
            filters: dict[str, Any] = {"pk": identifier}
            if require_public:
                filters["is_public"] = True
            return Product.objects.get(**filters)
        except Product.DoesNotExist:
            return None


def resolve_component_identifier(
    request: HttpRequest,
    identifier: str,
) -> "Component | None":
    """
    Resolve a component by identifier (slug on custom domains, ID otherwise).

    On custom domains, the identifier is treated as a slug and looked up
    within the custom domain's team. On the main app domain, the identifier
    is treated as a component ID.

    Args:
        request: The HTTP request
        identifier: The component identifier (slug or ID)

    Returns:
        Component instance or None if not found
    """
    from sbomify.apps.core.models import Component

    is_custom_domain = getattr(request, "is_custom_domain", False)
    custom_domain_team = get_public_custom_domain_workspace(request)

    if is_custom_domain:
        # Before either lookup: a non-public workspace publishes nothing here,
        # and a custom domain never widens into the main-app ID lookup.
        if custom_domain_team is None:
            return None

        # Generated ID-based links must not be shadowed by a component name.
        component = Component.objects.filter(pk=identifier, team=custom_domain_team).first()
        if component is not None:
            return component

        # On custom domain: find by slug within the team
        slug = slugify(identifier, allow_unicode=True)

        # Same listable predicate the rest of the public surface uses: public and
        # gated are both published, private is not. Matching only PUBLIC here made
        # a gated component unreachable on a custom domain — the Trust Center
        # landing page and the product page both list it, but the slug it links to
        # resolved to nothing and the page 404'd, so a reader never saw the
        # "Request Access" gate the component page renders. Private stays out of
        # the slug scan; exact ID matches above are still access-checked by callers.
        listable = (Component.Visibility.PUBLIC, Component.Visibility.GATED)

        # Public wins a tie. Names are unique per workspace, the slugs derived
        # from them are not — "Foo Bar" and "Foo-Bar" are two components sharing
        # one URL — so widening this scan puts gated components in a contest they
        # were not in before. A link that already resolved to the public one must
        # keep resolving to it; the gated component takes the slug only when no
        # public component answers to it, and is reachable by id either way.
        gated_match = None

        # NOTE: O(n) scan - see resolve_product_identifier for rationale
        for component in Component.objects.filter(team=custom_domain_team, visibility__in=listable):
            if slugify(component.name, allow_unicode=True) != slug:
                continue
            if component.visibility == Component.Visibility.PUBLIC:
                return component
            if gated_match is None:
                gated_match = component

        if gated_match is not None:
            return gated_match

        return None
    else:
        # On main app: find by ID only
        try:
            return Component.objects.get(pk=identifier)
        except Component.DoesNotExist:
            return None


def get_release_public_slugs(product: "Product") -> dict[str, str]:
    """Map each release ID of a product to the identifier its custom-domain URL should use.

    A release is reachable by slug and by ID. The slug is used only where
    ``resolve_release_identifier`` would map it back to the same release: two
    releases whose names slugify alike share one slug URL, which serves the
    first, so the others keep their ID.
    """
    from sbomify.apps.core.models import Release

    slugs = {
        release.id: slugify(release.name, allow_unicode=True)
        for release in Release.objects.filter(product=product).only("id", "name")
    }
    owners: dict[str, str] = {}
    for release_id, slug in slugs.items():
        owners.setdefault(slug, release_id)
    return {
        release_id: slug if slug and owners[slug] == release_id else release_id for release_id, slug in slugs.items()
    }


def resolve_release_identifier(
    request: HttpRequest,
    product: "Product",
    identifier: str,
) -> "Release | None":
    """
    Resolve a release by identifier (slug on custom domains, ID otherwise).

    On custom domains, the identifier is treated as a slug and looked up
    within the product's releases. On the main app domain, the identifier
    is treated as a release ID and validated to belong to the given product.

    Args:
        request: The HTTP request
        product: The product the release belongs to
        identifier: The release identifier (slug or ID)

    Returns:
        Release instance or None if not found
    """
    from sbomify.apps.core.models import Release

    is_custom_domain = getattr(request, "is_custom_domain", False)

    if is_custom_domain:
        # On custom domain: find by slug within the product's releases
        slug = slugify(identifier, allow_unicode=True)

        # NOTE: O(n) scan - see resolve_product_identifier for rationale
        for release in Release.objects.filter(product=product):
            if slugify(release.name, allow_unicode=True) == slug:
                return release

        # Fallback: try by ID within the product
        try:
            return Release.objects.get(pk=identifier, product=product)
        except Release.DoesNotExist:
            pass

        return None
    else:
        # On main app: find by ID and validate it belongs to the product
        try:
            return Release.objects.get(pk=identifier, product=product)
        except Release.DoesNotExist:
            return None


def resolve_document_identifier(
    request: HttpRequest,
    identifier: str,
) -> "Model | None":
    """
    Resolve a document by identifier (slug on custom domains, ID otherwise).

    On custom domains, the identifier is treated as a slug and looked up
    within the custom domain's team's components. On the main app domain,
    the identifier is treated as a document ID.

    Args:
        request: The HTTP request
        identifier: The document identifier (slug or ID)

    Returns:
        Document instance or None if not found
    """
    from sbomify.apps.documents.models import Document

    is_custom_domain = getattr(request, "is_custom_domain", False)
    custom_domain_team = get_public_custom_domain_workspace(request)

    if is_custom_domain:
        if custom_domain_team is None:
            return None

        # On custom domain: find by slug within the team's public components
        slug = slugify(identifier, allow_unicode=True)

        # NOTE: O(n) scan - see resolve_product_identifier for rationale
        for document in Document.objects.filter(  # type: ignore[misc]
            component__team=custom_domain_team,
            component__visibility=Component.Visibility.PUBLIC,
            public_access_allowed=True,
        ):
            if slugify(document.name, allow_unicode=True) == slug:
                return document

        # Fallback: try by ID within the team
        try:
            return Document.objects.get(pk=identifier, component__team=custom_domain_team)
        except Document.DoesNotExist:
            pass

        return None
    else:
        # On main app: find by ID only
        try:
            return Document.objects.get(pk=identifier)
        except Document.DoesNotExist:
            return None
