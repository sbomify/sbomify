from __future__ import annotations

from django.http import HttpRequest, HttpResponse, HttpResponseNotFound
from django.shortcuts import render
from django.views import View

from sbomify.apps.core.apis import get_product, list_all_releases
from sbomify.apps.core.errors import error_response
from sbomify.apps.core.models import LATEST_RELEASE_NAME
from sbomify.apps.core.stale_cache import keep_outage_copy
from sbomify.apps.core.url_utils import (
    add_custom_domain_to_context,
    custom_domain_redirect,
    get_public_path,
    get_release_public_slugs,
    get_workspace_public_url,
    resolve_product_identifier,
    should_redirect_to_clean_url,
    should_redirect_to_custom_domain,
)
from sbomify.apps.teams.branding import build_branding_context
from sbomify.apps.teams.models import Workspace


class ProductReleasesPublicView(View):
    def get(self, request: HttpRequest, product_id: str) -> HttpResponse:
        # Resolve product by slug (on custom domains) or ID (on main app)
        # require_public=True filters at query level, preventing race conditions
        product_obj = resolve_product_identifier(request, product_id, require_public=True)
        if not product_obj:
            return error_response(request, HttpResponseNotFound("Product not found"))
        keep_outage_copy(request, (product_id, product_obj))

        # Use the resolved product's ID for API calls
        resolved_id = product_obj.id

        status_code, product = get_product(request, resolved_id)
        if status_code != 200:
            return error_response(
                request, HttpResponse(status=status_code, content=product.get("detail", "Unknown error"))
            )

        status_code, releases = list_all_releases(request, product_id=resolved_id, page=1, page_size=-1)
        if status_code != 200:
            return error_response(
                request, HttpResponse(status=status_code, content=releases.get("detail", "Unknown error"))
            )

        team = Workspace.objects.filter(pk=product.get("team_id")).first()

        # Redirect to custom domain if team has a verified one and we're not already on it
        # OR redirect from /public/ URL to clean URL on custom domain
        if team and (should_redirect_to_custom_domain(request, team) or should_redirect_to_clean_url(request)):
            path = get_public_path("product_releases", resolved_id, is_custom_domain=True, slug=product_obj.slug)
            redirect = custom_domain_redirect(team, path, request.is_secure())
            if redirect is not None:
                return redirect

        brand = build_branding_context(team)

        # Get workspace public URL for breadcrumbs
        workspace_public_url = get_workspace_public_url(request, team)

        # Hide the synthetic auto-`latest` release from the public list.
        # It serves as a stable download URL but is surfaced via the
        # "Download Latest Release" CTA on the product page, not here.
        # The list API carries no slug, so without one every link here fell
        # back to the release ID: a second URL for each release page.
        public_slugs = get_release_public_slugs(product_obj)
        items = [
            {**r, "slug": public_slugs.get(r["id"], r["id"])}
            for r in (releases.get("items") or [])
            if r.get("name") != LATEST_RELEASE_NAME
        ]

        context = {
            "product": product,
            "releases": items,
            "brand": brand,
            "workspace_public_url": workspace_public_url,
        }
        add_custom_domain_to_context(request, context, team)

        return render(request, "core/product_releases_public.html.j2", context)
