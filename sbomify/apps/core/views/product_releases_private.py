from __future__ import annotations

from typing import Any

from django.contrib.auth.mixins import LoginRequiredMixin
from django.http import HttpRequest, HttpResponse
from django.shortcuts import render
from django.utils.decorators import method_decorator
from django.views import View
from django.views.decorators.vary import vary_on_headers

from sbomify.apps.core.services.product_page import build_product_releases_context
from sbomify.apps.teams.permissions import GuestAccessBlockedMixin


class ProductReleasesPrivateView(GuestAccessBlockedMixin, LoginRequiredMixin, View):
    def dispatch(self, request: Any, *args: Any, **kwargs: Any) -> Any:
        # On custom domains, serve public content instead
        if getattr(request, "is_custom_domain", False):
            from sbomify.apps.core.views.product_releases_public import ProductReleasesPublicView

            return ProductReleasesPublicView.as_view()(request, *args, **kwargs)
        return super().dispatch(request, *args, **kwargs)

    @method_decorator(vary_on_headers("HX-Target"))
    def get(self, request: HttpRequest, product_id: str) -> HttpResponse:
        result = build_product_releases_context(request, product_id)
        if not result.ok:
            return HttpResponse(result.error, status=result.status_code or 400)
        partial = request.headers.get("HX-Target") == "product-releases-content"
        template = "core/product_releases_content.html.j2" if partial else "core/product_releases_private.html.j2"
        return render(request, template, result.value)
