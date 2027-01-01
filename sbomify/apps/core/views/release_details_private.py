from __future__ import annotations

from typing import Any

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect, render
from django.urls import reverse
from django.views import View
from pydantic import ValidationError

from sbomify.apps.core.apis import get_release, set_release_lifecycle
from sbomify.apps.core.errors import error_response
from sbomify.apps.core.models import Release
from sbomify.apps.core.schemas import ReleaseLifecycleSchema
from sbomify.apps.core.services.release_lifecycle import remove_supersession, supersession_links
from sbomify.apps.core.services.release_links_card import build_release_links_context
from sbomify.apps.core.services.release_vulnerabilities import build_release_vulnerabilities
from sbomify.apps.tea.pins import pin_count
from sbomify.apps.teams.permissions import GuestAccessBlockedMixin


class ReleaseDetailsPrivateView(GuestAccessBlockedMixin, LoginRequiredMixin, View):
    def dispatch(self, request: Any, *args: Any, **kwargs: Any) -> Any:
        # On custom domains, serve public content instead
        if getattr(request, "is_custom_domain", False):
            from sbomify.apps.core.views.release_details_public import ReleaseDetailsPublicView

            return ReleaseDetailsPublicView.as_view()(request, *args, **kwargs)
        return super().dispatch(request, *args, **kwargs)

    def get(self, request: HttpRequest, product_id: str, release_id: str) -> HttpResponse:
        status_code, release = get_release(request, release_id)
        if status_code != 200:
            return error_response(
                request, HttpResponse(status=status_code, content=release.get("detail", "Unknown error"))
            )

        current_team = request.session.get("current_workspace", {})
        # This page lists remote pins beside the SBOMs and documents the v1 count covers.
        release["artifacts_count"] += pin_count(release["id"])

        # Page-header context per the design system contract: the copy chip and
        # breadcrumb trail are lists built here, and an empty editable type
        # renders the title read-only (the latest release cannot be renamed).
        can_edit_release = bool(release.get("has_crud_permissions")) and not release.get("is_latest")
        # Deleting asks owner or admin of the product's workspace, as the API does.
        from sbomify.apps.core.authz import can
        from sbomify.apps.core.models import Product

        product = Product.objects.select_related("team").get(pk=release["product"]["id"])
        can_delete_release = bool(can(request, "release:delete", product)) and not release.get("is_latest")
        # A public product's release opens for anyone signed in; the diff and the plan limit need release:read.
        reads_internal = bool(can(request, "release:read", product))
        compare_options: list[dict[str, str]] = []
        if reads_internal:
            from sbomify.apps.core.services.release_diff import sibling_releases_for

            compare_options = [
                {"value": reverse("core:release_diff", args=[product.id, release_id, other.id]), "label": other.name}
                for other in sibling_releases_for(release_id)
            ]
        header_copy_values = [
            {"value": release["id"], "title": f"Release ID: {release['id']} (click to copy)"},
        ]
        breadcrumb_items = [
            {
                "label": release["product"]["name"],
                "url": reverse("core:product_details", args=[release["product"]["id"]]),
            },
            {"label": release["name"]},
        ]
        vulnerabilities = build_release_vulnerabilities(request, release_id)
        lifecycle = {
            **supersession_links(release["id"]),
            # The dates that apply: its own, else the product's for every version, as tracked_releases() reads.
            "end_of_support": release["effective_end_of_support"],
            "end_of_life": release["effective_end_of_life"],
            "withdrawn_reason": Release.WithdrawnReason(release["withdrawn_reason"]).label
            if release["withdrawn_reason"]
            else "",
            "withdrawn_reasons": Release.WithdrawnReason.choices,
            # The API leaves the archive reason out, and the Trust Center never shows it.
            "archived_for_plan_limit": reads_internal
            and bool(release["archived_at"])
            and Release.objects.filter(pk=release["id"], archived_reason=Release.ArchivedReason.PLAN_LIMIT).exists(),
            "can_manage": can_edit_release,
        }
        # A release with no links, no dates, no withdrawal and no archiving shows the card only to managers.
        lifecycle["shown"] = bool(
            not release["is_latest"]
            and (
                lifecycle["can_manage"]
                or lifecycle["predecessors"]
                or lifecycle["successors"]
                or lifecycle["end_of_support"]
                or lifecycle["end_of_life"]
                or release["withdrawn_at"]
                or release["archived_at"]
            )
        )
        release_links = build_release_links_context(request, release["id"])

        return render(
            request,
            "core/release_details_private.html.j2",
            {
                "APP_BASE_URL": settings.APP_BASE_URL,
                "current_team": current_team,
                "release": release,
                "compare_options": compare_options,
                "can_delete_release": can_delete_release,
                "header_editable_type": "release" if can_edit_release else "",
                "header_copy_values": header_copy_values,
                "breadcrumb_items": breadcrumb_items,
                "vulnerabilities": vulnerabilities.value if vulnerabilities.ok else None,
                "lifecycle": lifecycle,
                **(release_links.value if release_links.ok and release_links.value else {}),
            },
        )


class ReleaseLifecycleView(GuestAccessBlockedMixin, LoginRequiredMixin, View):
    """Withdraw, archive or reactivate a release from its page, through the API's rules."""

    DONE = {
        "withdraw": "Release withdrawn. sbomify no longer monitors it.",
        "archive": "Release archived. sbomify no longer monitors it.",
        "reactivate": "Release reactivated.",
    }

    def post(self, request: HttpRequest, product_id: str, release_id: str) -> HttpResponse:
        action = request.POST.get("action", "")
        if action == "remove_link":
            self.remove_link(request, release_id, request.POST.get("edge_id", ""))
            return redirect("core:release_details", product_id=product_id, release_id=release_id)
        try:
            payload = ReleaseLifecycleSchema.model_validate(
                {"action": action, "reason": request.POST.get("reason", "") if action == "withdraw" else ""}
            )
        except ValidationError:
            messages.error(request, "Choose to withdraw, archive or reactivate the release.")
        else:
            status_code, result = set_release_lifecycle(request, release_id, payload)
            if status_code == 200:
                messages.success(request, self.DONE[payload.action])
            else:
                messages.error(request, result.get("detail") or "The release could not be changed.")
        return redirect("core:release_details", product_id=product_id, release_id=release_id)

    def remove_link(self, request: HttpRequest, release_id: str, edge_id: str) -> None:
        status_code, release = get_release(request, release_id)
        if status_code != 200 or not release.get("has_crud_permissions"):
            messages.error(request, "You cannot change this release.")
            return
        result = remove_supersession(release_id, edge_id, actor_id=request.user.pk)
        if result.ok:
            messages.success(request, "Link removed.")
        else:
            messages.error(request, result.error or "The link could not be removed.")


class ReleaseDiffView(GuestAccessBlockedMixin, LoginRequiredMixin, View):
    """What changed between two releases of a product."""

    def get(self, request: HttpRequest, product_id: str, release_id: str, other_release_id: str) -> HttpResponse:
        from sbomify.apps.core.authz import can
        from sbomify.apps.core.services.release_diff import build_diff_page_context, product_for_diff

        # Resolved from the product in the URL rather than the selected workspace,
        # so a diff link opens whichever workspace is selected, as the release page
        # does. Anyone who may not read its releases gets the 404 a missing one gets.
        product = product_for_diff(product_id)
        if product is None or not can(request, "release:read", product):
            return error_response(request, HttpResponse(status=404, content="Release not found"))

        result = build_diff_page_context(product.team, product_id, release_id, other_release_id)
        if not result.ok:
            return error_response(
                request, HttpResponse(status=result.status_code or 400, content=result.error or "Diff failed")
            )

        context = dict(result.value or {})
        context["APP_BASE_URL"] = settings.APP_BASE_URL
        context["current_team"] = request.session.get("current_workspace", {})
        return render(request, "core/release_diff.html.j2", context)
