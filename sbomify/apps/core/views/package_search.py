"""The packages page: which components, products and releases ship a package."""

from __future__ import annotations

from typing import Any

from django.contrib.auth.mixins import LoginRequiredMixin
from django.http import HttpRequest, HttpResponse
from django.shortcuts import render
from django.urls import reverse
from django.views import View

from sbomify.apps.core.models import Release
from sbomify.apps.core.utils import get_team_id_from_session
from sbomify.apps.sboms.services.package_search import search_packages
from sbomify.apps.teams.permissions import GuestAccessBlockedMixin

#: Packages one page shows. A search broad enough to pass it is narrowed by
#: typing more of the name, which the page says, rather than paged through.
PAGE_SIZE = 50


def _release_label(release: dict[str, Any]) -> str:
    label = f"{release['product_name']} {release['version']}"
    if release["state"] != Release.LifecycleState.ACTIVE:
        label += f" ({Release.LifecycleState(release['state']).label})"
    return label


def _rows(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The search answer as the page shows it: every name a link, every state in words."""
    return [
        {
            "name": item["name"],
            "subtitle": " · ".join(part for part in (item["ecosystem"], item["namespace"]) if part),
            "versions": [
                {
                    "version": version["version"],
                    "components": [
                        {
                            "label": component["name"]
                            if component["latest"]
                            else f"{component['name']} {component['artifact_version']}".strip(),
                            "href": reverse("core:component_details", kwargs={"component_id": component["id"]}),
                        }
                        for component in version["components"]
                    ],
                    "products": [
                        {
                            "label": product["name"],
                            "href": reverse("core:product_details", kwargs={"product_id": product["id"]}),
                        }
                        for product in version["products"]
                    ],
                    "releases": [
                        {
                            "label": _release_label(release),
                            "href": reverse(
                                "core:release_details",
                                kwargs={"product_id": release["product_id"], "release_id": release["id"]},
                            ),
                        }
                        for release in version["releases"]
                    ],
                }
                for version in item["versions"]
            ],
        }
        for item in items
    ]


class PackageSearchView(GuestAccessBlockedMixin, LoginRequiredMixin, View):
    """Search the workspace's packages; an HTMX refresh gets the results alone."""

    def get(self, request: HttpRequest) -> HttpResponse:
        query = request.GET.get("q", "").strip()
        context: dict[str, Any] = {"query": query}
        team_id = get_team_id_from_session(request)
        if query and team_id:
            result = search_packages(int(team_id), query, page_size=PAGE_SIZE)
            if result.ok and result.value is not None:
                context.update(
                    items=_rows(result.value["items"]),
                    total=result.value["total"],
                    not_searched=result.value["not_searched"],
                )
            else:
                context["error"] = result.error
        template = (
            "core/package_search_results.html.j2"
            if request.headers.get("HX-Request")
            else "core/package_search.html.j2"
        )
        return render(request, template, context)
