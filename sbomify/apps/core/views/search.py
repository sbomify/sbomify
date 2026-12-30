from __future__ import annotations

import uuid
from typing import Any
from urllib.parse import urlencode, urlsplit

from django.contrib.auth.mixins import LoginRequiredMixin
from django.db.models import Q
from django.http import HttpRequest, JsonResponse
from django.urls import reverse
from django.views import View

from sbomify.apps.core.models import Component, Product
from sbomify.apps.core.posthog_service import capture_for_request
from sbomify.apps.core.spotlight import ASSET_BASE_SCORE, SECTION_LABELS, search_destinations
from sbomify.apps.core.utils import get_team_id_from_session
from sbomify.apps.sboms.services.package_search import package_suggestions
from sbomify.apps.teams.permissions import GuestAccessBlockedMixin
from sbomify.apps.teams.queries import get_member_role_by_key
from sbomify.apps.vulnerability_scanning.services.vulnerability_search import (
    looks_like_vulnerability_id,
    releases_reporting,
    reported_findings,
    triage_decisions_on,
)
from sbomify.apps.vulnerability_scanning.utils import state_label
from sbomify.apps.vulnerability_scanning.vex import SUPPRESSED_STATES


class SearchView(GuestAccessBlockedMixin, LoginRequiredMixin, View):
    """Spotlight search: app destinations first, then the workspace's assets.

    Navigation is the primary job. Someone typing here usually wants to *go*
    somewhere — settings, tokens, the plugins page — so destinations from
    ``spotlight.py`` lead, and the workspace's own records fill the tail.

    ``products``/``components`` are the legacy keys the older dropdown reads
    and cover assets only. ``results`` is the flat, ranked palette list and is
    a superset: it also carries navigation destinations, advisories, findings,
    releases, documents and SBOMs. They are not interchangeable.
    """

    def dispatch(self, request: HttpRequest, *args: Any, **kwargs: Any) -> Any:
        """Answer a redirect with JSON, but not the same JSON for both of them.

        Two mixins can redirect here, and a fetch cannot follow either: the
        client would parse an HTML document as JSON and surface a generic
        failure.

        ``GuestAccessBlockedMixin`` bounces a guest to the public workspace
        page. There genuinely is no workspace data for them, so an empty result
        set in the shape the client expects is a true answer.

        ``LoginRequiredMixin`` bounces an unauthenticated caller to the login
        page — including a session that expired mid-typing. Answering *that*
        with an empty result set tells the user their workspace is empty, which
        is false, and hides the one thing they need to know. It is a 401, which
        the client turns into a prompt to sign in again.
        """
        response = super().dispatch(request, *args, **kwargs)
        if (
            getattr(response, "status_code", None) not in (301, 302)
            or request.headers.get("X-Requested-With") != "XMLHttpRequest"
        ):
            return response
        if not request.user.is_authenticated:
            return JsonResponse({"detail": "Authentication required", "authenticated": False}, status=401)
        return JsonResponse({"products": [], "components": [], "results": []})

    def get(self, request: HttpRequest) -> JsonResponse:
        query = request.GET.get("q", "").strip()
        try:
            limit = max(1, min(int(request.GET.get("limit", 10)), 50))
        except (ValueError, TypeError):
            limit = 10

        if not query or len(query) < 2:
            return JsonResponse({"products": [], "components": [], "results": []})

        current_team = request.session.get("current_workspace") or {}
        destinations = search_destinations(
            query,
            # Live Member row, not the session cache: this picks which
            # destinations are offered, so a stale role suggests links the user
            # cannot open. ``or ""`` because a membership may carry no role and
            # search_destinations is typed str.
            role=get_member_role_by_key(request.user, current_team.get("key")) or "",
            workspace_key=current_team.get("key", ""),
        )

        team_id = get_team_id_from_session(request)
        if not team_id:
            # No workspace in session still gets the navigation half — the
            # palette's main job does not depend on having picked a workspace.
            return JsonResponse({"products": [], "components": [], "results": destinations})

        id_filter = _id_filter(query)
        product_search_filter = Q(name__icontains=query) | Q(description__icontains=query) | id_filter
        name_search_filter = Q(name__icontains=query) | id_filter

        products = _id_matches_first(
            Product.objects.filter(team_id=int(team_id)).filter(product_search_filter), id_filter, limit
        )
        products_data = [
            {
                "id": p.id,
                "name": p.name,
                "description": p.description or "",
                "is_public": p.is_public,
            }
            for p in products
        ]

        components = _id_matches_first(
            Component.objects.filter(team_id=int(team_id)).filter(name_search_filter), id_filter, limit
        )
        components_data = [
            {
                "id": c.id,
                "name": c.name,
                "description": "",
                "visibility": c.visibility,
                "component_type": c.component_type or "",
            }
            for c in components
        ]

        # Empty workspace_key here means the session is missing the
        # ``current_team`` shape; ``capture_for_request`` will skip the
        # event entirely rather than mis-attribute it to a user PK (see
        # the empty-string branch in posthog_service.capture_for_request).
        # This is preferred over silently turning a workspace-scoped
        # event into a user-scoped one.
        workspace_key = current_team.get("key", "")
        result_count = len(products_data) + len(components_data)
        # NEVER include the raw ``query`` string in the event payload — it can
        # contain customer identifiers, internal component names, or secrets
        # users accidentally paste into the search bar. Ship the length and
        # result count only; if someone wants per-query analytics, that's a
        # separate consent-gated funnel, not a property on this event.
        capture_for_request(
            request,
            "search:performed",
            {
                "query_length": len(query),
                "result_count": result_count,
                "destination_count": len(destinations),
            },
            workspace_key=workspace_key,
        )

        entities = _entity_results(query, team_id, limit)
        return JsonResponse(
            {
                "products": products_data,
                "components": components_data,
                "results": destinations + entities + _asset_results(products_data, components_data),
                # A whole vulnerability id no latest scan reports. The palette
                # says so in words, because an empty list reads as "not affected".
                "unreported_vulnerability": looks_like_vulnerability_id(query)
                and not any(row["section"] == "findings" for row in entities),
            }
        )


# A path has a handful of segments; anything longer is not a link to a record.
_MAX_ID_CANDIDATES = 8


def _id_filter(query: str) -> Q:
    """Match a pasted record ID or UUID, alone or inside a link.

    IDs are what people copy out of a URL, an API response or a CI log, and
    none of them appear in a name, so a name search answered "no results" for
    the one string that identifies the record exactly. Exact match only: a
    substring of a random token identifies nothing.

    A pasted link is split into its path segments and each is tried as an ID,
    so ``https://…/product/<id>/release/<id>/`` finds both the product and the
    release. A segment like ``product`` is tried too and simply matches nothing.
    """
    candidates = [segment for segment in urlsplit(query).path.split("/") if segment][:_MAX_ID_CANDIDATES]
    uuids = []
    for candidate in candidates:
        try:
            uuids.append(uuid.UUID(candidate))
        except ValueError:
            pass
    id_filter = Q(id__in=candidates)
    if uuids:
        id_filter |= Q(uuid__in=uuids)
    return id_filter


def _id_matches_first(queryset: Any, id_filter: Q, limit: int) -> list[Any]:
    """Name-ordered matches, with an exact ID match leading.

    The pasted ID is the user telling us exactly which record they want, so it
    must not be cut off by ``limit`` behind a page of name matches.
    """
    exact = list(queryset.filter(id_filter)[:limit])
    exclude = [row.pk for row in exact]
    return exact + list(queryset.exclude(pk__in=exclude).order_by("name")[: limit - len(exact)])


# ---------------------------------------------------------------------------
# Entity search — the "find my stuff" half of the palette.
#
# ADDING AN ENTITY TYPE: append one entry here. Each is
#   (section, label-icon, queryset factory, row -> (title, url)).
# The section must exist in spotlight.SECTION_ORDER so it sorts predictably.
# Everything scores at ASSET_BASE_SCORE, below every app destination, so a
# product named "Billing" can never outrank the billing page.
#
# Packages read the package index, which a background sync writes from the
# stored artifacts, so "which components ship log4j?" costs an index scan here.
# ---------------------------------------------------------------------------


def _advisory_rows(query: str, team_id: Any, limit: int) -> Any:
    from sbomify.apps.security_advisories.models import SecurityAdvisory

    return (
        SecurityAdvisory.objects.filter(team_id=team_id)
        .filter(
            Q(title__icontains=query) | Q(tracking_id__icontains=query) | Q(vulnerabilities__cve_id__icontains=query)
        )
        .distinct()
        .order_by("-updated_at")[:limit]
    )


def _finding_title(row: dict[str, Any]) -> str:
    """``CVE · severity · Component``, or ``CVE · Not affected · Component`` once a VEX ruled it out.

    The state takes the severity's place rather than trailing the name, where
    a long component name would truncate it away.
    """
    detail = (state_label(row["state"]) or "Decided") if row["suppressed"] else row["severity"]
    return " · ".join(part for part in (row["advisory_id"], detail, row["component_name"]) if part)


def _vulnerability_url(component_id: str, advisory_id: str, *, decided: bool) -> str:
    """The component page's vulnerability panel, filtered to the id.

    A VEX-decided finding is only listed under the panel's decided filter.
    """
    params = {"search": advisory_id, **({"status": "decided"} if decided else {})}
    page = reverse("core:component_details", kwargs={"component_id": component_id})
    return f"{page}?{urlencode(params)}#component-vulnerabilities"


#: Versions a package row names before it counts the rest.
_PACKAGE_VERSIONS_SHOWN = 3


def _package_title(row: dict[str, Any]) -> str:
    """``log4j-core · 2.14.1, 2.17.1 · 2 components``."""
    versions = [version for version in row["versions"] if version]
    shown = ", ".join(versions[:_PACKAGE_VERSIONS_SHOWN])
    if len(versions) > _PACKAGE_VERSIONS_SHOWN:
        shown += f" and {len(versions) - _PACKAGE_VERSIONS_SHOWN} more"
    count = row["components"]
    return " · ".join(part for part in (row["name"], shown, f"{count} component{'' if count == 1 else 's'}") if part)


def _package_url(row: dict[str, Any]) -> str:
    return f"{reverse('core:package_search')}?{urlencode({'q': row['purl_base'] or row['name']})}"


def _release_rows(query: str, team_id: Any, limit: int) -> Any:
    from sbomify.apps.core.models import Release

    return (
        Release.objects.filter(product__team_id=team_id)
        .filter(Q(name__icontains=query) | Q(version__icontains=query) | _id_filter(query))
        .select_related("product")
        .order_by("-created_at")[:limit]
    )


def _component_release_rows(query: str, team_id: Any, limit: int) -> Any:
    """By ID only. A version string is already matched on product releases,
    and repeating every component's matching version here would bury them."""
    from sbomify.apps.core.models import ComponentRelease

    return (
        ComponentRelease.objects.filter(component__team_id=team_id)
        .filter(_id_filter(query))
        .select_related("component")
        .order_by("-created_at")[:limit]
    )


def _document_rows(query: str, team_id: Any, limit: int) -> Any:
    from sbomify.apps.documents.models import Document

    return (
        Document.objects.filter(component__team_id=team_id)
        .filter(Q(name__icontains=query) | _id_filter(query))
        .select_related("component")
        .order_by("-created_at")[:limit]
    )


def _sbom_rows(query: str, team_id: Any, limit: int) -> Any:
    """By ID only. An SBOM is named after the package it describes, which is
    usually the component's own name, so a name match would repeat the asset."""
    from sbomify.apps.sboms.models import SBOM

    return (
        SBOM.objects.filter(component__team_id=team_id)
        .filter(_id_filter(query))
        .select_related("component")
        .order_by("-created_at")[:limit]
    )


ENTITY_SEARCHES: tuple[tuple[str, str, Any, Any], ...] = (
    (
        "advisories",
        "fa-shield-halved",
        _advisory_rows,
        # Title first. The identifier is long enough to eat the row on its own,
        # and leading with it meant the half that got truncated away was the
        # readable one, which is the half someone scans for.
        lambda row: (
            f"{row.title} · {row.tracking_id or row.id}",
            reverse("core:security_advisory_detail", kwargs={"advisory_id": row.id}),
        ),
    ),
    (
        "findings",
        "fa-bug",
        reported_findings,
        lambda row: (
            _finding_title(row),
            _vulnerability_url(row["component_id"], row["advisory_id"], decided=row["suppressed"]),
        ),
    ),
    (
        "triage",
        "fa-clipboard-check",
        triage_decisions_on,
        lambda row: (
            f"{row['advisory_id']} · {state_label(row['state'])} · {row['component_name']}",
            _vulnerability_url(row["component_id"], row["advisory_id"], decided=row["state"] in SUPPRESSED_STATES),
        ),
    ),
    (
        "packages",
        "fa-cubes",
        package_suggestions,
        lambda row: (_package_title(row), _package_url(row)),
    ),
    (
        "releases",
        "fa-tag",
        releases_reporting,
        lambda row: (
            f"{row['release_name']} · {row['product_name']} · {row['advisory_id']}",
            reverse("vulnerability_scanning:vulnerability_scans", args=[row["workspace_key"]])
            + "?"
            + urlencode(
                {
                    "product": row["product_id"],
                    "release": row["release_id"],
                    "search": row["advisory_id"],
                    **({"status": "decided"} if row["suppressed"] else {}),
                }
            ),
        ),
    ),
    (
        "releases",
        "fa-tag",
        _release_rows,
        lambda row: (
            f"{row.version or row.name} · {row.product.name}",
            reverse("core:release_details", kwargs={"product_id": row.product_id, "release_id": row.id}),
        ),
    ),
    (
        "releases",
        "fa-tag",
        _component_release_rows,
        lambda row: (
            f"{row.version or row.id} · {row.component.name}",
            reverse("core:component_details", kwargs={"component_id": row.component_id}),
        ),
    ),
    (
        "documents",
        "fa-file-lines",
        _document_rows,
        lambda row: (
            f"{row.name} · {row.component.name}",
            reverse("core:component_details", kwargs={"component_id": row.component_id}),
        ),
    ),
    (
        "artifacts",
        "fa-file-code",
        _sbom_rows,
        lambda row: (
            f"{row.name}{f' {row.version}' if row.version else ''} · {row.component.name}",
            reverse(
                "core:component_item",
                kwargs={"component_id": row.component_id, "item_type": "sboms", "item_id": row.id},
            ),
        ),
    ),
)


def _entity_results(query: str, team_id: Any, limit: int) -> list[dict[str, Any]]:
    """Every entity type's matches, in ENTITY_SEARCHES order."""
    results: list[dict[str, Any]] = []
    for section, icon, rows_for, to_row in ENTITY_SEARCHES:
        seen: set[str] = set()
        for row in rows_for(query, team_id, limit):
            title, url = to_row(row)
            # The same CVE can be recorded by several scanners, and a
            # release can repeat a version across products.
            if title in seen:
                continue
            seen.add(title)
            results.append(
                {
                    "title": title,
                    "url": url,
                    "section": section,
                    "section_label": SECTION_LABELS.get(section, section.title()),
                    "icon": icon,
                    "score": ASSET_BASE_SCORE,
                }
            )
    return results


def _asset_results(products: list[dict[str, Any]], components: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Assets in the flat palette shape, ranked below every destination.

    A product literally named "Settings" must not outrank the Settings page
    for someone typing "settings", which is why the score is a constant floor
    rather than a computed relevance.
    """
    label = SECTION_LABELS["assets"]
    rows = [
        {
            "title": product["name"],
            "url": reverse("core:product_details", kwargs={"product_id": product["id"]}),
            "section": "assets",
            "section_label": label,
            "icon": "fa-cube",
            "score": ASSET_BASE_SCORE,
        }
        for product in products
    ]
    rows += [
        {
            "title": component["name"],
            "url": reverse("core:component_details", kwargs={"component_id": component["id"]}),
            "section": "assets",
            "section_label": label,
            "icon": "fa-puzzle-piece",
            "score": ASSET_BASE_SCORE,
        }
        for component in components
    ]
    return rows
