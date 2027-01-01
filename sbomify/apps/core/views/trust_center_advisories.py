"""Security advisories on the trust center.

The workspace-side views in ``security_advisories.py`` are behind
``LoginRequiredMixin`` and show everything a workspace has written down. These
two are the outward face of the same records: anonymous by default, and filtered
by :mod:`security_advisories.services.trust_center` so a reader is shown only
what their access actually entitles them to.

Nothing here decides visibility itself — the service does, in one place, so the
list and the detail page cannot disagree about a given advisory.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

from django.http import HttpRequest, HttpResponse, HttpResponseNotFound, HttpResponsePermanentRedirect
from django.shortcuts import render
from django.views import View

from sbomify.apps.core.errors import error_response
from sbomify.apps.core.stale_cache import keep_outage_copy
from sbomify.apps.core.url_utils import (
    custom_domain_redirect,
    get_public_path,
    should_redirect_to_clean_url,
    should_redirect_to_custom_domain,
)
from sbomify.apps.core.views.workspace_public import fetch_public_team
from sbomify.apps.security_advisories.services.trust_center import (
    browse_public_advisories,
    get_public_advisory,
    parse_advisory_query,
)
from sbomify.apps.teams.branding import build_branding_context
from sbomify.apps.teams.models import Workspace


def _querystrings(request: HttpRequest, query: Any) -> dict[str, str]:
    """Reusable query fragments for the pager.

    The sidebar is a plain GET form, so its own controls need no help — the
    browser serialises them. The pager links sit outside that form, though, and
    a link that dropped the active filters would silently reset them, so it
    carries every current parameter except ``page``.
    """
    params = request.GET.copy()
    params.pop("page", None)
    encoded = params.urlencode()
    return {"without_page": f"{encoded}&" if encoded else ""}


class _TrustCenterAdvisoryViewBase(View):
    """Shared workspace resolution and branding for the two advisory pages."""

    def _resolve(self, request: HttpRequest, workspace_key: str | None) -> tuple[Workspace | None, HttpResponse | None]:
        status_code, team_or_error = fetch_public_team(request, workspace_key)
        if status_code != 200 or not isinstance(team_or_error, Workspace):
            # A fixed string rather than the resolver's dict value: every failure
            # path it has returns this same message, so echoing the lookup back
            # gained nothing and put request-derived data on an error page for a
            # scanner to flag. It also drops a type: ignore.
            return None, error_response(request, HttpResponseNotFound("Workspace not found"))
        return team_or_error, None

    def _redirect_if_needed(self, request: HttpRequest, team: Workspace, path: str) -> HttpResponse | None:
        """Send the reader to this workspace's verified public domain when needed."""
        if not (should_redirect_to_custom_domain(request, team) or should_redirect_to_clean_url(request)):
            return None
        return custom_domain_redirect(team, path, request.is_secure())

    def _base_context(self, request: HttpRequest, team: Workspace) -> dict[str, Any]:
        return {
            "brand": build_branding_context(team),
            "workspace": {"name": team.display_name, "key": team.key},
            "is_custom_domain": getattr(request, "is_custom_domain", False),
        }


class TrustCenterAdvisoriesView(_TrustCenterAdvisoryViewBase):
    """The workspace's public advisory feed."""

    def get(self, request: HttpRequest, workspace_key: str | None = None) -> HttpResponse:
        team, error = self._resolve(request, workspace_key)
        if error is not None or team is None:
            return error  # type: ignore[return-value]

        redirect = self._redirect_if_needed(request, team, "/advisories/")
        if redirect is not None:
            return redirect

        query = parse_advisory_query(request.GET)
        payload = browse_public_advisories(request, team, query).value or {}
        context = {
            **self._base_context(request, team),
            **payload,
            # The pager rebuilds the current URL with one parameter changed, so
            # it needs everything except the one it is replacing. Prebuilt here
            # rather than assembled in the template, where dropping a parameter
            # silently loses a filter.
            "querystrings": _querystrings(request, query),
            "search": query.search,
        }

        # Ticking a facet re-renders only the browse region, so the page does
        # not flash and the reader keeps their place. The full page is still the
        # canonical response — the same template is embedded in it, and the form
        # remains a plain GET form for anyone without JavaScript.
        if request.headers.get("HX-Request"):
            return render(request, "core/components/trust_center/advisories_browse.html.j2", context)

        return render(request, "core/trust_center_advisories.html.j2", context)


class TrustCenterAdvisoryDetailView(_TrustCenterAdvisoryViewBase):
    """One advisory as a customer reads it.

    A gated advisory the reader may not see 404s rather than 403s — the service
    makes that call, because a 403 would confirm the advisory exists.
    """

    def get(self, request: HttpRequest, advisory_id: str, workspace_key: str | None = None) -> HttpResponse:
        team, error = self._resolve(request, workspace_key)
        if error is not None or team is None:
            return error  # type: ignore[return-value]

        # The id is percent-encoded before it reaches the redirect target. It
        # arrives straight off the URL and this runs before the advisory is
        # looked up, so at this point it is an arbitrary string rather than a
        # known id — and a redirect target is the wrong place to find that out.
        # The <str:...> converter already excludes slashes, so a host cannot be
        # forged, but "?" and "#" would still change where the URL points.
        redirect = self._redirect_if_needed(request, team, f"/advisories/{quote(advisory_id, safe='')}/")
        if redirect is not None:
            return redirect

        result = get_public_advisory(request, team, advisory_id)
        if not result.ok or result.value is None:
            return error_response(request, HttpResponseNotFound("Advisory not found"))

        # The tracking id (ACME-SA-2026-0001) is the advisory's public address.
        # The view still answers to the primary key so links shared before that
        # was true keep working, but it sends them on rather than serving a
        # second URL for the same page. Only reached for an advisory the reader
        # may see, so the redirect confirms nothing a 404 was hiding. The target
        # is built from the resolved workspace's key, not the raw URL segment, so
        # nothing request-supplied ends up in the Location header.
        canonical_id = result.value["id"]
        if advisory_id != canonical_id:
            return HttpResponsePermanentRedirect(
                get_public_path(
                    "advisory",
                    quote(canonical_id, safe=""),
                    is_custom_domain=getattr(request, "is_custom_domain", False),
                    workspace_key=team.key if workspace_key else None,
                )
            )

        keep_outage_copy(request)
        return render(
            request,
            "core/trust_center_advisory_detail.html.j2",
            {**self._base_context(request, team), "advisory": result.value},
        )
