"""trust-center.json endpoint.

Serves a generated trust-center.json at /.well-known/trust-center.json for
workspaces that have opted in. The workspace is resolved from the request by
the CustomDomainContextMiddleware (custom domain or trust center subdomain),
with the same conditions as the security.txt endpoint.
"""

from __future__ import annotations

from django.http import HttpRequest, HttpResponse
from django.views import View

from sbomify.apps.teams.services.trust_center_json import generate_trust_center_json


class TrustCenterJsonView(View):
    """Serve trust-center.json for the resolved workspace.

    Requires a custom domain or trust center subdomain context. BYOD custom
    domains must be validated. Returns 404 unless the workspace opted in.
    """

    def get(self, request: HttpRequest) -> HttpResponse:
        if not getattr(request, "is_custom_domain", False):
            return HttpResponse(status=404)

        team = getattr(request, "custom_domain_team", None)
        if not team or not team.is_public:
            return HttpResponse(status=404)

        is_trust_center_subdomain = getattr(request, "is_trust_center_subdomain", False)
        if not is_trust_center_subdomain and not getattr(team, "custom_domain_validated", False):
            return HttpResponse(status=404)

        content = generate_trust_center_json(team)
        if not content:
            return HttpResponse(status=404)

        response = HttpResponse(content, content_type="application/json")
        response["Cache-Control"] = "public, max-age=3600"
        response["Access-Control-Allow-Origin"] = "*"
        return response
