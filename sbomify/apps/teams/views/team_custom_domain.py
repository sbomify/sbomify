from django.conf import settings
from django.contrib.auth.mixins import LoginRequiredMixin
from django.http import HttpRequest, HttpResponse
from django.shortcuts import render
from django.views import View

from sbomify.apps.core.authz import ADMINISTER
from sbomify.apps.core.htmx import HtmxFragmentMixin, htmx_error_response
from sbomify.apps.core.utils import token_to_number
from sbomify.apps.teams.apis import get_team
from sbomify.apps.teams.permissions import TeamRoleRequiredMixin
from sbomify.apps.teams.utils import (
    DOMAIN_PROOF_LABEL,
    domain_proof_required,
    domain_proof_value,
    get_app_hostname,
    plan_has_custom_domain_access,
)


class TeamCustomDomainView(HtmxFragmentMixin, TeamRoleRequiredMixin, LoginRequiredMixin, View):
    """View for managing workspace custom domain settings."""

    allowed_roles = list(ADMINISTER)

    def get(self, request: HttpRequest, workspace_key: str) -> HttpResponse:
        status_code, team = get_team(request, workspace_key)
        if status_code != 200:
            return htmx_error_response(team.get("detail", "Unknown error"))

        has_custom_domain_access = plan_has_custom_domain_access(team.billing_plan)
        app_hostname = get_app_hostname()

        return render(
            request,
            "teams/team_custom_domain.html.j2",
            {
                "team": team,
                "has_custom_domain_access": has_custom_domain_access,
                "app_hostname": app_hostname,
                "dcv_hostname": settings.CLOUDFLARE_DCV_HOSTNAME,
                "domain_proof_label": DOMAIN_PROOF_LABEL,
                "domain_proof_value": (
                    domain_proof_value(token_to_number(workspace_key)) if domain_proof_required() else ""
                ),
            },
        )
