"""The Integrations section of workspace settings, and the OAuth callback.

Everything except the callback is `ADMINISTER`, like every other
workspace-configuration section. The callback is only ``LoginRequired``,
because at that point the browser is coming back from the provider and the
workspace it belongs to is read from the session, not from the URL; the role
is checked against that workspace before a single token is stored.
"""

from __future__ import annotations

from typing import Any, cast

from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin
from django.http import HttpRequest, HttpResponse, HttpResponseRedirect
from django.shortcuts import redirect, render
from django.views import View

from sbomify.apps.audit.models import Outcome
from sbomify.apps.audit.recorder import Target, record
from sbomify.apps.core.authz import ADMINISTER
from sbomify.apps.core.domain.exceptions import ExternalServiceError
from sbomify.apps.core.htmx import HtmxFragmentMixin, htmx_error_response, htmx_success_response
from sbomify.apps.core.models import User
from sbomify.apps.integrations import oauth
from sbomify.apps.integrations.models import Integration
from sbomify.apps.integrations.providers import ProviderSpec, get_provider
from sbomify.apps.integrations.services import connections, notifications
from sbomify.apps.integrations.tasks import queue_sync
from sbomify.apps.teams.models import Member, Workspace
from sbomify.apps.teams.permissions import TeamRoleRequiredMixin
from sbomify.apps.teams.utils import redirect_to_team_settings
from sbomify.logging import getLogger

logger = getLogger(__name__)

SETTINGS_TAB = "integrations"


def _team_or_none(workspace_key: str) -> Workspace | None:
    return Workspace.objects.filter(key=workspace_key).first()


def _panel_context(team: Workspace) -> dict[str, Any]:
    """The panel's context, including whether any card should keep polling."""
    cards = connections.provider_cards(team)
    return {
        "team": team,
        "cards": cards,
        "any_syncing": any(card["integration"] and card["integration"]["is_syncing"] for card in cards),
    }


class IntegrationsView(HtmxFragmentMixin, TeamRoleRequiredMixin, LoginRequiredMixin, View):
    """The tab body, loaded over HTMX, plus its two POST actions."""

    allowed_roles = list(ADMINISTER)

    def get(self, request: HttpRequest, workspace_key: str) -> HttpResponse:
        team = _team_or_none(workspace_key)
        if team is None:
            return htmx_error_response("Workspace not found")

        return render(request, "integrations/integrations_panel.html.j2", _panel_context(team))

    def post(self, request: HttpRequest, workspace_key: str) -> HttpResponse:
        team = _team_or_none(workspace_key)
        if team is None:
            return htmx_error_response("Workspace not found")

        action = request.POST.get("action", "")

        if action == "disconnect":
            return self._disconnect(request, team)
        if action == "sync":
            return self._sync(request, team)
        if action == "publish":
            return self._publish(request, team)
        if action == "route":
            return self._route(request, team)
        if action == "test":
            return self._test(request, team)
        if action == "connect":
            return self._connect(request, team)

        return htmx_error_response("Unknown action")

    def _disconnect(self, request: HttpRequest, team: Workspace) -> HttpResponse:
        provider_key = request.POST.get("provider", "")
        provider = get_provider(provider_key)
        if provider is None:
            return htmx_error_response("Unknown integration")

        result = connections.disconnect(team, provider.key)
        if not result.ok:
            return htmx_error_response(result.error or "Could not disconnect")

        if result.value:
            message = (
                f"Disconnected {provider.name}, but {provider.name} did not confirm sbomify lost access. "
                f"Remove the sbomify app in {provider.name} to be sure."
            )
        elif provider.kind == "notifications":
            message = f"Disconnected {provider.name}. sbomify no longer posts to it."
        else:
            message = f"Disconnected {provider.name}. Its frameworks are no longer on your Trust Center."
        return htmx_success_response(message, triggers={"refreshIntegrations": True})

    def _connect(self, request: HttpRequest, team: Workspace) -> HttpResponse:
        """Connect a provider from its credentials form, without leaving the tab.

        A refusal re-renders the panel with the reason beside the form and the
        client ID still filled in. Sent as a redirect it was a toast on a
        reloaded page, which is easy to miss and reads as being bounced back.
        The secret is never put back in the page.
        """
        spec = get_provider(request.POST.get("provider", ""))
        if spec is None or not spec.asks_for_credentials:
            return htmx_error_response("Unknown integration")
        if not spec.is_configured:
            return htmx_error_response(f"{spec.name} is not available on this deployment.")

        client_id = request.POST.get("client_id", "")
        result = connections.connect_with_client_credentials(
            team, spec, client_id, request.POST.get("client_secret", ""), cast(User, request.user)
        )
        if not result.ok or result.value is None:
            context = _panel_context(team)
            for card in context["cards"]:
                if card["provider"]["key"] == spec.key:
                    card["credentials_error"] = result.error or f"Could not connect {spec.name}."
                    card["credentials_client_id"] = client_id.strip()
            # HTMX does not swap in an error status, and a 200 alone is recorded as a success.
            record(
                "integration.connect",
                workspace=team,
                target=Target("integration", "", spec.key),
                outcome=Outcome.FAILURE,
            )
            return render(request, "integrations/integrations_panel.html.j2", context)

        if spec.syncs:
            queue_sync(result.value.id)
        return htmx_success_response(
            f"Connected {spec.name}. Your frameworks appear here once the first sync finishes.",
            triggers={"refreshIntegrations": True},
        )

    def _sync(self, request: HttpRequest, team: Workspace) -> HttpResponse:
        provider_key = request.POST.get("provider", "")
        provider = get_provider(provider_key)
        if provider is None:
            return htmx_error_response("Unknown integration")

        integration = connections.get_integration(team, provider.key)
        if integration is None:
            return htmx_error_response(f"{provider.name} is not connected")
        if not provider.syncs:
            return htmx_error_response(f"{provider.name} has nothing to sync")
        if not provider.is_configured:
            return htmx_error_response(f"{provider.name} is not set up on this deployment")
        # The worker claims none of these, so queueing one would answer
        # "Syncing..." to a run that exits without doing anything.
        if integration.status != Integration.Status.CONNECTED:
            return htmx_error_response(f"{provider.name} needs reconnecting before it can sync")

        # Queued, not run: a sync is one request per control against someone
        # else's API, which is not something a page load can wait for.
        queue_sync(integration.id)
        return htmx_success_response(
            f"Syncing {provider.name}. Your frameworks update here when it finishes.",
            triggers={"refreshIntegrations": True},
        )

    def _publish(self, request: HttpRequest, team: Workspace) -> HttpResponse:
        catalog_id = request.POST.get("catalog_id", "")
        published = request.POST.get("published") == "true"

        result = connections.set_catalog_published(team, catalog_id, published)
        if not result.ok:
            return htmx_error_response(result.error or "Could not update the framework")

        verb = "now on" if published else "no longer on"
        return htmx_success_response(
            f"{result.value} is {verb} your Trust Center.",
            triggers={"refreshIntegrations": True},
        )

    def _route(self, request: HttpRequest, team: Workspace) -> HttpResponse:
        result = notifications.set_route(
            team,
            request.POST.get("provider", ""),
            request.POST.get("event", ""),
            request.POST.get("channel_id", ""),
            request.POST.get("min_severity", ""),
        )
        if not result.ok:
            return htmx_error_response(result.error or "Could not save the channel")
        return htmx_success_response(result.value or "Saved", triggers={"refreshIntegrations": True})

    def _test(self, request: HttpRequest, team: Workspace) -> HttpResponse:
        # Sent in the request, unlike every other post: the point of a test is
        # an answer now, and it is one message, not a sync.
        result = notifications.send_test(team, request.POST.get("provider", ""), request.POST.get("event", ""))
        if not result.ok:
            return htmx_error_response(result.error or "Could not send the test message")
        return htmx_success_response(result.value or "Sent", triggers={"refreshIntegrations": True})


class IntegrationConnectView(TeamRoleRequiredMixin, LoginRequiredMixin, View):
    """Connect one provider.

    For most providers that means starting the OAuth flow. A provider that
    asks for the workspace's own client id and secret is connected right here,
    from the form, with no trip to the provider.
    """

    allowed_roles = list(ADMINISTER)

    def post(self, request: HttpRequest, workspace_key: str, provider: str) -> HttpResponse:
        spec = get_provider(provider)
        if spec is None:
            messages.error(request, "Unknown integration")
            return redirect_to_team_settings(workspace_key, SETTINGS_TAB)

        if not spec.is_configured:
            messages.error(request, f"{spec.name} is not available on this deployment.")
            return redirect_to_team_settings(workspace_key, SETTINGS_TAB)

        if spec.asks_for_credentials:
            return self._connect_with_credentials(request, workspace_key, spec)

        return HttpResponseRedirect(oauth.start_authorization(request, spec, workspace_key))

    def _connect_with_credentials(self, request: HttpRequest, workspace_key: str, spec: ProviderSpec) -> HttpResponse:
        team = _team_or_none(workspace_key)
        if team is None:
            messages.error(request, "Workspace not found")
            return redirect("core:dashboard")

        result = connections.connect_with_client_credentials(
            team,
            spec,
            request.POST.get("client_id", ""),
            request.POST.get("client_secret", ""),
            cast(User, request.user),
        )
        if not result.ok or result.value is None:
            messages.error(request, result.error or f"Could not connect {spec.name}.")
            return redirect_to_team_settings(workspace_key, SETTINGS_TAB)

        if spec.syncs:
            queue_sync(result.value.id)
        messages.success(
            request,
            f"Connected {spec.name}. Your frameworks appear here once the first sync finishes.",
        )
        return redirect_to_team_settings(workspace_key, SETTINGS_TAB)


class IntegrationCallbackView(LoginRequiredMixin, View):
    """Where the provider sends the browser back.

    One fixed URL per provider with no workspace in it, because that is what a
    provider will let you register. The workspace comes from the session entry
    that ``start_authorization`` wrote, which is also the CSRF check.
    """

    def get(self, request: HttpRequest, provider: str) -> HttpResponse:
        spec = get_provider(provider)
        if spec is None:
            messages.error(request, "Unknown integration")
            return redirect("core:dashboard")

        state = request.GET.get("state", "")
        workspace_key = oauth.consume_state(request, spec, state)
        if workspace_key is None:
            messages.error(request, "That connection link has expired. Start again from Settings.")
            return redirect("core:dashboard")

        # The provider reports a refusal by sending the user back with an
        # error rather than a code. Handled after the state check so a stray
        # callback cannot put arbitrary text in front of a user.
        if request.GET.get("error"):
            messages.error(request, f"{spec.name} did not grant access.")
            return redirect_to_team_settings(workspace_key, SETTINGS_TAB)

        code = request.GET.get("code", "")
        if not code:
            messages.error(request, f"{spec.name} did not return an authorization code.")
            return redirect_to_team_settings(workspace_key, SETTINGS_TAB)

        team = _team_or_none(workspace_key)
        user = cast(User, request.user)
        # Re-checked here rather than trusted from the session: the flow can
        # take as long as the provider's sign-in does, and the role that
        # started it may not be the role that comes back.
        if team is None or not Member.objects.filter(user=user, team=team, role__in=ADMINISTER).exists():
            messages.error(request, "You cannot manage integrations for that workspace.")
            return redirect("core:dashboard")

        try:
            token_set = oauth.exchange_code(request, spec, code)
        # The base class, so a refusal and an unreachable provider both land
        # here: the user is standing in front of a redirect either way, and a
        # traceback is not an answer to either.
        except ExternalServiceError as exc:
            logger.warning("Token exchange failed for %s: %s", spec.key, exc.detail)
            messages.error(request, exc.detail)
            return redirect_to_team_settings(workspace_key, SETTINGS_TAB)

        integration = connections.save_connection(team, spec, token_set, user)
        if spec.syncs:
            queue_sync(integration.id)
            messages.success(
                request,
                f"Connected {spec.name}. Your frameworks appear here once the first sync finishes.",
            )
        else:
            messages.success(request, f"Connected {spec.name}. Choose a channel for each message below.")
        return redirect_to_team_settings(workspace_key, SETTINGS_TAB)
