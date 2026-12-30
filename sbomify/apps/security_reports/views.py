"""The researcher's pages on the Trust Center: the form, the confirmation, and the private page.

They answer under the workspace's public URL and on its own domain, like the
advisory pages, and find the workspace the same way. A closed program, a wrong
link and a link from another workspace all get the same 404.

The confirmation page and the private page carry a secret in their URL, so they
send no referrer to another site, are never cached, and ask search engines to
keep out.
Everything a researcher wrote is shown as plain text.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

from django.http import HttpRequest, HttpResponse, HttpResponseNotFound, HttpResponseRedirect
from django.shortcuts import render
from django.utils.http import url_has_allowed_host_and_scheme
from django.views import View

from sbomify.apps.billing.billing_helpers import check_rate_limit
from sbomify.apps.core import captcha
from sbomify.apps.core.errors import error_response
from sbomify.apps.core.services.results import ServiceResult
from sbomify.apps.core.url_utils import custom_domain_redirect, should_redirect_to_custom_domain
from sbomify.apps.core.utils import get_client_ip
from sbomify.apps.core.views.workspace_public import fetch_public_team
from sbomify.apps.teams.branding import build_branding_context
from sbomify.apps.teams.models import Workspace

from . import intake, services

# Confirmations, replies and withdrawals from one address in an hour.
ACTIONS_PER_IP = 20
_HOUR = 3600
# same-origin rather than no-referrer: under no-referrer a browser sends
# "Origin: null" with the page's own form, which Django's CSRF check refuses.
# same-origin still sends nothing to any other site, which is what keeps the link private.
_PRIVATE = {"Referrer-Policy": "same-origin", "Cache-Control": "no-store", "X-Robots-Tag": "noindex"}


def _private(response: HttpResponse) -> HttpResponse:
    for header, value in _PRIVATE.items():
        response[header] = value
    return response


def _not_found(request: HttpRequest) -> HttpResponse:
    return _private(error_response(request, HttpResponseNotFound("Not found")))


class _ReportPage(View):
    def _workspace(self, request: HttpRequest, workspace_key: str | None) -> Workspace | None:
        status_code, team = fetch_public_team(request, workspace_key)
        return team if status_code == 200 and isinstance(team, Workspace) else None

    def _path(self, request: HttpRequest, team: Workspace, suffix: str) -> str:
        """A path on whichever host this page was served from."""
        if getattr(request, "is_custom_domain", False):
            return suffix
        return f"/public/workspace/{team.key}{suffix}"

    def _context(self, request: HttpRequest, team: Workspace, **extra: Any) -> dict[str, Any]:
        return {
            "brand": build_branding_context(team),
            "workspace": {"name": team.display_name, "key": team.key},
            "is_custom_domain": getattr(request, "is_custom_domain", False),
            "form_path": self._path(request, team, "/report/"),
            **extra,
        }

    def _too_many(self, request: HttpRequest) -> bool:
        address = intake.address_bucket(get_client_ip(request) or "")
        return check_rate_limit(f"bounty_action_ip:{address}", ACTIONS_PER_IP, _HOUR)


class ReportFormView(_ReportPage):
    """The form. A submission waits for its email address to be confirmed."""

    def get(self, request: HttpRequest, workspace_key: str | None = None) -> HttpResponse:
        team = self._workspace(request, workspace_key)
        if team is None or not intake.program_live(team):
            return _not_found(request)
        if should_redirect_to_custom_domain(request, team):
            redirect = custom_domain_redirect(team, "/report/", request.is_secure())
            if redirect is not None:
                return redirect
        return self._render(request, team)

    def post(self, request: HttpRequest, workspace_key: str | None = None) -> HttpResponse:
        team = self._workspace(request, workspace_key)
        if team is None or not intake.program_live(team):
            return _not_found(request)
        found = captcha.active()
        token = request.POST.get(found[0].response_field, "") if found else ""
        values = {name: request.POST.get(name, "") for name in ("title", "details", "email", "credit_name")}
        credit = bool(request.POST.get("credit"))
        result = intake.start_submission(
            team, captcha_token=token, remote_ip=get_client_ip(request) or "", credit=credit, **values
        )
        if result.ok:
            return self._render(request, team, sent=True)
        shown = {**values, "credit": credit}
        return self._render(request, team, error=result.error, values=shown, status=result.status_code or 400)

    def _render(self, request: HttpRequest, team: Workspace, *, status: int = 200, **extra: Any) -> HttpResponse:
        found = captcha.active()
        context = self._context(
            request,
            team,
            captcha_provider=found[0] if found else None,
            captcha_site_key=found[1] if found else "",
            max_details=intake.MAX_DETAILS,
            **extra,
        )
        return render(request, "security_reports/report_form.html.j2", context, status=status)


class ReportConfirmView(_ReportPage):
    """Opening the emailed link shows a button; only pressing it files the report.

    Mail scanners fetch links, so a GET must never be the confirmation.
    """

    def get(self, request: HttpRequest, token: str, workspace_key: str | None = None) -> HttpResponse:
        team = self._workspace(request, workspace_key)
        if team is None:
            return _not_found(request)
        waiting = intake.program_live(team) and intake.confirmation_waiting(team, token)
        context = self._context(request, team, waiting=waiting)
        return _private(
            render(request, "security_reports/report_confirm.html.j2", context, status=200 if waiting else 404)
        )

    def post(self, request: HttpRequest, token: str, workspace_key: str | None = None) -> HttpResponse:
        team = self._workspace(request, workspace_key)
        if team is None:
            return _not_found(request)
        result: ServiceResult[str]
        if self._too_many(request):
            result = ServiceResult.failure("Too many attempts from here. Try again in an hour.", 429)
        else:
            result = intake.confirm_submission(team, token)
        if result.ok and result.value:
            return _private(HttpResponseRedirect(self._path(request, team, f"/report/r/{result.value}/"), status=303))
        context = self._context(request, team, waiting=False, error=result.error)
        return _private(
            render(request, "security_reports/report_confirm.html.j2", context, status=result.status_code or 404)
        )


class ResearcherReportView(_ReportPage):
    """The researcher's own page: the report, its status, and the thread with the team.

    It stays open after the program is switched off, so nobody loses the way
    back to a report they already sent.
    """

    def get(self, request: HttpRequest, token: str, workspace_key: str | None = None) -> HttpResponse:
        team = self._workspace(request, workspace_key)
        if team is None or not intake.link_belongs(team, token):
            return _not_found(request)
        return self._render(request, team, token, done=request.GET.get("done", ""))

    def post(self, request: HttpRequest, token: str, workspace_key: str | None = None) -> HttpResponse:
        team = self._workspace(request, workspace_key)
        if team is None or not intake.link_belongs(team, token):
            return _not_found(request)
        action = request.POST.get("action", "")
        if self._too_many(request):
            result: ServiceResult[Any] = ServiceResult.failure(
                "Too many attempts from here. Try again in an hour.", 429
            )
        elif action == "reply":
            result = services.researcher_reply(token, request.POST.get("body", ""))
        elif action == "withdraw":
            result = services.withdraw(token)
        else:
            result = ServiceResult.failure("Choose what to do.", 400)
        if result.ok:
            # Built from fixed parts and a quoted token, never from the action as
            # sent, and checked to stay on this host before it is followed.
            done = "reply" if action == "reply" else "withdraw"
            path = self._path(request, team, f"/report/r/{quote(token, safe='')}/?done={done}")
            if url_has_allowed_host_and_scheme(path, allowed_hosts={request.get_host()}):
                return _private(HttpResponseRedirect(path, status=303))
            return _not_found(request)
        return self._render(request, team, token, error=result.error, status=result.status_code or 400)

    def _render(
        self, request: HttpRequest, team: Workspace, token: str, *, status: int = 200, **extra: Any
    ) -> HttpResponse:
        report = services.researcher_view(token).value
        context = self._context(request, team, report=report, **extra)
        return _private(render(request, "security_reports/report_private.html.j2", context, status=status))
