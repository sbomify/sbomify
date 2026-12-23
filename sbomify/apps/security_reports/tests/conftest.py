from __future__ import annotations

import json
from typing import Any

import pytest
from django.core.cache import cache
from django.http import HttpRequest
from django.test import Client

from sbomify.apps.access_tokens.models import AccessToken
from sbomify.apps.access_tokens.utils import create_personal_access_token
from sbomify.apps.core.authz import SCOPE_PRESETS
from sbomify.apps.core import captcha
from sbomify.apps.security_reports import services
from sbomify.apps.security_reports.models import BugBountyProgram, SecurityReport
from sbomify.apps.teams.models import Member


def request_for(user: Any, scopes: list[str] | None = None, *, token: bool = False) -> HttpRequest:
    """A request from ``user``: signed in, or through a token with ``scopes``."""
    request = HttpRequest()
    request.user = user
    request.session = {}  # type: ignore[assignment]
    if token:
        request.access_token_record = AccessToken.objects.create(  # type: ignore[attr-defined]
            user=user, encoded_token=create_personal_access_token(user), description="t", scopes=scopes
        )
    return request


def api_token(user: Any, workspace: Any, scopes: list[str] | None = SCOPE_PRESETS["agent"]) -> AccessToken:
    """A token bound to ``workspace``, with the AI agent preset unless told otherwise."""
    return AccessToken.objects.create(
        user=user, encoded_token=create_personal_access_token(user), description="t", scopes=scopes, team=workspace
    )


def api(
    method: str,
    path: str,
    credential: AccessToken | None = None,
    *,
    body: dict[str, Any] | None = None,
    client: Client | None = None,
    version: str = "v2",
    **params: Any,
) -> Any:
    """Call ``/security-reports{path}`` with a token, or with ``client``'s session."""
    headers = {"HTTP_AUTHORIZATION": f"Bearer {credential.encoded_token}"} if credential else {}
    url = f"/api/{version}/security-reports{path}"
    client = client or Client()
    if method == "get":
        return client.get(url, params, **headers)
    return getattr(client, method)(url, json.dumps(body or {}), content_type="application/json", **headers)


def submit(workspace: Any, **fields: str) -> SecurityReport:
    result = services.submit_report(
        workspace,
        email=fields.get("email", "finder@example.com"),
        title=fields.get("title", "Stored XSS in the search box"),
        details=fields.get("details", "Search for <script>alert(1)</script> and open the result."),
    )
    assert result.ok, result.error
    assert result.value is not None
    return result.value[0]


@pytest.fixture
def workspace(team_with_business_plan):
    return team_with_business_plan


@pytest.fixture
def person(sample_user):
    """The workspace owner, signed in."""
    return request_for(sample_user)


@pytest.fixture
def agent(sample_user):
    """The owner's AI agent token: the role passes, but it is not a person."""
    return request_for(sample_user, SCOPE_PRESETS["agent"], token=True)


@pytest.fixture
def member_of(django_user_model, workspace):
    def make(role: str) -> HttpRequest:
        user = django_user_model.objects.create_user(username=f"{role}-reports", email=f"{role}@example.com")
        Member.objects.create(team=workspace, user=user, role=role)
        return request_for(user)

    return make


@pytest.fixture
def report_and_token(workspace):
    result = services.submit_report(
        workspace, email="finder@example.com", title="Stored XSS in the search box", details="Steps"
    )
    assert result.value is not None
    return result.value


@pytest.fixture
def report(report_and_token):
    return report_and_token[0]


@pytest.fixture
def ready(workspace, settings, monkeypatch):
    """A public workspace on a plan with the program, on an install with a CAPTCHA."""
    workspace.is_public = True
    workspace.save(update_fields=["is_public"])
    settings.CAPTCHA_PROVIDER, settings.CAPTCHA_SITE_KEY, settings.CAPTCHA_SECRET_KEY = "hcaptcha", "site", "secret"
    monkeypatch.setattr(captcha, "verify", lambda token, ip: token == "good")
    return workspace


@pytest.fixture
def live(ready):
    BugBountyProgram.objects.create(team=ready, enabled=True)
    return ready


@pytest.fixture(autouse=True)
def fresh_limits():
    cache.clear()
    yield
    cache.clear()
