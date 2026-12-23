"""Authorization holes closed together: Spotlight search, WebSockets and the Trust Center session scope."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch
from urllib.parse import urlsplit

import pytest
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import Client
from django.urls import reverse

from sbomify.apps.core.models import Product
from sbomify.apps.core.services.trust_center_session import SESSION_HOST_KEY
from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.core.ws_auth import ResilientAuthMiddleware
from sbomify.apps.teams.models import Member, Workspace

TRUST_HOST = "trust.example.com"
APP_HOST = "localhost"


@pytest.mark.django_db
class TestSpotlightSearchFollowsLiveMembership:
    def test_a_removed_member_finds_nothing_in_the_old_workspace(self, client: Client, sample_team_with_owner_member):
        team = sample_team_with_owner_member.team
        user = sample_team_with_owner_member.user
        Product.objects.create(name="Hidden Widget", team=team)
        setup_authenticated_client_session(client, team, user)
        Member.objects.filter(user=user, team=team).delete()

        response = client.get(reverse("core:search"), {"q": "Hidden"})
        data = json.loads(response.content)

        assert data["products"] == []
        assert data["components"] == []
        assert b"Hidden Widget" not in response.content

    def test_a_current_member_still_finds_the_workspace_assets(self, client: Client, sample_team_with_owner_member):
        team = sample_team_with_owner_member.team
        user = sample_team_with_owner_member.user
        Product.objects.create(name="Hidden Widget", team=team)
        setup_authenticated_client_session(client, team, user)

        data = json.loads(client.get(reverse("core:search"), {"q": "Hidden"}).content)

        assert [p["name"] for p in data["products"]] == ["Hidden Widget"]


class _User:
    is_authenticated = True
    id = 7


async def _resolve(session: dict[str, Any], monkeypatch) -> Any:
    monkeypatch.setattr("channels.auth.get_user", AsyncMock(return_value=_User()))
    seen: dict[str, Any] = {}

    async def inner(scope: dict, receive: Any, send: Any) -> None:
        seen.update(scope)

    await ResilientAuthMiddleware(inner)({"type": "websocket", "path": "/ws/user/", "session": session}, None, None)
    return seen["user"]


class TestWebSocketsIgnoreTrustCenterSessions:
    @pytest.mark.asyncio
    async def test_a_trust_center_session_is_anonymous_on_a_socket(self, monkeypatch) -> None:
        user = await _resolve({SESSION_HOST_KEY: TRUST_HOST}, monkeypatch)

        assert user.is_authenticated is False

    @pytest.mark.asyncio
    async def test_an_app_session_keeps_its_user(self, monkeypatch) -> None:
        user = await _resolve({}, monkeypatch)

        assert user.is_authenticated is True


@pytest.fixture
def _clear_cache():
    cache.clear()
    yield
    cache.clear()


def _workspace(name: str, domain: str | None) -> Workspace:
    workspace = Workspace.objects.create(
        name=name, billing_plan="business", custom_domain=domain, custom_domain_validated=bool(domain)
    )
    workspace.is_public = True
    workspace.save(update_fields=["is_public"])
    return workspace


def _signed_in_trust_center(team: Workspace, reader) -> Client:
    app = Client(HTTP_HOST=APP_HOST)
    app.force_login(reader)
    response = app.post(reverse("core:trust_center_sign_in", kwargs={"workspace_key": team.key}), {"next": "/"})
    assert response.status_code == 302
    location = urlsplit(response["Location"])
    client = Client(HTTP_HOST=TRUST_HOST)
    assert client.get(f"{location.path}?{location.query}").status_code == 302
    return client


def _fake_package(product: Any, directory: Path, **_: Any) -> Path:
    path = directory / "sbom.json"
    path.write_bytes(b"{}")
    return path


@pytest.mark.django_db
@pytest.mark.usefixtures("_clear_cache")
class TestTrustCenterSessionStaysInItsWorkspace:
    @pytest.fixture
    def reader(self):
        return get_user_model().objects.create_user(username="reader", email="reader@example.com", password="x")

    def _download(self, client: Client, product: Product):
        with patch("sbomify.apps.core.views.get_product_sbom_package", side_effect=_fake_package):
            return client.get(reverse("core:sbom_download_product", kwargs={"product_id": product.id}))

    def test_another_workspace_private_product_is_refused(self, reader):
        trust_center = _workspace("Trust Co", TRUST_HOST)
        other = _workspace("Other Co", None)
        Member.objects.create(team=other, user=reader, role="member")
        private = Product.objects.create(name="Private", team=other, is_public=False)

        assert self._download(_signed_in_trust_center(trust_center, reader), private).status_code == 403

    def test_the_own_workspace_private_product_is_still_served(self, reader):
        trust_center = _workspace("Trust Co", TRUST_HOST)
        Member.objects.create(team=trust_center, user=reader, role="member")
        private = Product.objects.create(name="Private", team=trust_center, is_public=False)

        assert self._download(_signed_in_trust_center(trust_center, reader), private).status_code == 200
