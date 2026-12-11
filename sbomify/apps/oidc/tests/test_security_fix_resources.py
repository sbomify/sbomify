"""An OIDC bot pins TEA remote artifacts only into releases of products that hold its bound component."""

from __future__ import annotations

import json

import pytest
from django.contrib.auth import get_user_model
from django.test import Client

from sbomify.apps.core.models import Component, Product, Release
from sbomify.apps.oidc.models import OIDCBinding
from sbomify.apps.oidc.services import provision_bot_user_for_binding

pytestmark = pytest.mark.django_db


@pytest.fixture
def bound_component(team_with_business_plan) -> Component:
    return Component.objects.create(name="Bound", team=team_with_business_plan)


@pytest.fixture
def bot_token(bound_component, sample_user, github_claims_factory, mock_github_jwks) -> str:
    placeholder = get_user_model().objects.create_user(username="placeholder-tea-pins", password="x")
    binding = OIDCBinding.objects.create(
        component=bound_component,
        provider=OIDCBinding.PROVIDER_GITHUB,
        repository="acme/widget",
        repository_id=12345,
        repository_owner_id=67890,
        bot_user=placeholder,
        created_by=sample_user,
    )
    binding.bot_user = provision_bot_user_for_binding(binding)
    binding.save(update_fields=["bot_user"])
    response = Client().post(
        "/api/v1/auth/oidc/github/exchange",
        data=json.dumps({"component_id": bound_component.id}),
        content_type="application/json",
        HTTP_AUTHORIZATION=f"Bearer {github_claims_factory()}",
    )
    assert response.status_code == 200, response.content
    return response.json()["access_token"]


def _release(component: Component) -> Release:
    product = Product.objects.create(name=f"P-{component.name}", team=component.team)
    product.components.add(component)
    return Release.objects.create(product=product, name="v1")


@pytest.mark.parametrize("method,path", [("get", "pinnable"), ("get", "pins"), ("post", "pins")])
def test_bot_cannot_use_tea_pins_on_another_product(method, path, bot_token, bound_component, team_with_business_plan):
    other = _release(Component.objects.create(name="Other", team=team_with_business_plan))
    url = f"/api/v1/tea-subscriptions/releases/{other.id}/{path}"
    headers = {"HTTP_AUTHORIZATION": f"Bearer {bot_token}"}
    if method == "post":
        response = Client().post(
            url, data=json.dumps({"remote_artifact_id": "x"}), content_type="application/json", **headers
        )
    else:
        response = Client().get(url, **headers)
    assert response.status_code == 403


def test_bot_may_still_list_pinnable_on_its_own_product(bot_token, bound_component):
    own = _release(bound_component)
    response = Client().get(
        f"/api/v1/tea-subscriptions/releases/{own.id}/pinnable", HTTP_AUTHORIZATION=f"Bearer {bot_token}"
    )
    assert response.status_code == 200
