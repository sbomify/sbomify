"""Reading a component's metadata honours the scope and workspace of the token that asks."""

from __future__ import annotations

import pytest
from django.contrib.auth import get_user_model
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from sbomify.apps.core.authz import SCOPE_PRESETS
from sbomify.apps.core.models import Component
from sbomify.apps.core.services.repository_setup import SETUP_SCOPES
from sbomify.apps.core.tests.shared_fixtures import get_api_headers
from sbomify.apps.documents.access_models import AccessRequest
from sbomify.apps.teams.models import Member, Workspace

pytestmark = pytest.mark.django_db

NON_PUBLIC = [Component.Visibility.GATED, Component.Visibility.PRIVATE]


@pytest.fixture
def component(team_with_business_plan) -> Component:
    return Component.objects.create(name="app", team=team_with_business_plan)


def _status(component: Component, visibility: str, client: Client, **headers: str) -> int:
    component.visibility = visibility
    component.save(update_fields=["visibility"])
    url = reverse("api-1:get_component_metadata", kwargs={"component_id": component.id})
    return client.get(url, **headers).status_code


@pytest.mark.parametrize("visibility", NON_PUBLIC)
@pytest.mark.parametrize(
    "scopes",
    [None, SCOPE_PRESETS["read_only"], SCOPE_PRESETS["publish"], ["artifact:publish"], SETUP_SCOPES],
    ids=["full", "read-only", "publish", "publish-as-first-issued", "repository-setup"],
)
def test_a_token_that_reads_or_publishes_the_component_gets_its_metadata(
    authenticated_api_client, component, visibility, scopes
):
    client, token = authenticated_api_client
    token.scopes = scopes
    token.save(update_fields=["scopes"])

    assert _status(component, visibility, client, **get_api_headers(token)) == 200


@pytest.mark.parametrize("scopes", [SCOPE_PRESETS["agent"], ["product:read"], []], ids=["agent", "product", "none"])
def test_a_token_that_does_neither_gets_public_metadata_only(authenticated_api_client, component, scopes):
    client, token = authenticated_api_client
    token.scopes = scopes
    token.save(update_fields=["scopes"])
    headers = get_api_headers(token)

    assert _status(component, Component.Visibility.PUBLIC, client, **headers) == 200
    for visibility in NON_PUBLIC:
        assert _status(component, visibility, client, **headers) == 403


@pytest.mark.parametrize("visibility", NON_PUBLIC)
def test_a_token_bound_to_another_workspace_is_refused(authenticated_api_client, component, visibility):
    client, token = authenticated_api_client
    token.team = Workspace.objects.create(name="Elsewhere")
    token.save(update_fields=["team"])

    assert _status(component, visibility, client, **get_api_headers(token)) == 403


def test_people_read_what_they_read_before(component):
    """An operator reads all of it, an approved reader the gated half, a stranger the public one."""
    everyone = {"operator": NON_PUBLIC, "approved": [Component.Visibility.GATED], "stranger": []}
    for name, readable in everyone.items():
        user = get_user_model().objects.create_user(username=name, password="x")
        if name == "operator":
            Member.objects.create(team=component.team, user=user, role="operator")
        elif name == "approved":
            AccessRequest.objects.create(
                team=component.team, user=user, status=AccessRequest.Status.APPROVED, decided_at=timezone.now()
            )
        client = Client()
        client.force_login(user)

        for visibility in (Component.Visibility.PUBLIC, *NON_PUBLIC):
            allowed = visibility in (Component.Visibility.PUBLIC, *readable)
            assert _status(component, visibility, client) == (200 if allowed else 403), (name, visibility)
