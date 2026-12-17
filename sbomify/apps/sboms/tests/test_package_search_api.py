"""The package search over the API: a PAT reads it with the scope that reads artifacts."""

from __future__ import annotations

import pytest
from django.test import Client

from sbomify.apps.access_tokens.models import AccessToken
from sbomify.apps.access_tokens.utils import create_personal_access_token
from sbomify.apps.core.authz import SCOPE_PRESETS
from sbomify.apps.core.models import Component
from sbomify.apps.sboms.package_index import sync_component_packages
from sbomify.apps.sboms.tests.package_fixtures import cyclonedx, upload
from sbomify.apps.teams.models import Member, Workspace

LOG4J = {
    "type": "library",
    "name": "log4j-core",
    "version": "2.14.1",
    "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
}


@pytest.fixture
def workspace(artifacts, team_with_business_plan: Workspace) -> Workspace:
    component = Component.objects.create(name="payments", team=team_with_business_plan)
    upload(artifacts, component, "1.0", cyclonedx(LOG4J))
    sync_component_packages(component.id)
    return team_with_business_plan


def bearer(user, team: Workspace, scopes: list[str] | None) -> dict[str, str]:
    token = create_personal_access_token(user)
    AccessToken.objects.create(user=user, encoded_token=token, description="test", team=team, scopes=scopes)
    return {"HTTP_AUTHORIZATION": f"Bearer {token}"}


def search(team: Workspace, q: str, headers: dict[str, str], version: str = "v1") -> object:
    path = f"/api/{version}/workspaces/{team.key}/packages"
    return Client().get(path, {"q": q}, **headers)


@pytest.mark.django_db
def test_a_read_only_token_searches(workspace, sample_user):
    response = search(workspace, "log4j 2.14", bearer(sample_user, workspace, SCOPE_PRESETS["read_only"]))

    assert response.status_code == 200
    body = response.json()
    [item] = body["items"]
    assert (item["name"], item["ecosystem"], item["namespace"]) == ("log4j-core", "maven", "org.apache.logging.log4j")
    assert item["versions"][0]["version"] == "2.14.1"
    assert item["versions"][0]["components"][0]["name"] == "payments"
    assert (body["total"], body["not_searched"]) == (1, 0)


@pytest.mark.django_db
def test_v2_answers_under_the_workspace_key(workspace, sample_user):
    response = search(workspace, "log4j", bearer(sample_user, workspace, None), version="v2")

    assert response.status_code == 200
    assert response.json()["items"][0]["name"] == "log4j-core"


@pytest.mark.django_db
def test_a_token_that_cannot_read_artifacts_is_refused(workspace, sample_user):
    response = search(workspace, "log4j", bearer(sample_user, workspace, ["workspace:read"]))

    assert response.status_code == 403


@pytest.mark.django_db
def test_a_token_bound_to_another_workspace_is_refused(workspace, sample_user):
    other = Workspace.objects.create(name="Other")
    Member.objects.create(team=other, user=sample_user, role="owner")

    response = search(workspace, "log4j", bearer(sample_user, other, None))

    assert response.status_code == 403


@pytest.mark.django_db
def test_a_guest_is_refused(workspace, guest_user):
    Member.objects.create(team=workspace, user=guest_user, role="guest")

    response = search(workspace, "log4j", bearer(guest_user, workspace, None))

    assert response.status_code == 403


@pytest.mark.django_db
@pytest.mark.parametrize("q", ["", " ", "a"])
def test_a_query_too_short_to_search_is_400(workspace, sample_user, q):
    response = search(workspace, q, bearer(sample_user, workspace, None))

    assert response.status_code == 400


@pytest.mark.django_db
def test_an_unknown_workspace_is_404(workspace, sample_user):
    response = Client().get(
        "/api/v1/workspaces/notakey/packages", {"q": "log4j"}, **bearer(sample_user, workspace, None)
    )

    assert response.status_code == 404
