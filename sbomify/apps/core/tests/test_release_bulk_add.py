"""Adding many artifacts to a release is one request that keeps what it can and names what it cannot."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any
from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model
from django.test import Client
from django.urls import reverse

from sbomify.apps.access_tokens.models import AccessToken
from sbomify.apps.access_tokens.throttling import AccessTokenHeavyRateThrottle, AnonymousIPRateThrottle
from sbomify.apps.access_tokens.utils import create_personal_access_token
from sbomify.apps.core.authz import SCOPE_PRESETS
from sbomify.apps.core.models import Component, Product, Release, ReleaseArtifact
from sbomify.apps.core.schemas import MAX_ARTIFACTS_PER_REQUEST
from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.documents.models import Document
from sbomify.apps.sboms.models import SBOM
from sbomify.apps.teams.models import Member, Workspace

pytestmark = pytest.mark.django_db


@pytest.fixture
def release(team_with_business_plan) -> Release:
    product = Product.objects.create(name="Product", team=team_with_business_plan, is_public=True)
    return Release.objects.create(product=product, name="v1")


def _sbom(team: Workspace, name: str) -> SBOM:
    component = Component.objects.create(name=name, team=team)
    return SBOM.objects.create(name=name, version="1", format="cyclonedx", format_version="1.6", component=component)


def _document(team: Workspace, name: str) -> Document:
    component = Component.objects.create(name=name, team=team)
    return Document.objects.create(name=name, version="1", document_type="attestation", component=component)


def _add(client: Client, release_id: str, **payload: list[str]) -> Any:
    url = reverse("api-1:add_many_artifacts_to_release", args=[release_id])
    return client.post(url, data=payload, content_type="application/json")


def test_it_adds_what_it_can_and_says_why_it_left_the_rest(release, authenticated_web_client):
    team = release.product.team
    first, held = _sbom(team, "first"), _sbom(team, "held")
    ReleaseArtifact.objects.create(release=release, sbom=held)
    same_format = SBOM.objects.create(
        name="first again", version="2", format="cyclonedx", format_version="1.6", component=first.component
    )
    foreign = _sbom(Workspace.objects.create(name="Elsewhere"), "foreign")
    document = _document(team, "document")

    response = _add(
        authenticated_web_client,
        release.id,
        sbom_ids=[held.id, first.id, same_format.id, "nosuchsbom", foreign.id],
        document_ids=["nosuchdoc", document.id],
    )

    assert response.status_code == 200
    assert response.json() == {
        "added": [first.id, document.id],
        "errors": [
            {"id": held.id, "detail": "Artifact already in this release", "error_code": "DUPLICATE_ARTIFACT"},
            {
                "id": same_format.id,
                "detail": "Release already contains an SBOM of format cyclonedx from component first",
                "error_code": "BAD_REQUEST",
            },
            {"id": "nosuchsbom", "detail": "SBOM not found", "error_code": "NOT_FOUND"},
            {"id": foreign.id, "detail": "Access denied", "error_code": "FORBIDDEN"},
            {"id": "nosuchdoc", "detail": "Document not found", "error_code": "NOT_FOUND"},
        ],
    }
    assert set(release.artifacts.values_list("sbom_id", "document_id")) == {
        (held.id, None),
        (first.id, None),
        (None, document.id),
    }


def test_it_leaves_the_release_and_its_viewers_as_adding_one_by_one_does(
    release, authenticated_web_client, django_capture_on_commit_callbacks
):
    team = release.product.team
    sboms, documents = [_sbom(team, f"s{i}") for i in range(3)], [_document(team, f"d{i}") for i in range(2)]
    twin = Release.objects.create(product=release.product, name="v2")

    def told(add: Callable[[], None]) -> list[tuple[str, str]]:
        with (
            patch("sbomify.apps.core.apis.broadcast_to_workspace") as broadcast,
            django_capture_on_commit_callbacks(execute=True),
        ):
            add()
        return [(c.kwargs["message_type"], c.kwargs["data"]["release_id"]) for c in broadcast.call_args_list]

    def one_by_one() -> None:
        url = reverse("api-1:add_artifacts_to_release", args=[twin.id])
        for payload in [{"sbom_id": s.id} for s in sboms] + [{"document_id": d.id} for d in documents]:
            assert authenticated_web_client.post(url, payload, content_type="application/json").status_code == 201

    def together() -> None:
        ids = {"sbom_ids": [s.id for s in sboms], "document_ids": [d.id for d in documents]}
        assert len(_add(authenticated_web_client, release.id, **ids).json()["added"]) == 5

    assert told(together) == [("release_updated", release.id)] * 5
    assert told(one_by_one) == [("release_updated", twin.id)] * 5

    release.refresh_from_db()
    twin.refresh_from_db()
    assert release.collection_version == twin.collection_version
    assert release.collection_update_reason == twin.collection_update_reason
    held = [
        set(r.artifacts.values_list("sbom_id", "document_id", "remote_artifact_id", "auto_pinned"))
        for r in (release, twin)
    ]
    assert held[0] == held[1]


def _session(role: str | None) -> Callable[[Workspace], Client]:
    def client(team: Workspace) -> Client:
        user = get_user_model().objects.create_user(username=f"bulk-{role}", email=f"bulk-{role}@example.com")
        web = Client()
        if role is None:
            web.force_login(user)
        else:
            Member.objects.create(team=team, user=user, role=role)
            setup_authenticated_client_session(web, team, user)
        return web

    return client


def _token(preset: str) -> Callable[[Workspace], Client]:
    def client(team: Workspace) -> Client:
        owner = Member.objects.get(team=team, role="owner").user
        encoded = create_personal_access_token(owner)
        AccessToken.objects.create(
            user=owner, encoded_token=encoded, description=preset, team=team, scopes=SCOPE_PRESETS[preset]
        )
        return Client(HTTP_AUTHORIZATION=f"Bearer {encoded}")

    return client


@pytest.mark.parametrize(
    ("caller", "allowed"),
    [
        pytest.param(_session("admin"), True, id="admin"),
        pytest.param(_session("member"), True, id="member"),
        pytest.param(_token("full"), True, id="full-token"),
        pytest.param(_token("publish"), True, id="publish-token"),
        pytest.param(_session("operator"), False, id="operator"),
        pytest.param(_session("guest"), False, id="guest"),
        pytest.param(_session(None), False, id="outsider"),
        pytest.param(_token("read_only"), False, id="read-only-token"),
        pytest.param(_token("agent"), False, id="agent-token"),
        pytest.param(lambda team: Client(), False, id="anonymous"),
    ],
)
def test_whoever_may_add_one_may_add_many(release, caller, allowed):
    client = caller(release.product.team)
    many, one = _sbom(release.product.team, "many"), _sbom(release.product.team, "one")

    together = _add(client, release.id, sbom_ids=[many.id])
    single = client.post(
        reverse("api-1:add_artifacts_to_release", args=[release.id]), {"sbom_id": one.id}, "application/json"
    )

    assert (together.status_code, single.status_code) == ((200, 201) if allowed else (403, 403))
    assert release.artifacts.count() == (2 if allowed else 0)


def test_the_latest_release_takes_nothing_by_hand(release, authenticated_web_client):
    latest = Release.get_or_create_latest_release(release.product)
    before = latest.artifacts.count()

    response = _add(authenticated_web_client, latest.id, sbom_ids=[_sbom(release.product.team, "new").id])

    assert response.status_code == 400
    assert latest.artifacts.count() == before


def test_an_unknown_release_is_not_found(authenticated_web_client, team_with_business_plan):
    assert _add(authenticated_web_client, "nosuchrel", sbom_ids=["x"]).status_code == 404


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"sbom_ids": []},
        {"sbom_ids": [""]},
        {"sbom_ids": ["s"] * MAX_ARTIFACTS_PER_REQUEST, "document_ids": ["d"]},
    ],
)
def test_a_request_names_some_artifacts_and_not_too_many(release, authenticated_web_client, payload):
    assert _add(authenticated_web_client, release.id, **payload).status_code == 422


@pytest.mark.parametrize("version", ["api-1", "api-2"])
def test_a_token_adds_many_at_the_rate_of_an_upload(release, authenticated_web_client, version, monkeypatch):
    """One request does the work of a hundred, so it spends the budget for expensive calls. A browser has no token."""
    from sbomify import apis

    api = {"api-1": apis.api, "api-2": apis.api_v2}[version]
    (operation,) = (
        operation
        for _, router in api._routers
        for path, view in router.path_operations.items()
        if path.endswith("/artifacts/bulk")
        for operation in view.operations
    )
    kinds = {type(throttle): throttle for throttle in operation.throttle_objects}
    assert AnonymousIPRateThrottle in kinds
    monkeypatch.setattr(kinds[AccessTokenHeavyRateThrottle], "num_requests", 1)
    url = reverse(f"{version}:add_many_artifacts_to_release", args=[release.id])
    client = _token("publish")(release.product.team)

    def add(by: Client) -> int:
        return by.post(url, {"sbom_ids": ["nosuchsbom"]}, content_type="application/json").status_code

    assert [add(client), add(client)] == [200, 429]
    assert [add(authenticated_web_client) for _ in range(3)] == [200] * 3
