"""An SBOM or a document is put in several releases at once, and the answer says what happened to each."""

from __future__ import annotations

from unittest.mock import patch

import pytest

from sbomify.apps.core.models import Component, Product, Release, ReleaseArtifact
from sbomify.apps.core.tests.api_caller import ApiCaller, api_caller
from sbomify.apps.documents.models import Document
from sbomify.apps.sboms.models import SBOM
from sbomify.apps.teams.models import Workspace

pytestmark = pytest.mark.django_db

ADD = "sbomify.apps.core.utils.add_artifact_to_release"


@pytest.fixture
def owner(sample_user) -> ApiCaller:
    return api_caller(sample_user)


@pytest.fixture
def product(team_with_business_plan: Workspace) -> Product:
    return Product.objects.create(name="Gateway", team=team_with_business_plan)


@pytest.fixture
def component(product: Product) -> Component:
    component = Component.objects.create(name="Library", team=product.team)
    component.products.add(product)
    return component


@pytest.fixture(params=["sbom", "document"])
def kind(request) -> str:
    return request.param


@pytest.fixture
def artifact(component: Component, kind: str) -> SBOM | Document:
    if kind == "sbom":
        return SBOM.objects.create(component=component, name="inventory", format="cyclonedx", version="2")
    return Document.objects.create(component=component, name="Manual", document_type="license", version="2")


def _older(component: Component, kind: str) -> SBOM | Document:
    if kind == "sbom":
        return SBOM.objects.create(component=component, name="older inventory", format="cyclonedx", version="1")
    return Document.objects.create(component=component, name="Older manual", document_type="license", version="1")


def _release(product: Product, name: str) -> Release:
    return Release.objects.create(product=product, name=name)


def _in(release: Release, kind: str) -> list[str]:
    return list(ReleaseArtifact.objects.filter(release=release).values_list(f"{kind}_id", flat=True))


def test_each_release_is_answered_for(
    owner: ApiCaller, product: Product, sample_team: Workspace, artifact, component: Component, kind: str
) -> None:
    fresh, holds_it, holds_older = (_release(product, name) for name in ("v1", "v2", "v3"))
    ReleaseArtifact.objects.create(release=holds_it, **{kind: artifact})
    older = _older(component, kind)
    ReleaseArtifact.objects.create(release=holds_older, **{kind: older})
    latest = Release.get_or_create_latest_release(product)
    theirs = _release(Product.objects.create(name="Theirs", team=sample_team), "v1")
    release_ids = [fresh.id, holds_it.id, holds_older.id, latest.id, theirs.id, "no-such-id"]

    response = owner("POST", f"/{kind}s/{artifact.id}/releases", {"release_ids": release_ids})

    assert response.status_code == 201, response.content
    answer = response.json()
    assert [item["release_id"] for item in answer["created_artifacts"]] == [fresh.id]
    [replaced] = answer["replaced_artifacts"]
    assert (replaced["release_id"], replaced[f"replaced_{kind}"]) == (holds_older.id, older.name)
    in_it, in_latest, denied, missing = answer["errors"]
    assert "already exists in release v2" in in_it
    assert "'latest' release" in in_latest
    assert denied == "Access denied"
    assert missing == "Release no-such-id not found"
    assert _in(fresh, kind) == _in(holds_it, kind) == _in(holds_older, kind) == [artifact.id]
    assert _in(theirs, kind) == []


def test_one_release_that_fails_does_not_stop_the_others(
    owner: ApiCaller, product: Product, artifact, kind: str
) -> None:
    from sbomify.apps.core.utils import add_artifact_to_release

    broken, good = _release(product, "v1"), _release(product, "v2")

    def fail_for_one(release, **kwargs):
        if release == broken:
            raise RuntimeError("no connection")
        return add_artifact_to_release(release, **kwargs)

    with patch(ADD, side_effect=fail_for_one):
        response = owner("POST", f"/{kind}s/{artifact.id}/releases", {"release_ids": [broken.id, good.id]})

    assert response.status_code == 201
    assert [item["release_id"] for item in response.json()["created_artifacts"]] == [good.id]
    [error] = response.json()["errors"]
    assert error.startswith(f"Error adding to release {broken.id}")
    assert (_in(broken, kind), _in(good, kind)) == ([], [artifact.id])


@pytest.mark.parametrize("result", ["added", "failed"])
def test_an_artifact_added_to_one_release(
    owner: ApiCaller, product: Product, component: Component, artifact, kind: str, result: str
) -> None:
    release = _release(product, "v1")
    path, body = f"/releases/{release.id}/artifacts", {f"{kind}_id": artifact.id}

    if result == "failed":
        with patch(ADD, side_effect=RuntimeError("db-7.internal is down")):
            response = owner("POST", path, body)
        assert (response.status_code, response.json()["error_code"]) == (500, "INTERNAL_ERROR")
        assert "db-7.internal" not in response.content.decode()
        assert _in(release, kind) == []
        return

    answer = owner("POST", path, body).json()
    assert (answer["artifact_type"], answer["artifact_name"]) == (kind, artifact.name)
    assert answer["component_id"] == component.id
    assert _in(release, kind) == [artifact.id]
    # The same kind of artifact again needs an explicit replace.
    assert owner("POST", path, {f"{kind}_id": _older(component, kind).id}).status_code in {400, 409}
    assert _in(release, kind) == [artifact.id]


def test_an_artifact_of_another_workspace_is_not_added(
    owner: ApiCaller, product: Product, sample_team: Workspace, kind: str
) -> None:
    release = _release(product, "v1")
    theirs = _older(Component.objects.create(name="Theirs", team=sample_team), kind)

    response = owner("POST", f"/releases/{release.id}/artifacts", {f"{kind}_id": theirs.id})

    assert (response.status_code, response.json()["error_code"]) == (403, "FORBIDDEN")
    assert _in(release, kind) == []
