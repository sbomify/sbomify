"""A component release's collection lists the documents of its component and version.

Adding, removing or re-versioning one changes that list, so it is a new collection
version, as it is for an SBOM. Otherwise a consumer polling collection/latest sees
the same version, reason and date while the artifacts change, and keeps a stale copy.
Each test reads the TEA endpoint, which is cached, not only the model.
"""

import pytest
from django.test import Client

from sbomify.apps.core.models import ComponentRelease
from sbomify.apps.documents.models import Document
from sbomify.apps.sboms.models import SBOM
from sbomify.apps.tea.mappers import TEA_API_VERSION

pytestmark = pytest.mark.django_db


def _latest(release: ComponentRelease) -> tuple[int, str, list[str]]:
    url = f"/tea/v{TEA_API_VERSION}/componentRelease/{release.uuid}/collection/latest"
    response = Client().get(url, {"workspace_key": release.component.team.key})
    assert response.status_code == 200, response.content
    body = response.json()
    return body["version"], body["updateReason"]["type"], sorted(artifact["name"] for artifact in body["artifacts"])


def _document(release: ComponentRelease, version: str) -> Document:
    return Document.objects.create(
        component=release.component,
        name="Security policy",
        version=version,
        document_type=Document.DocumentType.THREAT_MODEL,
        content_type="application/pdf",
        source="test",
    )


@pytest.fixture
def release(tea_enabled_component, sample_sbom) -> ComponentRelease:
    return ComponentRelease.objects.get(component=tea_enabled_component, version=sample_sbom.version)


def test_adding_a_document_is_a_new_collection_version(release):
    version, _, _ = _latest(release)

    _document(release, release.version)

    assert _latest(release) == (version + 1, "ARTIFACT_ADDED", ["Security policy", release.artifacts.get().sbom.name])


def test_removing_a_document_is_a_new_collection_version(release):
    document = _document(release, release.version)
    version, _, _ = _latest(release)

    document.delete()

    assert _latest(release)[:2] == (version + 1, "ARTIFACT_REMOVED")
    assert "Security policy" not in _latest(release)[2]


def test_a_document_for_another_version_leaves_the_release_alone(release):
    before = _latest(release)

    _document(release, "9.9.9").delete()

    assert _latest(release) == before


def test_moving_a_document_to_another_version_moves_it_between_releases(release):
    SBOM.objects.create(
        component=release.component, name="Other SBOM", version="2.0.0", format="cyclonedx", source="test"
    )
    other = ComponentRelease.objects.get(component=release.component, version="2.0.0")
    document = _document(release, release.version)
    (version, _, _), (other_version, _, _) = _latest(release), _latest(other)

    document.version = "2.0.0"
    document.save(update_fields=["version"])

    assert _latest(release)[:2] == (version + 1, "ARTIFACT_REMOVED")
    assert _latest(other)[:2] == (other_version + 1, "ARTIFACT_ADDED")
    assert "Security policy" in _latest(other)[2]

    # A later edit of something else on the same instance moves nothing.
    document.description = "Moved to 2.0.0."
    document.save(update_fields=["description"])

    assert _latest(release)[0] == version + 1
    assert _latest(other)[0] == other_version + 1


def test_an_edit_that_keeps_the_version_leaves_the_release_alone(release):
    document = _document(release, release.version)
    before = _latest(release)

    document.description = "Reviewed every quarter."
    document.save(update_fields=["description"])

    assert _latest(release)[:2] == before[:2]
