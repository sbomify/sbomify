"""The package index: which rows exist, for which artifacts, and when they change.

The index is derived from stored artifacts (ADR-004) and holds only what a
search can return: each component's newest SBOM per format, and every SBOM a
release pins. These tests stub the stored bytes and drive the sync directly;
the signals are checked to hand the component to it.
"""

from __future__ import annotations

import datetime
import json
import threading
from typing import Any

import pytest
from django.db import connection
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from sbomify.apps.core.models import Component, Product, Release, ReleaseArtifact
from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.sboms import package_index
from sbomify.apps.sboms.models import SBOM, ArtifactPackage
from sbomify.apps.sboms.package_index import package_identity, row_for, sync_component_packages
from sbomify.apps.sboms.packages import DeclaredPackage
from sbomify.apps.sboms.utils import SBOMDataError
from sbomify.apps.teams.models import Member, Workspace

LOG4J_214 = {
    "type": "library",
    "name": "log4j-core",
    "version": "2.14.1",
    "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
    "licenses": [{"license": {"id": "Apache-2.0"}}],
}
SYFT_FILE = {"type": "file", "name": "/usr/bin/b2sum", "purl": "pkg:generic/b2sum"}


def _cyclonedx(*components: dict[str, Any]) -> dict[str, Any]:
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": list(components)}


SPDX_LEFT_PAD = {
    "spdxVersion": "SPDX-2.3",
    "packages": [
        {
            "name": "left-pad",
            "versionInfo": "1.3.0",
            "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:npm/left-pad@1.3.0"}],
        }
    ],
}


class Store:
    """Stored artifact bytes by SBOM id, and how often each was read."""

    def __init__(self) -> None:
        self.documents: dict[str, Any] = {}
        self.reads: dict[str, int] = {}

    def fetch(self, sbom_id: str) -> tuple[SBOM, bytes]:
        self.reads[sbom_id] = self.reads.get(sbom_id, 0) + 1
        document = self.documents[sbom_id]
        if isinstance(document, Exception):
            raise document
        return SBOM.objects.get(pk=sbom_id), json.dumps(document).encode()


@pytest.fixture
def store(monkeypatch: pytest.MonkeyPatch) -> Store:
    stored = Store()
    monkeypatch.setattr(package_index, "get_sbom_data_bytes", stored.fetch)
    return stored


@pytest.fixture
def component(team_with_business_plan: Workspace) -> Component:
    return Component.objects.create(name="payments", team=team_with_business_plan)


_clock = iter(range(1, 10_000))


def upload(store: Store, component: Component, version: str, document: Any, **fields: Any) -> SBOM:
    """An artifact on the component, newer than every one before it."""
    fields.setdefault("format", "cyclonedx")
    sbom = SBOM.objects.create(
        name=component.name, version=version, component=component, sbom_filename=f"{version}.json", **fields
    )
    created = timezone.now() + datetime.timedelta(minutes=next(_clock))
    SBOM.objects.filter(pk=sbom.pk).update(created_at=created)
    store.documents[sbom.id] = document
    return sbom


def indexed(sbom: SBOM) -> list[tuple[str, str]]:
    return sorted(ArtifactPackage.objects.filter(sbom=sbom).values_list("name", "version"))


def state(sbom: SBOM) -> bool | None:
    return SBOM.objects.values_list("packages_indexed", flat=True).get(pk=sbom.pk)


# ---------------------------------------------------------------------------
# What a row holds
# ---------------------------------------------------------------------------


def test_identity_from_purl():
    assert package_identity("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar", "log4j-core") == (
        "maven",
        "org.apache.logging.log4j",
        "log4j-core",
    )


def test_npm_scope_is_the_namespace():
    assert package_identity("pkg:npm/%40angular/core@17.0.0", "core") == ("npm", "@angular", "core")


def test_pypi_names_are_normalised():
    assert package_identity("pkg:pypi/Zope_Interface@5.0", "Zope_Interface") == ("pypi", "", "zope-interface")


def test_no_purl_keeps_the_declared_name_whole():
    assert package_identity("", "org.apache.logging.log4j:Log4j-Core") == (
        "",
        "",
        "org.apache.logging.log4j:log4j-core",
    )


def test_a_bad_purl_falls_back_to_the_name():
    assert package_identity("not a purl", "Thing") == ("", "", "thing")


def test_fields_are_cut_to_their_columns():
    row = row_for(
        DeclaredPackage(
            name="n" * 600, version="1" * 300, purl="pkg:npm/" + "a" * 1100, licenses=("L" * 300,), kind="library"
        ),
        sbom_id="abc",
        workspace_id=1,
    )

    assert row is not None
    assert (len(row.name), len(row.version), len(row.purl), len(row.licenses[0])) == (512, 255, 1024, 255)
    assert len(row.match_name) <= 512


def test_files_and_crypto_assets_make_no_row():
    def kind(value: str) -> ArtifactPackage | None:
        return row_for(
            DeclaredPackage(name="x", version="1", purl="", licenses=(), kind=value), sbom_id="abc", workspace_id=1
        )

    assert kind("file") is None
    assert kind("cryptographic-asset") is None
    assert kind("library") is not None
    assert kind("") is not None


# ---------------------------------------------------------------------------
# Which artifacts are indexed
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_an_upload_is_indexed(store, component):
    sbom = upload(store, component, "1.0", _cyclonedx(LOG4J_214, SYFT_FILE))

    result = sync_component_packages(component.id)

    assert indexed(sbom) == [("log4j-core", "2.14.1")]
    assert state(sbom) is True
    row = ArtifactPackage.objects.get(sbom=sbom)
    assert (row.workspace_id, row.ecosystem, row.namespace, row.match_name, row.licenses) == (
        component.team_id,
        "maven",
        "org.apache.logging.log4j",
        "log4j-core",
        ["Apache-2.0"],
    )
    assert (result.indexed, result.packages, result.unreadable, result.pruned) == (1, 1, 0, 0)


@pytest.mark.django_db
def test_the_next_upload_prunes_the_previous_artifact(store, component):
    first = upload(store, component, "1.0", _cyclonedx(LOG4J_214))
    sync_component_packages(component.id)
    second = upload(store, component, "2.0", _cyclonedx(LOG4J_214))

    result = sync_component_packages(component.id)

    assert indexed(first) == []
    assert state(first) is None
    assert indexed(second) == [("log4j-core", "2.14.1")]
    assert (result.indexed, result.pruned) == (1, 1)


@pytest.mark.django_db
def test_a_release_keeps_an_old_artifact_indexed(store, component):
    product = Product.objects.create(name="Shop", team=component.team)
    release = Release.objects.create(product=product, name="3.2", version="3.2")
    first = upload(store, component, "1.0", _cyclonedx(LOG4J_214))
    ReleaseArtifact.objects.create(release=release, sbom=first)
    upload(store, component, "2.0", _cyclonedx())

    sync_component_packages(component.id)

    assert indexed(first) == [("log4j-core", "2.14.1")]


@pytest.mark.django_db
def test_cyclonedx_and_spdx_are_both_current(store, component):
    cyclonedx = upload(store, component, "1.0", _cyclonedx(LOG4J_214))
    spdx = upload(store, component, "1.0", SPDX_LEFT_PAD, format="spdx")

    sync_component_packages(component.id)

    assert indexed(cyclonedx) == [("log4j-core", "2.14.1")]
    assert indexed(spdx) == [("left-pad", "1.3.0")]


@pytest.mark.django_db
def test_tagging_an_old_artifact_indexes_it_and_untagging_prunes_it(store, component):
    product = Product.objects.create(name="Shop", team=component.team)
    release = Release.objects.create(product=product, name="3.2", version="3.2")
    first = upload(store, component, "1.0", _cyclonedx(LOG4J_214))
    upload(store, component, "2.0", _cyclonedx())
    sync_component_packages(component.id)
    assert indexed(first) == []

    pin = ReleaseArtifact.objects.create(release=release, sbom=first)
    sync_component_packages(component.id)
    assert indexed(first) == [("log4j-core", "2.14.1")]

    pin.delete()
    sync_component_packages(component.id)
    assert indexed(first) == []


@pytest.mark.django_db
def test_deleting_the_newest_indexes_the_one_before(store, component):
    first = upload(store, component, "1.0", _cyclonedx(LOG4J_214))
    second = upload(store, component, "2.0", _cyclonedx())
    sync_component_packages(component.id)
    assert state(first) is None

    second.delete()
    sync_component_packages(component.id)

    assert indexed(first) == [("log4j-core", "2.14.1")]


@pytest.mark.django_db
def test_only_sboms_are_indexed(store, component):
    hbom = upload(store, component, "1.0", _cyclonedx({"type": "device", "name": "board"}), bom_type="hbom")

    sync_component_packages(component.id)

    assert indexed(hbom) == []
    assert state(hbom) is None


# ---------------------------------------------------------------------------
# Artifacts that cannot be read
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_an_unreadable_artifact_is_marked_and_not_read_again(store, component):
    sbom = upload(store, component, "1.0", SBOMDataError("the object is gone"))

    result = sync_component_packages(component.id)
    sync_component_packages(component.id)

    assert state(sbom) is False
    assert result.unreadable == 1
    assert store.reads[sbom.id] == 1


@pytest.mark.django_db
def test_a_document_that_is_not_json_is_unreadable(store, component, monkeypatch):
    sbom = upload(store, component, "1.0", _cyclonedx())
    monkeypatch.setattr(package_index, "get_sbom_data_bytes", lambda sbom_id: (sbom, b"{not json"))

    sync_component_packages(component.id)

    assert state(sbom) is False


@pytest.mark.django_db
def test_an_artifact_over_the_package_cap_is_refused_whole(store, component, monkeypatch):
    monkeypatch.setattr(package_index, "MAX_PACKAGES_PER_ARTIFACT", 2)
    sbom = upload(store, component, "1.0", _cyclonedx(*({"name": f"p{n}", "version": "1"} for n in range(3))))

    sync_component_packages(component.id)

    assert indexed(sbom) == []
    assert state(sbom) is False


@pytest.mark.django_db
def test_an_empty_document_indexes_as_zero_rows(store, component):
    sbom = upload(store, component, "1.0", {"bomFormat": "CycloneDX"})

    sync_component_packages(component.id)

    assert indexed(sbom) == []
    assert state(sbom) is True


@pytest.mark.django_db
def test_a_second_sync_writes_nothing(store, component):
    sbom = upload(store, component, "1.0", _cyclonedx(LOG4J_214))
    sync_component_packages(component.id)

    result = sync_component_packages(component.id)

    assert (result.indexed, result.packages, result.pruned) == (0, 0, 0)
    assert store.reads[sbom.id] == 1


@pytest.mark.django_db
def test_a_sync_that_changes_rows_broadcasts(store, component, mocker):
    broadcast = mocker.patch.object(package_index, "broadcast_to_workspace")
    upload(store, component, "1.0", _cyclonedx(LOG4J_214))

    sync_component_packages(component.id)
    sync_component_packages(component.id)

    broadcast.assert_called_once_with(
        workspace_key=component.team.key, message_type="packages_indexed", data={"component_id": component.id}
    )


# ---------------------------------------------------------------------------
# What starts a sync
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_each_change_to_what_is_searchable_enqueues_the_component(store, component, mocker):
    enqueue = mocker.patch.object(package_index, "enqueue_component_sync")
    product = Product.objects.create(name="Shop", team=component.team)
    release = Release.objects.create(product=product, name="3.2", version="3.2")

    sbom = upload(store, component, "1.0", _cyclonedx())
    assert enqueue.call_args_list[-1].args == (component.id,), "an upload"

    enqueue.reset_mock()
    pin = ReleaseArtifact.objects.create(release=release, sbom=sbom)
    assert enqueue.call_args_list[-1].args == (component.id,), "an artifact joins a release"

    enqueue.reset_mock()
    pin.delete()
    assert enqueue.call_args_list[-1].args == (component.id,), "an artifact leaves a release"

    enqueue.reset_mock()
    sbom.delete()
    assert enqueue.call_args_list[-1].args == (component.id,), "an artifact is deleted"


@pytest.mark.django_db
def test_a_vex_upload_enqueues_nothing(store, component, mocker):
    enqueue = mocker.patch.object(package_index, "enqueue_component_sync")

    upload(store, component, "1.0", {}, bom_type="vex")

    enqueue.assert_not_called()


@pytest.mark.django_db
def test_a_transfer_moves_the_rows(store, component, sample_user, team_with_business_plan):
    sbom = upload(store, component, "1.0", _cyclonedx(LOG4J_214))
    sync_component_packages(component.id)
    target = Workspace.objects.create(name="Other", billing_plan="business")
    Member.objects.create(team=target, user=sample_user, role="owner")
    client = Client()
    setup_authenticated_client_session(client, team_with_business_plan, sample_user)

    response = client.post(
        reverse("core:transfer_component", kwargs={"component_id": component.id}), {"team_key": target.key}
    )

    assert response.status_code == 302
    assert set(ArtifactPackage.objects.filter(sbom=sbom).values_list("workspace_id", flat=True)) == {target.id}


@pytest.mark.django_db(transaction=True)
def test_two_syncs_at_once_write_an_artifact_once(store, component, monkeypatch):
    sbom = upload(store, component, "1.0", _cyclonedx(LOG4J_214))
    both_fetched = threading.Barrier(2, timeout=10)
    fetch = store.fetch

    def fetch_together(sbom_id: str) -> tuple[SBOM, bytes]:
        result = fetch(sbom_id)
        both_fetched.wait()
        return result

    monkeypatch.setattr(package_index, "get_sbom_data_bytes", fetch_together)
    errors: list[BaseException] = []

    def run() -> None:
        try:
            sync_component_packages(component.id)
        except BaseException as exc:  # surfaced below, not swallowed
            errors.append(exc)
        finally:
            connection.close()

    threads = [threading.Thread(target=run) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert errors == []
    assert indexed(sbom) == [("log4j-core", "2.14.1")]
