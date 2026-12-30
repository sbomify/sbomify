"""Deleting an artifact gives its place in the product's latest release to the one before it."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from typing import Any

import pytest
from django.db import connection, transaction
from django.test import Client
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from pytest_mock import MockerFixture

from sbomify.apps.access_tokens.models import AccessToken
from sbomify.apps.core.models import Component, Product, Release
from sbomify.apps.core.tests.shared_fixtures import get_api_headers
from sbomify.apps.documents.models import Document
from sbomify.apps.sboms.models import SBOM


@pytest.fixture
def component(sample_product: Product) -> Component:
    component = Component.objects.create(name="shipped", team=sample_product.team)
    sample_product.components.add(component)
    return component


def _sbom(component: Component, version: str, bom_type: str = "sbom", format: str = "cyclonedx") -> SBOM:
    return SBOM.objects.create(
        name="shipped", component=component, format=format, format_version="1.6", version=version, bom_type=bom_type
    )


def _document(component: Component, version: str) -> Document:
    return Document.objects.create(name="licence", component=component, document_type="license", version=version)


def _latest(product: Product) -> Release:
    return Release.objects.get(product=product, is_latest=True)


def _versions(product: Product) -> list[str]:
    """What the latest release ships, as ``type version``."""
    release = _latest(product)
    return sorted(
        [f"{sbom.format} {sbom.bom_type} {sbom.version}" for sbom in release.get_sboms()]
        + [f"document {document.version}" for document in release.get_documents()]
    )


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("make", "route", "previous"),
    [(_sbom, "delete_sbom", "cyclonedx sbom 1"), (_document, "delete_document", "document 1")],
)
def test_the_previous_artifact_takes_the_place_of_a_deleted_newest(
    component: Component,
    sample_product: Product,
    sample_access_token: AccessToken,
    mocker: MockerFixture,
    django_capture_on_commit_callbacks: Any,
    make: Callable[[Component, str], Any],
    route: str,
    previous: str,
) -> None:
    make(component, "1")
    newest = make(component, "2")
    broadcast = mocker.patch("sbomify.apps.core.utils.broadcast_to_workspace")

    with django_capture_on_commit_callbacks(execute=True):
        url = reverse(f"api-1:{route}", kwargs={route.removeprefix("delete_") + "_id": newest.id})
        assert Client().delete(url, **get_api_headers(sample_access_token)).status_code == 204

    assert _versions(sample_product) == [previous]
    assert "release_updated" in [call.kwargs.get("message_type") for call in broadcast.call_args_list]


@pytest.mark.django_db
def test_the_vex_of_the_previous_version_comes_back_with_it(component: Component, sample_product: Product) -> None:
    _sbom(component, "1")
    _sbom(component, "1", "vex")
    newest = _sbom(component, "2")
    assert _versions(sample_product) == ["cyclonedx sbom 2"]

    newest.delete()

    assert _versions(sample_product) == ["cyclonedx sbom 1", "cyclonedx vex 1"]


@pytest.mark.django_db
def test_deleting_an_older_or_the_only_artifact_pins_nothing(component: Component, sample_product: Product) -> None:
    oldest = _sbom(component, "1")
    newest = _sbom(component, "2")
    _sbom(component, "1", format="spdx")
    release = _latest(sample_product)
    pins, version = set(release.artifacts.values_list("pk", flat=True)), release.collection_version

    oldest.delete()

    release.refresh_from_db()
    assert set(release.artifacts.values_list("pk", flat=True)) == pins
    assert release.collection_version == version

    newest.delete()

    assert _versions(sample_product) == ["spdx sbom 1"]


@pytest.mark.django_db
def test_deleting_several_at_once_pins_the_newest_left(component: Component, sample_product: Product) -> None:
    for version in ("1", "2", "3", "4"):
        _sbom(component, version)

    SBOM.objects.filter(component=component, version__in=["3", "4"]).delete()
    assert _versions(sample_product) == ["cyclonedx sbom 2"]

    with CaptureQueriesContext(connection) as queries:
        component.delete()
    assert _versions(sample_product) == []
    order = str(SBOM.objects.order_by("-created_at", "-id").query).partition(" ORDER BY ")[2]
    assert not [q for q in queries.captured_queries if order in q["sql"]], (
        "a component takes every artifact along, so none has to be looked for"
    )


def _run_together(*work: Callable[[], None]) -> list[BaseException]:
    errors: list[BaseException] = []

    def run(job: Callable[[], None]) -> None:
        try:
            job()
        except BaseException as exc:
            errors.append(exc)
        finally:
            connection.close()

    threads = [threading.Thread(target=run, args=(job,)) for job in work]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(20)
    return errors


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize(("first", "second"), [("3", "2"), ("2", "3")])
def test_the_two_newest_deleted_at_the_same_moment_leave_the_one_before(
    component: Component, sample_product: Product, sample_access_token: AccessToken, first: str, second: str
) -> None:
    sboms = {version: _sbom(component, version) for version in ("1", "2", "3")}
    headers = get_api_headers(sample_access_token)
    deleted = threading.Event()
    answers: list[int] = []

    def delete_and_wait() -> None:
        with transaction.atomic():
            sboms[first].delete()
            deleted.set()
            time.sleep(1)  # the other delete runs into this one

    def delete() -> None:
        assert deleted.wait(10)
        url = reverse("api-1:delete_sbom", kwargs={"sbom_id": sboms[second].id})
        answers.append(Client().delete(url, **headers).status_code)

    assert not _run_together(delete_and_wait, delete)
    assert answers == [204]
    assert _versions(sample_product) == ["cyclonedx sbom 1"]


@pytest.mark.django_db(transaction=True)
def test_an_upload_while_the_newest_is_deleted_leaves_one_sbom_in_the_release(
    component: Component, sample_product: Product
) -> None:
    _sbom(component, "1")
    newest = _sbom(component, "2")
    deleted = threading.Event()

    def delete_and_wait() -> None:
        with transaction.atomic():
            newest.delete()
            deleted.set()
            time.sleep(1)  # the upload runs into this delete

    def upload() -> None:
        assert deleted.wait(10)
        with transaction.atomic():
            _sbom(component, "3")

    assert not _run_together(delete_and_wait, upload)
    assert _versions(sample_product) == ["cyclonedx sbom 3"]


def _wait_for_blocked(count: int) -> None:
    """Return once ``count`` requests wait for a lock."""
    deadline = time.monotonic() + 10
    with connection.cursor() as cursor:
        while time.monotonic() < deadline:
            cursor.execute("SELECT pg_stat_clear_snapshot()")
            cursor.execute(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'"
            )
            if cursor.fetchone()[0] >= count:
                return
            time.sleep(0.05)
    raise AssertionError(f"fewer than {count} requests wait for a lock")


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize(
    ("make", "route", "kind"), [(_sbom, "delete_sbom", "cyclonedx sbom"), (_document, "delete_document", "document")]
)
def test_a_delete_during_waiting_uploads_loses_none_of_them(
    component: Component,
    sample_product: Product,
    sample_access_token: AccessToken,
    make: Callable[[Component, str], Any],
    route: str,
    kind: str,
) -> None:
    """An upload to another component holds the release, and this component's upload and delete wait for it."""
    other = Component.objects.create(name="other", team=sample_product.team)
    sample_product.components.add(other)
    make(other, "1")
    make(component, "1")
    newest = make(component, "2")
    headers = get_api_headers(sample_access_token)
    held = threading.Event()
    answers: list[int] = []

    def upload_to_the_other() -> None:
        with transaction.atomic():
            make(other, "5")
            held.set()
            _wait_for_blocked(2)

    def upload() -> None:
        assert held.wait(10)
        with transaction.atomic():
            make(component, "3")

    def delete() -> None:
        assert held.wait(10)
        _wait_for_blocked(1)
        url = reverse(f"api-1:{route}", kwargs={route.removeprefix("delete_") + "_id": newest.id})
        answers.append(Client().delete(url, **headers).status_code)

    assert not _run_together(upload_to_the_other, upload, delete)
    assert answers == [204]
    assert _versions(sample_product) == [f"{kind} 3", f"{kind} 5"]


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("meanwhile", ["upload", "delete"])
def test_a_component_goes_with_what_it_gains_at_the_same_moment(
    component: Component, sample_product: Product, sample_access_token: AccessToken, meanwhile: str
) -> None:
    """An upload adds an SBOM and a pin. Deleting the newest SBOM adds a pin for the one before it."""
    other = Component.objects.create(name="other", team=sample_product.team)
    sample_product.components.add(other)
    _sbom(component, "1")
    newest = _sbom(component, "2")
    headers = get_api_headers(sample_access_token)
    held = threading.Event()
    answers: list[int] = []

    def upload_to_the_other() -> None:
        with transaction.atomic():
            _sbom(other, "5")
            held.set()
            _wait_for_blocked(2)

    def change() -> None:
        assert held.wait(10)
        with transaction.atomic():
            if meanwhile == "upload":
                _sbom(component, "3")
            else:
                newest.delete()

    def delete_component() -> None:
        assert held.wait(10)
        _wait_for_blocked(1)
        url = reverse("api-1:delete_component", kwargs={"component_id": component.id})
        answers.append(Client().delete(url, **headers).status_code)

    assert not _run_together(upload_to_the_other, change, delete_component)
    assert answers == [204]
    assert not SBOM.objects.filter(component=component.pk).exists()
    assert _versions(sample_product) == ["cyclonedx sbom 5"]
