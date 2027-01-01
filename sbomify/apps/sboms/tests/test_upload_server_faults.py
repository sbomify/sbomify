"""An upload that fails on our side says so, and a document we cannot take is still the sender's 400."""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable

import psycopg2
import pytest
from botocore.exceptions import ClientError, EndpointConnectionError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import OperationalError, connection, transaction
from django.http import HttpResponse
from django.test import Client
from django.urls import reverse
from pytest_mock import MockerFixture

from sbomify.apps.access_tokens.models import AccessToken
from sbomify.apps.core.models import Component
from sbomify.apps.core.tests.fixtures import sample_user  # noqa: F401
from sbomify.apps.documents.models import Document
from sbomify.apps.sboms.models import SBOM
from sbomify.apps.sboms.tests.fixtures import sample_access_token, sample_component  # noqa: F401
from sbomify.apps.sboms.tests.test_apis import get_api_headers
from sbomify.apps.sboms.tests.test_spdx_upload_failure_is_logged import DOCUMENT as SPDX

pytestmark = pytest.mark.django_db

PUT = "sbomify.apps.core.object_store.StorageClient.upload_data_as_file"
UPLOADS = ["cyclonedx", "vex", "spdx", "file", "document"]


def _cyclonedx(**component: str) -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"type": "application", "name": "app", "version": "1.0", **component}},
    }


OPENVEX = {
    "@context": "https://openvex.dev/ns/v0.2.0",
    "@id": "https://example.test/vex",
    "author": "test",
    "timestamp": "2026-01-01T00:00:00Z",
    "version": 1,
    "statements": [{"vulnerability": {"name": "CVE-2026-1"}, "status": "not_affected"}],
}


def _upload(kind: str, component: Component, token: AccessToken, document: dict | None = None) -> HttpResponse:
    client = Client(raise_request_exception=False)
    headers = get_api_headers(token)
    if kind == "document":
        Component.objects.filter(pk=component.pk).update(component_type=Component.ComponentType.DOCUMENT)
        url = f"{reverse('api-1:create_document')}?component_id={component.pk}&name=manual"
        return client.post(url, data=b"text", content_type="application/pdf", **headers)
    if kind == "file":
        content = SimpleUploadedFile("bom.json", json.dumps(document or _cyclonedx()).encode(), "application/json")
        url = reverse("api-1:sbom_upload_file", kwargs={"component_id": component.pk})
        client.force_login(token.user)
        return client.post(url, data={"sbom_file": content})
    route, default = {
        "cyclonedx": ("sbom_upload_cyclonedx", _cyclonedx()),
        "spdx": ("sbom_upload_spdx", SPDX),
        "vex": ("vex_artifact_upload", OPENVEX),
    }[kind]
    url = reverse(f"api-1:{route}", kwargs={"component_id": component.pk})
    return client.post(url, data=json.dumps(document or default), content_type="application/json", **headers)


@pytest.mark.parametrize("kind", UPLOADS)
@pytest.mark.parametrize(
    "fault",
    [
        lambda: EndpointConnectionError(endpoint_url="http://storage"),
        lambda: ClientError({"Error": {"Code": "NoSuchBucket"}}, "PutObject"),
    ],
    ids=["unreachable", "refused"],
)
def test_a_storage_fault_is_not_reported_as_a_bad_document(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,
    kind: str,
    fault: Callable[[], Exception],
) -> None:
    mocker.patch("boto3.resource")
    put = mocker.patch(PUT, side_effect=fault())
    stored = SBOM.objects.count()

    assert _upload(kind, sample_component, sample_access_token).status_code == 500
    assert SBOM.objects.count() == stored and not Document.objects.exists()

    put.side_effect = None
    assert _upload(kind, sample_component, sample_access_token).status_code == 201


@pytest.mark.parametrize("kind", UPLOADS)
def test_a_database_that_goes_away_is_worth_a_retry(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,
    kind: str,
) -> None:
    gone = OperationalError("server closed the connection unexpectedly")
    gone.__cause__ = psycopg2.OperationalError("server closed the connection unexpectedly")
    mocker.patch("boto3.resource")
    mocker.patch(PUT)
    mocker.patch.object(Document if kind == "document" else SBOM, "save", side_effect=gone)
    orphaned = mocker.patch("sbomify.apps.sboms.apis.log_orphaned_object")

    response = _upload(kind, sample_component, sample_access_token)

    assert (response.status_code, response["Retry-After"]) == (503, "5")
    assert "temporarily unavailable" in response.json()["detail"]
    assert orphaned.call_count == (kind != "document")


@pytest.mark.parametrize("kind", UPLOADS)
@pytest.mark.parametrize(
    "fault",
    ["SET TRANSACTION READ ONLY", "ALTER TABLE {table} RENAME COLUMN name TO renamed"],
    ids=["read-only", "missing column"],
)
def test_a_database_that_cannot_take_any_row_is_not_a_bad_document(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,
    kind: str,
    fault: str,
) -> None:
    """A failover leaves the old primary read-only, and a new version can run before its migration."""
    table = (Document if kind == "document" else SBOM)._meta.db_table

    def store(*args: object, **kwargs: object) -> None:
        with connection.cursor() as cursor:
            cursor.execute(fault.format(table=table))

    mocker.patch("boto3.resource")
    mocker.patch(PUT, side_effect=store)

    with transaction.atomic():
        response = _upload(kind, sample_component, sample_access_token)
        transaction.set_rollback(True)  # The fixtures need a database that works again.

    assert response.status_code == 500


@pytest.mark.parametrize("kind", ["cyclonedx", "file"])
@pytest.mark.parametrize(
    "component",
    [
        {"name": "n" * 300},
        # Too long for the index that keeps an artifact unique, which Postgres reports as an operational error.
        {"purl": "pkg:generic/app?checksum=" + "".join(uuid.uuid4().hex for _ in range(400))},
    ],
    ids=["name", "qualifiers"],
)
def test_a_document_whose_values_do_not_fit_stays_a_400(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,
    kind: str,
    component: dict[str, str],
) -> None:
    mocker.patch("boto3.resource")
    mocker.patch(PUT)
    orphaned = mocker.patch("sbomify.apps.sboms.apis.log_orphaned_object")

    response = _upload(kind, sample_component, sample_access_token, _cyclonedx(**component))

    assert (response.status_code, response.json()["detail"]) == (400, "Invalid request")
    orphaned.assert_called_once()
