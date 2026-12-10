"""Regression tests: a rejected (409) signature/provenance upload must not touch S3."""

from __future__ import annotations

import base64
import json

import pytest
from django.test import Client
from pytest_mock.plugin import MockerFixture

from sbomify.apps.access_tokens.models import AccessToken
from sbomify.apps.core.tests.shared_fixtures import get_api_headers

from ..models import SBOM, Component


@pytest.fixture
def signed_sbom(sample_component: Component, sample_access_token: AccessToken):
    sbom = SBOM.objects.create(
        name="sec-fix-sbom",
        version="1.0.0",
        format="spdx",
        format_version="2.3",
        sbom_filename="sec.json",
        component=sample_component,
        source="api",
        sha256_hash="b" * 64,
        signature_blob_key="existing.sig",
        signature_type="pgp-detached",
        provenance_blob_key="existing.provenance.json",
    )
    yield sbom
    sbom.delete()


@pytest.mark.django_db
def test_second_signature_upload_does_not_overwrite_blob(
    signed_sbom: SBOM, sample_access_token: AccessToken, mocker: MockerFixture
) -> None:
    mocker.patch("boto3.resource")
    upload = mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_sbom_signature")

    response = Client().post(
        f"/api/v1/sboms/sbom/{signed_sbom.id}/signature",
        data=b"attacker-sig",
        content_type="application/octet-stream",
        HTTP_X_SIGNATURE_TYPE="cosign-bundle",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 409
    upload.assert_not_called()


@pytest.mark.django_db
def test_second_provenance_upload_does_not_overwrite_blob(
    signed_sbom: SBOM, sample_access_token: AccessToken, mocker: MockerFixture
) -> None:
    mocker.patch("boto3.resource")
    upload = mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_sbom_provenance")
    statement = {
        "_type": "https://in-toto.io/Statement/v0.1",
        "subject": [{"name": "sbom.json", "digest": {"sha256": "b" * 64}}],
        "predicateType": "https://slsa.dev/provenance/v0.2",
        "predicate": {},
    }
    envelope = {
        "payloadType": "application/vnd.in-toto+json",
        "payload": base64.b64encode(json.dumps(statement).encode()).decode(),
        "signatures": [{"sig": "x"}],
    }

    response = Client().post(
        f"/api/v1/sboms/sbom/{signed_sbom.id}/provenance",
        data=json.dumps(envelope).encode(),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 409
    upload.assert_not_called()
