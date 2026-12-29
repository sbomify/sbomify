from __future__ import annotations

import json
import os
import pathlib

import pytest
from django.test import Client, override_settings
from django.urls import reverse
from pytest_mock.plugin import MockerFixture

from sbomify.apps.access_tokens.models import AccessToken
from sbomify.apps.billing.models import BillingPlan
from sbomify.apps.core.tests.shared_fixtures import get_api_headers
from sbomify.apps.teams.fixtures import sample_team_with_owner_member  # noqa: F401
from sbomify.apps.teams.models import ContactProfile, Member

from ..models import SBOM, Component, Product
from .fixtures import (  # noqa: F401
    create_spdx3_test_sbom,
    load_sample_cyclonedx_vex,
    sample_access_token,
    sample_component,
    sample_sbom,
    spdx3_sbom_basic,
)
from .test_views import setup_test_session


@pytest.mark.django_db
def test_sbom_api_is_public(
    sample_product: Product,  # noqa: F811
    sample_sbom: SBOM,  # noqa: F811
):
    client = Client()

    component_uri = reverse("api-1:patch_component", kwargs={"component_id": sample_sbom.component.id})
    product_uri = reverse("api-1:patch_product", kwargs={"product_id": sample_product.id})

    component_get_uri = reverse("api-1:get_component", kwargs={"component_id": sample_sbom.component.id})
    product_get_uri = reverse("api-1:get_product", kwargs={"product_id": sample_product.id})

    setup_test_session(client, sample_product.team, sample_product.team.members.first())

    response = client.patch(component_uri, json.dumps({"visibility": "public"}), content_type="application/json")
    assert response.status_code == 200
    assert response.json()["visibility"] == "public"

    response = client.get(component_get_uri, content_type="application/json")
    assert response.status_code == 200
    assert response.json()["visibility"] == "public"

    response = client.patch(product_uri, json.dumps({"is_public": True}), content_type="application/json")
    assert response.status_code == 200
    assert response.json()["is_public"] is True

    response = client.get(product_get_uri, content_type="application/json")
    assert response.status_code == 200
    assert response.json()["is_public"] is True


@pytest.mark.django_db
def test_sbom_upload_api_spdx(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    mocker.patch("boto3.resource")
    patched_upload_data_as_file = mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")
    SBOM.objects.all().delete()

    test_file_path = pathlib.Path(__file__).parent.resolve() / "test_data/sbomify_trivy.spdx.json"
    sbom_data = open(test_file_path, "r").read()

    client = Client()

    url = reverse("api-1:sbom_upload_spdx", kwargs={"component_id": sample_component.id})
    response = client.post(
        url,
        data=sbom_data,
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    # Assert the response status code and data
    assert response.status_code == 201
    assert "id" in response.json()

    # Verify sbom was uploaded against the default team for the user
    sbom = SBOM.objects.get(id=response.json()["id"])
    assert sbom.component.id == sample_component.id
    assert sbom.sbom_filename == "7a09e41d16c74019cecf78bc61682eafe1147d0d086fae04d562a7eb3b40d623.json"
    assert patched_upload_data_as_file.call_count == 1

    assert SBOM.objects.count() == 1


@pytest.mark.django_db
def test_sbom_upload_api_cyclonedx(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    mocker.patch("boto3.resource")
    patched_upload_data_as_file = mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")

    SBOM.objects.all().delete()

    test_file_path = pathlib.Path(__file__).parent.resolve() / "test_data/sbomify_trivy.cdx.json"
    sbom_data = open(test_file_path, "r").read()

    client = Client()

    url = reverse("api-1:sbom_upload_cyclonedx", kwargs={"component_id": sample_component.id})
    response = client.post(
        url,
        data=sbom_data,
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    # Assert the response status code and data
    assert response.status_code == 201
    assert "id" in response.json()

    # Verify sbom was uploaded against the default team for the user
    sbom = SBOM.objects.get(id=response.json()["id"])
    assert sbom.component.id == sample_component.id
    assert sbom.sbom_filename == "895d8ac5dfda0ce06fca501e1e5a72708bb1af62c3d080f23193588d6e63556e.json"
    assert sbom.format == "cyclonedx"
    assert sbom.format_version == "1.6"
    assert sbom.version == ""
    assert patched_upload_data_as_file.call_count == 1

    assert SBOM.objects.count() == 1


@pytest.mark.django_db
def test_vex_reissues_coexist_latest_by_created_at(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """VEX is re-issued against the same release with no meaningful version, so repeated uploads
    (even byte-identical ones) all succeed and coexist as separate rows; the latest is by
    created_at. SBOM/CBOM keep the duplicate guard (covered elsewhere)."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")
    SBOM.objects.all().delete()

    client = Client()
    url = reverse("api-1:sbom_upload_cyclonedx", kwargs={"component_id": sample_component.id}) + "?bom_type=vex"
    vex_doc = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "metadata": {"component": {"type": "application", "name": "app", "version": "1.0.0"}},
            "vulnerabilities": [
                {"id": "CVE-1", "analysis": {"state": "not_affected", "justification": "code_not_reachable"}}
            ],
        }
    )
    headers = get_api_headers(sample_access_token)

    # Three uploads of the same release's VEX (same component version), all accepted.
    for _ in range(3):
        r = client.post(url, data=vex_doc, content_type="application/json", **headers)
        assert r.status_code == 201, r.content

    vex_rows = SBOM.objects.filter(bom_type="vex")
    assert vex_rows.count() == 3
    # The latest is the newest by created_at (how the VEX loader resolves it).
    latest = vex_rows.order_by("-created_at").first()
    assert latest is not None


@pytest.mark.django_db
def test_guest_cannot_upload_any_artifact(
    guest_api_client,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Guests are external trust-center visitors and publish nothing.

    They briefly held the PUBLISH tier (#468) so a low-trust member could
    contribute artifacts without management rights. That grant is withdrawn: a
    guest holds no capability at all, so plain SBOMs are refused alongside VEX.
    Anyone who needs to contribute gets an internal role."""
    from sbomify.apps.teams.models import Member

    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")
    client, guest_token = guest_api_client
    Member.objects.create(user=guest_token.user, team=sample_component.team, role="guest")
    headers = get_api_headers(guest_token)
    base = reverse("api-1:sbom_upload_cyclonedx", kwargs={"component_id": sample_component.id})
    vex_doc = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "metadata": {"component": {"type": "application", "name": "app", "version": "1.0.0"}},
            "vulnerabilities": [
                {"id": "CVE-1", "analysis": {"state": "not_affected", "justification": "code_not_reachable"}}
            ],
        }
    )
    sbom_doc = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "metadata": {"component": {"type": "application", "name": "app", "version": "3.0.0"}},
            "components": [],
        }
    )

    rv = client.post(base + "?bom_type=vex", data=vex_doc, content_type="application/json", **headers)
    assert rv.status_code == 403, rv.content

    rs = client.post(base, data=sbom_doc, content_type="application/json", **headers)
    assert rs.status_code == 403, rs.content


@pytest.mark.django_db
def test_publish_scoped_token_can_upload_sbom_but_not_vex(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """The artifact:publish / artifact:publish_vex split now lives in token scopes.

    Both actions map to the same role tier, so no *role* distinguishes them any
    more — but the "publish" scope preset deliberately grants artifact:publish
    and withholds artifact:publish_vex, because a VEX rewrites the workspace's
    stored vulnerability posture (dashboards and the public trust center read the
    re-annotated summaries) and a CI upload token should not be able to do that.
    Without this test nothing pins the distinction and the separate action could
    be collapsed away unnoticed.
    """
    from sbomify.apps.core.authz import SCOPE_PRESETS

    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")

    sample_access_token.scopes = SCOPE_PRESETS["publish"]
    sample_access_token.save(update_fields=["scopes"])
    assert "artifact:publish_vex" not in (sample_access_token.scopes or [])

    client = Client()
    headers = get_api_headers(sample_access_token)
    base = reverse("api-1:sbom_upload_cyclonedx", kwargs={"component_id": sample_component.id})
    body = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": {"type": "application", "name": "app", "version": "1.0.0"}},
    }

    sbom_doc = json.dumps({**body, "components": []})
    rs = client.post(base, data=sbom_doc, content_type="application/json", **headers)
    assert rs.status_code == 201, rs.content

    vex_doc = json.dumps(
        {
            **body,
            "vulnerabilities": [
                {"id": "CVE-1", "analysis": {"state": "not_affected", "justification": "code_not_reachable"}}
            ],
        }
    )
    rv = client.post(base + "?bom_type=vex", data=vex_doc, content_type="application/json", **headers)
    assert rv.status_code == 403, rv.content


@pytest.mark.django_db
def test_vex_delete_enqueues_reapply_sbom_delete_does_not(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
    django_capture_on_commit_callbacks,
):
    """Deleting a VEX is the retraction path: the component's stored scans must be
    re-annotated so the deleted document's suppressions are lifted. Deleting a
    plain SBOM must not enqueue a re-apply."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.delete_object")
    send = mocker.patch("sbomify.apps.vulnerability_scanning.tasks.reapply_vex_to_component_scans.send")

    vex = SBOM.objects.create(
        name="vex",
        version="",
        format="cyclonedx",
        format_version="1.6",
        sbom_filename="v.json",
        component=sample_component,
        bom_type="vex",
    )
    plain = SBOM.objects.create(
        name="sbom",
        version="9.9.9",
        format="cyclonedx",
        format_version="1.6",
        sbom_filename="s.json",
        component=sample_component,
    )

    client = Client()
    headers = get_api_headers(sample_access_token)

    with django_capture_on_commit_callbacks(execute=True):
        rv = client.delete(reverse("api-1:delete_sbom", kwargs={"sbom_id": vex.id}), **headers)
    assert rv.status_code == 204, rv.content
    send.assert_called_once_with(str(sample_component.id))

    send.reset_mock()
    with django_capture_on_commit_callbacks(execute=True):
        rs = client.delete(reverse("api-1:delete_sbom", kwargs={"sbom_id": plain.id}), **headers)
    assert rs.status_code == 204, rs.content
    send.assert_not_called()


@pytest.mark.django_db
def test_web_upload_vex_reissue_allowed_and_enqueues_reapply(
    sample_user,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
    django_capture_on_commit_callbacks,
):
    """The web upload endpoint has the same VEX semantics as the API artifact
    endpoint: re-issues coexist (no 409) and each upload enqueues the re-apply."""
    import io

    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_sbom", return_value="stored.json")
    send = mocker.patch("sbomify.apps.vulnerability_scanning.tasks.reapply_vex_to_component_scans.send")
    SBOM.objects.all().delete()

    client = Client()
    client.force_login(sample_user)
    url = reverse("api-1:sbom_upload_file", kwargs={"component_id": sample_component.id}) + "?bom_type=vex"
    vex_doc = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "metadata": {"component": {"type": "application", "name": "app", "version": "1.0.0"}},
            "vulnerabilities": [
                {"id": "CVE-1", "analysis": {"state": "not_affected", "justification": "code_not_reachable"}}
            ],
        }
    ).encode()

    for _ in range(2):
        with django_capture_on_commit_callbacks(execute=True):
            f = io.BytesIO(vex_doc)
            f.name = "doc.vex.cdx.json"
            response = client.post(url, data={"sbom_file": f}, format="multipart")
        assert response.status_code == 201, response.content

    assert SBOM.objects.filter(bom_type="vex").count() == 2
    assert send.call_count == 2


@pytest.mark.django_db
def test_vex_upload_enqueues_async_reapply_sbom_does_not(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
    django_capture_on_commit_callbacks,
):
    """A VEX upload enqueues the re-apply task after commit (async, not sync in the request); a
    plain SBOM upload does not."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")
    SBOM.objects.all().delete()
    send = mocker.patch("sbomify.apps.vulnerability_scanning.tasks.reapply_vex_to_component_scans.send")

    client = Client()
    headers = get_api_headers(sample_access_token)
    base = reverse("api-1:sbom_upload_cyclonedx", kwargs={"component_id": sample_component.id})
    vex_doc = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "serialNumber": "urn:uuid:cccccccc-0000-0000-0000-000000000003",
            "version": 1,
            "metadata": {"component": {"type": "application", "name": "app", "version": "1.0.0"}},
            "vulnerabilities": [
                {"id": "CVE-1", "analysis": {"state": "not_affected", "justification": "code_not_reachable"}}
            ],
        }
    )
    sbom_doc = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "metadata": {"component": {"type": "application", "name": "app", "version": "2.0.0"}},
            "components": [],
        }
    )

    with django_capture_on_commit_callbacks(execute=True):
        rv = client.post(base + "?bom_type=vex", data=vex_doc, content_type="application/json", **headers)
    assert rv.status_code == 201, rv.content
    send.assert_called_once_with(sample_component.id)

    send.reset_mock()
    with django_capture_on_commit_callbacks(execute=True):
        rs = client.post(base, data=sbom_doc, content_type="application/json", **headers)
    assert rs.status_code == 201, rs.content
    send.assert_not_called()  # a plain SBOM does not trigger a VEX re-apply


@pytest.mark.django_db
def test_sbom_upload_api_cyclonedx_1_6_with_manufacturer(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test that CycloneDX 1.6 SBOMs with manufacturer field are accepted."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")

    SBOM.objects.all().delete()

    sbom_data = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "manufacturer": {"name": "Test Manufacturer"},
                        "name": "test-tool",
                        "version": "1.0.0",
                    }
                ]
            },
            "component": {"type": "application", "name": "test-component", "version": "1.0.0"},
        },
    }

    client = Client()
    url = reverse("api-1:sbom_upload_cyclonedx", kwargs={"component_id": sample_component.id})
    response = client.post(
        url,
        data=json.dumps(sbom_data),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 201
    assert "id" in response.json()

    # Verify the SBOM was created correctly
    sbom = SBOM.objects.get(id=response.json()["id"])
    assert sbom.component.id == sample_component.id
    assert sbom.format == "cyclonedx"
    assert sbom.format_version == "1.6"
    assert sbom.name == "test-component"


@pytest.mark.django_db
def test_sbom_upload_api_cyclonedx_1_5(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test that CycloneDX 1.5 SBOMs are still accepted."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")

    SBOM.objects.all().delete()

    sbom_data = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {"component": {"type": "application", "name": "test-component-1.5", "version": "2.0.0"}},
    }

    client = Client()
    url = reverse("api-1:sbom_upload_cyclonedx", kwargs={"component_id": sample_component.id})
    response = client.post(
        url,
        data=json.dumps(sbom_data),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 201
    assert "id" in response.json()

    # Verify the SBOM was created correctly
    sbom = SBOM.objects.get(id=response.json()["id"])
    assert sbom.component.id == sample_component.id
    assert sbom.format == "cyclonedx"
    assert sbom.format_version == "1.5"
    assert sbom.name == "test-component-1.5"


@pytest.mark.django_db
def test_sbom_upload_api_cyclonedx_unsupported_version(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test that unsupported CycloneDX versions are rejected."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")

    SBOM.objects.all().delete()

    sbom_data = {
        "bomFormat": "CycloneDX",
        "specVersion": "2.0",
        "metadata": {},
    }

    client = Client()
    url = reverse("api-1:sbom_upload_cyclonedx", kwargs={"component_id": sample_component.id})
    response = client.post(
        url,
        data=json.dumps(sbom_data),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 400
    assert "Unsupported CycloneDX specVersion" in response.json()["detail"]


@pytest.mark.django_db
def test_sbom_upload_api_cyclonedx_invalid_json(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test that invalid JSON is rejected."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")

    SBOM.objects.all().delete()

    client = Client()
    url = reverse("api-1:sbom_upload_cyclonedx", kwargs={"component_id": sample_component.id})
    response = client.post(
        url,
        data="not valid json{",
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 400
    # Django Ninja returns "Cannot parse request body" for invalid JSON before our function runs
    assert "Invalid JSON" in response.json()["detail"] or "Cannot parse request body" in response.json()["detail"]


@pytest.mark.django_db
def test_sbom_upload_api_cyclonedx_without_metadata_component(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """CycloneDX SBOMs without metadata.component should succeed, falling back to component name."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")

    SBOM.objects.all().delete()

    sbom_data = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": "2026-04-19T00:00:00+00:00",
            "tools": {"components": [{"type": "application", "name": "cyclonedx-py", "version": "7.3.0"}]},
        },
        "components": [
            {"type": "library", "name": "some-lib", "version": "1.0.0", "bom-ref": "some-lib@1.0.0"},
        ],
    }

    client = Client()
    url = reverse("api-1:sbom_upload_cyclonedx", kwargs={"component_id": sample_component.id})
    response = client.post(
        url,
        data=json.dumps(sbom_data),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 201
    sbom = SBOM.objects.get(id=response.json()["id"])
    assert sbom.format == "cyclonedx"
    assert sbom.format_version == "1.6"
    assert sbom.name == sample_component.name
    assert sbom.version == ""


@pytest.mark.django_db
def test_sbom_upload_api_spdx3_without_spdxdocument_name(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """SPDX 3.0.1 SBOMs without SpdxDocument.name should succeed, falling back
    to the sbomify Component name. SpdxDocument.name is OPTIONAL in SPDX 3.0.1
    per Core.SpdxDocument (min-cardinality 0) — the previous behaviour silently
    stored an empty-string SBOM name. Symmetric to the CDX metadata.component
    fallback so both format-3 specs behave the same way on optional fields.
    """
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")

    SBOM.objects.all().delete()

    sbom_data = {
        "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
        "@graph": [
            {
                "type": "CreationInfo",
                "@id": "_:creationInfo",
                "specVersion": "3.0.1",
                "created": "2026-04-19T00:00:00Z",
                "createdBy": ["urn:example:creator"],
            },
            {
                "type": "Organization",
                "creationInfo": "_:creationInfo",
                "spdxId": "urn:example:creator",
                "name": "Test Creator",
            },
            # SpdxDocument deliberately without `name` — spec-legal per 3.0.1.
            {
                "type": "SpdxDocument",
                "creationInfo": "_:creationInfo",
                "spdxId": "urn:example:document",
                "rootElement": ["urn:example:package-primary"],
            },
            {
                "type": "software_Package",
                "creationInfo": "_:creationInfo",
                "spdxId": "urn:example:package-primary",
                "name": "primary-pkg",
                "software_packageVersion": "1.0.0",
                "externalIdentifier": [
                    {
                        "type": "ExternalIdentifier",
                        "externalIdentifierType": "packageUrl",
                        "identifier": "pkg:pypi/primary-pkg@1.0.0",
                    },
                ],
            },
        ],
    }

    client = Client()
    url = reverse("api-1:sbom_upload_spdx", kwargs={"component_id": sample_component.id})
    response = client.post(
        url,
        data=json.dumps(sbom_data),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 201, response.content
    sbom = SBOM.objects.get(id=response.json()["id"])
    assert sbom.format == "spdx"
    assert sbom.format_version == "3.0.1"
    # Fallback kicked in because SpdxDocument had no `name`.
    assert sbom.name == sample_component.name


@pytest.mark.django_db
def test_sbom_upload_api_spdx3_with_spdxdocument_name_is_preserved(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Backward-compat guard: SPDX 3.0.1 SBOMs that DO carry a SpdxDocument.name
    must still use it; the fallback only fires when the name is absent."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")

    SBOM.objects.all().delete()

    explicit_doc_name = "explicit-doc-name"
    sbom_data = {
        "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
        "@graph": [
            {
                "type": "CreationInfo",
                "@id": "_:creationInfo",
                "specVersion": "3.0.1",
                "created": "2026-04-19T00:00:00Z",
                "createdBy": ["urn:example:creator"],
            },
            {
                "type": "Organization",
                "creationInfo": "_:creationInfo",
                "spdxId": "urn:example:creator",
                "name": "Test Creator",
            },
            {
                "type": "SpdxDocument",
                "creationInfo": "_:creationInfo",
                "spdxId": "urn:example:document",
                "name": explicit_doc_name,
                "rootElement": ["urn:example:package-primary"],
            },
            {
                "type": "software_Package",
                "creationInfo": "_:creationInfo",
                "spdxId": "urn:example:package-primary",
                "name": "primary-pkg",
                "software_packageVersion": "1.0.0",
                "externalIdentifier": [
                    {
                        "type": "ExternalIdentifier",
                        "externalIdentifierType": "packageUrl",
                        "identifier": "pkg:pypi/primary-pkg@1.0.0",
                    },
                ],
            },
        ],
    }

    client = Client()
    url = reverse("api-1:sbom_upload_spdx", kwargs={"component_id": sample_component.id})
    response = client.post(
        url,
        data=json.dumps(sbom_data),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 201, response.content
    sbom = SBOM.objects.get(id=response.json()["id"])
    assert sbom.name == explicit_doc_name
    assert sbom.name != sample_component.name


@pytest.mark.django_db
def test_cyclonedx_1_6_manufacturer_field(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test CycloneDX 1.6 specific feature: 'manufacturer' field (vs 1.5's 'manufacture')."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")

    SBOM.objects.all().delete()

    # CycloneDX 1.6 uses 'manufacturer' (correct spelling)
    sbom_data = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "manufacturer": {"name": "Acme Corp", "url": ["https://acme.com"]},  # 1.6: manufacturer
            "component": {"type": "application", "name": "test-app", "version": "1.0.0"},
        },
    }

    client = Client()
    url = reverse("api-1:sbom_upload_cyclonedx", kwargs={"component_id": sample_component.id})
    response = client.post(
        url,
        data=json.dumps(sbom_data),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 201
    sbom = SBOM.objects.get(id=response.json()["id"])
    assert sbom.format_version == "1.6"


@pytest.mark.django_db
def test_cyclonedx_1_5_manufacture_field(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test CycloneDX 1.5 specific feature: 'manufacture' field (typo, fixed in 1.6)."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")

    SBOM.objects.all().delete()

    # CycloneDX 1.5 uses 'manufacture' (missing 'r'), this was a typo fixed in 1.6
    sbom_data = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "manufacture": {"name": "Old Corp"},  # 1.5: manufacture (typo)
            "component": {"type": "application", "name": "legacy-app", "version": "1.0.0"},
        },
    }

    client = Client()
    url = reverse("api-1:sbom_upload_cyclonedx", kwargs={"component_id": sample_component.id})
    response = client.post(
        url,
        data=json.dumps(sbom_data),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 201
    sbom = SBOM.objects.get(id=response.json()["id"])
    assert sbom.format_version == "1.5"


@pytest.mark.django_db
def test_cyclonedx_1_6_declarations_field(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test CycloneDX 1.6 new feature: declarations field for conformance/attestations."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")

    SBOM.objects.all().delete()

    # CycloneDX 1.6 introduced 'declarations' for conformance tracking
    sbom_data = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {"type": "application", "name": "compliant-app", "version": "1.0.0"},
        },
        "declarations": {  # New in 1.6
            "assessors": [
                {
                    "bom-ref": "assessor-1",
                    "thirdParty": False,
                    "organization": {"name": "Internal Security Team"},
                }
            ]
        },
    }

    client = Client()
    url = reverse("api-1:sbom_upload_cyclonedx", kwargs={"component_id": sample_component.id})
    response = client.post(
        url,
        data=json.dumps(sbom_data),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 201
    sbom = SBOM.objects.get(id=response.json()["id"])
    assert sbom.format_version == "1.6"


@pytest.mark.django_db
def test_cyclonedx_1_7_citations_field(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test CycloneDX 1.7 new feature: citations for data attribution tracking."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")

    SBOM.objects.all().delete()

    # CycloneDX 1.7 adds 'citations' for tracking who supplied what data
    sbom_data = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "metadata": {
            "component": {"type": "application", "name": "modern-app", "version": "2.0.0"},
        },
        "citations": [  # New in 1.7
            {
                "timestamp": "2025-11-27T00:00:00Z",
                "pointers": ["/metadata/component/name"],
                "attributedTo": "org-123",
            }
        ],
    }

    client = Client()
    url = reverse("api-1:sbom_upload_cyclonedx", kwargs={"component_id": sample_component.id})
    response = client.post(
        url,
        data=json.dumps(sbom_data),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 201
    sbom = SBOM.objects.get(id=response.json()["id"])
    assert sbom.format == "cyclonedx"
    assert sbom.format_version == "1.7"
    assert sbom.name == "modern-app"


@pytest.mark.django_db
def test_cyclonedx_1_7_distribution_constraints(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test CycloneDX 1.7 new feature: distributionConstraints with TLP classification."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")

    SBOM.objects.all().delete()

    # CycloneDX 1.7 adds distributionConstraints with Traffic Light Protocol (TLP)
    sbom_data = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "metadata": {
            "component": {"type": "application", "name": "sensitive-app", "version": "1.0.0"},
            "distributionConstraints": {  # New in 1.7
                "tlp": "AMBER"  # Traffic Light Protocol classification
            },
        },
    }

    client = Client()
    url = reverse("api-1:sbom_upload_cyclonedx", kwargs={"component_id": sample_component.id})
    response = client.post(
        url,
        data=json.dumps(sbom_data),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 201
    sbom = SBOM.objects.get(id=response.json()["id"])
    assert sbom.format_version == "1.7"


@pytest.mark.django_db
def test_cyclonedx_1_7_patents_in_definitions(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test CycloneDX 1.7 enhancement: patents field added to definitions (not in 1.6)."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")

    SBOM.objects.all().delete()

    # CycloneDX 1.7 adds 'patents' to definitions (1.6 definitions only had standards)
    sbom_data = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "metadata": {
            "component": {"type": "application", "name": "app-with-patents", "version": "1.0.0"},
        },
        "definitions": {
            "patents": []  # New in 1.7 - empty list is valid
        },
    }

    client = Client()
    url = reverse("api-1:sbom_upload_cyclonedx", kwargs={"component_id": sample_component.id})
    response = client.post(
        url,
        data=json.dumps(sbom_data),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 201
    sbom = SBOM.objects.get(id=response.json()["id"])
    assert sbom.format_version == "1.7"


@pytest.mark.django_db
def test_cyclonedx_1_6_rejects_citations_field(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test that CycloneDX 1.6 rejects 'citations' field (only in 1.7+)."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")

    SBOM.objects.all().delete()

    # Try to use 1.7 'citations' field with 1.6 spec
    sbom_data = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {"type": "application", "name": "test-app", "version": "1.0.0"},
        },
        "citations": [  # Not valid in 1.6, only in 1.7+
            {
                "timestamp": "2025-11-27T00:00:00Z",
                "pointers": ["/metadata/component/name"],
                "attributedTo": "org-123",
            }
        ],
    }

    client = Client()
    url = reverse("api-1:sbom_upload_cyclonedx", kwargs={"component_id": sample_component.id})
    response = client.post(
        url,
        data=json.dumps(sbom_data),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    # Should fail validation because 1.6 doesn't allow 'citations'
    assert response.status_code == 400
    detail = response.json()["detail"]
    assert "Invalid CycloneDX 1.6 format" in detail or "Extra inputs are not permitted" in detail


@pytest.mark.django_db
def test_cyclonedx_1_6_definitions_rejects_patents(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test that CycloneDX 1.6 definitions field rejects 'patents' (added in 1.7)."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")

    SBOM.objects.all().delete()

    # Try to use 1.7 'patents' inside definitions with 1.6 spec
    # Note: 1.6 HAS definitions, but only with 'standards', not 'patents'
    sbom_data = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {"type": "application", "name": "test-app", "version": "1.0.0"},
        },
        "definitions": {
            "patents": []  # Not valid in 1.6 definitions, only in 1.7+
        },
    }

    client = Client()
    url = reverse("api-1:sbom_upload_cyclonedx", kwargs={"component_id": sample_component.id})
    response = client.post(
        url,
        data=json.dumps(sbom_data),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    # Should fail validation because 1.6 definitions don't support 'patents'
    assert response.status_code == 400
    detail = response.json()["detail"]
    assert "Invalid CycloneDX 1.6 format" in detail or "Extra inputs are not permitted" in detail


@pytest.mark.django_db
def test_cyclonedx_1_6_rejects_distribution_constraints(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test that CycloneDX 1.6 rejects 'distributionConstraints' field (only in 1.7+)."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")

    SBOM.objects.all().delete()

    # Try to use 1.7 'distributionConstraints' with 1.6 spec
    sbom_data = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {"type": "application", "name": "test-app", "version": "1.0.0"},
            "distributionConstraints": {"tlp": "AMBER"},  # Not valid in 1.6
        },
    }

    client = Client()
    url = reverse("api-1:sbom_upload_cyclonedx", kwargs={"component_id": sample_component.id})
    response = client.post(
        url,
        data=json.dumps(sbom_data),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    # Should fail validation because 1.6 doesn't allow 'distributionConstraints'
    assert response.status_code == 400
    detail = response.json()["detail"]
    assert "Invalid CycloneDX 1.6 format" in detail or "Extra inputs are not permitted" in detail


@pytest.mark.django_db
def test_cyclonedx_1_5_rejects_declarations_field(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test that CycloneDX 1.5 rejects 'declarations' field (only in 1.6+)."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")

    SBOM.objects.all().delete()

    # Try to use 1.6 'declarations' field with 1.5 spec
    sbom_data = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {"type": "application", "name": "test-app", "version": "1.0.0"},
        },
        "declarations": {  # Not valid in 1.5
            "assessors": [{"bom-ref": "assessor-1", "thirdParty": False}]
        },
    }

    client = Client()
    url = reverse("api-1:sbom_upload_cyclonedx", kwargs={"component_id": sample_component.id})
    response = client.post(
        url,
        data=json.dumps(sbom_data),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    # Should fail validation because 1.5 doesn't allow 'declarations'
    assert response.status_code == 400
    detail = response.json()["detail"]
    assert "Invalid CycloneDX 1.5 format" in detail or "Extra inputs are not permitted" in detail


@pytest.mark.django_db
def test_spdx_2_2_with_document_describes(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test SPDX 2.2 with documentDescribes field (deprecated in 2.3, use relationships instead)."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")

    SBOM.objects.all().delete()

    sbom_data = {
        "spdxVersion": "SPDX-2.2",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "test-package-2.2",
        "documentNamespace": "https://example.com/test-2.2",
        "creationInfo": {
            "created": "2023-01-01T00:00:00Z",
            "creators": ["Tool: test-tool"],
        },
        "documentDescribes": ["SPDXRef-Package"],  # Valid in 2.2, deprecated in 2.3
        "packages": [
            {
                "SPDXID": "SPDXRef-Package",
                "name": "test-package-2.2",
                "versionInfo": "1.0.0",
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
            }
        ],
    }

    client = Client()
    url = reverse("api-1:sbom_upload_spdx", kwargs={"component_id": sample_component.id})
    response = client.post(
        url,
        data=json.dumps(sbom_data),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 201
    sbom = SBOM.objects.get(id=response.json()["id"])
    assert sbom.format == "spdx"
    assert sbom.format_version == "2.2"
    assert sbom.name == "test-package-2.2"


@pytest.mark.django_db
def test_spdx_2_3_with_relationships(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test SPDX 2.3 using relationships (preferred over deprecated documentDescribes)."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")

    SBOM.objects.all().delete()

    sbom_data = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "test-package-2.3",
        "documentNamespace": "https://example.com/test-2.3",
        "creationInfo": {
            "created": "2023-01-01T00:00:00Z",
            "creators": ["Tool: test-tool"],
        },
        "packages": [
            {
                "SPDXID": "SPDXRef-Package",
                "name": "test-package-2.3",
                "versionInfo": "1.0.0",
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
            }
        ],
        "relationships": [  # Preferred in 2.3 over documentDescribes
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": "SPDXRef-Package",
            }
        ],
    }

    client = Client()
    url = reverse("api-1:sbom_upload_spdx", kwargs={"component_id": sample_component.id})
    response = client.post(
        url,
        data=json.dumps(sbom_data),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 201
    sbom = SBOM.objects.get(id=response.json()["id"])
    assert sbom.format == "spdx"
    assert sbom.format_version == "2.3"
    assert sbom.name == "test-package-2.3"


@pytest.mark.django_db
def test_spdx_2_3_enhanced_external_ref_types(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test SPDX 2.3 enhanced external reference types (PERSISTENT_ID, PACKAGE_MANAGER)."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")

    SBOM.objects.all().delete()

    sbom_data = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "test-package-2.3",
        "documentNamespace": "https://example.com/test-2.3",
        "creationInfo": {
            "created": "2023-01-01T00:00:00Z",
            "creators": ["Tool: test-tool"],
        },
        "packages": [
            {
                "SPDXID": "SPDXRef-Package",
                "name": "test-package-2.3",
                "versionInfo": "1.0.0",
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE_MANAGER",  # 2.3 allows underscore variant
                        "referenceType": "purl",
                        "referenceLocator": "pkg:npm/test@1.0.0",
                    }
                ],
            }
        ],
    }

    client = Client()
    url = reverse("api-1:sbom_upload_spdx", kwargs={"component_id": sample_component.id})
    response = client.post(
        url,
        data=json.dumps(sbom_data),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 201
    sbom = SBOM.objects.get(id=response.json()["id"])
    assert sbom.format == "spdx"
    assert sbom.format_version == "2.3"


@pytest.mark.django_db
def test_spdx_unsupported_version(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test that unsupported SPDX versions are rejected."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")

    SBOM.objects.all().delete()

    sbom_data = {
        "spdxVersion": "SPDX-4.0",  # Not supported
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "test-package-4.0",
        "documentNamespace": "https://example.com/test-4.0",
        "creationInfo": {
            "created": "2023-01-01T00:00:00Z",
            "creators": ["Tool: test-tool"],
        },
    }

    client = Client()
    url = reverse("api-1:sbom_upload_spdx", kwargs={"component_id": sample_component.id})
    response = client.post(
        url,
        data=json.dumps(sbom_data),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 400
    assert "Unsupported SPDX version: 4.0" in response.json()["detail"]
    assert "2.2, 2.3, 3.0" in response.json()["detail"]  # Lists supported versions


@pytest.mark.django_db
def test_spdx_invalid_version_format(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test that invalid SPDX version format is rejected."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")

    SBOM.objects.all().delete()

    sbom_data = {
        "spdxVersion": "2.3",  # Missing "SPDX-" prefix
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "test-package",
        "creationInfo": {
            "created": "2023-01-01T00:00:00Z",
            "creators": ["Tool: test-tool"],
        },
    }

    client = Client()
    url = reverse("api-1:sbom_upload_spdx", kwargs={"component_id": sample_component.id})
    response = client.post(
        url,
        data=json.dumps(sbom_data),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 400
    assert "Invalid spdxVersion format" in response.json()["detail"]
    assert "Expected format: SPDX-X.X" in response.json()["detail"]


@pytest.mark.django_db
def test_spdx3_upload_api(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test uploading an SPDX 3.0 SBOM via the API endpoint."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")

    SBOM.objects.all().delete()

    sbom_data = create_spdx3_test_sbom(
        package_name="spdx3-test-pkg",
        version="2.0.0",
    )

    client = Client()
    url = reverse("api-1:sbom_upload_spdx", kwargs={"component_id": sample_component.id})
    response = client.post(
        url,
        data=json.dumps(sbom_data),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 201
    sbom = SBOM.objects.get(id=response.json()["id"])
    assert sbom.format == "spdx"
    assert sbom.format_version == "3.0.1"
    assert sbom.version == "2.0.0"
    assert sbom.name == "SBOM for spdx3-test-pkg"


@pytest.mark.django_db
def test_spdx3_upload_file(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test uploading an SPDX 3.0 SBOM via the file upload endpoint."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")

    SBOM.objects.all().delete()

    sbom_data = create_spdx3_test_sbom(
        package_name="spdx3-file-upload",
        version="3.0.0",
    )

    import io

    sbom_bytes = json.dumps(sbom_data).encode("utf-8")
    sbom_file = io.BytesIO(sbom_bytes)
    sbom_file.name = "spdx3-test.json"

    from .test_views import setup_test_session

    client = Client()
    team = sample_component.team
    member = team.members.first()
    setup_test_session(client, team, member)

    url = reverse("api-1:sbom_upload_file", kwargs={"component_id": sample_component.id})
    response = client.post(
        url,
        data={"sbom_file": sbom_file},
    )

    assert response.status_code == 201
    sbom = SBOM.objects.get(id=response.json()["id"])
    assert sbom.format == "spdx"
    assert sbom.format_version == "3.0.1"
    assert sbom.version == "3.0.0"


@pytest.mark.django_db
def test_spdx3_version_extraction(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test that SPDX 3.0 correctly extracts package version from software_packageVersion."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")

    SBOM.objects.all().delete()

    sbom_data = create_spdx3_test_sbom(
        package_name="version-test",
        version="4.5.6-rc1",
    )

    client = Client()
    url = reverse("api-1:sbom_upload_spdx", kwargs={"component_id": sample_component.id})
    response = client.post(
        url,
        data=json.dumps(sbom_data),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 201
    sbom = SBOM.objects.get(id=response.json()["id"])
    assert sbom.version == "4.5.6-rc1"


@pytest.mark.django_db
def test_spdx3_patch_version_accepted(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test that SPDX 3.0.x patch versions (e.g. SPDX-3.0.1) are accepted."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")

    SBOM.objects.all().delete()

    # Test with explicit 3.0.1
    sbom_data = create_spdx3_test_sbom(
        package_name="patch-version-test",
        version="1.0.0",
        spdx_version="SPDX-3.0.1",
    )

    client = Client()
    url = reverse("api-1:sbom_upload_spdx", kwargs={"component_id": sample_component.id})
    response = client.post(
        url,
        data=json.dumps(sbom_data),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 201
    sbom = SBOM.objects.get(id=response.json()["id"])
    assert sbom.format_version == "3.0.1"


@pytest.mark.django_db
def test_spdx3_no_packages_error(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test that SPDX 3.0 SBOM with no packages returns an error."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")

    SBOM.objects.all().delete()

    # Create SBOM with no package elements (spec-compliant @context/@graph format)
    sbom_data = {
        "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
        "@graph": [
            {
                "type": "CreationInfo",
                "@id": "_:creationInfo",
                "specVersion": "3.0.1",
                "created": "2024-01-01T00:00:00Z",
                "createdBy": ["https://example.com/empty#tool"],
            },
            {
                "type": "Tool",
                "creationInfo": "_:creationInfo",
                "spdxId": "https://example.com/empty#tool",
                "name": "test-tool",
            },
            {
                "type": "SpdxDocument",
                "creationInfo": "_:creationInfo",
                "spdxId": "https://example.com/empty",
                "name": "empty-sbom",
                "dataLicense": "https://spdx.org/licenses/CC0-1.0",
                "element": ["https://example.com/empty#tool"],
                "rootElement": ["https://example.com/empty#tool"],
            },
        ],
    }

    client = Client()
    url = reverse("api-1:sbom_upload_spdx", kwargs={"component_id": sample_component.id})
    response = client.post(
        url,
        data=json.dumps(sbom_data),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 400
    assert "No packages" in response.json()["detail"]


@pytest.mark.django_db
def test_spdx3_duplicate_check(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test that duplicate SPDX 3.0 SBOM uploads are rejected."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")

    SBOM.objects.all().delete()

    sbom_data = create_spdx3_test_sbom(
        package_name="dup-test",
        version="1.0.0",
    )

    client = Client()
    url = reverse("api-1:sbom_upload_spdx", kwargs={"component_id": sample_component.id})

    # First upload should succeed
    response = client.post(
        url,
        data=json.dumps(sbom_data),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )
    assert response.status_code == 201

    # Second upload with same version should be rejected
    response = client.post(
        url,
        data=json.dumps(sbom_data),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )
    assert response.status_code == 409
    assert "already exists" in response.json()["detail"]


@pytest.mark.django_db
def test_spdx3_legacy_format_accepted(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test that legacy SPDX 3.0 format (spdxVersion/elements) is still accepted."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")

    SBOM.objects.all().delete()

    sbom_data = create_spdx3_test_sbom(
        package_name="legacy-format-test",
        version="1.0.0",
        spec_compliant=False,
    )

    # Verify this is actually in legacy format
    assert "spdxVersion" in sbom_data
    assert "@context" not in sbom_data

    client = Client()
    url = reverse("api-1:sbom_upload_spdx", kwargs={"component_id": sample_component.id})
    response = client.post(
        url,
        data=json.dumps(sbom_data),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 201
    sbom = SBOM.objects.get(id=response.json()["id"])
    assert sbom.format == "spdx"
    assert sbom.format_version == "3.0.1"
    assert sbom.version == "1.0.0"
    assert sbom.name == "SBOM for legacy-format-test"


@pytest.mark.django_db
def test_get_and_set_component_metadata(sample_component: Component, sample_access_token: AccessToken):  # noqa: F811
    client = Client()

    url = reverse("api-1:get_component_metadata", kwargs={"component_id": sample_component.id})

    # Get unset metadata
    response = client.get(
        url,
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    response_json = response.json()

    assert response_json["id"] == sample_component.id
    assert response_json["name"] == sample_component.name
    assert response_json["supplier"] == {"contacts": []}
    assert response_json["manufacturer"] == {"contacts": []}
    assert response_json["authors"] == []
    assert response_json["licenses"] == []
    assert response_json["lifecycle_phase"] is None
    assert response_json["contact_profile_id"] is None
    assert response_json["contact_profile"] is None
    assert response_json["uses_custom_contact"] is True
    # 10 base fields + 3 lifecycle event fields + vcs_url = 14
    assert response_json["custom_metadata"] == {}
    assert len(response_json.keys()) == 15
    assert response_json["vcs_url"] is None

    # Set component metadata
    component_metadata = {
        "supplier": {
            "name": "Test supplier",
            "url": ["http://supply.org"],
            "address": "1234, Test Street, Test City, Test Country",
            "contacts": [{"name": "C1", "email": "c1@contacts.org", "phone": "2356236236"}],
        },
        "authors": [
            {"name": "A1", "email": "a1@example.org", "phone": "2356235"},
            {"name": "A2", "email": "a2@example.com", "phone": ""},
        ],
        "licenses": ["GPL-1.0", {"name": "custom", "url": "https://custom.com/license", "text": "Custom license text"}],
        "lifecycle_phase": "post-build",
    }

    response = client.patch(
        url,
        json.dumps(component_metadata),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 204

    # Get metadata again and verify it was set
    response = client.get(
        url,
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    response_data = response.json()
    assert response_data["id"] == sample_component.id
    assert response_data["name"] == sample_component.name
    assert response_data["supplier"] == component_metadata["supplier"]
    assert response_data["supplier"]["contacts"] == component_metadata["supplier"]["contacts"]
    assert response_data["authors"] == component_metadata["authors"]
    assert response_data["lifecycle_phase"] == component_metadata["lifecycle_phase"]
    assert len(response_data["licenses"]) == 2
    assert response_data["licenses"][0] == "GPL-1.0"
    assert response_data["licenses"][1]["name"] == "custom"
    assert response_data["licenses"][1]["url"] == "https://custom.com/license"
    assert response_data["licenses"][1]["text"] == "Custom license text"
    assert response_data["contact_profile_id"] is None
    assert response_data["contact_profile"] is None
    assert response_data["uses_custom_contact"] is True


@pytest.mark.django_db
def test_component_metadata_with_contact_profile(
    sample_component: Component,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    client = Client()

    from sbomify.apps.teams.models import ContactEntity, ContactProfileContact

    profile = ContactProfile.objects.create(
        team=sample_component.team,
        name="Shared Profile",
        is_default=True,
    )
    # Create entity with all roles for backward compatibility
    entity = ContactEntity.objects.create(
        profile=profile,
        name="Example Supplier",
        email="profile@example.com",
        phone="+1 555 0100",
        address="123 Example Street",
        website_urls=["https://supplier.example.com"],
        is_manufacturer=True,
        is_supplier=True,
    )
    ContactProfileContact.objects.create(
        entity=entity,
        name="Profile Owner",
        email="owner@example.com",
        phone="555-1000",
    )

    patch_url = reverse("api-1:patch_component_metadata", kwargs={"component_id": sample_component.id})
    response = client.patch(
        patch_url,
        json.dumps({"contact_profile_id": profile.id}),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 204

    get_url = reverse("api-1:get_component_metadata", kwargs={"component_id": sample_component.id})
    response = client.get(
        get_url,
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    response_data = response.json()

    assert response_data["contact_profile_id"] == profile.id
    assert response_data["contact_profile"]["name"] == "Shared Profile"
    assert response_data["uses_custom_contact"] is False
    # Entity is both supplier and manufacturer
    assert response_data["supplier"]["name"] == "Example Supplier"
    assert response_data["supplier"]["address"] == "123 Example Street"
    assert response_data["supplier"]["url"] == ["https://supplier.example.com"]
    assert response_data["supplier"]["contacts"][0]["name"] == "Profile Owner"
    # Manufacturer should also be populated from the same entity
    assert response_data["manufacturer"]["name"] == "Example Supplier"
    assert response_data["manufacturer"]["address"] == "123 Example Street"
    assert response_data["manufacturer"]["url"] == ["https://supplier.example.com"]
    assert response_data["manufacturer"]["contacts"][0]["name"] == "Profile Owner"


@pytest.mark.django_db
def test_component_metadata_separate_manufacturer_supplier(
    sample_component: Component,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test component metadata with separate manufacturer and supplier entities."""
    client = Client()

    from sbomify.apps.teams.models import ContactEntity, ContactProfileContact

    profile = ContactProfile.objects.create(
        team=sample_component.team,
        name="Separate Entities Profile",
        is_default=False,
    )
    # Create manufacturer entity
    manufacturer_entity = ContactEntity.objects.create(
        profile=profile,
        name="Acme Manufacturing Corp",
        email="info@acme-mfg.com",
        phone="+1 555 1000",
        address="100 Factory Lane",
        website_urls=["https://acme-mfg.com"],
        is_manufacturer=True,
        is_supplier=False,
    )
    ContactProfileContact.objects.create(
        entity=manufacturer_entity,
        name="John Manufacturer",
        email="john@acme-mfg.com",
        phone="555-1001",
    )
    # Create supplier entity
    supplier_entity = ContactEntity.objects.create(
        profile=profile,
        name="Global Supply Inc",
        email="info@global-supply.com",
        phone="+1 555 2000",
        address="200 Distribution Road",
        website_urls=["https://global-supply.com"],
        is_manufacturer=False,
        is_supplier=True,
    )
    ContactProfileContact.objects.create(
        entity=supplier_entity,
        name="Jane Supplier",
        email="jane@global-supply.com",
        phone="555-2001",
    )

    patch_url = reverse("api-1:patch_component_metadata", kwargs={"component_id": sample_component.id})
    response = client.patch(
        patch_url,
        json.dumps({"contact_profile_id": profile.id}),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )
    assert response.status_code == 204

    get_url = reverse("api-1:get_component_metadata", kwargs={"component_id": sample_component.id})
    response = client.get(
        get_url,
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    response_data = response.json()

    assert response_data["contact_profile_id"] == profile.id
    assert response_data["uses_custom_contact"] is False

    # Manufacturer should come from manufacturer entity
    assert response_data["manufacturer"]["name"] == "Acme Manufacturing Corp"
    assert response_data["manufacturer"]["address"] == "100 Factory Lane"
    assert response_data["manufacturer"]["url"] == ["https://acme-mfg.com"]
    assert response_data["manufacturer"]["contacts"][0]["name"] == "John Manufacturer"

    # Supplier should come from supplier entity (different from manufacturer)
    assert response_data["supplier"]["name"] == "Global Supply Inc"
    assert response_data["supplier"]["address"] == "200 Distribution Road"
    assert response_data["supplier"]["url"] == ["https://global-supply.com"]
    assert response_data["supplier"]["contacts"][0]["name"] == "Jane Supplier"


@pytest.mark.django_db
def test_component_copy_metadata_api(
    sample_component: Component,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    client = Client()

    # Create another component and set its metadata using the API
    another_component = Component.objects.create(
        name="Another Component",
        team_id=sample_component.team_id,
    )

    # Set metadata via API to ensure it gets stored in native fields
    metadata_url = reverse("api-1:patch_component_metadata", kwargs={"component_id": another_component.id})
    metadata_to_set = {
        "supplier": {
            "name": "Another supplier",
            "url": ["http://another-supply.org"],
            "address": "5678, Another Street, Another City, Another Country",
            "contacts": [{"name": "C2", "email": "c2@contacts.org", "phone": "1234567890"}],
        },
        "authors": [
            {"name": "B1", "email": "b1@example.org", "phone": "9876543210"},
            {"name": "B2", "email": "b2@example.com", "phone": ""},
        ],
        "licenses": ["MIT"],
        "lifecycle_phase": "design",
    }

    response = client.patch(
        metadata_url,
        json.dumps(metadata_to_set),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )
    assert response.status_code == 204

    # Use the new approach: GET source metadata + PATCH target
    # First, get metadata from source component
    source_url = reverse("api-1:get_component_metadata", kwargs={"component_id": another_component.id})
    response = client.get(
        source_url,
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )
    assert response.status_code == 200
    source_metadata = response.json()

    # Remove component-specific fields (id, name) that shouldn't be copied
    metadata_to_copy = {k: v for k, v in source_metadata.items() if k not in ("id", "name")}

    # Then, patch the target component with the copied metadata
    target_url = reverse("api-1:patch_component_metadata", kwargs={"component_id": sample_component.id})
    response = client.patch(
        target_url,
        json.dumps(metadata_to_copy),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 204

    # Verify that sample_component's metadata has been set by checking the API response
    verify_url = reverse("api-1:get_component_metadata", kwargs={"component_id": sample_component.id})
    response = client.get(
        verify_url,
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )
    assert response.status_code == 200
    result_metadata = response.json()

    assert result_metadata["supplier"]["name"] == "Another supplier"
    assert result_metadata["supplier"]["url"] == ["http://another-supply.org"]
    assert result_metadata["supplier"]["contacts"][0]["name"] == "C2"
    assert result_metadata["authors"][0]["name"] == "B1"
    assert result_metadata["licenses"][0] == "MIT"
    assert result_metadata["lifecycle_phase"] == "design"


@pytest.mark.django_db
def test_metadata_enrichment(sample_component: Component, sample_access_token: AccessToken):  # noqa: F811
    client = Client()

    component_metadata = {
        "supplier": {
            "name": "Test supplier",
            "url": ["http://supply.org"],
            "address": "1234, Test Street, Test City, Test Country",
            "contacts": [{"name": "C1", "email": "c1@contacts.org", "phone": "2356236236"}],
        },
        "authors": [
            {"name": "A1", "email": "a1@example.org", "phone": "2356235"},
            {"name": "A2", "email": "a2@example.com", "phone": ""},
        ],
        "licenses": ["GPL-1.0"],
        "lifecycle_phase": "post-build",
    }

    # Use PATCH endpoint to set metadata through native fields
    metadata_url = reverse("api-1:patch_component_metadata", kwargs={"component_id": sample_component.id})
    response = client.patch(
        metadata_url,
        json.dumps(component_metadata),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )
    assert response.status_code == 204

    sbom_metadata = {
        "timestamp": "2024-05-31T13:08:16Z",
        "tools": {"components": [{"type": "application", "author": "anchore", "name": "syft", "version": "1.5.0"}]},
        "component": {
            "bom-ref": "47c818a1c684e4e2",
            "type": "container",
            "name": "alpine",
            "version": "sha256:dac15f325cac528994a5efe78787cd03bdd796979bda52fdd81cf6242db7197f",
        },
        "licenses": [{"license": {"id": "GPL-2.0-only"}}],
    }

    url = reverse(
        "api-1:get_cyclonedx_component_metadata", kwargs={"spec_version": "1.5", "component_id": sample_component.id}
    )

    # Get unset metadata
    response = client.post(
        url,
        content_type="application/json",
        **get_api_headers(sample_access_token),
        data=json.dumps(sbom_metadata),
    )

    assert response.status_code == 200

    response_json = response.json()

    assert response_json["supplier"]["name"] == component_metadata["supplier"]["name"]
    assert response_json["supplier"]["url"][0] == component_metadata["supplier"]["url"][0]
    assert "address" not in response_json["supplier"]  # cyclonedx 1.5 does not have address field
    assert "contact" in response_json["supplier"]

    assert response_json["authors"][0]["name"] == component_metadata["authors"][0]["name"]
    assert response_json["authors"][0]["email"] == component_metadata["authors"][0]["email"]
    assert response_json["authors"][0]["phone"] == component_metadata["authors"][0]["phone"]

    assert response_json["authors"][1]["name"] == component_metadata["authors"][1]["name"]
    assert response_json["authors"][1]["email"] == component_metadata["authors"][1]["email"]
    # Verify enrichment does not set empty fields
    assert "phone" not in response_json["authors"][1]

    assert response_json["timestamp"] == sbom_metadata["timestamp"]
    assert response_json["component"]["bom-ref"] == sbom_metadata["component"]["bom-ref"]
    assert response_json["component"]["type"] == sbom_metadata["component"]["type"]
    assert response_json["component"]["name"] == sbom_metadata["component"]["name"]
    assert response_json["component"]["version"] == sbom_metadata["component"]["version"]

    # Verify license field is not overridden
    assert response_json["licenses"][0]["license"]["id"] == sbom_metadata["licenses"][0]["license"]["id"]

    # Test overrides
    # For this we need to have fields that are present in both sbom and component metadata
    response = client.post(
        url + "?override_metadata=true&sbom_version=1.1.1&override_name=true",
        content_type="application/json",
        **get_api_headers(sample_access_token),
        data=json.dumps(sbom_metadata),
    )

    assert response.status_code == 200

    response_json = response.json()

    assert response_json["supplier"]["name"] == component_metadata["supplier"]["name"]

    assert response_json["authors"][0]["name"] == component_metadata["authors"][0]["name"]

    # Verify license field is overridden
    assert response_json["licenses"][0]["id"] == component_metadata["licenses"][0]

    # Verify version is overridden
    assert response_json["component"]["version"] == "1.1.1"

    # Verify name is overridden
    assert response_json["component"]["name"] == sample_component.name

    # Test override version for cdx 1.5 and 1.6. We've already tested 1.5, so we'll test 1.6 here
    url = reverse(
        "api-1:get_cyclonedx_component_metadata", kwargs={"spec_version": "1.6", "component_id": sample_component.id}
    )

    # Get unset metadata
    response = client.post(
        url + "?override_metadata=true&sbom_version=1.1.1&override_name=true",
        content_type="application/json",
        **get_api_headers(sample_access_token),
        data=json.dumps(sbom_metadata),
    )

    assert response.status_code == 200
    response_json = response.json()
    # Verify version is overridden
    assert response_json["component"]["version"] == "1.1.1"


@pytest.mark.django_db
def test_metadata_enrichment_on_no_component_in_metadata(
    sample_component: Component,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    client = Client()

    component_metadata = {
        "supplier": {
            "name": "Test supplier",
            "url": ["http://supply.org"],
            "address": "1234, Test Street, Test City, Test Country",
            "contacts": [{"name": "C1", "email": "c1@contacts.org", "phone": "2356236236"}],
        },
        "authors": [
            {"name": "A1", "email": "a1@example.org", "phone": "2356235"},
            {"name": "A2", "email": "a2@example.com", "phone": ""},
        ],
        "licenses": ["GPL-1.0"],
        "lifecycle_phase": "post-build",
    }

    sample_component.metadata = component_metadata
    sample_component.save()

    sbom_metadata = {
        "timestamp": "2024-05-31T13:08:16Z",
        "tools": {"components": [{"type": "application", "author": "anchore", "name": "syft", "version": "1.5.0"}]},
        "licenses": [{"license": {"id": "GPL-2.0-only"}}],
    }

    url = reverse(
        "api-1:get_cyclonedx_component_metadata", kwargs={"spec_version": "1.6", "component_id": sample_component.id}
    )

    # Get unset metadata
    response = client.post(
        url + "?sbom_version=1.1.1&override_name=true",
        content_type="application/json",
        **get_api_headers(sample_access_token),
        data=json.dumps(sbom_metadata),
    )

    assert response.status_code == 400
    assert response.json()["detail"] == "Missing required 'component' field in SBOM metadata"


@pytest.mark.django_db
def test_cyclonedx_1_7_metadata_endpoint(
    sample_component: Component,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test CycloneDX 1.7 metadata endpoint with version-specific handling."""
    client = Client()

    # Set component metadata first
    component_metadata = {
        "supplier": {
            "name": "Test Supplier 1.7",
            "url": ["https://supplier17.com"],
            "address": "123 Future Street",
            "contacts": [{"name": "Contact 1.7", "email": "contact@supplier17.com"}],
        },
        "authors": [{"name": "Author 1.7", "email": "author@example.com"}],
        "licenses": ["MIT"],
    }

    url = reverse("api-1:get_component_metadata", kwargs={"component_id": sample_component.id})
    response = client.patch(
        url,
        json.dumps(component_metadata),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )
    assert response.status_code == 204

    # Now test the CycloneDX 1.7 metadata endpoint
    sbom_metadata = {
        "timestamp": "2025-11-27T00:00:00+00:00",
        "component": {
            "bom-ref": "component-1.7",
            "type": "application",
            "name": "test-app-1.7",
            "version": "2.0.0",
        },
    }

    url = reverse(
        "api-1:get_cyclonedx_component_metadata",
        kwargs={"spec_version": "1.7", "component_id": sample_component.id},
    )

    response = client.post(
        url,
        content_type="application/json",
        **get_api_headers(sample_access_token),
        data=json.dumps(sbom_metadata),
    )

    assert response.status_code == 200
    response_json = response.json()

    # Verify 1.7 metadata structure includes component metadata
    # The endpoint merges component metadata with SBOM metadata
    assert response_json["component"]["name"] == "test-app-1.7"
    assert response_json["component"]["version"] == "2.0.0"

    # Component metadata should be included
    if "supplier" in response_json:
        assert response_json["supplier"]["name"] == "Test Supplier 1.7"
        # 1.7 supports PostalAddress (like 1.6)
        if "address" in response_json["supplier"]:
            assert response_json["supplier"]["address"]["streetAddress"] == "123 Future Street"

    # Test version override for 1.7 (should use Version object like 1.6)
    response = client.post(
        url + "?sbom_version=3.0.0",
        content_type="application/json",
        **get_api_headers(sample_access_token),
        data=json.dumps(sbom_metadata),
    )

    assert response.status_code == 200
    response_json = response.json()
    # In 1.7, version should be a Version object (like 1.6)
    assert response_json["component"]["version"] == "3.0.0"


@pytest.mark.django_db
def test_cyclonedx_metadata_with_manufacturer(
    sample_component: Component,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test that manufacturer is included in CycloneDX 1.6+ metadata generation."""
    client = Client()

    from sbomify.apps.teams.models import ContactEntity, ContactProfileContact

    # Create profile with separate manufacturer and supplier entities
    profile = ContactProfile.objects.create(
        team=sample_component.team,
        name="Manufacturer Test Profile",
    )
    manufacturer_entity = ContactEntity.objects.create(
        profile=profile,
        name="Test Manufacturer Inc",
        email="info@test-mfg.com",
        phone="+1 555 3000",
        address="300 Manufacturing Blvd",
        website_urls=["https://test-mfg.com"],
        is_manufacturer=True,
        is_supplier=False,
    )
    ContactProfileContact.objects.create(
        entity=manufacturer_entity,
        name="Mfg Contact",
        email="mfg@test-mfg.com",
        phone="555-3001",
    )
    supplier_entity = ContactEntity.objects.create(
        profile=profile,
        name="Test Supplier LLC",
        email="info@test-supplier.com",
        phone="+1 555 4000",
        address="400 Supply Ave",
        website_urls=["https://test-supplier.com"],
        is_manufacturer=False,
        is_supplier=True,
    )
    ContactProfileContact.objects.create(
        entity=supplier_entity,
        name="Supplier Contact",
        email="supplier@test-supplier.com",
        phone="555-4001",
    )

    # Link contact profile to component
    patch_url = reverse("api-1:patch_component_metadata", kwargs={"component_id": sample_component.id})
    response = client.patch(
        patch_url,
        json.dumps({"contact_profile_id": profile.id}),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )
    assert response.status_code == 204

    # Test CycloneDX 1.6 metadata generation (manufacturer supported)
    sbom_metadata = {
        "timestamp": "2025-12-01T00:00:00+00:00",
        "component": {
            "bom-ref": "test-component",
            "type": "application",
            "name": "test-app",
            "version": "1.0.0",
        },
    }

    url = reverse(
        "api-1:get_cyclonedx_component_metadata",
        kwargs={"spec_version": "1.6", "component_id": sample_component.id},
    )
    response = client.post(
        url,
        content_type="application/json",
        **get_api_headers(sample_access_token),
        data=json.dumps(sbom_metadata),
    )

    assert response.status_code == 200
    response_json = response.json()

    # Verify manufacturer is in the response (CycloneDX 1.6+)
    assert "manufacturer" in response_json
    assert response_json["manufacturer"]["name"] == "Test Manufacturer Inc"
    assert response_json["manufacturer"]["url"] == ["https://test-mfg.com"]
    assert response_json["manufacturer"]["address"]["streetAddress"] == "300 Manufacturing Blvd"
    assert response_json["manufacturer"]["contact"][0]["name"] == "Mfg Contact"
    assert response_json["manufacturer"]["contact"][0]["email"] == "mfg@test-mfg.com"

    # Verify supplier is also present and different
    assert "supplier" in response_json
    assert response_json["supplier"]["name"] == "Test Supplier LLC"
    assert response_json["supplier"]["url"] == ["https://test-supplier.com"]

    # Test CycloneDX 1.5 (manufacturer NOT supported in metadata)
    url_1_5 = reverse(
        "api-1:get_cyclonedx_component_metadata",
        kwargs={"spec_version": "1.5", "component_id": sample_component.id},
    )
    response = client.post(
        url_1_5,
        content_type="application/json",
        **get_api_headers(sample_access_token),
        data=json.dumps(sbom_metadata),
    )

    assert response.status_code == 200
    response_json = response.json()

    # manufacturer should NOT be in 1.5 response
    assert "manufacturer" not in response_json
    # supplier should still be present
    assert "supplier" in response_json
    assert response_json["supplier"]["name"] == "Test Supplier LLC"


@pytest.mark.django_db
def test_get_dashboard_summary_unauthenticated(client: Client):
    """Test that an unauthenticated user receives a 403."""
    url = reverse("api-1:get_dashboard_summary")
    response = client.get(url, content_type="application/json")
    assert response.status_code == 403
    assert response.json()["detail"] == "Authentication required."


@pytest.mark.django_db
def test_get_dashboard_summary_authenticated_no_data(
    sample_user: Member,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
    client: Client,
):
    """Test that an authenticated user with no associated data gets an empty summary."""
    url = reverse("api-1:get_dashboard_summary")
    response = client.get(
        url,
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )
    assert response.status_code == 200
    data = response.json()
    assert data["total_products"] == 0
    assert data["total_components"] == 0
    assert data["latest_uploads"] == []


@pytest.mark.django_db
def test_get_dashboard_summary_authenticated_with_data(
    sample_user: Member,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
    sample_product: Product,  # noqa: F811
    sample_component: Component,  # noqa: F811
    sample_sbom: SBOM,  # noqa: F811
    client: Client,
    sample_team_with_owner_member,  # noqa: F811
):
    """Test that an authenticated user with data gets the correct summary."""
    sample_component.team = sample_team_with_owner_member.team
    sample_component.save()
    sample_sbom.component = sample_component
    sample_sbom.name = "Test SBOM 1"
    sample_sbom.version = "1.0"
    sample_sbom.save()

    SBOM.objects.create(
        name="Test SBOM 2",
        version="2.0",
        component=sample_component,
        format="cyclonedx",
        sbom_filename="test2.json",
        source="test",
    )
    Product.objects.create(name="Product 2", team=sample_team_with_owner_member.team)
    Component.objects.create(name="Component 2", team=sample_team_with_owner_member.team)

    url = reverse("api-1:get_dashboard_summary")
    response = client.get(
        url,
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )
    assert response.status_code == 200
    data = response.json()

    assert data["total_products"] == Product.objects.filter(team=sample_team_with_owner_member.team).count()
    assert data["total_components"] == Component.objects.filter(team=sample_team_with_owner_member.team).count()

    assert len(data["latest_uploads"]) <= 5  # API returns max 5
    assert len(data["latest_uploads"]) > 0  # We created 2

    # Check the content of the first upload (should be the latest one, Test SBOM 2)
    latest_upload = data["latest_uploads"][0]
    assert latest_upload["component_name"] == sample_component.name
    assert latest_upload["sbom_name"] == "Test SBOM 2"
    assert latest_upload["sbom_version"] == "2.0"
    assert "created_at" in latest_upload

    # Check the content of the second upload (Test SBOM 1)
    if len(data["latest_uploads"]) > 1:
        second_latest_upload = data["latest_uploads"][1]
        assert second_latest_upload["component_name"] == sample_component.name
        assert second_latest_upload["sbom_name"] == "Test SBOM 1"
        assert second_latest_upload["sbom_version"] == "1.0"


@pytest.mark.django_db
def test_component_metadata_license_expressions(sample_component: Component, sample_access_token: AccessToken):  # noqa: F811
    """Test that the component metadata API accepts license expressions."""
    client = Client()

    url = reverse("api-1:get_component_metadata", kwargs={"component_id": sample_component.id})

    # Test license expressions with operators
    component_metadata = {
        "supplier": {"contacts": []},
        "authors": [],
        "licenses": ["Apache-2.0 WITH Commons-Clause", "MIT OR GPL-3.0", "BSD-3-Clause"],
        "lifecycle_phase": "pre-build",
    }

    response = client.patch(
        url,
        json.dumps(component_metadata),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 204

    # Get metadata and verify license expressions are preserved
    response = client.get(
        url,
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    response_data = response.json()
    assert response_data["id"] == sample_component.id
    assert response_data["name"] == sample_component.name
    assert len(response_data["licenses"]) == 3
    assert "Apache-2.0 WITH Commons-Clause" in response_data["licenses"]
    assert "MIT OR GPL-3.0" in response_data["licenses"]
    assert "BSD-3-Clause" in response_data["licenses"]


@pytest.mark.django_db
@pytest.mark.parametrize(
    "url_input,expected_output",
    [
        ("https://jdoe.org", ["https://jdoe.org"]),  # Single string should be converted to array
        (["https://jdoe.org"], ["https://jdoe.org"]),  # Array should remain array
        (["https://jdoe.org", "https://backup.org"], ["https://jdoe.org", "https://backup.org"]),  # Multiple URLs
    ],
)
def test_component_metadata_supplier_url_handling(
    sample_component: Component,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
    url_input,
    expected_output,
):
    """Test that supplier URL handling works correctly for both string and array inputs."""
    client = Client()

    url = reverse("api-1:get_component_metadata", kwargs={"component_id": sample_component.id})

    # Test with different URL input formats
    metadata_with_url = {
        "supplier": {
            "contacts": [{"name": "John Doe", "email": "jdoe@example.com", "phone": ""}],
            "name": "Foo Bar Inc",
            "url": url_input,
        },
        "authors": [],
        "licenses": ["Apache-2.0"],
        "lifecycle_phase": None,
    }

    response = client.patch(
        url,
        json.dumps(metadata_with_url),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 204

    # Get metadata and verify URL was handled correctly
    response = client.get(
        url,
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    response_data = response.json()
    assert response_data["id"] == sample_component.id
    assert response_data["name"] == sample_component.name
    assert response_data["supplier"]["url"] == expected_output
    assert response_data["supplier"]["name"] == "Foo Bar Inc"
    assert len(response_data["supplier"]["contacts"]) == 1
    assert response_data["supplier"]["contacts"][0]["name"] == "John Doe"


@pytest.mark.django_db
def test_component_metadata_patch_partial_update(sample_component: Component, sample_access_token: AccessToken):  # noqa: F811
    """Test that PATCH only updates the fields that are provided."""
    client = Client()

    url = reverse("api-1:get_component_metadata", kwargs={"component_id": sample_component.id})

    # First, set some initial metadata
    initial_metadata = {
        "supplier": {
            "name": "Initial Supplier",
            "url": ["https://initial.com"],
            "address": "123 Initial St",
            "contacts": [{"name": "Initial Contact", "email": "initial@example.com", "phone": "123-456-7890"}],
        },
        "authors": [{"name": "Initial Author", "email": "initial@example.com", "phone": "123-456-7890"}],
        "licenses": ["MIT"],
        "lifecycle_phase": "design",
    }

    response = client.patch(
        url,
        json.dumps(initial_metadata),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )
    assert response.status_code == 204

    # Now, only update the lifecycle_phase using PATCH
    partial_update = {"lifecycle_phase": "build"}

    response = client.patch(
        url,
        json.dumps(partial_update),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )
    assert response.status_code == 204

    # Verify that only lifecycle_phase was updated and other fields remain unchanged
    response = client.get(
        url,
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )
    assert response.status_code == 200
    response_data = response.json()

    # Verify lifecycle_phase was updated
    assert response_data["lifecycle_phase"] == "build"

    # Verify other fields remain unchanged
    assert response_data["supplier"]["name"] == "Initial Supplier"
    assert response_data["supplier"]["url"] == ["https://initial.com"]
    assert response_data["authors"][0]["name"] == "Initial Author"
    assert response_data["licenses"] == ["MIT"]


@pytest.mark.django_db
def test_component_metadata_author_information(sample_component: Component, sample_access_token: AccessToken):  # noqa: F811
    """Test that author information can be saved and retrieved correctly."""
    client = Client()

    url = reverse("api-1:get_component_metadata", kwargs={"component_id": sample_component.id})

    # Test with complete author information
    metadata_with_authors = {
        "supplier": {"contacts": [], "name": None, "url": None, "address": None},
        "authors": [
            {"name": "John Doe", "email": "john@example.com", "phone": "123-456-7890"},
            {"name": "Jane Smith", "email": "jane@example.com", "phone": ""},  # Empty phone should work
            {"name": "Bob Wilson", "email": "", "phone": "987-654-3210"},  # Empty email should work
        ],
        "licenses": ["MIT"],
        "lifecycle_phase": None,
    }

    response = client.patch(
        url,
        json.dumps(metadata_with_authors),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 204

    # Get metadata and verify authors were saved correctly
    response = client.get(
        url,
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    response_data = response.json()
    assert response_data["id"] == sample_component.id
    assert response_data["name"] == sample_component.name
    assert len(response_data["authors"]) == 3

    # Verify first author
    assert response_data["authors"][0]["name"] == "John Doe"
    assert response_data["authors"][0]["email"] == "john@example.com"
    assert response_data["authors"][0]["phone"] == "123-456-7890"

    # Verify second author (empty phone)
    assert response_data["authors"][1]["name"] == "Jane Smith"
    assert response_data["authors"][1]["email"] == "jane@example.com"
    assert "phone" not in response_data["authors"][1] or response_data["authors"][1]["phone"] == ""

    # Verify third author (empty email)
    assert response_data["authors"][2]["name"] == "Bob Wilson"
    assert "email" not in response_data["authors"][2] or response_data["authors"][2]["email"] == ""
    assert response_data["authors"][2]["phone"] == "987-654-3210"


@pytest.mark.django_db
def test_component_metadata_includes_profile_authors_in_response(
    sample_component: Component,
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test that the API response includes profile authors in contact_profile.authors for frontend syncing.

    This test verifies the API response structure, not database-level syncing.
    Authors are computed from entity contacts with is_author=True.
    """
    from sbomify.apps.teams.models import ContactEntity, ContactProfile, ContactProfileContact

    client = Client()

    # Create a profile with entity and contacts marked as authors
    profile = ContactProfile.objects.create(
        team=sample_component.team,
        name="Test Profile",
        is_default=False,
    )
    entity = ContactEntity.objects.create(
        profile=profile,
        name="Test Entity",
        email="entity@example.com",
        is_manufacturer=True,
        is_supplier=True,
    )
    ContactProfileContact.objects.create(
        entity=entity,
        name="Profile Author One",
        email="profile1@example.com",
        phone="111-111-1111",
        order=0,
        is_author=True,
    )
    ContactProfileContact.objects.create(
        entity=entity,
        name="Profile Author Two",
        email="profile2@example.com",
        phone="222-222-2222",
        order=1,
        is_author=True,
    )

    # Assign profile to component
    sample_component.contact_profile = profile
    sample_component.save()

    # Get metadata - should return authors from profile (contacts with is_author=True)
    url = reverse("api-1:get_component_metadata", kwargs={"component_id": sample_component.id})
    response = client.get(
        url,
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    response_data = response.json()
    assert response_data["contact_profile_id"] == profile.id
    # Verify profile authors are available in contact_profile field for frontend syncing
    assert "contact_profile" in response_data
    assert "authors" in response_data["contact_profile"]
    assert len(response_data["contact_profile"]["authors"]) == 2
    assert response_data["contact_profile"]["authors"][0]["name"] == "Profile Author One"
    assert response_data["contact_profile"]["authors"][0]["email"] == "profile1@example.com"
    assert response_data["contact_profile"]["authors"][1]["name"] == "Profile Author Two"
    assert response_data["contact_profile"]["authors"][1]["email"] == "profile2@example.com"


@pytest.mark.django_db
def test_component_metadata_api_includes_updated_profile_authors(
    sample_component: Component,
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test that the component metadata API exposes current profile authors in contact_profile.

    This test only verifies that the API response includes the profile's current
    authors in the contact_profile.authors field for frontend consumption. Authors
    are computed from entity contacts with is_author=True.
    """
    from sbomify.apps.teams.models import ContactEntity, ContactProfile, ContactProfileContact

    client = Client()

    # Create a profile with entity and initial author contact
    profile = ContactProfile.objects.create(
        team=sample_component.team,
        name="Test Profile",
        is_default=False,
    )
    entity = ContactEntity.objects.create(
        profile=profile,
        name="Test Entity",
        email="entity@example.com",
        is_manufacturer=True,
        is_supplier=True,
    )
    ContactProfileContact.objects.create(
        entity=entity,
        name="Original Author",
        email="original@example.com",
        order=0,
        is_author=True,
    )

    # Assign profile to component
    sample_component.contact_profile = profile
    sample_component.save()

    # Get metadata - should return initial author
    url = reverse("api-1:get_component_metadata", kwargs={"component_id": sample_component.id})
    response = client.get(
        url,
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )
    assert response.status_code == 200
    response_data = response.json()
    # Verify profile authors are available in contact_profile field
    assert "contact_profile" in response_data
    assert "authors" in response_data["contact_profile"]
    assert len(response_data["contact_profile"]["authors"]) == 1
    assert response_data["contact_profile"]["authors"][0]["name"] == "Original Author"

    # Add new author contact to profile
    ContactProfileContact.objects.create(
        entity=entity,
        name="New Author",
        email="new@example.com",
        order=1,
        is_author=True,
    )

    # Get metadata again - should reflect new author in contact_profile
    response = client.get(
        url,
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )
    assert response.status_code == 200
    response_data = response.json()
    # Verify updated profile authors are available for frontend syncing
    assert len(response_data["contact_profile"]["authors"]) == 2
    assert response_data["contact_profile"]["authors"][0]["name"] == "Original Author"
    assert response_data["contact_profile"]["authors"][1]["name"] == "New Author"


@pytest.mark.django_db
def test_component_metadata_api_returns_empty_authors_when_profile_has_none(
    sample_component: Component,
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test that when a profile has no authors, the API response includes empty authors list.

    This test verifies the API response structure shows empty authors in contact_profile.authors
    when the profile has no contacts marked as authors (is_author=True).
    Note: This does not verify database-level clearing - the API only returns the response structure.
    """
    from sbomify.apps.sboms.models import ComponentAuthor
    from sbomify.apps.teams.models import ContactEntity, ContactProfile, ContactProfileContact

    client = Client()

    # Create component with existing authors
    ComponentAuthor.objects.create(
        component=sample_component,
        name="Component Author",
        email="component@example.com",
        order=0,
    )
    assert sample_component.authors.count() == 1

    # Create a profile with entity and contact but NOT marked as author
    profile = ContactProfile.objects.create(
        team=sample_component.team,
        name="Empty Profile",
        is_default=False,
    )
    entity = ContactEntity.objects.create(
        profile=profile,
        name="Test Entity",
        email="entity@example.com",
        is_manufacturer=True,
        is_supplier=True,
    )
    # Create contact without is_author=True
    ContactProfileContact.objects.create(
        entity=entity,
        name="Non-Author Contact",
        email="noauthor@example.com",
        is_author=False,
    )

    # Assign profile to component
    sample_component.contact_profile = profile
    sample_component.save()

    # Get metadata - should return empty authors list (since no contacts have is_author=True)
    url = reverse("api-1:get_component_metadata", kwargs={"component_id": sample_component.id})
    response = client.get(
        url,
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    response_data = response.json()
    assert response_data["contact_profile_id"] == profile.id
    # Verify profile has no authors (empty list in contact_profile.authors)
    assert "contact_profile" in response_data
    assert "authors" in response_data["contact_profile"]
    assert response_data["contact_profile"]["authors"] == []


# =============================================================================
# COMPONENT LIFECYCLE EVENT TESTS
# =============================================================================


@pytest.mark.django_db
def test_component_metadata_lifecycle_events_in_response(
    sample_component: Component,
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test that component metadata response includes lifecycle event fields."""
    client = Client()
    url = reverse("api-1:get_component_metadata", kwargs={"component_id": sample_component.id})

    response = client.get(
        url,
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    response_data = response.json()

    # Verify lifecycle event fields exist and are null by default
    assert "release_date" in response_data
    assert "end_of_support" in response_data
    assert "end_of_life" in response_data
    assert response_data["release_date"] is None
    assert response_data["end_of_support"] is None
    assert response_data["end_of_life"] is None


@pytest.mark.django_db
def test_component_metadata_set_lifecycle_events(
    sample_component: Component,
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test setting component metadata lifecycle event fields."""
    client = Client()
    url = reverse("api-1:get_component_metadata", kwargs={"component_id": sample_component.id})

    # Set lifecycle event fields
    payload = {
        "release_date": "2024-01-15",
        "end_of_support": "2025-06-30",
        "end_of_life": "2026-12-31",
    }

    response = client.patch(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 204

    # Verify values were set
    response = client.get(
        url,
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    response_data = response.json()

    assert response_data["release_date"] == "2024-01-15"
    assert response_data["end_of_support"] == "2025-06-30"
    assert response_data["end_of_life"] == "2026-12-31"

    # Verify in database
    sample_component.refresh_from_db()
    assert str(sample_component.release_date) == "2024-01-15"
    assert str(sample_component.end_of_support) == "2025-06-30"
    assert str(sample_component.end_of_life) == "2026-12-31"


@pytest.mark.django_db
def test_component_metadata_partial_lifecycle_update(
    sample_component: Component,
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test partially updating component metadata lifecycle event fields."""
    client = Client()
    url = reverse("api-1:get_component_metadata", kwargs={"component_id": sample_component.id})

    # Set only release_date
    payload = {"release_date": "2024-03-01"}

    response = client.patch(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 204

    # Verify release_date was set, others remain null
    response = client.get(
        url,
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    response_data = response.json()

    assert response_data["release_date"] == "2024-03-01"
    assert response_data["end_of_support"] is None
    assert response_data["end_of_life"] is None

    # Now set end_of_support only
    payload = {"end_of_support": "2025-12-31"}

    response = client.patch(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 204

    # Verify both release_date and end_of_support are set
    response = client.get(
        url,
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    response_data = response.json()

    assert response_data["release_date"] == "2024-03-01"
    assert response_data["end_of_support"] == "2025-12-31"
    assert response_data["end_of_life"] is None


@pytest.mark.django_db
def test_component_metadata_clear_lifecycle_events(
    sample_component: Component,
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test clearing component metadata lifecycle event fields."""
    from datetime import date

    # First set values in the database
    sample_component.release_date = date(2024, 1, 15)
    sample_component.end_of_support = date(2025, 6, 30)
    sample_component.end_of_life = date(2026, 12, 31)
    sample_component.save()

    client = Client()
    url = reverse("api-1:get_component_metadata", kwargs={"component_id": sample_component.id})

    # Verify initial values
    response = client.get(
        url,
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    response_data = response.json()
    assert response_data["release_date"] == "2024-01-15"

    # Clear values using PATCH with null
    payload = {
        "release_date": None,
        "end_of_support": None,
        "end_of_life": None,
    }

    response = client.patch(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 204

    # Verify values were cleared
    response = client.get(
        url,
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    response_data = response.json()

    assert response_data["release_date"] is None
    assert response_data["end_of_support"] is None
    assert response_data["end_of_life"] is None

    # Verify in database
    sample_component.refresh_from_db()
    assert sample_component.release_date is None
    assert sample_component.end_of_support is None
    assert sample_component.end_of_life is None


@pytest.mark.django_db
def test_component_metadata_lifecycle_with_other_fields(
    sample_component: Component,
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test setting lifecycle events alongside other component metadata fields."""
    client = Client()
    url = reverse("api-1:get_component_metadata", kwargs={"component_id": sample_component.id})

    # Set lifecycle events along with supplier and lifecycle phase
    payload = {
        "supplier": {
            "name": "Test Supplier",
            "url": ["https://supplier.example.com"],
        },
        "lifecycle_phase": "build",
        "release_date": "2024-02-01",
        "end_of_support": "2025-08-15",
        "end_of_life": "2027-01-31",
    }

    response = client.patch(
        url,
        json.dumps(payload),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 204

    # Verify all fields were set
    response = client.get(
        url,
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    response_data = response.json()

    assert response_data["supplier"]["name"] == "Test Supplier"
    assert response_data["lifecycle_phase"] == "build"
    assert response_data["release_date"] == "2024-02-01"
    assert response_data["end_of_support"] == "2025-08-15"
    assert response_data["end_of_life"] == "2027-01-31"


@pytest.mark.django_db
def test_sbom_upload_file_cyclonedx(
    sample_user,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    mocker.patch("boto3.resource")
    patched_upload_data_as_file = mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")
    SBOM.objects.all().delete()

    test_file_path = pathlib.Path(__file__).parent.resolve() / "test_data/sbomify_trivy.cdx.json"

    client = Client()
    client.force_login(sample_user)

    url = reverse("api-1:sbom_upload_file", kwargs={"component_id": sample_component.id})

    with open(test_file_path, "rb") as f:
        response = client.post(url, data={"sbom_file": f}, format="multipart")

    # Assert the response status code and data
    assert response.status_code == 201
    assert "id" in response.json()

    # Verify SBOM was uploaded
    sbom = SBOM.objects.get(id=response.json()["id"])
    assert sbom.component.id == sample_component.id
    assert sbom.format == "cyclonedx"
    assert sbom.source == "manual_upload"
    assert patched_upload_data_as_file.call_count == 1
    assert SBOM.objects.count() == 1


@pytest.mark.django_db
def test_sbom_upload_file_cyclonedx_without_metadata_component(
    sample_user,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """File upload of CycloneDX without metadata.component should succeed."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")
    SBOM.objects.all().delete()

    sbom_data = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "metadata": {
                "timestamp": "2026-04-19T00:00:00+00:00",
                "tools": {"components": [{"type": "application", "name": "cyclonedx-py", "version": "7.3.0"}]},
            },
            "components": [
                {"type": "library", "name": "some-lib", "version": "1.0.0", "bom-ref": "some-lib@1.0.0"},
            ],
        }
    ).encode()

    from django.core.files.uploadedfile import SimpleUploadedFile

    sbom_file = SimpleUploadedFile("sbom.json", sbom_data, content_type="application/json")

    client = Client()
    client.force_login(sample_user)

    url = reverse("api-1:sbom_upload_file", kwargs={"component_id": sample_component.id})
    response = client.post(url, data={"sbom_file": sbom_file}, format="multipart")

    assert response.status_code == 201
    sbom = SBOM.objects.get(id=response.json()["id"])
    assert sbom.format == "cyclonedx"
    assert sbom.source == "manual_upload"
    assert sbom.name == sample_component.name
    assert sbom.version == ""
    assert SBOM.objects.count() == 1


@pytest.mark.django_db
def test_sbom_upload_file_spdx(
    sample_user,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    mocker.patch("boto3.resource")
    patched_upload_data_as_file = mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")
    SBOM.objects.all().delete()

    test_file_path = pathlib.Path(__file__).parent.resolve() / "test_data/sbomify_trivy.spdx.json"

    client = Client()
    client.force_login(sample_user)

    url = reverse("api-1:sbom_upload_file", kwargs={"component_id": sample_component.id})

    with open(test_file_path, "rb") as f:
        response = client.post(url, data={"sbom_file": f}, format="multipart")

    # Assert the response status code and data
    assert response.status_code == 201
    assert "id" in response.json()

    # Verify SBOM was uploaded
    sbom = SBOM.objects.get(id=response.json()["id"])
    assert sbom.component.id == sample_component.id
    assert sbom.format == "spdx"
    assert sbom.source == "manual_upload"
    assert patched_upload_data_as_file.call_count == 1
    assert SBOM.objects.count() == 1


@pytest.mark.django_db
def test_sbom_upload_file_invalid_format(
    sample_user,  # noqa: F811
    sample_component: Component,  # noqa: F811
):
    client = Client()
    client.force_login(sample_user)

    url = reverse("api-1:sbom_upload_file", kwargs={"component_id": sample_component.id})

    # Create a simple text file with invalid JSON
    from django.core.files.uploadedfile import SimpleUploadedFile

    invalid_file = SimpleUploadedFile("test.json", b"invalid json content", content_type="application/json")

    response = client.post(url, data={"sbom_file": invalid_file}, format="multipart")

    # Assert error response
    assert response.status_code == 400
    assert "Invalid JSON" in response.json()["detail"]


@pytest.mark.django_db
def test_sbom_upload_file_unauthorized(
    sample_component: Component,  # noqa: F811
):
    client = Client()
    # Don't log in user

    url = reverse("api-1:sbom_upload_file", kwargs={"component_id": sample_component.id})

    from django.core.files.uploadedfile import SimpleUploadedFile

    test_file = SimpleUploadedFile("test.json", b'{"test": "data"}', content_type="application/json")

    response = client.post(url, data={"sbom_file": test_file}, format="multipart")

    # Assert unauthorized response
    assert response.status_code == 401


@pytest.mark.django_db
def test_sbom_upload_file_too_large(
    sample_user,  # noqa: F811
    sample_component: Component,  # noqa: F811
):
    client = Client()
    client.force_login(sample_user)

    url = reverse("api-1:sbom_upload_file", kwargs={"component_id": sample_component.id})

    # Patch the max size to 1KB so we can test with a small file
    from unittest.mock import patch

    from django.core.files.uploadedfile import SimpleUploadedFile

    small_content = b"x" * 2048  # 2KB — exceeds the patched 1KB limit
    large_file = SimpleUploadedFile("large.json", small_content, content_type="application/json")

    with patch("sbomify.apps.sboms.apis.SBOM_MAX_UPLOAD_SIZE", 1024):
        response = client.post(url, data={"sbom_file": large_file}, format="multipart")

    # Assert error response
    assert response.status_code == 400
    assert "File size must be" in response.json()["detail"]
    assert "or smaller" in response.json()["detail"]


@pytest.mark.django_db
def test_delete_sbom_api(
    sample_access_token: AccessToken,  # noqa: F811
    sample_sbom: SBOM,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
    django_capture_on_commit_callbacks,
):
    """Test SBOM deletion via API endpoint."""
    mocker.patch("boto3.resource")
    mock_delete_object = mocker.patch("sbomify.apps.core.object_store.StorageClient.delete_object")

    client = Client()

    # Test unauthorized access (no token)
    url = reverse("api-1:delete_sbom", kwargs={"sbom_id": sample_sbom.id})
    response = client.delete(url)
    assert response.status_code == 401

    # Test with valid token and permissions
    with django_capture_on_commit_callbacks(execute=True):
        response = client.delete(
            url,
            **get_api_headers(sample_access_token),
        )

    assert response.status_code == 204
    assert SBOM.objects.filter(id=sample_sbom.id).count() == 0

    # Verify S3 file deletion was attempted
    mock_delete_object.assert_called_once()

    # Test deleting non-existent SBOM
    response = client.delete(
        url,
        **get_api_headers(sample_access_token),
    )
    assert response.status_code == 404


@pytest.mark.django_db
def test_delete_sbom_api_forbidden(
    sample_sbom: SBOM,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test SBOM deletion with insufficient permissions."""
    mocker.patch("boto3.resource")

    # Create a different user and access token without permissions
    from django.contrib.auth import get_user_model

    from sbomify.apps.access_tokens.models import AccessToken
    from sbomify.apps.access_tokens.utils import create_personal_access_token
    from sbomify.apps.core.tests.shared_fixtures import get_api_headers

    User = get_user_model()
    other_user = User.objects.create_user(username="otheruser", password="password")
    token_str = create_personal_access_token(other_user)
    other_token = AccessToken.objects.create(user=other_user, encoded_token=token_str, description="Test Token")

    client = Client()
    url = reverse("api-1:delete_sbom", kwargs={"sbom_id": sample_sbom.id})

    response = client.delete(
        url,
        **get_api_headers(other_token),
    )

    assert response.status_code == 403
    assert SBOM.objects.filter(id=sample_sbom.id).count() == 1  # SBOM should still exist


@pytest.mark.django_db
def test_get_dashboard_summary_with_product_filter(
    sample_user: Member,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
    sample_team_with_owner_member,  # noqa: F811
    client: Client,
):
    """Test that product filtering works correctly in dashboard summary."""
    from sbomify.apps.sboms.models import SBOM, Component, Product, ProductComponent

    team = sample_team_with_owner_member.team

    product1 = Product.objects.create(name="Product 1", team=team)
    component1a = Component.objects.create(name="Component 1A", team=team)
    component1b = Component.objects.create(name="Component 1B", team=team)
    component1c = Component.objects.create(name="Component 1C", team=team)
    ProductComponent.objects.create(product=product1, component=component1a)
    ProductComponent.objects.create(product=product1, component=component1b)
    ProductComponent.objects.create(product=product1, component=component1c)

    product2 = Product.objects.create(name="Product 2", team=team)
    component2 = Component.objects.create(name="Component 2", team=team)
    ProductComponent.objects.create(product=product2, component=component2)

    SBOM.objects.create(
        name="Test SBOM",
        version="1.0",
        component=component1a,
        format="cyclonedx",
        sbom_filename="test.json",
        source="test",
    )

    url = reverse("api-1:get_dashboard_summary")
    response = client.get(
        f"{url}?product_id={product1.id}",
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )
    assert response.status_code == 200
    data = response.json()

    assert data["total_products"] == 1
    assert data["total_components"] == 3
    assert len(data["latest_uploads"]) == 1


@pytest.mark.django_db
def test_patch_public_status_billing_plan_restrictions(
    sample_product: Product,  # noqa: F811
    sample_component: Component,  # noqa: F811
    sample_access_token: AccessToken,  # noqa: F811
):
    """Test that billing plan restrictions are enforced for public status toggling."""
    client = Client()

    community_plan = BillingPlan.objects.create(
        key="community",
        name="Community",
        description="Free plan",
        max_products=1,
        max_components=5,
    )

    business_plan = BillingPlan.objects.create(
        key="business",
        name="Business",
        description="Business plan for medium teams",
        max_products=5,
        max_components=200,
    )

    team = sample_product.team
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])
    setup_test_session(client, team, team.members.first())

    component_uri = reverse("api-1:patch_component", kwargs={"component_id": sample_component.id})
    product_uri = reverse("api-1:patch_product", kwargs={"product_id": sample_product.id})

    # Community: cannot make items private
    team.billing_plan = community_plan.key
    team.save()

    for uri in [component_uri, product_uri]:
        client.patch(
            uri,
            json.dumps({"is_public": True}),
            content_type="application/json",
            **get_api_headers(sample_access_token),
        )

    response = client.patch(
        component_uri,
        json.dumps({"is_public": False}),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )
    assert response.status_code == 403
    assert "Community plan users cannot make items private" in response.json()["detail"]

    response = client.patch(
        product_uri,
        json.dumps({"is_public": False}),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )
    assert response.status_code == 403
    assert "Community plan users cannot make items private" in response.json()["detail"]

    response = client.patch(
        component_uri,
        json.dumps({"visibility": "public"}),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )
    assert response.status_code == 200
    assert response.json()["visibility"] == "public"

    # Business: can make items private
    team.billing_plan = business_plan.key
    team.save()

    response = client.patch(
        product_uri,
        json.dumps({"is_public": False}),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )
    assert response.status_code == 200, f"Failed for product: {response.content}"
    assert response.json()["is_public"] is False

    response = client.patch(
        component_uri,
        json.dumps({"visibility": "private"}),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )
    assert response.status_code == 200, f"Failed for component: {response.content}"
    assert response.json()["visibility"] == "private"

    response = client.patch(
        component_uri,
        json.dumps({"visibility": "public"}),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )
    assert response.status_code == 200
    assert response.json()["visibility"] == "public"

    response = client.patch(
        product_uri,
        json.dumps({"is_public": True}),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )
    assert response.status_code == 200
    assert response.json()["is_public"] is True

    # No plan: cannot make items private
    team.billing_plan = None
    team.save()
    product = Product.objects.get(pk=sample_product.id)
    component = Component.objects.get(pk=sample_component.id)

    response = client.patch(
        product_uri,
        json.dumps({"is_public": False}),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )
    assert response.status_code == 403
    assert "cannot make items private" in response.json()["detail"]
    product.refresh_from_db()
    assert product.is_public is True

    response = client.patch(
        component_uri,
        json.dumps({"visibility": "private"}),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )
    assert response.status_code == 403
    assert "cannot make items private" in response.json()["detail"]
    component.refresh_from_db()
    assert component.visibility == Component.Visibility.PUBLIC


@pytest.mark.django_db
def test_patch_public_status_enterprise_plan_unrestricted(
    sample_component: Component,  # noqa: F811
):
    """Test that enterprise plan users have no restrictions on public status."""
    client = Client()

    # Create enterprise plan
    enterprise_plan = BillingPlan.objects.create(
        key="enterprise",
        name="Enterprise",
        description="Enterprise plan",
        max_products=None,
        max_components=None,
    )

    # Set up session
    team = sample_component.team
    team.billing_plan = enterprise_plan.key
    team.save()

    setup_test_session(client, team, team.members.first())

    component_uri = reverse("api-1:patch_component", kwargs={"component_id": sample_component.id})

    # Enterprise users should be able to make items private
    response = client.patch(component_uri, json.dumps({"visibility": "private"}), content_type="application/json")
    assert response.status_code == 200
    assert response.json()["visibility"] == "private"

    # And back to public
    response = client.patch(component_uri, json.dumps({"visibility": "public"}), content_type="application/json")
    assert response.status_code == 200
    assert response.json()["visibility"] == "public"


@pytest.mark.django_db
@override_settings(BILLING=False)
def test_community_plan_restriction_bypassed_when_billing_disabled(sample_component, sample_access_token):  # noqa: F811
    """Test that public status restrictions are bypassed when billing is disabled."""
    client = Client()

    # Make component public
    url = reverse("api-1:patch_component", kwargs={"component_id": sample_component.id})
    response = client.patch(
        url,
        json.dumps({"visibility": "public"}),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 200
    assert response.json()["visibility"] == "public"


@pytest.mark.django_db
def test_download_sbom_public_success(
    client: Client,
    sample_team_with_owner_member,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test successful public SBOM download without authentication."""
    # Create a public BOM component
    public_component = Component.objects.create(
        name="Public SBOM Component",
        team=sample_team_with_owner_member.team,
        component_type=Component.ComponentType.BOM,
        visibility=Component.Visibility.PUBLIC,
    )

    public_sbom = SBOM.objects.create(
        name="Public SBOM",
        version="1.0",
        sbom_filename="public_sbom.json",
        component=public_component,
        source="manual_upload",
        format="cyclonedx",
        format_version="1.6",
    )

    # Mock S3 client
    mock_get_sbom_data = mocker.patch("sbomify.apps.core.object_store.StorageClient.get_sbom_data")
    mock_get_sbom_data.return_value = b'{"name": "public sbom content"}'

    response = client.get(reverse("api-1:download_sbom", kwargs={"sbom_id": public_sbom.id}))

    assert response.status_code == 200
    assert response.content == b'{"name": "public sbom content"}'
    assert response["Content-Type"] == "application/json"
    assert f'attachment; filename="{public_sbom.name}.json"' in response["Content-Disposition"]


@pytest.mark.django_db
def test_download_sbom_public_by_uuid(
    client: Client,
    sample_team_with_owner_member,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test public SBOM download using UUID instead of internal ID."""
    public_component = Component.objects.create(
        name="Public SBOM Component",
        team=sample_team_with_owner_member.team,
        component_type=Component.ComponentType.BOM,
        visibility=Component.Visibility.PUBLIC,
    )

    public_sbom = SBOM.objects.create(
        name="Public SBOM",
        version="1.0",
        sbom_filename="public_sbom.json",
        component=public_component,
        source="manual_upload",
        format="cyclonedx",
        format_version="1.6",
    )

    mock_get_sbom_data = mocker.patch("sbomify.apps.core.object_store.StorageClient.get_sbom_data")
    mock_get_sbom_data.return_value = b'{"name": "public sbom content"}'

    response = client.get(reverse("api-1:download_sbom", kwargs={"sbom_id": str(public_sbom.uuid)}))

    assert response.status_code == 200
    assert response.content == b'{"name": "public sbom content"}'
    assert response["Content-Type"] == "application/json"
    assert f'attachment; filename="{public_sbom.name}.json"' in response["Content-Disposition"]


@pytest.mark.django_db
def test_download_sbom_private_success(
    client: Client,
    sample_user,  # noqa: F811
    sample_sbom: SBOM,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test successful private SBOM download with authentication."""
    # Mock S3 client
    mock_get_sbom_data = mocker.patch("sbomify.apps.core.object_store.StorageClient.get_sbom_data")
    mock_get_sbom_data.return_value = b'{"name": "private sbom content"}'

    # Set up session with team access
    setup_test_session(client, sample_sbom.component.team, sample_sbom.component.team.members.first())

    response = client.get(reverse("api-1:download_sbom", kwargs={"sbom_id": sample_sbom.id}))

    assert response.status_code == 200
    assert response.content == b'{"name": "private sbom content"}'
    assert response["Content-Type"] == "application/json"
    assert f'attachment; filename="{sample_sbom.name}.json"' in response["Content-Disposition"]


@pytest.mark.django_db
def test_download_sbom_private_forbidden(
    client: Client,
    sample_sbom: SBOM,  # noqa: F811
):
    """Test that private SBOMs cannot be downloaded without authentication."""
    response = client.get(reverse("api-1:download_sbom", kwargs={"sbom_id": sample_sbom.id}))

    assert response.status_code == 403
    data = response.json()
    assert "Access denied" in data["detail"]


@pytest.mark.django_db
def test_download_sbom_not_found(
    client: Client,
):
    """Test downloading non-existent SBOM."""
    response = client.get(reverse("api-1:download_sbom", kwargs={"sbom_id": "non-existent"}))

    assert response.status_code == 404
    data = response.json()
    assert "SBOM not found" in data["detail"]


@pytest.mark.django_db
def test_download_sbom_not_found_by_uuid(
    client: Client,
):
    """Test downloading SBOM with valid UUID format that doesn't exist."""
    response = client.get(reverse("api-1:download_sbom", kwargs={"sbom_id": "00000000-0000-0000-0000-000000000000"}))

    assert response.status_code == 404
    data = response.json()
    assert "SBOM not found" in data["detail"]


@pytest.mark.django_db
def test_download_sbom_file_not_found(
    client: Client,
    sample_user,  # noqa: F811
    sample_component: Component,  # noqa: F811
):
    """Test download when SBOM has no filename."""
    # Create SBOM without filename
    sbom = SBOM.objects.create(
        name="SBOM Without File",
        version="1.0",
        sbom_filename="",  # No filename
        component=sample_component,
        source="manual_upload",
        format="cyclonedx",
        format_version="1.6",
    )

    # Set up session with team access
    setup_test_session(client, sample_component.team, sample_component.team.members.first())

    response = client.get(reverse("api-1:download_sbom", kwargs={"sbom_id": sbom.id}))

    assert response.status_code == 404
    data = response.json()
    assert "SBOM file not found" in data["detail"]


@pytest.mark.django_db
def test_download_sbom_s3_file_not_found(
    client: Client,
    sample_user,  # noqa: F811
    sample_sbom: SBOM,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test download when S3 file doesn't exist."""
    # Mock S3 client to return None (file not found)
    mock_get_sbom_data = mocker.patch("sbomify.apps.core.object_store.StorageClient.get_sbom_data")
    mock_get_sbom_data.return_value = None

    # Set up session with team access
    setup_test_session(client, sample_sbom.component.team, sample_sbom.component.team.members.first())

    response = client.get(reverse("api-1:download_sbom", kwargs={"sbom_id": sample_sbom.id}))

    assert response.status_code == 404
    data = response.json()
    assert "SBOM file not found" in data["detail"]


@pytest.mark.django_db
def test_download_sbom_s3_error(
    client: Client,
    sample_user,  # noqa: F811
    sample_sbom: SBOM,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test download handling when S3 raises an error."""
    # Mock S3 client to raise an exception
    mock_get_sbom_data = mocker.patch("sbomify.apps.core.object_store.StorageClient.get_sbom_data")
    mock_get_sbom_data.side_effect = Exception("S3 download failed")

    # Set up session with team access
    setup_test_session(client, sample_sbom.component.team, sample_sbom.component.team.members.first())

    response = client.get(reverse("api-1:download_sbom", kwargs={"sbom_id": sample_sbom.id}))

    assert response.status_code == 500
    data = response.json()
    assert "Error retrieving SBOM" in data["detail"]


@pytest.mark.django_db
def test_download_sbom_with_fallback_filename(
    client: Client,
    sample_user,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """Test download with SBOM that has no name (fallback to sbom UUID)."""
    # Mock S3 client
    mock_get_sbom_data = mocker.patch("sbomify.apps.core.object_store.StorageClient.get_sbom_data")
    mock_get_sbom_data.return_value = b'{"name": "test sbom content"}'

    # Create SBOM with empty name
    sbom = SBOM.objects.create(
        name="",
        version="1.0",
        sbom_filename="test_file.json",
        component=sample_component,
        source="manual_upload",
        format="cyclonedx",
        format_version="1.6",
    )

    # Set up session with team access
    setup_test_session(client, sample_component.team, sample_component.team.members.first())

    response = client.get(reverse("api-1:download_sbom", kwargs={"sbom_id": sbom.id}))

    assert response.status_code == 200
    assert response.content == b'{"name": "test sbom content"}'
    assert f'attachment; filename="sbom_{sbom.uuid}.json"' in response["Content-Disposition"]


@pytest.mark.django_db
@pytest.mark.parametrize("signed", [False, True])
def test_download_sbom_name_outside_latin_1_stays_an_attachment(
    client: Client,
    sample_team_with_owner_member,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
    signed: bool,
):
    """A name the header cannot carry as written is percent-encoded, not MIME-encoded."""
    from sbomify.apps.sboms.utils import make_download_token

    public_component = Component.objects.create(
        name="Public SBOM Component",
        team=sample_team_with_owner_member.team,
        component_type=Component.ComponentType.BOM,
        visibility=Component.Visibility.PUBLIC,
    )
    sbom = SBOM.objects.create(
        name='€ "quoted"',
        version="1.0",
        sbom_filename="public_sbom.json",
        component=public_component,
        source="manual_upload",
        format="cyclonedx",
        format_version="1.6",
    )
    mocker.patch("sbomify.apps.core.object_store.StorageClient.get_sbom_data", return_value=b"{}")

    if signed:
        token = make_download_token(sbom.id, "0")
        url = reverse("api-1:download_sbom_signed", kwargs={"sbom_id": sbom.id}) + f"?token={token}"
    else:
        url = reverse("api-1:download_sbom", kwargs={"sbom_id": sbom.id})
    response = client.get(url)

    assert response.status_code == 200
    assert response["Content-Disposition"] == "attachment; filename*=utf-8''%E2%82%AC%20%22quoted%22.json"


@pytest.mark.django_db
def test_delete_sbom_api_admin_allowed(sample_sbom: SBOM):  # noqa: F811
    """Deleting an SBOM is the DELETE tier (owner + admin)."""
    from django.contrib.auth import get_user_model

    from sbomify.apps.teams.models import Member

    team = sample_sbom.component.team
    admin = get_user_model().objects.create_user(username="admin-del-sbom-user", password="x")
    Member.objects.create(user=admin, team=team, role="admin")

    client = Client()
    client.force_login(admin)
    response = client.delete(reverse("api-1:delete_sbom", kwargs={"sbom_id": sample_sbom.id}))

    assert response.status_code == 204
    assert not SBOM.objects.filter(id=sample_sbom.id).exists()


@pytest.mark.django_db
def test_cyclonedx_upload_autodetects_cbom_bom_type(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """A pure CycloneDX CBOM (every component a crypto asset) is auto-tagged bom_type=cbom."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")
    SBOM.objects.all().delete()

    cbom_path = pathlib.Path(__file__).parent.resolve() / "test_data/cbom_sample_1.7.cdx.json"
    client = Client()
    url = reverse("api-1:sbom_upload_cyclonedx", kwargs={"component_id": sample_component.id})
    resp = client.post(
        url,
        data=cbom_path.read_text(),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )
    assert resp.status_code == 201
    sbom = SBOM.objects.get(id=resp.json()["id"])
    assert sbom.bom_type == "cbom"
    assert sbom.has_crypto_assets is True


@pytest.mark.django_db
def test_cyclonedx_upload_rejects_a_vex_declared_as_sbom(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """A VEX validates as CycloneDX, because the spec makes both components and
    vulnerabilities optional. Stored as bom_type=sbom it was scanned and then
    scored against NTIA, BSI and FDA as though its empty inventory were real."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")
    SBOM.objects.all().delete()

    client = Client()
    url = reverse("api-1:sbom_upload_cyclonedx", kwargs={"component_id": sample_component.id})
    resp = client.post(
        url,
        data=json.dumps(load_sample_cyclonedx_vex()),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert resp.status_code == 400
    assert "VEX" in resp.json()["detail"]
    assert SBOM.objects.count() == 0


@pytest.mark.django_db
def test_cyclonedx_upload_keeps_accepting_a_vex_declared_as_vex(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """The guard is about the declared type disagreeing with the document, so
    the same document goes in fine when it is declared for what it is."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")
    SBOM.objects.all().delete()

    client = Client()
    url = reverse("api-1:sbom_upload_cyclonedx", kwargs={"component_id": sample_component.id})
    resp = client.post(
        url + "?bom_type=vex",
        data=json.dumps(load_sample_cyclonedx_vex()),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert resp.status_code == 201, resp.content
    assert SBOM.objects.get(id=resp.json()["id"]).bom_type == "vex"


@pytest.mark.django_db
def test_cyclonedx_upload_document_carrying_both_stays_an_sbom(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """An inventory that also carries vulnerability statements is a VDR. Its
    components are real, so every assessment that reads them still runs."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")
    SBOM.objects.all().delete()

    document = load_sample_cyclonedx_vex()
    document["components"] = [{"type": "library", "name": "lodash", "version": "4.17.15"}]

    client = Client()
    url = reverse("api-1:sbom_upload_cyclonedx", kwargs={"component_id": sample_component.id})
    resp = client.post(
        url,
        data=json.dumps(document),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert resp.status_code == 201, resp.content
    assert SBOM.objects.get(id=resp.json()["id"]).bom_type == "sbom"


@pytest.mark.django_db
def test_vex_artifact_upload_accepts_a_vex_that_lists_components(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """The ordinary shape: a VEX lists the components its affects entries point
    at. Requiring an empty inventory of a VEX would refuse most real ones."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")
    SBOM.objects.all().delete()

    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": {"type": "application", "name": "app", "version": "1.0.0"}},
        "components": [
            {"type": "library", "bom-ref": "pkg:npm/lodash@4.17.15", "name": "lodash", "version": "4.17.15"}
        ],
        "vulnerabilities": [
            {
                "id": "CVE-2021-23337",
                "analysis": {"state": "not_affected", "justification": "code_not_reachable"},
                "affects": [{"ref": "pkg:npm/lodash@4.17.15"}],
            }
        ],
    }

    client = Client()
    url = reverse("api-1:vex_artifact_upload", kwargs={"component_id": sample_component.id})
    resp = client.post(
        url,
        data=json.dumps(document),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert resp.status_code == 201, resp.content
    assert SBOM.objects.get(id=resp.json()["id"]).bom_type == "vex"


@pytest.mark.django_db
def test_upload_file_rejects_an_inventory_declared_as_vex(
    sample_user,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """The session upload takes the type from a dropdown, so the mismatch runs
    both ways and this path needs the guard the API route has."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")
    SBOM.objects.all().delete()

    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": {"type": "application", "name": "app", "version": "1.0.0"}},
        "components": [{"type": "library", "name": "lodash", "version": "4.17.15"}],
    }

    from django.core.files.uploadedfile import SimpleUploadedFile

    client = Client()
    setup_test_session(client, sample_component.team, sample_component.team.members.first())
    upload = SimpleUploadedFile("doc.json", json.dumps(document).encode(), content_type="application/json")
    resp = client.post(
        f"/api/v1/sboms/upload-file/{sample_component.id}?bom_type=vex",
        {"sbom_file": upload},
    )

    assert resp.status_code == 400
    assert "not a VEX" in resp.json()["detail"]
    assert SBOM.objects.count() == 0


@pytest.mark.django_db
def test_vex_artifact_upload_rejects_a_plain_sbom(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """The inverse of the same confusion: detect_vex_format answers which
    format a document is written in, not whether it is a VEX, so an inventory
    posted here was stored as one and rewrote the component's posture."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")
    SBOM.objects.all().delete()

    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": {"type": "application", "name": "app", "version": "1.0.0"}},
        "components": [{"type": "library", "name": "lodash", "version": "4.17.15"}],
    }

    client = Client()
    url = reverse("api-1:vex_artifact_upload", kwargs={"component_id": sample_component.id})
    resp = client.post(
        url,
        data=json.dumps(document),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert resp.status_code == 400
    assert "SBOM" in resp.json()["detail"]
    assert SBOM.objects.count() == 0


@pytest.mark.django_db
def test_cyclonedx_upload_mixed_document_stays_sbom(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """A software SBOM with embedded crypto assets keeps bom_type=sbom (both pipelines run on it)."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")
    SBOM.objects.all().delete()

    mixed_path = pathlib.Path(__file__).parent.resolve() / "test_data/cbom_sample_1.6.cdx.json"
    client = Client()
    url = reverse("api-1:sbom_upload_cyclonedx", kwargs={"component_id": sample_component.id})
    resp = client.post(
        url,
        data=mixed_path.read_text(),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )
    assert resp.status_code == 201
    sbom = SBOM.objects.get(id=resp.json()["id"])
    assert sbom.bom_type == "sbom"
    assert sbom.has_crypto_assets is True  # mixed doc: crypto present, tag stays sbom


@pytest.mark.django_db
def test_cyclonedx_upload_non_crypto_stays_sbom(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """A plain CycloneDX SBOM is not reclassified by CBOM auto-detection (#1042)."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")
    SBOM.objects.all().delete()

    path = pathlib.Path(__file__).parent.resolve() / "test_data/sbomify_trivy.cdx.json"
    client = Client()
    url = reverse("api-1:sbom_upload_cyclonedx", kwargs={"component_id": sample_component.id})
    resp = client.post(
        url,
        data=path.read_text(),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )
    assert resp.status_code == 201
    sbom = SBOM.objects.get(id=resp.json()["id"])
    assert sbom.bom_type == "sbom"
    assert sbom.has_crypto_assets is False


@pytest.mark.django_db
def test_sbom_upload_file_autodetects_cbom(
    sample_user,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """File-uploading a pure CycloneDX CBOM with the default bom_type tags it cbom."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")
    SBOM.objects.all().delete()

    cbom_path = pathlib.Path(__file__).parent.resolve() / "test_data/cbom_sample_1.7.cdx.json"
    client = Client()
    client.force_login(sample_user)
    url = reverse("api-1:sbom_upload_file", kwargs={"component_id": sample_component.id})
    with open(cbom_path, "rb") as f:
        resp = client.post(url, data={"sbom_file": f}, format="multipart")

    assert resp.status_code == 201
    sbom = SBOM.objects.get(id=resp.json()["id"])
    assert sbom.bom_type == "cbom"


@pytest.mark.django_db
def test_cyclonedx_upload_explicit_sbom_not_reclassified(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """An explicit ?bom_type=sbom is honored even for pure crypto content."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")
    SBOM.objects.all().delete()

    cbom_path = pathlib.Path(__file__).parent.resolve() / "test_data/cbom_sample_1.7.cdx.json"
    client = Client()
    url = reverse("api-1:sbom_upload_cyclonedx", kwargs={"component_id": sample_component.id}) + "?bom_type=sbom"
    resp = client.post(
        url,
        data=cbom_path.read_text(),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )
    assert resp.status_code == 201
    sbom = SBOM.objects.get(id=resp.json()["id"])
    assert sbom.bom_type == "sbom"


@pytest.mark.django_db
def test_cyclonedx_upload_autodetects_cbom_from_metadata_component(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,  # noqa: F811
):
    """CBOM detection fires when only metadata.component is a crypto asset (#1042)."""
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")
    SBOM.objects.all().delete()

    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "type": "cryptographic-asset",
                "name": "rsa-2048",
                "bom-ref": "crypto-1",
                "cryptoProperties": {"assetType": "algorithm"},
            }
        },
        "components": [{"type": "library", "name": "libfoo", "version": "1.0"}],
    }
    client = Client()
    url = reverse("api-1:sbom_upload_cyclonedx", kwargs={"component_id": sample_component.id})
    resp = client.post(
        url, data=json.dumps(doc), content_type="application/json", **get_api_headers(sample_access_token)
    )
    assert resp.status_code == 201
    sbom = SBOM.objects.get(id=resp.json()["id"])
    assert sbom.bom_type == "cbom"


# =============================================================================
# COMPONENT SOURCE CONTROL TESTS
# =============================================================================


@pytest.mark.django_db
def test_component_metadata_sets_and_clears_vcs_url(
    sample_component: Component,
    sample_access_token: AccessToken,  # noqa: F811
):
    """A component's source control URL round-trips through the metadata API and clears on empty."""
    client = Client()
    url = reverse("api-1:get_component_metadata", kwargs={"component_id": sample_component.id})
    headers = get_api_headers(sample_access_token)

    response = client.get(url, content_type="application/json", **headers)
    assert response.status_code == 200
    assert response.json()["vcs_url"] is None

    response = client.patch(
        url,
        json.dumps({"vcs_url": "  https://github.com/example/repo  "}),
        content_type="application/json",
        **headers,
    )
    assert response.status_code == 204
    sample_component.refresh_from_db()
    assert sample_component.vcs_url == "https://github.com/example/repo"
    assert client.get(url, **headers).json()["vcs_url"] == "https://github.com/example/repo"

    # A PATCH that leaves vcs_url out keeps it.
    response = client.patch(
        url, json.dumps({"lifecycle_phase": "build"}), content_type="application/json", **headers
    )
    assert response.status_code == 204
    sample_component.refresh_from_db()
    assert sample_component.vcs_url == "https://github.com/example/repo"

    response = client.patch(url, json.dumps({"vcs_url": ""}), content_type="application/json", **headers)
    assert response.status_code == 204
    sample_component.refresh_from_db()
    assert sample_component.vcs_url == ""
    assert client.get(url, **headers).json()["vcs_url"] is None


@pytest.mark.django_db
@pytest.mark.parametrize(
    "value",
    [
        "javascript:alert(1)",
        "git@github.com:example/repo.git",
        "github.com/example/repo",
        "https://user:token@github.com/example/repo",
        "https://" + "a" * 500 + ".example.com",
    ],
)
def test_component_metadata_rejects_invalid_vcs_url(
    sample_component: Component,
    sample_access_token: AccessToken,  # noqa: F811
    value: str,
):
    """Only http(s) URLs without credentials are stored as a source control link."""
    client = Client()
    url = reverse("api-1:get_component_metadata", kwargs={"component_id": sample_component.id})

    response = client.patch(
        url,
        json.dumps({"vcs_url": value}),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 422
    sample_component.refresh_from_db()
    assert sample_component.vcs_url == ""
