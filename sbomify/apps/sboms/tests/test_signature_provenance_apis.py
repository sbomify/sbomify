"""Tests for SBOM signature and provenance upload/download API endpoints."""

from __future__ import annotations

import base64
import json
import threading
from typing import Any, Generator

import pytest
from django.db import connection
from django.test import Client
from pytest_mock.plugin import MockerFixture

from sbomify.apps.access_tokens.models import AccessToken
from sbomify.apps.core.tests.s3_fixtures import MemoryObjectStore
from sbomify.apps.core.tests.shared_fixtures import get_api_headers

from ..models import SBOM, Component

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def sbom_with_hash(
    sample_component: Component,
    sample_access_token: AccessToken,
) -> Generator[SBOM, Any, None]:
    """SBOM that has a sha256_hash (prerequisite for signature/provenance)."""
    sbom = SBOM.objects.create(
        name="test-sbom-sig",
        version="1.0.0",
        format="spdx",
        format_version="2.3",
        sbom_filename="abc123.json",
        component=sample_component,
        source="api",
        sha256_hash="a" * 64,
    )
    yield sbom
    sbom.delete()


@pytest.fixture
def sbom_without_hash(
    sample_component: Component,
    sample_access_token: AccessToken,
) -> Generator[SBOM, Any, None]:
    """SBOM without sha256_hash."""
    sbom = SBOM.objects.create(
        name="test-sbom-nohash",
        version="1.0.0",
        format="spdx",
        format_version="2.3",
        sbom_filename="def456.json",
        component=sample_component,
        source="api",
        sha256_hash=None,
    )
    yield sbom
    sbom.delete()


def _make_provenance_statement(sha256: str) -> dict[str, Any]:
    """Build a minimal in-toto Statement with a matching subject."""
    return {
        "_type": "https://in-toto.io/Statement/v0.1",
        "subject": [
            {
                "name": "sbom.json",
                "digest": {"sha256": sha256},
            }
        ],
        "predicateType": "https://slsa.dev/provenance/v0.2",
        "predicate": {},
    }


def _wrap_in_dsse(statement: dict[str, Any]) -> dict[str, Any]:
    """Wrap a statement in a DSSE envelope."""
    payload = base64.b64encode(json.dumps(statement).encode()).decode()
    return {
        "payloadType": "application/vnd.in-toto+json",
        "payload": payload,
        "signatures": [{"sig": "fakesig"}],
    }


# ============================================================================
# Signature upload tests
# ============================================================================


@pytest.mark.django_db
def test_signature_upload_success(
    sbom_with_hash: SBOM,
    sample_access_token: AccessToken,
    mocker: MockerFixture,
) -> None:
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_sbom_signature", return_value="aaa.sig")
    # Prevent actual dramatiq dispatch
    mocker.patch("sbomify.apps.plugins.tasks.enqueue_assessment")

    client = Client()
    url = f"/api/v1/sboms/sbom/{sbom_with_hash.id}/signature"
    response = client.post(
        url,
        data=b"signature-bytes",
        content_type="application/octet-stream",
        HTTP_X_SIGNATURE_TYPE="cosign-bundle",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 201, response.json()
    body = response.json()
    assert body["blob_key"] == "aaa.sig"

    sbom_with_hash.refresh_from_db()
    assert sbom_with_hash.signature_blob_key == "aaa.sig"
    assert sbom_with_hash.signature_type == "cosign-bundle"


@pytest.mark.django_db
def test_signature_upload_missing_header(
    sbom_with_hash: SBOM,
    sample_access_token: AccessToken,
    mocker: MockerFixture,
) -> None:
    mocker.patch("boto3.resource")

    client = Client()
    url = f"/api/v1/sboms/sbom/{sbom_with_hash.id}/signature"
    response = client.post(
        url,
        data=b"signature-bytes",
        content_type="application/octet-stream",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 400
    assert "Missing X-Signature-Type" in response.json()["detail"]


@pytest.mark.django_db
def test_signature_upload_invalid_type(
    sbom_with_hash: SBOM,
    sample_access_token: AccessToken,
    mocker: MockerFixture,
) -> None:
    mocker.patch("boto3.resource")

    client = Client()
    url = f"/api/v1/sboms/sbom/{sbom_with_hash.id}/signature"
    response = client.post(
        url,
        data=b"signature-bytes",
        content_type="application/octet-stream",
        HTTP_X_SIGNATURE_TYPE="unknown-type",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 400
    assert "Invalid signature type" in response.json()["detail"]


@pytest.mark.django_db
def test_signature_upload_already_exists(
    sbom_with_hash: SBOM,
    sample_access_token: AccessToken,
    mocker: MockerFixture,
) -> None:
    mocker.patch("boto3.resource")
    sbom_with_hash.signature_blob_key = "existing.sig"
    sbom_with_hash.signature_type = "pgp-detached"
    sbom_with_hash.save(update_fields=["signature_blob_key", "signature_type"])

    client = Client()
    url = f"/api/v1/sboms/sbom/{sbom_with_hash.id}/signature"
    response = client.post(
        url,
        data=b"new-sig",
        content_type="application/octet-stream",
        HTTP_X_SIGNATURE_TYPE="cosign-bundle",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 409
    assert "already exists" in response.json()["detail"]


@pytest.mark.django_db
def test_signature_upload_sbom_not_found(
    sample_access_token: AccessToken,
    mocker: MockerFixture,
) -> None:
    mocker.patch("boto3.resource")

    client = Client()
    url = "/api/v1/sboms/sbom/nonexistent99/signature"
    response = client.post(
        url,
        data=b"sig",
        content_type="application/octet-stream",
        HTTP_X_SIGNATURE_TYPE="cosign-bundle",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 404


@pytest.mark.django_db
def test_signature_upload_sbom_no_hash(
    sbom_without_hash: SBOM,
    sample_access_token: AccessToken,
    mocker: MockerFixture,
) -> None:
    mocker.patch("boto3.resource")

    client = Client()
    url = f"/api/v1/sboms/sbom/{sbom_without_hash.id}/signature"
    response = client.post(
        url,
        data=b"sig",
        content_type="application/octet-stream",
        HTTP_X_SIGNATURE_TYPE="cosign-bundle",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 400
    assert "no sha256 hash" in response.json()["detail"]


@pytest.mark.django_db
def test_signature_upload_forbidden_for_guest(
    sbom_with_hash: SBOM,
    mocker: MockerFixture,
) -> None:
    """An unauthenticated request should be rejected."""
    mocker.patch("boto3.resource")

    client = Client()
    url = f"/api/v1/sboms/sbom/{sbom_with_hash.id}/signature"
    response = client.post(
        url,
        data=b"sig",
        content_type="application/octet-stream",
        HTTP_X_SIGNATURE_TYPE="cosign-bundle",
    )

    # Without auth the endpoint returns 401 (Ninja default for missing credentials)
    assert response.status_code in (401, 403)


# ============================================================================
# Signature download tests
# ============================================================================


@pytest.mark.django_db
def test_signature_download_success(
    sbom_with_hash: SBOM,
    sample_access_token: AccessToken,
    mocker: MockerFixture,
) -> None:
    mocker.patch("boto3.resource")
    mocker.patch(
        "sbomify.apps.core.object_store.StorageClient.get_sbom_data",
        return_value=b"raw-signature-data",
    )

    sbom_with_hash.signature_blob_key = "aaa.sig"
    sbom_with_hash.signature_type = "pgp-detached"
    sbom_with_hash.save(update_fields=["signature_blob_key", "signature_type"])

    client = Client()
    url = f"/api/v1/sboms/sbom/{sbom_with_hash.id}/signature"
    response = client.get(url, **get_api_headers(sample_access_token))

    assert response.status_code == 200
    assert response.content == b"raw-signature-data"
    assert response["Content-Type"] == "application/octet-stream"
    assert response["X-Signature-Type"] == "pgp-detached"


@pytest.mark.django_db
def test_signature_download_not_attached(
    sbom_with_hash: SBOM,
    sample_access_token: AccessToken,
    mocker: MockerFixture,
) -> None:
    mocker.patch("boto3.resource")

    client = Client()
    url = f"/api/v1/sboms/sbom/{sbom_with_hash.id}/signature"
    response = client.get(url, **get_api_headers(sample_access_token))

    assert response.status_code == 404
    assert "No signature attached" in response.json()["detail"]


# ============================================================================
# Provenance upload tests
# ============================================================================


@pytest.mark.django_db
def test_provenance_upload_dsse_envelope(
    sbom_with_hash: SBOM,
    sample_access_token: AccessToken,
    mocker: MockerFixture,
) -> None:
    mocker.patch("boto3.resource")
    mocker.patch(
        "sbomify.apps.core.object_store.StorageClient.upload_sbom_provenance",
        return_value="aaa.provenance.json",
    )

    statement = _make_provenance_statement(sbom_with_hash.sha256_hash)
    dsse = _wrap_in_dsse(statement)

    client = Client()
    url = f"/api/v1/sboms/sbom/{sbom_with_hash.id}/provenance"
    response = client.post(
        url,
        data=json.dumps(dsse),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 201, response.json()
    sbom_with_hash.refresh_from_db()
    assert sbom_with_hash.provenance_blob_key == "aaa.provenance.json"


@pytest.mark.django_db
def test_provenance_upload_direct_statement(
    sbom_with_hash: SBOM,
    sample_access_token: AccessToken,
    mocker: MockerFixture,
) -> None:
    mocker.patch("boto3.resource")
    mocker.patch(
        "sbomify.apps.core.object_store.StorageClient.upload_sbom_provenance",
        return_value="aaa.provenance.json",
    )

    statement = _make_provenance_statement(sbom_with_hash.sha256_hash)

    client = Client()
    url = f"/api/v1/sboms/sbom/{sbom_with_hash.id}/provenance"
    response = client.post(
        url,
        data=json.dumps(statement),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 201, response.json()
    sbom_with_hash.refresh_from_db()
    assert sbom_with_hash.provenance_blob_key == "aaa.provenance.json"


@pytest.mark.django_db
@pytest.mark.parametrize("shape", ["sigstore-bundle", "jsonl"])
def test_provenance_upload_build_tool_shapes(
    shape: str,
    sbom_with_hash: SBOM,
    sample_access_token: AccessToken,
    mocker: MockerFixture,
) -> None:
    """What ``cosign attest-blob --bundle`` and a multi-entry ``.intoto.jsonl`` look like."""
    mocker.patch("boto3.resource")
    upload = mocker.patch(
        "sbomify.apps.core.object_store.StorageClient.upload_sbom_provenance",
        return_value="aaa.provenance.json",
    )
    envelope = _wrap_in_dsse(_make_provenance_statement(sbom_with_hash.sha256_hash))
    if shape == "sigstore-bundle":
        body = json.dumps({"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "dsseEnvelope": envelope})
    else:
        other = _wrap_in_dsse(_make_provenance_statement("0" * 64))
        body = f"{json.dumps(other)}\n{json.dumps(envelope)}\n"

    response = Client().post(
        f"/api/v1/sboms/sbom/{sbom_with_hash.id}/provenance",
        data=body,
        content_type="application/octet-stream",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 201, response.json()
    # Stored exactly as sent.
    assert upload.call_args.args[2] == body.encode()


@pytest.mark.django_db
def test_provenance_upload_jsonl_names_the_bad_line(
    sbom_with_hash: SBOM,
    sample_access_token: AccessToken,
    mocker: MockerFixture,
) -> None:
    mocker.patch("boto3.resource")
    envelope = _wrap_in_dsse(_make_provenance_statement(sbom_with_hash.sha256_hash))

    response = Client().post(
        f"/api/v1/sboms/sbom/{sbom_with_hash.id}/provenance",
        data=f"{json.dumps(envelope)}\nnot-json\n",
        content_type="application/octet-stream",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 400
    assert response.json()["detail"] == "Invalid JSON on line 2"


@pytest.mark.django_db
def test_provenance_upload_digest_mismatch(
    sbom_with_hash: SBOM,
    sample_access_token: AccessToken,
    mocker: MockerFixture,
) -> None:
    mocker.patch("boto3.resource")

    statement = _make_provenance_statement("b" * 64)  # wrong hash

    client = Client()
    url = f"/api/v1/sboms/sbom/{sbom_with_hash.id}/provenance"
    response = client.post(
        url,
        data=json.dumps(statement),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 400
    assert "No subject sha256 digest matches" in response.json()["detail"]


@pytest.mark.django_db
def test_provenance_upload_invalid_json(
    sbom_with_hash: SBOM,
    sample_access_token: AccessToken,
    mocker: MockerFixture,
) -> None:
    mocker.patch("boto3.resource")

    client = Client()
    url = f"/api/v1/sboms/sbom/{sbom_with_hash.id}/provenance"
    response = client.post(
        url,
        data=b"not-json{{{",
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 400
    assert "Invalid JSON" in response.json()["detail"]


@pytest.mark.django_db
def test_provenance_upload_already_exists(
    sbom_with_hash: SBOM,
    sample_access_token: AccessToken,
    mocker: MockerFixture,
) -> None:
    mocker.patch("boto3.resource")
    sbom_with_hash.provenance_blob_key = "existing.provenance.json"
    sbom_with_hash.save(update_fields=["provenance_blob_key"])

    assert sbom_with_hash.sha256_hash is not None
    statement = _make_provenance_statement(sbom_with_hash.sha256_hash)

    client = Client()
    url = f"/api/v1/sboms/sbom/{sbom_with_hash.id}/provenance"
    response = client.post(
        url,
        data=json.dumps(statement),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 409
    assert "already exists" in response.json()["detail"]


@pytest.mark.django_db
def test_provenance_upload_sbom_not_found(
    sample_access_token: AccessToken,
    mocker: MockerFixture,
) -> None:
    mocker.patch("boto3.resource")

    statement = _make_provenance_statement("a" * 64)

    client = Client()
    url = "/api/v1/sboms/sbom/nonexistent99/provenance"
    response = client.post(
        url,
        data=json.dumps(statement),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 404


@pytest.mark.django_db
def test_provenance_upload_sbom_no_hash(
    sbom_without_hash: SBOM,
    sample_access_token: AccessToken,
    mocker: MockerFixture,
) -> None:
    mocker.patch("boto3.resource")

    statement = _make_provenance_statement("a" * 64)

    client = Client()
    url = f"/api/v1/sboms/sbom/{sbom_without_hash.id}/provenance"
    response = client.post(
        url,
        data=json.dumps(statement),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 400
    assert "no sha256 hash" in response.json()["detail"]


@pytest.mark.django_db
def test_provenance_upload_no_subject_field(
    sbom_with_hash: SBOM,
    sample_access_token: AccessToken,
    mocker: MockerFixture,
) -> None:
    """Body is valid JSON but has neither payloadType/payload nor subject."""
    mocker.patch("boto3.resource")

    client = Client()
    url = f"/api/v1/sboms/sbom/{sbom_with_hash.id}/provenance"
    response = client.post(
        url,
        data=json.dumps({"random": "data"}),
        content_type="application/json",
        **get_api_headers(sample_access_token),
    )

    assert response.status_code == 400
    assert "DSSE envelope" in response.json()["detail"]


# ============================================================================
# Provenance download tests
# ============================================================================


@pytest.mark.django_db
def test_provenance_download_success(
    sbom_with_hash: SBOM,
    sample_access_token: AccessToken,
    mocker: MockerFixture,
) -> None:
    mocker.patch("boto3.resource")
    provenance_json = json.dumps({"predicateType": "test"}).encode()
    mocker.patch(
        "sbomify.apps.core.object_store.StorageClient.get_sbom_data",
        return_value=provenance_json,
    )

    sbom_with_hash.provenance_blob_key = "aaa.provenance.json"
    sbom_with_hash.save(update_fields=["provenance_blob_key"])

    client = Client()
    url = f"/api/v1/sboms/sbom/{sbom_with_hash.id}/provenance"
    response = client.get(url, **get_api_headers(sample_access_token))

    assert response.status_code == 200
    assert response.content == provenance_json
    assert response["Content-Type"] == "application/json"


@pytest.mark.django_db
def test_provenance_download_not_attached(
    sbom_with_hash: SBOM,
    sample_access_token: AccessToken,
    mocker: MockerFixture,
) -> None:
    mocker.patch("boto3.resource")

    client = Client()
    url = f"/api/v1/sboms/sbom/{sbom_with_hash.id}/provenance"
    response = client.get(url, **get_api_headers(sample_access_token))

    assert response.status_code == 404
    assert "No provenance attached" in response.json()["detail"]


@pytest.mark.django_db
@pytest.mark.parametrize("artifact", ["signature", "provenance"])
def test_download_denied_for_publish_only_token(
    sbom_with_hash: SBOM,
    mocker: MockerFixture,
    artifact: str,
):
    """Both download endpoints run optional_auth, so a publish-only token must be
    denied a private SBOM's signature/provenance (scope gate), not served it. The
    scope check precedes any S3 access, so boto3 is stubbed only as a guard."""
    mocker.patch("boto3.resource")
    from sbomify.apps.access_tokens.utils import create_personal_access_token
    from sbomify.apps.teams.models import Member

    team = sbom_with_hash.component.team
    owner = Member.objects.filter(team=team, role="owner").first()
    assert owner is not None
    token_str = create_personal_access_token(owner.user)
    token = AccessToken.objects.create(
        user=owner.user, encoded_token=token_str, description="publish-only", team=team, scopes=["artifact:publish"]
    )

    client = Client()
    url = f"/api/v1/sboms/sbom/{sbom_with_hash.id}/{artifact}"
    response = client.get(url, **get_api_headers(token))

    assert response.status_code == 403


# ============================================================================
# A refused upload changes nothing in storage
# ============================================================================


def _upload(sbom: SBOM, kind: str, tag: str, headers: dict[str, str]) -> tuple[int, bytes, str]:
    """Send one signature or provenance told apart by ``tag``. Returns the status, the bytes and their type."""
    if kind == "signature":
        body, sig_type = f"signature {tag}".encode(), {"first": "pgp-detached", "second": "cosign-bundle"}[tag]
        headers = {**headers, "HTTP_X_SIGNATURE_TYPE": sig_type}
    else:
        assert sbom.sha256_hash is not None
        statement = _make_provenance_statement(sbom.sha256_hash) | {"predicate": {"builder": tag}}
        body, sig_type = json.dumps(statement).encode(), ""
    response = Client().post(
        f"/api/v1/sboms/sbom/{sbom.id}/{kind}", data=body, content_type="application/octet-stream", **headers
    )
    return response.status_code, body, sig_type


@pytest.mark.django_db
@pytest.mark.parametrize("kind", ["signature", "provenance"])
def test_a_refused_second_upload_leaves_the_stored_file_alone(
    sbom_with_hash: SBOM,
    sample_access_token: AccessToken,
    object_store: MemoryObjectStore,
    mocker: MockerFixture,
    kind: str,
) -> None:
    mocker.patch("sbomify.apps.plugins.tasks.enqueue_assessment")
    headers = get_api_headers(sample_access_token)

    status, first, first_type = _upload(sbom_with_hash, kind, "first", headers)
    assert status == 201
    status, _, _ = _upload(sbom_with_hash, kind, "second", headers)
    assert status == 409

    sbom_with_hash.refresh_from_db()
    assert object_store.objects == {getattr(sbom_with_hash, f"{kind}_blob_key"): first}
    assert (sbom_with_hash.signature_type or "") == first_type


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("kind", ["signature", "provenance"])
def test_two_uploads_at_once_leave_the_file_of_the_accepted_one(
    sbom_with_hash: SBOM,
    sample_access_token: AccessToken,
    object_store: MemoryObjectStore,
    mocker: MockerFixture,
    kind: str,
) -> None:
    mocker.patch("sbomify.apps.plugins.tasks.enqueue_assessment")
    headers = get_api_headers(sample_access_token)
    results: list[tuple[int, bytes, str]] = []
    # Holds the first write open until the other request has written too, or has had the time to.
    both_writing = threading.Barrier(2)
    put_object = object_store.put_object

    def slow_put(*args: Any) -> None:
        try:
            both_writing.wait(2)
        except threading.BrokenBarrierError:
            pass
        put_object(*args)

    mocker.patch.object(object_store, "put_object", slow_put)

    def run(tag: str) -> None:
        try:
            results.append(_upload(sbom_with_hash, kind, tag, headers))
        finally:
            connection.close()

    threads = [threading.Thread(target=run, args=(tag,)) for tag in ("first", "second")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(20)

    assert sorted(status for status, _, _ in results) == [201, 409]
    accepted = next(result for result in results if result[0] == 201)
    sbom_with_hash.refresh_from_db()
    assert object_store.objects == {getattr(sbom_with_hash, f"{kind}_blob_key"): accepted[1]}
    assert (sbom_with_hash.signature_type or "") == accepted[2]
    assert len(object_store.puts) == 1
