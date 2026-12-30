"""Regression tests: a multipart document upload is not read before authorization."""

import pytest
from django.core.files import File
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.files.utils import FileProxyMixin
from django.test import Client
from django.test.client import encode_multipart
from django.urls import reverse
from pytest_mock import MockerFixture

from sbomify.apps.sboms.models import Component
from sbomify.apps.teams.fixtures import sample_team  # noqa: F401


@pytest.fixture
def document_component(sample_team):  # noqa: F811
    return Component.objects.create(
        name="Sec Fix Document Component",
        team=sample_team,
        component_type=Component.ComponentType.DOCUMENT,
        visibility=Component.Visibility.PRIVATE,
    )


@pytest.mark.django_db
def test_unauthorised_upload_is_not_read(client: Client, guest_user, document_component, mocker: MockerFixture):
    reads: list[str] = []
    real_read = FileProxyMixin.read
    real_chunks = File.chunks

    def tracking_read(self):
        reads.append("read")
        return real_read.fget(self)

    def tracking_chunks(self, *args, **kwargs):
        reads.append("chunks")
        return real_chunks(self, *args, **kwargs)

    client.force_login(guest_user)
    test_file = SimpleUploadedFile("doc.pdf", b"content", content_type="application/pdf")
    body = encode_multipart(
        "SecFixBoundary", {"document_file": test_file, "component_id": document_component.id, "version": "1.0"}
    )
    # Patch after building the request payload so only the view's reads are seen.
    mocker.patch.object(FileProxyMixin, "read", new=property(tracking_read))
    mocker.patch.object(File, "chunks", new=tracking_chunks)

    response = client.post(
        reverse("api-1:create_document"),
        data=body,
        content_type="multipart/form-data; boundary=SecFixBoundary",
    )

    assert response.status_code == 403
    assert reads == []
