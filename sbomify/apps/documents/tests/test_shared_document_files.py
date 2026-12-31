"""A stored document is shared by every row with the same bytes, in any workspace.

It goes with the last of them, whichever way that one is deleted, and an upload
of the same bytes at the same moment keeps it.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from typing import Any

import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connection
from django.test import Client
from django.urls import reverse
from pytest_mock import MockerFixture

from sbomify.apps.core.management.commands.seed_demo_data import Command, Counts
from sbomify.apps.core.object_store import StorageClient
from sbomify.apps.core.services.account_deletion import soft_delete_user_account
from sbomify.apps.core.tests.s3_fixtures import MemoryObjectStore, run_file_deletes
from sbomify.apps.documents.models import Document
from sbomify.apps.sboms.models import Component
from sbomify.apps.teams.models import Member, Workspace
from sbomify.apps.teams.utils import delete_workspace_with_billing_cleanup

BODY = b"the same document, twice"
KEY = "stored-under-its-hash.bin"


def _document(team: Workspace) -> Document:
    component = Component.objects.create(name="docs", team=team, component_type=Component.ComponentType.DOCUMENT)
    return Document.objects.create(
        name="policy", version="1.0", document_filename=KEY, component=component, source="manual_upload"
    )


@pytest.fixture
def document(sample_team_with_owner_member: Member, object_store: MemoryObjectStore) -> Document:
    object_store.objects[KEY] = BODY
    return _document(sample_team_with_owner_member.team)


@pytest.fixture
def owner(sample_team_with_owner_member: Member) -> Client:
    client = Client()
    client.force_login(sample_team_with_owner_member.user)
    return client


def _by_document_api(document: Document, owner: Client) -> None:
    assert owner.delete(reverse("api-1:delete_document", kwargs={"document_id": document.id})).status_code == 204


def _by_component_api(document: Document, owner: Client) -> None:
    url = reverse("api-1:delete_component", kwargs={"component_id": document.component_id})
    assert owner.delete(url).status_code == 204


def _by_workspace(document: Document, owner: Client) -> None:
    delete_workspace_with_billing_cleanup(Workspace.objects.get(pk=document.component.team_id))


def _by_account(document: Document, owner: Client) -> None:
    assert soft_delete_user_account(Member.objects.get(team=document.component.team_id).user).ok


@pytest.mark.django_db
@pytest.mark.parametrize("shared", [False, True], ids=["last", "shared"])
@pytest.mark.parametrize("delete", [_by_document_api, _by_component_api, _by_workspace, _by_account])
def test_a_document_file_goes_with_the_last_document_using_it(
    document: Document,
    owner: Client,
    object_store: MemoryObjectStore,
    django_capture_on_commit_callbacks: Any,
    delete: Callable[[Document, Client], None],
    shared: bool,
) -> None:
    if shared:
        _document(Workspace.objects.create(name="Other workspace"))

    with django_capture_on_commit_callbacks(execute=True):
        delete(document, owner)
    run_file_deletes()

    assert not Document.objects.filter(pk=document.pk).exists()
    assert object_store.objects == ({KEY: BODY} if shared else {})


def _in_another_connection(work: Callable[[], None]) -> tuple[threading.Thread, list[BaseException]]:
    errors: list[BaseException] = []

    def run() -> None:
        try:
            work()
        except BaseException as exc:
            errors.append(exc)
        finally:
            connection.close()

    thread = threading.Thread(target=run)
    thread.start()
    return thread, errors


def _upload_by_api(member: Member, owner: Client) -> None:
    component = Component.objects.create(
        name="uploads", team=member.team, component_type=Component.ComponentType.DOCUMENT
    )
    response = owner.post(
        f"/api/v1/documents/?component_id={component.id}&name=new", data=BODY, content_type="text/plain"
    )
    assert response.status_code == 201, response.content


def _upload_nda(member: Member, owner: Client) -> None:
    nda = SimpleUploadedFile("nda.pdf", BODY, content_type="application/pdf")
    owner.post(
        reverse("workspaces:team_settings", kwargs={"workspace_key": member.team.key}),
        {"company_nda_action": "upload", "company_nda_file": nda},
    )


def _seed(member: Member, owner: Client) -> None:
    component = Component.objects.create(name="seed", team=member.team)
    Command()._ensure_document(member.team, component, "seeded", "license", "1.0", None, Counts())


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("upload", [_upload_by_api, _upload_nda, _seed])
def test_a_removal_waits_for_every_kind_of_upload(
    sample_team_with_owner_member: Member,
    owner: Client,
    object_store: MemoryObjectStore,
    mocker: MockerFixture,
    upload: Callable[[Member, Client], None],
) -> None:
    """The upload has stored its bytes and not yet committed its row, so the file only looks unused."""
    from sbomify.apps.core.tasks import delete_stored_files

    put_object = object_store.put_object
    removals: list[tuple[threading.Thread, list[BaseException]]] = []

    def put_then_remove(bucket_name: str, key: str, data: bytes, *args: Any) -> None:
        put_object(bucket_name, key, data, *args)
        removal = _in_another_connection(lambda: delete_stored_files("DOCUMENTS", [key]))
        removal[0].join(1)
        removals.append(removal)

    mocker.patch.object(object_store, "put_object", put_then_remove)

    upload(sample_team_with_owner_member, owner)

    ((thread, errors),) = removals
    thread.join(10)
    assert not thread.is_alive() and not errors
    assert set(object_store.objects) == {Document.objects.get().document_filename}


def test_the_name_a_document_is_locked_by_is_the_one_it_is_stored_under(object_store: MemoryObjectStore) -> None:
    assert StorageClient("DOCUMENTS").upload_document(BODY) == StorageClient.document_object_name(BODY)
