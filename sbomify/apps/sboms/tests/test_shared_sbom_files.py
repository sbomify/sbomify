"""A stored SBOM file is shared by every row with the same bytes, in any workspace.

Deleting one row, or anything holding it, must keep the file while another row
still references it, and remove it with the last reference.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from typing import Any
from unittest.mock import MagicMock

import pytest
from django.contrib.auth.models import AbstractBaseUser
from django.db import connection, transaction
from django.test import Client
from django.urls import reverse
from pytest_mock import MockerFixture

from sbomify.apps.access_tokens.models import AccessToken
from sbomify.apps.core.object_store import StorageClient
from sbomify.apps.core.services.account_deletion import soft_delete_user_account
from sbomify.apps.core.tests.s3_fixtures import MemoryObjectStore, queued_file_deletes, run_file_deletes
from sbomify.apps.core.tests.shared_fixtures import get_api_headers
from sbomify.apps.sboms.management.commands.create_test_sbom_environment import Command
from sbomify.apps.sboms.models import SBOM, Component
from sbomify.apps.sboms.services.sboms import upload_sbom_file
from sbomify.apps.teams.models import Workspace
from sbomify.apps.teams.utils import delete_workspace_with_billing_cleanup


@pytest.fixture
def stored(sample_sbom: SBOM, object_store: MemoryObjectStore) -> MemoryObjectStore:
    """The store holding the files of ``sample_sbom``: the SBOM, its signature and its provenance."""
    sample_sbom.signature_blob_key = f"{sample_sbom.id}/own.sig"
    sample_sbom.provenance_blob_key = f"{sample_sbom.id}/own.provenance.json"
    sample_sbom.save(update_fields=["signature_blob_key", "provenance_blob_key"])
    for key in (sample_sbom.sbom_filename, sample_sbom.signature_blob_key, sample_sbom.provenance_blob_key):
        object_store.objects[key] = b"stored"
    return object_store


@pytest.fixture
def other_workspace_sbom(sample_sbom: SBOM) -> SBOM:
    """An SBOM in a second workspace holding the same stored file as ``sample_sbom``."""
    team = Workspace.objects.create(name="Other workspace")
    component = Component.objects.create(name="other component", team=team)
    return SBOM.objects.create(
        name="other", component=component, format="spdx", sbom_filename=sample_sbom.sbom_filename
    )


def _delete_by_api(route: str) -> Callable[[SBOM, AccessToken], None]:
    def delete(sbom: SBOM, token: AccessToken) -> None:
        kwargs = {"sbom_id": sbom.id} if route == "delete_sbom" else {"component_id": sbom.component_id}
        response = Client().delete(reverse(f"api-1:{route}", kwargs=kwargs), **get_api_headers(token))
        assert response.status_code == 204

    return delete


def _delete_workspace(sbom: SBOM, token: AccessToken) -> None:
    delete_workspace_with_billing_cleanup(Workspace.objects.get(pk=sbom.component.team_id))


def _delete_account(sbom: SBOM, token: AccessToken) -> None:
    user: AbstractBaseUser = token.user
    assert soft_delete_user_account(user).ok  # type: ignore[arg-type]


DELETES = pytest.mark.parametrize(
    "delete",
    [
        pytest.param(_delete_by_api("delete_sbom"), id="sbom"),
        pytest.param(_delete_by_api("delete_component"), id="component"),
        pytest.param(_delete_workspace, id="workspace"),
        pytest.param(_delete_account, id="account"),
        pytest.param(lambda sbom, token: SBOM.objects.filter(pk=sbom.pk).delete(), id="queryset"),
    ],
)


@pytest.mark.django_db
@DELETES
def test_the_last_sbom_using_a_file_takes_it_along(
    sample_sbom: SBOM,
    sample_access_token: AccessToken,
    stored: MemoryObjectStore,
    django_capture_on_commit_callbacks: Any,
    delete: Callable[[SBOM, AccessToken], None],
) -> None:
    with django_capture_on_commit_callbacks(execute=True):
        delete(sample_sbom, sample_access_token)
    run_file_deletes()

    assert not SBOM.objects.filter(pk=sample_sbom.pk).exists()
    assert stored.objects == {}


@pytest.mark.django_db
@DELETES
def test_a_file_another_workspace_uses_stays(
    sample_sbom: SBOM,
    other_workspace_sbom: SBOM,
    sample_access_token: AccessToken,
    stored: MemoryObjectStore,
    django_capture_on_commit_callbacks: Any,
    delete: Callable[[SBOM, AccessToken], None],
) -> None:
    with django_capture_on_commit_callbacks(execute=True):
        delete(sample_sbom, sample_access_token)
    run_file_deletes()

    assert SBOM.objects.filter(pk=other_workspace_sbom.pk).exists()
    assert set(stored.objects) == {other_workspace_sbom.sbom_filename}


@pytest.mark.django_db
def test_nothing_goes_before_the_delete_commits(
    sample_sbom: SBOM,
    sample_access_token: AccessToken,
    stored: MemoryObjectStore,
    django_capture_on_commit_callbacks: Any,
) -> None:
    with django_capture_on_commit_callbacks() as callbacks:
        _delete_by_api("delete_sbom")(sample_sbom, sample_access_token)
        run_file_deletes()
    assert len(stored.objects) == 3

    for callback in callbacks:
        callback()
    run_file_deletes()
    assert stored.objects == {}


@pytest.mark.django_db
def test_a_signature_attached_while_the_sbom_is_being_deleted_goes_too(
    sample_sbom: SBOM,
    sample_access_token: AccessToken,
    object_store: MemoryObjectStore,
    django_capture_on_commit_callbacks: Any,
    mocker: MockerFixture,
) -> None:
    def attach_then_allow(*args: Any) -> bool:
        object_store.objects["late.sig"] = b"stored"
        SBOM.objects.filter(pk=sample_sbom.pk).update(signature_blob_key="late.sig")
        return True

    mocker.patch("sbomify.apps.sboms.services.sboms.can", side_effect=attach_then_allow)

    with django_capture_on_commit_callbacks(execute=True):
        _delete_by_api("delete_sbom")(sample_sbom, sample_access_token)
    run_file_deletes()

    assert object_store.objects == {}


@pytest.mark.django_db
def test_a_rolled_back_delete_keeps_the_files(
    sample_sbom: SBOM, stored: MemoryObjectStore, django_capture_on_commit_callbacks: Any
) -> None:
    with django_capture_on_commit_callbacks(execute=True):
        with pytest.raises(RuntimeError):
            with transaction.atomic():
                SBOM.objects.filter(pk=sample_sbom.pk).delete()
                raise RuntimeError("rolled back")
    run_file_deletes()

    assert SBOM.objects.filter(pk=sample_sbom.pk).exists()
    assert len(stored.objects) == 3


@pytest.mark.django_db
def test_test_environment_cleanup_keeps_a_shared_file(
    sample_sbom: SBOM,
    other_workspace_sbom: SBOM,
    stored: MemoryObjectStore,
    django_capture_on_commit_callbacks: Any,
) -> None:
    component = sample_sbom.component
    component.name = "test-component-1"
    component.save()

    with django_capture_on_commit_callbacks(execute=True):
        Command().cleanup_test_data(component.team)
    run_file_deletes()

    assert not SBOM.objects.filter(pk=sample_sbom.pk).exists()
    assert set(stored.objects) == {other_workspace_sbom.sbom_filename}


@pytest.mark.django_db
def test_a_storage_outage_leaves_the_removal_to_a_retry(
    sample_sbom: SBOM, stored: MemoryObjectStore, django_capture_on_commit_callbacks: Any
) -> None:
    from sbomify.apps.core.tasks import delete_stored_files

    with django_capture_on_commit_callbacks(execute=True):
        SBOM.objects.filter(pk=sample_sbom.pk).delete()
    (message,) = queued_file_deletes()

    stored.down = True
    with pytest.raises(ConnectionError):
        delete_stored_files(*message.args)
    assert len(stored.objects) == 3
    # Retried for days, not for the few minutes a handful of retries would last.
    assert delete_stored_files.options["max_retries"] * delete_stored_files.options["max_backoff"] / 2 > 86_400_000

    stored.down = False
    delete_stored_files(*message.args)
    delete_stored_files(*message.args)  # a second delivery finds nothing to do
    assert stored.objects == {}


@pytest.mark.django_db
def test_a_broker_outage_does_not_fail_the_delete(
    sample_sbom: SBOM,
    sample_access_token: AccessToken,
    stored: MemoryObjectStore,
    django_capture_on_commit_callbacks: Any,
    mocker: MockerFixture,
) -> None:
    mocker.patch("sbomify.apps.core.tasks.delete_stored_files.send", side_effect=ConnectionError("no broker"))
    orphaned = mocker.patch("sbomify.apps.core.services.stored_files.log_orphaned_object")

    with django_capture_on_commit_callbacks(execute=True):
        _delete_by_api("delete_sbom")(sample_sbom, sample_access_token)

    assert not SBOM.objects.filter(pk=sample_sbom.pk).exists()
    assert {call.args[0] for call in orphaned.call_args_list} == set(stored.objects)


@pytest.mark.django_db
def test_a_large_workspace_queues_batches_not_a_task_per_sbom(
    sample_component: Component, object_store: MemoryObjectStore, django_capture_on_commit_callbacks: Any
) -> None:
    keys = {f"{number:064x}.json" for number in range(150)}
    SBOM.objects.bulk_create(
        SBOM(name=key, version=key, component=sample_component, format="spdx", sbom_filename=key) for key in keys
    )
    object_store.objects = dict.fromkeys(keys, b"{}")

    with django_capture_on_commit_callbacks(execute=True):
        Workspace.objects.get(pk=sample_component.team_id).delete()
    messages = queued_file_deletes()

    assert [len(message.args[1]) for message in messages] == [100, 50]
    assert {key for message in messages for key in message.args[1]} == keys


def test_upload_refuses_to_run_outside_a_transaction(mocker: MockerFixture) -> None:
    mocker.patch("sbomify.apps.core.services.stored_files.transaction.get_autocommit", return_value=True)
    s3 = MagicMock()

    with pytest.raises(RuntimeError):
        upload_sbom_file(s3, b"{}")

    s3.upload_sbom.assert_not_called()


class _Threads:
    """Threads that each hold a database connection of their own, and hand back what they raised."""

    def __init__(self) -> None:
        self.errors: list[BaseException] = []

    def start(self, work: Callable[[], None]) -> threading.Thread:
        def run() -> None:
            try:
                work()
            except BaseException as exc:
                self.errors.append(exc)
            finally:
                connection.close()

        thread = threading.Thread(target=run)
        thread.start()
        return thread


@pytest.mark.django_db(transaction=True)
def test_a_removal_waits_for_an_upload_of_the_same_bytes(
    sample_component: Component, object_store: MemoryObjectStore
) -> None:
    """The upload has stored its bytes and not yet committed its row, so the file only looks unused."""
    data = b'{"shared": true}'
    key = StorageClient.sbom_object_name(data)
    SBOM.objects.create(name="old", component=sample_component, format="spdx", sbom_filename=key)
    uploaded, finish_upload = threading.Event(), threading.Event()
    threads = _Threads()

    def upload() -> None:
        with transaction.atomic():
            filename = upload_sbom_file(StorageClient("SBOMS"), data)
            uploaded.set()
            assert finish_upload.wait(10), "the test never released the upload"
            SBOM.objects.create(
                name="new", component=sample_component, format="spdx", version="2", sbom_filename=filename
            )

    uploader = threads.start(upload)
    assert uploaded.wait(10)
    SBOM.objects.filter(name="old", sbom_filename=key).delete()
    remover = threads.start(run_file_deletes)
    remover.join(1)
    assert remover.is_alive(), "the removal must wait for the upload's lock"

    finish_upload.set()
    uploader.join(10)
    remover.join(10)

    assert not threads.errors
    assert list(SBOM.objects.filter(sbom_filename=key).values_list("name", flat=True)) == ["new"]
    assert object_store.objects == {key: data}


@pytest.mark.django_db(transaction=True)
def test_an_upload_waits_for_a_removal_of_the_same_bytes(
    sample_component: Component, object_store: MemoryObjectStore, mocker: MockerFixture
) -> None:
    """The removal has found the file unused and not yet removed it, so an upload now would lose its bytes."""
    data = b'{"shared": true}'
    key = StorageClient.sbom_object_name(data)
    object_store.objects[key] = data
    SBOM.objects.create(name="old", component=sample_component, format="spdx", sbom_filename=key).delete()
    removing, finish_removal = threading.Event(), threading.Event()
    delete_objects = object_store.delete_objects
    threads = _Threads()

    def slow_delete(*args: Any) -> None:
        removing.set()
        assert finish_removal.wait(10), "the test never released the removal"
        delete_objects(*args)

    mocker.patch.object(object_store, "delete_objects", slow_delete)

    def upload() -> None:
        with transaction.atomic():
            filename = upload_sbom_file(StorageClient("SBOMS"), data)
            SBOM.objects.create(name="new", component=sample_component, format="spdx", sbom_filename=filename)

    remover = threads.start(run_file_deletes)
    assert removing.wait(10)
    uploader = threads.start(upload)
    uploader.join(1)
    assert uploader.is_alive(), "the upload must wait for the removal's lock"

    finish_removal.set()
    remover.join(10)
    uploader.join(10)

    assert not threads.errors
    assert SBOM.objects.filter(sbom_filename=key, name="new").exists()
    assert object_store.objects == {key: data}
