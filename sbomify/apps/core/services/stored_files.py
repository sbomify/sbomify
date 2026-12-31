"""Stored files go when the last record that names them does.

SBOMs and documents are stored under a hash of their content, so one object can
belong to several records, in several workspaces. A record's files are noted as
it is deleted, whichever way that happens, and a background task removes them
once the delete has committed. It asks again, under the lock every upload of the
same bytes takes, whether a record still names the file.
"""

from __future__ import annotations

from collections.abc import Iterable
from itertools import batched
from typing import Any, Literal

from django.apps import apps
from django.conf import settings
from django.db import connection, transaction

from sbomify.apps.core.object_store import StorageClient, log_orphaned_object
from sbomify.logging import getLogger

logger = getLogger(__name__)

BucketType = Literal["MEDIA", "SBOMS", "DOCUMENTS"]

#: The bucket and the columns that name a stored file, by model. ``core.signals``
#: listens for deletes of each, and a file any of these columns names is kept.
FILE_COLUMNS: dict[str, tuple[BucketType, tuple[str, ...]]] = {
    "sboms.SBOM": ("SBOMS", ("sbom_filename", "signature_blob_key", "provenance_blob_key")),
    "documents.Document": ("DOCUMENTS", ("document_filename",)),
    "compliance.CRAGeneratedDocument": ("DOCUMENTS", ("storage_key",)),
    "compliance.CRAExportPackage": ("DOCUMENTS", ("storage_key",)),
    # Its branding images are named in ``branding_info``, by keys no other workspace has.
    "teams.Workspace": ("MEDIA", ()),
}

_LOCK_NAMES: dict[BucketType, str] = {"SBOMS": "sbom-file", "DOCUMENTS": "document-file", "MEDIA": "media-file"}

#: Files per task. None of the columns above is indexed, so each task reads the
#: whole table once per column, and it holds one lock per file while it runs.
_BATCH = 100


def lock_files(bucket_type: BucketType, keys: Iterable[str]) -> None:
    """Hold the lock of each file until the current transaction ends.

    An upload holds it from before it stores the bytes until its row commits,
    and a removal from before it looks for rows until the file is gone.
    """
    if transaction.get_autocommit():
        raise RuntimeError("lock_files must run inside the transaction that saves the row")
    with connection.cursor() as cursor:
        for key in sorted(keys):
            cursor.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", [f"{_LOCK_NAMES[bucket_type]}:{key}"]
            )


def note_files_of_deleted(instance: Any, origin: Any) -> None:
    """Have the files of a record being deleted removed once the delete commits.

    ``origin`` is the delete the record goes with. Everything one cascade takes
    is gathered on it, so a workspace costs a task per hundred files, not one
    per record. Noting too much is harmless: the task checks every file.
    """
    bucket_type, columns = FILE_COLUMNS[instance._meta.label]
    keys = {key for column in columns if (key := getattr(instance, column))}
    if instance._meta.label == "teams.Workspace":
        from sbomify.apps.teams.apis import own_branding_files

        keys |= own_branding_files(instance)
    elif instance._meta.label == "compliance.CRAExportPackage":
        from sbomify.apps.compliance.services.export_service import signature_storage_key

        if instance.is_retained:
            # Only a workspace or an account takes one along before its date. What
            # the bundle promises its readers is that sbomify keeps the file till then.
            logger.warning(
                "Kept export package %s of a deleted workspace: retained until %s",
                instance.storage_key,
                instance.retain_until or "further notice",
            )
            return
        keys.add(signature_storage_key(instance))
    if not keys:
        return
    pending: dict[BucketType, set[str]] = vars(instance if origin is None else origin).setdefault(
        "_files_to_delete", {}
    )
    pending.setdefault(bucket_type, set()).update(keys)
    transaction.on_commit(lambda: _queue_deletes(pending))


def _queue_deletes(pending: dict[BucketType, set[str]]) -> None:
    """Every record of a cascade calls this after the commit. The first call takes it all."""
    from sbomify.apps.core.tasks import delete_stored_files

    while pending:
        bucket_type, keys = pending.popitem()
        for batch in batched(sorted(keys), _BATCH):
            try:
                delete_stored_files.send(bucket_type, list(batch))
            except Exception:
                logger.exception("Failed to queue the removal of %d stored files", len(batch))
                for key in batch:
                    log_orphaned_object(key)


def delete_unused_files(bucket_type: BucketType, keys: list[str]) -> None:
    """Remove the files in ``keys`` that no record names. Raises when storage does, so the task can retry."""
    with transaction.atomic():
        lock_files(bucket_type, keys)
        used: set[str] = set()
        for label, (bucket, columns) in FILE_COLUMNS.items():
            if bucket != bucket_type:
                continue
            rows = apps.get_model(label)._base_manager
            for column in columns:
                used.update(rows.filter(**{f"{column}__in": keys}).values_list(column, flat=True))
        unused = [key for key in keys if key not in used]
        if unused:
            StorageClient(bucket_type).delete_objects(
                getattr(settings, f"AWS_{bucket_type}_STORAGE_BUCKET_NAME"), unused
            )
