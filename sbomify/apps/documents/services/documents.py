from __future__ import annotations

import logging
from typing import Any

from django.db import IntegrityError, transaction
from django.http import HttpRequest

from sbomify.apps.core.authz import can
from sbomify.apps.core.models import lock_latest_release_places
from sbomify.apps.core.object_store import StorageClient
from sbomify.apps.core.services.results import ServiceResult
from sbomify.apps.core.services.stored_files import lock_files
from sbomify.apps.core.utils import broadcast_to_workspace
from sbomify.apps.documents.models import Document
from sbomify.apps.documents.schemas import DocumentUpdateRequest
from sbomify.apps.documents.utils import (
    document_version_exists,
    duplicate_document_detail,
    is_duplicate_document_error,
    metadata_error,
)

log = logging.getLogger(__name__)


def upload_document_file(s3: StorageClient, data: bytes) -> str:
    """Store a document's bytes and return their key. The caller saves the row in this same transaction.

    See ``upload_sbom_file``: identical bytes share one key across every
    workspace, and the lock keeps the removal of a deleted document's file from
    taking the object before the new row commits.
    """
    lock_files("DOCUMENTS", [StorageClient.document_object_name(data)])
    return s3.upload_document(data)


def serialize_document(document: Document) -> dict[str, Any]:
    return {
        "id": document.id,
        "name": document.name,
        "version": document.version,
        "document_filename": document.document_filename,
        "created_at": document.created_at,
        "source": document.source,
        "component_id": document.component.id,
        "component_name": document.component.name,
        "document_type": document.document_type,
        "compliance_subcategory": document.compliance_subcategory or None,
        "description": document.description,
        "content_type": document.content_type,
        "file_size": document.file_size,
        "source_display": document.source_display,
    }


def document_belongs_to_component(document_id: str, component_id: str) -> bool:
    """Is this document one of that component's own artifacts?

    A detail lookup authorizes the artifact's own component, not the one named
    in the URL, so a caller that reports on the URL's component has to establish
    the two are the same before it speaks for it.
    """
    return Document.objects.filter(pk=document_id, component_id=component_id).exists()


def get_document_detail(request: HttpRequest, document_id: str) -> ServiceResult[dict[str, Any]]:
    try:
        document = Document.objects.select_related("component").get(pk=document_id)
    except Document.DoesNotExist:
        return ServiceResult.failure("Document not found", status_code=404)

    component = document.component

    # Route through the authz front door so a scoped API token's read scope is
    # honoured — this endpoint runs under PAT auth, and check_component_access
    # alone enforces visibility/NDA but not the token action-scope (that gate
    # lives in can()). component:access is the ABAC read action; no change for
    # sessions, anonymous callers, or full/read-only tokens.
    if not can(request, "component:access", component):
        return ServiceResult.failure("Forbidden", status_code=403)

    return ServiceResult.success(serialize_document(document))


def update_document_metadata(
    request: HttpRequest, document_id: str, payload: DocumentUpdateRequest
) -> ServiceResult[dict[str, Any]]:
    try:
        document = Document.objects.select_related("component__team").get(pk=document_id)
    except Document.DoesNotExist:
        return ServiceResult.failure("Document not found", status_code=404)

    if not can(request, "document:manage", document.component):
        return ServiceResult.failure("You don't have permission to update this document", status_code=403)

    # Payload validation before the collision lookup: an unusable value is
    # answerable without asking the database anything.
    invalid = metadata_error(
        name=payload.name,
        version=payload.version,
        document_type=payload.document_type,
        description=payload.description,
    )
    if invalid:
        return ServiceResult.failure(invalid, status_code=400)
    if payload.compliance_subcategory and payload.compliance_subcategory not in Document.ComplianceSubcategory.values:
        return ServiceResult.failure("Invalid compliance subcategory", status_code=400)

    # An edit can collide just as an upload can — renaming a document onto a
    # name/version pair the component already holds is the same duplicate.
    new_name = payload.name if payload.name is not None else document.name
    new_version = payload.version if payload.version is not None else document.version
    if (new_name, new_version) != (document.name, document.version) and document_version_exists(
        document.component_id, new_name, new_version, exclude_id=document.pk
    ):
        return ServiceResult.failure(duplicate_document_detail(new_name, new_version), status_code=409)

    update_fields = []
    if payload.name is not None:
        document.name = payload.name
        update_fields.append("name")
    if payload.version is not None:
        document.version = payload.version
        update_fields.append("version")
    if payload.document_type is not None:
        document.document_type = payload.document_type
        update_fields.append("document_type")
    if document.document_type != Document.DocumentType.COMPLIANCE:
        if payload.document_type is not None or "compliance_subcategory" in payload.model_fields_set:
            document.compliance_subcategory = None
            update_fields.append("compliance_subcategory")
    elif "compliance_subcategory" in payload.model_fields_set:
        document.compliance_subcategory = payload.compliance_subcategory or None
        update_fields.append("compliance_subcategory")
    if payload.description is not None:
        document.description = payload.description
        update_fields.append("description")

    if update_fields:
        try:
            document.save(update_fields=update_fields)
        except IntegrityError as exc:
            if is_duplicate_document_error(exc):
                return ServiceResult.failure(duplicate_document_detail(new_name, new_version), status_code=409)
            raise
        _schedule_document_updated(document)

    return ServiceResult.success(serialize_document(document))


def _schedule_document_updated(document: Document) -> None:
    """Tell the workspace a document's metadata changed, once the edit commits."""
    workspace_key = document.component.team.key
    if not workspace_key:
        return
    data = {"document_id": str(document.id), "component_id": str(document.component.id), "name": document.name}
    transaction.on_commit(
        lambda: broadcast_to_workspace(workspace_key=workspace_key, message_type="document_updated", data=data)
    )


def delete_document_record(request: HttpRequest, document_id: str) -> ServiceResult[None]:
    try:
        document = Document.objects.select_related("component__team").get(pk=document_id)
    except Document.DoesNotExist:
        return ServiceResult.failure("Document not found", status_code=404)

    if not can(request, "document:delete", document.component):
        return ServiceResult.failure("Only workspace owners and admins can delete documents", status_code=403)

    # Capture info for broadcast before deleting
    workspace_key: str = document.component.team.key  # type: ignore[assignment]
    component_id = str(document.component.id)
    document_name = document.name

    try:
        with transaction.atomic():
            # Read again under the lock: another delete may just have given it a place in a latest release.
            lock_latest_release_places(component_id)
            if locked := Document.objects.filter(pk=document_id).first():
                locked.delete()

        # Broadcast to workspace for real-time UI updates (after transaction commits)
        transaction.on_commit(
            lambda: broadcast_to_workspace(
                workspace_key=workspace_key,
                message_type="document_deleted",
                data={"document_id": document_id, "component_id": component_id, "name": document_name},
            )
        )

        return ServiceResult.success()
    except Exception as exc:
        log.error(f"Error deleting document {document_id}: {exc}")
        return ServiceResult.failure("Invalid request", status_code=400)
