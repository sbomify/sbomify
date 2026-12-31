from __future__ import annotations

import json
from typing import Any

from django.http import HttpRequest

from sbomify.apps.core.apis import EVERY_ROW, get_component, list_component_documents
from sbomify.apps.core.authz import can
from sbomify.apps.core.models import Component
from sbomify.apps.core.services.results import ServiceResult
from sbomify.apps.documents.forms import DocumentDeleteForm, DocumentEditForm
from sbomify.apps.documents.models import Document
from sbomify.apps.documents.schemas import DocumentUpdateRequest
from sbomify.apps.documents.services.documents import delete_document_record, update_document_metadata


def build_documents_table_context(
    request: HttpRequest,
    component_id: str,
    is_public_view: bool,
) -> ServiceResult[dict[str, Any]]:
    status_code, component = get_component(request, component_id)
    if status_code != 200:
        return ServiceResult.failure(component.get("detail", "Unknown error"))

    status_code, documents = list_component_documents(request, component_id, page=1, page_size=EVERY_ROW)
    if status_code != 200:
        return ServiceResult.failure(documents.get("detail", "Failed to load documents"))

    # Sort documents by name (alphabetically) then by created_at (newest first)
    document_items = sorted(
        documents.get("items", []),
        key=lambda x: (
            x["document"]["name"].lower(),
            -x["document"]["created_at"].timestamp() if x["document"]["created_at"] else 0,
        ),
    )

    # Build mapping of document types to their subcategory choices
    # This allows dynamic subcategory dropdowns based on document type
    document_type_subcategories = {}
    for doc_type_value, doc_type_label in Document.DocumentType.choices:
        if doc_type_value == Document.DocumentType.COMPLIANCE:
            document_type_subcategories[doc_type_value] = {
                "field_name": "compliance_subcategory",
                "choices": Document.ComplianceSubcategory.choices,
                "label": "Compliance Subcategory",
            }
        # Additional document types with subcategories can be added here as needed

    context = {
        "component_id": component_id,
        "documents": document_items,
        "is_public_view": is_public_view,
        "has_crud_permissions": component.get("has_crud_permissions") if not is_public_view else False,
        # Editing is the manage tier; deleting asks owner or admin, as the API does.
        "can_delete_document": not is_public_view
        and bool(can(request, "document:delete", Component.objects.select_related("team").get(pk=component_id))),
        "delete_form": DocumentDeleteForm(),
        "document_type_choices": Document.DocumentType.choices,
        "document_type_subcategories": document_type_subcategories,
        "document_type_subcategories_json": json.dumps(document_type_subcategories),
    }

    return ServiceResult.success(context)


def delete_document_from_request(request: HttpRequest) -> ServiceResult[None]:
    form = DocumentDeleteForm(request.POST)
    if not form.is_valid():
        return ServiceResult.failure(form.errors.as_text())

    document_id = form.cleaned_data["document_id"]
    result = delete_document_record(request, document_id)
    if not result.ok:
        return ServiceResult.failure(result.error or "Failed to delete document", status_code=result.status_code)

    return ServiceResult.success()


def update_document_from_request(request: HttpRequest) -> ServiceResult[None]:
    form = DocumentEditForm(request.POST)
    if not form.is_valid():
        return ServiceResult.failure(form.errors.as_text())

    document_id = form.cleaned_data["document_id"]
    document_type = form.cleaned_data.get("document_type")

    payload = DocumentUpdateRequest(
        name=form.cleaned_data.get("name"),
        version=form.cleaned_data.get("version"),
        document_type=document_type,
        description=form.cleaned_data.get("description"),
    )

    if "compliance_subcategory" in request.POST:
        payload.compliance_subcategory = form.cleaned_data.get("compliance_subcategory") or None

    result = update_document_metadata(request, document_id, payload)
    if not result.ok:
        return ServiceResult.failure(result.error or "Failed to update document", status_code=result.status_code)

    return ServiceResult.success()
