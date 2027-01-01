import functools
import hashlib
import logging
import mimetypes
from typing import Any, Callable

from django.conf import settings
from django.db import IntegrityError, transaction
from django.http import HttpRequest, HttpResponse
from ninja import File, Query, Router, UploadedFile
from ninja.decorators import decorate_view
from ninja.security import django_auth

from sbomify.apps.access_tokens.auth import PersonalAccessTokenAuth
from sbomify.apps.core.authz import can
from sbomify.apps.core.object_store import StorageClient, log_orphaned_object
from sbomify.apps.core.request_body import read_body
from sbomify.apps.core.schemas import ErrorCode, ErrorResponse
from sbomify.apps.core.utils import broadcast_to_workspace, get_by_uuid_or_pk
from sbomify.apps.oidc.permissions import is_authorised_for_component
from sbomify.apps.sboms.models import Component
from sbomify.apps.sboms.utils import verify_download_token
from sbomify.backend_outage import is_server_fault

from .models import Document
from .schemas import DocumentResponseSchema, DocumentUpdateRequest, DocumentUploadRequest
from .services.documents import delete_document_record, get_document_detail, update_document_metadata
from .utils import document_version_exists, duplicate_document_detail, is_duplicate_document_error

log = logging.getLogger(__name__)

router = Router(tags=["Artifacts"], auth=(PersonalAccessTokenAuth(), django_auth))


def _a_form_typed_body_is_the_document(view: Callable[..., Any]) -> Callable[..., Any]:
    """Keep Django from parsing a raw upload as a form.

    curl labels a body ``application/x-www-form-urlencoded`` unless told
    otherwise. Ninja reaches for ``request.FILES`` to fill ``document_file``,
    and for that content type Django would parse the whole document as form
    fields, under the ceiling for forms, so a raw document over it was refused
    before the view. No file can arrive in that encoding, so the form is
    declared empty and the body is left for the view to read.
    """

    @functools.wraps(view)
    def wrapper(request: HttpRequest, *args: Any, **kwargs: Any) -> Any:
        if request.content_type == "application/x-www-form-urlencoded":
            request._mark_post_parse_error()  # type: ignore[attr-defined]  # not in django-stubs
        return view(request, *args, **kwargs)

    return wrapper


@router.post(
    "/",
    response={
        201: DocumentUploadRequest,
        400: ErrorResponse,
        403: ErrorResponse,
        404: ErrorResponse,
        409: ErrorResponse,
    },
)
@decorate_view(_a_form_typed_body_is_the_document)
def create_document(
    request: HttpRequest,
    component_id: str | None = None,
    document_file: UploadedFile = File(None),  # type: ignore[type-arg]
    name: str | None = None,
    version: str = "1.0",
    document_type: str = "",
    description: str = "",
) -> Any:
    """Create a new document for a component. Can handle both file uploads and raw data."""
    try:
        # Extract component_id from various sources
        actual_component_id = None
        # Bound for both input paths: only the multipart branch carries a
        # subcategory field, and a raw-body compliance upload still reaches the
        # document_dict assembly below.
        subcategory_value = None

        if document_file:
            # File upload scenario - extract form data from request.POST
            form_component_id = request.POST.get("component_id")
            actual_component_id = form_component_id or component_id

            if not actual_component_id:
                return 400, {"detail": "component_id is required"}

            file_name = document_file.name
            content_type = (
                document_file.content_type or mimetypes.guess_type(file_name or "")[0] or "application/octet-stream"
            )
            file_size = document_file.size or 0
            source = "manual_upload"

            # Extract other parameters from form data
            form_name = request.POST.get("name")
            form_version = request.POST.get("version", "1.0")
            form_document_type = request.POST.get("document_type", "")
            form_description = request.POST.get("description", "")

            # Extract subcategory dynamically based on document type
            # Check for known subcategory fields
            compliance_subcategory = request.POST.get("compliance_subcategory", "") or None
            # Determine which subcategory to use based on document type
            if form_document_type == Document.DocumentType.COMPLIANCE and compliance_subcategory:
                if compliance_subcategory not in Document.ComplianceSubcategory.values:
                    return 400, {"detail": "Invalid compliance subcategory"}
                subcategory_value = compliance_subcategory

            # Remove file extension if name not provided
            document_name = form_name or name or (file_name or "document").rsplit(".", 1)[0]
            version = form_version
            document_type = form_document_type
            description = form_description

            # Same ceiling as every other artifact. Multipart file uploads are
            # not measured against DATA_UPLOAD_MAX_MEMORY_SIZE, so this is the
            # only thing standing between a large document and the object store.
            max_size = settings.ARTIFACT_MAX_UPLOAD_SIZE
            # The check is inclusive, so a file of exactly the limit is accepted.
            # Says "or smaller" to match, and to match the SBOM path's wording.
            if file_size is not None and file_size > max_size:
                return 400, {"detail": f"File size must be {max_size // (1024 * 1024)}MB or smaller"}
        else:
            # Raw data scenario (API upload) - use query parameters
            actual_component_id = request.GET.get("component_id") or component_id

            if not actual_component_id:
                return 400, {"detail": "component_id is required"}
            if not name:
                return 400, {"detail": "Name is required for raw data uploads"}

            file_name = None
            content_type = request.content_type or "application/octet-stream"
            file_size = 0  # known once the body is read, below
            source = "api"
            document_name = name

        # Get the component
        component = Component.objects.filter(
            id=actual_component_id, component_type=Component.ComponentType.DOCUMENT
        ).first()
        if component is None:
            return 404, {"detail": "Document component not found"}

        # Allow OIDC bot tokens for trusted-publishing uploads; restrict
        # them to the bound component (see sboms/apis.py for full
        # rationale).
        if not can(request, "artifact:publish", component):
            return 403, {"detail": "Forbidden"}
        if not is_authorised_for_component(request, component):
            return 403, {"detail": "Forbidden"}

        # A document is identified by name + version within its component, so a
        # re-upload of the same pair is a duplicate rather than a new artifact.
        # Checked up front to avoid storing an S3 object for a row that cannot be
        # written; the unique constraint below is what actually guarantees it.
        if document_version_exists(component.id, document_name, version):
            return 409, {
                "detail": duplicate_document_detail(document_name, version),
                "error_code": ErrorCode.DUPLICATE_ARTIFACT,
            }

        # Read only now, for a caller who may publish here and a document
        # that is not a duplicate. Either kind of upload is up to the artifact
        # ceiling of memory.
        if document_file:
            content = document_file.read()
        else:
            raw = read_body(request, settings.ARTIFACT_MAX_UPLOAD_SIZE)
            if raw is None:
                max_size_mb = settings.ARTIFACT_MAX_UPLOAD_SIZE // (1024 * 1024)
                return 400, {"detail": f"File size must be {max_size_mb}MB or smaller"}
            content, file_size = raw, len(raw)

        # Compute SHA256 hash of the document content
        sha256_hash = hashlib.sha256(content).hexdigest()

        # Upload to S3 using dedicated DOCUMENTS bucket (fallback to SBOMS if not configured)
        s3 = StorageClient("DOCUMENTS")
        filename = s3.upload_document(content)

        document_dict = {
            "name": document_name,
            "version": version,
            "document_filename": filename,
            "component": component,
            "source": source,
            "content_type": content_type,
            "file_size": file_size,
            "document_type": document_type,
            "description": description,
            "sha256_hash": sha256_hash,
            "content_hash": sha256_hash,
        }

        # Add subcategory based on document type
        if document_type == Document.DocumentType.COMPLIANCE and subcategory_value:
            document_dict["compliance_subcategory"] = subcategory_value

        try:
            with transaction.atomic():
                document = Document(**document_dict)
                document.save()
        except IntegrityError as exc:
            # The object is already stored and no row references it, whatever the
            # constraint that rejected the insert, so record it before classifying.
            log_orphaned_object(filename)
            if is_duplicate_document_error(exc):
                # Two concurrent uploads can both clear the check above; the
                # constraint settles it and the loser gets the same 409.
                return 409, {
                    "detail": duplicate_document_detail(document_name, version),
                    "error_code": ErrorCode.DUPLICATE_ARTIFACT,
                }
            raise

        # Broadcast to workspace for real-time UI updates
        broadcast_to_workspace(
            workspace_key=component.team.key,  # type: ignore[arg-type]
            message_type="document_uploaded",
            data={"document_id": str(document.id), "component_id": str(component.id), "name": document.name},
        )

        return 201, {"id": document.id}

    except Exception as e:
        if is_server_fault(e):
            raise
        log.error(f"Error creating document: {e}")
        return 400, {"detail": "Invalid request"}


@router.patch(
    "/{document_id}",
    response={
        200: DocumentResponseSchema,
        400: ErrorResponse,
        403: ErrorResponse,
        404: ErrorResponse,
        409: ErrorResponse,
    },
)
def update_document(request: HttpRequest, document_id: str, payload: DocumentUpdateRequest) -> Any:
    """Update document metadata."""
    result = update_document_metadata(request, document_id, payload)
    if not result.ok:
        status_code = result.status_code or 400
        error: dict[str, Any] = {"detail": result.error or "Invalid request"}
        if status_code == 409:
            # Same machine-readable code the upload path returns, so a client can
            # branch on a duplicate here without matching on the message.
            error["error_code"] = ErrorCode.DUPLICATE_ARTIFACT
        return status_code, error

    return 200, result.value


@router.get(
    "/{document_id}",
    response={200: DocumentResponseSchema, 403: ErrorResponse, 404: ErrorResponse},
)
def get_document(request: HttpRequest, document_id: str) -> Any:
    """Get a specific document by ID."""
    result = get_document_detail(request, document_id)
    if not result.ok:
        return result.status_code or 400, {"detail": result.error or "Invalid request"}

    return 200, result.value


@router.get(
    "/{document_id}/download",
    response={200: None, 403: ErrorResponse, 404: ErrorResponse, 500: ErrorResponse},
    auth=None,  # Allow unauthenticated access for public documents
)
def download_document(request: HttpRequest, document_id: str) -> Any:
    """Download a document file.

    This endpoint allows direct download of document files. For public documents,
    no authentication is required. For private documents, user authentication
    and appropriate permissions are required.

    For private documents included in aggregated product SBOMs, signed URLs are used instead
    to provide secure, time-limited access without requiring authentication.
    See the `/download/signed` endpoint for signed URL downloads.
    """
    try:
        document_obj = get_by_uuid_or_pk(Document, document_id, select_related=("component",))
        assert isinstance(document_obj, Document)
        document: Document = document_obj
    except Document.DoesNotExist:
        return 404, {"detail": "Document not found"}

    # Check access permissions using centralized access control
    from sbomify.apps.core.services.access_control import check_component_access

    component = document.component
    access_result = check_component_access(request, component)

    if access_result.has_access:
        try:
            s3 = StorageClient("DOCUMENTS")
            document_data = s3.get_document_data(document.document_filename)

            if document_data:
                response = HttpResponse(document_data, content_type=document.content_type or "application/octet-stream")
                # Use original filename if available, otherwise use document name
                filename = document.name if document.name else f"document_{document.id}"
                response["Content-Disposition"] = f'attachment; filename="{filename}"'
                return response
            else:
                return 404, {"detail": "Document file not found"}

        except Exception as e:
            log.error(f"Error retrieving document {document_id}: {e}")
            return 500, {"detail": "Error retrieving document"}
    else:
        # Provide helpful error message based on access result
        if access_result.requires_access_request:
            if not request.user.is_authenticated:
                return 403, {
                    "detail": "Access denied. Please request access to download this document.",
                    "requires_access_request": True,
                }
            else:
                return 403, {
                    "detail": "Access denied. Your access request is pending approval or has been rejected.",
                    "requires_access_request": True,
                }
        return 403, {"detail": "Access denied"}


@router.get(
    "/{document_id}/download/signed",
    response={200: None, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse, 500: ErrorResponse},
    auth=None,  # No authentication required - token provides authorization
)
def download_document_signed(request: HttpRequest, document_id: str, token: str = Query(...)) -> Any:  # type: ignore[type-arg]
    """Download a document file using a signed token.

    This endpoint allows secure, time-limited access to private documents without
    requiring user authentication. It's primarily used when private documents are
    included in aggregated product SBOMs as external references.

    **Security Features:**
    - Tokens expire after 7 days
    - Tokens are tied to specific documents and users
    - Installation-specific signing prevents cross-site token reuse
    - Tamper-proof - any modification invalidates the token

    **Parameters:**
    - `document_id`: The ID of the document to download
    - `token`: A signed token generated by the system for authorized access

    **Token Generation:**
    Tokens are automatically generated when creating aggregated product SBOMs that
    contain private documents. They are embedded in the SBOM as external reference URLs.

    **Error Responses:**
    - 403: Invalid, expired, or mismatched token
    - 404: Document not found
    - 500: Server error retrieving document
    """
    try:
        document = Document.objects.select_related("component").get(pk=document_id)
    except Document.DoesNotExist:
        return 404, {"detail": "Document not found"}

    # Verify the signed token
    payload = verify_download_token(token)
    if not payload:
        return 403, {"detail": "Invalid or expired download token"}

    # Verify the token is for this specific document
    if payload.get("document_id") != document_id:
        return 403, {"detail": "Token is not valid for this document"}

    # Non-public components: the signed token only proves which artifact +
    # user the URL was minted for. It is NOT standalone authorization — we
    # re-check the token user's current access below (#997).
    from sbomify.apps.sboms.models import Component

    if document.component.visibility != Component.Visibility.PUBLIC:
        # Verify the user from the token exists (and is live)
        user_id = payload.get("user_id")
        if not user_id:
            return 403, {"detail": "Invalid token: missing user information"}

        from django.contrib.auth import get_user_model

        from sbomify.apps.core.services.access_control import check_component_access_for_user

        # Match PAT auth liveness filtering: a soft-deleted / deactivated
        # account must not download via a signed URL during the purge grace
        # window (sbomify.apps.access_tokens.utils.get_user_and_token_record).
        User = get_user_model()
        try:
            token_user = User.objects.get(id=user_id, is_active=True, deleted_at__isnull=True)
        except User.DoesNotExist:
            return 403, {"detail": "Invalid token: user not found"}

        # The signed token delegates a download; it is not standalone
        # authorization. Re-check the token user's CURRENT access against live
        # DB state (no session role-cache) so a revoked member/guest cannot
        # keep downloading via a captured signed URL for the token TTL (#997).
        access_result = check_component_access_for_user(token_user, document.component)
        if not access_result.has_access:
            log.info(
                "Signed URL access denied for document %s, user %s: %s",
                document_id,
                user_id,
                access_result.reason,
            )
            return 403, {"detail": "Access has been revoked or is no longer valid"}

        # Log the access for audit purposes
        log.info(f"Signed URL access to private document {document_id} by user {user_id}")

    # Check if document file exists
    if not document.document_filename:
        return 404, {"detail": "Document file not found"}

    try:
        s3 = StorageClient("DOCUMENTS")
        document_data = s3.get_document_data(document.document_filename)

        if document_data:
            response = HttpResponse(document_data, content_type=document.content_type or "application/octet-stream")
            # Use original filename if available, otherwise use document name
            filename = document.name if document.name else f"document_{document.id}"
            response["Content-Disposition"] = f'attachment; filename="{filename}"'
            return response
        else:
            return 404, {"detail": "Document file not found"}

    except Exception as e:
        log.error(f"Error retrieving document {document_id} via signed URL: {e}")
        return 500, {"detail": "Error retrieving document"}


@router.delete(
    "/{document_id}",
    response={204: None, 403: ErrorResponse, 404: ErrorResponse},
)
def delete_document(request: HttpRequest, document_id: str) -> Any:
    """Delete a document."""
    result = delete_document_record(request, document_id)
    if not result.ok:
        return result.status_code or 400, {"detail": result.error or "Invalid request"}

    return 204, None
