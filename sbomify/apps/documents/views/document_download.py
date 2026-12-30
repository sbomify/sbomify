import logging

from django.http import HttpRequest, HttpResponse, HttpResponseBase, HttpResponseForbidden, HttpResponseNotFound
from django.utils.decorators import method_decorator
from django.views import View

from sbomify.apps.access_tokens.throttling import limit_by_address
from sbomify.apps.core.downloads import download_response
from sbomify.apps.core.errors import error_response
from sbomify.apps.core.object_store import StorageClient
from sbomify.apps.core.services.access_control import check_component_access
from sbomify.apps.documents.content_safety import apply_safe_download_headers
from sbomify.apps.documents.models import Document

logger = logging.getLogger(__name__)


@method_decorator(limit_by_address, name="dispatch")
class DocumentDownloadView(View):
    def get(self, request: HttpRequest, document_id: str) -> HttpResponseBase:
        try:
            document: Document = Document.objects.get(pk=document_id)
        except Document.DoesNotExist:
            return error_response(request, HttpResponseNotFound("Document not found"))

        # Check access permissions using centralized access control
        component = document.component
        access_result = check_component_access(request, component)

        if access_result.has_access:
            try:
                s3 = StorageClient("DOCUMENTS")
                document_data = s3.get_download(document.document_filename)

                if document_data:
                    # Use original filename if available, otherwise use document name
                    filename = document.name if document.name else f"document_{document.id}"

                    response = download_response(request, document_data)
                    apply_safe_download_headers(
                        response,
                        content_type=document.content_type,
                        filename=filename,
                        inline=request.GET.get("view") == "inline",
                    )
                    return response
                else:
                    return error_response(request, HttpResponseNotFound("Document file not found"))

            except Exception as e:
                from botocore.exceptions import ClientError

                # Check if it's a NoSuchKey error (file doesn't exist in S3)
                if isinstance(e, ClientError):
                    error_code = e.response.get("Error", {}).get("Code", "")
                    if error_code == "NoSuchKey":
                        logger.error(
                            f"Document file {document.document_filename} not found in S3 for document {document.id}. "
                            f"The database record exists but the file is missing."
                        )
                        return error_response(
                            request,
                            HttpResponseNotFound("Document file not found in storage. The file may have been deleted."),
                        )

                # For other errors, log and return generic error
                logger.exception(f"Error retrieving document {document.id}: {str(e)}")
                return error_response(request, HttpResponse("Error retrieving document", status=500))
        else:
            # Check if this is a request from a public page (via query param or session)
            # Using query param is more reliable than HTTP_REFERER which can be spoofed/absent
            is_from_public_page = request.GET.get("from_public") == "true" or request.session.get(
                "viewing_public_component"
            ) == str(component.id)

            # Provide helpful error message for gated components
            from sbomify.apps.sboms.models import Component as ComponentModel

            if component.visibility == ComponentModel.Visibility.GATED:
                if is_from_public_page:
                    # Return a simple HTML page with message and redirect back
                    from django.shortcuts import render
                    from django.urls import reverse

                    team = component.team
                    error_message = (
                        "Please request access to download this document."
                        if not request.user.is_authenticated
                        else "Your access request is pending approval or has been rejected."
                    )
                    request_access_url = (
                        reverse("documents:request_access", kwargs={"workspace_key": team.key}) if team else None
                    )

                    # Get component detail page URL instead of referrer to avoid loops
                    component_detail_url = reverse(
                        "core:component_details_public", kwargs={"component_id": component.id}
                    )

                    return render(
                        request,
                        "core/access_denied_message.html.j2",
                        {
                            "error_message": error_message,
                            "request_access_url": request_access_url,
                            "back_url": component_detail_url,
                            "item_type": "document",
                        },
                        status=403,
                    )

                if not request.user.is_authenticated:
                    return error_response(
                        request,
                        HttpResponseForbidden("Access denied. Please request access to download this document."),
                    )
                else:
                    return error_response(
                        request,
                        HttpResponseForbidden(
                            "Access denied. Your access request is pending approval or has been rejected."
                        ),
                    )
            return error_response(request, HttpResponseForbidden("Access denied"))
