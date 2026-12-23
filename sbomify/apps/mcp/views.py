"""The MCP server's Django views: its OAuth discovery document and a directory's ownership check."""

from __future__ import annotations

from django.conf import settings
from django.http import Http404, HttpRequest, HttpResponse, JsonResponse
from django.views import View

from . import oauth


class ProtectedResourceMetadataView(View):
    """RFC 9728 metadata for ``/mcp``: which authorization server to sign in with, and for what scope.

    An MCP client fetches it from the URL in the 401's ``WWW-Authenticate``
    challenge. It is public, like the authorization server's own metadata.
    """

    def get(self, request: HttpRequest) -> JsonResponse:
        return JsonResponse(oauth.protected_resource_metadata())


class OpenAIAppsChallengeView(View):
    """The token OpenAI's plugin directory fetches to prove we own the MCP host.

    The submission dashboard issues it, and it goes in ``OPENAI_APPS_CHALLENGE``.
    The body is the bare token: the directory reads nothing else. A Trust Center
    domain belongs to its workspace, so it does not answer for ours.
    """

    def get(self, request: HttpRequest) -> HttpResponse:
        token = settings.OPENAI_APPS_CHALLENGE
        if not token or getattr(request, "is_custom_domain", False):
            raise Http404
        return HttpResponse(token, content_type="text/plain")
