"""OpenAI's plugin directory proves we own the MCP host by fetching a token from it."""

from __future__ import annotations

import pytest
from django.http import Http404
from django.test import RequestFactory

from sbomify.apps.mcp.views import OpenAIAppsChallengeView

PATH = "/.well-known/openai-apps-challenge"


@pytest.mark.django_db
def test_the_token_is_served_as_plain_text(client, settings):
    settings.OPENAI_APPS_CHALLENGE = "abc123"

    response = client.get(PATH)

    assert response.status_code == 200
    assert response["Content-Type"].startswith("text/plain")
    assert response.content == b"abc123"


@pytest.mark.django_db
def test_nothing_is_served_until_a_token_is_set(client, settings):
    settings.OPENAI_APPS_CHALLENGE = ""

    assert client.get(PATH).status_code == 404


def test_a_custom_domain_does_not_answer_for_the_app_host(settings):
    """A workspace's Trust Center domain is theirs, so it must not prove anything for our OpenAI account."""
    settings.OPENAI_APPS_CHALLENGE = "abc123"
    request = RequestFactory().get(PATH)
    request.is_custom_domain = True

    with pytest.raises(Http404):
        OpenAIAppsChallengeView.as_view()(request)
