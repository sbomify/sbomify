"""http(s)-only URLs for links rendered from user input (F-a4c5d4f560 and the shared helper)."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from sbomify.apps.core.schemas import ProductLinkCreateSchema, ProductLinkUpdateSchema
from sbomify.apps.core.url_utils import is_http_url

_UNSAFE = [
    "javascript:alert(document.domain)",
    "JaVaScRiPt:alert(1)",
    " javascript:alert(1)",
    "java\tscript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "vbscript:msgbox(1)",
    "//evil.example/x",
    "https://user:pass@example.com/",
    "https://",
    "https://[::1",
    "",
]


@pytest.mark.parametrize("url", _UNSAFE)
def test_is_http_url_refuses(url: str) -> None:
    assert is_http_url(url) is False


@pytest.mark.parametrize("url", ["https://example.com", "http://example.com/a?b=1#c", "HTTPS://EXAMPLE.COM/"])
def test_is_http_url_accepts(url: str) -> None:
    assert is_http_url(url) is True


@pytest.mark.parametrize("value", [None, 42, ["https://example.com"]])
def test_is_http_url_refuses_non_strings(value: object) -> None:
    assert is_http_url(value) is False


@pytest.mark.parametrize("schema", [ProductLinkCreateSchema, ProductLinkUpdateSchema])
@pytest.mark.parametrize("url", ["javascript:alert(document.domain)", "data:text/html,x", "ftp://example.com/f"])
def test_product_link_refuses_non_http_urls(schema: type, url: str) -> None:
    with pytest.raises(ValidationError):
        schema(link_type="website", title="Home", url=url)


@pytest.mark.parametrize("schema", [ProductLinkCreateSchema, ProductLinkUpdateSchema])
def test_product_link_accepts_https(schema: type) -> None:
    assert schema(link_type="website", title="Home", url=" https://example.com/a ").url == "https://example.com/a"


@pytest.mark.django_db
@pytest.mark.parametrize("action", ["create", "update"])
def test_link_form_answers_a_non_http_url_with_a_message_not_a_500(
    action: str, sample_user, sample_product, sample_component
) -> None:
    import json

    from django.test import Client
    from django.urls import reverse

    from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
    from sbomify.apps.sboms.models import ProductLink

    client = Client()
    setup_authenticated_client_session(client, sample_component.team, sample_user)
    link = ProductLink.objects.create(
        product=sample_product, link_type="website", title="Home", url="https://example.com"
    )
    data = {"action": action, "link_type": "website", "title": "Home", "url": "ftp://example.com/f"}
    if action == "update":
        data["link_id"] = link.id

    response = client.post(
        reverse("core:product_links", kwargs={"product_id": sample_product.id}), data, HTTP_HX_REQUEST="true"
    )

    assert response.status_code < 500
    messages = json.loads(response["HX-Trigger"])["messages"]
    assert messages[0]["type"] == "error"
    assert "http:// or https://" in messages[0]["message"]
    link.refresh_from_db()
    assert link.url == "https://example.com"
    assert ProductLink.objects.filter(product=sample_product).count() == 1
