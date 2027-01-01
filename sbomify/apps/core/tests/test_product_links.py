"""What a product link may point at, and what the links card does with an address stored before that was checked."""

from __future__ import annotations

import json

import pytest
from django.urls import reverse

from sbomify.apps.core.models import Product
from sbomify.apps.core.tests.shared_fixtures import get_api_headers
from sbomify.apps.core.url_utils import is_linkable_url
from sbomify.apps.sboms.models import ProductLink

LINKABLE = [
    "https://example.com",
    "HTTP://Example.com:8080/a?b=c#d",
    "http://intranet/wiki",
    "https://[2001:db8::1]/",
    "ftp://downloads.example.com/firmware.bin",
    "ftps://downloads.example.com/firmware.bin",
    "sftp://downloads.example.com/firmware.bin",
    "ssh://git@github.com/acme/firmware.git",
    "git://git.example.com/firmware",
    "git+https://github.com/acme/firmware.git",
    "git+ssh://git@github.com:22/acme/firmware.git",
    "irc://irc.example.com/acme",
    "ircs://irc.example.com:6697/acme",
    "mailto:security@example.com?subject=Report",
    "tel:+49-30-1234567",
]
NOT_LINKABLE = [
    "javascript:alert(document.domain)",
    " JavaScript:alert(1)//https://example.com",
    "data:text/html,<p>hello</p>",
    "vbscript:msgbox",
    "file:///etc/hosts",
    "example.com/docs",
    "//example.com/docs",
    "https://",
    "https:example.com",
    "https://[example.com",
    "git@github.com:acme/firmware.git",
    "ssh:///acme/firmware.git",
    "ssh://-oOption=value/acme",
    "ssh://git@-oOption=value/acme",
    "ssh://-oOption=value@example.com/acme",
    "ssh://%2DoOption=value/acme",
    "https://user@:443/",
    "mailto:",
    "tel:",
    "docs",
]


@pytest.mark.parametrize("url", LINKABLE)
def test_linkable(url):
    assert is_linkable_url(url)


@pytest.mark.parametrize("url", NOT_LINKABLE)
def test_not_linkable(url):
    assert not is_linkable_url(url)


@pytest.fixture
def product(team_with_business_plan) -> Product:
    return Product.objects.create(team=team_with_business_plan, name="Gateway")


def _stored(product: Product) -> list[str]:
    return sorted(ProductLink.objects.filter(product=product).values_list("url", flat=True))


def _link(url: str, **fields) -> dict[str, str]:
    return {"link_type": "website", "title": "Site", "url": url, **fields}


@pytest.mark.django_db
def test_the_api_stores_linkable_addresses_only(authenticated_api_client, product):
    client, token = authenticated_api_client
    headers = get_api_headers(token)
    links_url = f"/api/v1/products/{product.id}/links"

    def _send(method: str, url: str, payload: dict) -> int:
        body = json.dumps(payload)
        return getattr(client, method)(url, data=body, content_type="application/json", **headers).status_code

    assert [_send("post", links_url, _link(url)) for url in NOT_LINKABLE] == [400] * len(NOT_LINKABLE)
    assert _stored(product) == []
    assert [_send("post", links_url, _link(url, title=url)) for url in LINKABLE] == [201] * len(LINKABLE)
    ProductLink.objects.filter(product=product).delete()
    assert _send("post", links_url, _link("https://example.com")) == 201

    link = ProductLink.objects.get(product=product)
    assert _send("put", f"{links_url}/{link.id}", _link("javascript:alert(1)")) == 400
    assert _send("put", links_url, {"links": [_link("https://a.example"), _link("javascript:alert(1)")]}) == 400
    assert _stored(product) == ["https://example.com"]
    assert _send("put", f"{links_url}/{link.id}", _link("https://b.example")) == 200
    assert _send("put", links_url, {"links": [_link("https://a.example"), _link("mailto:a@b.example")]}) == 200
    assert _stored(product) == ["https://a.example", "mailto:a@b.example"]


@pytest.mark.django_db
def test_an_address_stored_earlier_does_not_block_other_changes(authenticated_api_client, product):
    """An update sends every field and a bulk update every link, so the old address comes back with them."""
    client, token = authenticated_api_client
    headers = get_api_headers(token)
    old = ProductLink.objects.create(product=product, link_type="website", title="Site", url="example.com")
    links_url = f"/api/v1/products/{product.id}/links"

    renamed = client.put(
        f"{links_url}/{old.id}",
        data=json.dumps(_link("example.com", title="Home")),
        content_type="application/json",
        **headers,
    )
    assert (renamed.status_code, renamed.json()["title"]) == (200, "Home")

    bulk = client.put(
        links_url,
        data=json.dumps({"links": [_link("example.com"), _link("https://example.com/docs")]}),
        content_type="application/json",
        **headers,
    )
    assert bulk.status_code == 200
    assert _stored(product) == ["example.com", "https://example.com/docs"]


@pytest.mark.django_db
class TestLinksCard:
    def _post(self, client, product: Product, **fields) -> dict:
        response = client.post(reverse("core:product_links", args=[product.id]), fields, HTTP_HX_REQUEST="true")
        assert response.status_code == 200
        return json.loads(response.headers.get("HX-Trigger", "{}"))

    @pytest.mark.parametrize(
        "fields",
        [_link("https://example.com", title="t" * 256), _link("https://example.com", link_type="blog"), _link("docs")],
        ids=["title too long", "unknown type", "not an address"],
    )
    def test_the_form_answers_a_bad_value_with_a_message(self, authenticated_web_client, product, fields):
        link = ProductLink.objects.create(product=product, link_type="website", title="Site", url="https://a.example")

        created = self._post(authenticated_web_client, product, action="create", **fields)
        updated = self._post(authenticated_web_client, product, action="update", link_id=link.id, **fields)

        assert created["messages"] == updated["messages"]
        assert created["messages"][0]["type"] == "error"
        assert _stored(product) == ["https://a.example"]

    def test_the_card_links_to_linkable_addresses_only(self, authenticated_web_client, product):
        for url in ("https://a.example/docs", "javascript:alert(1)"):
            ProductLink.objects.create(product=product, link_type="website", title="Site", url=url)

        response = authenticated_web_client.get(
            reverse("core:product_links", args=[product.id]), HTTP_HX_REQUEST="true"
        )

        page = response.content.decode()
        assert 'href="https://a.example/docs"' in page
        assert 'href="javascript:' not in page
        assert "javascript:alert(1)" in page
