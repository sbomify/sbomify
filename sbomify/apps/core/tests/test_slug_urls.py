"""
Tests for slug-based URL routing on custom domains.

These tests verify that slug-based URLs work correctly on custom domains
while ID-based URLs continue to work on the main app domain.
"""

import re
from urllib.parse import urlparse

import pytest
from django.core.cache import cache
from django.db import connection
from django.db.models.signals import post_init
from django.test.utils import CaptureQueriesContext

from sbomify.apps.core.models import Component, Product, Release, ReleaseLink
from sbomify.apps.teams.models import Workspace

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def setup_app_base_url(settings):
    """Set APP_BASE_URL for all tests in this module."""
    settings.APP_BASE_URL = "http://app.sbomify.com"


@pytest.fixture(autouse=True)
def clear_cache():
    """Clear cache before and after each test to prevent stale lookups."""
    cache.clear()
    yield
    cache.clear()


@pytest.fixture
def custom_domain_team(db):
    """Create a team with a custom domain."""
    team = Workspace.objects.create(
        name="Test Company",
        billing_plan="business",
        custom_domain="trust.example.com",
        custom_domain_validated=True,
    )
    team.is_public = True
    team.save(update_fields=["is_public"])
    return team


@pytest.fixture
def product_with_slug(db, custom_domain_team):
    """Create a public product with a predictable slug."""
    product = Product.objects.create(
        name="My Test Product",  # slug will be "my-test-product"
        description="Test Description",
        team=custom_domain_team,
        is_public=True,
    )
    return product


@pytest.fixture
def component_with_slug(db, custom_domain_team):
    """Create a public component with a predictable slug."""
    component = Component.objects.create(
        name="My Test Component",  # slug will be "my-test-component"
        component_type=Component.ComponentType.BOM,
        team=custom_domain_team,
        visibility=Component.Visibility.PUBLIC,
        is_global=True,
    )
    return component


@pytest.fixture
def release_with_slug(db, product_with_slug):
    """Create a release with a predictable slug."""
    release = Release.objects.create(
        name="v1.0.0",  # slug will be "v100"
        product=product_with_slug,
        description="First release",
    )
    return release


class TestSlugGeneration:
    """Test that slugs are correctly generated from names."""

    def test_product_slug(self, product_with_slug):
        """Test that product slug is generated correctly."""
        assert product_with_slug.slug == "my-test-product"


    def test_component_slug(self, component_with_slug):
        """Test that component slug is generated correctly."""
        assert component_with_slug.slug == "my-test-component"

    def test_release_slug(self, release_with_slug):
        """Test that release slug is generated correctly."""
        assert release_with_slug.slug == "v100"

    def test_unicode_name_slug(self, db, custom_domain_team):
        """Test that unicode names produce valid slugs."""
        product = Product.objects.create(
            name="Café Product",
            team=custom_domain_team,
            is_public=True,
        )
        # With allow_unicode=True, the slug preserves unicode characters
        assert product.slug == "café-product"

    def test_special_characters_slug(self, db, custom_domain_team):
        """Test that special characters are handled in slugs."""
        product = Product.objects.create(
            name="Product #1 (Test) - Version",
            team=custom_domain_team,
            is_public=True,
        )
        assert product.slug == "product-1-test-version"


class TestSlugRoutingOnCustomDomain:
    """Test slug-based URL routing on custom domains."""

    def test_product_by_slug(self, client, product_with_slug):
        """Test that /product/{slug}/ works on custom domain."""
        response = client.get(
            f"/product/{product_with_slug.slug}/",
            HTTP_HOST="trust.example.com"
        )
        assert response.status_code == 200
        assert product_with_slug.name.encode() in response.content


    def test_component_by_slug(self, client, component_with_slug):
        """Test that /component/{slug}/ works on custom domain."""
        response = client.get(
            f"/component/{component_with_slug.slug}/",
            HTTP_HOST="trust.example.com"
        )
        assert response.status_code == 200

    def test_product_id_fallback_on_custom_domain(self, client, product_with_slug):
        """Test that ID-based URLs still work on custom domain for backward compatibility."""
        response = client.get(
            f"/product/{product_with_slug.id}/",
            HTTP_HOST="trust.example.com"
        )
        assert response.status_code == 200
        assert product_with_slug.name.encode() in response.content

    def test_nonexistent_slug_returns_404(self, client, custom_domain_team):
        """Test that non-existent slug returns 404."""
        response = client.get(
            "/product/nonexistent-product-slug/",
            HTTP_HOST="trust.example.com"
        )
        assert response.status_code == 404

    def test_wrong_workspace_slug_returns_404(self, client, db, custom_domain_team):
        """Test that accessing another workspace's product by slug returns 404."""
        # Create another team and product with same name
        other_team = Workspace.objects.create(
            name="Other Company",
            billing_plan="community",
            is_public=True,
        )
        other_product = Product.objects.create(
            name="My Test Product",  # Same name, different team
            team=other_team,
            is_public=True,
        )

        # Try to access other team's product on custom domain using slug
        response = client.get(
            f"/product/{other_product.slug}/",
            HTTP_HOST="trust.example.com"
        )

        # Should return 404 since we're looking for the slug in the custom domain's team
        assert response.status_code == 404


class TestSlugRoutingOnMainDomain:
    """Test that ID-based URLs redirect to custom domain when team has one."""

    def test_product_by_id_on_main_domain(self, client, product_with_slug):
        """Test that /public/product/{id}/ redirects to custom domain."""
        response = client.get(f"/public/product/{product_with_slug.id}/")
        # Should redirect to custom domain
        assert response.status_code == 302
        parsed = urlparse(response.url)
        assert parsed.netloc == "trust.example.com"
        assert f"/product/{product_with_slug.slug}/" in response.url


    def test_component_by_id_on_main_domain(self, client, component_with_slug):
        """Test that /public/component/{id}/ redirects to custom domain."""
        response = client.get(f"/public/component/{component_with_slug.id}/")
        # Should redirect to custom domain
        assert response.status_code == 302
        parsed = urlparse(response.url)
        assert parsed.netloc == "trust.example.com"


class TestProductReleasesSlug:
    """Test slug-based URL routing for product releases."""

    def test_product_releases_by_slug(self, client, product_with_slug):
        """Test that /product/{slug}/releases/ works on custom domain."""
        response = client.get(
            f"/product/{product_with_slug.slug}/releases/",
            HTTP_HOST="trust.example.com"
        )
        assert response.status_code == 200

    def test_release_by_slug(self, client, product_with_slug, release_with_slug):
        """Test that /product/{product_slug}/release/{release_slug}/ works on custom domain."""
        response = client.get(
            f"/product/{product_with_slug.slug}/release/{release_with_slug.slug}/",
            HTTP_HOST="trust.example.com"
        )
        assert response.status_code == 200

    def test_releases_list_links_to_slug_urls(self, client, product_with_slug, release_with_slug):
        """The list links each release by slug, so a release page has one URL."""
        response = client.get(f"/product/{product_with_slug.slug}/releases/", HTTP_HOST="trust.example.com")
        content = response.content.decode()
        assert f'href="/product/{product_with_slug.slug}/release/{release_with_slug.slug}/"' in content
        assert f"/release/{release_with_slug.id}/" not in content

    def test_a_shared_slug_stays_with_the_release_it_resolves_to(self, rf, product_with_slug, release_with_slug):
        """Two releases whose names slugify alike share one slug URL; the other keeps its ID."""
        from sbomify.apps.core.url_utils import get_release_public_slugs, resolve_release_identifier

        twin = Release.objects.create(name="V1.0.0", product=product_with_slug)
        request = rf.get("/")
        request.is_custom_domain = True
        owner = resolve_release_identifier(request, product_with_slug, "v100")
        other = twin if owner == release_with_slug else release_with_slug

        public_slugs = get_release_public_slugs(product_with_slug)
        assert public_slugs[owner.id] == "v100"
        assert public_slugs[other.id] == other.id

    @pytest.mark.parametrize("by", ["slug", "id"])
    def test_release_canonical_is_the_slug_url(self, client, product_with_slug, release_with_slug, by):
        """The slug and ID pages of one release name the same canonical URL."""
        identifier = release_with_slug.slug if by == "slug" else release_with_slug.id
        response = client.get(f"/product/{product_with_slug.slug}/release/{identifier}/", HTTP_HOST="trust.example.com")
        assert response.status_code == 200
        expected = f"http://trust.example.com/product/{product_with_slug.slug}/release/{release_with_slug.slug}/"
        canonical = re.search(r'<link rel="canonical"\s+href="([^"]*)">', response.content.decode())
        assert canonical and canonical.group(1) == expected


class TestTrustCenterCrawlHints:
    """What a public page offers a crawler: no foreign structured data, no followed sign-in link."""

    def test_public_page_carries_no_sbomify_product_json_ld(self, client, product_with_slug):
        response = client.get(f"/product/{product_with_slug.slug}/", HTTP_HOST="trust.example.com")
        assert response.status_code == 200
        assert "application/ld+json" not in response.content.decode()

    def test_sign_in_link_is_nofollow(self, client, product_with_slug):
        response = client.get(f"/product/{product_with_slug.slug}/", HTTP_HOST="trust.example.com")
        content = response.content.decode()
        sign_in = content[content.index('href="/login/?next=') :]
        assert 'rel="nofollow"' in sign_in[: sign_in.index(">")]


class TestSlugResolution:
    """Test the slug resolution utility functions."""

    def test_resolve_product_by_slug(self, rf, product_with_slug, custom_domain_team):
        """Test resolve_product_identifier with slug on custom domain."""
        from sbomify.apps.core.url_utils import resolve_product_identifier

        # Simulate custom domain request
        request = rf.get("/product/my-test-product/")
        request.is_custom_domain = True
        request.custom_domain_team = custom_domain_team

        product = resolve_product_identifier(request, "my-test-product")
        assert product is not None
        assert product.id == product_with_slug.id

    def test_resolve_product_by_id_fallback(self, rf, product_with_slug, custom_domain_team):
        """Test resolve_product_identifier with ID fallback on custom domain."""
        from sbomify.apps.core.url_utils import resolve_product_identifier

        # Simulate custom domain request with ID
        request = rf.get(f"/product/{product_with_slug.id}/")
        request.is_custom_domain = True
        request.custom_domain_team = custom_domain_team

        product = resolve_product_identifier(request, product_with_slug.id)
        assert product is not None
        assert product.id == product_with_slug.id

    def test_resolve_product_by_id_on_main_domain(self, rf, product_with_slug):
        """Test resolve_product_identifier with ID on main app domain."""
        from sbomify.apps.core.url_utils import resolve_product_identifier

        # Simulate main app request
        request = rf.get(f"/public/product/{product_with_slug.id}/")
        request.is_custom_domain = False

        product = resolve_product_identifier(request, product_with_slug.id)
        assert product is not None
        assert product.id == product_with_slug.id

    def test_resolve_nonexistent_slug_returns_none(self, rf, custom_domain_team):
        """Test resolve_product_identifier returns None for non-existent slug."""
        from sbomify.apps.core.url_utils import resolve_product_identifier

        request = rf.get("/product/nonexistent-slug/")
        request.is_custom_domain = True
        request.custom_domain_team = custom_domain_team

        product = resolve_product_identifier(request, "nonexistent-slug")
        assert product is None


class TestUrlGeneration:
    """Test the get_public_path function with slugs."""

    def test_product_url_with_slug_on_custom_domain(self):
        """Test product URL generation with slug on custom domain."""
        from sbomify.apps.core.url_utils import get_public_path

        url = get_public_path("product", "abc123", is_custom_domain=True, slug="my-product")
        assert url == "/product/my-product/"

    def test_product_url_on_main_domain(self):
        """Test product URL generation on main app domain (uses ID)."""
        from sbomify.apps.core.url_utils import get_public_path

        url = get_public_path("product", "abc123", is_custom_domain=False, slug="my-product")
        assert url == "/public/product/abc123/"

    def test_release_url_with_slugs_on_custom_domain(self):
        """Test release URL generation with slugs on custom domain."""
        from sbomify.apps.core.url_utils import get_public_path

        url = get_public_path(
            "release",
            "rel123",
            is_custom_domain=True,
            product_id="prod123",
            product_slug="my-product",
            release_slug="v100",
        )
        assert url == "/product/my-product/release/v100/"

    def test_component_url_with_slug_on_custom_domain(self):
        """Test component URL generation with slug on custom domain."""
        from sbomify.apps.core.url_utils import get_public_path

        url = get_public_path("component", "comp123", is_custom_domain=True, slug="my-component")
        assert url == "/component/my-component/"

    def test_component_item_url_with_slug(self):
        """Test component item URL generation with slug on custom domain."""
        from sbomify.apps.core.url_utils import get_public_path

        url = get_public_path(
            "component",
            "comp123",
            is_custom_domain=True,
            slug="my-component",
            item_type="sboms",
            item_id="sbom123",
        )
        assert url == "/components/my-component/sboms/sbom123/"


class TestSlugLookupCost:
    """A slug is found by the names of its workspace, so a page reads those once and only those."""

    HOST = "trust.example.com"

    def _objects_loaded(self, client, url):
        loaded = []

        def count(sender, instance, **kwargs):
            loaded.append(sender)

        post_init.connect(count)
        try:
            assert client.get(url, HTTP_HOST=self.HOST).status_code == 200
        finally:
            post_init.disconnect(count)
        return len(loaded)

    @pytest.mark.parametrize(
        "url",
        [
            "/product/my-test-product/",
            "/product/my-test-product/release/v100/",
            "/component/my-test-component/",
        ],
    )
    def test_a_page_loads_no_more_objects_in_a_large_workspace(
        self, client, url, product_with_slug, component_with_slug, release_with_slug
    ):
        team = product_with_slug.team
        client.get(url, HTTP_HOST=self.HOST)
        small = self._objects_loaded(client, url)

        # Named and dated to come first, so that a search in order would meet them all.
        Product.objects.bulk_create(Product(team=team, name=f"A {n}", is_public=True) for n in range(20))
        Component.objects.bulk_create(Component(team=team, name=f"A {n}", visibility="public") for n in range(20))
        if "/release/" in url:  # The product page lists them.
            Release.objects.bulk_create(Release(product=product_with_slug, name=f"build {n}") for n in range(20))

        assert self._objects_loaded(client, url) == small

    def test_links_to_one_product_read_its_releases_once(self, client, custom_domain_team, release_with_slug):
        toolchain = Product.objects.create(team=custom_domain_team, name="Toolchain", is_public=True)
        linked = [Release.objects.create(product=toolchain, name=f"build {n}") for n in range(4)]
        url = "/product/my-test-product/release/v100/"

        def queries():
            with CaptureQueriesContext(connection) as captured:
                assert client.get(url, HTTP_HOST=self.HOST).status_code == 200
            return len(captured)

        ReleaseLink.objects.create(release=release_with_slug, linked_release=linked[0])
        queries()
        one = queries()
        ReleaseLink.objects.bulk_create(ReleaseLink(release=release_with_slug, linked_release=r) for r in linked[1:])

        assert queries() == one

    def test_a_slug_follows_a_rename_and_leaves_with_a_product_that_turns_private(self, client, product_with_slug):
        def status(slug):
            return client.get(f"/product/{slug}/", HTTP_HOST=self.HOST).status_code

        assert (status("my-test-product"), status("renamed")) == (200, 404)

        product_with_slug.name = "Renamed"
        product_with_slug.save()
        assert (status("my-test-product"), status("renamed")) == (404, 200)

        product_with_slug.is_public = False
        product_with_slug.save()
        assert status("renamed") == 404
