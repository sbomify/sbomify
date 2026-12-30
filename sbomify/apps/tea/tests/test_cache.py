"""Tests for TEA API response caching."""

import time
from collections.abc import Callable, Iterator
from typing import Any
from unittest.mock import patch
from uuid import uuid4

import pytest
import redis
from django.apps import apps
from django.conf import settings
from django.core.cache import cache
from django.db import OperationalError
from django.test import Client, override_settings
from django.utils import timezone
from redis.backoff import NoBackoff
from redis.retry import Retry

from sbomify import settings as production_settings
from sbomify.apps.core.models import Component, Product, ReleaseArtifact
from sbomify.apps.sboms.models import SBOM
from sbomify.apps.security_advisories.models import AdvisoryProduct, SecurityAdvisory
from sbomify.apps.tea import apis
from sbomify.apps.tea.cache import (
    LIBTEA_VERSION,
    get_tea_cache,
    invalidate_tea_cache,
    set_tea_cache,
    tea_cache_key,
)
from sbomify.apps.tea.mappers import TEA_API_VERSION
from sbomify.apps.tea.signals import _INVALIDATION_SENDERS
from sbomify.apps.vulnerability_scanning.models import ProductTriageVex

TEA_URL_PREFIX = f"/tea/v{TEA_API_VERSION}"


@pytest.fixture
def tea_cache_on() -> Iterator[None]:
    with override_settings(TEA_CACHE_TTL=300):
        yield


def tea_keys() -> set[str]:
    """Every TEA key in the in-memory cache, except the ones holding a workspace's generation."""
    return {key for key in cache._cache if ":tea:" in key and not key.endswith(":generation")}


@pytest.fixture(autouse=True)
def _clear_cache():
    """Clear cache before and after each test."""
    cache.clear()
    yield
    cache.clear()


class TestCacheHelpers:
    """Unit tests for cache utility functions."""

    @override_settings(TEA_CACHE_TTL=300)
    def test_key_names_the_workspace_and_the_libtea_release(self):
        key = tea_cache_key("ws123", "product", "abc")
        assert key.startswith("tea:ws123:")
        assert key.endswith(f":{LIBTEA_VERSION}:product:abc")

    @override_settings(TEA_CACHE_TTL=300)
    def test_get_set_cache(self):
        key = tea_cache_key("ws123", "test")
        assert get_tea_cache(key) is None
        set_tea_cache(key, {"data": "value"})
        assert get_tea_cache(key) == {"data": "value"}

    @override_settings(TEA_CACHE_TTL=0)
    def test_ttl_zero_disables_cache(self):
        key = tea_cache_key("ws123", "test")
        set_tea_cache(key, {"data": "value"})
        assert get_tea_cache(key) is None
        assert not cache._cache

    @override_settings(TEA_CACHE_TTL=300)
    def test_invalidation_moves_one_workspace_to_new_keys(self):
        key, other = tea_cache_key("ws123", "test"), tea_cache_key("ws456", "test")
        assert tea_cache_key("ws123", "test") == key

        invalidate_tea_cache("ws123")

        assert tea_cache_key("ws123", "test") != key
        assert tea_cache_key("ws456", "test") == other

    @override_settings(TEA_CACHE_TTL=300)
    def test_a_lost_generation_never_brings_an_old_key_back(self):
        """Redis may evict the generation. Counting again from the start would serve what was invalidated."""
        seen = set()
        for _ in range(3):
            seen.add(tea_cache_key("ws123", "test"))
            invalidate_tea_cache("ws123")
            seen.add(tea_cache_key("ws123", "test"))
            cache.clear()
        assert len(seen) == 6

    @override_settings(TEA_CACHE_TTL=300)
    def test_set_cache_handles_write_failure(self):
        """set_tea_cache should log but not raise on cache backend errors."""
        key = tea_cache_key("ws123", "test")
        with patch.object(cache, "set", side_effect=ConnectionError("Redis down")):
            set_tea_cache(key, {"data": "value"})

    @override_settings(TEA_CACHE_TTL=300)
    def test_get_cache_handles_read_failure(self):
        """get_tea_cache should return None on cache backend errors."""
        key = tea_cache_key("ws123", "test")
        with patch.object(cache, "get", side_effect=ConnectionError("Redis down")):
            assert get_tea_cache(key) is None

    @override_settings(TEA_CACHE_TTL=300)
    def test_nothing_is_cached_without_a_generation(self):
        with patch.object(cache, "get", side_effect=ConnectionError("Redis down")):
            key = tea_cache_key("ws123", "test")
        set_tea_cache(key, {"data": "value"})
        assert get_tea_cache(key) is None
        assert not tea_keys()


class TestSignalSendersResolve:
    """Verify all signal sender strings reference real Django models."""

    def test_all_invalidation_senders_are_valid_models(self):
        for sender in _INVALIDATION_SENDERS:
            app_label, model_name = sender.split(".")
            model = apps.get_model(app_label, model_name)
            assert model is not None, f"Signal sender '{sender}' does not resolve to a model"


@pytest.mark.django_db
class TestEndpointCaching:
    """Integration tests verifying cache hits on TEA endpoints."""

    @override_settings(TEA_CACHE_TTL=300)
    def test_get_product_uses_cache(self, tea_enabled_product):
        client = Client()
        url = f"{TEA_URL_PREFIX}/product/{tea_enabled_product.uuid}?workspace_key={tea_enabled_product.team.key}"

        # First request — cache miss, populates cache
        resp1 = client.get(url)
        assert resp1.status_code == 200

        # Second request — should return same data (from cache)
        with patch.object(apis, "_build_product_response", side_effect=AssertionError("not served from the cache")):
            resp2 = client.get(url)
        assert resp2.status_code == 200
        assert resp1.json() == resp2.json()

    @override_settings(TEA_CACHE_TTL=300)
    def test_list_products_uses_cache(self, tea_enabled_product):
        client = Client()
        url = f"{TEA_URL_PREFIX}/products?workspace_key={tea_enabled_product.team.key}"

        resp1 = client.get(url)
        assert resp1.status_code == 200

        with patch.object(apis, "_build_product_response", side_effect=AssertionError("not served from the cache")):
            resp2 = client.get(url)
        assert resp2.status_code == 200
        assert resp1.json() == resp2.json()

    @override_settings(TEA_CACHE_TTL=300)
    def test_get_component_uses_cache(self, tea_enabled_component):
        client = Client()
        url = f"{TEA_URL_PREFIX}/component/{tea_enabled_component.uuid}?workspace_key={tea_enabled_component.team.key}"

        resp1 = client.get(url)
        assert resp1.status_code == 200

        with patch.object(apis, "_build_component_response", side_effect=AssertionError("not served from the cache")):
            assert client.get(url).json() == resp1.json()

    @override_settings(TEA_CACHE_TTL=0)
    def test_cache_disabled_with_ttl_zero(self, tea_enabled_product):
        """When TEA_CACHE_TTL=0, no cache entries should be created."""
        client = Client()
        url = f"{TEA_URL_PREFIX}/product/{tea_enabled_product.uuid}?workspace_key={tea_enabled_product.team.key}"

        assert client.get(url).status_code == 200
        assert not tea_keys()

    @override_settings(TEA_CACHE_TTL=300)
    def test_error_responses_are_not_cached(self, tea_enabled_product):
        """Non-200 responses should not be cached."""
        client = Client()
        fake_uuid = "00000000-0000-0000-0000-000000000000"
        url = f"{TEA_URL_PREFIX}/product/{fake_uuid}?workspace_key={tea_enabled_product.team.key}"

        resp = client.get(url)
        assert resp.status_code == 404

        assert not tea_keys()


@pytest.mark.django_db
class TestSignalInvalidation:
    """Tests that model saves trigger cache invalidation signals."""

    @override_settings(TEA_CACHE_TTL=300)
    def test_sbom_save_calls_invalidation(self, tea_conformance_data, django_capture_on_commit_callbacks):
        """Saving an SBOM should call invalidate_tea_cache."""
        team, product, release, component, sbom = tea_conformance_data

        with (
            patch("sbomify.apps.tea.signals.invalidate_tea_cache") as mock_invalidate,
            django_capture_on_commit_callbacks(execute=True),
        ):
            # The fixture's own instance holds the workspace as it was before TEA was turned on.
            sbom = SBOM.objects.get(pk=sbom.pk)
            sbom.name = "updated-sbom"
            sbom.save()
        mock_invalidate.assert_called_with(team.key)

    @override_settings(TEA_CACHE_TTL=300)
    def test_release_save_calls_invalidation(self, tea_conformance_data, django_capture_on_commit_callbacks):
        """Saving a Release should call invalidate_tea_cache."""
        team, product, release, component, sbom = tea_conformance_data

        with (
            patch("sbomify.apps.tea.signals.invalidate_tea_cache") as mock_invalidate,
            django_capture_on_commit_callbacks(execute=True),
        ):
            release.name = "v2.0.0"
            release.save()
        mock_invalidate.assert_called_with(team.key)

    @override_settings(TEA_CACHE_TTL=300)
    def test_release_artifact_delete_calls_invalidation(self, tea_conformance_data, django_capture_on_commit_callbacks):
        """Deleting a ReleaseArtifact should call invalidate_tea_cache."""
        team, product, release, component, sbom = tea_conformance_data

        artifact = ReleaseArtifact.objects.filter(release=release).first()
        assert artifact is not None

        with (
            patch("sbomify.apps.tea.signals.invalidate_tea_cache") as mock_invalidate,
            django_capture_on_commit_callbacks(execute=True),
        ):
            artifact.delete()
        mock_invalidate.assert_called_with(team.key)

    @override_settings(TEA_CACHE_TTL=300)
    def test_product_save_calls_invalidation(self, tea_conformance_data, django_capture_on_commit_callbacks):
        """Saving a Product should call invalidate_tea_cache."""
        team, product, release, component, sbom = tea_conformance_data

        with (
            patch("sbomify.apps.tea.signals.invalidate_tea_cache") as mock_invalidate,
            django_capture_on_commit_callbacks(execute=True),
        ):
            product.name = "Updated Product Name"
            product.save()
        mock_invalidate.assert_called_with(team.key)

    @override_settings(TEA_CACHE_TTL=300)
    def test_component_save_calls_invalidation(self, tea_conformance_data, django_capture_on_commit_callbacks):
        """Saving a Component should call invalidate_tea_cache."""
        team, product, release, component, sbom = tea_conformance_data

        with (
            patch("sbomify.apps.tea.signals.invalidate_tea_cache") as mock_invalidate,
            django_capture_on_commit_callbacks(execute=True),
        ):
            component = Component.objects.get(pk=component.pk)
            component.name = "Updated Component Name"
            component.save()
        mock_invalidate.assert_called_with(team.key)

    @override_settings(TEA_CACHE_TTL=300)
    def test_team_save_calls_invalidation(self, tea_conformance_data, django_capture_on_commit_callbacks):
        """Saving a Team should call invalidate_tea_cache (e.g., disabling TEA)."""
        team, product, release, component, sbom = tea_conformance_data

        with (
            patch("sbomify.apps.tea.signals.invalidate_tea_cache") as mock_invalidate,
            django_capture_on_commit_callbacks(execute=True),
        ):
            team.save()
        mock_invalidate.assert_called_with(team.key)


def _uuid_spelling(url: str, product: Any, n: int) -> str:
    digits = product.uuid.hex
    return f"{url}/product/{digits[: n + 1]}-{digits[n + 1 :]}"


LOOKUPS: dict[str, Callable[[str, Any, int], str]] = {
    "components by identifier": lambda url, product, n: f"{url}/components?idType=PURL&idValue=pkg:npm/a{n}",
    "component releases by identifier": lambda url, product, n: f"{url}/componentReleases?idType=CPE&idValue=a{n}",
    "products by identifier": lambda url, product, n: f"{url}/products?idType=PURL&idValue=pkg:npm/a{n}",
    "product releases by identifier": lambda url, product, n: f"{url}/productReleases?idType=PURL&idValue=a{n}",
    "identifier without a type": lambda url, product, n: f"{url}/products?idValue=a{n}",
    "discovery by TEI domain": lambda url, product, n: (
        f"{url}/discovery?tei=tei://d{n}.example.com/uuid/{product.uuid}"
    ),
    "uuid with dashes elsewhere": _uuid_spelling,
    "page size": lambda url, product, n: f"{url}/products?pageSize={n + 1}",
}


@pytest.mark.django_db
@pytest.mark.usefixtures("tea_cache_on")
class TestKeysAnAnonymousCallerCanCreate:
    """A caller picks identifiers, page tokens, uuid spellings and the Host header, so none may add keys freely."""

    @pytest.mark.parametrize("lookup", LOOKUPS.values(), ids=LOOKUPS.keys())
    def test_distinct_lookups_add_no_keys(self, tea_conformance_data, client, lookup):
        team, product, *_ = tea_conformance_data
        url = f"/public/{team.key}{TEA_URL_PREFIX}"
        for n in range(24):
            assert client.get(lookup(url, product, n)).status_code == 200
        assert not tea_keys()

    def test_the_sizes_clients_ask_for_are_cached(self, tea_conformance_data, client):
        team, *_ = tea_conformance_data
        url = f"/public/{team.key}{TEA_URL_PREFIX}/products"
        for size in (25, 100):
            client.get(url, {"pageSize": size})
        assert len(tea_keys()) == 2

    def test_page_tokens_add_no_keys(self, tea_conformance_data, client):
        """A page token is signed with its time, so the same page has a new one every second."""
        team, product, *_ = tea_conformance_data
        product.__class__.objects.create(team=team, name="second", is_public=True)
        url = f"/public/{team.key}{TEA_URL_PREFIX}/products"
        token = client.get(url, {"pageSize": 1}).json()["nextPageToken"]
        assert client.get(url, {"pageToken": token}).status_code == 200
        assert not tea_keys()

    def test_host_spellings_add_no_keys_off_a_custom_domain(self, tea_conformance_data, client):
        """No link in these responses comes from the Host header, so they all share one key."""
        team, *_ = tea_conformance_data
        url = f"/public/{team.key}{TEA_URL_PREFIX}/products"
        for host in ("testserver", "TestServer", "testserver:1", "testserver:0001"):
            assert client.get(url, headers={"host": host}).status_code == 200
        assert len(tea_keys()) == 1

    @pytest.mark.parametrize("path", [f"{TEA_URL_PREFIX}/products", "/.well-known/tea"])
    def test_only_the_workspace_spelling_of_its_domain_is_cached(self, tea_conformance_data, client, path):
        """Links repeat the Host header, so another spelling must not be stored for everyone either."""
        team, *_ = tea_conformance_data
        team.custom_domain, team.custom_domain_validated = "trust.example.com", True
        team.save()
        for host in ("Trust.example.com", "trust.example.com:1", "trust.example.com:0001"):
            assert client.get(path, headers={"host": host}).status_code == 200
        assert not tea_keys()

        assert client.get(path, headers={"host": "trust.example.com"}).status_code == 200
        assert len(tea_keys()) == 1

    @override_settings(TRUST_CENTER_DOMAIN="trustcenters.test:8443")
    def test_a_trust_center_subdomain_is_cached_with_its_port(self, tea_conformance_data):
        team, *_ = tea_conformance_data
        team.slug = "acme"
        team.save()
        # A new client, so the middleware reads the overridden domain.
        response = Client().get("/.well-known/tea", headers={"host": "acme.trustcenters.test:8443"})
        assert response.status_code == 200
        assert len(tea_keys()) == 1

    @pytest.mark.parametrize(
        "spell",
        [
            lambda product, n: (f"/public/x{n}{TEA_URL_PREFIX}/openapi.json", "trust.example.com"),
            lambda product, n: (f"/public/x{n}{TEA_URL_PREFIX}/products", "trust.example.com"),
            lambda product, n: (_uuid_spelling(TEA_URL_PREFIX, product, n), "trust.example.com"),
            lambda product, n: (f"{TEA_URL_PREFIX}/products", f"trust.example.com:{n + 1}"),
            lambda product, n: ("/.well-known/tea", f"trust.example.com:{n + 1}"),
        ],
        ids=["schema", "workspace key", "uuid", "port", "well-known port"],
    )
    def test_a_custom_domain_gains_no_key_of_any_kind(self, tea_conformance_data, client, spell):
        """The host lookups, the throttle and the copies kept for an outage share the cache with TEA's own keys."""
        team, product, *_ = tea_conformance_data
        team.custom_domain, team.custom_domain_validated = "trust.example.com", True
        team.save()

        def ask(n: int) -> set[str]:
            path, host = spell(product, n)
            assert client.get(path, headers={"host": host}).status_code == 200
            return set(cache._cache)

        first = ask(0)
        for n in range(1, 24):
            assert ask(n) == first


@pytest.mark.django_db
@pytest.mark.usefixtures("tea_cache_on")
class TestPageTokens:
    """The API answers at two paths, which share one cached page and so must accept each other's tokens."""

    @pytest.fixture
    def workspace(self, tea_conformance_data):
        team, *_ = tea_conformance_data
        Product.objects.bulk_create(Product(team=team, name=f"p{n:02}", is_public=True) for n in range(25))
        return team

    @pytest.mark.parametrize("path", ["/products", "/productReleases"])
    @pytest.mark.parametrize("filled_through_the_key", [True, False])
    def test_a_page_cached_through_one_path_continues_on_the_other(
        self, workspace, client, path, filled_through_the_key
    ):
        for product in Product.objects.filter(team=workspace, releases=None):
            product.releases.create(name="1.0")
        by_key = (f"/public/{workspace.key}{TEA_URL_PREFIX}{path}", {})
        by_query = (f"{TEA_URL_PREFIX}{path}", {"workspace_key": workspace.key})
        first, second = (by_key, by_query) if filled_through_the_key else (by_query, by_key)
        client.get(*first)
        url, query = second

        page = client.get(url, query).json()
        rest = client.get(url, {**query, "pageToken": page["nextPageToken"]})

        assert rest.status_code == 200, rest.json()
        assert not {row["uuid"] for row in rest.json()["results"]} & {row["uuid"] for row in page["results"]}

    def test_the_workspace_key_in_the_path_is_free_text_on_a_custom_domain(self, workspace, client):
        workspace.custom_domain, workspace.custom_domain_validated = "trust.example.com", True
        workspace.save()
        host = {"host": "trust.example.com"}
        client.get(f"/public/anything{TEA_URL_PREFIX}/products", headers=host)

        page = client.get(f"{TEA_URL_PREFIX}/products", headers=host).json()
        rest = client.get(f"{TEA_URL_PREFIX}/products", {"pageToken": page["nextPageToken"]}, headers=host)

        assert rest.status_code == 200, rest.json()

    def test_a_uuid_in_capitals_is_the_same_query(self, workspace, client):
        product = Product.objects.filter(team=workspace, name="p00").get()
        for n in range(2):
            product.releases.create(name=f"1.{n}")
        url = f"/public/{workspace.key}{TEA_URL_PREFIX}/product"
        page = client.get(f"{url}/{str(product.uuid).upper()}/releases", {"pageSize": 1}).json()

        rest = client.get(f"{url}/{product.uuid}/releases", {"pageSize": 1, "pageToken": page["nextPageToken"]})

        assert rest.status_code == 200, rest.json()

    def test_a_token_is_refused_for_anything_else(self, workspace, client):
        """Another workspace, another list, another product and another order are all different queries."""
        products = list(Product.objects.filter(team=workspace, name__in=["p00", "p01"]))
        for product in products:
            for n in range(2):
                product.releases.create(name=f"1.{n}")
        other = type(workspace).objects.create(name="other", tea_enabled=True)
        type(workspace).objects.filter(pk=other.pk).update(is_public=True)
        url = f"/public/{workspace.key}{TEA_URL_PREFIX}"
        one, two = (f"{url}/product/{product.uuid}/releases" for product in products)
        listed = client.get(f"{url}/products", {"pageSize": 1}).json()["nextPageToken"]
        released = client.get(one, {"pageSize": 1}).json()["nextPageToken"]

        for path, query in (
            (f"/public/{other.key}{TEA_URL_PREFIX}/products", {"pageToken": listed}),
            (f"{url}/productReleases", {"pageToken": listed}),
            (f"{url}/products", {"pageToken": listed, "sortOrder": "desc"}),
            (two, {"pageToken": released}),
        ):
            refused = client.get(path, query)
            assert (refused.status_code, refused.json().get("error")) == (400, "INVALID_PAGE_TOKEN"), path


@pytest.mark.django_db
class TestThrottle:
    def test_an_address_over_its_budget_is_refused_in_the_tea_error_shape(self, tea_enabled_product, client):
        url = f"/public/{tea_enabled_product.team.key}{TEA_URL_PREFIX}/products"
        budget = int(settings.TEA_RATE_LIMIT.split("/")[0])
        cache.set("throttle_tea_198.51.100.7", [time.time()] * (budget - 1), 60)

        assert client.get(url, REMOTE_ADDR="198.51.100.7").status_code == 200
        refused = client.get(url, REMOTE_ADDR="198.51.100.7")

        assert refused.status_code == 429
        assert refused.json() == {"error": "TOO_MANY_REQUESTS", "message": "Too many requests."}
        assert 1 <= int(refused["Retry-After"]) <= 60
        assert client.get(url, REMOTE_ADDR="198.51.100.8").status_code == 200

    def test_tea_and_the_rest_of_the_api_do_not_spend_each_others_budget(self, tea_enabled_product, client):
        """A client reading TEA then publishes over OIDC, or downloads an artifact, from the same address."""
        url = f"/public/{tea_enabled_product.team.key}{TEA_URL_PREFIX}/products"
        spent = [time.time()] * 100_000
        exchange = "/api/v1/auth/oidc/github/exchange"

        cache.set("throttle_tea_198.51.100.7", spent, 60)
        assert client.get(url, REMOTE_ADDR="198.51.100.7").status_code == 429
        assert client.post(exchange, REMOTE_ADDR="198.51.100.7").status_code != 429

        cache.set("throttle_anon_ip_198.51.100.8", spent, 60)
        assert client.post(exchange, REMOTE_ADDR="198.51.100.8").status_code == 429
        assert client.get(url, REMOTE_ADDR="198.51.100.8").status_code == 200


@pytest.mark.django_db
@pytest.mark.usefixtures("tea_cache_on")
class TestChangesAreVisible:
    """What a client reads after a change, with the cache on."""

    @pytest.fixture
    def read(self, tea_conformance_data, client):
        team, product, *_ = tea_conformance_data
        return lambda: client.get(f"/public/{team.key}{TEA_URL_PREFIX}/product/{product.uuid}")

    def test_a_rename(self, tea_conformance_data, read, django_capture_on_commit_callbacks):
        _, product, *_ = tea_conformance_data
        assert read().json()["name"] == product.name

        with django_capture_on_commit_callbacks(execute=True):
            product.name = "Renamed"
            product.save()

        assert read().json()["name"] == "Renamed"

    def test_a_product_made_private(self, tea_conformance_data, read, django_capture_on_commit_callbacks):
        _, product, *_ = tea_conformance_data
        assert read().status_code == 200

        with django_capture_on_commit_callbacks(execute=True):
            product.is_public = False
            product.save()

        assert read().status_code == 404

    def test_a_component_deleted(self, tea_conformance_data, client, django_capture_on_commit_callbacks):
        team, _, _, component, _ = tea_conformance_data
        url = f"/public/{team.key}{TEA_URL_PREFIX}/components"
        assert [c["uuid"] for c in client.get(url).json()["results"]] == [str(component.uuid)]

        with django_capture_on_commit_callbacks(execute=True):
            Component.objects.get(pk=component.pk).delete()

        assert client.get(url).json()["results"] == []

    def test_a_change_made_while_tea_was_off(self, tea_conformance_data, read, django_capture_on_commit_callbacks):
        """Turning TEA off and on again must not bring back what it served before."""
        team, product, *_ = tea_conformance_data
        assert read().status_code == 200

        def turn_tea(enabled: bool) -> None:
            with django_capture_on_commit_callbacks(execute=True):
                team.tea_enabled = enabled
                team.save()

        turn_tea(False)
        assert read().status_code == 400
        with django_capture_on_commit_callbacks(execute=True):
            product.name = "Renamed"
            product.save()

        turn_tea(True)
        assert read().json()["name"] == "Renamed"

    def test_a_change_saved_by_a_task_that_started_while_tea_was_off(
        self, tea_conformance_data, read, django_capture_on_commit_callbacks
    ):
        """The task still holds the workspace as it was, with TEA off."""
        team, product, *_ = tea_conformance_data
        team.tea_enabled = False
        team.save()
        held = Product.objects.select_related("team").get(pk=product.pk)
        with django_capture_on_commit_callbacks(execute=True):
            team.tea_enabled = True
            team.save()
        assert read().status_code == 200

        with django_capture_on_commit_callbacks(execute=True):
            held.is_public = False
            held.save()

        assert read().status_code == 404

    @pytest.mark.parametrize(
        "work",
        [
            "sbomify.apps.security_advisories.signals._bump",
            "sbomify.apps.sboms.services.sboms.schedule_vex_reapply",
        ],
    )
    def test_when_the_commit_hook_of_another_app_fails_first(
        self, tea_conformance_data, read, django_capture_on_commit_callbacks, work
    ):
        """Django runs the hooks in order, and one that raises takes the ones after it along unless it is robust."""
        team, product, *_ = tea_conformance_data
        advisory = SecurityAdvisory.objects.create(
            team=team,
            title="Advisory",
            status=SecurityAdvisory.Status.PUBLISHED,
            visibility=SecurityAdvisory.Visibility.PUBLIC,
            tracking_id="ACME-1",
            published_at=timezone.now(),
            made_public_at=timezone.now(),
        )
        AdvisoryProduct.objects.create(advisory=advisory, product=product)
        ProductTriageVex.objects.create(product=product, version=1, document={})
        assert read().status_code == 200

        with patch(work, side_effect=OperationalError("the connection is gone")) as failing:
            with django_capture_on_commit_callbacks(execute=True):
                Product.objects.get(pk=product.pk).delete()

        assert failing.called
        assert read().status_code == 404

    def test_not_before_the_change_commits(self, tea_conformance_data, read, django_capture_on_commit_callbacks):
        """Invalidated at save, another client's read before the commit would store the old row for an hour."""
        team, product, *_ = tea_conformance_data
        read()
        cached = tea_keys()
        with django_capture_on_commit_callbacks() as callbacks:
            product.save()
            read()
            assert tea_keys() == cached
        assert len(callbacks) == 1

    def test_a_response_built_before_the_change_is_not_kept(self, tea_conformance_data, read):
        team, *_ = tea_conformance_data
        build = apis._build_product_response

        def build_while_it_changes(product):
            response = build(product)
            invalidate_tea_cache(team.key)
            return response

        with patch.object(apis, "_build_product_response", side_effect=build_while_it_changes) as builder:
            read()
            read()
        assert builder.call_count == 2


@pytest.mark.django_db
class TestCommandsPerSave:
    """What one save costs the cache server, counted against the test stack's own. Skipped where none answers."""

    @pytest.fixture
    def server(self) -> Iterator[redis.Redis]:
        client = redis.Redis.from_url(settings.REDIS_CACHE_URL, socket_connect_timeout=1, retry=Retry(NoBackoff(), 0))
        try:
            client.ping()
        except (redis.exceptions.ConnectionError, redis.exceptions.TimeoutError):
            pytest.skip("no server answers at REDIS_URL")
        yield client
        client.close()

    @pytest.fixture
    def other_keys(self, server: redis.Redis) -> Iterator[int]:
        prefix = f"test-{uuid4().hex}"
        names = [f"{prefix}:1:other:{n}" for n in range(500)]
        server.mset(dict.fromkeys(names, 1))
        caches = production_settings.build_redis_caches(settings.REDIS_CACHE_URL)
        with override_settings(
            CACHES={alias: {**config, "KEY_PREFIX": prefix} for alias, config in caches.items()}, TEA_CACHE_TTL=300
        ):
            yield len(names)
            server.delete(*names)

    @pytest.mark.parametrize("tea_enabled", [True, False])
    def test_a_component_save(
        self,
        tea_enabled_component,
        other_keys,
        monkeypatch,
        django_capture_on_commit_callbacks,
        tea_enabled,
    ):
        team = tea_enabled_component.team
        team.tea_enabled = tea_enabled
        team.save()
        component = Component.objects.select_related("team").get(pk=tea_enabled_component.pk)
        sent: list[str] = []
        execute = redis.Redis.execute_command

        def counted(self: redis.Redis, *args: Any, **options: Any) -> Any:
            sent.append(args[0])
            return execute(self, *args, **options)

        monkeypatch.setattr(redis.Redis, "execute_command", counted)
        with django_capture_on_commit_callbacks(execute=True):
            component.save()

        assert sent == ["DEL"]
