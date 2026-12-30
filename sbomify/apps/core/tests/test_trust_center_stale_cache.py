"""Public Trust Center pages keep loading from a stored copy while the database is down."""

from datetime import timedelta

import pytest
from django.core.cache import cache
from django.db import OperationalError
from django.test import Client
from freezegun import freeze_time

from django.http import HttpResponse

from sbomify.apps.core import stale_cache
from sbomify.apps.core.middleware import CustomDomainContextMiddleware
from sbomify.apps.core.models import Product
from sbomify.apps.teams.models import Workspace

pytestmark = pytest.mark.django_db

HOST = "trust.example.com"


def stored_key(host: str, path: str) -> str:
    return stale_cache._cache_key(stale_cache._KEY_PREFIX, host, path)


@pytest.fixture(autouse=True)
def setup_app_base_url(settings):
    settings.APP_BASE_URL = "http://app.sbomify.com"


@pytest.fixture(autouse=True)
def clear_cache():
    cache.clear()
    yield
    cache.clear()


@pytest.fixture
def client():
    # Answer with the 500 a browser would get, instead of re-raising into the test.
    return Client(raise_request_exception=False)


@pytest.fixture
def trust_center(db):
    team = Workspace.objects.create(
        name="Test Company",
        billing_plan="business",
        custom_domain=HOST,
        custom_domain_validated=True,
    )
    team.is_public = True
    team.save(update_fields=["is_public"])
    return team


@pytest.fixture
def database_down(mocker):
    """Fail the way the workspace lookup does when Postgres stops answering."""

    def _down(exc: Exception | None = None):
        return mocker.patch.object(
            CustomDomainContextMiddleware,
            "_get_team_for_domain",
            side_effect=exc or OperationalError("connection to server failed: timeout expired"),
        )

    return _down


def test_serves_stored_copy_when_database_is_unavailable(client, trust_center, database_down):
    fresh = client.get("/", HTTP_HOST=HOST)
    assert fresh.status_code == 200

    database_down()
    stale = client.get("/", HTTP_HOST=HOST)

    assert stale.status_code == 200
    assert stale.content == fresh.content
    assert stale["X-Cache"] == "STALE"
    assert stale["Cache-Control"] == "no-store"
    assert stale["Content-Type"] == fresh["Content-Type"]
    assert int(stale["Age"]) >= 0


def test_head_is_served_without_a_body(client, trust_center, database_down):
    fresh = client.get("/", HTTP_HOST=HOST)
    database_down()

    stale = client.head("/", HTTP_HOST=HOST)

    assert stale.status_code == 200
    assert stale.content == b""
    assert stale["Content-Length"] == str(len(fresh.content))


def test_without_a_stored_copy_the_error_stands(client, trust_center, database_down):
    database_down()

    assert client.get("/", HTTP_HOST=HOST).status_code == 500


def test_other_errors_are_not_masked(client, trust_center, database_down):
    client.get("/", HTTP_HOST=HOST)
    database_down(ValueError("a bug, not an outage"))

    assert client.get("/", HTTP_HOST=HOST).status_code == 500


@pytest.mark.parametrize(
    "extra",
    [
        pytest.param({"HTTP_HX_REQUEST": "true"}, id="htmx"),
        pytest.param({"HTTP_AUTHORIZATION": "Bearer token"}, id="bearer"),
    ],
)
def test_requests_that_may_get_a_different_response_are_not_stored(client, trust_center, database_down, extra):
    assert client.get("/", HTTP_HOST=HOST, **extra).status_code == 200
    database_down()

    assert client.get("/", HTTP_HOST=HOST).status_code == 500


def test_a_session_holder_is_not_stored_but_is_served_the_public_copy(client, trust_center, database_down, settings):
    signed_in = Client(raise_request_exception=False)
    signed_in.cookies[settings.SESSION_COOKIE_NAME] = "someone-signed-in"
    assert signed_in.get("/", HTTP_HOST=HOST).status_code == 200
    assert cache.get(stored_key(HOST, "/")) is None

    client.get("/", HTTP_HOST=HOST)
    database_down()

    assert signed_in.get("/", HTTP_HOST=HOST)["X-Cache"] == "STALE"


def test_query_strings_are_neither_stored_nor_served(client, trust_center, database_down):
    assert client.get("/?page=2", HTTP_HOST=HOST).status_code == 200
    database_down()
    assert client.get("/?page=2", HTTP_HOST=HOST).status_code == 500


def test_htmx_requests_are_not_served_a_full_page(client, trust_center, database_down):
    client.get("/", HTTP_HOST=HOST)
    database_down()

    assert client.get("/", HTTP_HOST=HOST, HTTP_HX_REQUEST="true").status_code == 500


def test_main_app_pages_are_not_stored(client):
    client.get("/login/", HTTP_HOST="app.sbomify.com")

    assert cache.get(stored_key("app.sbomify.com", "/login/")) is None


def _response(status=200, content=b"page", **headers):
    response = HttpResponse(content, status=status)
    for name, value in headers.items():
        response[name] = value
    return response


def _with_cookie():
    response = _response()
    response.set_cookie("csrftoken", "per-visitor")
    return response


@pytest.mark.parametrize(
    ("response", "storable"),
    [
        pytest.param(_response(), True, id="public-page"),
        pytest.param(_response(status=404), False, id="not-found"),
        pytest.param(_with_cookie(), False, id="sets-cookie"),
        pytest.param(_response(**{"Cache-Control": "private"}), False, id="private"),
        pytest.param(_response(**{"Cache-Control": "no-store"}), False, id="no-store"),
        pytest.param(_response(content=b"x" * 2048), False, id="too-large"),
    ],
)
def test_only_complete_shareable_responses_are_stored(response, storable, settings):
    settings.TRUST_CENTER_STALE_CACHE_MAX_BYTES = 1024

    assert stale_cache._is_storable_response(response) is storable


def test_disabled_with_zero_ttl(client, trust_center, database_down, settings):
    settings.TRUST_CENTER_STALE_CACHE_TTL = 0
    client.get("/", HTTP_HOST=HOST)
    database_down()

    assert client.get("/", HTTP_HOST=HOST).status_code == 500


def test_stored_copy_is_refreshed_at_most_once_per_window(client, trust_center, mocker):
    set_spy = mocker.spy(cache, "set")

    client.get("/", HTTP_HOST=HOST)
    client.get("/", HTTP_HOST=HOST)

    assert [call.args[0] for call in set_spy.call_args_list].count(stored_key(HOST, "/")) == 1


def stored_copies() -> dict[str, dict]:
    keys = [key.split(":", 2)[2] for key in cache._cache]
    return cache.get_many(key for key in keys if key.startswith(stale_cache._KEY_PREFIX))


@pytest.mark.parametrize("host", ["Trust.example.com", "trust.example.com:1", "trust.example.com:443"])
def test_only_the_workspace_spelling_of_its_host_is_stored(client, trust_center, host):
    """The caller writes the Host header, so a copy per spelling would be a copy per request."""
    assert client.get("/", HTTP_HOST=host).status_code == 200

    assert not stored_copies()


def test_a_subdomain_is_stored_with_the_port_it_is_served_on(trust_center, settings):
    settings.TRUST_CENTER_DOMAIN = "trustcenters.test:8443"
    trust_center.slug, trust_center.custom_domain = "acme", None
    trust_center.save()

    # A new client, so the middleware reads the overridden domain.
    assert Client().get("/", HTTP_HOST="acme.trustcenters.test:8443").status_code == 200

    assert len(stored_copies()) == 1


@pytest.mark.parametrize("path", ["openapi.json", "docs", "products"])
def test_tea_responses_are_not_stored(client, trust_center, path):
    trust_center.tea_enabled = True
    trust_center.save()

    for prefix in ("", "/public/anything"):
        assert client.get(f"{prefix}/tea/v1.0.0/{path}", HTTP_HOST=HOST).status_code == 200

    assert not stored_copies()


class TestBudget:
    """A page answers to many spellings of its path, so what a workspace may keep has a ceiling."""

    @pytest.fixture
    def spellings(self, trust_center):
        Product.objects.create(team=trust_center, name="acme", is_public=True)
        return [f"/product/acme{'!' * n}/" for n in range(1, 13)]

    def test_new_copies_stop_at_the_budget(self, client, spellings, settings):
        page = len(client.get("/product/acme/", HTTP_HOST=HOST).content)
        cache.clear()
        settings.TRUST_CENTER_STALE_CACHE_BUDGET_BYTES = page * 4

        for path in spellings:
            assert client.get(path, HTTP_HOST=HOST).status_code == 200

        copies = stored_copies().values()
        assert 1 <= len(copies) <= 4
        assert sum(len(copy["content"]) for copy in copies) <= page * 4

    def test_a_page_already_kept_is_still_refreshed(self, client, spellings, settings, mocker):
        settings.TRUST_CENTER_STALE_CACHE_REFRESH = 0
        client.get("/", HTTP_HOST=HOST)
        settings.TRUST_CENTER_STALE_CACHE_BUDGET_BYTES = 1
        client.get(spellings[0], HTTP_HOST=HOST)
        set_spy = mocker.spy(cache, "set")

        client.get("/", HTTP_HOST=HOST)

        assert list(stored_copies()) == [stored_key(HOST, "/")]
        assert stored_key(HOST, "/") in [call.args[0] for call in set_spy.call_args_list]

    def test_copies_kept_alive_count_again(self, client, trust_center, settings):
        """Asking for the kept copies twice a day must not make room for new ones every day."""
        Product.objects.create(team=trust_center, name="acme", is_public=True)
        page = len(client.get("/product/acme/", HTTP_HOST=HOST).content)
        cache.clear()
        settings.TRUST_CENTER_STALE_CACHE_BUDGET_BYTES = page * 2
        stored = []

        with freeze_time("2026-01-01") as clock:
            for visit in range(1, 11):
                for n in range(visit * 2):
                    client.get(f"/product/acme{'!' * n}/", HTTP_HOST=HOST)
                stored.append(sum(len(copy["content"]) for copy in stored_copies().values()))
                clock.tick(timedelta(hours=12))

        # Copies from this period and the one before it.
        assert max(stored) <= page * 2 * 2, stored

    def test_each_workspace_has_its_own(self, client, trust_center, spellings, settings):
        page = len(client.get("/product/acme/", HTTP_HOST=HOST).content)
        cache.clear()
        settings.TRUST_CENTER_STALE_CACHE_BUDGET_BYTES = page * 2
        for path in spellings:
            client.get(path, HTTP_HOST=HOST)
        other = Workspace.objects.create(
            name="Other", billing_plan="business", custom_domain="other.example.com", custom_domain_validated=True
        )
        Workspace.objects.filter(pk=other.pk).update(is_public=True)

        assert client.get("/", HTTP_HOST="other.example.com").status_code == 200

        assert stored_key("other.example.com", "/") in stored_copies()


def test_liveness_answers_without_the_database(client, django_assert_num_queries):
    with django_assert_num_queries(0):
        response = client.get("/UuPha8mu/live/", HTTP_HOST="sbomify-backend:8000")

    assert response.status_code == 200
    assert response.content == b"OK"
