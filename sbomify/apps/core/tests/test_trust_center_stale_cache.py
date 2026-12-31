"""Public Trust Center pages keep loading from a stored copy while the database is down."""

import pytest
from django.contrib.messages import INFO
from django.contrib.messages.storage.base import Message
from django.contrib.messages.storage.cookie import CookieStorage
from django.core.cache import cache
from django.db import OperationalError, connection
from django.test import Client, RequestFactory
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from django.http import HttpResponse

from sbomify.apps.compliance.models import CRAAssessment, CRAGeneratedDocument, OSCALAssessmentResult, OSCALCatalog
from sbomify.apps.core import stale_cache
from sbomify.apps.core.middleware import CustomDomainContextMiddleware
from sbomify.apps.core.models import Component, Product, Release
from sbomify.apps.sboms.models import SBOM
from sbomify.apps.security_advisories.models import SecurityAdvisory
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


@pytest.fixture
def pages(trust_center, mocker):
    """The public pages that name an object, each with the identifiers in its URL."""
    product = Product.objects.create(team=trust_center, name="Acme Widget", is_public=True)
    release = Release.objects.create(product=product, name="First Release")
    component = Component.objects.create(team=trust_center, name="Core Lib", visibility=Component.Visibility.PUBLIC)
    product.components.add(component)
    sbom = SBOM.objects.create(component=component, name="lib", version="1", format="cyclonedx", format_version="1.6")
    SecurityAdvisory.objects.create(
        team=trust_center,
        title="Advisory",
        status=SecurityAdvisory.Status.PUBLISHED,
        visibility=SecurityAdvisory.Visibility.PUBLIC,
        tracking_id="ACME-SA-1",
        published_at=timezone.now(),
        made_public_at=timezone.now(),
    )
    catalog = OSCALCatalog.objects.create(name="Catalog", version="1", catalog_json={})
    assessment = CRAAssessment.objects.create(
        team=trust_center,
        product=product,
        oscal_assessment_result=OSCALAssessmentResult.objects.create(catalog=catalog, team=trust_center, title="CRA"),
        status=CRAAssessment.WizardStatus.COMPLETE,
    )
    for kind in (CRAGeneratedDocument.DocumentKind.VDP, CRAGeneratedDocument.DocumentKind.DECLARATION_OF_CONFORMITY):
        CRAGeneratedDocument.objects.create(assessment=assessment, document_kind=kind, storage_key=kind)
    for view in ("_public_helpers", "doc_public"):
        mocker.patch(f"sbomify.apps.compliance.views.{view}.fetch_doc_from_s3", return_value="# Document")
    return {
        "product": ("/product/{}/", [product]),
        "releases": ("/product/{}/releases/", [product]),
        "release": ("/product/{}/release/{}/", [product, release]),
        "component": ("/component/{}/", [component]),
        "component item": (f"/components/{{}}/sboms/{sbom.id}/", [component]),
        "advisory": ("/advisories/ACME-SA-1/", []),
        "vdp": (f"/compliance/public/product/{product.id}/vdp/", []),
        "declaration": (f"/compliance/public/product/{product.id}/declaration-of-conformity/", []),
        "sbom download": (f"/sbom/download/{sbom.id}", []),
    }


class TestAddresses:
    """A page is kept under the addresses sbomify links it by, so there are only as many copies as there is content."""

    @pytest.mark.parametrize("by", ["pk", "slug"])
    @pytest.mark.parametrize(
        "page", ["product", "releases", "release", "component", "component item", "advisory", "vdp", "declaration"]
    )
    def test_a_page_is_kept_under_its_own_address(self, client, pages, database_down, page, by):
        path, named = pages[page]
        url = path.format(*(getattr(obj, by) for obj in named))
        assert client.get(url, HTTP_HOST=HOST).status_code == 200

        database_down()

        assert client.get(url, HTTP_HOST=HOST)["X-Cache"] == "STALE"

    @pytest.mark.parametrize("page", ["product", "releases", "release", "component", "component item"])
    @pytest.mark.parametrize("spell", ["{0}!", "-{0}", " {0}", "{0}--"])
    def test_another_spelling_of_it_is_not(self, client, pages, page, spell):
        path, named = pages[page]
        slugs = [obj.slug for obj in named]

        for n in range(len(slugs)):
            url = path.format(*slugs[:n], spell.format(slugs[n]), *slugs[n + 1 :])
            assert client.get(url, HTTP_HOST=HOST).status_code == 200

        assert not stored_copies()

    def test_a_gated_component_is_not(self, client, pages):
        Component.objects.update(visibility=Component.Visibility.GATED)

        assert client.get("/component/core-lib/", HTTP_HOST=HOST).status_code == 200

        assert not stored_copies()

    @pytest.mark.parametrize("path", ["/accounts/confirm-email/anything/", "/api/v2/plugins/registered"])
    def test_a_path_no_page_vouches_for_is_not(self, client, trust_center, path):
        assert client.get(path, HTTP_HOST=HOST).status_code == 200

        assert not stored_copies()

    def test_a_download_is_not(self, client, pages, mocker):
        storage = mocker.patch("sbomify.apps.core.object_store.StorageClient").return_value
        storage.get_sbom_data.return_value = b"{}"
        mocker.patch("sbomify.apps.sboms.views.sbom_download.StorageClient", return_value=storage)
        SBOM.objects.update(sbom_filename="lib.json")

        assert client.get(pages["sbom download"][0], HTTP_HOST=HOST).status_code == 200

        assert not stored_copies()


class TestAnonymousVisits:
    """Crawlers and uptime checks read these pages, so a visit leaves nothing behind."""

    PAGES = ["home", "product", "releases", "release", "component", "component item", "advisory", "vdp", "declaration"]

    @pytest.mark.parametrize("visibility", [Component.Visibility.PUBLIC, Component.Visibility.GATED])
    @pytest.mark.parametrize("page", PAGES)
    def test_a_visit_writes_nothing_and_sets_no_cookie(self, client, pages, page, visibility):
        Component.objects.update(visibility=visibility)
        path, named = {"home": ("/", []), **pages}[page]

        with CaptureQueriesContext(connection) as queries:
            response = client.get(path.format(*(obj.slug for obj in named)), HTTP_HOST=HOST)

        assert response.status_code == (403 if (page, visibility) == ("component item", "gated") else 200)
        assert not response.cookies
        assert [q["sql"] for q in queries if q["sql"].startswith(("INSERT", "UPDATE", "DELETE"))] == []

    @pytest.mark.parametrize("page", PAGES)
    def test_the_page_says_nothing_about_who_asked(self, client, pages, page):
        path, named = {"home": ("/", []), **pages}[page]
        url = path.format(*(obj.slug for obj in named))
        plain = client.get(url, HTTP_HOST=HOST)

        visitor = Client()
        visitor.cookies["ph_session_id"] = "visitor-cookie"
        marked = visitor.get(
            url,
            HTTP_HOST=HOST,
            HTTP_REFERER=f"http://{HOST}/product/visitor-referer/",
            HTTP_USER_AGENT="visitor-agent",
            HTTP_ACCEPT_LANGUAGE="de",
            HTTP_X_FORWARDED_FOR="203.0.113.7",
        )

        assert marked.content == plain.content

    @pytest.mark.parametrize("page", PAGES)
    def test_a_message_for_one_visitor_is_not_kept(self, client, pages, page):
        path, named = {"home": ("/", []), **pages}[page]
        storage = CookieStorage(RequestFactory().get("/"))
        client.cookies[CookieStorage.cookie_name] = storage._encode([Message(INFO, "For your eyes only")])

        response = client.get(path.format(*(obj.slug for obj in named)), HTTP_HOST=HOST)

        assert "For your eyes only" in response.content.decode()
        assert not stored_copies()


def test_without_a_working_cache_the_page_is_served_quietly(client, trust_center, settings, mocker):
    """Development runs on a cache that keeps nothing."""
    settings.CACHES = {
        **settings.CACHES,
        "default": {"BACKEND": "django.core.cache.backends.dummy.DummyCache"},
    }
    warning = mocker.patch.object(stale_cache.logger, "warning")

    assert client.get("/", HTTP_HOST=HOST).status_code == 200

    assert not warning.called


def test_liveness_answers_without_the_database(client, django_assert_num_queries):
    with django_assert_num_queries(0):
        response = client.get("/UuPha8mu/live/", HTTP_HOST="sbomify-backend:8000")

    assert response.status_code == 200
    assert response.content == b"OK"
