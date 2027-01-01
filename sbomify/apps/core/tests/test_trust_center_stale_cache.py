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
from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.sboms.models import SBOM
from sbomify.apps.security_advisories.models import SecurityAdvisory
from sbomify.apps.teams.models import Member, Workspace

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
        "page", ["product", "releases", "release", "component", "component item", "advisory", "vdp"]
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

    def test_a_declaration_is_not(self, client, pages):
        """Its page goes when it is out of date, which nothing can check during an outage."""
        assert client.get(pages["declaration"][0], HTTP_HOST=HOST).status_code == 200

        assert not stored_copies()

    def test_a_gated_component_is_not(self, client, pages):
        Component.objects.update(visibility=Component.Visibility.GATED)

        assert client.get("/component/core-lib/", HTTP_HOST=HOST).status_code == 200

        assert not stored_copies()

    @pytest.mark.parametrize("path", ["/product/acme-widget/", "/api/v2/plugins/registered"])
    def test_a_path_no_page_vouches_for_is_not(self, client, pages, path, mocker):
        mocker.patch("sbomify.apps.core.views.product_details_public.keep_outage_copy")

        assert client.get(path, HTTP_HOST=HOST).status_code == 200

        assert not stored_copies()

    def test_a_download_is_not(self, client, pages, mocker):
        storage = mocker.patch("sbomify.apps.core.object_store.StorageClient").return_value
        storage.get_sbom_data.return_value = b"{}"
        mocker.patch("sbomify.apps.sboms.views.sbom_download.StorageClient", return_value=storage)
        SBOM.objects.update(sbom_filename="lib.json")

        assert client.get(pages["sbom download"][0], HTTP_HOST=HOST).status_code == 200

        assert not stored_copies()


def _change(item, **values):
    """Save new values on one of the items the pages show."""

    def change(items):
        for field, value in values.items():
            setattr(items[item], field, value)
        items[item].save()

    return change


def _delete(item):
    return lambda items: items[item].delete()


def _move_domain(items):
    workspace = items["workspace"]
    workspace.custom_domain = None
    workspace.save()
    Workspace.objects.create(name="Other Company", custom_domain=HOST, custom_domain_validated=True)


class TestHiddenItems:
    """A copy is checked when it is kept, so it goes when something on the pages stops being public."""

    @pytest.fixture
    def items(self, pages, trust_center):
        product, release = pages["release"][1]
        return {
            "workspace": trust_center,
            "product": product,
            "release": release,
            "component": pages["component"][1][0],
            "sbom": SBOM.objects.get(),
            "advisory": SecurityAdvisory.objects.get(),
        }

    @pytest.fixture
    def visit(self, client, pages):
        """Open every page once and say how each was answered."""
        urls = {"home": "/"} | {
            page: path.format(*(obj.slug for obj in named))
            for page, (path, named) in pages.items()
            if page not in ("sbom download", "declaration")
        }
        return lambda: {page: client.get(url, HTTP_HOST=HOST) for page, url in urls.items()}

    @pytest.mark.parametrize(
        "change",
        [
            pytest.param(_change("component", visibility=Component.Visibility.PRIVATE), id="component private"),
            pytest.param(_change("component", visibility=Component.Visibility.GATED), id="component gated"),
            pytest.param(_change("product", is_public=False), id="product private"),
            pytest.param(_change("workspace", is_public=False), id="workspace private"),
            pytest.param(_change("advisory", visibility=SecurityAdvisory.Visibility.GATED), id="advisory gated"),
            pytest.param(
                _change(
                    "advisory",
                    status=SecurityAdvisory.Status.WITHDRAWN,
                    withdrawn_at=timezone.now(),
                    withdrawal_reason="Wrong product",
                ),
                id="advisory withdrawn",
            ),
            pytest.param(_delete("advisory"), id="advisory deleted"),
            pytest.param(_delete("component"), id="component deleted"),
            pytest.param(_delete("product"), id="product deleted"),
            pytest.param(lambda items: Component.objects.all().delete(), id="components deleted in bulk"),
            pytest.param(_delete("release"), id="release deleted"),
            pytest.param(_delete("sbom"), id="sbom deleted"),
            pytest.param(_delete("workspace"), id="workspace deleted"),
            pytest.param(_move_domain, id="domain moved to another workspace"),
        ],
    )
    def test_no_copy_from_before_is_replayed(
        self, visit, items, change, database_down, django_capture_on_commit_callbacks
    ):
        assert {response.status_code for response in visit().values()} == {200}

        with django_capture_on_commit_callbacks(execute=True):
            change(items)
        database_down()

        assert {page: response.status_code for page, response in visit().items() if response.status_code != 500} == {}

    @pytest.mark.parametrize(
        "change",
        [
            pytest.param(_change("product", description="Edited"), id="product edited"),
            pytest.param(_change("component", name="Core Library"), id="component edited"),
            pytest.param(_change("advisory", title="Edited"), id="advisory edited"),
            pytest.param(
                lambda items: SecurityAdvisory.objects.create(team=items["workspace"], title="Draft").save(),
                id="draft advisory edited",
            ),
            pytest.param(
                lambda items: Component.objects.create(team=items["workspace"], name="Secret"), id="private item added"
            ),
        ],
    )
    def test_any_other_change_keeps_them(self, visit, items, change, database_down, django_capture_on_commit_callbacks):
        visit()

        with django_capture_on_commit_callbacks(execute=True):
            change(items)
        database_down()

        assert {response.get("X-Cache") for response in visit().values()} == {"STALE"}

    def test_none_is_replayed_once_a_component_moved_to_another_workspace(
        self, visit, items, sample_user, ensure_billing_plans, database_down, django_capture_on_commit_callbacks
    ):
        other = Workspace.objects.create(name="Other Company", billing_plan="business", billing_plan_limits={})
        for workspace in (items["workspace"], other):
            Member.objects.create(team=workspace, user=sample_user, role="owner")
        member = Client()
        setup_authenticated_client_session(member, items["workspace"], sample_user)
        visit()

        with django_capture_on_commit_callbacks(execute=True):
            member.post(f"/component/{items['component'].id}/transfer", {"team_key": other.key})
        assert Component.objects.get().team == other
        database_down()

        assert {response.status_code for response in visit().values()} == {500}

    def test_the_pages_are_kept_again_from_the_next_visit(
        self, visit, items, database_down, django_capture_on_commit_callbacks
    ):
        visit()
        with django_capture_on_commit_callbacks(execute=True):
            _change("component", visibility=Component.Visibility.GATED)(items)
        now = visit()
        database_down()
        replayed = visit()

        assert replayed["product"]["X-Cache"] == "STALE"
        assert replayed["product"].content == now["product"].content
        assert replayed["component"].status_code == 500

    @pytest.mark.parametrize("item", ["component", "product"])
    def test_a_delete_drops_them_once_whatever_goes_along(
        self, items, item, mocker, django_capture_on_commit_callbacks
    ):
        for n in range(3):
            SBOM.objects.create(component=items["component"], name="lib", version=str(n), format="spdx")
            Release.objects.create(product=items["product"], name=f"Release {n}")
        forget = mocker.spy(stale_cache, "forget_outage_copies")

        with django_capture_on_commit_callbacks(execute=True):
            _delete(item)(items)

        forget.assert_called_once_with(HOST)

    @pytest.mark.parametrize("visited_before", [True, False])
    def test_a_page_rendered_while_its_item_is_hidden_is_not_kept(
        self, client, visit, items, visited_before, database_down, mocker, django_capture_on_commit_callbacks
    ):
        if visited_before:
            client.get("/", HTTP_HOST=HOST)

        def hide_meanwhile(assessments):
            with django_capture_on_commit_callbacks(execute=True):
                _change("component", visibility=Component.Visibility.PRIVATE)(items)
            return []

        mocker.patch(
            "sbomify.apps.core.views.component_details_public.passing_assessments_to_dict", side_effect=hide_meanwhile
        )
        assert client.get("/component/core-lib/", HTTP_HOST=HOST).status_code == 200
        database_down()

        assert client.get("/component/core-lib/", HTTP_HOST=HOST).status_code == 500

    @pytest.mark.parametrize(
        "change",
        [
            pytest.param(_change("product", is_public=False), id="product private"),
            pytest.param(_change("workspace", slug="renamed"), id="subdomain renamed"),
        ],
    )
    def test_nor_on_a_trust_center_subdomain(self, items, change, settings, mocker, django_capture_on_commit_callbacks):
        settings.TRUST_CENTER_DOMAIN = "trustcenters.test:8443"
        _change("workspace", slug="acme", custom_domain=None)(items)
        # A new client, so the middleware reads the overridden domain.
        client, host = Client(raise_request_exception=False), "acme.trustcenters.test:8443"
        assert client.get("/", HTTP_HOST=host).status_code == 200
        assert len(stored_copies()) == 1

        with django_capture_on_commit_callbacks(execute=True):
            change(items)
        mocker.patch.object(CustomDomainContextMiddleware, "_get_team_for_slug", side_effect=OperationalError)

        assert client.get("/", HTTP_HOST=host).status_code == 500

    def test_a_copy_whose_generation_is_lost_is_not_replayed(self, client, trust_center, database_down):
        """The cache may evict any key, and an unknown generation must not bring a dropped copy back."""
        client.get("/", HTTP_HOST=HOST)
        assert cache.delete(stale_cache._generation_key(HOST))
        database_down()

        assert client.get("/", HTTP_HOST=HOST).status_code == 500


def writes(queries: CaptureQueriesContext) -> list[str]:
    return [q["sql"] for q in queries if q["sql"].startswith(("INSERT", "UPDATE", "DELETE"))]


class TestAnonymousVisits:
    """Crawlers and uptime checks read these pages, so a visit leaves nothing behind, with one exception below."""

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
        assert writes(queries) == []

    def test_only_the_first_visit_of_a_product_without_artifacts_writes(self, client, trust_center):
        """The exception: reading a product creates the "latest" release its pages show, where no upload has yet."""
        Product.objects.create(team=trust_center, name="Widget", is_public=True)

        with CaptureQueriesContext(connection) as first:
            assert client.get("/product/widget/", HTTP_HOST=HOST).status_code == 200
        with CaptureQueriesContext(connection) as second:
            assert client.get("/product/widget/", HTTP_HOST=HOST).status_code == 200

        assert writes(first)
        assert all('"core_releases"' in sql for sql in writes(first))
        assert writes(second) == []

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


def test_liveness_answers_without_the_database_or_the_cache(client, mocker, django_assert_num_queries):
    get = mocker.spy(cache, "get")

    with django_assert_num_queries(0):
        response = client.get("/UuPha8mu/live/", HTTP_HOST="sbomify-backend:8000")

    assert response.status_code == 200
    assert response.content == b"OK"
    assert not get.called
