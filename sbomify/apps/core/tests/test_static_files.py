"""Static files are served on the hosts the app answers on, and cost no query once a host is known."""

import pytest
from django.core.cache import cache
from django.http import HttpResponseNotFound
from django.test import Client

from sbomify.apps.core.middleware import CustomDomainContextMiddleware
from sbomify.apps.teams.models import Workspace

pytestmark = pytest.mark.django_db

FILE = "/static/img/logo-circle.png"
APP_HOST = "app.sbomify.com"
CUSTOM_DOMAIN = "trust.example.com"
TRUST_CENTER = "acme.trustcenters.test"


@pytest.fixture(autouse=True)
def hosts(settings):
    settings.APP_BASE_URL = f"http://{APP_HOST}"
    settings.TRUST_CENTER_DOMAIN = "trustcenters.test:8443"
    cache.clear()
    yield
    cache.clear()


@pytest.fixture
def workspace():
    workspace = Workspace.objects.create(
        name="Acme", billing_plan="business", custom_domain=CUSTOM_DOMAIN, custom_domain_validated=True
    )
    workspace.slug, workspace.is_public = "acme", True
    workspace.save()
    return workspace


@pytest.mark.parametrize("host", [APP_HOST, CUSTOM_DOMAIN, TRUST_CENTER])
def test_a_file_costs_no_query_once_its_host_is_known(client, workspace, host, django_assert_num_queries):
    client.get(FILE, HTTP_HOST=host)

    with django_assert_num_queries(0):
        response = client.get(FILE, HTTP_HOST=host)

    assert response.status_code == 200


def test_every_host_gets_the_same_answer(client, workspace):
    answers = [
        (response.status_code, dict(response.items()), b"".join(response.streaming_content))
        for host in (APP_HOST, CUSTOM_DOMAIN, CUSTOM_DOMAIN, TRUST_CENTER, TRUST_CENTER)
        for response in [client.get(FILE, HTTP_HOST=host)]
    ]

    assert answers[0][0] == 200
    assert answers == [answers[0]] * 5


def test_the_app_itself_needs_no_cache_for_them(client, mocker):
    get = mocker.spy(cache, "get")

    assert client.get(FILE, HTTP_HOST=APP_HOST).status_code == 200

    assert not get.called


@pytest.mark.parametrize(("host", "status"), [("other.example.com", 400), ("other.trustcenters.test", 404)])
def test_a_host_of_no_workspace_gets_none(client, workspace, host, status):
    for _ in range(2):
        assert client.get(FILE, HTTP_HOST=host).status_code == status


def _turn_private(workspace):
    workspace.is_public = False
    workspace.save(update_fields=["is_public"])


def _rename(workspace):
    workspace.slug = "renamed"
    workspace.save(update_fields=["slug"])


def _change_domain(workspace):
    workspace.custom_domain = "new.example.com"
    workspace.save(update_fields=["custom_domain"])


@pytest.mark.parametrize(
    ("host", "change", "status"),
    [
        pytest.param(TRUST_CENTER, _turn_private, 404, id="private"),
        pytest.param(TRUST_CENTER, _rename, 404, id="renamed"),
        pytest.param(TRUST_CENTER, Workspace.delete, 404, id="deleted"),
        pytest.param(CUSTOM_DOMAIN, _change_domain, 400, id="domain-changed"),
    ],
)
def test_a_host_that_stops_being_served_gets_none_at_once(
    client, workspace, host, change, status, django_capture_on_commit_callbacks
):
    assert client.get(FILE, HTTP_HOST=host).status_code == 200

    with django_capture_on_commit_callbacks(execute=True):
        change(workspace)

    assert client.get(FILE, HTTP_HOST=host).status_code == status


def test_a_refusal_of_the_page_is_a_refusal_of_the_file(client, workspace, mocker):
    """Whatever makes the workspace lookup refuse a host holds here too, and is asked again each time."""
    refuse = mocker.patch.object(CustomDomainContextMiddleware, "__call__", return_value=HttpResponseNotFound())
    assert client.get(FILE, HTTP_HOST=CUSTOM_DOMAIN).status_code == 404

    mocker.stop(refuse)
    assert client.get(FILE, HTTP_HOST=CUSTOM_DOMAIN).status_code == 200


def test_a_file_that_does_not_exist_is_answered_by_the_app(workspace):
    response = Client().get("/static/no-such-file.css", HTTP_HOST=CUSTOM_DOMAIN)

    assert response.status_code == 404
    assert response.wsgi_request.custom_domain_team == workspace
