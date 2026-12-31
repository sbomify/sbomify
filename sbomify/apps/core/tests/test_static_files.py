"""Static files are the same on every host, and cost no query."""

import pytest
from django.core.cache import cache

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
def test_a_file_costs_no_query(client, workspace, host, django_assert_num_queries):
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
