"""The Django download views count against the same per-address limit as the API routes."""

import pytest
from django.urls import reverse

pytestmark = pytest.mark.django_db

DOWNLOAD_VIEWS = ["sboms:sbom_download", "documents:document_download", "core:sbom_download_product"]


@pytest.fixture(autouse=True)
def _two_a_minute(settings):
    settings.API_ANONYMOUS_RATE_LIMIT = "2/min"


@pytest.mark.parametrize("name", DOWNLOAD_VIEWS)
def test_an_address_over_its_limit_is_refused(client, name):
    url = reverse(name, args=["missing"])

    assert [client.get(url).status_code for _ in range(3)] == [404, 404, 429]
    refused = client.get(url)
    assert 1 <= int(refused["Retry-After"]) <= 60
    assert client.get(url, REMOTE_ADDR="198.51.100.7").status_code == 404


def test_the_views_share_one_window(client):
    codes = [client.get(reverse(name, args=["missing"])).status_code for name in DOWNLOAD_VIEWS]

    assert codes == [404, 404, 429]
