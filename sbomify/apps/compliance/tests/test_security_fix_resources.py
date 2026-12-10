"""Regression tests: CRA PDF rendering never fetches network URLs."""

from unittest.mock import patch

import pytest

from sbomify.apps.compliance.services.pdf_service import _raster_only_url_fetcher, markdown_to_pdf


@pytest.mark.parametrize(
    "url",
    ["http://169.254.169.254/latest/meta-data/", "https://example.com/logo.png", "HTTP://127.0.0.1:6379/"],
)
def test_fetcher_refuses_network_urls(url):
    with patch("urllib.request.OpenerDirector.open") as urlopen, pytest.raises(ValueError):
        _raster_only_url_fetcher()(url)
    urlopen.assert_not_called()


def test_markdown_remote_image_is_not_fetched():
    with patch("urllib.request.OpenerDirector.open") as urlopen:
        pdf = markdown_to_pdf("# Doc\n\n![x](http://10.0.0.1/secret.png)", title="Doc")
    urlopen.assert_not_called()
    assert pdf is None or pdf.startswith(b"%PDF-")
