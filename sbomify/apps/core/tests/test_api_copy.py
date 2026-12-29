"""An endpoint's docstring is copy: the API docs page shows it as the description."""

from __future__ import annotations

import pytest
from django.test import Client


@pytest.mark.django_db
def test_the_notice_endpoint_description_uses_no_dash() -> None:
    schema = Client().get("/api/v1/openapi.json").json()
    description = schema["paths"]["/api/v1/exports/notice"]["get"]["description"]

    assert "\u2014" not in description
    assert "\u2013" not in description
